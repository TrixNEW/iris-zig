//! Iris benchmarks: throughput, open-loop latency and connection setup for
//! Unix, TCP and TCP+mTLS, against raw-socket baselines with the same
//! framing. Run with `zig build bench -Doptimize=ReleaseFast [-- args]`:
//!
//!   --quick      shorter runs
//!   <filter>     only scenarios whose name contains it, e.g. "latency tls"
//!
//! Sender and receiver are separate loops on separate threads in one
//! process, so one-way latency uses a single monotonic clock. Latency runs
//! are open-loop: message i is due at start + i/rate and its latency is
//! measured from that time, so a stalled sender is not hidden by sending
//! later (no coordinated omission). See docs/benchmarks.md.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const iris = @import("iris");
const devcert = iris.tls.devcert;

const gpa = std.heap.c_allocator;
const ns_per_s = std.time.ns_per_s;
const ns_per_ms = std.time.ns_per_ms;
const max_size = 1 << 20;

const Transport = enum { raw_unix, raw_tcp, unix, tcp, tls };

var duration_ns: u64 = 3 * ns_per_s;
var warmup_ns: u64 = 1 * ns_per_s;
var filter: ?[]const u8 = null;
var dir_buf: [64]u8 = undefined;
var dir: [:0]const u8 = undefined;
var pki: Pki = undefined;

fn now() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @intCast(@as(i64, ts.sec) * ns_per_s + ts.nsec);
}

/// CPU time of any thread in this process.
fn threadCpuNs(tid: i32) u64 {
    const clock: isize = (~@as(isize, tid) << 3) | 6; // CPUCLOCK_SCHED | CPUCLOCK_PERTHREAD
    var ts: linux.timespec = undefined;
    _ = linux.syscall2(.clock_gettime, @bitCast(clock), @intFromPtr(&ts));
    return @intCast(@as(i64, ts.sec) * ns_per_s + ts.nsec);
}

/// Resets the peak RSS so each scenario reports its own.
extern "c" fn malloc_trim(pad: usize) c_int;

/// Starts a new peak-RSS measurement. Memory freed by earlier scenarios is
/// returned to the kernel first (glibc keeps it otherwise).
fn resetPeakRss() void {
    if (comptime builtin.target.abi.isGnu()) _ = malloc_trim(0);
    const fd = linux.open("/proc/self/clear_refs", .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return;
    _ = linux.write(@intCast(fd), "5", 1);
    _ = linux.close(@intCast(fd));
}

fn peakRssMiB() f64 {
    var buf: [4096]u8 = undefined;
    const fd = linux.open("/proc/self/status", .{ .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return 0;
    defer _ = linux.close(@intCast(fd));
    const n = linux.read(@intCast(fd), &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return 0;
    const text = buf[0..n];
    const at = std.mem.indexOf(u8, text, "VmHWM:") orelse return 0;
    var it = std.mem.tokenizeAny(u8, text[at + 6 ..], " \t\n");
    const kb = std.fmt.parseInt(u64, it.next() orelse return 0, 10) catch return 0;
    return @as(f64, @floatFromInt(kb)) / 1024;
}

fn print(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch return;
    _ = linux.write(1, s.ptr, s.len);
}

/// Log-linear histogram: 32 sub-buckets per power of two, so a reported
/// value is within ~3% of the recorded one. No allocation when recording.
const Histogram = struct {
    const sub = 32;
    counts: [60 * sub]u64 = @splat(0),
    total: u64 = 0,
    max: u64 = 0,

    fn index(v: u64) usize {
        if (v < sub) return v;
        const e: u6 = @intCast(63 - @clz(v));
        return (@as(usize, e) - 4) * sub + @as(usize, @intCast((v >> (e - 5)) - sub));
    }

    /// Midpoint of a bucket.
    fn value(i: usize) u64 {
        if (i < sub) return i;
        const shift: u6 = @intCast(i / sub - 1);
        const low = (sub + @as(u64, i % sub)) << shift;
        return low + ((@as(u64, 1) << shift) >> 1);
    }

    fn record(h: *Histogram, v: u64) void {
        h.counts[index(v)] += 1;
        h.total += 1;
        h.max = @max(h.max, v);
    }

    fn percentile(h: *const Histogram, p: f64) u64 {
        if (h.total == 0) return 0;
        if (p >= 1) return h.max;
        const want: u64 = @max(1, @as(u64, @intFromFloat(@ceil(p * @as(f64, @floatFromInt(h.total))))));
        var seen: u64 = 0;
        for (h.counts, 0..) |c, i| {
            seen += c;
            if (seen >= want) return @min(value(i), h.max);
        }
        return h.max;
    }
};

test Histogram {
    var h: Histogram = .{};
    for (1..100_001) |v| h.record(v);
    for ([_]f64{ 0.5, 0.9, 0.99, 0.999 }) |p| {
        const want = p * 100_000;
        const got: f64 = @floatFromInt(h.percentile(p));
        try std.testing.expect(@abs(got - want) / want < 0.04);
    }
    try std.testing.expectEqual(@as(u64, 100_000), h.percentile(1));
    // Exact below 64; within one sub-bucket above.
    for (0..64) |v| try std.testing.expectEqual(@as(u64, v), Histogram.value(Histogram.index(v)));
    try std.testing.expectEqual(@as(u64, 1 << 40), Histogram.value(Histogram.index(1 << 40)) & ~@as(u64, (1 << 35) - 1));
}

/// Receiving side, shared by Iris and raw receivers. Only the receiver
/// thread writes it; the counters are read by the sender thread.
const Sink = struct {
    latency: bool,
    hist: Histogram = .{},
    tid: std.atomic.Value(i32) = .init(0),
    messages: std.atomic.Value(u64) = .init(0),
    last_ns: std.atomic.Value(u64) = .init(0),
    /// Stamps at or after this are recorded; earlier ones are warmup.
    record_from: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    stop: std.atomic.Value(bool) = .init(false),

    fn message(s: *Sink, data: []const u8) void {
        const t = now();
        if (s.latency) {
            const stamp = std.mem.readInt(u64, data[0..8], .little);
            if (stamp >= s.record_from.load(.monotonic)) s.hist.record(t -| stamp);
        }
        s.last_ns.store(t, .monotonic);
        s.messages.store(s.messages.raw + 1, .release);
    }
};

const Pki = struct {
    server: *iris.tls.Context,
    client: *iris.tls.Context,

    fn init() !Pki {
        const ca = try devcert.Authority.init(gpa, "bench ca");
        defer ca.deinit(gpa);
        const s = try ca.issue(gpa, .{ .subject = "CN=server", .dns = &.{"server.bench"} });
        defer s.deinit(gpa);
        const c = try ca.issue(gpa, .{ .subject = "CN=client", .uris = &.{"spiffe://bench/client"} });
        defer c.deinit(gpa);
        const server = try iris.tls.Context.create(gpa, .{
            .role = .server,
            .ca_pem = ca.pem.cert,
            .cert_pem = s.cert,
            .key_pem = s.key,
            .authorization = .{ .names = &.{"spiffe://bench/client"} },
        });
        errdefer server.release();
        return .{
            .server = server,
            .client = try iris.tls.Context.create(gpa, .{
                .role = .client,
                .ca_pem = ca.pem.cert,
                .cert_pem = c.cert,
                .key_pem = c.key,
                .server_name = "server.bench",
                .authorization = .{ .names = &.{"server.bench"} },
            }),
        };
    }
};

const conn_options: iris.ConnOptions = .{ .max_message = max_size };

// ---------------------------------------------------------------------------
// Iris

/// A receiving loop on its own thread and a sending loop on this one.
const Env = struct {
    sink: Sink,
    server: *iris.Loop,
    client: *iris.Loop,
    thread: std.Thread,
    opened: std.atomic.Value(u32) = .init(0),
    /// Server-side closes other than a graceful close by the client.
    unexpected_closes: std.atomic.Value(u32) = .init(0),
    endpoint: iris.Endpoint,
    security: iris.Security,
    conns: std.ArrayList(iris.Conn) = .empty,
    path: [96]u8 = undefined,

    fn create(t: Transport, latency: bool) !*Env {
        const env = try gpa.create(Env);
        errdefer gpa.destroy(env);
        env.* = .{ .sink = .{ .latency = latency }, .server = undefined, .client = undefined, .thread = undefined, .endpoint = undefined, .security = undefined };
        // Every client connects from 127.0.0.1.
        env.server = try iris.Loop.init(gpa, .{ .max_handshakes_per_source = 1024 });
        errdefer env.server.deinit();
        env.client = try iris.Loop.init(gpa, .{});
        errdefer env.client.deinit();
        const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        switch (t) {
            .unix => {
                const path = try std.fmt.bufPrint(&env.path, "{s}/iris.sock", .{dir});
                _ = try env.server.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} }, .conn = conn_options });
                env.endpoint = .{ .unix = path };
                env.security = .{ .unix = .{} };
            },
            .tcp, .tls => {
                const server_security: iris.Security = if (t == .tls) .{ .tls = pki.server } else .insecure_plaintext;
                const l = try env.server.listen(.{ .endpoint = .{ .tcp = loopback }, .security = server_security, .conn = conn_options });
                env.endpoint = .{ .tcp = env.server.listenerAddress(l).? };
                env.security = if (t == .tls) .{ .tls = pki.client } else .insecure_plaintext;
            },
            else => unreachable,
        }
        env.thread = try std.Thread.spawn(.{}, serve, .{env});
        return env;
    }

    fn serve(env: *Env) void {
        env.sink.tid.store(linux.gettid(), .release);
        var opened: u32 = 0;
        while (!env.sink.stop.load(.acquire)) {
            env.server.poll(20);
            while (env.server.next()) |ev| switch (ev) {
                .message => |m| env.sink.message(m.data),
                .opened => opened += 1,
                .closed => |c| {
                    opened -|= 1;
                    if (c.reason != .peer) _ = env.unexpected_closes.fetchAdd(1, .monotonic);
                },
                .writable => {},
            };
            env.opened.store(opened, .release);
        }
    }

    fn destroy(env: *Env) void {
        env.sink.stop.store(true, .release);
        env.server.wake();
        env.thread.join();
        env.conns.deinit(gpa);
        env.client.deinit();
        env.server.deinit();
        gpa.destroy(env);
    }

    /// Opens `n` connections, a bounded number in flight at a time.
    fn connect(env: *Env, n: u32) !void {
        try env.conns.ensureTotalCapacity(gpa, n);
        var started: u32 = 0;
        var open: u32 = 0;
        const deadline = now() + 120 * ns_per_s;
        while (open < n or env.opened.load(.acquire) < n) {
            if (now() > deadline) return error.ConnectTimeout;
            while (started < n and started - open < 256) : (started += 1) {
                const c = env.client.connect(.{ .endpoint = env.endpoint, .security = env.security, .conn = conn_options, .user = started }) catch |err| switch (err) {
                    error.ConnectionRefused => break, // backlog full; retry after polling
                    else => return err,
                };
                env.conns.appendAssumeCapacity(c);
            }
            env.client.poll(1);
            while (env.client.next()) |ev| switch (ev) {
                .opened => open += 1,
                .closed => |c| {
                    print("connection {d} failed: {t}\n", .{ c.user, c.reason });
                    return error.ConnectFailed;
                },
                else => {},
            };
        }
    }

    fn handleClient(env: *Env, blocked: []bool) !void {
        while (env.client.next()) |ev| switch (ev) {
            .writable => |w| blocked[w.user] = false,
            .closed => return error.UnexpectedClose,
            else => {},
        };
    }

    fn drain(env: *Env, sent: u64) !void {
        const deadline = now() + 60 * ns_per_s;
        while (env.sink.messages.load(.acquire) < sent) {
            if (now() > deadline) return error.DrainTimeout;
            env.client.poll(1);
            while (env.client.next()) |ev| if (ev == .closed) return error.UnexpectedClose;
        }
    }
};

fn irisThroughput(t: Transport, size: usize, n: u32) !void {
    const env = try Env.create(t, false);
    defer env.destroy();
    try env.connect(n);
    const blocked = try gpa.alloc(bool, n);
    defer gpa.free(blocked);
    @memset(blocked, false);
    const msg = try gpa.alloc(u8, size);
    defer gpa.free(msg);
    @memset(msg, 0x5a);

    resetPeakRss();
    const server_tid = env.sink.tid.load(.acquire);
    const client_tid = linux.gettid();
    const t0 = now();
    const s_cpu0 = threadCpuNs(server_tid);
    const c_cpu0 = threadCpuNs(client_tid);
    var sent: u64 = 0;
    while (now() - t0 < duration_ns) {
        for (env.conns.items, 0..) |c, i| {
            if (blocked[i]) continue;
            for (0..64) |_| {
                _ = env.client.send(c, msg) catch |err| switch (err) {
                    error.WouldBlock => {
                        blocked[i] = true;
                        break;
                    },
                    else => return err,
                };
                sent += 1;
            }
        }
        env.client.poll(0);
        try env.handleClient(blocked);
    }
    try env.drain(sent);
    const elapsed = env.sink.last_ns.load(.acquire) - t0;
    reportThroughput(t, size, n, sent, elapsed, threadCpuNs(server_tid) - s_cpu0, threadCpuNs(client_tid) - c_cpu0);
}

fn irisLatency(t: Transport, size: usize, n: u32, rate: u64) !void {
    const env = try Env.create(t, true);
    defer env.destroy();
    try env.connect(n);
    const blocked = try gpa.alloc(bool, n);
    defer gpa.free(blocked);
    @memset(blocked, false);
    const msg = try gpa.alloc(u8, size);
    defer gpa.free(msg);
    @memset(msg, 0x5a);

    resetPeakRss();
    const server_tid = env.sink.tid.load(.acquire);
    const t0 = now() + ns_per_ms;
    const s_cpu0 = threadCpuNs(server_tid);
    env.sink.record_from.store(t0 + warmup_ns, .release);
    const end = t0 + warmup_ns + duration_ns;
    var i: u64 = 0;
    var late: u64 = 0;
    while (true) {
        var due = t0 + i * ns_per_s / rate;
        if (due >= end) break;
        const t_now = now();
        while (due <= t_now and due < end) {
            const c = i % n;
            if (blocked[c]) break; // keep the backlog; its latency keeps growing
            std.mem.writeInt(u64, msg[0..8], due, .little);
            _ = env.client.send(env.conns.items[c], msg) catch |err| switch (err) {
                error.WouldBlock => {
                    blocked[c] = true;
                    break;
                },
                else => return err,
            };
            if (due >= t0 + warmup_ns and t_now - due > ns_per_ms) late += 1;
            i += 1;
            due = t0 + i * ns_per_s / rate;
        }
        const wait = due -| now();
        env.client.poll(if (wait > 2 * ns_per_ms) @intCast(wait / ns_per_ms - 1) else 0);
        try env.handleClient(blocked);
    }
    try env.drain(i);
    reportLatency(t, size, n, rate, &env.sink.hist, late, threadCpuNs(server_tid) - s_cpu0, now() - t0);
}

fn irisConnect(t: Transport, total: u32, concurrency: u32) !void {
    const env = try Env.create(t, false);
    defer env.destroy();
    var hist: Histogram = .{};
    var started: u32 = 0;
    var done: u32 = 0;
    var failed: u32 = 0;
    resetPeakRss();
    const t0 = now();
    while (done < total) {
        if (now() - t0 > 120 * ns_per_s) return error.ConnectTimeout;
        while (started < total and started - done < concurrency) : (started += 1) {
            _ = env.client.connect(.{ .endpoint = env.endpoint, .security = env.security, .conn = conn_options, .user = now() }) catch |err| switch (err) {
                error.ConnectionRefused => break,
                else => return err,
            };
        }
        env.client.poll(1);
        while (env.client.next()) |ev| switch (ev) {
            .opened => |o| {
                hist.record(now() - o.user);
                env.client.close(o.conn, .abort);
                done += 1;
            },
            .closed => |c| if (c.reason != .aborted) {
                failed += 1;
                done += 1;
            },
            else => {},
        };
    }
    const elapsed = now() - t0;
    print("| {t} | {d} | {d} | {d:.0} | {d:.2} | {d:.2} | {d:.2} | {d} | {d:.0} |\n", .{
        t,                                                                            total,                    concurrency,
        @as(f64, @floatFromInt(total)) * ns_per_s / @as(f64, @floatFromInt(elapsed)), ms(hist.percentile(0.5)), ms(hist.percentile(0.99)),
        ms(hist.max),                                                                 failed,                   peakRssMiB(),
    });
}

// ---------------------------------------------------------------------------
// Raw sockets: the same DATA framing over blocking sockets, with no
// authentication, encryption, acknowledgements or event loop.

const Raw = struct {
    sink: Sink,
    listen_fd: i32,
    client_fd: i32,
    thread: std.Thread,

    fn create(t: Transport, latency: bool) !*Raw {
        const r = try gpa.create(Raw);
        errdefer gpa.destroy(r);
        r.* = .{ .sink = .{ .latency = latency }, .listen_fd = -1, .client_fd = -1, .thread = undefined };
        errdefer {
            if (r.client_fd >= 0) _ = linux.close(r.client_fd);
            if (r.listen_fd >= 0) _ = linux.close(r.listen_fd);
        }
        if (t == .raw_unix) {
            var addr: linux.sockaddr.un = .{ .path = @splat(0) };
            const path = try std.fmt.bufPrint(&addr.path, "{s}/raw.sock", .{dir});
            _ = linux.unlinkat(linux.AT.FDCWD, @ptrCast(path.ptr), 0);
            r.listen_fd = try check(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
            _ = try check(linux.bind(r.listen_fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)));
            _ = try check(linux.listen(r.listen_fd, 16));
            r.client_fd = try check(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
            _ = try check(linux.connect(r.client_fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)));
        } else {
            var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            r.listen_fd = try check(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
            _ = try check(linux.bind(r.listen_fd, @ptrCast(&addr), len));
            _ = try check(linux.listen(r.listen_fd, 16));
            _ = try check(linux.getsockname(r.listen_fd, @ptrCast(&addr), &len));
            r.client_fd = try check(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
            const one: c_int = 1;
            _ = linux.setsockopt(r.client_fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(c_int));
            _ = try check(linux.connect(r.client_fd, @ptrCast(&addr), len));
        }
        r.thread = try std.Thread.spawn(.{}, serve, .{r});
        return r;
    }

    fn check(rc: usize) !i32 {
        if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
        return @intCast(rc);
    }

    fn serve(r: *Raw) void {
        r.sink.tid.store(linux.gettid(), .release);
        const fd = check(linux.accept4(r.listen_fd, null, null, linux.SOCK.CLOEXEC)) catch return;
        defer _ = linux.close(fd);
        const one: c_int = 1;
        _ = linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.NODELAY, std.mem.asBytes(&one), @sizeOf(c_int));
        const buf = gpa.alloc(u8, 2 * max_size + 8) catch return;
        defer gpa.free(buf);
        var have: usize = 0;
        while (true) {
            const n = linux.read(fd, buf[have..].ptr, buf.len - have);
            if (linux.errno(n) != .SUCCESS or n == 0) return;
            have += n;
            var off: usize = 0;
            while (have - off >= 4) {
                const len = std.mem.readInt(u32, buf[off..][0..4], .big) & 0xFFFFFF;
                if (have - off < 4 + len) break;
                r.sink.message(buf[off + 4 ..][0..len]);
                off += 4 + len;
            }
            if (off > 0) {
                std.mem.copyForwards(u8, buf[0 .. have - off], buf[off..have]);
                have -= off;
            }
        }
    }

    fn writeAll(r: *Raw, bytes: []const u8) !void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = linux.write(r.client_fd, bytes[off..].ptr, bytes.len - off);
            if (linux.errno(n) != .SUCCESS) return error.WriteFailed;
            off += n;
        }
    }

    fn destroy(r: *Raw) void {
        _ = linux.shutdown(r.client_fd, linux.SHUT.WR);
        r.thread.join();
        _ = linux.close(r.client_fd);
        _ = linux.close(r.listen_fd);
        gpa.destroy(r);
    }
};

fn frameInto(buf: []u8, size: usize) void {
    std.mem.writeInt(u32, buf[0..4], @intCast(size), .big);
    @memset(buf[4..][0..size], 0x5a);
}

fn rawThroughput(t: Transport, size: usize) !void {
    const r = try Raw.create(t, false);
    defer r.destroy();
    // Batch whole frames into ~256 KiB writes: an upper bound for streaming.
    const per = @max(1, (256 << 10) / (size + 4));
    const batch = try gpa.alloc(u8, per * (size + 4));
    defer gpa.free(batch);
    for (0..per) |k| frameInto(batch[k * (size + 4) ..], size);

    resetPeakRss();
    while (r.sink.tid.load(.acquire) == 0) std.atomic.spinLoopHint();
    const server_tid = r.sink.tid.load(.acquire);
    const client_tid = linux.gettid();
    const t0 = now();
    const s_cpu0 = threadCpuNs(server_tid);
    const c_cpu0 = threadCpuNs(client_tid);
    var sent: u64 = 0;
    while (now() - t0 < duration_ns) {
        try r.writeAll(batch);
        sent += per;
    }
    while (r.sink.messages.load(.acquire) < sent) std.atomic.spinLoopHint();
    const elapsed = r.sink.last_ns.load(.acquire) - t0;
    reportThroughput(t, size, 1, sent, elapsed, threadCpuNs(server_tid) - s_cpu0, threadCpuNs(client_tid) - c_cpu0);
}

fn rawLatency(t: Transport, size: usize, rate: u64) !void {
    const r = try Raw.create(t, true);
    defer r.destroy();
    const frame = try gpa.alloc(u8, size + 4);
    defer gpa.free(frame);
    frameInto(frame, size);

    resetPeakRss();
    while (r.sink.tid.load(.acquire) == 0) std.atomic.spinLoopHint();
    const server_tid = r.sink.tid.load(.acquire);
    const t0 = now() + ns_per_ms;
    const s_cpu0 = threadCpuNs(server_tid);
    r.sink.record_from.store(t0 + warmup_ns, .release);
    const end = t0 + warmup_ns + duration_ns;
    var i: u64 = 0;
    var late: u64 = 0;
    while (true) : (i += 1) {
        const due = t0 + i * ns_per_s / rate;
        if (due >= end) break;
        var t_now = now();
        if (due > t_now + 200_000) {
            const ts: linux.timespec = .{ .sec = 0, .nsec = @intCast(due - t_now - 100_000) };
            _ = linux.nanosleep(&ts, null);
        }
        while (now() < due) std.atomic.spinLoopHint();
        t_now = now();
        if (due >= t0 + warmup_ns and t_now - due > ns_per_ms) late += 1;
        std.mem.writeInt(u64, frame[4..12], due, .little);
        try r.writeAll(frame);
    }
    while (r.sink.messages.load(.acquire) < i) std.atomic.spinLoopHint();
    reportLatency(t, size, 1, rate, &r.sink.hist, late, threadCpuNs(server_tid) - s_cpu0, now() - t0);
}

// ---------------------------------------------------------------------------
// Reporting

fn us(v: u64) f64 {
    return @as(f64, @floatFromInt(v)) / 1000;
}

fn ms(v: u64) f64 {
    return @as(f64, @floatFromInt(v)) / ns_per_ms;
}

fn pct(cpu: u64, elapsed: u64) f64 {
    return 100 * @as(f64, @floatFromInt(cpu)) / @as(f64, @floatFromInt(elapsed));
}

fn reportThroughput(t: Transport, size: usize, n: u32, sent: u64, elapsed: u64, s_cpu: u64, c_cpu: u64) void {
    const secs = @as(f64, @floatFromInt(elapsed)) / ns_per_s;
    const rate = @as(f64, @floatFromInt(sent)) / secs;
    print("| {t} | {d} | {d} | {d:.0} | {d:.1} | {d:.0} | {d:.0} | {d:.0} |\n", .{
        t,                   size,                                             n,
        rate,                rate * @as(f64, @floatFromInt(size)) / (1 << 20), pct(s_cpu, elapsed),
        pct(c_cpu, elapsed), peakRssMiB(),
    });
}

fn reportLatency(t: Transport, size: usize, n: u32, rate: u64, h: *const Histogram, late: u64, s_cpu: u64, elapsed: u64) void {
    print("| {t} | {d} | {d} | {d} | {d} | {d:.1} | {d:.1} | {d:.1} | {d:.1} | {d:.1} | {d} | {d:.0} | {d:.0} |\n", .{
        t,                     size,                  n,                      rate,                    h.total,
        us(h.percentile(0.5)), us(h.percentile(0.9)), us(h.percentile(0.99)), us(h.percentile(0.999)), us(h.max),
        late,                  pct(s_cpu, elapsed),   peakRssMiB(),
    });
}

// ---------------------------------------------------------------------------

fn selected(comptime fmt: []const u8, args: anytype) bool {
    var buf: [128]u8 = undefined;
    const name = std.fmt.bufPrint(&buf, fmt, args) catch return false;
    return if (filter) |f| std.mem.indexOf(u8, name, f) != null else true;
}

fn run(result: anyerror!void, comptime fmt: []const u8, args: anytype) void {
    result catch |err| print("| " ++ fmt ++ " | error: {t} |\n", args ++ .{err});
}

pub fn main(init: std.process.Init.Minimal) !void {
    var args = init.args.iterate();
    _ = args.next();
    var soak_s: ?u64 = null;
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--soak")) {
            soak_s = std.fmt.parseInt(u64, args.next() orelse return error.MissingSoakSeconds, 10) catch return error.BadSoakSeconds;
        } else if (std.mem.eql(u8, a, "--quick")) {
            duration_ns = ns_per_s;
            warmup_ns = ns_per_s / 2;
        } else filter = a;
    }
    if (builtin.mode != .fast) print("warning: {t} build; benchmark with -Doptimize=ReleaseFast\n", .{builtin.mode});

    // Two endpoints per connection in one process.
    var lim: linux.rlimit = undefined;
    _ = linux.getrlimit(.NOFILE, &lim);
    lim.cur = lim.max;
    _ = linux.setrlimit(.NOFILE, &lim);

    var rand: [8]u8 = undefined;
    _ = linux.getrandom(&rand, rand.len, 0);
    dir = try std.fmt.bufPrintSentinel(&dir_buf, "/tmp/iris-bench-{x}", .{std.mem.readInt(u64, &rand, .little)}, 0);
    if (linux.errno(linux.mkdirat(linux.AT.FDCWD, dir, 0o700)) != .SUCCESS) return error.MkdirFailed;
    defer {
        var p: [96]u8 = undefined;
        for ([_][]const u8{ "iris.sock", "iris.sock.lock", "raw.sock" }) |name| {
            const f = std.fmt.bufPrintSentinel(&p, "{s}/{s}", .{ dir, name }, 0) catch continue;
            _ = linux.unlinkat(linux.AT.FDCWD, f, 0);
        }
        _ = linux.unlinkat(linux.AT.FDCWD, dir, linux.AT.REMOVEDIR);
    }
    pki = try Pki.init();
    defer pki.server.release();
    defer pki.client.release();
    if (soak_s) |seconds| return soak(seconds);

    const all = [_]Transport{ .raw_unix, .raw_tcp, .unix, .tcp, .tls };
    const iris_transports = [_]Transport{ .unix, .tcp, .tls };
    const sizes = [_]usize{ 16, 64, 256, 1024, 8192, 65536, 1 << 20 };

    print("\n## Throughput (msg/s; CPU % of one core)\n\n| transport | size | conns | msg/s | MiB/s | receiver CPU % | sender CPU % | peak RSS MiB |\n|---|---|---|---|---|---|---|---|\n", .{});
    for (all) |t| for (sizes) |size| {
        if (!selected("throughput {t} {d} 1", .{ t, size })) continue;
        const r = if (t == .raw_unix or t == .raw_tcp) rawThroughput(t, size) else irisThroughput(t, size, 1);
        run(r, "{t} | {d} | 1", .{ t, size });
    };
    for (iris_transports) |t| for ([_]usize{ 64, 8192 }) |size| {
        if (!selected("throughput {t} {d} 100", .{ t, size })) continue;
        run(irisThroughput(t, size, 100), "{t} | {d} | 100", .{ t, size });
    };

    print("\n## Latency, open loop (µs, one way)\n\n| transport | size | conns | msg/s | samples | p50 | p90 | p99 | p99.9 | max | late sends | receiver CPU % | peak RSS MiB |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n", .{});
    for (all) |t| for ([_]usize{ 16, 1024 }) |size| for ([_]u64{ 10_000, 100_000 }) |rate| {
        if (!selected("latency {t} {d} 1 {d}", .{ t, size, rate })) continue;
        const r = if (t == .raw_unix or t == .raw_tcp) rawLatency(t, size, rate) else irisLatency(t, size, 1, rate);
        run(r, "{t} | {d} | 1 | {d}", .{ t, size, rate });
    };
    // Spread over many connections every message is a separate write, so the
    // aggregate rates are lower than on one connection.
    for (iris_transports) |t| for ([_]u32{ 100, 1000, 10_000 }) |n| for ([_]u64{ 10_000, 50_000 }) |rate| {
        if (!selected("latency {t} 256 {d} {d}", .{ t, n, rate })) continue;
        run(irisLatency(t, 256, n, rate), "{t} | 256 | {d} | {d}", .{ t, n, rate });
    };

    print("\n## Connection setup (connect to opened, then abort)\n\n| transport | connections | in flight | conn/s | p50 ms | p99 ms | max ms | failed | peak RSS MiB |\n|---|---|---|---|---|---|---|---|---|\n", .{});
    for (iris_transports) |t| {
        if (!selected("connect {t}", .{t})) continue;
        run(irisConnect(t, if (t == .tls) 2000 else 5000, 64), "{t} | - | 64", .{t});
    }
}

// ---------------------------------------------------------------------------
// Soak: steady mixed traffic with connection churn over Unix and TLS,
// checking that memory and descriptors stay flat and nothing is lost.

fn statusKiB(field: []const u8) u64 {
    var buf: [4096]u8 = undefined;
    const fd = linux.open("/proc/self/status", .{ .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return 0;
    defer _ = linux.close(@intCast(fd));
    const n = linux.read(@intCast(fd), &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return 0;
    const at = std.mem.indexOf(u8, buf[0..n], field) orelse return 0;
    var it = std.mem.tokenizeAny(u8, buf[at + field.len .. n], " \t\n");
    return std.fmt.parseInt(u64, it.next() orelse return 0, 10) catch 0;
}

fn openFds() usize {
    const fd = linux.open("/proc/self/fd", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return 0;
    defer _ = linux.close(@intCast(fd));
    var buf: [8192]u8 align(8) = undefined;
    var count: usize = 0;
    while (true) {
        const n = linux.getdents64(@intCast(fd), &buf, buf.len);
        if (linux.errno(n) != .SUCCESS or n == 0) break;
        var off: usize = 0;
        while (off < n) {
            const reclen = std.mem.readInt(u16, buf[off + 16 ..][0..2], .little);
            if (buf[off + 19] != '.') count += 1;
            off += reclen;
        }
    }
    return count - 1; // the directory itself
}

const Soak = struct {
    env: *Env,
    sent: u64 = 0,
    refused: u64 = 0,
    churned: u64 = 0,
    accepted: u64 = 0,
    closed: u64 = 0,
    failures: u64 = 0,

    fn onEvents(s: *Soak) void {
        while (s.env.client.next()) |ev| switch (ev) {
            .closed => |c| {
                s.closed += 1;
                const d = c.delivery;
                s.accepted += d.accepted;
                // Graceful closes by this side: everything accepted was
                // consumed by the peer application.
                if (c.reason != .local or d.acknowledged != d.accepted or d.transmitted != d.accepted) {
                    s.failures += 1;
                    print("unexpected close: {t} accepted {d} transmitted {d} acknowledged {d}\n", .{ c.reason, d.accepted, d.transmitted, d.acknowledged });
                }
            },
            else => {},
        };
    }
};

fn soak(seconds: u64) !void {
    const n = 100;
    const rate = 5000; // messages per second per transport
    const sizes = [_]usize{ 16, 200, 1500, 16384 };
    const msg = try gpa.alloc(u8, sizes[sizes.len - 1]);
    defer gpa.free(msg);
    @memset(msg, 0x5a);

    const plain = try Env.create(.unix, false);
    defer plain.destroy();
    const secure = try Env.create(.tls, false);
    defer secure.destroy();
    var sides: [2]Soak = .{ .{ .env = plain }, .{ .env = secure } };
    for (sides) |s| try s.env.connect(n);

    var rss: std.ArrayList(u64) = .empty;
    defer rss.deinit(gpa);
    var fds: std.ArrayList(usize) = .empty;
    defer fds.deinit(gpa);
    print("| t s | RSS MiB | fds | client buffers KiB | messages received |\n|---|---|---|---|---|\n", .{});
    const t0 = now();
    const end = t0 + seconds * ns_per_s;
    var next_sample = t0;
    var next_churn = t0;
    while (true) {
        const t = now();
        if (t >= next_sample) {
            next_sample += 10 * ns_per_s;
            var buffers: u64 = 0;
            var received: u64 = 0;
            for (sides) |s| {
                const st = s.env.client.getStats();
                buffers += st.buffer_bytes + st.send_queue_bytes;
                received += s.env.sink.messages.load(.acquire);
            }
            try rss.append(gpa, statusKiB("VmRSS:"));
            try fds.append(gpa, openFds());
            print("| {d} | {d:.1} | {d} | {d} | {d} |\n", .{ (t - t0) / ns_per_s, @as(f64, @floatFromInt(rss.getLast())) / 1024, fds.getLast(), buffers / 1024, received });
        }
        if (t >= end) break;
        for (&sides) |*s| {
            const due = (t - t0) * rate / ns_per_s;
            while (s.sent < due) : (s.sent += 1) {
                const c = s.env.conns.items[s.sent % n];
                _ = s.env.client.send(c, msg[0..sizes[s.sent % sizes.len]]) catch |err| switch (err) {
                    error.WouldBlock, error.NotOpen => {
                        s.refused += 1;
                        continue;
                    },
                    else => return err,
                };
            }
            // Replace one connection every 100 ms.
            if (t >= next_churn) {
                const i = s.churned % n;
                s.env.client.close(s.env.conns.items[i], .graceful);
                s.env.conns.items[i] = try s.env.client.connect(.{ .endpoint = s.env.endpoint, .security = s.env.security, .conn = conn_options, .user = i });
                s.churned += 1;
            }
        }
        if (t >= next_churn) next_churn += 100 * ns_per_ms;
        sides[0].env.client.poll(1);
        sides[0].onEvents();
        sides[1].env.client.poll(0);
        sides[1].onEvents();
    }

    // Close everything gracefully; every accepted message must arrive.
    var expected: u64 = 0;
    for (&sides) |*s| {
        for (s.env.conns.items) |c| s.env.client.close(c, .graceful);
        expected += s.churned + n;
    }
    const deadline = now() + 30 * ns_per_s;
    while (sides[0].closed + sides[1].closed < expected and now() < deadline) {
        for (&sides) |*s| {
            s.env.client.poll(1);
            s.onEvents();
        }
    }
    var failed = false;
    for (sides, [_][]const u8{ "unix", "tls" }) |s, name| {
        const got = s.env.sink.messages.load(.acquire);
        const unexpected = s.env.unexpected_closes.load(.acquire);
        print("{s}: sent {d} (refused {d}), accepted {d}, received {d}, connections replaced {d}, client-side failures {d}, server-side unexpected closes {d}\n", .{ name, s.sent - s.refused, s.refused, s.accepted, got, s.churned, s.failures, unexpected });
        if (got != s.accepted or s.failures != 0 or unexpected != 0) failed = true;
    }
    if (sides[0].closed + sides[1].closed != expected) {
        print("only {d} of {d} connections closed\n", .{ sides[0].closed + sides[1].closed, expected });
        failed = true;
    }
    // Flat resources: the last third of the samples against the first.
    const third = rss.items.len / 3;
    if (third > 0) {
        var first: u64 = 0;
        var last: u64 = 0;
        var first_fds: usize = 0;
        var last_fds: usize = 0;
        for (rss.items[0..third], fds.items[0..third]) |r, f| {
            first += r;
            first_fds = @max(first_fds, f);
        }
        for (rss.items[rss.items.len - third ..], fds.items[fds.items.len - third ..]) |r, f| {
            last += r;
            last_fds = @max(last_fds, f);
        }
        first /= third;
        last /= third;
        print("RSS first third {d} KiB, last third {d} KiB; descriptors {d} -> {d}\n", .{ first, last, first_fds, last_fds });
        if (last > first + first / 10 + 4096 or last_fds > first_fds + 8) failed = true;
    }
    print("soak {s}\n", .{if (failed) "FAILED" else "passed"});
    if (failed) return error.SoakFailed;
}
