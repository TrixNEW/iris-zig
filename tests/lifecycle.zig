//! Connection lifecycle, backpressure, limits and resource cleanup between
//! two Iris endpoints.

const std = @import("std");
const linux = std.os.linux;
const iris = @import("iris");
const util = @import("util.zig");
const gpa = util.gpa;
const devcert = iris.tls.devcert;

/// A client and server endpoint on one loop. The server side records
/// messages; the client side records everything.
const Pair = struct {
    loop: *iris.Loop,
    dir: util.TmpDir,
    path_buf: [128]u8 = undefined,
    listener: iris.Listener = undefined,
    client: iris.Conn = undefined,
    server: ?iris.Conn = null,
    client_open: bool = false,
    server_rec: util.Recorder = .{},
    client_rec: util.Recorder = .{},
    tls_server: ?*iris.tls.Context = null,
    tls_client: ?*iris.tls.Context = null,
    pki: ?*devcert.Authority = null,
    leafs: [2]?devcert.Pem = .{ null, null },

    const Kind = enum { unix, tls, tcp6 };

    fn init(kind: Kind, options: iris.Options, conn: iris.ConnOptions) !*Pair {
        const p = try gpa.create(Pair);
        errdefer gpa.destroy(p);
        p.* = .{ .loop = try iris.Loop.init(gpa, options), .dir = try util.TmpDir.init() };
        switch (kind) {
            .unix => {
                const path = p.dir.join(&p.path_buf, "pair.sock");
                p.listener = try p.loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} }, .conn = conn });
                p.client = try p.loop.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} }, .conn = conn });
            },
            .tls => {
                const ca = try devcert.Authority.init(gpa, "pair ca");
                p.pki = ca;
                p.leafs[0] = try ca.issue(gpa, .{ .dns = &.{"server"} });
                p.leafs[1] = try ca.issue(gpa, .{ .dns = &.{"client"} });
                p.tls_server = try iris.tls.Context.create(gpa, .{
                    .role = .server,
                    .ca_pem = ca.pem.cert,
                    .cert_pem = p.leafs[0].?.cert,
                    .key_pem = p.leafs[0].?.key,
                    .authorization = .{ .names = &.{"client"} },
                    .rekey_blocks = rekey_blocks,
                });
                p.tls_client = try iris.tls.Context.create(gpa, .{
                    .role = .client,
                    .ca_pem = ca.pem.cert,
                    .cert_pem = p.leafs[1].?.cert,
                    .key_pem = p.leafs[1].?.key,
                    .server_name = "server",
                    .authorization = .{ .names = &.{"server"} },
                });
                p.listener = try p.loop.listen(.{
                    .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("127.0.0.1", 0) },
                    .security = .{ .tls = p.tls_server.? },
                    .conn = conn,
                });
                p.client = try p.loop.connect(.{
                    .endpoint = .{ .tcp = p.loop.listenerAddress(p.listener).? },
                    .security = .{ .tls = p.tls_client.? },
                    .conn = conn,
                });
            },
            .tcp6 => {
                p.listener = try p.loop.listen(.{
                    .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("::1", 0) },
                    .security = .insecure_plaintext,
                    .conn = conn,
                });
                p.client = try p.loop.connect(.{
                    .endpoint = .{ .tcp = p.loop.listenerAddress(p.listener).? },
                    .security = .insecure_plaintext,
                    .conn = conn,
                });
            },
        }
        try p.run(isOpen, 5000);
        return p;
    }

    var rekey_blocks: u64 = 1 << 34;

    fn deinit(p: *Pair) void {
        p.loop.deinit();
        if (p.tls_server) |c| c.release();
        if (p.tls_client) |c| c.release();
        for (p.leafs) |l| if (l) |pem| pem.deinit(gpa);
        if (p.pki) |ca| ca.deinit(gpa);
        p.server_rec.deinit();
        p.client_rec.deinit();
        p.dir.deinit();
        gpa.destroy(p);
    }

    fn handle(p: *Pair, _: *iris.Loop, ev: iris.Event) !void {
        const conn = switch (ev) {
            inline else => |e| e.conn,
        };
        if (ev == .opened and ev.opened.listener != null) p.server = conn;
        if (ev == .opened and conn == p.client) p.client_open = true;
        if (conn == p.client) try p.client_rec.record(ev) else try p.server_rec.record(ev);
    }

    fn run(p: *Pair, comptime done: fn (*Pair) bool, timeout_ms: i64) !void {
        try util.runUntil(p.loop, p, handle, done, timeout_ms);
    }

    fn isOpen(p: *Pair) bool {
        return (p.client_open and p.server != null) or p.client_rec.closed.items.len > 0;
    }

    fn bothClosed(p: *Pair) bool {
        return p.client_rec.closed.items.len > 0 and p.server_rec.closed.items.len > 0;
    }
};

fn message(buf: []u8, i: u64) []u8 {
    std.mem.writeInt(u64, buf[0..8], i, .big);
    for (buf[8..], 0..) |*b, j| b.* = @truncate(i +% j);
    return buf;
}

fn sendRetry(p: *Pair, data: []const u8) !void {
    while (true) {
        _ = p.loop.send(p.client, data) catch |err| switch (err) {
            error.WouldBlock => {
                p.loop.poll(1);
                while (p.loop.next()) |ev| try p.handle(p.loop, ev);
                continue;
            },
            else => return err,
        };
        return;
    }
}

fn stallAndResume(kind: Pair.Kind) !void {
    const p = try Pair.init(kind, .{}, .{ .send_high_watermark = 64 << 10, .send_low_watermark = 16 << 10 });
    defer p.deinit();
    try std.testing.expect(p.client_open);
    const loop = p.loop;
    loop.setPaused(p.server.?, true);

    // Fill until the sender is refused: kernel buffers plus the queue.
    var buf: [1000]u8 = undefined;
    var sent: u64 = 0;
    var refusals: usize = 0;
    while (refusals < 50) {
        if (loop.send(p.client, message(&buf, sent + 1))) |_| sent += 1 else |err| switch (err) {
            error.WouldBlock => {
                refusals += 1;
                // Refused only at the watermark.
                try std.testing.expect(loop.queued(p.client).? >= 64 << 10);
                loop.poll(1);
                while (loop.next()) |ev| try p.handle(loop, ev);
            },
            else => return err,
        }
    }
    try std.testing.expectEqual(@as(usize, 0), p.server_rec.messages.items.len);

    loop.setPaused(p.server.?, false);
    const Done = struct {
        var want: u64 = 0;
        fn done(x: *Pair) bool {
            return x.server_rec.messages.items.len == want and x.client_rec.writable > 0;
        }
    };
    Done.want = sent;
    try p.run(Done.done, 10_000);
    for (p.server_rec.messages.items, 1..) |m, i| {
        try std.testing.expectEqual(@as(u64, i), m.seq);
        try std.testing.expectEqualSlices(u8, message(&buf, i), m.data);
    }
    // The writable event means sends are accepted again.
    _ = try loop.send(p.client, message(&buf, sent + 1));
}

test "stalled receiver applies backpressure and resumes without loss (unix)" {
    try stallAndResume(.unix);
}

test "stalled receiver applies backpressure and resumes without loss (TLS)" {
    try stallAndResume(.tls);
}

test "plaintext TCP over IPv6 loopback" {
    const p = Pair.init(.tcp6, .{}, .{}) catch |err| switch (err) {
        error.AddressUnavailable => return error.SkipZigTest,
        else => return err,
    };
    defer p.deinit();
    try std.testing.expect(p.client_open);
    _ = try p.loop.send(p.client, "v6");
    const Done = struct {
        fn done(x: *Pair) bool {
            return x.server_rec.messages.items.len == 1;
        }
    };
    try p.run(Done.done, 2000);
    try std.testing.expect(p.loop.peer(p.server.?).? == .plaintext);
}

test "graceful close delivers everything queued and reports acknowledgement" {
    for ([_]Pair.Kind{ .unix, .tls }) |kind| {
        const p = try Pair.init(kind, .{}, .{ .send_high_watermark = 1 << 20 });
        defer p.deinit();
        var buf: [300]u8 = undefined;
        for (1..1001) |i| _ = try p.loop.send(p.client, message(&buf, i));
        p.loop.close(p.client, .graceful);
        try std.testing.expectError(error.Closed, p.loop.send(p.client, "late"));
        try p.run(Pair.bothClosed, 10_000);
        try std.testing.expectEqual(@as(usize, 1000), p.server_rec.messages.items.len);
        const c = p.client_rec.closed.items[0];
        try std.testing.expectEqual(iris.CloseReason.local, c.reason);
        try std.testing.expectEqual(iris.Delivery{ .accepted = 1000, .transmitted = 1000, .acknowledged = 1000, .received = 0 }, c.delivery);
        try std.testing.expectEqual(iris.CloseReason.peer, p.server_rec.closed.items[0].reason);
        try std.testing.expectEqual(@as(u32, 0), p.loop.connectionCount());
    }
}

test "abort reports ambiguous delivery and the peer sees the stream end" {
    const p = try Pair.init(.unix, .{}, .{ .send_high_watermark = 1 << 20 });
    defer p.deinit();
    p.loop.setPaused(p.server.?, true);
    var buf: [4000]u8 = undefined;
    var sent: u64 = 0;
    while (sent < 200) : (sent += 1) _ = try p.loop.send(p.client, message(&buf, sent + 1));
    p.loop.flush();
    p.loop.close(p.client, .abort);
    p.loop.setPaused(p.server.?, false);
    try p.run(Pair.bothClosed, 5000);
    const c = p.client_rec.closed.items[0];
    try std.testing.expectEqual(iris.CloseReason.aborted, c.reason);
    try std.testing.expectEqual(@as(u64, 200), c.delivery.accepted);
    try std.testing.expect(c.delivery.transmitted < 200);
    try std.testing.expect(c.delivery.acknowledged <= c.delivery.transmitted);
    // Everything the server got was transmitted, in order, without gaps.
    const s = p.server_rec.closed.items[0];
    try std.testing.expect(s.reason == .peer_eof or s.reason == .reset);
    try std.testing.expect(p.server_rec.messages.items.len <= c.delivery.transmitted);
    for (p.server_rec.messages.items, 1..) |m, i| try std.testing.expectEqualSlices(u8, message(&buf, i), m.data);
}

test "handles go stale after close and are never reused" {
    const p = try Pair.init(.unix, .{}, .{});
    defer p.deinit();
    const old = p.client;
    p.loop.close(old, .abort);
    try std.testing.expectError(error.Closed, p.loop.send(old, "x"));
    try p.run(Pair.bothClosed, 5000);
    p.loop.poll(0);
    try std.testing.expectError(error.InvalidHandle, p.loop.send(old, "x"));
    try std.testing.expectEqual(@as(?iris.Delivery, null), p.loop.delivery(old));
    p.client = try p.loop.connect(.{ .endpoint = .{ .unix = p.dir.join(&p.path_buf, "pair.sock") }, .security = .{ .unix = .{} } });
    try std.testing.expect(p.client != old);
    try std.testing.expectError(error.InvalidHandle, p.loop.send(old, "x"));
}

test "oversized sends are refused, not truncated" {
    const p = try Pair.init(.unix, .{}, .{ .max_message = 1000 });
    defer p.deinit();
    var buf: [1001]u8 = undefined;
    try std.testing.expectError(error.MessageTooLarge, p.loop.send(p.client, &buf));
    _ = try p.loop.send(p.client, buf[0..1000]);
}

test "large messages with a tight receive memory budget" {
    const p = try Pair.init(.unix, .{ .max_receive_buffer_bytes = 3 << 20 }, .{ .max_message = 1 << 20, .send_high_watermark = 4 << 20 });
    defer p.deinit();
    // The server echoes, so both directions carry 1 MiB messages.
    const big = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(big);
    for (0..8) |i| try sendRetry(p, message(big, i + 1));
    const Done = struct {
        fn done(x: *Pair) bool {
            return x.server_rec.messages.items.len == 8;
        }
    };
    try p.run(Done.done, 10_000);
    for (p.server_rec.messages.items, 1..) |m, i| try std.testing.expectEqualSlices(u8, message(big, i), m.data);
    try std.testing.expect(p.loop.getStats().buffer_bytes < 4 << 20);
}

test "TLS connections close for rekeying before the AES-GCM limit" {
    Pair.rekey_blocks = 2000;
    defer Pair.rekey_blocks = 1 << 34;
    const p = try Pair.init(.tls, .{}, .{});
    defer p.deinit();
    var buf: [1024]u8 = undefined;
    for (1..100) |i| _ = p.loop.send(p.client, message(&buf, i)) catch break;
    try p.run(Pair.bothClosed, 5000);
    try std.testing.expectEqual(@as(u16, @backingInt(iris.frame.CloseCode.rekey)), p.client_rec.closed.items[0].code);
    try std.testing.expectEqual(iris.CloseReason.peer, p.client_rec.closed.items[0].reason);
}

test "two endpoints stay up on heartbeats alone" {
    const p = try Pair.init(.unix, .{ .sweep_interval_ms = 10 }, .{ .heartbeat_ms = 20, .idle_timeout_ms = 100 });
    defer p.deinit();
    const deadline = util.now() + 400 * std.time.ns_per_ms;
    while (util.now() < deadline) {
        p.loop.poll(5);
        while (p.loop.next()) |ev| try p.handle(p.loop, ev);
    }
    try std.testing.expectEqual(@as(usize, 0), p.client_rec.closed.items.len);
    try std.testing.expectEqual(@as(u32, 2), p.loop.connectionCount());
}

test "listener pauses at the connection limit and resumes" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    const path = dir.join(&buf, "limit.sock");
    const server = try iris.Loop.init(gpa, .{ .max_connections = 2 });
    defer server.deinit();
    const client = try iris.Loop.init(gpa, .{});
    defer client.deinit();
    _ = try server.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });

    var opened: [3]bool = @splat(false);
    var conns: [3]iris.Conn = undefined;
    var server_conns: std.ArrayList(iris.Conn) = .empty;
    defer server_conns.deinit(gpa);
    for (&conns) |*c| c.* = try client.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    const step = struct {
        fn run(s: *iris.Loop, cl: *iris.Loop, o: *[3]bool, cs: *[3]iris.Conn, sc: *std.ArrayList(iris.Conn)) !void {
            s.poll(1);
            while (s.next()) |ev| if (ev == .opened) try sc.append(gpa, ev.opened.conn);
            cl.poll(1);
            while (cl.next()) |ev| if (ev == .opened) {
                for (cs, 0..) |c, i| if (c == ev.opened.conn) {
                    o[i] = true;
                };
            };
        }
    }.run;
    for (0..100) |_| try step(server, client, &opened, &conns, &server_conns);
    try std.testing.expectEqual(@as(usize, 2), server_conns.items.len);
    try std.testing.expect(opened[0] and opened[1] and !opened[2]);

    server.close(server_conns.items[0], .abort);
    for (0..100) |_| try step(server, client, &opened, &conns, &server_conns);
    try std.testing.expect(opened[2]);
    try std.testing.expectEqual(@as(usize, 3), server_conns.items.len);
}

/// A blocking TCP connection from `src` (IPv4) or from ::1 when null.
fn connectFrom(src: ?[4]u8, port: u16) !linux.fd_t {
    const family: u32 = if (src == null) linux.AF.INET6 else linux.AF.INET;
    const fd: linux.fd_t = @intCast(linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    errdefer _ = linux.close(fd);
    const be_port = std.mem.nativeToBig(u16, port);
    if (src) |bytes| {
        const from: linux.sockaddr.in = .{ .port = 0, .addr = @bitCast(bytes) };
        if (linux.errno(linux.bind(fd, @ptrCast(&from), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.BindFailed;
        const to: linux.sockaddr.in = .{ .port = be_port, .addr = @bitCast([4]u8{ 127, 0, 0, 1 }) };
        if (linux.errno(linux.connect(fd, @ptrCast(&to), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    } else {
        var loopback: [16]u8 = @splat(0);
        loopback[15] = 1;
        const to: linux.sockaddr.in6 = .{ .port = be_port, .flowinfo = 0, .addr = loopback, .scope_id = 0 };
        if (linux.errno(linux.connect(fd, @ptrCast(&to), @sizeOf(linux.sockaddr.in6))) != .SUCCESS) return error.ConnectFailed;
    }
    return fd;
}

test "handshakes are limited per source, with IPv4-mapped peers counted as IPv4" {
    const server = try iris.Loop.init(gpa, .{ .max_handshakes_per_source = 3 });
    defer server.deinit();
    const l = try server.listen(.{
        .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("::", 0) },
        .security = .insecure_plaintext,
        .ipv6_only = false,
    });
    const port = server.listenerAddress(l).?.getPort();

    // Silent peers stay in the preface exchange: four from one address,
    // then one each from two others.
    var fds: [6]linux.fd_t = undefined;
    for (fds[0..4]) |*fd| fd.* = try connectFrom(.{ 127, 0, 0, 2 }, port);
    fds[4] = try connectFrom(.{ 127, 0, 0, 3 }, port);
    fds[5] = try connectFrom(null, port);
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (server.getStats().accepted < 6 and util.now() < deadline) {
        server.poll(5);
        while (server.next()) |_| {}
    }
    const s = server.getStats();
    try std.testing.expectEqual(@as(u64, 6), s.accepted);
    try std.testing.expectEqual(@as(u64, 1), s.source_limited);
    try std.testing.expectEqual(@as(u64, 5), s.handshaking);

    // A closed slot is available to that source again.
    _ = linux.close(fds[0]);
    const deadline2 = util.now() + 3 * std.time.ns_per_s;
    while (server.getStats().handshaking > 4 and util.now() < deadline2) {
        server.poll(5);
        while (server.next()) |_| {}
    }
    fds[0] = try connectFrom(.{ 127, 0, 0, 2 }, port);
    while (server.getStats().accepted < 7 and util.now() < deadline2) {
        server.poll(5);
        while (server.next()) |_| {}
    }
    try std.testing.expectEqual(@as(u64, 1), server.getStats().source_limited);
}

test "loop options are validated" {
    for ([_]iris.Options{
        .{ .max_events_per_poll = 0 },
        .{ .handshakes_per_poll = 0 },
        .{ .sweep_interval_ms = 0 },
        .{ .max_handshakes_per_source = 0 },
        .{ .max_receive_buffer_bytes = 1024 },
    }) |o| try std.testing.expectError(error.InvalidOptions, iris.Loop.init(gpa, o));
    const loop = try iris.Loop.init(gpa, .{ .max_receive_buffer_bytes = 64 << 10 });
    defer loop.deinit();
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    try std.testing.expectError(error.InvalidOptions, loop.listen(.{
        .endpoint = .{ .unix = dir.join(&buf, "v.sock") },
        .security = .{ .unix = .{} },
        .conn = .{ .max_message = 64 << 10 },
    }));
}

fn fdCount() !usize {
    const fd = linux.openat(linux.AT.FDCWD, "/proc/self/fd", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd) != .SUCCESS) return error.NoProc;
    defer _ = linux.close(@intCast(fd));
    var n: usize = 0;
    var buf: [8192]u8 align(8) = undefined;
    while (true) {
        const len = linux.getdents64(@intCast(fd), &buf, buf.len);
        if (linux.errno(len) != .SUCCESS or len == 0) break;
        var off: usize = 0;
        while (off < len) {
            const ent: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
            n += 1;
            off += ent.reclen;
        }
    }
    return n;
}

test "connection churn returns descriptors and memory to baseline" {
    const baseline = try fdCount();
    {
        var dir = try util.TmpDir.init();
        defer dir.deinit();
        var buf: [128]u8 = undefined;
        const path = dir.join(&buf, "churn.sock");
        const loop = try iris.Loop.init(gpa, .{});
        defer loop.deinit();
        _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
        const with_listener = try fdCount();

        var closed: usize = 0;
        for (0..10) |_| {
            var conns: [100]iris.Conn = undefined;
            for (&conns) |*c| c.* = try loop.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
            var opened: usize = 0;
            var closes: usize = 0;
            const deadline = util.now() + 5 * std.time.ns_per_s;
            while (closes < 200) {
                if (util.now() > deadline) return error.Timeout;
                loop.poll(1);
                while (loop.next()) |ev| switch (ev) {
                    .opened => |o| {
                        opened += 1;
                        if (o.listener == null) {
                            _ = try loop.send(o.conn, "bye");
                            loop.close(o.conn, .graceful);
                        }
                    },
                    .closed => closes += 1,
                    else => {},
                };
            }
            closed += closes;
            try std.testing.expectEqual(@as(usize, 200), opened);
        }
        loop.poll(0);
        try std.testing.expectEqual(@as(u32, 0), loop.connectionCount());
        try std.testing.expectEqual(@as(u64, 0), loop.getStats().send_queue_bytes);
        try std.testing.expectEqual(with_listener, try fdCount());
        try std.testing.expectEqual(@as(usize, 2000), closed);
    }
    try std.testing.expectEqual(baseline, try fdCount());
}

test "socket path safety" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    var buf2: [128]u8 = undefined;
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    const sec: iris.Security = .{ .unix = .{} };

    try std.testing.expectError(error.InvalidPath, loop.listen(.{ .endpoint = .{ .unix = "relative.sock" }, .security = sec }));
    try std.testing.expectError(error.InvalidOptions, loop.listen(.{ .endpoint = .{ .unix = dir.join(&buf, "x.sock") }, .security = .insecure_plaintext }));

    // A symlinked directory is refused.
    const real = dir.join(&buf, "real");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdirat(linux.AT.FDCWD, real, 0o700)));
    const link = dir.join(&buf2, "link");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.symlinkat(real, linux.AT.FDCWD, link)));
    try std.testing.expectError(error.UnsafePath, loop.listen(.{ .endpoint = .{ .unix = dir.join(&buf, "link/s.sock") }, .security = sec }));
    _ = linux.unlinkat(linux.AT.FDCWD, link, 0);

    // A group-writable directory is refused unless allowed, and even then
    // without the sticky bit.
    var shared_buf: [128]u8 = undefined;
    const shared = dir.join(&shared_buf, "shared");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mkdirat(linux.AT.FDCWD, shared, 0o700)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fchmodat(linux.AT.FDCWD, shared, 0o770)));
    const shared_sock = dir.join(&buf, "shared/s.sock");
    try std.testing.expectError(error.UnsafePath, loop.listen(.{ .endpoint = .{ .unix = shared_sock }, .security = sec }));
    try std.testing.expectError(error.UnsafePath, loop.listen(.{ .endpoint = .{ .unix = shared_sock }, .security = sec, .unix = .{ .allow_shared_directory = true } }));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fchmodat(linux.AT.FDCWD, shared, 0o1770)));
    const sl = try loop.listen(.{ .endpoint = .{ .unix = shared_sock }, .security = sec, .unix = .{ .allow_shared_directory = true, .mode = 0o660 } });
    loop.closeListener(sl);
    _ = linux.unlinkat(linux.AT.FDCWD, dir.join(&buf, "shared/s.sock.lock"), 0);
    _ = linux.unlinkat(linux.AT.FDCWD, shared, linux.AT.REMOVEDIR);
    _ = linux.unlinkat(linux.AT.FDCWD, dir.join(&buf, "real"), linux.AT.REMOVEDIR);

    // A lock file that is not a regular file is refused.
    const fifo_lock = dir.join(&buf2, "fifo.sock.lock");
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.mknodat(linux.AT.FDCWD, fifo_lock, linux.S.IFIFO | 0o600, 0)));
    try std.testing.expectError(error.UnsafePath, loop.listen(.{ .endpoint = .{ .unix = dir.join(&buf, "fifo.sock") }, .security = sec }));

    // A regular file at the name is never removed.
    const file_path = dir.join(&buf, "file.sock");
    const ffd = linux.openat(linux.AT.FDCWD, file_path, .{ .CREAT = true, .ACCMODE = .WRONLY, .CLOEXEC = true }, 0o600);
    _ = linux.close(@intCast(ffd));
    try std.testing.expectError(error.UnsafePath, loop.listen(.{ .endpoint = .{ .unix = file_path }, .security = sec }));

    // A second live listener on the same path is refused; a stale socket
    // left by a dead listener is replaced.
    const path = dir.join(&buf, "live.sock");
    const first = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = sec });
    try std.testing.expectError(error.AddressInUse, loop.listen(.{ .endpoint = .{ .unix = path }, .security = sec }));
    var st: linux.Statx = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .MODE = true }, &st)));
    try std.testing.expectEqual(@as(u16, 0o600), st.mode & 0o777);
    loop.closeListener(first);
    try std.testing.expectEqual(linux.E.NOENT, linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .MODE = true }, &st)));

    const stale: linux.fd_t = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0));
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..path.len], path);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(stale, @ptrCast(&addr), @sizeOf(linux.sockaddr.un))));
    _ = linux.close(stale);
    const again = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = sec });
    _ = try loop.connect(.{ .endpoint = .{ .unix = path }, .security = sec });
    loop.closeListener(again);
}

const Worker = struct {
    loop: *iris.Loop,
    served: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),

    fn run(w: *Worker) void {
        while (!w.stop.load(.acquire)) {
            w.loop.poll(-1);
            while (w.loop.next()) |ev| switch (ev) {
                .message => |m| {
                    _ = w.loop.send(m.conn, m.data) catch {};
                    _ = w.served.fetchAdd(1, .monotonic);
                },
                else => {},
            };
        }
    }
};

test "loops on several threads share one listener and wake on request" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    const path = dir.join(&buf, "mt.sock");
    const sec: iris.Security = .{ .unix = .{} };

    var workers: [3]Worker = undefined;
    const first = try iris.Loop.init(gpa, .{});
    const l = try first.listen(.{ .endpoint = .{ .unix = path }, .security = sec });
    workers[0] = .{ .loop = first };
    for (workers[1..]) |*w| {
        w.* = .{ .loop = try iris.Loop.init(gpa, .{}) };
        _ = try w.loop.listen(.{ .endpoint = .{ .inherit = first.listenerFd(l).? }, .security = sec });
    }
    var threads: [3]std.Thread = undefined;
    for (&threads, &workers) |*t, *w| t.* = try std.Thread.spawn(.{}, Worker.run, .{w});

    const client = try iris.Loop.init(gpa, .{});
    defer client.deinit();
    const n = 60;
    for (0..n) |_| _ = try client.connect(.{ .endpoint = .{ .unix = path }, .security = sec });
    var echoed: usize = 0;
    const deadline = util.now() + 10 * std.time.ns_per_s;
    while (echoed < n) {
        if (util.now() > deadline) return error.Timeout;
        client.poll(5);
        while (client.next()) |ev| switch (ev) {
            .opened => |o| _ = try client.send(o.conn, "ping"),
            .message => echoed += 1,
            else => {},
        };
    }
    var total: u32 = 0;
    var busy: usize = 0;
    for (&workers) |*w| {
        const s = w.served.load(.monotonic);
        total += s;
        if (s > 0) busy += 1;
    }
    try std.testing.expectEqual(@as(u32, n), total);

    // Workers block in poll(-1); wake must get each one out.
    for (&workers) |*w| {
        w.stop.store(true, .release);
        w.loop.wake();
    }
    for (threads) |t| t.join();
    for (&workers) |*w| w.loop.deinit();
}
