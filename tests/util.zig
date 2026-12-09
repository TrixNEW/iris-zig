const std = @import("std");
const linux = std.os.linux;
const iris = @import("iris");

pub const gpa = std.testing.allocator;

/// A private directory under /tmp, removed (with its contents) by deinit.
pub const TmpDir = struct {
    path: [64]u8 = undefined,
    len: usize = 0,

    pub fn init() !TmpDir {
        var d: TmpDir = .{};
        var rand: [8]u8 = undefined;
        _ = linux.getrandom(&rand, rand.len, 0);
        const p = try std.fmt.bufPrintSentinel(&d.path, "/tmp/iris-test-{x}", .{std.mem.readInt(u64, &rand, .little)}, 0);
        if (linux.errno(linux.mkdirat(linux.AT.FDCWD, p, 0o700)) != .SUCCESS) return error.MkdirFailed;
        d.len = p.len;
        return d;
    }

    pub fn dir(d: *const TmpDir) []const u8 {
        return d.path[0..d.len];
    }

    /// `name` inside the directory, NUL-terminated in `buf`.
    pub fn join(d: *const TmpDir, buf: []u8, name: []const u8) [:0]const u8 {
        return std.fmt.bufPrintSentinel(buf, "{s}/{s}", .{ d.dir(), name }, 0) catch unreachable;
    }

    pub fn deinit(d: *TmpDir) void {
        const fd = linux.openat(linux.AT.FDCWD, @ptrCast(&d.path), .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(fd) == .SUCCESS) {
            var buf: [4096]u8 align(8) = undefined;
            while (true) {
                const n = linux.getdents64(@intCast(fd), &buf, buf.len);
                if (linux.errno(n) != .SUCCESS or n == 0) break;
                var off: usize = 0;
                while (off < n) {
                    const ent: *align(1) linux.dirent64 = @ptrCast(&buf[off]);
                    const name = std.mem.sliceTo(@as([*:0]u8, @ptrCast(&buf[off + @offsetOf(linux.dirent64, "name")])), 0);
                    if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, ".."))
                        _ = linux.unlinkat(@intCast(fd), name.ptr, 0);
                    off += ent.reclen;
                }
            }
            _ = linux.close(@intCast(fd));
        }
        _ = linux.unlinkat(linux.AT.FDCWD, @ptrCast(&d.path), linux.AT.REMOVEDIR);
    }
};

/// Collected events from one loop, with message payloads copied.
pub const Recorder = struct {
    opened: std.ArrayList(iris.Conn) = .empty,
    closed: std.ArrayList(Closed) = .empty,
    messages: std.ArrayList(Message) = .empty,
    writable: usize = 0,

    pub const Closed = struct { conn: iris.Conn, reason: iris.CloseReason, code: u16, delivery: iris.Delivery };
    pub const Message = struct { conn: iris.Conn, seq: u64, data: []u8 };

    pub fn deinit(r: *Recorder) void {
        for (r.messages.items) |m| gpa.free(m.data);
        r.messages.deinit(gpa);
        r.opened.deinit(gpa);
        r.closed.deinit(gpa);
    }

    pub fn record(r: *Recorder, ev: iris.Event) !void {
        switch (ev) {
            .opened => |o| try r.opened.append(gpa, o.conn),
            .message => |m| try r.messages.append(gpa, .{ .conn = m.conn, .seq = m.seq, .data = try gpa.dupe(u8, m.data) }),
            .writable => r.writable += 1,
            .closed => |c| try r.closed.append(gpa, .{ .conn = c.conn, .reason = c.reason, .code = c.code, .delivery = c.delivery }),
        }
    }

    pub fn closedFor(r: *const Recorder, conn: iris.Conn) ?Closed {
        for (r.closed.items) |c| if (c.conn == conn) return c;
        return null;
    }
};

/// Polls `loop` and hands every event to `handler` until `done` returns
/// true, failing after `timeout_ms`.
pub fn runUntil(loop: *iris.Loop, ctx: anytype, comptime handler: fn (@TypeOf(ctx), *iris.Loop, iris.Event) anyerror!void, comptime done: fn (@TypeOf(ctx)) bool, timeout_ms: i64) !void {
    const deadline = std.time.ns_per_ms * timeout_ms + now();
    while (!done(ctx)) {
        if (now() > deadline) return error.Timeout;
        loop.poll(5);
        while (loop.next()) |ev| try handler(ctx, loop, ev);
    }
}

pub fn now() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * std.time.ns_per_s + ts.nsec;
}
