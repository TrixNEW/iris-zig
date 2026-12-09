const std = @import("std");
const iris = @import("iris");
const util = @import("util.zig");
const gpa = util.gpa;

/// One loop holding a listener and a client connection to it. The server
/// side echoes every message.
const Echo = struct {
    loop: *iris.Loop,
    client: iris.Conn = undefined,
    server: ?iris.Conn = null,
    client_open: bool = false,
    rec: util.Recorder = .{},
    server_closed: ?util.Recorder.Closed = null,
    echo: bool = true,

    fn handle(e: *Echo, loop: *iris.Loop, ev: iris.Event) !void {
        switch (ev) {
            .opened => |o| if (o.listener != null) {
                e.server = o.conn;
            } else {
                e.client_open = true;
            },
            .message => |m| if (m.conn != e.client) {
                if (e.echo) _ = try loop.send(m.conn, m.data);
                return;
            },
            .closed => |c| if (c.conn != e.client) {
                e.server_closed = .{ .conn = c.conn, .reason = c.reason, .code = c.code, .delivery = c.delivery };
                return;
            },
            else => {},
        }
        try e.rec.record(ev);
    }
};

fn opened(e: *Echo) bool {
    return e.client_open and e.server != null;
}

fn payload(buf: []u8, i: usize) []u8 {
    const len = (i * 7919) % buf.len;
    for (buf[0..len], 0..) |*b, j| b.* = @truncate(i *% 31 +% j);
    return buf[0..len];
}

test "unix echo preserves order, content and delivery accounting" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var path_buf: [128]u8 = undefined;
    const path = dir.join(&path_buf, "echo.sock");

    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    var e: Echo = .{ .loop = loop };
    defer e.rec.deinit();
    e.client = try loop.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    try util.runUntil(loop, &e, Echo.handle, opened, 2000);

    var buf: [70000]u8 = undefined;
    const count = 300;
    var sent: usize = 0;
    const Ctx = struct {
        e: *Echo,
        fn done(c: @This()) bool {
            return c.e.rec.messages.items.len == count;
        }
        fn handle(c: @This(), l: *iris.Loop, ev: iris.Event) !void {
            try c.e.handle(l, ev);
        }
    };
    while (sent < count) {
        const seq = loop.send(e.client, payload(&buf, sent)) catch |err| switch (err) {
            error.WouldBlock => {
                loop.poll(5);
                while (loop.next()) |ev| try e.handle(loop, ev);
                continue;
            },
            else => return err,
        };
        sent += 1;
        try std.testing.expectEqual(@as(u64, sent), seq);
    }
    try util.runUntil(loop, Ctx{ .e = &e }, Ctx.handle, Ctx.done, 5000);
    for (e.rec.messages.items, 0..) |m, i| {
        try std.testing.expectEqual(@as(u64, i + 1), m.seq);
        try std.testing.expectEqualSlices(u8, payload(&buf, i), m.data);
    }

    loop.close(e.client, .graceful);
    const Closing = struct {
        fn done(x: *Echo) bool {
            return x.rec.closed.items.len == 1 and x.server_closed != null;
        }
    };
    try util.runUntil(loop, &e, Echo.handle, Closing.done, 5000);
    const c = e.rec.closed.items[0];
    try std.testing.expectEqual(iris.CloseReason.local, c.reason);
    try std.testing.expectEqual(@as(u64, count), c.delivery.accepted);
    try std.testing.expectEqual(@as(u64, count), c.delivery.transmitted);
    try std.testing.expectEqual(@as(u64, count), c.delivery.acknowledged);
    try std.testing.expectEqual(@as(u64, count), c.delivery.received);
    try std.testing.expectEqual(iris.CloseReason.peer, e.server_closed.?.reason);
    try std.testing.expectEqual(@as(u64, count), e.server_closed.?.delivery.acknowledged);
    try std.testing.expectEqual(@as(u32, 0), loop.connectionCount());
}
