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

test "quiet connections are acknowledged by the sweep, across budget-limited passes" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var path_buf: [128]u8 = undefined;
    const path = dir.join(&path_buf, "ack.sock");

    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    // More timer ACKs than one poll's sweep budget allows.
    const n = 300;
    var clients: [n]iris.Conn = undefined;
    for (&clients, 0..) |*c, i| c.* = try loop.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} }, .user = i + 1 });

    const State = struct {
        opened: usize = 0,
        received: usize = 0,
        fn handle(s: *@This(), _: *iris.Loop, ev: iris.Event) !void {
            switch (ev) {
                .opened => s.opened += 1,
                .message => s.received += 1,
                .closed => return error.UnexpectedClose,
                .writable => {},
            }
        }
        fn allOpen(s: *@This()) bool {
            return s.opened == 2 * n;
        }
        fn allReceived(s: *@This()) bool {
            return s.received == n;
        }
    };
    var s: State = .{};
    try util.runUntil(loop, &s, State.handle, State.allOpen, 5000);
    for (clients) |c| _ = try loop.send(c, "one");
    try util.runUntil(loop, &s, State.handle, State.allReceived, 5000);

    const Acked = struct {
        loop: *iris.Loop,
        clients: []const iris.Conn,
        fn handle(_: @This(), _: *iris.Loop, ev: iris.Event) !void {
            if (ev == .closed) return error.UnexpectedClose;
        }
        fn done(a: @This()) bool {
            for (a.clients) |c| if (a.loop.delivery(c).?.acknowledged != 1) return false;
            return true;
        }
    };
    try util.runUntil(loop, Acked{ .loop = loop, .clients = &clients }, Acked.handle, Acked.done, 3000);
}

test "external mode: driven only through pollFd and timeoutMs" {
    const linux = std.os.linux;
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var path_buf: [128]u8 = undefined;
    const path = dir.join(&path_buf, "ext.sock");
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    var e: Echo = .{ .loop = loop };
    defer e.rec.deinit();

    // The application's own event loop, with the Iris loop embedded.
    const outer: i32 = @intCast(linux.epoll_create1(linux.EPOLL.CLOEXEC));
    defer _ = linux.close(outer);
    var reg: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .u64 = 1 } };
    try std.testing.expectEqual(@as(usize, 0), linux.epoll_ctl(outer, linux.EPOLL.CTL_ADD, loop.pollFd(), &reg));
    const Driver = struct {
        fn step(l: *iris.Loop, ep: i32, echo: *Echo) !void {
            var evs: [4]linux.epoll_event = undefined;
            // Capped only so a missed wakeup fails the deadline instead of hanging.
            const t = l.timeoutMs();
            _ = linux.epoll_wait(ep, &evs, evs.len, if (t < 0 or t > 1000) 1000 else t);
            l.poll(0);
            while (l.next()) |ev| try echo.handle(l, ev);
        }
    };

    e.client = try loop.connect(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} } });
    const deadline = util.now() + 5 * std.time.ns_per_s;
    while (!opened(&e)) {
        if (util.now() > deadline) return error.Timeout;
        try Driver.step(loop, outer, &e);
    }
    // Lockstep round trips, each reply produced while draining events.
    for (0..200) |i| {
        _ = try loop.send(e.client, "ping");
        while (e.rec.messages.items.len <= i) {
            if (util.now() > deadline) return error.Timeout;
            try Driver.step(loop, outer, &e);
        }
    }
}
