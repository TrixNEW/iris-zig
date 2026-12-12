//! Hostile and unusual peers against a listening loop, over raw sockets.

const std = @import("std");
const iris = @import("iris");
const util = @import("util.zig");
const Raw = @import("raw.zig");
const frame = iris.frame;
const gpa = util.gpa;

/// What the listening side saw. Messages are echoed when `echo` is set.
var seen: util.Recorder = .{};
var echo = true;

fn onEvent(loop: *iris.Loop, ev: iris.Event) void {
    if (ev == .message and echo) _ = loop.send(ev.message.conn, ev.message.data) catch {};
    seen.record(ev) catch @panic("oom");
}

const Fixture = struct {
    dir: util.TmpDir,
    path_buf: [128]u8 = undefined,
    path: [:0]const u8 = undefined,
    loop: *iris.Loop,

    fn init(options: iris.Options, conn: iris.ConnOptions) !*Fixture {
        const f = try gpa.create(Fixture);
        errdefer gpa.destroy(f);
        f.* = .{ .dir = try util.TmpDir.init(), .loop = undefined };
        f.path = f.dir.join(&f.path_buf, "p.sock");
        f.loop = try iris.Loop.init(gpa, options);
        _ = try f.loop.listen(.{ .endpoint = .{ .unix = f.path }, .security = .{ .unix = .{} }, .conn = conn });
        seen = .{};
        echo = true;
        Raw.on_event = onEvent;
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.loop.deinit();
        f.dir.deinit();
        seen.deinit();
        gpa.destroy(f);
    }

    /// A raw peer that completed the preface exchange.
    fn open(f: *Fixture) !Raw {
        const r = try Raw.connectUnix(f.path);
        errdefer r.deinit();
        try r.preface(f.loop);
        var p: [frame.preface_len]u8 = undefined;
        try r.readExact(f.loop, &p);
        _ = try frame.Preface.decode(&p);
        return r;
    }

    fn lastClose(f: *Fixture) ?iris.CloseReason {
        _ = f;
        if (seen.closed.items.len == 0) return null;
        return seen.closed.items[seen.closed.items.len - 1].reason;
    }
};

fn expectClosedWith(f: *Fixture, r: Raw, reason: iris.CloseReason) !void {
    _ = try r.waitClosed(f.loop, 3000);
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (f.lastClose() == null and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(?iris.CloseReason, reason), f.lastClose());
}

test "fragmented and coalesced frames" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    const r = try f.open();
    defer r.deinit();

    // Two messages and a ping, one byte per write.
    var buf: [64]u8 = undefined;
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(gpa);
    try stream.appendSlice(gpa, Raw.frameBytes(&buf, .data, "hello"));
    try stream.appendSlice(gpa, Raw.frameBytes(&buf, .ping, "12345678"));
    try stream.appendSlice(gpa, Raw.frameBytes(&buf, .data, ""));
    try stream.appendSlice(gpa, Raw.frameBytes(&buf, .data, "world"));
    for (stream.items) |b| {
        try r.write(f.loop, &.{b});
        Raw.drive(f.loop);
    }
    var payload: [64]u8 = undefined;
    try std.testing.expectEqualStrings("hello", try r.readData(f.loop, &payload));
    try std.testing.expectEqualStrings("", try r.readData(f.loop, &payload));
    try std.testing.expectEqualStrings("world", try r.readData(f.loop, &payload));

    // A burst of 1000 frames in one write.
    stream.clearRetainingCapacity();
    for (0..1000) |i| {
        var msg: [8]u8 = undefined;
        std.mem.writeInt(u64, &msg, i, .big);
        try stream.appendSlice(gpa, Raw.frameBytes(&buf, .data, &msg));
    }
    try r.write(f.loop, stream.items);
    for (0..1000) |i| {
        const got = try r.readData(f.loop, &payload);
        try std.testing.expectEqual(@as(u64, i), std.mem.readInt(u64, got[0..8], .big));
    }
    try std.testing.expectEqual(@as(usize, 1003), seen.messages.items.len);
}

test "ping is answered with the latest pong only" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    const r = try f.open();
    defer r.deinit();
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(gpa);
    var buf: [16]u8 = undefined;
    for (0..5000) |i| {
        var p: [8]u8 = undefined;
        std.mem.writeInt(u64, &p, i, .big);
        try stream.appendSlice(gpa, Raw.frameBytes(&buf, .ping, &p));
    }
    try r.write(f.loop, stream.items);
    for (0..20) |_| Raw.drive(f.loop);
    // Far fewer pongs than pings, and the last one echoes the last ping.
    var payload: [8]u8 = undefined;
    var pongs: usize = 0;
    var last: u64 = 0;
    while (last != 4999) {
        const h = try r.readFrame(f.loop, &payload);
        if (h.type != .pong) continue;
        pongs += 1;
        last = std.mem.readInt(u64, &payload, .big);
    }
    try std.testing.expect(pongs < 5000);
    try std.testing.expectEqual(@as(usize, 1), seen.opened.items.len);
    try std.testing.expect(f.loop.queued(seen.opened.items[0]).? <= 64);
}

test "extension frames are skipped without buffering" {
    const f = try Fixture.init(.{}, .{ .max_message = 16 });
    defer f.deinit();
    const r = try f.open();
    defer r.deinit();
    // 100 KB extension frame, larger than any message limit.
    var h: [4]u8 = undefined;
    frame.writeHeader(&h, @fromBackingInt(@intCast(0x90)), 100_000);
    try r.write(f.loop, &h);
    const junk: [1000]u8 = @splat(0xAB);
    for (0..100) |_| try r.write(f.loop, &junk);
    try r.sendFrame(f.loop, .data, "after");
    var payload: [16]u8 = undefined;
    try std.testing.expectEqualStrings("after", try r.readData(f.loop, &payload));
    try std.testing.expect(f.loop.getStats().buffer_bytes <= 64 << 10);
}

test "malformed input closes the connection" {
    const Case = struct { bytes: []const u8, reason: iris.CloseReason };
    const cases = [_]Case{
        .{ .bytes = "\x05\x00\x00\x00", .reason = .protocol_error }, // unknown type
        .{ .bytes = "\x01\x00\x00\x07abcdefg", .reason = .protocol_error }, // short ping
        .{ .bytes = "\x04\x00\x00\x03abc", .reason = .protocol_error }, // long close
        .{ .bytes = "\x00\x00\x01\x00", .reason = .message_too_large }, // over max_message
        .{ .bytes = "\x03\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x05", .reason = .protocol_error }, // ack beyond sent
        .{ .bytes = "\x00\x00\x00\x09abc", .reason = .peer_eof }, // truncated by EOF
        .{ .bytes = "\x04\x00\x00\x02\x00\x00\x00\x00\x00\x01x", .reason = .protocol_error }, // data after close
        .{ .bytes = "\x04\x00\x00\x02\x00\x00\x90\x00\x00\x00", .reason = .protocol_error }, // extension after close
        .{ .bytes = "\x04\x00\x00\x02\x00\x00\x04\x00\x00\x02\x00\x00", .reason = .protocol_error }, // second close
    };
    for (cases) |case| {
        const f = try Fixture.init(.{}, .{ .max_message = 255 });
        defer f.deinit();
        const r = try f.open();
        defer r.deinit();
        try r.write(f.loop, case.bytes);
        if (case.reason == .peer_eof) {
            _ = std.os.linux.shutdown(r.fd, std.os.linux.SHUT.WR);
        }
        try expectClosedWith(f, r, case.reason);
    }
}

test "bad preface and version mismatch are refused before opening" {
    for ([_][]const u8{
        "HTTP/1.1 200",
        "IRIS\x02\x03\x00\x00\x00\x00\x01\x00",
        "IRIS\x01\x01\x00\x00\x00\x00\x00\x00",
    }) |bytes| {
        const f = try Fixture.init(.{}, .{});
        defer f.deinit();
        const r = try Raw.connectUnix(f.path);
        defer r.deinit();
        try r.write(f.loop, bytes);
        _ = try r.waitClosed(f.loop, 3000);
        Raw.drive(f.loop);
        try std.testing.expectEqual(@as(usize, 0), seen.opened.items.len);
        try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
        try std.testing.expectEqual(@as(u32, 0), f.loop.connectionCount());
    }
}

test "slow and silent peers hit their deadlines" {
    const options: iris.Options = .{ .sweep_interval_ms = 10 };
    // Silent before the preface.
    {
        const f = try Fixture.init(options, .{ .handshake_timeout_ms = 100 });
        defer f.deinit();
        const r = try Raw.connectUnix(f.path);
        defer r.deinit();
        _ = try r.waitClosed(f.loop, 3000);
        try std.testing.expectEqual(@as(u64, 1), f.loop.getStats().timeouts);
    }
    // A frame that never finishes, even while bytes trickle in.
    {
        const f = try Fixture.init(options, .{ .frame_timeout_ms = 150 });
        defer f.deinit();
        const r = try f.open();
        defer r.deinit();
        try r.write(f.loop, "\x00\x00\x00\x20");
        const start = util.now();
        while (util.now() - start < 100 * std.time.ns_per_ms) {
            r.write(f.loop, "x") catch break;
            for (0..10) |_| Raw.drive(f.loop);
        }
        try expectClosedWith(f, r, .frame_timeout);
    }
    // Opens, then never answers pings.
    {
        const f = try Fixture.init(options, .{ .heartbeat_ms = 30, .idle_timeout_ms = 120 });
        defer f.deinit();
        const r = try f.open();
        defer r.deinit();
        try expectClosedWith(f, r, .idle_timeout);
    }
}

test "peer EOF without close frame is reported" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    const r = try f.open();
    try r.sendFrame(f.loop, .data, "last words");
    r.deinit();
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (f.lastClose() == null and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(?iris.CloseReason, .peer_eof), f.lastClose());
    try std.testing.expectEqual(@as(usize, 1), seen.messages.items.len);
    try std.testing.expectEqual(@as(u64, 1), seen.closed.items[0].delivery.received);
}

test "EOF without a reply to our CLOSE is not a confirmed close" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    f.loop.close(seen.opened.items[0], .graceful);
    var payload: [8]u8 = undefined;
    while ((try r.readFrame(f.loop, &payload)).type != .close) {}
    _ = std.os.linux.shutdown(r.fd, std.os.linux.SHUT.WR);
    try expectClosedWith(f, r, .peer_eof);
}

test "unauthorized unix peers never reach the application" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    const path = dir.join(&buf, "deny.sock");
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    const other = std.os.linux.geteuid() +% 1;
    // The listener keeps its own copy of the policy.
    var uids = [_]u32{other};
    _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{ .uids = &uids } } });
    uids[0] = std.os.linux.geteuid();
    seen = .{};
    defer seen.deinit();
    Raw.on_event = onEvent;
    const r = try Raw.connectUnix(path);
    defer r.deinit();
    try r.preface(loop);
    _ = try r.waitClosed(loop, 3000);
    try std.testing.expectEqual(@as(usize, 0), seen.opened.items.len);
    try std.testing.expectEqual(@as(u64, 1), loop.getStats().auth_failures);

    // The client side checks the server's credentials too.
    const open = try loop.listen(.{ .endpoint = .{ .unix = dir.join(&buf, "open.sock") }, .security = .{ .unix = .{} } });
    _ = open;
    try std.testing.expectError(error.Unauthorized, loop.connect(.{
        .endpoint = .{ .unix = dir.join(&buf, "open.sock") },
        .security = .{ .unix = .{ .uids = &.{other} } },
    }));
}

test "repeated refused sends queue one writable event and leave room for closed" {
    const f = try Fixture.init(.{}, .{ .send_high_watermark = 64, .send_low_watermark = 0 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];
    // The peer reads nothing, but the kernel takes each message, so every
    // flush drains the queue and would announce writability again.
    const msg: [64]u8 = @splat(1);
    for (0..1000) |_| {
        _ = f.loop.send(conn, &msg) catch {};
        try std.testing.expectError(error.WouldBlock, f.loop.send(conn, &msg));
        f.loop.flush();
    }
    f.loop.close(conn, .abort);
    while (seen.closed.items.len == 0) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(usize, 1), seen.writable);
}

test "a stream of extension frames cannot monopolize next" {
    const f = try Fixture.init(.{ .max_events_per_poll = 1 }, .{});
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const flood: [128 << 10]u8 = @bitCast(@as([32 << 10][4]u8, @splat(.{ 0x80, 0, 0, 0 })));
    try r.write(f.loop, &flood);
    const before = f.loop.getStats().bytes_received;
    f.loop.poll(0);
    while (f.loop.next()) |ev| try seen.record(ev);
    // One bounded step reads one buffer's worth, not the whole stream.
    try std.testing.expect(f.loop.getStats().bytes_received - before < flood.len / 2);
    try r.sendFrame(f.loop, .data, "after");
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (seen.messages.items.len == 0 and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expectEqualStrings("after", seen.messages.items[0].data);
}

test "paused connections do not idle out, and queued sends need a poll now" {
    const f = try Fixture.init(.{ .sweep_interval_ms = 10 }, .{ .idle_timeout_ms = 100, .heartbeat_ms = 0 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];
    f.loop.setPaused(conn, true);
    const until = util.now() + 300 * std.time.ns_per_ms;
    while (util.now() < until) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
    f.loop.setPaused(conn, false);

    // An embedding loop learns from timeoutMs that a send is waiting.
    _ = try f.loop.send(conn, "x");
    try std.testing.expectEqual(@as(i32, 0), f.loop.timeoutMs());
}

test "out-of-range connection options are refused" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    for ([_]iris.ConnOptions{
        .{ .send_high_watermark = iris.ConnOptions.max_send_watermark + 1 },
        .{ .tcp_keepalive_idle_s = std.math.maxInt(c_int) + 1 },
        .{ .receive_buffer_bytes = std.math.maxInt(u32) },
        .{ .send_low_watermark = 2, .send_high_watermark = 1 },
    }) |conn| {
        try std.testing.expectError(error.InvalidOptions, f.loop.connect(.{ .endpoint = .{ .unix = f.path }, .security = .{ .unix = .{} }, .conn = conn }));
    }
}

test "input that arrived during a stall is read before deadlines are judged" {
    const f = try Fixture.init(.{ .sweep_interval_ms = 10 }, .{ .drain_timeout_ms = 50 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    f.loop.close(seen.opened.items[0], .graceful);
    f.loop.flush();
    var payload: [8]u8 = undefined;
    while ((try r.readFrame(f.loop, &payload)).type != .close) {}
    // The peer answers at once, but the loop is not polled until long
    // after the drain deadline, as if the process had been stalled.
    try r.sendFrame(f.loop, .close, "\x00\x00");
    _ = std.os.linux.shutdown(r.fd, std.os.linux.SHUT.WR);
    const ts: std.os.linux.timespec = .{ .sec = 0, .nsec = 200 * std.time.ns_per_ms };
    _ = std.os.linux.nanosleep(&ts, null);
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (f.lastClose() == null and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(?iris.CloseReason, .local), f.lastClose());
}

test "a peer whose input never runs out still hits its deadlines" {
    const f = try Fixture.init(.{ .max_events_per_poll = 1, .sweep_interval_ms = 10 }, .{ .drain_timeout_ms = 50 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    f.loop.close(seen.opened.items[0], .graceful);
    // Keep the socket full of empty messages, never a CLOSE, so there is
    // always unread input at every sweep.
    const flood: [16 << 10]u8 = @bitCast(@as([4 << 10][4]u8, @splat(.{ 0, 0, 0, 0 })));
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (f.lastClose() == null and util.now() < deadline) {
        _ = std.os.linux.sendto(r.fd, &flood, flood.len, std.os.linux.MSG.NOSIGNAL, null, 0);
        Raw.drive(f.loop);
    }
    try std.testing.expectEqual(@as(?iris.CloseReason, .drain_timeout), f.lastClose());
}

test "pausing on open releases an empty preface buffer" {
    const f = try Fixture.init(.{ .buffer_size = 4096, .max_receive_buffer_bytes = 4096 }, .{ .max_message = 4000 });
    defer f.deinit();
    const r = try Raw.connectUnix(f.path);
    defer r.deinit();
    try r.preface(f.loop);
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (util.now() < deadline) {
        f.loop.poll(10);
        if (f.loop.next()) |ev| {
            f.loop.setPaused(ev.opened.conn, true);
            try std.testing.expectEqual(@as(u64, 0), f.loop.getStats().buffer_bytes);
            return;
        }
    }
    return error.Timeout;
}

test "a frame cut short by pausing does not time out" {
    const f = try Fixture.init(.{ .sweep_interval_ms = 10 }, .{ .frame_timeout_ms = 100 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];
    var buf: [4 + 100]u8 = undefined;
    const bytes = Raw.frameBytes(&buf, .data, &@as([100]u8, @splat('x')));
    try r.write(f.loop, bytes[0..50]);
    const t0 = util.now();
    while (util.now() - t0 < 30 * std.time.ns_per_ms) Raw.drive(f.loop);
    f.loop.setPaused(conn, true);
    const t1 = util.now();
    while (util.now() - t1 < 300 * std.time.ns_per_ms) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
    f.loop.setPaused(conn, false);
    try r.write(f.loop, bytes[50..]);
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (seen.messages.items.len == 0 and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(usize, 1), seen.messages.items.len);
    try std.testing.expectEqual(@as(usize, 100), seen.messages.items[0].data.len);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
}

test "peers share a tight receive budget and all finish in order" {
    const budget = 128 << 10;
    const f = try Fixture.init(.{ .buffer_size = 16 << 10, .max_receive_buffer_bytes = budget }, .{ .max_message = 32 << 10 });
    defer f.deinit();
    echo = false;
    const n_peers = 6;
    const n_messages = 20;
    var peers: [n_peers]Raw = undefined;
    for (&peers) |*p| p.* = try f.open();
    defer for (peers) |p| p.deinit();
    while (seen.opened.items.len < n_peers) Raw.drive(f.loop);

    // Six 30 KiB frames in flight need more than the budget.
    const size = 30 << 10;
    const buf = try gpa.alloc(u8, 4 + size);
    defer gpa.free(buf);
    var max_buffered: u64 = 0;
    for (0..n_messages) |i| {
        for (peers) |p| {
            frame.writeHeader(buf[0..4], .data, size);
            @memset(buf[4..], @intCast(i));
            try p.write(f.loop, buf);
            max_buffered = @max(max_buffered, f.loop.getStats().buffer_bytes);
        }
    }
    const deadline = util.now() + 10 * std.time.ns_per_s;
    while (seen.messages.items.len < n_peers * n_messages and util.now() < deadline) {
        Raw.drive(f.loop);
        max_buffered = @max(max_buffered, f.loop.getStats().buffer_bytes);
    }
    try std.testing.expectEqual(@as(usize, n_peers * n_messages), seen.messages.items.len);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
    for (seen.opened.items) |conn| {
        var next: u8 = 0;
        for (seen.messages.items) |m| if (m.conn == conn) {
            try std.testing.expectEqual(next, m.data[0]);
            next += 1;
        };
        try std.testing.expectEqual(@as(u8, n_messages), next);
    }
    // Pooled buffers include send queues (ACKs); allow one extra buffer.
    try std.testing.expect(max_buffered <= budget + (64 << 10));
}

test "a paused connection whose peer hung up is closed after the idle timeout" {
    const f = try Fixture.init(.{ .sweep_interval_ms = 10 }, .{ .idle_timeout_ms = 200, .heartbeat_ms = 0 });
    defer f.deinit();
    echo = false;
    const r = try f.open();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    f.loop.setPaused(seen.opened.items[0], true);
    // Paused and silent past the idle timeout: still open.
    const t0 = util.now();
    while (util.now() - t0 < 300 * std.time.ns_per_ms) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
    // The peer sends a message and goes away; it is never read.
    try r.sendFrame(f.loop, .data, "unread");
    r.deinit();
    const t1 = util.now();
    while (seen.closed.items.len == 0 and util.now() - t1 < 3 * std.time.ns_per_s) Raw.drive(f.loop);
    try std.testing.expectEqual(@as(?iris.CloseReason, .peer_eof), f.lastClose());
    try std.testing.expect(util.now() - t1 >= 150 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(usize, 0), seen.messages.items.len);
}

test "a peer that floods PINGs without reading cannot grow the send queue" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];
    var pings: [64 * 12]u8 = undefined;
    for (0..64) |i| _ = Raw.frameBytes(pings[i * 12 ..][0..12], .ping, &@as([8]u8, @splat(@intCast(i))));
    // Enough polls, each answering a PING, to fill the socket buffers many
    // times over with PONGs.
    var max_queued: u32 = 0;
    for (0..40_000) |_| {
        _ = std.os.linux.sendto(r.fd, &pings, pings.len, std.os.linux.MSG.NOSIGNAL, null, 0);
        Raw.drive(f.loop);
        max_queued = @max(max_queued, f.loop.queued(conn) orelse break);
    }
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
    try std.testing.expect(max_queued <= 4096 + 64);
}

test "large sends are written directly and only the unwritten rest is queued" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];

    const big = try gpa.alloc(u8, 600 << 10);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 7);
    const mid = big[1..(64 << 10)];
    const got = try gpa.alloc(u8, big.len);
    defer gpa.free(got);

    // The peer is not reading, so the kernel takes only part of the frame.
    _ = try f.loop.send(conn, big);
    const rest = f.loop.queued(conn).?;
    try std.testing.expect(rest > 0 and rest < big.len);
    try std.testing.expectEqualSlices(u8, big, try r.readData(f.loop, got));

    // With the queue drained a whole frame fits in the socket buffer.
    while (f.loop.queued(conn).? > 0) Raw.drive(f.loop);
    _ = try f.loop.send(conn, mid);
    try std.testing.expectEqual(@as(?u32, 0), f.loop.queued(conn));
    try std.testing.expectEqualSlices(u8, mid, try r.readData(f.loop, got));
    try std.testing.expectEqual(@as(u64, 2), f.loop.delivery(conn).?.transmitted);
    try std.testing.expectEqual(@as(usize, 0), seen.closed.items.len);
}

var direct_send_failed = false;

fn echoAfterHangup(loop: *iris.Loop, ev: iris.Event) void {
    if (ev == .message) {
        if (loop.send(ev.message.conn, ev.message.data)) |_| {} else |err| direct_send_failed = err == error.Closed;
    }
    seen.record(ev) catch @panic("oom");
}

test "a direct send that fails closes the connection and leaves the message readable" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    Raw.on_event = echoAfterHangup;
    direct_send_failed = false;
    const r = try f.open();
    const buf = try gpa.alloc(u8, frame.header_len + (20 << 10));
    defer gpa.free(buf);
    const payload = buf[frame.header_len..];
    for (payload, 0..) |*b, i| b.* = @truncate(i);
    frame.writeHeader(buf[0..frame.header_len], .data, @intCast(payload.len));
    try r.write(f.loop, buf);
    r.deinit();
    const deadline = util.now() + 3 * std.time.ns_per_s;
    while (f.lastClose() == null and util.now() < deadline) Raw.drive(f.loop);
    try std.testing.expect(direct_send_failed);
    try std.testing.expectEqual(@as(?iris.CloseReason, .reset), f.lastClose());
    try std.testing.expectEqual(@as(usize, 1), seen.closed.items.len);
    try std.testing.expectEqualSlices(u8, payload, seen.messages.items[0].data);
}

test "a direct reply is accounted for even if allocating the ACK fails" {
    const f = try Fixture.init(.{ .pooled_buffers = 0 }, .{});
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    try r.sendFrame(f.loop, .data, "request");
    while (seen.messages.items.len == 0) Raw.drive(f.loop);
    var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
    f.loop.pool.gpa = failing.allocator();
    defer f.loop.pool.gpa = gpa;
    const reply: [16 << 10]u8 = @splat(7);
    const seq = try f.loop.send(seen.opened.items[0], &reply);
    const closed = f.loop.next().?.closed;
    try std.testing.expectEqual(iris.CloseReason.out_of_memory, closed.reason);
    try std.testing.expectEqual(seq, closed.delivery.accepted);
    try std.testing.expectEqual(seq, closed.delivery.transmitted);
}

test "a reply written directly is followed by the pending ACK without waiting for the sweep" {
    const f = try Fixture.init(.{}, .{});
    defer f.deinit();
    echo = false;
    const r = try f.open();
    defer r.deinit();
    while (seen.opened.items.len == 0) Raw.drive(f.loop);
    const conn = seen.opened.items[0];
    try r.sendFrame(f.loop, .data, "request");
    while (seen.messages.items.len == 0) Raw.drive(f.loop);

    const reply = try gpa.alloc(u8, 64 << 10);
    defer gpa.free(reply);
    @memset(reply, 7);
    const start = util.now();
    _ = try f.loop.send(conn, reply);
    try std.testing.expectEqual(@as(?u32, frame.header_len + 8), f.loop.queued(conn));
    const buf = try gpa.alloc(u8, reply.len);
    defer gpa.free(buf);
    try std.testing.expectEqualSlices(u8, reply, try r.readData(f.loop, buf));
    const h = try r.readFrame(f.loop, buf);
    try std.testing.expectEqual(frame.Type.ack, h.type);
    try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, buf[0..8], .big));
    try std.testing.expect(util.now() - start < 500 * std.time.ns_per_ms);
}
