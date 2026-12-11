//! Arbitrary bytes through a real loop, and randomized fragmentation.
//! `zig build fuzz -Doptimize=ReleaseSafe --fuzz` explores the fuzz target
//! with coverage guidance; plain test runs replay its corpus.

const std = @import("std");
const linux = std.os.linux;
const iris = @import("iris");
const util = @import("util.zig");
const Raw = @import("raw.zig");
const frame = iris.frame;
const gpa = util.gpa;

const Harness = struct {
    dir: util.TmpDir,
    buf: [128]u8 = undefined,
    path: [:0]const u8 = undefined,
    loop: *iris.Loop,
    closed: usize = 0,

    fn onEvent(loop: *iris.Loop, ev: iris.Event) void {
        switch (ev) {
            .message => |m| _ = loop.send(m.conn, m.data) catch {},
            .closed => harness.?.closed += 1,
            else => {},
        }
    }
};

var harness: ?*Harness = null;

fn getHarness() !*Harness {
    if (harness) |h| return h;
    const h = try std.heap.page_allocator.create(Harness);
    h.* = .{ .dir = try util.TmpDir.init(), .loop = try iris.Loop.init(std.heap.page_allocator, .{ .sweep_interval_ms = 10 }) };
    h.path = h.dir.join(&h.buf, "fuzz.sock");
    _ = try h.loop.listen(.{
        .endpoint = .{ .unix = h.path },
        .security = .{ .unix = .{} },
        .conn = .{ .max_message = 4096, .frame_timeout_ms = 200, .handshake_timeout_ms = 200 },
    });
    harness = h;
    return h;
}

/// Feeds a valid preface plus arbitrary bytes, then half-closes and waits
/// for the loop to finish with the connection. Every connection must end,
/// and every resource must return to baseline.
fn fuzzPeer(_: void, smith: *std.testing.Smith) !void {
    const h = try getHarness();
    Raw.on_event = Harness.onEvent;
    var input: [2048]u8 = undefined;
    const bytes = input[0..smith.slice(&input)];

    const r = try Raw.connectUnix(h.path);
    defer r.deinit();
    try r.preface(h.loop);
    try r.write(h.loop, bytes);
    _ = linux.shutdown(r.fd, linux.SHUT.WR);
    _ = try r.waitClosed(h.loop, 2000);
    const deadline = util.now() + 2 * std.time.ns_per_s;
    while (h.loop.connectionCount() != 0) {
        if (util.now() > deadline) return error.ConnectionLeaked;
        Raw.drive(h.loop);
    }
    const stats = h.loop.getStats();
    try std.testing.expectEqual(@as(u64, 0), stats.send_queue_bytes);
    try std.testing.expectEqual(@as(u64, 0), stats.handshaking);
    try std.testing.expect(stats.buffer_bytes == 0);
}

test "fuzz hostile peer" {
    try std.testing.fuzz({}, fuzzPeer, .{ .corpus = &.{
        "",
        "\x00\x00\x00\x05hello",
        "\x01\x00\x00\x08pingping\x00\x00\x00\x00",
        "\x80\x00\x10\x00",
        "\x00\x00\x10\x01",
        "\x03\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00",
        "\x04\x00\x00\x02\x00\x00\x00\x00\x00\x01x",
        "\x04\x00\x00\x02\x00\x00\x04\x00\x00\x02\x00\x00",
    } });
}

test "random fragmentation preserves every message" {
    var dir = try util.TmpDir.init();
    defer dir.deinit();
    var buf: [128]u8 = undefined;
    const path = dir.join(&buf, "frag.sock");
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    _ = try loop.listen(.{ .endpoint = .{ .unix = path }, .security = .{ .unix = .{} }, .conn = .{ .max_message = 70_000 } });

    const Seen = struct {
        var data: std.ArrayList(u8) = .empty;
        var count: usize = 0;
        fn on(_: *iris.Loop, ev: iris.Event) void {
            if (ev != .message) return;
            count += 1;
            data.appendSlice(gpa, ev.message.data) catch @panic("oom");
        }
    };
    Raw.on_event = Seen.on;
    defer Seen.data.deinit(gpa);

    for (0..8) |seed| {
        Seen.data.clearRetainingCapacity();
        Seen.count = 0;
        var prng: std.Random.DefaultPrng = .init(seed);
        const rand = prng.random();
        var stream: std.ArrayList(u8) = .empty;
        defer stream.deinit(gpa);
        var expected: std.ArrayList(u8) = .empty;
        defer expected.deinit(gpa);
        const messages = 200;
        for (0..messages) |_| {
            const len = if (rand.uintLessThan(u8, 10) == 0) rand.uintLessThan(u32, 70_000) else rand.uintLessThan(u32, 300);
            var h: [4]u8 = undefined;
            frame.writeHeader(&h, .data, len);
            try stream.appendSlice(gpa, &h);
            const start = expected.items.len;
            try expected.resize(gpa, start + len);
            rand.bytes(expected.items[start..]);
            try stream.appendSlice(gpa, expected.items[start..]);
            // Interleave control and extension frames that must be invisible.
            if (rand.boolean()) {
                var ping: [12]u8 = undefined;
                frame.writeHeader(ping[0..4], .ping, 8);
                try stream.appendSlice(gpa, &ping);
            }
            if (rand.uintLessThan(u8, 8) == 0) {
                var ext: [4]u8 = undefined;
                const ext_len = rand.uintLessThan(u32, 5000);
                frame.writeHeader(&ext, @fromBackingInt(@intCast(0x80 + rand.uintLessThan(u8, 0x80))), ext_len);
                try stream.appendSlice(gpa, &ext);
                try stream.appendNTimes(gpa, 0x5A, ext_len);
            }
        }
        const r = try Raw.connectUnix(path);
        defer r.deinit();
        try r.preface(loop);
        var rest = stream.items;
        while (rest.len > 0) {
            const n = @min(rest.len, 1 + rand.uintLessThan(usize, if (rand.boolean()) 7 else 20_000));
            try r.write(loop, rest[0..n]);
            rest = rest[n..];
            if (rand.boolean()) Raw.drive(loop);
        }
        const deadline = util.now() + 5 * std.time.ns_per_s;
        while (Seen.count < messages) {
            if (util.now() > deadline) return error.Timeout;
            Raw.drive(loop);
        }
        try std.testing.expectEqualSlices(u8, expected.items, Seen.data.items);
    }
}
