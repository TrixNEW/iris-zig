//! A hand-driven peer speaking raw bytes, for feeding the loop exact,
//! fragmented or hostile input.

const std = @import("std");
const linux = std.os.linux;
const iris = @import("iris");
const util = @import("util.zig");
const frame = iris.frame;

const Raw = @This();

fd: linux.fd_t,

pub fn connectUnix(path: []const u8) !Raw {
    const fd: linux.fd_t = @intCast(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0));
    var addr: linux.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..path.len], path);
    if (linux.errno(linux.connect(fd, &addr, @sizeOf(linux.sockaddr.un))) != .SUCCESS) return error.ConnectFailed;
    return .{ .fd = fd };
}

pub fn deinit(r: Raw) void {
    _ = linux.close(r.fd);
}

/// Writes everything, polling `loop` while the socket is full.
pub fn write(r: Raw, loop: *iris.Loop, bytes: []const u8) !void {
    var rest = bytes;
    const deadline = util.now() + 5 * std.time.ns_per_s;
    while (rest.len > 0) {
        const rc = linux.sendto(r.fd, rest.ptr, rest.len, linux.MSG.NOSIGNAL, null, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => rest = rest[rc..],
            .AGAIN => {
                if (util.now() > deadline) return error.Timeout;
                drive(loop);
            },
            else => return error.WriteFailed,
        }
    }
}

pub fn preface(r: Raw, loop: *iris.Loop) !void {
    try r.write(loop, &(frame.Preface{ .max_message = frame.max_payload }).encode());
}

pub fn frameBytes(buf: []u8, t: frame.Type, payload: []const u8) []u8 {
    frame.writeHeader(buf[0..4], t, @intCast(payload.len));
    @memcpy(buf[4..][0..payload.len], payload);
    return buf[0 .. 4 + payload.len];
}

pub fn sendFrame(r: Raw, loop: *iris.Loop, t: frame.Type, payload: []const u8) !void {
    var buf: [256]u8 = undefined;
    try r.write(loop, frameBytes(&buf, t, payload));
}

pub const ReadResult = union(enum) { data: usize, eof, reset };

/// Reads exactly `out.len` bytes, polling `loop` meanwhile.
pub fn readExact(r: Raw, loop: *iris.Loop, out: []u8) !void {
    var got: usize = 0;
    const deadline = util.now() + 5 * std.time.ns_per_s;
    while (got < out.len) {
        const rc = linux.read(r.fd, out[got..].ptr, out.len - got);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return error.EndOfStream;
                got += rc;
            },
            .AGAIN => {
                if (util.now() > deadline) return error.Timeout;
                drive(loop);
            },
            else => return error.ReadFailed,
        }
    }
}

/// Polls `loop` until the peer closes the raw socket; returns how many
/// bytes arrived first.
pub fn waitClosed(r: Raw, loop: *iris.Loop, timeout_ms: i64) !usize {
    var total: usize = 0;
    var buf: [4096]u8 = undefined;
    const deadline = util.now() + timeout_ms * std.time.ns_per_ms;
    while (true) {
        const rc = linux.read(r.fd, &buf, buf.len);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) return total;
                total += rc;
            },
            .AGAIN => {
                if (util.now() > deadline) return error.Timeout;
                drive(loop);
            },
            .CONNRESET => return total,
            else => return error.ReadFailed,
        }
    }
}

/// Reads one frame header and payload.
pub fn readFrame(r: Raw, loop: *iris.Loop, payload: []u8) !frame.Header {
    var h: [4]u8 = undefined;
    try r.readExact(loop, &h);
    const header = (try frame.parseHeader(&h, frame.max_payload)).?;
    if (header.len > payload.len) return error.FrameTooLarge;
    try r.readExact(loop, payload[0..header.len]);
    return header;
}

/// Reads the next DATA frame, skipping control frames.
pub fn readData(r: Raw, loop: *iris.Loop, payload: []u8) ![]u8 {
    while (true) {
        const h = try r.readFrame(loop, payload);
        if (h.type == .data) return payload[0..h.len];
    }
}

/// Receives the events `drive` collects; tests point it at their state.
pub var on_event: *const fn (*iris.Loop, iris.Event) void = ignore;

fn ignore(_: *iris.Loop, _: iris.Event) void {}

/// One loop iteration.
pub fn drive(loop: *iris.Loop) void {
    loop.poll(1);
    while (loop.next()) |ev| on_event(loop, ev);
}
