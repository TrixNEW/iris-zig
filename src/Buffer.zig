//! A linear byte queue: bytes are appended at `tail` and consumed from
//! `head`. Storage comes from a `Pool` and goes back to it once the queue is
//! empty, so idle connections hold no buffer memory.

const std = @import("std");
const Buffer = @This();

mem: []u8 = &.{},
head: u32 = 0,
tail: u32 = 0,

pub fn len(b: *const Buffer) u32 {
    return b.tail - b.head;
}

pub fn data(b: *const Buffer) []u8 {
    return b.mem[b.head..b.tail];
}

pub fn spare(b: *const Buffer) []u8 {
    return b.mem[b.tail..];
}

pub fn consume(b: *Buffer, n: u32) void {
    std.debug.assert(n <= b.len());
    b.head += n;
    if (b.head == b.tail) {
        b.head = 0;
        b.tail = 0;
    }
}

/// Makes room for `n` more bytes past `tail`, moving or reallocating the
/// queued bytes. Invalidates slices returned by `data` and `spare`.
pub fn reserve(b: *Buffer, pool: *Pool, n: u32) error{OutOfMemory}!void {
    if (b.mem.len - b.tail >= n) return;
    const needed = b.len() + n;
    if (b.mem.len >= needed) {
        std.mem.copyForwards(u8, b.mem[0..b.len()], b.data());
    } else {
        const mem = try pool.get(needed);
        @memcpy(mem[0..b.len()], b.data());
        pool.put(b.mem);
        b.mem = mem;
    }
    b.tail = b.len();
    b.head = 0;
}

/// Like `reserve`, but at least doubles the queue when it must grow, so a
/// stream of small appends copies each byte a bounded number of times.
pub fn reserveGrowing(b: *Buffer, pool: *Pool, n: u32) error{OutOfMemory}!void {
    if (b.mem.len - b.tail >= n) return;
    return b.reserve(pool, @max(n, b.len()));
}

pub fn append(b: *Buffer, pool: *Pool, bytes: []const u8) error{OutOfMemory}!void {
    try b.reserve(pool, @intCast(bytes.len));
    @memcpy(b.mem[b.tail..][0..bytes.len], bytes);
    b.tail += @intCast(bytes.len);
}

/// Returns the storage to the pool if nothing is queued.
pub fn release(b: *Buffer, pool: *Pool) void {
    if (b.len() != 0) return;
    pool.put(b.mem);
    b.* = .{};
}

/// Returns the storage to the pool, discarding queued bytes.
pub fn free(b: *Buffer, pool: *Pool) void {
    pool.put(b.mem);
    b.* = .{};
}

/// Hands out buffers of at least `chunk` bytes and keeps up to `keep`
/// returned chunk-sized ones for reuse. Larger buffers go straight back to
/// the allocator. `bytes` counts everything handed out, for budgets.
pub const Pool = struct {
    gpa: std.mem.Allocator,
    chunk: u32,
    keep: u32,
    free_list: std.ArrayList([]u8) = .empty,
    bytes: usize = 0,

    pub fn init(gpa: std.mem.Allocator, chunk: u32, keep: u32) error{OutOfMemory}!Pool {
        var p: Pool = .{ .gpa = gpa, .chunk = chunk, .keep = keep };
        try p.free_list.ensureTotalCapacityPrecise(gpa, keep);
        return p;
    }

    pub fn deinit(p: *Pool) void {
        for (p.free_list.items) |mem| p.gpa.free(mem);
        p.free_list.deinit(p.gpa);
    }

    /// Size `get` would allocate for `n` bytes.
    pub fn sizeFor(p: *const Pool, n: usize) usize {
        if (n <= p.chunk) return p.chunk;
        return std.mem.alignForward(usize, n, 4096);
    }

    pub fn get(p: *Pool, n: usize) error{OutOfMemory}![]u8 {
        const size = p.sizeFor(n);
        const mem = if (size == p.chunk and p.free_list.items.len > 0)
            p.free_list.pop().?
        else
            try p.gpa.alloc(u8, size);
        p.bytes += mem.len;
        return mem;
    }

    pub fn put(p: *Pool, mem: []u8) void {
        if (mem.len == 0) return;
        p.bytes -= mem.len;
        if (mem.len == p.chunk and p.free_list.items.len < p.keep) {
            p.free_list.appendAssumeCapacity(mem);
        } else {
            p.gpa.free(mem);
        }
    }
};

test "queue reuses pooled storage and compacts" {
    var pool: Pool = try .init(std.testing.allocator, 16, 2);
    defer pool.deinit();
    var b: Buffer = .{};
    try b.append(&pool, "hello world!");
    try std.testing.expectEqual(@as(usize, 16), pool.bytes);
    b.consume(6);
    try b.append(&pool, "0123456789");
    try std.testing.expectEqualStrings("world!0123456789", b.data());
    try std.testing.expectEqual(@as(usize, 16), b.mem.len);
    try b.append(&pool, "x");
    try std.testing.expectEqual(@as(usize, 4096), b.mem.len);
    b.consume(b.len());
    b.release(&pool);
    try std.testing.expectEqual(@as(usize, 0), pool.bytes);
    try b.append(&pool, "a");
    try std.testing.expectEqual(@as(usize, 0), pool.free_list.items.len + 0);
    b.free(&pool);
    try std.testing.expectEqual(@as(usize, 1), pool.free_list.items.len);
}
