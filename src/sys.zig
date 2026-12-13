//! Linux syscall wrappers: retry EINTR, map errno to Zig errors.

const std = @import("std");
const linux = std.os.linux;

pub const fd_t = linux.fd_t;
pub const E = linux.E;
pub const iovec = std.posix.iovec;
pub const iovec_const = std.posix.iovec_const;

pub const ucred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

pub const LOCK_EX = 2;
pub const LOCK_NB = 4;

pub const Errno = error{Errno};

/// Result of a syscall: the value, or its errno. EINTR is never returned.
pub fn Result(comptime T: type) type {
    return union(enum) { ok: T, err: E };
}

inline fn classify(rc: usize) Result(usize) {
    const e = linux.errno(rc);
    return if (e == .SUCCESS) .{ .ok = rc } else .{ .err = e };
}

pub fn socket(domain: u32, sock_type: u32, protocol: u32) Result(fd_t) {
    return switch (classify(linux.socket(domain, sock_type | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, protocol))) {
        .ok => |v| .{ .ok = @intCast(v) },
        .err => |e| .{ .err = e },
    };
}

pub fn close(fd: fd_t) void {
    // Linux releases the descriptor even when close reports EINTR, so retrying
    // could close a descriptor another thread just received.
    _ = linux.close(fd);
}

pub fn setsockoptInt(fd: fd_t, level: i32, name: u32, value: c_int) E {
    return linux.errno(linux.setsockopt(fd, level, name, std.mem.asBytes(&value), @sizeOf(c_int)));
}

pub fn setsockoptBytes(fd: fd_t, level: i32, name: u32, value: []const u8) E {
    return linux.errno(linux.setsockopt(fd, level, name, value.ptr, @intCast(value.len)));
}

pub fn socketError(fd: fd_t) E {
    var value: c_int = 0;
    var len: linux.socklen_t = @sizeOf(c_int);
    const e = linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&value), &len));
    if (e != .SUCCESS) return e;
    return @fromBackingInt(@intCast(@as(u16, @intCast(value))));
}

pub fn peerCred(fd: fd_t) Result(ucred) {
    var cred: ucred = undefined;
    var len: linux.socklen_t = @sizeOf(ucred);
    const e = linux.errno(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, std.mem.asBytes(&cred), &len));
    if (e != .SUCCESS) return .{ .err = e };
    if (len != @sizeOf(ucred)) return .{ .err = .PROTO };
    return .{ .ok = cred };
}

pub fn bind(fd: fd_t, addr: *const anyopaque, len: linux.socklen_t) E {
    return linux.errno(linux.bind(fd, @ptrCast(@alignCast(addr)), len));
}

pub fn listen(fd: fd_t, backlog: u32) E {
    return linux.errno(linux.listen(fd, backlog));
}

pub fn connect(fd: fd_t, addr: *const anyopaque, len: linux.socklen_t) E {
    while (true) {
        const e = linux.errno(linux.connect(fd, addr, len));
        if (e != .INTR) return e;
    }
}

pub fn accept(fd: fd_t, addr: ?*linux.sockaddr, len: ?*linux.socklen_t) Result(fd_t) {
    while (true) {
        switch (classify(linux.accept4(fd, addr, len, linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC))) {
            .ok => |v| return .{ .ok = @intCast(v) },
            .err => |e| if (e != .INTR) return .{ .err = e },
        }
    }
}

pub fn read(fd: fd_t, buf: []u8) Result(usize) {
    while (true) {
        const r = classify(linux.read(fd, buf.ptr, buf.len));
        switch (r) {
            .err => |e| if (e == .INTR) continue,
            .ok => {},
        }
        return r;
    }
}

/// Writes without raising SIGPIPE on a closed peer.
pub fn sendv(fd: fd_t, iov: []const iovec_const) Result(usize) {
    const msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = iov.ptr,
        .iovlen = iov.len,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    while (true) {
        const r = classify(linux.sendmsg(fd, &msg, linux.MSG.NOSIGNAL));
        switch (r) {
            .err => |e| if (e == .INTR) continue,
            .ok => {},
        }
        return r;
    }
}

pub fn send(fd: fd_t, buf: []const u8) Result(usize) {
    while (true) {
        const r = classify(linux.sendto(fd, buf.ptr, buf.len, linux.MSG.NOSIGNAL, null, 0));
        switch (r) {
            .err => |e| if (e == .INTR) continue,
            .ok => {},
        }
        return r;
    }
}

pub fn shutdown(fd: fd_t, how: i32) void {
    _ = linux.shutdown(fd, how);
}

/// Monotonic nanoseconds. Through libc, which is always linked and finds
/// the vDSO; `linux.clock_gettime` cannot when libc started the process
/// and falls back to a system call.
pub fn now() i64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * std.time.ns_per_s + ts.nsec;
}

pub fn getrandom(buf: []u8) bool {
    var filled: usize = 0;
    while (filled < buf.len) {
        switch (classify(linux.getrandom(buf[filled..].ptr, buf.len - filled, 0))) {
            .ok => |n| filled += n,
            .err => |e| if (e != .INTR) return false,
        }
    }
    return true;
}

pub fn statxAt(dirfd: fd_t, name: [*:0]const u8, flags: u32) Result(linux.Statx) {
    var st: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .MODE = true, .UID = true, .GID = true, .INO = true };
    return switch (classify(linux.statx(dirfd, name, flags, mask, &st))) {
        .ok => .{ .ok = st },
        .err => |e| .{ .err = e },
    };
}

pub fn openat(dirfd: fd_t, path: [*:0]const u8, flags: linux.O, mode: linux.mode_t) Result(fd_t) {
    while (true) {
        switch (classify(linux.openat(dirfd, path, flags, mode))) {
            .ok => |v| return .{ .ok = @intCast(v) },
            .err => |e| if (e != .INTR) return .{ .err = e },
        }
    }
}

pub fn flock(fd: fd_t, op: i32) E {
    while (true) {
        const e = linux.errno(linux.flock(fd, op));
        if (e != .INTR) return e;
    }
}

pub fn unlinkat(dirfd: fd_t, name: [*:0]const u8) E {
    return linux.errno(linux.unlinkat(dirfd, name, 0));
}

pub fn fchmodat(dirfd: fd_t, name: [*:0]const u8, mode: linux.mode_t) E {
    return linux.errno(linux.fchmodat(dirfd, name, mode));
}

pub fn eventfd() Result(fd_t) {
    return switch (classify(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK))) {
        .ok => |v| .{ .ok = @intCast(v) },
        .err => |e| .{ .err = e },
    };
}

pub fn epollCreate() Result(fd_t) {
    return switch (classify(linux.epoll_create1(linux.EPOLL.CLOEXEC))) {
        .ok => |v| .{ .ok = @intCast(v) },
        .err => |e| .{ .err = e },
    };
}

pub fn epollCtl(epfd: fd_t, op: u32, fd: fd_t, events: u32, data: u64) E {
    var ev: linux.epoll_event = .{ .events = events, .data = .{ .u64 = data } };
    return linux.errno(linux.epoll_ctl(epfd, op, fd, &ev));
}

pub fn epollWait(epfd: fd_t, events: []linux.epoll_event, timeout_ms: i32) usize {
    const rc = linux.epoll_wait(epfd, events.ptr, @intCast(events.len), timeout_ms);
    // EINTR (a signal) is an empty wakeup; the caller recomputes its timeout.
    return if (linux.errno(rc) == .SUCCESS) rc else 0;
}
