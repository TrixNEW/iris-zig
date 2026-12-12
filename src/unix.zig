//! Unix domain socket paths and peer credential authorization.
//!
//! A listener binds inside a directory it has opened and checked, through
//! /proc/self/fd/<dir>/<name>, so swapping a path component for a symlink
//! after the check cannot redirect the bind. A lock file next to the socket
//! makes stale-socket cleanup safe across concurrent listener restarts. In
//! a directory others can write to, the sticky bit is required, so the
//! socket and lock file cannot be removed or swapped by them between a
//! check and the unlink that follows it.

const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");

/// Who may connect (listener side) or be connected to (client side).
/// Peers are identified by the credentials the kernel recorded for the
/// socket, as seen from this process's user namespace. PIDs are never used.
pub const Policy = struct {
    /// Allowed user IDs. Empty means only this process's effective UID.
    uids: []const u32 = &.{},
    /// Allowed group IDs (the peer's primary group).
    gids: []const u32 = &.{},

    /// The kernel's overflow UID/GID: what IDs unmapped in this user
    /// namespace show up as, e.g. from a container with a different mapping.
    pub const overflow_id = 65534;

    pub fn allows(p: Policy, cred: sys.ucred) bool {
        if (std.mem.indexOfScalar(u32, p.uids, cred.uid) != null) return true;
        if (std.mem.indexOfScalar(u32, p.gids, cred.gid) != null) return true;
        if (p.uids.len == 0 and p.gids.len == 0) {
            return cred.uid == linux.geteuid() and cred.uid != overflow_id;
        }
        return false;
    }
};

pub const max_path = 107;

pub const Address = struct {
    addr: linux.sockaddr.un,
    len: linux.socklen_t,

    pub fn init(path: []const u8) error{InvalidPath}!Address {
        if (path.len == 0 or path.len > max_path or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;
        var a: Address = .{ .addr = .{ .path = @splat(0) }, .len = undefined };
        @memcpy(a.addr.path[0..path.len], path);
        a.len = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
        return a;
    }
};

pub const BindError = error{
    InvalidPath,
    /// The directory is a symlink, not a directory, owned by another
    /// non-root user, or writable by group/others while that is not allowed
    /// or without the sticky bit; the lock file is not a regular file of
    /// ours; or something other than our own stale socket holds the name.
    UnsafePath,
    AddressInUse,
    AccessDenied,
    SystemResources,
    Unexpected,
};

pub const BindOptions = struct {
    /// Mode of the socket file. Connecting needs write permission on it.
    mode: linux.mode_t = 0o600,
    /// Allow a directory writable by group or others. It must have the
    /// sticky bit (like /tmp), so they cannot remove or replace this
    /// listener's socket and lock file. They can still squat the name before
    /// it is bound (a denial of service), though peer credentials decide
    /// who gets a session.
    allow_shared_directory: bool = false,
    backlog: u32 = 1024,
};

/// A bound, listening socket and the state needed to remove it safely.
pub const Bound = struct {
    fd: sys.fd_t,
    dir: sys.fd_t,
    lock: sys.fd_t,
    name: [max_path + 1:0]u8,
    ino: u64,

    /// Closes the socket and removes its path if the path still names it.
    pub fn deinit(b: *Bound) void {
        sys.close(b.fd);
        const name: [*:0]const u8 = &b.name;
        switch (sys.statxAt(b.dir, name, linux.AT.SYMLINK_NOFOLLOW)) {
            .ok => |st| if (st.ino == b.ino and linux.S.ISSOCK(st.mode)) {
                _ = sys.unlinkat(b.dir, name);
            },
            .err => {},
        }
        // The lock file stays: removing it would let a concurrent restart
        // lock a fresh inode while another process still holds the old one.
        sys.close(b.lock);
        sys.close(b.dir);
    }
};

pub fn bindListener(path: []const u8, options: BindOptions) BindError!Bound {
    if (path.len == 0 or path[0] != '/' or path.len > max_path) return error.InvalidPath;
    const slash = std.mem.lastIndexOfScalar(u8, path, '/').?;
    const dir_path = if (slash == 0) "/" else path[0..slash];
    const name = path[slash + 1 ..];
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidPath;
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidPath;

    var b: Bound = .{ .fd = -1, .dir = -1, .lock = -1, .name = @splat(0), .ino = 0 };
    @memcpy(b.name[0..name.len], name);
    const name_z: [*:0]const u8 = &b.name;

    var dir_buf: [max_path + 1:0]u8 = @splat(0);
    @memcpy(dir_buf[0..dir_path.len], dir_path);
    b.dir = switch (sys.openat(linux.AT.FDCWD, &dir_buf, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true, .PATH = true }, 0)) {
        .ok => |fd| fd,
        .err => |e| return switch (e) {
            .NOENT, .NOTDIR, .LOOP => error.UnsafePath,
            .ACCES, .PERM => error.AccessDenied,
            else => error.SystemResources,
        },
    };
    errdefer sys.close(b.dir);
    const dir_st = switch (sys.statxAt(b.dir, "", linux.AT.EMPTY_PATH)) {
        .ok => |st| st,
        .err => return error.Unexpected,
    };
    const euid = linux.geteuid();
    if (!linux.S.ISDIR(dir_st.mode)) return error.UnsafePath;
    if (dir_st.uid != euid and dir_st.uid != 0) return error.UnsafePath;
    const shared = dir_st.mode & 0o022 != 0;
    if (shared and (!options.allow_shared_directory or dir_st.mode & linux.S.ISVTX == 0)) return error.UnsafePath;

    // Everything below goes through the checked directory descriptor; bind
    // has no *at form, so it uses the descriptor's /proc path.
    var via_buf: [max_path + 1]u8 = undefined;
    const via = std.fmt.bufPrint(&via_buf, "/proc/self/fd/{d}/{s}", .{ b.dir, name }) catch return error.InvalidPath;
    var lock_buf: [max_path + 8:0]u8 = @splat(0);
    _ = std.fmt.bufPrint(&lock_buf, "{s}.lock", .{name}) catch unreachable;

    b.lock = switch (sys.openat(b.dir, &lock_buf, .{ .ACCMODE = .RDWR, .CREAT = true, .NOFOLLOW = true, .CLOEXEC = true }, 0o600)) {
        .ok => |fd| fd,
        .err => |e| return switch (e) {
            .ACCES, .PERM => error.AccessDenied,
            .LOOP, .ISDIR => error.UnsafePath,
            .NAMETOOLONG => error.InvalidPath,
            else => error.SystemResources,
        },
    };
    errdefer sys.close(b.lock);
    // The lock only excludes other listeners if nobody else can replace it.
    switch (sys.statxAt(b.lock, "", linux.AT.EMPTY_PATH)) {
        .ok => |st| if (!linux.S.ISREG(st.mode) or st.uid != euid) return error.UnsafePath,
        .err => return error.Unexpected,
    }
    switch (sys.flock(b.lock, sys.LOCK_EX | sys.LOCK_NB)) {
        .SUCCESS => {},
        .AGAIN => return error.AddressInUse,
        else => return error.SystemResources,
    }

    // Holding the lock, anything at the name is a leftover of a listener
    // that did not clean up. Only our own sockets are removed.
    switch (sys.statxAt(b.dir, name_z, linux.AT.SYMLINK_NOFOLLOW)) {
        .ok => |st| {
            if (!linux.S.ISSOCK(st.mode) or st.uid != euid) return error.UnsafePath;
            switch (sys.unlinkat(b.dir, name_z)) {
                .SUCCESS, .NOENT => {},
                else => return error.UnsafePath,
            }
        },
        .err => |e| if (e != .NOENT) return error.Unexpected,
    }

    const address = try Address.init(via);
    b.fd = switch (sys.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0)) {
        .ok => |fd| fd,
        .err => return error.SystemResources,
    };
    errdefer sys.close(b.fd);
    switch (sys.bind(b.fd, &address.addr, address.len)) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ACCES, .PERM => return error.AccessDenied,
        .NOENT => return error.UnsafePath,
        else => return error.SystemResources,
    }
    errdefer switch (sys.statxAt(b.dir, name_z, linux.AT.SYMLINK_NOFOLLOW)) {
        .ok => |st| if (linux.S.ISSOCK(st.mode) and st.uid == euid) {
            _ = sys.unlinkat(b.dir, name_z);
        },
        .err => {},
    };
    // Nobody can connect before listen(), so the mode is final before the
    // socket accepts anything. In a shared directory the name may have been
    // swapped since bind, so pin the node, check it is our socket, and chmod
    // that node rather than whatever the name resolves to.
    const node = switch (sys.openat(b.dir, name_z, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0)) {
        .ok => |fd| fd,
        .err => return error.UnsafePath,
    };
    defer sys.close(node);
    const node_st = switch (sys.statxAt(node, "", linux.AT.EMPTY_PATH)) {
        .ok => |st| st,
        .err => return error.Unexpected,
    };
    if (!linux.S.ISSOCK(node_st.mode) or node_st.uid != euid) return error.UnsafePath;
    var node_buf: [32:0]u8 = @splat(0);
    _ = std.fmt.bufPrint(&node_buf, "/proc/self/fd/{d}", .{node}) catch unreachable;
    if (sys.fchmodat(linux.AT.FDCWD, &node_buf, options.mode) != .SUCCESS) return error.Unexpected;
    b.ino = node_st.ino;
    if (sys.listen(b.fd, options.backlog) != .SUCCESS) return error.SystemResources;
    return b;
}

test "policy defaults to own uid and refuses overflow id" {
    const me = linux.geteuid();
    const p: Policy = .{};
    try std.testing.expect(p.allows(.{ .pid = 1, .uid = me, .gid = 12345 }));
    try std.testing.expect(!p.allows(.{ .pid = 1, .uid = me +% 1, .gid = 12345 }));
    try std.testing.expect(!p.allows(.{ .pid = 1, .uid = Policy.overflow_id, .gid = 0 }));
    const by_gid: Policy = .{ .gids = &.{4242} };
    try std.testing.expect(by_gid.allows(.{ .pid = 1, .uid = 999999, .gid = 4242 }));
    try std.testing.expect(!by_gid.allows(.{ .pid = 1, .uid = me, .gid = 1 }));
}

test "address rejects bad paths" {
    try std.testing.expectError(error.InvalidPath, Address.init(""));
    try std.testing.expectError(error.InvalidPath, Address.init("a\x00b"));
    try std.testing.expectError(error.InvalidPath, Address.init(&(@as([108]u8, @splat('a')))));
    _ = try Address.init("/tmp/x.sock");
}
