//! The C ABI declared in include/iris.h. Types come from the translated
//! header, so the two cannot drift apart.

const std = @import("std");
const iris = @import("iris");
const h = @import("iris_h");

const gpa = std.heap.c_allocator;
const Loop = iris.Loop;

fn loopOf(p: ?*h.iris_loop) ?*Loop {
    return @ptrCast(@alignCast(p));
}

fn constLoopOf(p: ?*const h.iris_loop) ?*const Loop {
    return @ptrCast(@alignCast(p));
}

fn status(err: anyerror) c_int {
    return switch (err) {
        error.InvalidOptions, error.InvalidPath, error.InvalidServerName, error.InvalidArgument => h.IRIS_E_INVALID_ARGUMENT,
        error.InvalidHandle => h.IRIS_E_INVALID_HANDLE,
        error.OutOfMemory => h.IRIS_E_NO_MEMORY,
        error.WouldBlock => h.IRIS_E_WOULD_BLOCK,
        error.NotOpen => h.IRIS_E_NOT_OPEN,
        error.Closed => h.IRIS_E_CLOSED,
        error.MessageTooLarge => h.IRIS_E_MESSAGE_TOO_LARGE,
        error.AddressInUse => h.IRIS_E_ADDRESS_IN_USE,
        error.AccessDenied => h.IRIS_E_ACCESS_DENIED,
        error.UnsafePath => h.IRIS_E_UNSAFE_PATH,
        error.ConnectionRefused => h.IRIS_E_CONNECTION_REFUSED,
        error.NotFound => h.IRIS_E_NOT_FOUND,
        error.Unauthorized => h.IRIS_E_UNAUTHORIZED,
        error.NetworkUnreachable => h.IRIS_E_UNREACHABLE,
        error.TooManyConnections => h.IRIS_E_TOO_MANY_CONNECTIONS,
        error.InvalidCertificate => h.IRIS_E_INVALID_CERTIFICATE,
        error.InvalidKey => h.IRIS_E_INVALID_KEY,
        error.InvalidTrustRoots => h.IRIS_E_INVALID_TRUST_ROOTS,
        error.NoAuthorizationRule => h.IRIS_E_NO_AUTHORIZATION_RULE,
        error.CryptoInit => h.IRIS_E_CRYPTO,
        error.AddressUnavailable => h.IRIS_E_ADDRESS_UNAVAILABLE,
        else => h.IRIS_E_SYSTEM,
    };
}

/// Copies a caller's versioned options struct. Null means all defaults. A
/// larger struct from a newer header is accepted only if the fields this
/// library does not know are zero, so a requested option is never silently
/// ignored. ABI 1 structs are the smallest accepted; when fields are added,
/// this minimum stays at the ABI 1 size and missing fields read as zero.
fn readOptions(comptime T: type, p: ?*const T) error{InvalidArgument}!T {
    var v = std.mem.zeroes(T);
    const ptr = p orelse return v;
    if (ptr.struct_size < @sizeOf(T)) return error.InvalidArgument;
    const bytes: [*]const u8 = @ptrCast(ptr);
    if (ptr.struct_size > @sizeOf(T)) {
        for (bytes[@sizeOf(T)..ptr.struct_size]) |b| if (b != 0) return error.InvalidArgument;
    }
    const n = @min(ptr.struct_size, @sizeOf(T));
    @memcpy(std.mem.asBytes(&v)[0..n], bytes[0..n]);
    v.struct_size = @sizeOf(T);
    return v;
}

fn assertSameLayout(comptime A: type, comptime B: type) void {
    std.debug.assert(@sizeOf(A) == @sizeOf(B));
    for (@typeInfo(A).@"struct".field_names) |name| std.debug.assert(@offsetOf(A, name) == @offsetOf(B, name));
}

fn orDefault(value: anytype, default: @TypeOf(value)) @TypeOf(value) {
    return if (value == 0) default else value;
}

fn connOptions(p: ?*const h.iris_conn_options) error{InvalidArgument}!iris.ConnOptions {
    const o = try readOptions(h.iris_conn_options, p);
    const d: iris.ConnOptions = .{};
    const off = std.math.maxInt(u32);
    return .{
        .max_message = orDefault(o.max_message, d.max_message),
        .send_high_watermark = orDefault(o.send_high_watermark, d.send_high_watermark),
        .send_low_watermark = if (o.send_low_watermark == 0 and o.send_high_watermark != 0)
            @min(d.send_low_watermark, o.send_high_watermark)
        else
            orDefault(o.send_low_watermark, d.send_low_watermark),
        .handshake_timeout_ms = orDefault(o.handshake_timeout_ms, d.handshake_timeout_ms),
        .idle_timeout_ms = if (o.idle_timeout_ms == off) 0 else orDefault(o.idle_timeout_ms, d.idle_timeout_ms),
        .heartbeat_ms = if (o.heartbeat_ms == off) 0 else orDefault(o.heartbeat_ms, d.heartbeat_ms),
        .frame_timeout_ms = orDefault(o.frame_timeout_ms, d.frame_timeout_ms),
        .write_timeout_ms = orDefault(o.write_timeout_ms, d.write_timeout_ms),
        .drain_timeout_ms = orDefault(o.drain_timeout_ms, d.drain_timeout_ms),
        .tcp_nodelay = o.tcp_delay == 0,
        .tcp_keepalive_idle_s = if (o.tcp_keepalive_idle_s == off) 0 else orDefault(o.tcp_keepalive_idle_s, d.tcp_keepalive_idle_s),
        .tcp_keepalive_interval_s = orDefault(o.tcp_keepalive_interval_s, d.tcp_keepalive_interval_s),
        .tcp_keepalive_count = orDefault(o.tcp_keepalive_count, d.tcp_keepalive_count),
        .send_buffer_bytes = o.send_buffer_bytes,
        .receive_buffer_bytes = o.receive_buffer_bytes,
    };
}

fn unixPolicy(p: ?*const h.iris_unix_policy) error{InvalidArgument}!iris.UnixPolicy {
    const policy = p orelse return .{};
    return .{
        .uids = try slice(u32, policy.uids, policy.uid_count),
        .gids = try slice(u32, policy.gids, policy.gid_count),
    };
}

fn slice(comptime T: type, ptr: ?[*]const T, len: usize) error{InvalidArgument}![]const T {
    if (len == 0) return &.{};
    return (ptr orelse return error.InvalidArgument)[0..len];
}

fn cString(p: ?[*:0]const u8) error{InvalidArgument}![]const u8 {
    return std.mem.span(p orelse return error.InvalidArgument);
}

fn ipAddress(host: ?[*:0]const u8, port: u16) error{InvalidArgument}!std.Io.net.IpAddress {
    return std.Io.net.IpAddress.parse(try cString(host), port) catch error.InvalidArgument;
}

fn tlsOf(p: ?*h.iris_tls) ?*iris.tls.Context {
    return @ptrCast(@alignCast(p));
}

fn tcpSecurity(tls: ?*h.iris_tls, flags: u32) error{InvalidArgument}!iris.Security {
    if (tlsOf(tls)) |ctx| {
        if (flags & h.IRIS_TCP_INSECURE_PLAINTEXT != 0) return error.InvalidArgument;
        return .{ .tls = ctx };
    }
    if (flags & h.IRIS_TCP_INSECURE_PLAINTEXT == 0) return error.InvalidArgument;
    return .insecure_plaintext;
}

fn result(r: anyerror!void) c_int {
    r catch |err| return status(err);
    return h.IRIS_OK;
}

// ---------------------------------------------------------------------------

export fn iris_abi_version() u32 {
    return h.IRIS_ABI_VERSION;
}

export fn iris_status_string(code: c_int) [*:0]const u8 {
    return switch (code) {
        h.IRIS_OK => "ok",
        h.IRIS_E_INVALID_ARGUMENT => "invalid argument",
        h.IRIS_E_INVALID_HANDLE => "invalid handle",
        h.IRIS_E_NO_MEMORY => "out of memory",
        h.IRIS_E_WOULD_BLOCK => "send queue full",
        h.IRIS_E_NOT_OPEN => "connection not open yet",
        h.IRIS_E_CLOSED => "connection closed",
        h.IRIS_E_MESSAGE_TOO_LARGE => "message too large",
        h.IRIS_E_SYSTEM => "system error",
        h.IRIS_E_ADDRESS_IN_USE => "address in use",
        h.IRIS_E_ACCESS_DENIED => "access denied",
        h.IRIS_E_UNSAFE_PATH => "unsafe socket path",
        h.IRIS_E_CONNECTION_REFUSED => "connection refused",
        h.IRIS_E_NOT_FOUND => "not found",
        h.IRIS_E_UNAUTHORIZED => "peer not authorized",
        h.IRIS_E_UNREACHABLE => "network unreachable",
        h.IRIS_E_TOO_MANY_CONNECTIONS => "too many connections",
        h.IRIS_E_INVALID_CERTIFICATE => "invalid certificate",
        h.IRIS_E_INVALID_KEY => "invalid private key",
        h.IRIS_E_INVALID_TRUST_ROOTS => "invalid trust roots",
        h.IRIS_E_NO_AUTHORIZATION_RULE => "no authorization rule",
        h.IRIS_E_CRYPTO => "crypto initialization failed",
        h.IRIS_E_ADDRESS_UNAVAILABLE => "address unavailable",
        else => "unknown status",
    };
}

export fn iris_loop_create(options: ?*const h.iris_loop_options, out: ?*?*h.iris_loop) c_int {
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    const o = readOptions(h.iris_loop_options, options) catch return h.IRIS_E_INVALID_ARGUMENT;
    const d: iris.Options = .{};
    const loop = Loop.init(gpa, .{
        .max_connections = orDefault(o.max_connections, d.max_connections),
        .max_handshakes = orDefault(o.max_handshakes, d.max_handshakes),
        .max_handshakes_per_source = orDefault(o.max_handshakes_per_source, d.max_handshakes_per_source),
        .max_events_per_poll = orDefault(o.max_events_per_poll, d.max_events_per_poll),
        .buffer_size = orDefault(o.buffer_size, d.buffer_size),
        .pooled_buffers = orDefault(o.pooled_buffers, d.pooled_buffers),
        .sweep_interval_ms = orDefault(o.sweep_interval_ms, d.sweep_interval_ms),
        .accept_batch = orDefault(o.accept_batch, d.accept_batch),
        .max_send_queue_bytes = orDefault(o.max_send_queue_bytes, d.max_send_queue_bytes),
        .max_receive_buffer_bytes = orDefault(o.max_receive_buffer_bytes, d.max_receive_buffer_bytes),
        .handshakes_per_poll = orDefault(o.handshakes_per_poll, d.handshakes_per_poll),
    }) catch |err| return status(err);
    dst.* = @ptrCast(loop);
    return h.IRIS_OK;
}

export fn iris_loop_destroy(loop: ?*h.iris_loop) void {
    if (loopOf(loop)) |l| l.deinit();
}

export fn iris_poll(loop: ?*h.iris_loop, timeout_ms: i32) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    l.poll(timeout_ms);
    return h.IRIS_OK;
}

export fn iris_wake(loop: ?*h.iris_loop) void {
    if (loopOf(loop)) |l| l.wake();
}

export fn iris_loop_fd(loop: ?*const h.iris_loop) c_int {
    const l = constLoopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    return l.pollFd();
}

export fn iris_loop_timeout_ms(loop: ?*const h.iris_loop) i32 {
    const l = constLoopOf(loop) orelse return -1;
    return l.timeoutMs();
}

export fn iris_flush(loop: ?*h.iris_loop) void {
    if (loopOf(loop)) |l| l.flush();
}

export fn iris_shutdown(loop: ?*h.iris_loop) void {
    if (loopOf(loop)) |l| l.shutdown();
}

export fn iris_connection_count(loop: ?*const h.iris_loop) u32 {
    const l = constLoopOf(loop) orelse return 0;
    return l.connectionCount();
}

export fn iris_loop_stats(loop: ?*const h.iris_loop, out: ?*h.iris_stats, size: usize) c_int {
    const l = constLoopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    comptime assertSameLayout(h.iris_stats, iris.Stats);
    const s = l.getStats();
    const n = @min(size, @sizeOf(h.iris_stats));
    @memcpy(@as([*]u8, @ptrCast(dst))[0..n], std.mem.asBytes(&s)[0..n]);
    return h.IRIS_OK;
}

export fn iris_tls_create(options: ?*const h.iris_tls_options, out: ?*?*h.iris_tls) c_int {
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const o = readOptions(h.iris_tls_options, options) catch |err| break :blk err;
        const ctx = tlsCreate(o) catch |err| break :blk err;
        dst.* = @ptrCast(ctx);
    });
}

fn tlsCreate(o: h.iris_tls_options) !*iris.tls.Context {
    if (o.role > 1) return error.InvalidArgument;
    const names_c = try slice([*c]const u8, @ptrCast(o.names), o.name_count);
    const names = try gpa.alloc([]const u8, names_c.len);
    defer gpa.free(names);
    for (names, names_c) |*dst, src| dst.* = try cString(src);
    const pins: []const [32]u8 = @ptrCast(try slice([32]u8, @ptrCast(o.spki_sha256), o.spki_count));
    return iris.tls.Context.create(gpa, .{
        .role = if (o.role == h.IRIS_TLS_SERVER) .server else .client,
        .ca_pem = try slice(u8, @ptrCast(o.ca_pem), o.ca_pem_len),
        .cert_pem = try slice(u8, @ptrCast(o.cert_pem), o.cert_pem_len),
        .key_pem = try slice(u8, @ptrCast(o.key_pem), o.key_pem_len),
        .server_name = if (o.server_name) |n| std.mem.span(n) else null,
        .authorization = .{
            .any_verified = o.allow_any_verified != 0,
            .names = names,
            .spki_sha256 = pins,
            .callback = @ptrCast(o.authorize),
            .callback_ctx = o.authorize_ctx,
        },
        .rekey_blocks = orDefault(o.rekey_blocks, iris.tls.max_rekey_blocks),
    });
}

export fn iris_tls_release(tls: ?*h.iris_tls) void {
    if (tlsOf(tls)) |ctx| ctx.release();
}

export fn iris_listen_unix(
    loop: ?*h.iris_loop,
    path: ?[*:0]const u8,
    policy: ?*const h.iris_unix_policy,
    bind: ?*const h.iris_unix_bind,
    options: ?*const h.iris_conn_options,
    out: ?*h.iris_listener,
) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const b = readOptions(h.iris_unix_bind, bind) catch |err| break :blk err;
        const listener = l.listen(.{
            .endpoint = .{ .unix = cString(path) catch |err| break :blk err },
            .security = .{ .unix = unixPolicy(policy) catch |err| break :blk err },
            .conn = connOptions(options) catch |err| break :blk err,
            .unix = .{ .mode = orDefault(b.mode, 0o600), .allow_shared_directory = b.allow_shared_directory != 0 },
            .backlog = orDefault(b.backlog, 1024),
        }) catch |err| break :blk err;
        dst.* = @backingInt(listener);
    });
}

export fn iris_listen_tcp(
    loop: ?*h.iris_loop,
    host: ?[*:0]const u8,
    port: u16,
    tls: ?*h.iris_tls,
    flags: u32,
    options: ?*const h.iris_conn_options,
    out: ?*h.iris_listener,
) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const listener = l.listen(.{
            .endpoint = .{ .tcp = ipAddress(host, port) catch |err| break :blk err },
            .security = tcpSecurity(tls, flags) catch |err| break :blk err,
            .conn = connOptions(options) catch |err| break :blk err,
            .reuse_port = flags & h.IRIS_TCP_REUSE_PORT != 0,
            .ipv6_only = flags & h.IRIS_TCP_DUAL_STACK == 0,
        }) catch |err| break :blk err;
        dst.* = @backingInt(listener);
    });
}

export fn iris_listen_fd(
    loop: ?*h.iris_loop,
    fd: c_int,
    policy: ?*const h.iris_unix_policy,
    tls: ?*h.iris_tls,
    flags: u32,
    options: ?*const h.iris_conn_options,
    out: ?*h.iris_listener,
) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    if (fd < 0) return h.IRIS_E_INVALID_ARGUMENT;
    if (policy != null and (tls != null or flags != 0)) return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const security: iris.Security = if (policy != null)
            .{ .unix = unixPolicy(policy) catch |err| break :blk err }
        else
            tcpSecurity(tls, flags) catch |err| break :blk err;
        const listener = l.listen(.{
            .endpoint = .{ .inherit = fd },
            .security = security,
            .conn = connOptions(options) catch |err| break :blk err,
        }) catch |err| break :blk err;
        dst.* = @backingInt(listener);
    });
}

export fn iris_listener_close(loop: ?*h.iris_loop, listener: h.iris_listener) void {
    if (loopOf(loop)) |l| l.closeListener(@fromBackingInt(@intCast(listener)));
}

export fn iris_listener_fd(loop: ?*h.iris_loop, listener: h.iris_listener) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    return l.listenerFd(@fromBackingInt(@intCast(listener))) orelse h.IRIS_E_INVALID_HANDLE;
}

export fn iris_listener_port(loop: ?*h.iris_loop, listener: h.iris_listener, out: ?*u16) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    const handle: iris.Listener = @fromBackingInt(@intCast(listener));
    const address = l.listenerAddress(handle) orelse
        return if (l.listenerFd(handle) == null) h.IRIS_E_INVALID_HANDLE else h.IRIS_E_INVALID_ARGUMENT;
    dst.* = address.getPort();
    return h.IRIS_OK;
}

export fn iris_connect_unix(
    loop: ?*h.iris_loop,
    path: ?[*:0]const u8,
    policy: ?*const h.iris_unix_policy,
    options: ?*const h.iris_conn_options,
    user: u64,
    out: ?*h.iris_conn,
) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const conn = l.connect(.{
            .endpoint = .{ .unix = cString(path) catch |err| break :blk err },
            .security = .{ .unix = unixPolicy(policy) catch |err| break :blk err },
            .conn = connOptions(options) catch |err| break :blk err,
            .user = user,
        }) catch |err| break :blk err;
        dst.* = @backingInt(conn);
    });
}

export fn iris_connect_tcp(
    loop: ?*h.iris_loop,
    host: ?[*:0]const u8,
    port: u16,
    tls: ?*h.iris_tls,
    flags: u32,
    options: ?*const h.iris_conn_options,
    user: u64,
    out: ?*h.iris_conn,
) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    return result(blk: {
        const conn = l.connect(.{
            .endpoint = .{ .tcp = ipAddress(host, port) catch |err| break :blk err },
            .security = tcpSecurity(tls, flags) catch |err| break :blk err,
            .conn = connOptions(options) catch |err| break :blk err,
            .user = user,
        }) catch |err| break :blk err;
        dst.* = @backingInt(conn);
    });
}

export fn iris_send(loop: ?*h.iris_loop, conn: h.iris_conn, data: ?*const anyopaque, len: usize, seq: ?*u64) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const bytes: []const u8 = if (len == 0) &.{} else @as([*]const u8, @ptrCast(data orelse return h.IRIS_E_INVALID_ARGUMENT))[0..len];
    const n = l.send(@fromBackingInt(@intCast(conn)), bytes) catch |err| return status(err);
    if (seq) |s| s.* = n;
    return h.IRIS_OK;
}

export fn iris_close(loop: ?*h.iris_loop, conn: h.iris_conn, mode: c_int) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    if (mode != h.IRIS_CLOSE_MODE_GRACEFUL and mode != h.IRIS_CLOSE_MODE_ABORT) return h.IRIS_E_INVALID_ARGUMENT;
    if (l.delivery(@fromBackingInt(@intCast(conn))) == null) return h.IRIS_E_INVALID_HANDLE;
    l.close(@fromBackingInt(@intCast(conn)), if (mode == h.IRIS_CLOSE_MODE_ABORT) .abort else .graceful);
    return h.IRIS_OK;
}

export fn iris_set_paused(loop: ?*h.iris_loop, conn: h.iris_conn, paused: c_int) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    if (l.delivery(@fromBackingInt(@intCast(conn))) == null) return h.IRIS_E_INVALID_HANDLE;
    l.setPaused(@fromBackingInt(@intCast(conn)), paused != 0);
    return h.IRIS_OK;
}

export fn iris_set_user(loop: ?*h.iris_loop, conn: h.iris_conn, user: u64) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    if (l.delivery(@fromBackingInt(@intCast(conn))) == null) return h.IRIS_E_INVALID_HANDLE;
    l.setUser(@fromBackingInt(@intCast(conn)), user);
    return h.IRIS_OK;
}

export fn iris_queued(loop: ?*h.iris_loop, conn: h.iris_conn, out: ?*u32) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    dst.* = l.queued(@fromBackingInt(@intCast(conn))) orelse return h.IRIS_E_INVALID_HANDLE;
    return h.IRIS_OK;
}

fn delivery(d: iris.Delivery) h.iris_delivery {
    return .{ .accepted = d.accepted, .transmitted = d.transmitted, .acknowledged = d.acknowledged, .received = d.received };
}

export fn iris_delivery_info(loop: ?*h.iris_loop, conn: h.iris_conn, out: ?*h.iris_delivery) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    dst.* = delivery(l.delivery(@fromBackingInt(@intCast(conn))) orelse return h.IRIS_E_INVALID_HANDLE);
    return h.IRIS_OK;
}

export fn iris_peer_info(loop: ?*h.iris_loop, conn: h.iris_conn, out: ?*h.iris_peer) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    const peer = l.peer(@fromBackingInt(@intCast(conn))) orelse
        return if (l.delivery(@fromBackingInt(@intCast(conn))) == null) h.IRIS_E_INVALID_HANDLE else h.IRIS_E_NOT_OPEN;
    dst.* = std.mem.zeroes(h.iris_peer);
    switch (peer) {
        .unix => |cred| {
            dst.kind = h.IRIS_PEER_UNIX;
            dst.pid = cred.pid;
            dst.uid = cred.uid;
            dst.gid = cred.gid;
        },
        .tls => |t| {
            dst.kind = h.IRIS_PEER_TLS;
            setAddress(dst, t.address);
            comptime assertSameLayout(h.iris_tls_peer, iris.tls.Peer);
            @memcpy(std.mem.asBytes(&dst.tls), std.mem.asBytes(&t.identity));
        },
        .plaintext => |address| {
            dst.kind = h.IRIS_PEER_PLAINTEXT;
            setAddress(dst, address);
        },
    }
    return h.IRIS_OK;
}

fn setAddress(dst: *h.iris_peer, address: std.Io.net.IpAddress) void {
    var w: std.Io.Writer = .fixed(@as([*]u8, @ptrCast(&dst.address))[0 .. dst.address.len - 1]);
    switch (address) {
        .ip4 => |ip| w.print("{d}.{d}.{d}.{d}", .{ ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3] }) catch {},
        .ip6 => |ip| {
            const unresolved: std.Io.net.Ip6Address.Unresolved = .{ .bytes = ip.bytes, .interface_name = null };
            w.print("{f}", .{unresolved}) catch {};
        },
    }
    dst.port = address.getPort();
}

export fn iris_next(loop: ?*h.iris_loop, out: ?*h.iris_event) c_int {
    const l = loopOf(loop) orelse return h.IRIS_E_INVALID_ARGUMENT;
    const dst = out orelse return h.IRIS_E_INVALID_ARGUMENT;
    const ev = l.next() orelse return 0;
    dst.* = std.mem.zeroes(h.iris_event);
    switch (ev) {
        .opened => |o| {
            dst.type = h.IRIS_EVENT_OPENED;
            dst.conn = @backingInt(o.conn);
            dst.user = o.user;
            dst.listener = if (o.listener) |li| @backingInt(li) else 0;
        },
        .message => |m| {
            dst.type = h.IRIS_EVENT_MESSAGE;
            dst.conn = @backingInt(m.conn);
            dst.user = m.user;
            dst.data = m.data.ptr;
            dst.len = m.data.len;
            dst.seq = m.seq;
        },
        .writable => |w| {
            dst.type = h.IRIS_EVENT_WRITABLE;
            dst.conn = @backingInt(w.conn);
            dst.user = w.user;
        },
        .closed => |c| {
            dst.type = h.IRIS_EVENT_CLOSED;
            dst.conn = @backingInt(c.conn);
            dst.user = c.user;
            dst.reason = @backingInt(c.reason);
            dst.code = c.code;
            dst.delivery = delivery(c.delivery);
        },
    }
    return 1;
}

comptime {
    // The close reasons in the header must match the Zig enum.
    for (std.enums.values(iris.CloseReason)) |reason| {
        const name = @tagName(reason);
        var upper: [name.len]u8 = undefined;
        _ = std.ascii.upperString(&upper, name);
        if (@field(h, "IRIS_CLOSE_" ++ upper) != @backingInt(reason)) @compileError("close reason mismatch: " ++ name);
    }
}
