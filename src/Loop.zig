//! Single-threaded event loop for listeners and connections. Only `wake` is
//! thread-safe. Call `poll`, then `next` until it returns null. For
//! parallelism run one loop per core and share sockets via
//! `ListenOptions.endpoint`.

const std = @import("std");
const linux = std.os.linux;
const Allocator = std.mem.Allocator;
const sys = @import("sys.zig");
const frame = @import("frame.zig");
const tls = @import("tls.zig");
const unix = @import("unix.zig");
const Buffer = @import("Buffer.zig");
const IpAddress = std.Io.net.IpAddress;

const Loop = @This();

/// A connection handle. Stale handles are detected, never reused.
pub const Conn = enum(u64) { _ };
pub const Listener = enum(u64) { _ };

pub const Options = struct {
    /// Connections this loop holds at once, open or not. At the limit,
    /// listeners stop accepting until a connection closes.
    max_connections: u32 = 16384,
    max_handshakes: u32 = 1024,
    /// Of those, accepted over TCP from one source: an IPv4 address or an
    /// IPv6 /64 (IPv4-mapped addresses count as IPv4). Connections over the
    /// limit are closed at once. Raise it for many clients behind one NAT.
    max_handshakes_per_source: u32 = 64,
    /// Events `next` returns per `poll`, bounding the work one iteration
    /// does before timers and new readiness are looked at again.
    max_events_per_poll: u32 = 4096,
    /// One TLS plaintext record of payload, its DATA header and a cumulative ACK.
    buffer_size: u32 = (16 << 10) + 2 * frame.header_len + frame.ack_len,
    pooled_buffers: u32 = 1024,
    /// Bytes queued for sending across all connections before every send
    /// is refused with `error.WouldBlock`.
    /// Active send buffer capacity also stops admission at twice this value.
    max_send_queue_bytes: usize = 512 << 20,
    /// Receive buffer memory across all connections. Connections that would
    /// exceed it stop reading until memory is released.
    max_receive_buffer_bytes: usize = 512 << 20,
    sweep_interval_ms: u32 = 100,
    accept_batch: u32 = 64,
    /// TLS handshake steps per `poll`. Each can cost a millisecond of key
    /// exchange and signature work, so this bounds how long a burst of new
    /// connections can delay traffic on open ones.
    handshakes_per_poll: u32 = 16,

    fn validate(o: Options) error{InvalidOptions}!void {
        for ([_]u32{ o.max_connections, o.max_handshakes, o.max_handshakes_per_source, o.max_events_per_poll, o.buffer_size, o.sweep_interval_ms, o.accept_batch, o.handshakes_per_poll }) |v| {
            if (v == 0) return error.InvalidOptions;
        }
        if (o.max_send_queue_bytes == 0 or o.max_receive_buffer_bytes < o.buffer_size) return error.InvalidOptions;
    }
};

pub const ConnOptions = struct {
    /// Largest message accepted from the peer, at most `frame.max_payload`.
    max_message: u32 = 1 << 20,
    /// Sends are refused once this many bytes are queued (at most
    /// `max_send_watermark`)...
    send_high_watermark: u32 = 256 << 10,
    /// ...and a `writable` event follows once the queue drains to this.
    send_low_watermark: u32 = 64 << 10,
    /// From creation until the session is open (TLS and preface included).
    handshake_timeout_ms: u32 = 10_000,
    /// Close when nothing arrives for this long; 0 disables.
    idle_timeout_ms: u32 = 45_000,
    /// Send a ping when nothing arrived for this long; 0 disables.
    heartbeat_ms: u32 = 15_000,
    frame_timeout_ms: u32 = 30_000,
    /// Close when queued data makes no progress for this long.
    write_timeout_ms: u32 = 30_000,
    drain_timeout_ms: u32 = 5_000,
    tcp_nodelay: bool = true,
    /// TCP keepalive probe timing in seconds; idle 0 disables keepalive.
    tcp_keepalive_idle_s: u32 = 30,
    tcp_keepalive_interval_s: u32 = 10,
    tcp_keepalive_count: u32 = 3,
    send_buffer_bytes: u32 = 0,
    receive_buffer_bytes: u32 = 0,

    pub const max_send_watermark = 1 << 30;

    fn validate(o: ConnOptions) error{InvalidOptions}!void {
        if (o.max_message == 0 or o.max_message > frame.max_payload) return error.InvalidOptions;
        // The send queue plus one largest frame must fit in a u32.
        if (o.send_high_watermark == 0 or o.send_high_watermark > max_send_watermark or o.send_low_watermark > o.send_high_watermark)
            return error.InvalidOptions;
        // Socket options take a C int.
        const int_max = std.math.maxInt(c_int);
        for ([_]u32{ o.tcp_keepalive_idle_s, o.tcp_keepalive_interval_s, o.tcp_keepalive_count, o.send_buffer_bytes, o.receive_buffer_bytes }) |v| {
            if (v > int_max) return error.InvalidOptions;
        }
        if (o.handshake_timeout_ms == 0 or o.frame_timeout_ms == 0 or o.write_timeout_ms == 0 or o.drain_timeout_ms == 0)
            return error.InvalidOptions;
    }
};

pub const Security = union(enum) {
    /// Unix sockets: kernel-reported peer credentials checked against a policy.
    unix: unix.Policy,
    /// TCP: mutual TLS 1.3. The context's role must match (server for
    /// listeners, client for connections).
    tls: *tls.Context,
    /// TCP without encryption or authentication. Only for isolated
    /// benchmarks and tests; never use it on a reachable network.
    insecure_plaintext,
};

pub const Endpoint = union(enum) {
    unix: []const u8,
    tcp: IpAddress,
    /// An already listening socket, e.g. another loop's (see
    /// `listenerFd`) or one passed by a service manager. It is duplicated;
    /// the caller keeps ownership of the original. Unix paths of inherited
    /// sockets are not removed.
    inherit: sys.fd_t,
};

pub const ListenOptions = struct {
    endpoint: Endpoint,
    security: Security,
    conn: ConnOptions = .{},
    unix: unix.BindOptions = .{},
    backlog: u32 = 1024,
    /// TCP: let several loops bind the same port, each with its own queue.
    reuse_port: bool = false,
    /// TCP over IPv6: refuse IPv4-mapped connections.
    ipv6_only: bool = true,
};

pub const ConnectOptions = struct {
    endpoint: Endpoint,
    security: Security,
    conn: ConnOptions = .{},
    user: u64 = 0,
};

pub const CloseReason = enum(u8) {
    local = 0,
    peer = 1,
    aborted = 2,
    peer_eof = 3,
    reset = 4,
    io_error = 5,
    connect_failed = 6,
    handshake_failed = 7,
    /// Authenticated, but refused by the authorization policy.
    unauthorized = 8,
    protocol_error = 9,
    message_too_large = 10,
    handshake_timeout = 11,
    idle_timeout = 12,
    frame_timeout = 13,
    write_timeout = 14,
    drain_timeout = 15,
    version_mismatch = 16,
    out_of_memory = 17,
};

/// Delivery accounting for one connection, in DATA messages. Each side
/// numbers its messages 1, 2, 3, ... in send order, so `send`'s return
/// value identifies a message on both ends.
///
/// After a close, messages up to `acknowledged` reached the peer
/// application; messages after `transmitted` never left this process; the
/// fate of those in between is unknown.
pub const Delivery = extern struct {
    accepted: u64 = 0,
    /// Messages fully handed to the kernel (or to TLS for encryption).
    transmitted: u64 = 0,
    /// Messages the peer application consumed, as reported by the peer.
    acknowledged: u64 = 0,
    received: u64 = 0,
};

pub const Event = union(enum) {
    /// Authenticated, authorized and ready for messages. Accepted
    /// connections are unknown to the application before this.
    opened: struct { conn: Conn, listener: ?Listener, user: u64 },
    /// `data` stays valid until the next `next` or `poll` call.
    message: struct { conn: Conn, user: u64, seq: u64, data: []const u8 },
    /// Sends refused with `error.WouldBlock` will now be accepted.
    writable: struct { conn: Conn, user: u64 },
    /// The handle is invalid once the next `next` or `poll` call starts.
    closed: struct { conn: Conn, user: u64, reason: CloseReason, code: u16, delivery: Delivery },
};

pub const Peer = union(enum) {
    unix: sys.ucred,
    tls: struct { identity: tls.Peer, address: IpAddress },
    plaintext: IpAddress,
};

pub const Stats = extern struct {
    connections: u64 = 0,
    handshaking: u64 = 0,
    accepted: u64 = 0,
    opened: u64 = 0,
    closed: u64 = 0,
    rejected: u64 = 0,
    accept_errors: u64 = 0,
    auth_failures: u64 = 0,
    handshake_failures: u64 = 0,
    protocol_errors: u64 = 0,
    timeouts: u64 = 0,
    messages_sent: u64 = 0,
    messages_received: u64 = 0,
    bytes_sent: u64 = 0,
    bytes_received: u64 = 0,
    send_would_block: u64 = 0,
    send_queue_bytes: u64 = 0,
    buffer_bytes: u64 = 0,
    polls: u64 = 0,
    wakeups: u64 = 0,
    source_limited: u64 = 0,
};

pub const InitError = error{ InvalidOptions, OutOfMemory, SystemResources };

const State = enum { connecting, handshake, preface, open, closing, closed };
const Transport = enum { unix, tcp };

const Link = struct {
    prev: ?*Connection = null,
    next: ?*Connection = null,
    linked: bool = false,
};

fn List(comptime field: []const u8) type {
    return struct {
        head: ?*Connection = null,
        tail: ?*Connection = null,

        const Self = @This();

        fn push(l: *Self, c: *Connection) void {
            const link = &@field(c, field);
            if (link.linked) return;
            link.* = .{ .prev = l.tail, .next = null, .linked = true };
            if (l.tail) |t| @field(t, field).next = c else l.head = c;
            l.tail = c;
        }

        fn remove(l: *Self, c: *Connection) void {
            const link = &@field(c, field);
            if (!link.linked) return;
            if (link.prev) |p| @field(p, field).next = link.next else l.head = link.next;
            if (link.next) |n| @field(n, field).prev = link.prev else l.tail = link.prev;
            link.* = .{};
        }

        fn pop(l: *Self) ?*Connection {
            const c = l.head orelse return null;
            l.remove(c);
            return c;
        }
    };
}

const Connection = struct {
    handle: u64,
    fd: sys.fd_t,
    state: State,
    transport: Transport,
    listener: ?Listener,
    user: u64,
    opts: ConnOptions,
    session: ?*tls.Session = null,
    cred: sys.ucred = undefined,
    address: ?IpAddress = null,
    /// Counted in `Loop.sources` while handshaking.
    source: ?Source = null,

    rx: Buffer = .{},
    tx: Buffer = .{},
    rx_skip: u32 = 0,
    /// While starved: the receive buffer growth it waits for.
    rx_need: usize = 0,
    /// Receive memory set aside for it when woken from the starved queue.
    rx_reserved: usize = 0,
    /// Unframed bytes (the preface) at the front of `tx`.
    tx_prefix: u32 = 0,
    /// Bytes of the frame at the front of `tx` not yet written.
    tx_frame_left: u32 = 0,
    /// Bytes of control frames in `tx`, bounded by `max_control_queued`.
    tx_control: u32 = 0,
    tx_frame_data: bool = false,
    /// Plaintext length of a TLS write that must be retried unchanged.
    tls_inflight: u32 = 0,
    peer_max: u32 = 0,

    readable: bool = false,
    writable: bool = false,
    paused: bool = false,
    /// The application has seen this connection (client, or opened).
    announced: bool = false,
    /// The last refused send hit the loop-wide queue budget.
    blocked_by_loop: bool = false,
    /// A `writable` event is queued and not yet returned by `next`.
    writable_queued: bool = false,
    /// The last sweep postponed this connection's deadlines.
    deadline_deferred: bool = false,
    ping_out: bool = false,
    pong: ?[frame.ping_len]u8 = null,
    close_queued: bool = false,
    peer_closed: bool = false,
    peer_initiated: bool = false,
    eof: bool = false,
    shut_wr: bool = false,
    close_code: u16 = 0,

    delivery: Delivery = .{},
    ack_sent: u64 = 0,
    /// When the oldest delivery not yet acknowledged arrived. Timing ACKs
    /// from deliveries, not from the previous ACK, keeps connections opened
    /// together from acknowledging in the same sweep forever.
    unacked_since: i64 = 0,

    created: i64,
    last_rx: i64,
    last_tx: i64,
    partial_since: i64 = 0,
    drain_deadline: i64 = 0,
    /// When the peer was first seen to have stopped sending (or the
    /// transport failed); only acted on while paused.
    hangup_at: i64 = 0,

    turn: u32 = 0,
    ready: Link = .{},
    dirty: Link = .{},
    blocked: Link = .{},
    starved: Link = .{},
    deferred: Link = .{},
    reap: Link = .{},

    fn idleTimeoutNs(c: *const Connection) i64 {
        return @as(i64, c.opts.idle_timeout_ms) * std.time.ns_per_ms;
    }
};

const ListenerState = struct {
    handle: u64,
    fd: sys.fd_t,
    transport: Transport,
    security: Security,
    opts: ConnOptions,
    bound: ?unix.Bound,
    /// Owned copy of a Unix policy's UIDs followed by its GIDs.
    policy_ids: []u32 = &.{},
    registered: bool = false,
    retry_at: i64 = 0,
};

/// Where a TCP connection comes from, for per-source limits: an IPv4
/// address in IPv4-mapped form, or an IPv6 /64.
const Source = [16]u8;

fn sourceOf(address: IpAddress) Source {
    var key: Source = @splat(0);
    switch (address) {
        .ip4 => |a| {
            key[10] = 0xff;
            key[11] = 0xff;
            key[12..].* = a.bytes;
        },
        .ip6 => |a| {
            const mapped = std.mem.allEqual(u8, a.bytes[0..10], 0) and a.bytes[10] == 0xff and a.bytes[11] == 0xff;
            if (mapped) key = a.bytes else key[0..8].* = a.bytes[0..8].*;
        },
    }
    return key;
}

/// Seeded per loop, so peers cannot choose addresses that collide.
const SourceContext = struct {
    seed: u64,

    pub fn hash(ctx: SourceContext, key: Source) u64 {
        return std.hash.Wyhash.hash(ctx.seed, &key);
    }

    pub fn eql(_: SourceContext, a: Source, b: Source) bool {
        return std.mem.eql(u8, &a, &b);
    }
};

const Slot = struct {
    gen: u32,
    ptr: union(enum) { free, conn: *Connection, listener: *ListenerState },
};

const max_wait_events = 256;
const messages_per_turn = 16;
/// Frames without events and reads one `next` step may process.
const frame_work_per_turn = 64;
/// Unacknowledged deliveries that trigger an ACK at the next flush; fewer
/// are acknowledged at the next sweep or close.
const ack_batch = 32;
const ack_interval_ns = std.time.ns_per_s;
/// PONGs and ACKs are not queued past this many control bytes waiting to be
/// written, so a peer that sends PINGs (or messages) but reads little cannot
/// grow the send queue past the watermark. Skipped ACKs are sent later
/// (they are cumulative); skipped PONGs are not owed.
const max_control_queued = 4096;
/// Below this a copy is cheaper than a system call per message.
const direct_send_min = 16 << 10;
const accept_backoff_ns = 100 * std.time.ns_per_ms;
/// Sweep work per `poll`: checking a connection costs 1; queueing a frame
/// or failing a connection costs `sweep_write_cost`. A pass that runs out
/// continues at the next `poll`, so periodic work for many connections
/// (timer ACKs, pings, timeouts) is interleaved with traffic instead of
/// stalling it in one burst.
const sweep_budget = 4096;
const sweep_write_cost = 64;

gpa: Allocator,
options: Options,
epfd: sys.fd_t,
wakefd: sys.fd_t,
woken: std.atomic.Value(bool) = .init(false),
slots: std.ArrayList(Slot) = .empty,
free_slots: std.ArrayList(u32) = .empty,
pool: Buffer.Pool,
events: std.ArrayList(Event) = .empty,
event_head: usize = 0,
ready: List("ready") = .{},
dirty: List("dirty") = .{},
blocked: List("blocked") = .{},
starved: List("starved") = .{},
deferred: List("deferred") = .{},
reap: List("reap") = .{},
active: ?*Connection = null,
/// The message returned last, consumed at the next `next` or `poll`.
current: ?struct { conn: *Connection, len: u32 } = null,
/// The connection whose `closed` event was returned last.
retiring: ?*Connection = null,
budget: u32 = 0,
events_left: u32,
handshake_budget: u32 = 0,
now: i64,
next_sweep: i64 = std.math.maxInt(i64),
sweep_cursor: ?usize = null,
handshaking: u32 = 0,
sources: std.HashMapUnmanaged(Source, u32, SourceContext, std.hash_map.default_max_load_percentage) = .empty,
source_ctx: SourceContext,
connections: u32 = 0,
rx_bytes: usize = 0,
rx_starved: usize = 0,
/// Receive memory set aside for connections woken from the starved queue.
rx_reserved: usize = 0,
listeners_paused: bool = false,
stats: Stats = .{},

pub fn init(gpa: Allocator, opts: Options) InitError!*Loop {
    var options = opts;
    // Keep the original 16 KiB default for tight receive budgets.
    if (options.buffer_size == (Options{}).buffer_size and options.max_receive_buffer_bytes < options.buffer_size)
        options.buffer_size = 16 << 10;
    try options.validate();
    var seed: [8]u8 = undefined;
    if (!sys.getrandom(&seed)) return error.SystemResources;
    const epfd = switch (sys.epollCreate()) {
        .ok => |fd| fd,
        .err => return error.SystemResources,
    };
    errdefer sys.close(epfd);
    const wakefd = switch (sys.eventfd()) {
        .ok => |fd| fd,
        .err => return error.SystemResources,
    };
    errdefer sys.close(wakefd);
    if (sys.epollCtl(epfd, linux.EPOLL.CTL_ADD, wakefd, linux.EPOLL.IN | linux.EPOLL.ET, 0) != .SUCCESS)
        return error.SystemResources;

    const loop = try gpa.create(Loop);
    errdefer gpa.destroy(loop);
    loop.* = .{
        .gpa = gpa,
        .options = options,
        .events_left = options.max_events_per_poll,
        .epfd = epfd,
        .wakefd = wakefd,
        .pool = try .init(gpa, @max(options.buffer_size, frame.preface_len + frame.header_len + 64), options.pooled_buffers),
        .source_ctx = .{ .seed = std.mem.readInt(u64, &seed, .little) },
        .now = sys.now(),
    };
    errdefer loop.pool.deinit();
    try loop.events.ensureTotalCapacity(gpa, 64);
    return loop;
}

/// Closes every connection and listener immediately, without events, and
/// frees the loop. Messages not yet transmitted are lost.
pub fn deinit(loop: *Loop) void {
    for (loop.slots.items) |slot| switch (slot.ptr) {
        .free => {},
        .conn => |c| loop.destroy(c),
        .listener => |l| loop.destroyListener(l),
    };
    loop.slots.deinit(loop.gpa);
    loop.free_slots.deinit(loop.gpa);
    loop.events.deinit(loop.gpa);
    loop.sources.deinit(loop.gpa);
    loop.pool.deinit();
    sys.close(loop.wakefd);
    sys.close(loop.epfd);
    loop.gpa.destroy(loop);
}

/// Interrupts a blocking `poll`. Safe to call from any thread while the
/// loop exists.
pub fn wake(loop: *Loop) void {
    if (loop.woken.swap(true, .acq_rel)) return;
    const one: u64 = 1;
    _ = linux.write(loop.wakefd, std.mem.asBytes(&one), 8);
}

/// The epoll descriptor, readable whenever `poll` has work. For embedding
/// in another event loop: wait for it (and `timeoutMs`), then `poll(0)`.
pub fn pollFd(loop: *const Loop) sys.fd_t {
    return loop.epfd;
}

/// Milliseconds until the loop needs `poll` for deadlines, or -1 for none.
pub fn timeoutMs(loop: *const Loop) i32 {
    if (loop.ready.head != null or loop.deferred.head != null or loop.dirty.head != null or
        loop.event_head < loop.events.items.len or loop.sweep_cursor != null) return 0;
    if (loop.next_sweep == std.math.maxInt(i64)) return -1;
    const ns = @max(0, loop.next_sweep - sys.now());
    return @intCast(@min(std.math.maxInt(i32), @divFloor(ns + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
}

pub fn getStats(loop: *const Loop) Stats {
    var s = loop.stats;
    s.connections = loop.connections;
    s.handshaking = loop.handshaking;
    s.buffer_bytes = loop.pool.bytes;
    return s;
}

fn insert(loop: *Loop, ptr: @FieldType(Slot, "ptr")) Allocator.Error!u64 {
    if (loop.free_slots.pop()) |index| {
        const slot = &loop.slots.items[index];
        slot.ptr = ptr;
        return @as(u64, slot.gen) << 32 | index;
    }
    if (loop.slots.items.len >= std.math.maxInt(u32)) return error.OutOfMemory;
    try loop.free_slots.ensureTotalCapacity(loop.gpa, loop.slots.items.len + 1);
    const index: u32 = @intCast(loop.slots.items.len);
    try loop.slots.append(loop.gpa, .{ .gen = 1, .ptr = ptr });
    return @as(u64, 1) << 32 | index;
}

fn release(loop: *Loop, handle: u64) void {
    const index: u32 = @truncate(handle);
    const slot = &loop.slots.items[index];
    slot.ptr = .free;
    slot.gen +%= 1;
    if (slot.gen == 0) slot.gen = 1;
    loop.free_slots.appendAssumeCapacity(index);
}

fn slotFor(loop: *Loop, handle: u64) ?*Slot {
    const index: u32 = @truncate(handle);
    if (index >= loop.slots.items.len) return null;
    const slot = &loop.slots.items[index];
    if (slot.gen != @as(u32, @truncate(handle >> 32))) return null;
    return slot;
}

fn conn(loop: *Loop, handle: Conn) ?*Connection {
    const slot = loop.slotFor(@backingInt(handle)) orelse return null;
    return switch (slot.ptr) {
        .conn => |c| c,
        else => null,
    };
}

fn listenerState(loop: *Loop, handle: Listener) ?*ListenerState {
    const slot = loop.slotFor(@backingInt(handle)) orelse return null;
    return switch (slot.ptr) {
        .listener => |l| l,
        else => null,
    };
}

pub const ListenError = error{
    InvalidOptions,
    OutOfMemory,
    SystemResources,
    AddressInUse,
    AccessDenied,
    AddressUnavailable,
} || unix.BindError;

pub fn listen(loop: *Loop, options: ListenOptions) ListenError!Listener {
    try loop.validateConn(options.conn);
    var bound: ?unix.Bound = null;
    errdefer if (bound) |*b| b.deinit();
    var transport: Transport = undefined;
    const fd_: sys.fd_t = switch (options.endpoint) {
        .unix => |path| blk: {
            if (options.security != .unix) return error.InvalidOptions;
            transport = .unix;
            var bind_options = options.unix;
            bind_options.backlog = options.backlog;
            bound = try unix.bindListener(path, bind_options);
            break :blk bound.?.fd;
        },
        .tcp => |address| blk: {
            transport = .tcp;
            try checkTcpSecurity(options.security, .server);
            break :blk try listenTcp(address, options);
        },
        .inherit => |original| blk: {
            const dup = linux.fcntl(original, linux.F.DUPFD_CLOEXEC, 0);
            if (linux.errno(dup) != .SUCCESS) return error.SystemResources;
            const fd_dup: sys.fd_t = @intCast(dup);
            errdefer sys.close(fd_dup);
            const fl = linux.fcntl(fd_dup, linux.F.GETFL, 0);
            if (linux.errno(fl) != .SUCCESS or linux.errno(linux.fcntl(fd_dup, linux.F.SETFL, fl | (1 << @bitOffsetOf(linux.O, "NONBLOCK")))) != .SUCCESS)
                return error.SystemResources;
            transport = switch (socketFamily(fd_dup)) {
                linux.AF.UNIX => .unix,
                linux.AF.INET, linux.AF.INET6 => .tcp,
                else => return error.InvalidOptions,
            };
            if ((transport == .unix) != (options.security == .unix)) return error.InvalidOptions;
            if (transport == .tcp) try checkTcpSecurity(options.security, .server);
            break :blk fd_dup;
        },
    };
    errdefer if (bound == null) sys.close(fd_);

    const l = try loop.gpa.create(ListenerState);
    errdefer loop.gpa.destroy(l);
    l.* = .{
        .handle = 0,
        .fd = fd_,
        .transport = transport,
        .security = options.security,
        .opts = options.conn,
        .bound = bound,
    };
    // The policy is consulted on every accept, long after the caller's
    // slices may be gone.
    if (options.security == .unix) {
        const p = options.security.unix;
        l.policy_ids = try loop.gpa.alloc(u32, p.uids.len + p.gids.len);
        @memcpy(l.policy_ids[0..p.uids.len], p.uids);
        @memcpy(l.policy_ids[p.uids.len..], p.gids);
        l.security = .{ .unix = .{ .uids = l.policy_ids[0..p.uids.len], .gids = l.policy_ids[p.uids.len..] } };
    }
    errdefer loop.gpa.free(l.policy_ids);
    l.handle = try loop.insert(.{ .listener = l });
    errdefer loop.release(l.handle);
    if (!loop.registerListener(l)) return error.SystemResources;
    if (options.security == .tls) _ = options.security.tls.acquire();
    bound = null;
    return @fromBackingInt(@intCast(l.handle));
}

fn validateConn(loop: *const Loop, o: ConnOptions) error{InvalidOptions}!void {
    try o.validate();
    // A largest message must fit in the receive budget.
    if (frame.header_len + @as(usize, o.max_message) > loop.options.max_receive_buffer_bytes) return error.InvalidOptions;
}

fn checkTcpSecurity(security: Security, role: tls.Role) error{InvalidOptions}!void {
    switch (security) {
        .unix => return error.InvalidOptions,
        .tls => |ctx| if (ctx.role != role) return error.InvalidOptions,
        .insecure_plaintext => {},
    }
}

fn socketFamily(fd_: sys.fd_t) u16 {
    var addr: linux.sockaddr.storage = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
    if (linux.errno(linux.getsockname(fd_, @ptrCast(&addr), &len)) != .SUCCESS) return 0;
    return addr.family;
}

const SockAddr = extern union {
    any: linux.sockaddr,
    in: linux.sockaddr.in,
    in6: linux.sockaddr.in6,
    storage: linux.sockaddr.storage,

    fn from(address: IpAddress) struct { addr: SockAddr, len: linux.socklen_t } {
        var s: SockAddr = .{ .storage = std.mem.zeroes(linux.sockaddr.storage) };
        switch (address) {
            .ip4 => |a| {
                s.in = .{ .port = std.mem.nativeToBig(u16, a.port), .addr = @bitCast(a.bytes) };
                return .{ .addr = s, .len = @sizeOf(linux.sockaddr.in) };
            },
            .ip6 => |a| {
                s.in6 = .{
                    .port = std.mem.nativeToBig(u16, a.port),
                    .flowinfo = a.flow,
                    .addr = a.bytes,
                    .scope_id = a.interface.index,
                };
                return .{ .addr = s, .len = @sizeOf(linux.sockaddr.in6) };
            },
        }
    }

    fn to(s: *const SockAddr) ?IpAddress {
        return switch (s.any.family) {
            linux.AF.INET => .{ .ip4 = .{ .bytes = @bitCast(s.in.addr), .port = std.mem.bigToNative(u16, s.in.port) } },
            linux.AF.INET6 => .{ .ip6 = .{
                .bytes = s.in6.addr,
                .port = std.mem.bigToNative(u16, s.in6.port),
                .flow = s.in6.flowinfo,
                .interface = .{ .index = s.in6.scope_id },
            } },
            else => null,
        };
    }
};

fn listenTcp(address: IpAddress, options: ListenOptions) ListenError!sys.fd_t {
    const family: u32 = if (address == .ip4) linux.AF.INET else linux.AF.INET6;
    const fd_ = switch (sys.socket(family, linux.SOCK.STREAM, linux.IPPROTO.TCP)) {
        .ok => |f| f,
        .err => return error.SystemResources,
    };
    errdefer sys.close(fd_);
    _ = sys.setsockoptInt(fd_, linux.SOL.SOCKET, linux.SO.REUSEADDR, 1);
    if (options.reuse_port and sys.setsockoptInt(fd_, linux.SOL.SOCKET, linux.SO.REUSEPORT, 1) != .SUCCESS)
        return error.SystemResources;
    if (address == .ip6) _ = sys.setsockoptInt(fd_, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, @intFromBool(options.ipv6_only));
    const sa = SockAddr.from(address);
    switch (sys.bind(fd_, &sa.addr, sa.len)) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ACCES, .PERM => return error.AccessDenied,
        .ADDRNOTAVAIL => return error.AddressUnavailable,
        else => return error.SystemResources,
    }
    if (sys.listen(fd_, options.backlog) != .SUCCESS) return error.SystemResources;
    return fd_;
}

fn registerListener(loop: *Loop, l: *ListenerState) bool {
    if (l.registered) return true;
    // Exclusive wakeups: a socket shared by several loops wakes one of them.
    const e = sys.epollCtl(loop.epfd, linux.EPOLL.CTL_ADD, l.fd, linux.EPOLL.IN | linux.EPOLL.EXCLUSIVE, l.handle);
    l.registered = e == .SUCCESS;
    return l.registered;
}

fn unregisterListener(loop: *Loop, l: *ListenerState) void {
    if (!l.registered) return;
    _ = sys.epollCtl(loop.epfd, linux.EPOLL.CTL_DEL, l.fd, 0, 0);
    l.registered = false;
}

/// Stops accepting and releases the listening socket (removing a Unix
/// socket path this loop created). Accepted connections are unaffected.
pub fn closeListener(loop: *Loop, handle: Listener) void {
    const l = loop.listenerState(handle) orelse return;
    loop.destroyListener(l);
}

fn destroyListener(loop: *Loop, l: *ListenerState) void {
    loop.unregisterListener(l);
    if (l.bound) |*b| b.deinit() else sys.close(l.fd);
    if (l.security == .tls) l.security.tls.release();
    loop.gpa.free(l.policy_ids);
    loop.release(l.handle);
    loop.gpa.destroy(l);
}

/// The listening socket, for sharing with other loops via
/// `Endpoint.inherit`. Owned by the listener.
pub fn listenerFd(loop: *Loop, handle: Listener) ?sys.fd_t {
    const l = loop.listenerState(handle) orelse return null;
    return l.fd;
}

pub fn listenerAddress(loop: *Loop, handle: Listener) ?IpAddress {
    const l = loop.listenerState(handle) orelse return null;
    if (l.transport != .tcp) return null;
    var sa: SockAddr = undefined;
    var len: linux.socklen_t = @sizeOf(SockAddr);
    if (linux.errno(linux.getsockname(l.fd, &sa.any, &len)) != .SUCCESS) return null;
    return sa.to();
}

fn atCapacity(loop: *const Loop) bool {
    return loop.connections >= loop.options.max_connections or loop.handshaking >= loop.options.max_handshakes;
}

fn acceptFrom(loop: *Loop, l: *ListenerState) void {
    var n: u32 = 0;
    while (n < loop.options.accept_batch) : (n += 1) {
        if (loop.atCapacity()) {
            loop.unregisterListener(l);
            loop.listeners_paused = true;
            return;
        }
        var sa: SockAddr = undefined;
        var len: linux.socklen_t = @sizeOf(SockAddr);
        const fd_ = switch (sys.accept(l.fd, &sa.any, &len)) {
            .ok => |f| f,
            .err => |e| switch (e) {
                .AGAIN => return,
                .CONNABORTED, .PROTO, .PERM => continue,
                .MFILE, .NFILE, .NOBUFS, .NOMEM => {
                    loop.stats.accept_errors += 1;
                    loop.unregisterListener(l);
                    l.retry_at = loop.now + accept_backoff_ns;
                    loop.listeners_paused = true;
                    loop.scheduleSweep(l.retry_at);
                    return;
                },
                else => {
                    loop.stats.accept_errors += 1;
                    return;
                },
            },
        };
        loop.stats.accepted += 1;
        loop.setupAccepted(l, fd_, if (l.transport == .tcp) sa.to() else null);
    }
}

/// Takes ownership of `fd_`.
fn setupAccepted(loop: *Loop, l: *ListenerState, fd_: sys.fd_t, address: ?IpAddress) void {
    var cred: sys.ucred = undefined;
    if (l.security == .unix) {
        cred = switch (sys.peerCred(fd_)) {
            .ok => |v| v,
            .err => {
                sys.close(fd_);
                loop.stats.rejected += 1;
                return;
            },
        };
        if (!l.security.unix.allows(cred)) {
            sys.close(fd_);
            loop.stats.auth_failures += 1;
            return;
        }
    }
    const source: ?Source = if (address) |a| sourceOf(a) else null;
    if (source) |key| {
        if ((loop.sources.getContext(key, loop.source_ctx) orelse 0) >= loop.options.max_handshakes_per_source) {
            sys.close(fd_);
            loop.stats.source_limited += 1;
            return;
        }
    }
    const c = loop.create(fd_, l.transport, l.opts, @fromBackingInt(@intCast(l.handle)), 0) catch {
        sys.close(fd_);
        loop.stats.rejected += 1;
        return;
    };
    c.cred = cred;
    c.address = address;
    loop.handshaking += 1;
    if (source) |key| {
        const entry = loop.sources.getOrPutContext(loop.gpa, key, loop.source_ctx) catch {
            loop.destroy(c);
            loop.stats.rejected += 1;
            return;
        };
        if (!entry.found_existing) entry.value_ptr.* = 0;
        entry.value_ptr.* += 1;
        c.source = key;
    }
    loop.startSession(c, l.security) catch {
        loop.destroy(c);
        loop.stats.rejected += 1;
    };
}

pub const ConnectError = error{
    InvalidOptions,
    OutOfMemory,
    SystemResources,
    ConnectionRefused,
    NotFound,
    AccessDenied,
    Unauthorized,
    NetworkUnreachable,
    AddressUnavailable,
    TooManyConnections,
};

/// Starts a connection. The result is reported by an `opened` or `closed`
/// event; sends are refused until `opened`.
pub fn connect(loop: *Loop, options: ConnectOptions) ConnectError!Conn {
    try loop.validateConn(options.conn);
    if (loop.connections >= loop.options.max_connections) return error.TooManyConnections;
    var transport: Transport = undefined;
    var address: ?IpAddress = null;
    var in_progress = false;
    const fd_: sys.fd_t = switch (options.endpoint) {
        .unix => |path| blk: {
            if (options.security != .unix) return error.InvalidOptions;
            transport = .unix;
            const ua = unix.Address.init(path) catch return error.InvalidOptions;
            const f = switch (sys.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0)) {
                .ok => |v| v,
                .err => return error.SystemResources,
            };
            errdefer sys.close(f);
            switch (sys.connect(f, &ua.addr, ua.len)) {
                .SUCCESS => {},
                // A full backlog: refuse rather than poll for room.
                .AGAIN, .CONNREFUSED => return error.ConnectionRefused,
                .NOENT, .NOTDIR => return error.NotFound,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.SystemResources,
            }
            break :blk f;
        },
        .tcp => |a| blk: {
            transport = .tcp;
            address = a;
            try checkTcpSecurity(options.security, .client);
            const family: u32 = if (a == .ip4) linux.AF.INET else linux.AF.INET6;
            const f = switch (sys.socket(family, linux.SOCK.STREAM, linux.IPPROTO.TCP)) {
                .ok => |v| v,
                .err => return error.SystemResources,
            };
            errdefer sys.close(f);
            applyTcpOptions(f, options.conn);
            const sa = SockAddr.from(a);
            switch (sys.connect(f, &sa.addr, sa.len)) {
                .SUCCESS => {},
                .INPROGRESS => in_progress = true,
                .CONNREFUSED => return error.ConnectionRefused,
                .NETUNREACH, .HOSTUNREACH => return error.NetworkUnreachable,
                .ADDRNOTAVAIL => return error.AddressUnavailable,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.SystemResources,
            }
            break :blk f;
        },
        .inherit => return error.InvalidOptions,
    };

    var cred: sys.ucred = undefined;
    if (transport == .unix) {
        cred = switch (sys.peerCred(fd_)) {
            .ok => |v| v,
            .err => {
                sys.close(fd_);
                return error.SystemResources;
            },
        };
        if (!options.security.unix.allows(cred)) {
            sys.close(fd_);
            loop.stats.auth_failures += 1;
            return error.Unauthorized;
        }
    }

    // From here the connection owns the descriptor.
    const c = loop.create(fd_, transport, options.conn, null, options.user) catch {
        sys.close(fd_);
        return error.OutOfMemory;
    };
    c.cred = cred;
    c.address = address;
    if (in_progress) {
        c.state = .connecting;
        if (options.security == .tls) c.session = loop.newSession(c, options.security.tls) catch {
            loop.destroy(c);
            return error.OutOfMemory;
        };
        if (!loop.register(c)) {
            loop.destroy(c);
            return error.SystemResources;
        }
    } else {
        loop.startSession(c, options.security) catch {
            loop.destroy(c);
            return error.OutOfMemory;
        };
    }
    c.announced = true;
    return @fromBackingInt(@intCast(c.handle));
}

fn applyTcpOptions(fd_: sys.fd_t, o: ConnOptions) void {
    if (o.tcp_nodelay) _ = sys.setsockoptInt(fd_, linux.IPPROTO.TCP, linux.TCP.NODELAY, 1);
    if (o.tcp_keepalive_idle_s != 0) {
        _ = sys.setsockoptInt(fd_, linux.SOL.SOCKET, linux.SO.KEEPALIVE, 1);
        _ = sys.setsockoptInt(fd_, linux.IPPROTO.TCP, linux.TCP.KEEPIDLE, @intCast(o.tcp_keepalive_idle_s));
        _ = sys.setsockoptInt(fd_, linux.IPPROTO.TCP, linux.TCP.KEEPINTVL, @intCast(@max(1, o.tcp_keepalive_interval_s)));
        _ = sys.setsockoptInt(fd_, linux.IPPROTO.TCP, linux.TCP.KEEPCNT, @intCast(@max(1, o.tcp_keepalive_count)));
        // Keepalive is suspended while data (such as a PING) is
        // unacknowledged, leaving a dead peer to retransmission timeouts of
        // about 15 minutes. Give up on unacknowledged data after the same
        // time keepalive would take, but never before `write_timeout_ms`.
        const keepalive_ms = (@as(u64, o.tcp_keepalive_idle_s) + @as(u64, @max(1, o.tcp_keepalive_interval_s)) * @max(1, o.tcp_keepalive_count)) *| 1000;
        const user_timeout = @min(@max(keepalive_ms, o.write_timeout_ms), std.math.maxInt(c_int));
        _ = sys.setsockoptInt(fd_, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT, @intCast(user_timeout));
    }
    if (o.send_buffer_bytes != 0) _ = sys.setsockoptInt(fd_, linux.SOL.SOCKET, linux.SO.SNDBUF, @intCast(o.send_buffer_bytes));
    if (o.receive_buffer_bytes != 0) _ = sys.setsockoptInt(fd_, linux.SOL.SOCKET, linux.SO.RCVBUF, @intCast(o.receive_buffer_bytes));
}

fn create(loop: *Loop, fd_: sys.fd_t, transport: Transport, opts: ConnOptions, listener: ?Listener, user: u64) Allocator.Error!*Connection {
    const c = try loop.gpa.create(Connection);
    errdefer loop.gpa.destroy(c);
    const created = sys.now();
    c.* = .{
        .handle = 0,
        .fd = fd_,
        .state = .preface,
        .transport = transport,
        .listener = listener,
        .user = user,
        .opts = opts,
        .created = created,
        .last_rx = created,
        .last_tx = created,
    };
    // Room for this connection's opened, writable and closed events (at
    // most one of each is queued at a time), so queueing never fails.
    loop.compactEvents();
    try loop.events.ensureTotalCapacity(loop.gpa, 3 * (@as(usize, loop.connections) + 1) + 64);
    c.handle = try loop.insert(.{ .conn = c });
    loop.connections += 1;
    loop.scheduleSweep(loop.now + @as(i64, loop.options.sweep_interval_ms) * std.time.ns_per_ms);
    return c;
}

fn newSession(loop: *Loop, c: *Connection, ctx: *tls.Context) Allocator.Error!*tls.Session {
    const s = try loop.gpa.create(tls.Session);
    s.init(ctx, c.fd) catch {
        loop.gpa.destroy(s);
        return error.OutOfMemory;
    };
    return s;
}

fn startSession(loop: *Loop, c: *Connection, security: Security) Allocator.Error!void {
    if (c.transport == .tcp and c.listener != null) applyTcpOptions(c.fd, c.opts);
    if (security == .tls) {
        c.session = try loop.newSession(c, security.tls);
        c.state = .handshake;
    } else {
        try loop.queuePreface(c);
    }
    if (!loop.register(c)) return error.OutOfMemory;
    // Data may have arrived before registration; edge-triggered epoll would
    // not report it, so look now.
    c.readable = true;
    c.writable = true;
    loop.ready.push(c);
    loop.dirty.push(c);
}

fn register(loop: *Loop, c: *Connection) bool {
    const events = linux.EPOLL.IN | linux.EPOLL.OUT | linux.EPOLL.RDHUP | linux.EPOLL.ET;
    return sys.epollCtl(loop.epfd, linux.EPOLL.CTL_ADD, c.fd, events, c.handle) == .SUCCESS;
}

fn queuePreface(loop: *Loop, c: *Connection) Allocator.Error!void {
    c.state = .preface;
    const bytes = (frame.Preface{ .max_message = c.opts.max_message }).encode();
    try c.tx.append(&loop.pool, &bytes);
    c.tx_prefix = frame.preface_len;
    loop.stats.send_queue_bytes += frame.preface_len;
}

fn destroy(loop: *Loop, c: *Connection) void {
    if (c.state != .closed) {
        sys.close(c.fd);
        if (c.state != .open and c.state != .closing and c.listener != null) loop.endHandshake(c);
    }
    if (c.session) |s| {
        s.deinit();
        loop.gpa.destroy(s);
    }
    loop.stats.send_queue_bytes -= c.tx.len();
    c.tx.free(&loop.pool);
    loop.dropRxClaims(c);
    loop.rx_bytes -= c.rx.mem.len;
    c.rx.free(&loop.pool);
    loop.ready.remove(c);
    loop.dirty.remove(c);
    loop.blocked.remove(c);
    loop.deferred.remove(c);
    loop.reap.remove(c);
    if (loop.active == c) loop.active = null;
    if (loop.current) |cur| if (cur.conn == c) {
        loop.current = null;
    };
    if (loop.retiring == c) loop.retiring = null;
    loop.release(c.handle);
    loop.connections -= 1;
    loop.gpa.destroy(c);
    loop.wakeStarved();
    if (loop.listeners_paused) loop.resumeListeners();
}

fn endHandshake(loop: *Loop, c: *Connection) void {
    loop.handshaking -= 1;
    const key = c.source orelse return;
    c.source = null;
    const n = loop.sources.getPtrContext(key, loop.source_ctx).?;
    n.* -= 1;
    if (n.* == 0) _ = loop.sources.removeContext(key, loop.source_ctx);
}

/// Re-arms listeners paused at the connection limit or after accept
/// failures, once there is room and their backoff has passed.
fn resumeListeners(loop: *Loop) void {
    if (loop.atCapacity()) return;
    var still_paused = false;
    for (loop.slots.items) |slot| switch (slot.ptr) {
        .listener => |l| if (!l.registered) {
            if (l.retry_at > loop.now) {
                still_paused = true;
                continue;
            }
            l.retry_at = 0;
            if (!loop.registerListener(l)) still_paused = true;
        },
        else => {},
    };
    loop.listeners_paused = still_paused;
}

/// Ends a connection at once. Queued data is dropped; announced
/// connections get a `closed` event.
fn fail(loop: *Loop, c: *Connection, reason: CloseReason) void {
    if (c.state == .closed) return;
    switch (reason) {
        .handshake_failed => loop.stats.handshake_failures += 1,
        .unauthorized => loop.stats.auth_failures += 1,
        .protocol_error, .message_too_large, .version_mismatch => loop.stats.protocol_errors += 1,
        .handshake_timeout, .idle_timeout, .frame_timeout, .write_timeout, .drain_timeout => loop.stats.timeouts += 1,
        else => {},
    }
    if (c.state != .open and c.state != .closing and c.listener != null) loop.endHandshake(c);
    const was_opened = c.state == .open or c.state == .closing;
    sys.close(c.fd);
    c.state = .closed;
    loop.ready.remove(c);
    loop.dirty.remove(c);
    loop.blocked.remove(c);
    loop.deferred.remove(c);
    if (c.starved.linked or c.rx_reserved != 0) {
        loop.dropRxClaims(c);
        loop.wakeStarved();
    }
    if (c.announced) {
        if (was_opened) loop.stats.closed += 1;
        loop.pushEvent(.{ .closed = .{
            .conn = @fromBackingInt(@intCast(c.handle)),
            .user = c.user,
            .reason = reason,
            .code = c.close_code,
            .delivery = c.delivery,
        } });
    } else {
        loop.reap.push(c);
    }
}

/// Queues an event in the capacity `create` reserved.
fn pushEvent(loop: *Loop, ev: Event) void {
    if (loop.events.items.len == loop.events.capacity) loop.compactEvents();
    loop.events.appendAssumeCapacity(ev);
}

fn compactEvents(loop: *Loop) void {
    if (loop.event_head == 0) return;
    const rest = loop.events.items[loop.event_head..];
    std.mem.copyForwards(Event, loop.events.items[0..rest.len], rest);
    loop.events.shrinkRetainingCapacity(rest.len);
    loop.event_head = 0;
}

/// Closes a connection. `graceful` sends what is queued, tells the peer,
/// and waits (up to the drain timeout) for the peer to finish; `abort`
/// drops everything now. Either way a `closed` event follows.
pub fn close(loop: *Loop, handle: Conn, mode: enum { graceful, abort }) void {
    const c = loop.conn(handle) orelse return;
    switch (mode) {
        .abort => loop.fail(c, .aborted),
        .graceful => if (c.state == .open) loop.startClose(c, .normal) else if (c.state != .closing) loop.fail(c, .aborted),
    }
}

fn startClose(loop: *Loop, c: *Connection, code: frame.CloseCode) void {
    std.debug.assert(c.state == .open);
    c.state = .closing;
    c.close_code = @backingInt(code);
    c.drain_deadline = sys.now() + @as(i64, c.opts.drain_timeout_ms) * std.time.ns_per_ms;
    loop.scheduleSweep(c.drain_deadline);
    loop.dirty.push(c);
}

pub const SendError = error{
    InvalidHandle,
    NotOpen,
    Closed,
    MessageTooLarge,
    /// The send queue is full. Retry after a `writable` event.
    WouldBlock,
    OutOfMemory,
};

/// Queues one message. On success it will be transmitted unless the
/// connection fails, and the returned sequence number identifies it in
/// `Delivery`. On error nothing was queued.
pub inline fn send(loop: *Loop, handle: Conn, data: []const u8) SendError!u64 {
    const c = loop.conn(handle) orelse return error.InvalidHandle;
    switch (c.state) {
        .open => {},
        .connecting, .handshake, .preface => return error.NotOpen,
        .closing, .closed => return error.Closed,
    }
    if (data.len > c.peer_max) return error.MessageTooLarge;
    // A queue under the watermark always takes the next message whole, so
    // messages larger than the watermark still make progress.
    const full = loop.sendBudgetFull();
    if (c.tx.len() >= c.opts.send_high_watermark or full) {
        loop.stats.send_would_block += 1;
        c.blocked_by_loop = full;
        loop.blocked.push(c);
        return error.WouldBlock;
    }
    if (data.len >= direct_send_min and c.tx.len() == 0 and c.writable and c.session == null)
        return loop.sendDirect(c, data);
    const total: u32 = frame.header_len + @as(u32, @intCast(data.len));
    try c.tx.reserveGrowing(&loop.pool, total);
    if (c.tx.len() == 0) startWriteClock(c);
    frame.writeHeader(c.tx.spare()[0..frame.header_len], .data, @intCast(data.len));
    @memcpy(c.tx.spare()[frame.header_len..][0..data.len], data);
    c.tx.tail += total;
    loop.stats.send_queue_bytes += total;
    loop.stats.messages_sent += 1;
    c.delivery.accepted += 1;
    loop.dirty.push(c);
    return c.delivery.accepted;
}

/// Writes a large message for an idle plaintext socket straight from the
/// caller's buffer; only what the kernel does not take is queued.
fn sendDirect(loop: *Loop, c: *Connection, data: []const u8) SendError!u64 {
    const total: u32 = frame.header_len + @as(u32, @intCast(data.len));
    var hdr: [frame.header_len]u8 = undefined;
    frame.writeHeader(&hdr, .data, @intCast(data.len));
    var ack: [frame.header_len + frame.ack_len]u8 = undefined;
    const acknowledge = c.delivery.received != c.ack_sent;
    if (acknowledge) {
        frame.writeHeader(ack[0..frame.header_len], .ack, frame.ack_len);
        std.mem.writeInt(u64, ack[frame.header_len..], c.delivery.received, .big);
    }
    const parts = [_]sys.iovec_const{
        .{ .base = &hdr, .len = hdr.len },
        .{ .base = data.ptr, .len = data.len },
        .{ .base = &ack, .len = ack.len },
    };
    var sent: u32 = 0;
    switch (sys.sendv(c.fd, if (acknowledge) &parts else parts[0..2])) {
        .ok => |n| sent = @intCast(n),
        .err => |e| if (e == .AGAIN) {
            c.writable = false;
        } else {
            loop.fail(c, transportReason(e));
            return error.Closed;
        },
    }
    if (sent < total) {
        const rest = total - sent;
        c.tx.reserve(&loop.pool, rest) catch |err| {
            if (sent == 0) return err;
            // Part of the frame is on the wire: the stream cannot continue.
            loop.fail(c, .out_of_memory);
            return error.Closed;
        };
        startWriteClock(c);
        c.tx_frame_left = rest;
        c.tx_frame_data = true;
        const head = hdr[@min(sent, frame.header_len)..];
        const spare = c.tx.spare();
        @memcpy(spare[0..head.len], head);
        @memcpy(spare[head.len..][0 .. rest - head.len], data[sent -| frame.header_len..]);
        c.tx.tail += rest;
        loop.stats.send_queue_bytes += rest;
        loop.dirty.push(c);
    } else {
        c.delivery.transmitted += 1;
    }
    loop.stats.bytes_sent += sent;
    loop.stats.messages_sent += 1;
    c.delivery.accepted += 1;
    if (sent >= total and acknowledge) loop.finishDirectAck(c, ack[sent - total ..]);
    return c.delivery.accepted;
}

fn finishDirectAck(loop: *Loop, c: *Connection, remaining: []const u8) void {
    if (remaining.len != 0) {
        if (!loop.appendControlBytes(c, remaining)) return;
        // A short send may have split the ACK inside its header.
        c.tx_frame_left = @intCast(remaining.len);
        c.tx_frame_data = false;
        loop.dirty.push(c);
    }
    c.ack_sent = c.delivery.received;
}

pub fn flush(loop: *Loop) void {
    // Progress is timed from now, not from the last poll.
    loop.now = sys.now();
    loop.flushDirty();
}

/// `write_timeout_ms` measures how long queued data waits for progress,
/// so its clock starts when the queue stops being empty. Read fresh: the
/// application may queue long after the last `poll`.
fn startWriteClock(c: *Connection) void {
    c.last_tx = sys.now();
}

/// Stops (or resumes) reading from a connection. The peer is slowed by
/// transport flow control once buffers fill.
pub fn setPaused(loop: *Loop, handle: Conn, paused: bool) void {
    const c = loop.conn(handle) orelse return;
    if (c.paused == paused) return;
    c.paused = paused;
    if (paused) {
        loop.ready.remove(c);
        loop.releaseRx(c);
        // A paused connection does not read, so it gives up its place in
        // the queue for receive memory.
        if (c.starved.linked or c.rx_reserved != 0) {
            loop.dropRxClaims(c);
            loop.wakeStarved();
        }
    } else if (c.state != .closed) {
        // Input waited unread; the idle and frame clocks restart from here.
        c.last_rx = sys.now();
        if (c.partial_since != 0) c.partial_since = c.last_rx;
        loop.ready.push(c);
    }
}

pub fn setUser(loop: *Loop, handle: Conn, user: u64) void {
    if (loop.conn(handle)) |c| c.user = user;
}

pub fn delivery(loop: *Loop, handle: Conn) ?Delivery {
    const c = loop.conn(handle) orelse return null;
    return c.delivery;
}

pub fn queued(loop: *Loop, handle: Conn) ?u32 {
    const c = loop.conn(handle) orelse return null;
    return c.tx.len();
}

pub fn peer(loop: *Loop, handle: Conn) ?Peer {
    const c = loop.conn(handle) orelse return null;
    if (c.state != .open and c.state != .closing) return null;
    if (c.transport == .unix) return .{ .unix = c.cred };
    if (c.session) |s| return .{ .tls = .{ .identity = s.peer, .address = c.address.? } };
    return .{ .plaintext = c.address.? };
}

/// Starts a graceful close of every connection and stops all listeners.
/// Keep polling until `connectionCount` is 0 (or give up and `deinit`).
pub fn shutdown(loop: *Loop) void {
    for (loop.slots.items) |slot| switch (slot.ptr) {
        .free => {},
        .listener => |l| loop.destroyListener(l),
        .conn => |c| switch (c.state) {
            .open => loop.startClose(c, .going_away),
            .closing, .closed => {},
            else => loop.fail(c, .aborted),
        },
    };
}

pub fn connectionCount(loop: *const Loop) u32 {
    return loop.connections;
}

/// Waits up to `timeout_ms` (-1: no limit, 0: do not block) for I/O,
/// deadlines or `wake`, after writing queued sends. Then call `next` until
/// it returns null.
pub fn poll(loop: *Loop, timeout_ms: i32) void {
    loop.retire();
    loop.now = sys.now();
    loop.stats.polls += 1;
    loop.flushDirty();
    loop.budget = loop.options.max_events_per_poll;
    loop.events_left = loop.options.max_events_per_poll;
    loop.handshake_budget = loop.options.handshakes_per_poll;
    while (loop.deferred.pop()) |c| loop.ready.push(c);

    var timeout = timeout_ms;
    if (loop.ready.head != null or loop.event_head < loop.events.items.len or loop.sweep_cursor != null) {
        timeout = 0;
    } else if (loop.next_sweep != std.math.maxInt(i64)) {
        const until: i64 = @divFloor(@max(0, loop.next_sweep - loop.now) + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        if (timeout < 0 or until < timeout) timeout = @intCast(@min(until, std.math.maxInt(i32)));
    }

    var events: [max_wait_events]linux.epoll_event = undefined;
    const n = sys.epollWait(loop.epfd, &events, timeout);
    loop.now = sys.now();
    for (events[0..n]) |ev| loop.dispatch(ev);

    if (loop.sweep_cursor == null and loop.now >= loop.next_sweep) loop.startSweep();
    if (loop.sweep_cursor != null) loop.sweep(n == events.len);
    loop.flushDirty();
}

fn dispatch(loop: *Loop, ev: linux.epoll_event) void {
    const data = ev.data.u64;
    if (data == 0) {
        var value: u64 = undefined;
        _ = linux.read(loop.wakefd, std.mem.asBytes(&value), 8);
        loop.woken.store(false, .release);
        loop.stats.wakeups += 1;
        return;
    }
    const slot = loop.slotFor(data) orelse return;
    switch (slot.ptr) {
        .free => {},
        .listener => |l| loop.acceptFrom(l),
        .conn => |c| {
            const in_mask = linux.EPOLL.IN | linux.EPOLL.RDHUP | linux.EPOLL.HUP | linux.EPOLL.ERR;
            const readable = ev.events & in_mask != 0;
            const writable = ev.events & (linux.EPOLL.OUT | linux.EPOLL.HUP | linux.EPOLL.ERR) != 0;
            if (readable) c.readable = true;
            if (writable) c.writable = true;
            if (ev.events & (linux.EPOLL.RDHUP | linux.EPOLL.HUP | linux.EPOLL.ERR) != 0 and c.hangup_at == 0) {
                c.hangup_at = loop.now;
            }
            switch (c.state) {
                .connecting, .handshake => loop.ready.push(c),
                .preface, .open, .closing => {
                    if (readable and !c.paused and !c.starved.linked) loop.ready.push(c);
                    if (writable and (c.tx.len() > 0 or c.state == .closing)) loop.dirty.push(c);
                },
                .closed => {},
            }
        },
    }
}

fn retire(loop: *Loop) void {
    if (loop.current) |cur| {
        loop.current = null;
        const c = cur.conn;
        c.rx.consume(cur.len);
        loop.releaseRx(c);
        if (c.delivery.received - c.ack_sent >= ack_batch and c.state == .open) loop.dirty.push(c);
    }
    if (loop.retiring) |c| {
        loop.retiring = null;
        loop.destroy(c);
    }
    while (loop.reap.pop()) |c| loop.destroy(c);
}

fn releaseRx(loop: *Loop, c: *Connection) void {
    if (c.rx.len() != 0) return;
    const size = c.rx.mem.len;
    if (size == 0) return;
    loop.unstarve(c);
    loop.rx_bytes -= size;
    c.rx.release(&loop.pool);
    loop.wakeStarved();
}

/// Decides whether a connection may grow its receive buffer by `growth`
/// bytes. Once memory runs short, connections wait in arrival order (see
/// `wakeStarved`); one woken from the queue uses the memory set aside for it.
fn admitRx(loop: *Loop, c: *Connection, growth: usize) bool {
    const reserved = c.rx_reserved;
    loop.dropRxClaims(c);
    if (reserved >= growth) return true;
    const fits = loop.rx_bytes + loop.rx_reserved + growth <= loop.options.max_receive_buffer_bytes;
    if (fits and (reserved != 0 or loop.starved.head == null)) return true;
    c.rx_need = growth;
    loop.rx_starved += c.rx.mem.len;
    loop.starved.push(c);
    if (reserved != 0) loop.wakeStarved();
    return false;
}

fn unstarve(loop: *Loop, c: *Connection) void {
    if (!c.starved.linked) return;
    loop.starved.remove(c);
    loop.rx_starved -= c.rx.mem.len;
}

/// Gives up a connection's place in the queue for receive memory and any
/// memory set aside for it. The caller wakes others if that freed room.
fn dropRxClaims(loop: *Loop, c: *Connection) void {
    loop.unstarve(c);
    loop.rx_reserved -= c.rx_reserved;
    c.rx_reserved = 0;
}

/// Wakes connections waiting for receive memory, first come first served,
/// while the next one's need fits, and sets that memory aside for it. Only
/// connections that can proceed are woken.
fn wakeStarved(loop: *Loop) void {
    while (loop.starved.head) |first| {
        var c = first;
        if (loop.rx_bytes + loop.rx_reserved + c.rx_need > loop.options.max_receive_buffer_bytes) {
            if (loop.rx_bytes != loop.rx_starved or loop.rx_reserved != 0) return;
            // Break a deadlock by finishing an existing frame. Starting
            // more headers here could put every waiter over budget.
            if (loop.rx_starved != 0) {
                while (c.rx.mem.len == 0) c = c.starved.next.?;
            }
        }
        loop.unstarve(c);
        c.rx_reserved = c.rx_need;
        loop.rx_reserved += c.rx_need;
        c.last_rx = loop.now;
        if (c.partial_since != 0) c.partial_since = loop.now;
        loop.ready.push(c);
    }
}

pub fn next(loop: *Loop) ?Event {
    loop.retire();
    while (true) {
        if (loop.events_left != 0 and loop.event_head < loop.events.items.len) {
            loop.events_left -= 1;
            const ev = loop.events.items[loop.event_head];
            loop.event_head += 1;
            if (loop.event_head == loop.events.items.len) {
                loop.events.clearRetainingCapacity();
                loop.event_head = 0;
            }
            switch (ev) {
                .closed => |e| loop.retiring = loop.conn(e.conn),
                .writable => |e| if (loop.conn(e.conn)) |c| {
                    c.writable_queued = false;
                },
                else => {},
            }
            return ev;
        }
        if (loop.budget == 0 or loop.events_left == 0) {
            if (loop.active) |c| {
                loop.active = null;
                c.turn = 0;
                loop.ready.push(c);
            }
            // Leftover work: make the epoll descriptor readable so loops
            // embedded elsewhere come back promptly.
            if (loop.ready.head != null or loop.deferred.head != null or loop.event_head < loop.events.items.len) loop.wake();
            return null;
        }
        const c = loop.active orelse loop.ready.pop() orelse return null;
        loop.active = c;
        loop.budget -= 1;
        if (loop.pump(c)) |ev| {
            loop.events_left -= 1;
            c.turn += 1;
            if (c.turn >= messages_per_turn) {
                c.turn = 0;
                loop.active = null;
                loop.ready.push(c);
            }
            return ev;
        }
        c.turn = 0;
        if (loop.active == c) loop.active = null;
        // Woken for memory it did not read into: let the next one have it.
        if (c.rx_reserved != 0) {
            loop.dropRxClaims(c);
            loop.wakeStarved();
        }
    }
}

const Fill = enum { progress, wait, starved, eof, failed };

/// Advances a connection: connection setup, handshake, preface, then
/// frames. Returns a message, or null when it cannot progress (having
/// queued any other event). Called only from `next`.
fn pump(loop: *Loop, c: *Connection) ?Event {
    while (true) switch (c.state) {
        .closed => return null,
        .connecting => {
            if (!c.writable) return null;
            const e = sys.socketError(c.fd);
            if (e != .SUCCESS) {
                loop.fail(c, .connect_failed);
                return null;
            }
            if (c.session != null) {
                c.state = .handshake;
            } else {
                loop.queuePreface(c) catch {
                    loop.fail(c, .out_of_memory);
                    return null;
                };
                loop.dirty.push(c);
            }
        },
        .handshake => {
            if (loop.handshake_budget == 0) {
                loop.deferred.push(c);
                return null;
            }
            loop.handshake_budget -= 1;
            const s = c.session.?;
            const status = s.handshake() catch |err| {
                loop.fail(c, switch (err) {
                    error.Unauthorized => .unauthorized,
                    error.Transport => .peer_eof,
                    else => .handshake_failed,
                });
                return null;
            };
            switch (status) {
                .want_read, .want_write => return null,
                .done => {
                    loop.queuePreface(c) catch {
                        loop.fail(c, .out_of_memory);
                        return null;
                    };
                    loop.dirty.push(c);
                },
            }
        },
        .preface => {
            if (c.rx.len() < frame.preface_len) {
                switch (loop.fill(c, frame.preface_len)) {
                    .progress => continue,
                    .starved, .wait => return null,
                    .eof => {
                        loop.fail(c, .peer_eof);
                        return null;
                    },
                    .failed => return null,
                }
            }
            const remote = frame.Preface.decode(c.rx.data()[0..frame.preface_len]) catch {
                loop.fail(c, .protocol_error);
                return null;
            };
            const local: frame.Preface = .{ .max_message = c.opts.max_message };
            if (local.negotiate(remote) == null) {
                loop.fail(c, .version_mismatch);
                return null;
            }
            c.rx.consume(frame.preface_len);
            c.peer_max = @min(remote.max_message, frame.max_payload);
            c.state = .open;
            if (c.listener != null) {
                loop.endHandshake(c);
                if (loop.listeners_paused) loop.resumeListeners();
            }
            c.announced = true;
            loop.stats.opened += 1;
            loop.pushEvent(.{ .opened = .{ .conn = @fromBackingInt(@intCast(c.handle)), .listener = c.listener, .user = c.user } });
            // Frames may already be buffered; they follow the opened event.
            if (c.paused) loop.releaseRx(c) else loop.ready.push(c);
            return null;
        },
        .open, .closing => return if (c.paused) null else loop.frames(c),
    };
}

/// Parses buffered frames, reading more as needed. Frames that produce no
/// event (control and extension frames) and reads are bounded per call, so
/// a peer streaming them cannot keep `next` from returning.
fn frames(loop: *Loop, c: *Connection) ?Event {
    var work: u32 = 0;
    while (true) : (work += 1) {
        if (work == frame_work_per_turn) {
            loop.ready.push(c);
            return null;
        }
        if (c.rx_skip > 0) {
            const drop = @min(c.rx_skip, c.rx.len());
            c.rx.consume(drop);
            c.rx_skip -= drop;
            if (c.rx_skip == 0) c.partial_since = 0;
        }
        if (c.rx_skip == 0) {
            const parsed = frame.parseHeader(c.rx.data(), c.opts.max_message) catch |err| {
                loop.fail(c, if (err == error.FrameTooLarge) .message_too_large else .protocol_error);
                return null;
            };
            if (parsed) |h| {
                // CLOSE is the last frame a peer may send.
                if (c.peer_closed) {
                    loop.fail(c, .protocol_error);
                    return null;
                }
                const total = frame.header_len + h.len;
                if (h.type.isExtension()) {
                    c.rx_skip = total;
                    continue;
                }
                if (c.rx.len() >= total) {
                    c.partial_since = 0;
                    const payload = c.rx.data()[frame.header_len..total];
                    switch (h.type) {
                        .data => {
                            if (c.delivery.received == c.ack_sent) c.unacked_since = loop.now;
                            c.delivery.received += 1;
                            loop.stats.messages_received += 1;
                            loop.current = .{ .conn = c, .len = total };
                            return .{ .message = .{ .conn = @fromBackingInt(@intCast(c.handle)), .user = c.user, .seq = c.delivery.received, .data = payload } };
                        },
                        .ping => {
                            c.pong = payload[0..frame.ping_len].*;
                            loop.dirty.push(c);
                        },
                        .pong => c.ping_out = false,
                        .ack => {
                            const n = std.mem.readInt(u64, payload[0..8], .big);
                            if (n < c.delivery.acknowledged or n > c.delivery.transmitted) {
                                loop.fail(c, .protocol_error);
                                return null;
                            }
                            c.delivery.acknowledged = n;
                        },
                        .close => {
                            c.peer_closed = true;
                            const code = std.mem.readInt(u16, payload[0..2], .big);
                            if (c.state == .open) {
                                c.peer_initiated = true;
                                loop.startClose(c, .normal);
                                c.close_code = code;
                            }
                        },
                        _ => unreachable,
                    }
                    c.rx.consume(total);
                    continue;
                }
            }
        }
        if (c.paused) return null;
        const want: u32 = if (c.rx_skip > 0)
            0
        else if (frame.parseHeader(c.rx.data(), c.opts.max_message) catch null) |h|
            frame.header_len + h.len
        else
            frame.header_len;
        switch (loop.fill(c, want)) {
            .progress => {},
            .starved, .failed => return null,
            .wait => {
                if ((c.rx.len() > 0 or c.rx_skip > 0) and c.partial_since == 0) {
                    c.partial_since = loop.now;
                    loop.scheduleSweep(loop.now + @as(i64, c.opts.frame_timeout_ms) * std.time.ns_per_ms);
                }
                loop.releaseRx(c);
                return null;
            },
            .eof => {
                loop.onEof(c);
                return null;
            },
        }
    }
}

fn fill(loop: *Loop, c: *Connection, want: u32) Fill {
    if (!c.readable and !(c.session != null and c.session.?.pending())) return .wait;
    const target = @max(want, @min(loop.pool.chunk, frame.header_len + c.opts.max_message));
    if (c.rx.mem.len - c.rx.head < target or c.rx.spare().len == 0) {
        const old = c.rx.mem.len;
        const new_size = loop.pool.sizeFor(@max(target, c.rx.len() + 1));
        if (new_size > old and !loop.admitRx(c, new_size - old)) return .starved;
        c.rx.reserve(&loop.pool, target -| c.rx.len()) catch {
            loop.fail(c, .out_of_memory);
            return .failed;
        };
        loop.rx_bytes = loop.rx_bytes - old + c.rx.mem.len;
    }
    var spare = c.rx.spare();
    // While others wait for receive memory, read no further than the frame
    // in progress, so this buffer empties once it is consumed and is
    // released to them instead of being held for the next frame.
    if (loop.starved.head != null and want > c.rx.len()) spare = spare[0..@min(spare.len, want - c.rx.len())];
    if (c.session) |s| {
        const r = s.read(spare) catch |err| {
            if (err == error.Closed) return .eof;
            if (err == error.Transport and s.eof) return .eof;
            loop.fail(c, if (err == error.Transport) transportReason(s.transport_errno) else .protocol_error);
            return .failed;
        };
        if (!loop.checkKey(c, s)) return .failed;
        switch (r) {
            .n => |n| return loop.received(c, n),
            .yield => {
                c.readable = true;
                loop.ready.push(c);
                return .wait;
            },
            .wait => |w| {
                if (w == .want_read) c.readable = false;
                return .wait;
            },
        }
    }
    switch (sys.read(c.fd, spare)) {
        .ok => |n| return if (n == 0) .eof else loop.received(c, n),
        .err => |e| {
            if (e == .AGAIN) {
                c.readable = false;
                return .wait;
            }
            loop.fail(c, transportReason(e));
            return .failed;
        },
    }
}

fn received(loop: *Loop, c: *Connection, n: usize) Fill {
    c.rx.tail += @intCast(n);
    c.last_rx = loop.now;
    loop.stats.bytes_received += n;
    return .progress;
}

/// Starts a graceful close once a TLS key nears its usage limit, and fails
/// the connection if it is used past the limit. Returns false if failed.
fn checkKey(loop: *Loop, c: *Connection, s: *tls.Session) bool {
    switch (s.keyUsage()) {
        .ok => {},
        .rekey => if (c.state == .open) loop.startClose(c, .rekey),
        .exhausted => {
            loop.fail(c, .protocol_error);
            return false;
        },
    }
    return true;
}

fn transportReason(e: linux.E) CloseReason {
    return switch (e) {
        .CONNRESET, .PIPE => .reset,
        else => .io_error,
    };
}

fn onEof(loop: *Loop, c: *Connection) void {
    // A frame cut short is what a crashed or aborting peer leaves behind.
    if (c.rx.len() > 0 or c.rx_skip > 0) return loop.fail(c, .peer_eof);
    c.eof = true;
    if (!c.peer_closed) return loop.fail(c, .peer_eof);
    if (c.shut_wr) loop.finishClose(c);
}

fn finishClose(loop: *Loop, c: *Connection) void {
    loop.fail(c, if (c.peer_initiated) .peer else .local);
}

fn flushDirty(loop: *Loop) void {
    while (loop.dirty.pop()) |c| loop.flushConn(c);
    loop.notifyWritable();
}

fn appendControl(loop: *Loop, c: *Connection, t: frame.Type, payload: []const u8) bool {
    var bytes: [frame.header_len + 8]u8 = undefined;
    frame.writeHeader(bytes[0..frame.header_len], t, @intCast(payload.len));
    @memcpy(bytes[frame.header_len..][0..payload.len], payload);
    return loop.appendControlBytes(c, bytes[0 .. frame.header_len + payload.len]);
}

fn appendControlBytes(loop: *Loop, c: *Connection, bytes: []const u8) bool {
    if (c.tx.len() == 0) startWriteClock(c);
    c.tx.append(&loop.pool, bytes) catch {
        loop.fail(c, .out_of_memory);
        return false;
    };
    c.tx_control += @intCast(bytes.len);
    loop.stats.send_queue_bytes += bytes.len;
    return true;
}

/// Queues an ACK for everything received. False after failing the connection.
fn queueAck(loop: *Loop, c: *Connection) bool {
    var v: [8]u8 = undefined;
    std.mem.writeInt(u64, &v, c.delivery.received, .big);
    if (!loop.appendControl(c, .ack, &v)) return false;
    c.ack_sent = c.delivery.received;
    return true;
}

fn flushConn(loop: *Loop, c: *Connection) void {
    switch (c.state) {
        .connecting, .handshake, .closed => return,
        .preface, .open, .closing => {},
    }
    if (c.state == .open or c.state == .closing) {
        if (c.pong) |p| {
            c.pong = null;
            if (!c.close_queued and c.tx_control < max_control_queued and !loop.appendControl(c, .pong, &p)) return;
        }
        const ack_due = c.delivery.received != c.ack_sent and
            (c.delivery.received - c.ack_sent >= ack_batch or c.state == .closing or c.tx.len() > 0);
        if (ack_due and !c.close_queued and (c.state == .closing or c.tx_control < max_control_queued) and !loop.queueAck(c)) return;
        if (c.state == .closing and !c.close_queued) {
            var v: [2]u8 = undefined;
            std.mem.writeInt(u16, &v, if (c.peer_initiated) @backingInt(frame.CloseCode.normal) else c.close_code, .big);
            if (!loop.appendControl(c, .close, &v)) return;
            c.close_queued = true;
        }
    }

    while (c.tx.len() > 0 and c.writable) {
        const n = loop.write(c) orelse return;
        if (n == 0) break;
        loop.consumeTx(c, n);
    }
    if (c.tx.len() == 0) c.tx.release(&loop.pool);

    if (c.state == .closing and c.close_queued and c.tx.len() == 0 and !c.shut_wr) {
        if (c.session) |s| {
            const status = s.closeNotify() catch .done;
            if (status == .want_write) {
                c.writable = false;
                return;
            }
        }
        sys.shutdown(c.fd, linux.SHUT.WR);
        c.shut_wr = true;
        if (c.eof) loop.finishClose(c);
    }
}

/// Writes from the front of `tx`. Returns bytes consumed, 0 when the
/// socket is full, or null after failing the connection.
fn write(loop: *Loop, c: *Connection) ?u32 {
    const pending = c.tx.data();
    if (c.session) |s| {
        const len: u32 = if (c.tls_inflight != 0) c.tls_inflight else @min(pending.len, 16384);
        const r = s.write(pending[0..len]) catch |err| {
            loop.fail(c, if (err == error.Transport) transportReason(s.transport_errno) else .protocol_error);
            return null;
        };
        switch (r) {
            .n => |n| {
                c.tls_inflight = 0;
                if (!loop.checkKey(c, s)) return null;
                return @intCast(n);
            },
            .wait => {
                c.tls_inflight = len;
                c.writable = false;
                return 0;
            },
        }
    }
    switch (sys.send(c.fd, pending)) {
        .ok => |n| return @intCast(n),
        .err => |e| {
            if (e == .AGAIN) {
                c.writable = false;
                return 0;
            }
            loop.fail(c, transportReason(e));
            return null;
        },
    }
}

fn consumeTx(loop: *Loop, c: *Connection, n: u32) void {
    var left = n;
    var pos: u32 = 0;
    const bytes = c.tx.data();
    while (left > 0) {
        if (c.tx_prefix > 0) {
            const take = @min(left, c.tx_prefix);
            c.tx_prefix -= take;
            left -= take;
            pos += take;
            continue;
        }
        if (c.tx_frame_left == 0) {
            const h = bytes[pos..][0..frame.header_len];
            c.tx_frame_left = frame.header_len + std.mem.readInt(u24, h[1..4], .big);
            c.tx_frame_data = h[0] == @backingInt(frame.Type.data);
        }
        const take = @min(left, c.tx_frame_left);
        if (!c.tx_frame_data) c.tx_control -= take;
        c.tx_frame_left -= take;
        left -= take;
        pos += take;
        if (c.tx_frame_left == 0 and c.tx_frame_data) c.delivery.transmitted += 1;
    }
    c.tx.consume(n);
    c.last_tx = loop.now;
    loop.stats.bytes_sent += n;
    loop.stats.send_queue_bytes -= n;
}

fn sendBudgetFull(loop: *const Loop) bool {
    // A partial write can leave a large allocation holding only a few bytes.
    const capacity = loop.pool.bytes - loop.rx_bytes;
    const max = loop.options.max_send_queue_bytes;
    return loop.stats.send_queue_bytes >= max or capacity / 2 >= max;
}

fn notifyWritable(loop: *Loop) void {
    if (loop.blocked.head == null or loop.sendBudgetFull()) return;
    var it = loop.blocked.head;
    while (it) |c| {
        it = c.blocked.next;
        if (c.state != .open) {
            loop.blocked.remove(c);
            continue;
        }
        if (c.tx.len() > c.opts.send_low_watermark) continue;
        // Sends refused by the loop-wide budget wait for it to drain to
        // half, so they do not flap at the limit.
        if (c.blocked_by_loop and loop.stats.send_queue_bytes > loop.options.max_send_queue_bytes / 2) continue;
        loop.blocked.remove(c);
        if (c.writable_queued) continue;
        c.writable_queued = true;
        loop.pushEvent(.{ .writable = .{ .conn = @fromBackingInt(@intCast(c.handle)), .user = c.user } });
    }
}

fn scheduleSweep(loop: *Loop, at: i64) void {
    const interval = @as(i64, loop.options.sweep_interval_ms) * std.time.ns_per_ms;
    // Round to the sweep cadence so many deadlines share one wakeup.
    const rounded = @max(at, loop.now + interval);
    if (rounded < loop.next_sweep) loop.next_sweep = rounded;
}

/// Starts a pass over every connection's deadlines. Passes start at most
/// once per sweep interval, and only while connections exist.
fn startSweep(loop: *Loop) void {
    loop.next_sweep = std.math.maxInt(i64);
    loop.sweep_cursor = 0;
    if (loop.listeners_paused) loop.resumeListeners();
    // A safety net: every path that frees receive memory wakes waiters.
    loop.wakeStarved();
}

fn readDeadline(c: *const Connection, now: i64) ?CloseReason {
    const ms = std.time.ns_per_ms;
    switch (c.state) {
        .closed => return null,
        .connecting, .handshake, .preface => return if (now - c.created >= @as(i64, c.opts.handshake_timeout_ms) * ms) .handshake_timeout else null,
        .closing => if (now >= c.drain_deadline) return .drain_timeout,
        .open => {},
    }
    if (c.paused or c.starved.linked) return null;
    if (c.partial_since != 0 and now - c.partial_since >= @as(i64, c.opts.frame_timeout_ms) * ms) return .frame_timeout;
    if (c.state == .open and c.opts.idle_timeout_ms != 0 and now - c.last_rx >= c.idleTimeoutNs()) return .idle_timeout;
    return null;
}

fn sweep(loop: *Loop, batch_full: bool) void {
    const now = loop.now;
    const interval = @as(i64, loop.options.sweep_interval_ms) * std.time.ns_per_ms;
    var budget: u32 = sweep_budget;
    var i = loop.sweep_cursor.?;
    defer loop.sweep_cursor = if (i < loop.slots.items.len) i else null;
    while (i < loop.slots.items.len and budget >= sweep_write_cost) : (i += 1) {
        budget -= 1;
        const c = switch (loop.slots.items[i].ptr) {
            .conn => |c| c,
            .listener => |l| {
                if (!l.registered and l.retry_at != 0) loop.scheduleSweep(l.retry_at);
                continue;
            },
            .free => continue,
        };
        const ms = std.time.ns_per_ms;
        // Arriving input cannot satisfy a write deadline, so it is never
        // postponed.
        if ((c.state == .open or c.state == .closing) and c.tx.len() > 0 and now - c.last_tx >= @as(i64, c.opts.write_timeout_ms) * ms) {
            budget -|= sweep_write_cost;
            loop.fail(c, .write_timeout);
            continue;
        }
        if (readDeadline(c, now)) |reason| {
            // After a stall the readable edge may still be in epoll's next batch.
            if (!c.deadline_deferred and !c.paused and !c.starved.linked and (batch_full or c.readable or c.ready.linked)) {
                c.deadline_deferred = true;
                if (batch_full and c.state != .connecting) {
                    c.readable = true;
                    loop.ready.push(c);
                }
                loop.scheduleSweep(now + interval);
                continue;
            }
            budget -|= sweep_write_cost;
            loop.fail(c, reason);
            continue;
        }
        c.deadline_deferred = false;
        if (c.state == .closed) continue;
        if (c.state == .open) {
            const quiet = now - c.last_rx;
            // The peer of a paused connection hung up or its
            // transport failed: nothing more will arrive. What did
            // arrive waits unread for idle_timeout_ms in case the
            // application resumes, then the connection is closed.
            if (c.paused and c.hangup_at != 0 and c.opts.idle_timeout_ms != 0 and now - @max(c.hangup_at, c.last_rx) >= c.idleTimeoutNs()) {
                budget -|= sweep_write_cost;
                const e = sys.socketError(c.fd);
                loop.fail(c, if (e == .SUCCESS) .peer_eof else transportReason(e));
                continue;
            }
            if (c.opts.heartbeat_ms != 0 and quiet >= @as(i64, c.opts.heartbeat_ms) * ms and !c.ping_out) {
                var payload: [8]u8 = undefined;
                std.mem.writeInt(i64, &payload, now, .big);
                budget -|= sweep_write_cost;
                if (!loop.appendControl(c, .ping, &payload)) continue;
                c.ping_out = true;
                loop.dirty.push(c);
            }
            if (c.delivery.received != c.ack_sent and now - c.unacked_since >= ack_interval_ns and c.tx_control < max_control_queued) {
                budget -|= sweep_write_cost;
                if (!loop.queueAck(c)) continue;
                loop.dirty.push(c);
            }
        }
        loop.scheduleSweep(now + interval);
    }
}

test "sources group IPv4 by address and IPv6 by /64" {
    const parse = IpAddress.parse;
    try std.testing.expectEqual(sourceOf(try parse("192.0.2.7", 1)), sourceOf(try parse("::ffff:192.0.2.7", 2)));
    try std.testing.expect(!std.meta.eql(sourceOf(try parse("192.0.2.7", 1)), sourceOf(try parse("192.0.2.8", 1))));
    try std.testing.expectEqual(sourceOf(try parse("2001:db8:1:2::1", 1)), sourceOf(try parse("2001:db8:1:2:ffff::9", 1)));
    try std.testing.expect(!std.meta.eql(sourceOf(try parse("2001:db8:1:2::1", 1)), sourceOf(try parse("2001:db8:1:3::1", 1))));
    // Native IPv6 never shares a key with an IPv4 address.
    try std.testing.expect(!std.meta.eql(sourceOf(try parse("::", 1)), sourceOf(try parse("0.0.0.0", 1))));
}

fn testConn() Connection {
    return .{ .handle = 0, .fd = -1, .state = .open, .transport = .unix, .listener = null, .user = 0, .opts = .{}, .created = 0, .last_rx = 0, .last_tx = 0 };
}

fn testCount(list: anytype) usize {
    var n: usize = 0;
    var it = list.head;
    while (it) |c| : (n += 1) it = if (@TypeOf(list.*) == List("ready")) c.ready.next else c.starved.next;
    return n;
}

test "receive memory goes to waiting connections in order, waking only those that fit" {
    const loop = try Loop.init(std.testing.allocator, .{ .buffer_size = 16 << 10, .max_receive_buffer_bytes = 100 << 10 });
    defer loop.deinit();
    var conns: [4]Connection = @splat(testConn());
    const a = &conns[0];
    const b = &conns[1];
    const c = &conns[2];
    const d = &conns[3];
    // Another connection holds 30 KiB; three each need 40 KiB.
    loop.rx_bytes = 30 << 10;
    try std.testing.expect(loop.admitRx(a, 40 << 10));
    loop.rx_bytes += 40 << 10;
    try std.testing.expect(!loop.admitRx(b, 40 << 10));
    try std.testing.expect(!loop.admitRx(c, 40 << 10));
    try std.testing.expectEqual(@as(usize, 2), testCount(&loop.starved));

    // 30 KiB are released: only b fits, and its memory is set aside.
    loop.rx_bytes -= 30 << 10;
    loop.wakeStarved();
    try std.testing.expectEqual(@as(usize, 1), testCount(&loop.ready));
    try std.testing.expect(loop.ready.head == b);
    try std.testing.expectEqual(@as(usize, 40 << 10), loop.rx_reserved);

    // Room for d, but c waits first, and b's reservation is not d's.
    try std.testing.expect(!loop.admitRx(d, 1 << 10));
    try std.testing.expect(loop.starved.head == c and loop.starved.tail == d);
    // b uses what was set aside for it.
    try std.testing.expect(loop.admitRx(b, 40 << 10));
    try std.testing.expectEqual(@as(usize, 0), loop.rx_reserved);
    loop.rx_bytes += 40 << 10;
    _ = loop.ready.pop();

    // a releases its 40 KiB: now both c and d fit.
    loop.rx_bytes -= 40 << 10;
    loop.wakeStarved();
    try std.testing.expect(loop.ready.head == c and loop.ready.tail == d);
    try std.testing.expectEqual(@as(usize, 41 << 10), loop.rx_reserved);
    while (loop.ready.pop()) |x| loop.dropRxClaims(x);

    // c needs 50 KiB, d 30 KiB; only c fits. Woken but not reading, c
    // gives its memory back, and d is woken in its place.
    loop.rx_bytes += 30 << 10;
    try std.testing.expect(!loop.admitRx(c, 50 << 10) and !loop.admitRx(d, 30 << 10));
    loop.rx_bytes -= 30 << 10;
    loop.wakeStarved();
    try std.testing.expect(loop.ready.head == c and loop.ready.tail == c and loop.starved.head == d);
    _ = loop.ready.pop();
    loop.dropRxClaims(c);
    loop.wakeStarved();
    try std.testing.expect(loop.ready.head == d and loop.starved.head == null);
    _ = loop.ready.pop();
    loop.dropRxClaims(d);
    try std.testing.expectEqual(@as(usize, 0), loop.rx_reserved);
}

test "receiving cannot deadlock when starved connections hold all the memory" {
    const loop = try Loop.init(std.testing.allocator, .{ .buffer_size = 16 << 10, .max_receive_buffer_bytes = 32 << 10 });
    defer loop.deinit();
    var pool_mem: [2][16 << 10]u8 = undefined;
    var conns: [2]Connection = @splat(testConn());
    var fresh = testConn();
    loop.rx_bytes = 32 << 10;
    try std.testing.expect(!loop.admitRx(&fresh, 16 << 10));
    // Each holds a full pooled buffer and needs 48 KiB more for its frame.
    for (&conns, &pool_mem) |*x, *m| {
        x.rx.mem = m;
        try std.testing.expect(!loop.admitRx(x, 48 << 10));
    }
    try std.testing.expectEqual(loop.rx_bytes, loop.rx_starved);
    // Nothing else holds memory, so the first may exceed the budget; the
    // second waits for it.
    loop.wakeStarved();
    try std.testing.expect(loop.ready.head == &conns[0] and loop.ready.tail == &conns[0]);
    try std.testing.expect(loop.starved.head == &fresh and loop.starved.tail == &conns[1]);
    try std.testing.expect(loop.admitRx(&conns[0], 48 << 10));
    _ = loop.ready.pop();
    loop.dropRxClaims(&fresh);
    for (&conns) |*x| {
        loop.dropRxClaims(x);
        loop.rx_bytes -= x.rx.mem.len;
        x.rx.mem = &.{};
    }
}

fn testSocket(loop: *Loop) !*Connection {
    const fd = switch (sys.socket(linux.AF.UNIX, linux.SOCK.STREAM, 0)) {
        .ok => |v| v,
        .err => return error.SystemResources,
    };
    errdefer sys.close(fd);
    return loop.create(fd, .unix, .{}, null, 0);
}

test "the default pool still fits a 16 KiB receive budget" {
    const loop = try Loop.init(std.testing.allocator, .{ .max_receive_buffer_bytes = 16 << 10 });
    defer loop.deinit();
    try std.testing.expectEqual(16 << 10, loop.pool.chunk);
}

test "the default pool fits a full record of payload and its ACK" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    const c = try testSocket(loop);
    c.state = .open;
    c.peer_max = frame.max_payload;
    c.delivery.received = 1;
    _ = try loop.send(@fromBackingInt(c.handle), &@as([16 << 10]u8, @splat(42)));
    loop.flush();
    try std.testing.expectEqual(loop.pool.chunk, c.tx.mem.len);
    try std.testing.expectEqual(c.delivery.received, c.ack_sent);
}

test "a short direct ACK preserves the following frame and delivery counts" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    const c = try testSocket(loop);
    c.state = .open;
    c.peer_max = frame.max_payload;
    const ack = [_]u8{ 3, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1 };
    for (0..ack.len) |split| {
        c.delivery.received += 1;
        loop.finishDirectAck(c, ack[split..]);
        try std.testing.expectEqualSlices(u8, ack[split..], c.tx.data());
        const seq = try loop.send(@fromBackingInt(c.handle), "next");
        loop.consumeTx(c, 1);
        loop.consumeTx(c, c.tx.len());
        try std.testing.expectEqual(seq, c.delivery.transmitted);
        try std.testing.expectEqual(0, c.tx_control);
        try std.testing.expectEqual(0, loop.stats.send_queue_bytes);
    }
}

test "allocation failure after a partial ACK reports the transmitted reply" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    const c = try testSocket(loop);
    c.state = .open;
    c.announced = true;
    c.delivery = .{ .accepted = 1, .transmitted = 1, .received = 1 };
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    loop.pool.gpa = failing.allocator();
    defer loop.pool.gpa = std.testing.allocator;
    loop.finishDirectAck(c, "\x01");
    const closed = loop.next().?.closed;
    try std.testing.expectEqual(CloseReason.out_of_memory, closed.reason);
    try std.testing.expectEqual(1, closed.delivery.accepted);
    try std.testing.expectEqual(1, closed.delivery.transmitted);
}

test "queued closes respect the poll budget and preserve order" {
    const loop = try Loop.init(std.testing.allocator, .{ .max_events_per_poll = 1 });
    defer loop.deinit();
    var handles: [2]Conn = undefined;
    for (&handles) |*handle| {
        const c = try testSocket(loop);
        c.announced = true;
        handle.* = @fromBackingInt(c.handle);
        loop.close(handle.*, .abort);
    }
    loop.poll(0);
    try std.testing.expectEqual(handles[0], loop.next().?.closed.conn);
    try std.testing.expect(loop.next() == null);
    try std.testing.expectEqual(0, loop.timeoutMs());
    loop.poll(0);
    try std.testing.expectEqual(handles[1], loop.next().?.closed.conn);
    try std.testing.expect(loop.next() == null);
    try std.testing.expectEqual(0, loop.connections);
}

test "retained send capacity applies backpressure until the buffer is released" {
    const loop = try Loop.init(std.testing.allocator, .{ .max_send_queue_bytes = 32 << 10 });
    defer loop.deinit();
    const c = try testSocket(loop);
    c.state = .open;
    c.peer_max = frame.max_payload;
    c.writable = false;
    const handle: Conn = @fromBackingInt(c.handle);
    _ = try loop.send(handle, &@as([64 << 10]u8, @splat(0)));
    loop.consumeTx(c, c.tx.len() - 1);
    try std.testing.expectError(error.WouldBlock, loop.send(handle, "next"));
    loop.notifyWritable();
    try std.testing.expect(!c.writable_queued);
    loop.consumeTx(c, 1);
    loop.flush();
    try std.testing.expectEqual(handle, loop.next().?.writable.conn);
    try std.testing.expectEqual(@as(u64, 2), try loop.send(handle, "next"));
}

test "a fragmented empty extension clears its frame deadline" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    const c = try testSocket(loop);
    c.state = .open;
    try c.rx.append(&loop.pool, "\x80");
    loop.rx_bytes += c.rx.mem.len;
    try std.testing.expect(loop.frames(c) == null and c.partial_since != 0);
    try c.rx.append(&loop.pool, "\x00\x00\x00");
    try std.testing.expect(loop.frames(c) == null and c.partial_since == 0);
}

test "deadlines start at the operation and a full epoll batch allows one last read" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    loop.now -= 60 * std.time.ns_per_s;
    const c = try testSocket(loop);
    try std.testing.expect(readDeadline(c, sys.now()) == null);
    c.state = .open;
    c.last_rx = loop.now;
    loop.now = sys.now();
    loop.startSweep();
    loop.sweep(true);
    try std.testing.expect(c.readable and c.ready.linked and c.deadline_deferred);
    loop.now -= 60 * std.time.ns_per_s;
    const handle: Conn = @fromBackingInt(c.handle);
    loop.setPaused(handle, true);
    loop.setPaused(handle, false);
    try std.testing.expect(readDeadline(c, sys.now()) == null);
    loop.close(handle, .graceful);
    try std.testing.expect(readDeadline(c, sys.now()) == null);
}

test "the write clock starts when the send queue stops being empty" {
    const loop = try Loop.init(std.testing.allocator, .{});
    defer loop.deinit();
    var c = testConn();
    const before = sys.now();
    try std.testing.expect(loop.appendControl(&c, .pong, &@as([8]u8, @splat(0))));
    try std.testing.expect(c.last_tx >= before);
    loop.stats.send_queue_bytes -= c.tx.len();
    c.tx.free(&loop.pool);
}

test "keepalive gives up on unacknowledged data no sooner than the write timeout" {
    for ([_]struct { o: ConnOptions, ms: c_int }{
        .{ .o = .{}, .ms = 60_000 },
        .{ .o = .{ .write_timeout_ms = 90_000 }, .ms = 90_000 },
        .{ .o = .{ .tcp_keepalive_interval_s = std.math.maxInt(c_int), .tcp_keepalive_count = std.math.maxInt(c_int) }, .ms = std.math.maxInt(c_int) },
    }) |case| {
        const fd_ = switch (sys.socket(linux.AF.INET, linux.SOCK.STREAM, linux.IPPROTO.TCP)) {
            .ok => |v| v,
            .err => return error.SkipZigTest,
        };
        defer sys.close(fd_);
        applyTcpOptions(fd_, case.o);
        var v: c_int = 0;
        var len: linux.socklen_t = @sizeOf(c_int);
        _ = linux.getsockopt(fd_, linux.IPPROTO.TCP, linux.TCP.USER_TIMEOUT, std.mem.asBytes(&v), &len);
        try std.testing.expectEqual(case.ms, v);
    }
}
