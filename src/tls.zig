//! Mutual TLS 1.3 over Mbed TLS. Verified peers still need an explicit
//! authorization policy match to open a session.

const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");
pub const c = @import("mbedtls");

pub const Role = enum { server, client };

/// Which verified peers may open a session. A peer is allowed when any rule
/// matches; at least one rule must be set.
pub const Authorization = struct {
    /// Allow every peer whose certificate chains to the trust roots.
    any_verified: bool = false,
    /// Subject alternative names to allow: DNS names (compared without
    /// regard to ASCII case) or URIs such as SPIFFE IDs (compared exactly).
    /// A rule containing ':' only matches URIs.
    names: []const []const u8 = &.{},
    /// SHA-256 digests of allowed SubjectPublicKeyInfo DER encodings.
    spki_sha256: []const [32]u8 = &.{},
    /// Final say over peers no other rule allowed. Runs on the loop thread
    /// during the handshake; must not call back into Iris.
    callback: ?*const fn (ctx: ?*anyopaque, peer: *const Peer) callconv(.c) bool = null,
    callback_ctx: ?*anyopaque = null,

    fn isEmpty(a: Authorization) bool {
        return !a.any_verified and a.names.len == 0 and a.spki_sha256.len == 0 and a.callback == null;
    }
};

/// The verified identity of a TLS peer.
pub const Peer = extern struct {
    spki_sha256: [32]u8,
    /// The subject alternative name that matched a `names` rule, else the
    /// first DNS or URI name in the certificate; empty if there is none or
    /// it is longer than 255 bytes. Bytes after `name_len` are zero.
    name_len: u8,
    name: [255]u8,

    pub fn nameSlice(p: *const Peer) []const u8 {
        return p.name[0..p.name_len];
    }
};

pub const Options = struct {
    role: Role,
    /// PEM trust roots that peer certificates must chain to.
    ca_pem: []const u8,
    /// PEM certificate chain presented to peers, leaf first.
    cert_pem: []const u8,
    /// PEM private key for the leaf certificate. Not retained in PEM form.
    key_pem: []const u8,
    authorization: Authorization,
    /// Client only: the name the server certificate must carry as a DNS
    /// subject alternative name. Null leaves name checks to `authorization`.
    server_name: ?[]const u8 = null,
    /// Close a connection gracefully once either direction's key has
    /// protected this many 16-byte blocks (plus one per record), at most
    /// `max_rekey_blocks`. Mbed TLS 3.6 cannot update TLS 1.3 traffic keys,
    /// and RFC 8446 section 5.5 bounds AES-GCM use per key.
    rekey_blocks: u64 = max_rekey_blocks,
};

/// RFC 8446 section 5.5: 2^24.5 full-size AES-GCM records per key, in the
/// units counted here (1026 per full record). A connection still using a
/// key past this is closed at once.
pub const key_limit_blocks: u64 = 23_726_566 * 1026;
/// About 70% of `key_limit_blocks`, leaving room to close gracefully.
pub const max_rekey_blocks: u64 = 1 << 34;

pub const InitError = error{
    /// `rekey_blocks` is 0 or above `max_rekey_blocks`.
    InvalidOptions,
    OutOfMemory,
    InvalidCertificate,
    InvalidKey,
    InvalidTrustRoots,
    /// `authorization` allows nobody.
    NoAuthorizationRule,
    InvalidServerName,
    CryptoInit,
};

/// Shared, immutable TLS configuration. Reference counted so listeners and
/// connections on any thread can keep it alive; `release` from the creator
/// and every user frees it once.
pub const Context = struct {
    gpa: std.mem.Allocator,
    refs: std.atomic.Value(u32),
    role: Role,
    conf: c.mbedtls_ssl_config,
    ca: c.mbedtls_x509_crt,
    cert: c.mbedtls_x509_crt,
    key: c.mbedtls_pk_context,
    arena: std.heap.ArenaAllocator,
    authorization: Authorization,
    server_name: ?[:0]const u8,
    rekey_blocks: u64,

    pub fn create(gpa: std.mem.Allocator, options: Options) InitError!*Context {
        if (options.authorization.isEmpty()) return error.NoAuthorizationRule;
        if (options.rekey_blocks == 0 or options.rekey_blocks > max_rekey_blocks) return error.InvalidOptions;
        if (c.psa_crypto_init() != c.PSA_SUCCESS) return error.CryptoInit;

        const ctx = try gpa.create(Context);
        errdefer gpa.destroy(ctx);
        ctx.* = .{
            .gpa = gpa,
            .refs = .init(1),
            .role = options.role,
            .conf = undefined,
            .ca = undefined,
            .cert = undefined,
            .key = undefined,
            .arena = .init(gpa),
            .authorization = undefined,
            .server_name = null,
            .rekey_blocks = options.rekey_blocks,
        };
        c.mbedtls_ssl_config_init(&ctx.conf);
        c.mbedtls_x509_crt_init(&ctx.ca);
        c.mbedtls_x509_crt_init(&ctx.cert);
        c.mbedtls_pk_init(&ctx.key);
        errdefer ctx.freeMbedtls();
        const arena = ctx.arena.allocator();

        try parsePem(arena, &ctx.ca, options.ca_pem, error.InvalidTrustRoots);
        try parsePem(arena, &ctx.cert, options.cert_pem, error.InvalidCertificate);
        {
            const key = try arena.dupeSentinel(u8, options.key_pem, 0);
            defer std.crypto.secureZero(u8, key);
            if (c.mbedtls_pk_parse_key(&ctx.key, key.ptr, key.len + 1, null, 0, c.mbedtls_psa_get_random, null) != 0)
                return error.InvalidKey;
        }

        const a = options.authorization;
        const names = try arena.alloc([]const u8, a.names.len);
        for (names, a.names) |*dst, src| dst.* = try arena.dupe(u8, src);
        ctx.authorization = .{
            .any_verified = a.any_verified,
            .names = names,
            .spki_sha256 = try arena.dupe([32]u8, a.spki_sha256),
            .callback = a.callback,
            .callback_ctx = a.callback_ctx,
        };
        if (options.server_name) |name| {
            if (name.len == 0 or std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidServerName;
            ctx.server_name = try arena.dupeSentinel(u8, name, 0);
        }

        const conf = &ctx.conf;
        const endpoint: c_int = if (options.role == .server) c.MBEDTLS_SSL_IS_SERVER else c.MBEDTLS_SSL_IS_CLIENT;
        if (c.mbedtls_ssl_config_defaults(conf, endpoint, c.MBEDTLS_SSL_TRANSPORT_STREAM, c.MBEDTLS_SSL_PRESET_DEFAULT) != 0)
            return error.OutOfMemory;
        c.mbedtls_ssl_conf_min_tls_version(conf, c.MBEDTLS_SSL_VERSION_TLS1_3);
        c.mbedtls_ssl_conf_max_tls_version(conf, c.MBEDTLS_SSL_VERSION_TLS1_3);
        c.mbedtls_ssl_conf_tls13_key_exchange_modes(conf, c.MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
        c.mbedtls_ssl_conf_authmode(conf, c.MBEDTLS_SSL_VERIFY_REQUIRED);
        c.mbedtls_ssl_conf_rng(conf, c.mbedtls_psa_get_random, null);
        c.mbedtls_ssl_conf_ca_chain(conf, &ctx.ca, null);
        if (c.mbedtls_ssl_conf_own_cert(conf, &ctx.cert, &ctx.key) != 0) return error.OutOfMemory;
        return ctx;
    }

    fn parsePem(arena: std.mem.Allocator, crt: *c.mbedtls_x509_crt, pem: []const u8, err: InitError) InitError!void {
        // PEM input must be NUL-terminated, with the terminator counted.
        const z = try arena.dupeSentinel(u8, pem, 0);
        if (c.mbedtls_x509_crt_parse(crt, z.ptr, z.len + 1) != 0) return err;
    }

    fn freeMbedtls(ctx: *Context) void {
        c.mbedtls_ssl_config_free(&ctx.conf);
        c.mbedtls_pk_free(&ctx.key);
        c.mbedtls_x509_crt_free(&ctx.cert);
        c.mbedtls_x509_crt_free(&ctx.ca);
        ctx.arena.deinit();
    }

    pub fn acquire(ctx: *Context) *Context {
        _ = ctx.refs.fetchAdd(1, .monotonic);
        return ctx;
    }

    pub fn release(ctx: *Context) void {
        if (ctx.refs.fetchSub(1, .acq_rel) != 1) return;
        ctx.freeMbedtls();
        ctx.gpa.destroy(ctx);
    }

    fn authorize(ctx: *const Context, crt: *const c.mbedtls_x509_crt, peer: *Peer) bool {
        const a = &ctx.authorization;
        std.crypto.hash.sha2.Sha256.hash(crt.pk_raw.p[0..crt.pk_raw.len], &peer.spki_sha256, .{});
        peer.name_len = 0;

        var allowed = a.any_verified;
        for (a.spki_sha256) |pin| {
            if (std.crypto.timing_safe.eql([32]u8, pin, peer.spki_sha256)) allowed = true;
        }
        var san: ?*const c.mbedtls_x509_sequence = &crt.subject_alt_names;
        while (san) |item| : (san = item.next) {
            const tag = item.buf.tag;
            if (item.buf.p == null or (tag != dns_tag and tag != uri_tag)) continue;
            const value = item.buf.p[0..item.buf.len];
            const matched = for (a.names) |name| {
                // DNS names cannot contain ':', so URI rules never match them.
                if (tag == dns_tag and std.mem.indexOfScalar(u8, name, ':') == null and std.ascii.eqlIgnoreCase(name, value)) break true;
                if (tag == uri_tag and std.mem.eql(u8, name, value)) break true;
            } else false;
            if (matched or peer.name_len == 0) setName(peer, value);
            if (matched) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            if (a.callback) |callback| allowed = callback(a.callback_ctx, peer);
        }
        return allowed;
    }

    const dns_tag = c.MBEDTLS_ASN1_CONTEXT_SPECIFIC | c.MBEDTLS_X509_SAN_DNS_NAME;
    const uri_tag = c.MBEDTLS_ASN1_CONTEXT_SPECIFIC | c.MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER;

    /// Names too long to report whole are not reported at all, so a
    /// truncated name can never be mistaken for another identity.
    fn setName(peer: *Peer, value: []const u8) void {
        if (value.len > peer.name.len) {
            peer.name_len = 0;
            return;
        }
        @memcpy(peer.name[0..value.len], value);
        @memset(peer.name[value.len..], 0);
        peer.name_len = @intCast(value.len);
    }
};

/// Bytes the BIO callbacks report as failures, for close reasons.
const bio_send_failed = -0x004E;
const bio_recv_failed = -0x004C;

pub const Status = enum { done, want_read, want_write };

pub const Error = error{
    /// The peer closed the TLS session with close_notify.
    Closed,
    /// The transport reported an error or end of stream.
    Transport,
    /// Handshake, certificate or record failure.
    Protocol,
    /// The certificate verified but the authorization policy refused it.
    Unauthorized,
};

/// One TLS session on a nonblocking socket. Must not move after `init`.
pub const Session = struct {
    ssl: c.mbedtls_ssl_context,
    ctx: *Context,
    fd: sys.fd_t,
    // Mbed TLS requests the five-byte header separately from the record.
    // Read small records in one syscall, charging only bytes handed to TLS.
    ahead: [512]u8 = undefined,
    head: u16 = 0,
    tail: u16 = 0,
    /// Remaining BIO callbacks before yielding this read.
    read_budget: ?u8 = null,
    /// Errno or end of stream seen by the BIO, for diagnostics.
    transport_errno: linux.E = .SUCCESS,
    eof: bool = false,
    /// Blocks plus records protected by each direction's key.
    blocks_out: u64 = 0,
    blocks_in: u64 = 0,
    /// Framing of the incoming record in progress: header bytes seen, the
    /// length field so far, and body bytes still to come.
    rec_header: u8 = 0,
    rec_len: u16 = 0,
    rec_left: u16 = 0,
    peer: Peer = std.mem.zeroes(Peer),

    pub fn init(s: *Session, ctx: *Context, fd: sys.fd_t) error{OutOfMemory}!void {
        s.* = .{ .ssl = undefined, .ctx = ctx.acquire(), .fd = fd };
        c.mbedtls_ssl_init(&s.ssl);
        errdefer s.deinit();
        if (c.mbedtls_ssl_setup(&s.ssl, &ctx.conf) != 0) return error.OutOfMemory;
        if (ctx.role == .client) {
            const name: ?[*:0]const u8 = if (ctx.server_name) |n| n.ptr else null;
            if (c.mbedtls_ssl_set_hostname(&s.ssl, name) != 0) return error.OutOfMemory;
        }
        c.mbedtls_ssl_set_bio(&s.ssl, s, bioSend, bioRecv, null);
    }

    pub fn deinit(s: *Session) void {
        c.mbedtls_ssl_free(&s.ssl);
        s.ctx.release();
    }

    pub fn handshake(s: *Session) Error!Status {
        const rc = c.mbedtls_ssl_handshake(&s.ssl);
        if (rc != 0) return s.status(rc);
        const crt = c.mbedtls_ssl_get_peer_cert(&s.ssl) orelse return error.Protocol;
        if (c.mbedtls_ssl_get_verify_result(&s.ssl) != 0) return error.Protocol;
        if (!s.ctx.authorize(crt, &s.peer)) return error.Unauthorized;
        return .done;
    }

    /// Reads plaintext. Returns 0 with `want_*` status when nothing is ready.
    pub fn read(s: *Session, buf: []u8) Error!union(enum) { n: usize, wait: Status, yield } {
        // One ssl_read can otherwise consume arbitrarily many ignored tickets.
        s.read_budget = 64;
        defer s.read_budget = null;
        const rc = c.mbedtls_ssl_read(&s.ssl, buf.ptr, buf.len);
        if (rc > 0) return .{ .n = @intCast(rc) };
        if (rc == 0 or rc == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return error.Closed;
        if (rc == c.MBEDTLS_ERR_SSL_WANT_READ and s.read_budget == 0) return .yield;
        return .{ .wait = try s.status(rc) };
    }

    /// Encrypts and sends up to one record of `buf`. After `want_write`, the
    /// next call must pass the same bytes again.
    pub fn write(s: *Session, buf: []const u8) Error!union(enum) { n: usize, wait: Status } {
        const rc = c.mbedtls_ssl_write(&s.ssl, buf.ptr, buf.len);
        if (rc > 0) {
            s.blocks_out += blocks(@intCast(rc));
            return .{ .n = @intCast(rc) };
        }
        return .{ .wait = try s.status(rc) };
    }

    pub fn closeNotify(s: *Session) Error!Status {
        const rc = c.mbedtls_ssl_close_notify(&s.ssl);
        if (rc == 0) return .done;
        return s.status(rc);
    }

    /// Whether decrypted or buffered input remains without socket readiness.
    pub fn pending(s: *Session) bool {
        return s.head < s.tail or c.mbedtls_ssl_check_pending(&s.ssl) != 0;
    }

    pub const KeyUsage = enum { ok, rekey, exhausted };

    pub fn keyUsage(s: *const Session) KeyUsage {
        const n = @max(s.blocks_out, s.blocks_in);
        if (n >= key_limit_blocks) return .exhausted;
        if (n >= s.ctx.rekey_blocks) return .rekey;
        return .ok;
    }

    fn status(s: *Session, rc: c_int) Error!Status {
        return switch (rc) {
            c.MBEDTLS_ERR_SSL_WANT_READ => .want_read,
            c.MBEDTLS_ERR_SSL_WANT_WRITE => .want_write,
            c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY => error.Closed,
            bio_send_failed, bio_recv_failed => error.Transport,
            else => if (s.eof) error.Transport else error.Protocol,
        };
    }

    /// What one record of `n` plaintext bytes costs its key: its blocks
    /// with the content-type byte, plus one for the record.
    fn blocks(n: usize) u64 {
        return n / 16 + 2;
    }

    /// Counts the records arriving on the wire. A record of C ciphertext
    /// bytes (the inner plaintext and its 16-byte tag) costs the peer's key
    /// ceil(C / 16): its blocks plus one. Counting ciphertext rather than
    /// decrypted plaintext includes padding and empty records.
    fn countIn(s: *Session, bytes: []const u8) void {
        var i: usize = 0;
        while (i < bytes.len) {
            if (s.rec_left > 0) {
                const n: u16 = @intCast(@min(s.rec_left, bytes.len - i));
                s.rec_left -= n;
                i += n;
                continue;
            }
            // Header: type, version (2), length (2).
            if (s.rec_header >= 3) s.rec_len = s.rec_len << 8 | bytes[i];
            s.rec_header += 1;
            i += 1;
            if (s.rec_header == 5) {
                s.blocks_in += (@as(u64, s.rec_len) + 15) / 16;
                s.rec_left = s.rec_len;
                s.rec_header = 0;
                s.rec_len = 0;
            }
        }
    }

    fn bioSend(ptr: ?*anyopaque, buf: [*c]const u8, len: usize) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(ptr.?));
        return switch (sys.send(s.fd, buf[0..@min(len, std.math.maxInt(c_int))])) {
            .ok => |n| @intCast(n),
            .err => |e| if (e == .AGAIN) c.MBEDTLS_ERR_SSL_WANT_WRITE else blk: {
                s.transport_errno = e;
                break :blk bio_send_failed;
            },
        };
    }

    fn bioRecv(ptr: ?*anyopaque, buf: [*c]u8, len: usize) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(ptr.?));
        if (s.read_budget) |*remaining| {
            if (remaining.* == 0) return c.MBEDTLS_ERR_SSL_WANT_READ;
            remaining.* -= 1;
        }
        const out = buf[0..@min(len, std.math.maxInt(c_int))];
        var n: usize = 0;
        if (s.head == s.tail) {
            const prefetch = s.read_budget != null and out.len == 5;
            n = switch (sys.read(s.fd, if (prefetch) &s.ahead else out)) {
                .ok => |size| size,
                .err => |e| {
                    if (e == .AGAIN) return c.MBEDTLS_ERR_SSL_WANT_READ;
                    s.transport_errno = e;
                    return bio_recv_failed;
                },
            };
            if (n == 0) {
                s.eof = true;
                return bio_recv_failed;
            }
            if (prefetch) {
                s.head = 0;
                s.tail = @intCast(n);
            }
        }
        if (s.head < s.tail) {
            n = @min(out.len, s.tail - s.head);
            @memcpy(out[0..n], s.ahead[s.head..][0..n]);
            s.head += @intCast(n);
        }
        s.countIn(out[0..n]);
        if (s.blocks_in >= key_limit_blocks) return c.MBEDTLS_ERR_SSL_INVALID_RECORD;
        return @intCast(n);
    }
};

comptime {
    // Hidden so a shared library exports only the Iris API.
    @export(&externalRandom, .{ .name = "mbedtls_psa_external_get_random", .visibility = .hidden });
}

/// Randomness for PSA crypto, and through it for all of Mbed TLS.
fn externalRandom(
    _: ?*anyopaque,
    output: [*]u8,
    output_size: usize,
    output_length: *usize,
) callconv(.c) c.psa_status_t {
    if (!sys.getrandom(output[0..output_size])) return c.PSA_ERROR_INSUFFICIENT_ENTROPY;
    output_length.* = output_size;
    return c.PSA_SUCCESS;
}

pub const devcert = @import("tls/devcert.zig");

test "the TLS receive callback yields without consuming input and enforces the hard limit" {
    var fds: [2]sys.fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds)) != .SUCCESS) return error.SystemResources;
    defer for (fds) |fd| sys.close(fd);
    var s: Session = .{ .ssl = undefined, .ctx = undefined, .fd = fds[0], .blocks_in = key_limit_blocks - 2, .read_budget = 0 };
    const header = [_]u8{ 23, 3, 3, 0, 17 };
    try std.testing.expectEqual(header.len, linux.write(fds[1], &header, header.len));
    var buf: [5]u8 = undefined;
    try std.testing.expectEqual(c.MBEDTLS_ERR_SSL_WANT_READ, Session.bioRecv(&s, &buf, buf.len));
    s.read_budget = 1;
    try std.testing.expectEqual(c.MBEDTLS_ERR_SSL_INVALID_RECORD, Session.bioRecv(&s, &buf, buf.len));
    try std.testing.expectEqual(key_limit_blocks, s.blocks_in);
}

test "TLS read-ahead preserves callback limits and charges each record once" {
    var fds: [2]sys.fd_t = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, &fds)) != .SUCCESS) return error.SystemResources;
    defer for (fds) |fd| sys.close(fd);
    var s: Session = .{ .ssl = undefined, .ctx = undefined, .fd = fds[0], .read_budget = 1 };
    const record = [_]u8{ 23, 3, 3, 0, 17 } ++ @as([17]u8, @splat(42));
    const wire = record ++ record;
    try std.testing.expectEqual(wire.len, linux.write(fds[1], &wire, wire.len));
    var buf: [wire.len]u8 = undefined;
    try std.testing.expectEqual(5, Session.bioRecv(&s, &buf, 5));
    try std.testing.expect(s.head < s.tail);
    try std.testing.expect(s.pending());
    try std.testing.expectEqual(2, s.blocks_in);
    try std.testing.expectEqual(c.MBEDTLS_ERR_SSL_WANT_READ, Session.bioRecv(&s, buf[5..].ptr, 17));
    s.read_budget = 4;
    try std.testing.expectEqual(17, Session.bioRecv(&s, buf[5..].ptr, 17));
    try std.testing.expectEqual(2, s.blocks_in);
    try std.testing.expectEqual(5, Session.bioRecv(&s, buf[22..].ptr, 5));
    try std.testing.expectEqual(17, Session.bioRecv(&s, buf[27..].ptr, 17));
    try std.testing.expectEqualSlices(u8, &wire, &buf);
    try std.testing.expectEqual(4, s.blocks_in);
    try std.testing.expectEqual(c.MBEDTLS_ERR_SSL_WANT_READ, Session.bioRecv(&s, &buf, 5));
}

test "incoming key usage is counted from record framing, however it is split" {
    var s: Session = .{ .ssl = undefined, .ctx = undefined, .fd = -1 };
    // Two records: 17 bytes (an empty inner plaintext of 1 byte and the
    // tag: 2 units) and 16401 bytes (16385 inner bytes: 1025 blocks + 1).
    var wire: [5 + 17 + 5 + 16401]u8 = @splat(0);
    wire[0..5].* = .{ 23, 3, 3, 0, 17 };
    wire[22..27].* = .{ 23, 3, 3, 0x40, 0x11 };
    for ([_]usize{ 1, 3, 7, wire.len }) |step| {
        s.blocks_in = 0;
        var i: usize = 0;
        while (i < wire.len) : (i += step) s.countIn(wire[i..@min(wire.len, i + step)]);
        try std.testing.expectEqual(@as(u64, 2 + 1026), s.blocks_in);
        try std.testing.expectEqual(@as(u16, 0), s.rec_left);
        try std.testing.expectEqual(@as(u8, 0), s.rec_header);
    }
}
