//! Throwaway ECDSA P-256 certificates for tests, examples and benchmarks.
//! Not for production: keys live in memory only and nothing is persisted.

const std = @import("std");
const c = @import("mbedtls");

pub const Pem = struct {
    cert: []u8,
    key: []u8,

    pub fn deinit(p: Pem, gpa: std.mem.Allocator) void {
        gpa.free(p.cert);
        std.crypto.secureZero(u8, p.key);
        gpa.free(p.key);
    }
};

pub const Leaf = struct {
    subject: []const u8 = "CN=iris",
    dns: []const []const u8 = &.{},
    uris: []const []const u8 = &.{},
    not_before: []const u8 = "20250101000000",
    not_after: []const u8 = "20991231235959",
};

pub const Error = error{ OutOfMemory, Mbedtls };

/// A self-signed certificate authority.
pub const Authority = struct {
    key: c.mbedtls_pk_context,
    name: [:0]u8,
    pem: Pem,

    pub fn init(gpa: std.mem.Allocator, name: []const u8) Error!*Authority {
        if (c.psa_crypto_init() != c.PSA_SUCCESS) return error.Mbedtls;
        const a = try gpa.create(Authority);
        errdefer gpa.destroy(a);
        a.name = try std.fmt.allocPrintSentinel(gpa, "CN={s}", .{name}, 0);
        errdefer gpa.free(a.name);
        try generateKey(&a.key);
        errdefer c.mbedtls_pk_free(&a.key);
        a.pem = try write(gpa, &a.key, a.name, &a.key, a.name, .{}, true);
        return a;
    }

    pub fn deinit(a: *Authority, gpa: std.mem.Allocator) void {
        c.mbedtls_pk_free(&a.key);
        a.pem.deinit(gpa);
        gpa.free(a.name);
        gpa.destroy(a);
    }

    /// Issues a leaf certificate with a fresh key.
    pub fn issue(a: *Authority, gpa: std.mem.Allocator, leaf: Leaf) Error!Pem {
        var key: c.mbedtls_pk_context = undefined;
        try generateKey(&key);
        defer c.mbedtls_pk_free(&key);
        const subject = try gpa.dupeSentinel(u8, leaf.subject, 0);
        defer gpa.free(subject);
        return write(gpa, &key, subject, &a.key, a.name, leaf, false);
    }
};

fn generateKey(key: *c.mbedtls_pk_context) Error!void {
    c.mbedtls_pk_init(key);
    errdefer c.mbedtls_pk_free(key);
    if (c.mbedtls_pk_setup(key, c.mbedtls_pk_info_from_type(c.MBEDTLS_PK_ECKEY)) != 0) return error.Mbedtls;
    if (c.mbedtls_ecp_gen_key(c.MBEDTLS_ECP_DP_SECP256R1, c.mbedtls_pk_ec(key.*), c.mbedtls_psa_get_random, null) != 0)
        return error.Mbedtls;
}

fn write(
    gpa: std.mem.Allocator,
    key: *c.mbedtls_pk_context,
    subject: [:0]const u8,
    issuer_key: *c.mbedtls_pk_context,
    issuer: [:0]const u8,
    leaf: Leaf,
    is_ca: bool,
) Error!Pem {
    var crt: c.mbedtls_x509write_cert = undefined;
    c.mbedtls_x509write_crt_init(&crt);
    defer c.mbedtls_x509write_crt_free(&crt);
    c.mbedtls_x509write_crt_set_version(&crt, c.MBEDTLS_X509_CRT_VERSION_3);
    c.mbedtls_x509write_crt_set_md_alg(&crt, c.MBEDTLS_MD_SHA256);
    c.mbedtls_x509write_crt_set_subject_key(&crt, key);
    c.mbedtls_x509write_crt_set_issuer_key(&crt, issuer_key);
    if (c.mbedtls_x509write_crt_set_subject_name(&crt, subject.ptr) != 0) return error.Mbedtls;
    if (c.mbedtls_x509write_crt_set_issuer_name(&crt, issuer.ptr) != 0) return error.Mbedtls;

    var serial: [16]u8 = undefined;
    if (!@import("../sys.zig").getrandom(&serial)) return error.Mbedtls;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    if (c.mbedtls_x509write_crt_set_serial_raw(&crt, &serial, serial.len) != 0) return error.Mbedtls;

    var from: [15]u8 = @splat(0);
    var to: [15]u8 = @splat(0);
    if (leaf.not_before.len != 14 or leaf.not_after.len != 14) return error.Mbedtls;
    @memcpy(from[0..14], leaf.not_before);
    @memcpy(to[0..14], leaf.not_after);
    if (c.mbedtls_x509write_crt_set_validity(&crt, &from, &to) != 0) return error.Mbedtls;
    if (c.mbedtls_x509write_crt_set_basic_constraints(&crt, @intFromBool(is_ca), if (is_ca) 0 else -1) != 0) return error.Mbedtls;
    const usage: c_uint = if (is_ca) c.MBEDTLS_X509_KU_KEY_CERT_SIGN else c.MBEDTLS_X509_KU_DIGITAL_SIGNATURE;
    if (c.mbedtls_x509write_crt_set_key_usage(&crt, usage) != 0) return error.Mbedtls;

    const count = leaf.dns.len + leaf.uris.len;
    if (count > 0) {
        const nodes = try gpa.alloc(c.mbedtls_x509_san_list, count);
        defer gpa.free(nodes);
        for (nodes, 0..) |*node, i| {
            const dns = i < leaf.dns.len;
            const value = if (dns) leaf.dns[i] else leaf.uris[i - leaf.dns.len];
            node.* = std.mem.zeroes(c.mbedtls_x509_san_list);
            node.node.type = if (dns) c.MBEDTLS_X509_SAN_DNS_NAME else c.MBEDTLS_X509_SAN_UNIFORM_RESOURCE_IDENTIFIER;
            node.node.san.unstructured_name = .{ .tag = 0, .len = value.len, .p = @constCast(value.ptr) };
            node.next = if (i + 1 < count) &nodes[i + 1] else null;
        }
        if (c.mbedtls_x509write_crt_set_subject_alternative_name(&crt, &nodes[0]) != 0) return error.Mbedtls;
    }

    var buf: [4096]u8 = undefined;
    if (c.mbedtls_x509write_crt_pem(&crt, &buf, buf.len, c.mbedtls_psa_get_random, null) != 0) return error.Mbedtls;
    const cert = try gpa.dupe(u8, std.mem.sliceTo(&buf, 0));
    errdefer gpa.free(cert);
    defer std.crypto.secureZero(u8, &buf);
    if (c.mbedtls_pk_write_key_pem(key, &buf, buf.len) != 0) return error.Mbedtls;
    return .{ .cert = cert, .key = try gpa.dupe(u8, std.mem.sliceTo(&buf, 0)) };
}
