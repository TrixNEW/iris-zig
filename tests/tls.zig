const std = @import("std");
const iris = @import("iris");
const util = @import("util.zig");
const gpa = util.gpa;
const devcert = iris.tls.devcert;

const Pki = struct {
    ca: *devcert.Authority,
    server: devcert.Pem,
    client: devcert.Pem,

    fn init() !Pki {
        const ca = try devcert.Authority.init(gpa, "iris test ca");
        errdefer ca.deinit(gpa);
        const server = try ca.issue(gpa, .{ .subject = "CN=server", .dns = &.{"server.iris.test"} });
        errdefer server.deinit(gpa);
        const client = try ca.issue(gpa, .{ .subject = "CN=client", .uris = &.{"spiffe://iris.test/client"} });
        return .{ .ca = ca, .server = server, .client = client };
    }

    fn deinit(p: *Pki) void {
        p.client.deinit(gpa);
        p.server.deinit(gpa);
        p.ca.deinit(gpa);
    }

    fn serverCtx(p: *Pki, auth: iris.tls.Authorization) !*iris.tls.Context {
        return iris.tls.Context.create(gpa, .{
            .role = .server,
            .ca_pem = p.ca.pem.cert,
            .cert_pem = p.server.cert,
            .key_pem = p.server.key,
            .authorization = auth,
        });
    }

    fn clientCtx(p: *Pki, leaf: devcert.Pem, server_name: ?[]const u8, auth: iris.tls.Authorization) !*iris.tls.Context {
        return iris.tls.Context.create(gpa, .{
            .role = .client,
            .ca_pem = p.ca.pem.cert,
            .cert_pem = leaf.cert,
            .key_pem = leaf.key,
            .server_name = server_name,
            .authorization = auth,
        });
    }
};

const Session = struct {
    client: iris.Conn = undefined,
    server: ?iris.Conn = null,
    client_open: bool = false,
    client_closed: ?iris.CloseReason = null,
    reply: ?[]u8 = null,

    fn handle(s: *Session, loop: *iris.Loop, ev: iris.Event) !void {
        switch (ev) {
            .opened => |o| if (o.listener != null) {
                s.server = o.conn;
            } else {
                s.client_open = true;
            },
            .message => |m| if (m.conn == s.client) {
                s.reply = try gpa.dupe(u8, m.data);
            } else {
                _ = try loop.send(m.conn, m.data);
            },
            .closed => |c| if (c.conn == s.client) {
                s.client_closed = c.reason;
            },
            .writable => {},
        }
    }

    fn openOrClosed(s: *Session) bool {
        return (s.client_open and s.server != null) or s.client_closed != null;
    }

    fn replied(s: *Session) bool {
        return s.reply != null;
    }
};

fn listenTls(loop: *iris.Loop, ctx: *iris.tls.Context) !std.Io.net.IpAddress {
    const l = try loop.listen(.{
        .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("127.0.0.1", 0) },
        .security = .{ .tls = ctx },
    });
    return loop.listenerAddress(l).?;
}

test "mutual TLS echo and peer identity" {
    var pki = try Pki.init();
    defer pki.deinit();
    const server_ctx = try pki.serverCtx(.{ .names = &.{"spiffe://iris.test/client"} });
    defer server_ctx.release();
    const client_ctx = try pki.clientCtx(pki.client, "server.iris.test", .{ .names = &.{"server.iris.test"} });
    defer client_ctx.release();

    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    const address = try listenTls(loop, server_ctx);
    var s: Session = .{};
    defer if (s.reply) |r| gpa.free(r);
    s.client = try loop.connect(.{ .endpoint = .{ .tcp = address }, .security = .{ .tls = client_ctx } });
    try util.runUntil(loop, &s, Session.handle, Session.openOrClosed, 5000);
    try std.testing.expect(s.client_open);

    const server_peer = loop.peer(s.server.?).?.tls.identity;
    try std.testing.expectEqualStrings("spiffe://iris.test/client", server_peer.nameSlice());
    const client_peer = loop.peer(s.client).?.tls.identity;
    try std.testing.expectEqualStrings("server.iris.test", client_peer.nameSlice());

    var big: [100_000]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i * 13);
    _ = try loop.send(s.client, &big);
    try util.runUntil(loop, &s, Session.handle, Session.replied, 5000);
    try std.testing.expectEqualSlices(u8, &big, s.reply.?);
}

test "SPKI pin authorizes and a wrong pin refuses" {
    var pki = try Pki.init();
    defer pki.deinit();
    // Learn the client's SPKI digest from a first, name-authorized session.
    var pin: [32]u8 = undefined;
    {
        const server_ctx = try pki.serverCtx(.{ .any_verified = true });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(pki.client, "server.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        const loop = try iris.Loop.init(gpa, .{});
        defer loop.deinit();
        const address = try listenTls(loop, server_ctx);
        var s: Session = .{};
        s.client = try loop.connect(.{ .endpoint = .{ .tcp = address }, .security = .{ .tls = client_ctx } });
        try util.runUntil(loop, &s, Session.handle, Session.openOrClosed, 5000);
        pin = loop.peer(s.server.?).?.tls.identity.spki_sha256;
    }
    for ([_]bool{ true, false }) |good| {
        var wrong = pin;
        wrong[0] ^= 1;
        const server_ctx = try pki.serverCtx(.{ .spki_sha256 = &.{if (good) pin else wrong} });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(pki.client, "server.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        const loop = try iris.Loop.init(gpa, .{});
        defer loop.deinit();
        const address = try listenTls(loop, server_ctx);
        var s: Session = .{};
        s.client = try loop.connect(.{ .endpoint = .{ .tcp = address }, .security = .{ .tls = client_ctx } });
        try util.runUntil(loop, &s, Session.handle, Session.openOrClosed, 5000);
        try std.testing.expectEqual(good, s.client_open);
        if (!good) try std.testing.expectEqual(@as(u64, 1), loop.getStats().auth_failures);
    }
}

fn expectRefused(pki: *Pki, server_ctx: *iris.tls.Context, client_ctx: *iris.tls.Context) !iris.Stats {
    _ = pki;
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    const address = try listenTls(loop, server_ctx);
    var s: Session = .{};
    s.client = try loop.connect(.{ .endpoint = .{ .tcp = address }, .security = .{ .tls = client_ctx } });
    try util.runUntil(loop, &s, Session.handle, Session.openOrClosed, 5000);
    try std.testing.expect(!s.client_open);
    try std.testing.expect(s.server == null);
    // Let the server side notice too.
    loop.poll(20);
    while (loop.next()) |_| {}
    return loop.getStats();
}

test "unauthorized, untrusted and mismatched peers are refused" {
    var pki = try Pki.init();
    defer pki.deinit();

    // Trusted client certificate whose name the server does not allow.
    {
        const server_ctx = try pki.serverCtx(.{ .names = &.{"spiffe://iris.test/other"} });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(pki.client, "server.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        const stats = try expectRefused(&pki, server_ctx, client_ctx);
        try std.testing.expect(stats.auth_failures >= 1);
    }
    // Client expects a different server name.
    {
        const server_ctx = try pki.serverCtx(.{ .any_verified = true });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(pki.client, "other.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        _ = try expectRefused(&pki, server_ctx, client_ctx);
    }
    // Client certificate from an untrusted authority.
    {
        const rogue = try devcert.Authority.init(gpa, "rogue");
        defer rogue.deinit(gpa);
        const leaf = try rogue.issue(gpa, .{ .uris = &.{"spiffe://iris.test/client"} });
        defer leaf.deinit(gpa);
        const server_ctx = try pki.serverCtx(.{ .any_verified = true });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(leaf, "server.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        const stats = try expectRefused(&pki, server_ctx, client_ctx);
        try std.testing.expect(stats.handshake_failures >= 1);
    }
    // Expired client certificate.
    {
        const leaf = try pki.ca.issue(gpa, .{ .uris = &.{"spiffe://iris.test/client"}, .not_before = "20200101000000", .not_after = "20210101000000" });
        defer leaf.deinit(gpa);
        const server_ctx = try pki.serverCtx(.{ .any_verified = true });
        defer server_ctx.release();
        const client_ctx = try pki.clientCtx(leaf, "server.iris.test", .{ .any_verified = true });
        defer client_ctx.release();
        const stats = try expectRefused(&pki, server_ctx, client_ctx);
        try std.testing.expect(stats.handshake_failures >= 1);
    }
}

test "context rejects empty authorization and bad PEM" {
    var pki = try Pki.init();
    defer pki.deinit();
    try std.testing.expectError(error.NoAuthorizationRule, pki.serverCtx(.{}));
    try std.testing.expectError(error.InvalidCertificate, iris.tls.Context.create(gpa, .{
        .role = .server,
        .ca_pem = pki.ca.pem.cert,
        .cert_pem = "not a certificate",
        .key_pem = pki.server.key,
        .authorization = .{ .any_verified = true },
    }));
    try std.testing.expectError(error.InvalidKey, iris.tls.Context.create(gpa, .{
        .role = .server,
        .ca_pem = pki.ca.pem.cert,
        .cert_pem = pki.server.cert,
        .key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        .authorization = .{ .any_verified = true },
    }));
    for ([_]u64{ 0, iris.tls.max_rekey_blocks + 1 }) |blocks| try std.testing.expectError(error.InvalidOptions, iris.tls.Context.create(gpa, .{
        .role = .server,
        .ca_pem = pki.ca.pem.cert,
        .cert_pem = pki.server.cert,
        .key_pem = pki.server.key,
        .authorization = .{ .any_verified = true },
        .rekey_blocks = blocks,
    }));
}

test "TLS listener rejects a client-role context and plaintext peers" {
    var pki = try Pki.init();
    defer pki.deinit();
    const client_ctx = try pki.clientCtx(pki.client, null, .{ .any_verified = true });
    defer client_ctx.release();
    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    try std.testing.expectError(error.InvalidOptions, loop.listen(.{
        .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("127.0.0.1", 0) },
        .security = .{ .tls = client_ctx },
    }));

    // A plaintext Iris client against a TLS listener never opens.
    const server_ctx = try pki.serverCtx(.{ .any_verified = true });
    defer server_ctx.release();
    const address = try listenTls(loop, server_ctx);
    var s: Session = .{};
    s.client = try loop.connect(.{ .endpoint = .{ .tcp = address }, .security = .insecure_plaintext, .conn = .{ .handshake_timeout_ms = 500 } });
    try util.runUntil(loop, &s, Session.handle, Session.openOrClosed, 5000);
    try std.testing.expect(!s.client_open);
    try std.testing.expect(s.server == null);
}

test "handshake bursts are spread over polls and all complete" {
    var pki = try Pki.init();
    defer pki.deinit();
    const server_ctx = try pki.serverCtx(.{ .any_verified = true });
    defer server_ctx.release();
    const client_ctx = try pki.clientCtx(pki.client, "server.iris.test", .{ .any_verified = true });
    defer client_ctx.release();

    const server = try iris.Loop.init(gpa, .{ .handshakes_per_poll = 2 });
    defer server.deinit();
    const client = try iris.Loop.init(gpa, .{});
    defer client.deinit();
    // Handshake deadlines generous enough for valgrind, where 40
    // handshakes take longer than the default 10 s.
    const conn: iris.ConnOptions = .{ .handshake_timeout_ms = 60_000 };
    const l = try server.listen(.{
        .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("127.0.0.1", 0) },
        .security = .{ .tls = server_ctx },
        .conn = conn,
    });
    const address = server.listenerAddress(l).?;

    const n = 40;
    for (0..n) |_| _ = try client.connect(.{ .endpoint = .{ .tcp = address }, .security = .{ .tls = client_ctx }, .conn = conn });
    var server_open: usize = 0;
    var client_open: usize = 0;
    var max_handshakes_per_cycle: u64 = 0;
    const deadline = util.now() + 60 * std.time.ns_per_s;
    while (server_open < n or client_open < n) {
        if (util.now() > deadline) return error.Timeout;
        server.poll(1);
        var opened_now: u64 = 0;
        while (server.next()) |ev| if (ev == .opened) {
            server_open += 1;
            opened_now += 1;
        };
        max_handshakes_per_cycle = @max(max_handshakes_per_cycle, opened_now);
        client.poll(1);
        while (client.next()) |ev| if (ev == .opened) {
            client_open += 1;
        };
    }
    // A TLS 1.3 server handshake takes two steps here (ClientHello, then
    // the client's Finished), so at most two sessions can open per cycle.
    try std.testing.expect(max_handshakes_per_cycle <= 2);
}
