//! Mutual-TLS echo over loopback: one loop runs a listener and a client,
//! the server side echoes every message, and the client verifies each reply.
//! Real deployments load PEM files instead of issuing development
//! certificates in-process, and run each side in its own process.
const std = @import("std");
const iris = @import("iris");
const devcert = iris.tls.devcert;

const count = 10_000;

const State = struct {
    client: iris.Conn,
    open: bool = false,
    sent: u64 = 0,
    echoed: u64 = 0,
    closed: ?iris.CloseReason = null,
    delivery: iris.Delivery = .{},

    fn handle(s: *State, loop: *iris.Loop, ev: iris.Event) !void {
        switch (ev) {
            .opened => |o| if (o.conn == s.client) {
                s.open = true;
            },
            .message => |m| if (m.conn == s.client) {
                if (std.mem.readInt(u64, m.data[0..8], .little) != s.echoed) return error.BadEcho;
                s.echoed += 1;
            } else {
                // A server that cannot queue the echo drops the connection;
                // a real one would pause reading with setPaused instead.
                _ = loop.send(m.conn, m.data) catch loop.close(m.conn, .abort);
            },
            .writable => {},
            .closed => |c| if (c.conn == s.client) {
                s.closed = c.reason;
                s.delivery = c.delivery;
            },
        }
    }

    fn drive(s: *State, loop: *iris.Loop) !void {
        loop.poll(100);
        while (loop.next()) |ev| try s.handle(loop, ev);
    }
};

pub fn main() !void {
    var debug: std.heap.DebugAllocator(.{}) = .init;
    defer _ = debug.deinit();
    const gpa = debug.allocator();

    const ca = try devcert.Authority.init(gpa, "example ca");
    defer ca.deinit(gpa);
    const server_pem = try ca.issue(gpa, .{ .subject = "CN=server", .dns = &.{"server.example"} });
    defer server_pem.deinit(gpa);
    const client_pem = try ca.issue(gpa, .{ .subject = "CN=client", .uris = &.{"spiffe://example/client"} });
    defer client_pem.deinit(gpa);

    // Each side names the peer identities it accepts.
    const server_tls = try iris.tls.Context.create(gpa, .{
        .role = .server,
        .ca_pem = ca.pem.cert,
        .cert_pem = server_pem.cert,
        .key_pem = server_pem.key,
        .authorization = .{ .names = &.{"spiffe://example/client"} },
    });
    defer server_tls.release();
    const client_tls = try iris.tls.Context.create(gpa, .{
        .role = .client,
        .ca_pem = ca.pem.cert,
        .cert_pem = client_pem.cert,
        .key_pem = client_pem.key,
        .server_name = "server.example",
        .authorization = .{ .names = &.{"server.example"} },
    });
    defer client_tls.release();

    const loop = try iris.Loop.init(gpa, .{});
    defer loop.deinit();
    const listener = try loop.listen(.{
        .endpoint = .{ .tcp = try std.Io.net.IpAddress.parse("127.0.0.1", 0) },
        .security = .{ .tls = server_tls },
    });
    var s: State = .{ .client = try loop.connect(.{
        .endpoint = .{ .tcp = loop.listenerAddress(listener).? },
        .security = .{ .tls = client_tls },
    }) };

    while (!s.open) {
        if (s.closed) |r| {
            std.debug.print("connect failed: {t}\n", .{r});
            return error.ConnectFailed;
        }
        try s.drive(loop);
    }

    var msg: [256]u8 = @splat(0xab);
    while (s.echoed < count) {
        // Queue until the send queue reaches its high watermark, then let
        // the loop drain it; `writable` reports when sends resume.
        while (s.sent < count) {
            std.mem.writeInt(u64, msg[0..8], s.sent, .little);
            _ = loop.send(s.client, &msg) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            s.sent += 1;
        }
        try s.drive(loop);
        if (s.closed != null) return error.UnexpectedClose;
    }

    loop.close(s.client, .graceful);
    while (s.closed == null) try s.drive(loop);
    std.debug.print("echoed {d} messages; closed: {t}; accepted {d}, transmitted {d}, acknowledged {d}, received {d}\n", .{
        s.echoed,              s.closed.?,                s.delivery.accepted,
        s.delivery.transmitted, s.delivery.acknowledged, s.delivery.received,
    });
    if (s.closed.? != .local or s.delivery.acknowledged != count) return error.IncompleteDelivery;
}
