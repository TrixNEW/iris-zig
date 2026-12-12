# Deployment

## Choosing a transport

- **Same host** (including containers sharing a volume): Unix sockets.
  They are faster, need no certificates, and identify peers by kernel
  credentials.
- **Across hosts**: TCP with mutual TLS. There is no other network mode
  in production; `insecure_plaintext` exists only for isolated benchmarks.

## Unix sockets

The listener creates the socket file itself. Requirements on the parent
directory, checked at `listen`:

- it is a real directory (not a symlink) owned by the listening user or
  root;
- it is not writable by group or others, unless `allow_shared_directory`
  is set and the directory has the sticky bit (mode 1770 or 1777, like
  /tmp), so other users cannot remove or replace the listener's files. A
  shared, writable directory still lets them squat the socket name before
  it is bound (denial of service), though they cannot pass the credential
  policy.

The socket file gets mode 0600 by default (`mode`); connecting requires
write permission on it. Next to it the listener keeps `<name>.lock`, used
to remove a stale socket safely when a service restarts. Lock files are
left in place on shutdown by design (removing them would race with a
concurrent restart); they are empty and harmless.

Peer policy: list the UIDs and/or primary GIDs allowed to connect. With
both lists empty only the listener's own effective UID is allowed. The
client side applies the same kind of policy to the listener's credentials,
so a client cannot be tricked into talking to a socket planted by another
user.

### Between containers

Share one directory (e.g. a named volume mounted at `/run/iris`) between
the containers.

- **Same UID in both containers** (simplest): run both services as the
  same numeric UID, directory mode 0700, socket mode 0600, default policy.
- **Different UIDs**: create a group both services belong to, make the
  directory owned by the server's UID with that group and mode 0750 (the
  server does not need `allow_shared_directory` because the directory is
  not group-writable), set the socket `mode` to 0660, and allow that GID —
  or better, the client's UID — in the policy. Note that the GID checked
  is the peer's *primary* group.
- **User namespaces / rootless containers**: credentials are translated
  into the listener's user namespace. A peer whose UID has no mapping there
  appears as the overflow ID 65534; the default policy never accepts it,
  and listing 65534 explicitly would accept every unmapped user, so don't.
  Make sure both containers map the service UIDs to the same host IDs (for
  example the same `--userns` / `subuid` range).
- Both sides need `/proc` mounted (the listener binds through
  `/proc/self/fd`).

### Socket activation

A service manager can pass an already bound and listening socket.
Hand its descriptor to `listen` with `Endpoint{ .inherit = fd }` (C:
`iris_listen_fd`) together with a Unix policy or TLS context. The
descriptor is duplicated; Iris never removes the path of an inherited
socket.

## TCP with mutual TLS

1. Run a private CA for the backend (for example with `step-ca`, Vault PKI
   or cert-manager). Do not trust public CAs.
2. Issue every service a certificate with a URI SAN naming it, e.g.
   `spiffe://prod/bifrost`, plus DNS SANs if clients use `server_name`.
   ECDSA P-256 keys keep handshakes cheap.
3. Servers authorize client names (`names`), clients set `server_name` and
   authorize the server's name. Pin SPKI hashes where keys are fixed.
4. Rotate certificates by creating a new `tls.Context` and using it for new
   listeners and connections; existing connections keep the old one until
   they close. Validity dates are checked against the wall clock, so keep
   clocks synchronized.
5. Connections close with code `rekey` after the per-direction encryption
   limit (default 256 GiB); clients should reconnect on any close.

Listen on a specific internal address, not `0.0.0.0`, and firewall the
port to known peers; Iris authenticates every connection, but a firewall
keeps unauthenticated handshakes (and their CPU cost) away.

## Sizing and limits

- File descriptors: one per connection plus a few per loop. Raise
  `RLIMIT_NOFILE` above `max_connections`.
- Kernel accept queue: `backlog` is capped by `net.core.somaxconn`.
- Memory: idle connections hold no buffers. Active ones hold up to the
  send high watermark (256 KiB default) plus one message of send queue and
  up to one maximum message of receive buffer. TLS connections hold Mbed
  TLS record buffers on top (about 33 KiB of input plus output buffers per
  connection; roughly 37–39 KiB per connection per side was measured at 10k
  connections). The loop-wide `max_send_queue_bytes` and
  `max_receive_buffer_bytes` budgets cap the totals; send buffers grow
  geometrically, so allocated send memory can reach about twice the
  queued bytes (plan for 2 × `max_send_queue_bytes`).
- CPU: a loop uses one core. Run one loop per worker thread (see
  [architecture.md](architecture.md#multi-core)).

## Shutdown and restarts

Call `shutdown()`, keep polling until `connectionCount()` is 0 or a
deadline passes, then `deinit()`. Every connection reports `closed` with
its delivery counts: messages above `acknowledged` were not confirmed by
the peer application and may need to be resent after reconnecting.
Applications that need exactly-once processing across reconnects must
deduplicate with their own message IDs; Iris guarantees order and
no duplication only within one connection.

## Monitoring

Export `getStats()` (C: `iris_loop_stats`) periodically. Alert on growth
of `auth_failures`, `handshake_failures`, `protocol_errors`, `timeouts`
and `accept_errors`, and watch `send_would_block`, `send_queue_bytes` and
`buffer_bytes` for backpressure.
