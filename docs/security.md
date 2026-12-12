# Security and threat model

## Assets and trust boundaries

Iris connects backend services, for example game servers and the proxies
in front of them. It protects:

- **integrity and authenticity** of messages: a message delivered came from
  an authorized peer, unmodified, in order, exactly once;
- **confidentiality** on TCP;
- **availability** of the process: a peer, authorized or not, cannot
  exhaust its memory, descriptors or CPU beyond configured bounds.

Trust boundaries:

- **Unix sockets**: the kernel. Peers are identified by the credentials
  the kernel recorded when they connected (`SO_PEERCRED`), never by
  anything they send. Filesystem permissions decide who can connect at
  all; the UID/GID policy decides who is accepted.
- **TCP**: the network is hostile. Peers are identified by X.509
  certificates chaining to the configured trust roots, then authorized by
  name or key pin. There is no unauthenticated TCP mode except
  `insecure_plaintext`, which exists for isolated benchmarks and tests and
  must never be reachable from a network.

Out of scope: a compromised peer that holds valid credentials (it can send
anything an authorized peer can, within the limits below); compromise of
the host or kernel; traffic analysis (message sizes and timing are visible
on TCP); denial of service by saturating the network.

## Threats and mitigations

| threat | mitigation |
|---|---|
| Unauthenticated TCP peer | TLS 1.3 with mandatory client certificates on both sides; the handshake fails without one. |
| Valid certificate, wrong service | Authorization after verification: SAN DNS names (ASCII case-insensitive; a rule containing `:` never matches a DNS name) or URIs (exact match); no CN fallback, no wildcards; names longer than 255 bytes are never reported truncated, SHA-256 pins of the subject public key, or an application callback. A context without any rule cannot be created. |
| Server impersonation | Clients verify the server chain, and `server_name` requires the certificate to match that name. This check is Mbed TLS's hostname verification, which accepts a leading wildcard label and falls back to the CN when the certificate has no SAN; authorization rules (above) are stricter. |
| Downgrade | Only TLS 1.3 is compiled in; there is nothing to fall back to. Verified against OpenSSL clients limited to TLS 1.2 (refused). |
| Replay | No session tickets, PSK or 0-RTT data. |
| Long-lived keys over-used | Connections close with code `rekey` after a fixed number of cipher blocks per direction, since Mbed TLS lacks KeyUpdate (a peer's KeyUpdate disconnects it). The default and maximum, 2³⁴ blocks plus records (256 GiB), is about 70% of the RFC 8446 §5.5 AES-GCM limit of 2²⁴·⁵ full records. Received data is counted from ciphertext record lengths, so padded and empty records count; a key used past the RFC limit closes the connection immediately. |
| Unauthorized local process | Unix socket mode 0600 by default, set before `listen`; peer UID/GID policy, defaulting to this process's effective UID only. The overflow ID 65534 (unmapped users from another user namespace) is never matched by default. |
| Symlink or rename attacks on the socket path | The parent directory is opened with `O_NOFOLLOW` and checked (owner must be this user or root; group/world-writable directories are refused unless explicitly allowed); bind happens through `/proc/self/fd/<dir>/<name>`, so later path swaps cannot redirect it, and the socket's mode is set on the node that was checked to be this user's socket, never through a symlink. |
| Deleting another service's socket | A lock file (`<name>.lock`, `flock`) guards stale-socket removal; only a socket owned by this user is removed, and on close the socket is unlinked only if the name still refers to the inode this listener created. Checking and unlinking are two steps, so a directory writable by others (`allow_shared_directory`) must have the sticky bit: then nobody else can remove or rename this user's socket or lock file in between, and the lock file must be a regular file owned by this user. |
| Connection floods | `max_connections` and `max_handshakes` cap connections; at the cap listeners stop accepting (the kernel backlog absorbs the rest). `handshakes_per_poll` bounds public-key work per iteration. Unauthenticated connections never reach the application. `max_handshakes_per_source` (64 by default) caps TCP connections in handshake from one IPv4 address or IPv6 /64 (IPv4-mapped addresses count as IPv4, so a dual-stack listener does not lump all IPv4 peers together); connections over it are closed at accept, so one host cannot hold the global slots. Many sources together (a botnet, or one attacker with many /64s) still can, until `handshake_timeout_ms`; restrict who can reach the port where that matters. Unix peers are checked against the UID/GID policy at accept, before they take a slot, so only authorized local processes can hold Unix handshake slots. |
| Slowloris (slow handshake, slow frame, slow reader) | Handshake timeout from creation; frame timeout once a frame starts; write timeout when the peer stops reading; idle timeout. |
| Memory exhaustion | Per-connection limits (largest message, send watermarks), loop-wide send and receive budgets, extension frames skipped without buffering, only the latest PING answered, and PONGs and ACKs not queued while 4 KiB of control frames wait to be written (a peer that sends PINGs but does not read cannot grow the send queue). Budgets count queued bytes; allocated send buffers can be up to about twice that. |
| Malformed input | Every length, type and state transition is validated; violations close the connection. The parsers are fuzzed (see the README), including a hostile-peer fuzzer that checks resource invariants. |
| Descriptor exhaustion | `accept` failures from running out of descriptors or memory (`EMFILE`, `ENFILE`, `ENOBUFS`, `ENOMEM`) pause the listener for 100 ms instead of spinning; other errors are counted and accepting continues on the next poll. |

## Cryptography

Mbed TLS 3.6.7, built with `src/tls/iris_mbedtls_config.h`:

- TLS 1.3 only; ephemeral (EC)DHE key exchange with P-256, P-384 or X25519;
  ECDSA or RSA certificates.
- Cipher suites, in preference order: AES-128-GCM-SHA256,
  AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256. On x86_64, AES-GCM uses
  AES-NI and PCLMUL when the CPU has them, detected at run time (a build
  for the baseline CPU ran as fast as a native one). On aarch64 Mbed TLS's
  ARMv8 crypto support is compiled in; its speed there was not measured.
- Randomness comes from the kernel (`getrandom`), with no user-space
  DRBG to seed.
- Certificate validity periods are checked against wall-clock time.
- `libiris.a` and `libiris.so` compile their own copy of Mbed TLS with
  hidden visibility, so it cannot clash with another copy in the process
  that loads `libiris.so`. (Static linking of `libiris.a` still merges
  symbols at link time; see [api.md](api.md).)

Private keys are parsed into Mbed TLS at context creation; Iris does not
keep other copies. Applications should zero their own PEM buffers after
`Context.create`.

## Operational guidance

- Issue each service its own certificate with a URI SAN such as
  `spiffe://<trust-domain>/<service>`, and authorize peers by that name.
  Use SPKI pins when a peer's key is fixed.
- Keep trust roots specific to the backend; do not use a public CA bundle.
- Put Unix sockets in a directory owned by the service user with mode 0700
  (or 0750 with a shared group, see [deployment.md](deployment.md)).
- Do not run a service as UID 65534 (`nobody`): in a user namespace that is
  also the ID every unmapped user appears as, so ownership checks on the
  socket directory could not tell them apart.
- Watch `auth_failures`, `handshake_failures`, `protocol_errors` and
  `timeouts` in `getStats()`; steady growth means a misconfigured or hostile
  peer.

## Reporting

Treat any way to make Iris deliver a message from an unauthorized peer,
deliver a message twice or out of order, report one as acknowledged that
was not, or grow memory without bound as a security bug.
