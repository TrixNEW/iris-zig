# Iris

Iris is an internal, message-oriented transport for backend services. It
moves discrete messages between authenticated peers over:

- **Unix domain sockets**, with peers identified by kernel credentials
  (UID/GID policy) and hardened socket path handling;
- **TCP with mutual TLS 1.3** (Mbed TLS), with certificate-name or
  key-pin authorization. No fallback to older TLS, no 0-RTT.

Both use the same versioned, length-prefixed wire format. Iris is a library
with an event loop on epoll (no thread per connection) that the
application drives from its own thread or embeds in another event loop. It
has a Zig API and a stable C ABI (`libiris.a`, `libiris.so`).

What it provides:

- explicit backpressure: bounded per-connection and loop-wide queues, a
  `writable` event after a refused send, nothing dropped silently;
- delivery accounting per connection: messages accepted, transmitted,
  acknowledged by the peer application, and received;
- heartbeats, idle, handshake, frame (slowloris), write and drain
  deadlines; graceful close with draining;
- bounded work per loop iteration and fairness between connections;
- counters for observability.

Linux only. Zig 0.17.0. Developed and tested on x86_64 glibc; the
integration tests also pass as x86_64 musl and, under qemu-user, aarch64
musl builds.

## Build

```sh
zig build                              # zig-out/lib/libiris.{a,so}, zig-out/include/iris.h
zig build test                         # unit, integration and C ABI tests
zig build test -Doptimize=ReleaseSafe  # also Debug and ReleaseFast
zig build test -Dsanitize-thread=true  # ThreadSanitizer
zig build examples                     # build and run examples/echo.zig and examples/echo.c
zig build interop                      # against Python ssl/OpenSSL; needs python3 and openssl
zig build bench -Doptimize=ReleaseFast # benchmarks; -- --quick, or -- <filter>
zig build fuzz -Doptimize=ReleaseSafe --fuzz   # coverage-guided fuzzing
```

Valgrind (memcheck) does not decode SHA-NI, so build the test binaries for
an older CPU model:

```sh
zig build test-bin -Dcpu=x86_64_v2 -p /tmp/iris-vg
valgrind --leak-check=full --errors-for-leak-kinds=definite,indirect /tmp/iris-vg/bin/iris-integration
valgrind --leak-check=full /tmp/iris-vg/bin/c-abi-test
```

Cross-compilation works as usual, e.g. `-Dtarget=aarch64-linux-musl`.

As a Zig dependency: `zig fetch --save <url>`, then
`b.dependency("iris", .{ ... }).module("iris")`.

## Example

```zig
const loop = try iris.Loop.init(gpa, .{});
defer loop.deinit();
_ = try loop.listen(.{
    .endpoint = .{ .unix = "/run/svc/iris.sock" },
    .security = .{ .unix = .{} }, // peers must run as this user
});
while (true) {
    loop.poll(-1);
    while (loop.next()) |event| switch (event) {
        // Echo. A real server handles error.WouldBlock (wait for .writable).
        .message => |m| _ = loop.send(m.conn, m.data) catch 0,
        else => {},
    };
}
```

Complete programs: [examples/echo.zig](examples/echo.zig) (mutual TLS) and
[examples/echo.c](examples/echo.c) (C ABI, Unix socket).

## Documentation

- [docs/architecture.md](docs/architecture.md): the loop, worker and
  embedded modes, ownership and lifetimes, backpressure, deadlines,
  multi-core use, observability
- [docs/api.md](docs/api.md): Zig API, C ABI and compatibility rules
- [docs/protocol.md](docs/protocol.md): wire format, delivery accounting,
  closing
- [docs/security.md](docs/security.md): threat model and mitigations
- [docs/deployment.md](docs/deployment.md): containers, UID/GID mapping,
  certificates, sizing, shutdown
- [docs/benchmarks.md](docs/benchmarks.md): method and results

## Verification

What the repository runs, and what was run while developing it:

- `zig build test`: unit tests, integration tests over real sockets
  (framing, partial I/O, backpressure, deadlines, closing, TLS
  authorization, Unix path attacks, concurrency with `wake` and
  multi-loop listeners), C ABI test; passing in Debug, ReleaseSafe,
  ReleaseFast and with ThreadSanitizer.
- Fuzz targets for the frame parser and a hostile peer driving a real loop
  (checking resource invariants), without findings: the frame parser for
  about 3 million iterations, the hostile peer for 0.3 million on the
  final code and 1.7 million more on earlier revisions.
- Valgrind memcheck on the integration and C ABI tests: no errors, no
  leaks.
- Interop against an independent Python implementation of the protocol
  over OpenSSL TLS, in both directions, including refused TLS 1.2,
  missing and untrusted client certificates.
- Cross-builds for aarch64-linux-gnu, aarch64-linux-musl and
  x86_64-linux-musl.
- Adversarial review of the protocol, memory, concurrency, security,
  backpressure, C ABI and build; the defects found were fixed, most with
  regression tests, and the remaining known gaps are listed below and in
  [docs/security.md](docs/security.md).
- A soak run (`iris-bench --soak <seconds>`): steady mixed-size traffic
  over 100 Unix and 100 TLS connections with ten connections replaced per
  second, checking that memory and descriptors stay flat and that every
  accepted message arrives; see [docs/benchmarks.md](docs/benchmarks.md#soak).
- Benchmarks as described in [docs/benchmarks.md](docs/benchmarks.md).

CI (`.github/workflows/ci.yml`) is set up to run the tests in all three
modes, with ThreadSanitizer and under Valgrind, the interop tests, the
examples, and the cross-builds. It has not run on this work yet: these
commits have not been pushed.

## Limitations

- Linux only (epoll, `SO_PEERCRED`, `/proc`).
- Mbed TLS 3.6 has no TLS 1.3 KeyUpdate: a TLS connection closes with code
  `rekey` after 2³⁴ cipher blocks (256 GiB) in either direction and the
  application reconnects. A peer that sends KeyUpdate is disconnected.
- TLS bulk throughput is bounded by Mbed TLS's AES-GCM (about 250–390 MiB/s
  per connection on the benchmark machine), well below the kernel's TCP
  throughput.
- Each TLS connection holds Mbed TLS record buffers (about 37–39 KiB per side).
- Handshakes are limited per source address (IPv6 per /64). Clients behind
  one NAT share that limit, and an attacker with many addresses is held
  back only by the global `max_handshakes`.
- `send` copies the message unless it is at least 16 KiB and the plaintext
  socket is idle; TLS always copies, and there is no zero-copy send that
  borrows the caller's buffer past the call.
- Deadlines are checked by a periodic sweep and can fire up to one sweep
  interval (100 ms by default) late.
- A paused connection whose peer vanishes without a FIN or RST is noticed
  only by TCP keepalive (TCP) or after it is resumed.
- Send queues grow by doubling, so buffer capacity can reach about twice
  the queued bytes that `max_send_queue_bytes` counts.
- Unix listeners leave a small `<name>.lock` file behind by design.
- Delivery guarantees hold within one connection. Across reconnects,
  messages above `acknowledged` have an unknown fate; applications needing
  exactly-once must deduplicate.

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
