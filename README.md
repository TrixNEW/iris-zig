# Iris

Iris is a lightweight, message-oriented transport library for communication between backend services. It provides authenticated connections, bounded resource usage, explicit backpressure, and application-level delivery accounting.

Written in Zig for Linux, Iris uses a non-blocking, epoll-based event loop and exposes a native Zig API and C ABI.

## Features

- Unix domain sockets with UID/GID-based peer authorization.
- TCP with mutual TLS 1.3 and certificate-name or public-key pin authorization.
- Versioned binary protocol shared across transports.
- Bounded send and receive queues with explicit backpressure.
- Per-connection delivery accounting and graceful shutdown.
- Configurable deadlines, heartbeats, and resource limits.
- Standalone and embedded event loops.
- Static and shared C libraries.

## Requirements

- Linux
- Zig 0.17.0

## Build

```sh
zig build -Doptimize=ReleaseFast
```

Build artifacts:

- `zig-out/lib/libiris.a`
- `zig-out/lib/libiris.so`
- `zig-out/include/iris.h`

### Zig dependency

```sh
zig fetch --save <url>
```

Add the module to your build configuration:

```zig
b.dependency("iris", .{}).module("iris")
```

## Example

```zig
const loop = try iris.Loop.init(gpa, .{});
defer loop.deinit();

_ = try loop.listen(.{
    .endpoint = .{ .unix = "/run/svc/iris.sock" },
    .security = .{ .unix = .{} },
});

while (true) {
    loop.poll(-1);
    while (loop.next()) |event| switch (event) {
        .message => |m| _ = loop.send(m.conn, m.data) catch 0,
        else => {},
    };
}
```

This example listens on a Unix socket and echoes incoming messages. Production applications must handle `error.WouldBlock` and retry on `.writable`.

Complete examples:

- [echo.zig](examples/echo.zig) — Zig with mutual TLS.
- [echo.c](examples/echo.c) — C ABI with Unix sockets.

## Development

```sh
zig build test
zig build test -Dsanitize-thread=true
zig build examples
zig build interop
zig build bench -Doptimize=ReleaseFast
zig build fuzz -Doptimize=ReleaseSafe --fuzz
```

The test suite covers framing, partial I/O, backpressure, concurrency, deadlines, authentication, resource limits, and C ABI interoperability.

## Documentation

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) | Event loop, ownership, and concurrency |
| [API](docs/api.md) | Zig API and C ABI |
| [Protocol](docs/protocol.md) | Wire format and delivery semantics |
| [Security](docs/security.md) | Threat model and security guarantees |
| [Deployment](docs/deployment.md) | Configuration and deployment |
| [Benchmarks](docs/benchmarks.md) | Performance and methodology |

## Platform support

| Target | Validation |
|---|---|
| x86_64-linux-gnu | Runtime tested |
| x86_64-linux-musl | Runtime tested |
| aarch64-linux-musl | QEMU tested |
| aarch64-linux-gnu | Cross-compiled |

Native Linux release validation, physical AArch64 testing, and remote CI verification remain pending.

## Limitations

- Currently only supports Linux (Planned to expand support in the futher).
- The Mbed TLS backend does not support TLS 1.3 KeyUpdate. Connections close when cryptographic usage limits are reached and must be reestablished.
- Delivery accounting is scoped to a single connection. Exactly-once delivery across reconnects requires application-level deduplication.

Additional constraints are documented in [Security](docs/security.md) and [Deployment](docs/deployment.md).

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
