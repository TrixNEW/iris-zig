<h1 align="center">Iris</h1>

<p align="center">
  <a href="https://ziglang.org/"><img src="https://img.shields.io/badge/Zig-0.17.0-F7A41D?logo=zig&amp;logoColor=white" alt="Zig 0.17.0"></a>
  <img src="https://img.shields.io/badge/Platform-Linux-blue?logo=linux&amp;logoColor=white" alt="Linux">
  <img src="https://img.shields.io/badge/TLS-1.3-2EA44F" alt="TLS 1.3">
  <img src="https://img.shields.io/badge/ABI-C-555555?logo=c" alt="C ABI">
</p>

<p align="center"><em>A high-performance, message-oriented transport library for Zig.</em></p>

<p align="center">
  <strong><a href="#installation">Installation</a> &middot; <a href="#quick-start">Quick Start</a> &middot; <a href="#performance">Performance</a> &middot; <a href="#documentation">Documentation</a></strong>
</p>


---

Iris is a lightweight transport library for communication between backend services over Unix domain sockets and mutually authenticated TLS connections.

Built on Linux's `epoll`, Iris provides asynchronous message delivery, explicit backpressure, bounded resource usage, and application-level delivery accounting through a native Zig API and C ABI.
> Originally built for a lighter internal transport for [Bifrost](https://github.com/TrixNEW/Bifrost) ([Issue Thread](https://github.com/TrixNEW/Bifrost/issues/6))

## Features

- **Transport:** Unix domain sockets and TCP with mutual TLS 1.3.
- **Authentication:** Kernel peer credentials, certificate-name authorization, and public-key pinning.
- **Event-driven I/O:** Non-blocking event loop with standalone, worker, and embedded modes.
- **Backpressure:** Bounded per-connection and loop-wide queues with writable notifications.
- **Delivery accounting:** Track accepted, transmitted, acknowledged, and received messages.
- **Connection management:** Heartbeats, configurable deadlines, and graceful shutdown.
- **Resource management:** Bounded handshakes, fair scheduling, and configurable memory limits.
- **C interoperability:** Static and shared libraries with a C ABI.

## Supported Platforms

Iris requires **Zig 0.17.0** and Linux.

| Target | Validation |
| --- | --- |
| `x86_64-linux-gnu` | Runtime tested |
| `x86_64-linux-musl` | Runtime tested |
| `aarch64-linux-musl` | QEMU tested |
| `aarch64-linux-gnu` | Cross-compiled |

## Installation

### Zig Dependency

```sh
zig fetch --save <repository-url>
```

Add Iris to your `build.zig`:

```zig
const iris = b.dependency("iris", .{
    .target = target,
    .optimize = optimize,
});

exe.root_module.addImport("iris", iris.module("iris"));
```

<details>
<summary><strong>Build from Source</strong></summary>

```sh
zig build -Doptimize=ReleaseFast
```

Build artifacts:

| Artifact | Path |
| --- | --- |
| Static library | `zig-out/lib/libiris.a` |
| Shared library | `zig-out/lib/libiris.so` |
| C header | `zig-out/include/iris.h` |

Cross-compilation:

```sh
zig build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseFast
```

</details>

## Quick Start

A minimal echo server over a Unix domain socket:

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

Production applications should handle `error.WouldBlock`, retain pending messages, and retry on `.writable`.

Complete examples:

- [Zig — Mutual TLS](examples/echo.zig)
- [C — Unix domain sockets](examples/echo.c)

## Performance

Throughput measured over WSL2 loopback using 64 KiB messages, reported as three-run medians.

| Transport | Throughput |
| --- | ---: |
| Raw TCP (batched) | 3,362 MiB/s |
| Iris TCP | **1,287 MiB/s** |
| Iris TLS | **192 MiB/s** |
| rtc-zig (reliable) | 103 MiB/s |

These transports differ in protocol overhead, batching, and delivery semantics. Results are workload-specific; native Linux benchmarks remain pending.

Run the benchmarks:

```sh
zig build bench -Doptimize=ReleaseFast
```

See [benchmarks.md](docs/benchmarks.md) for methodology, latency measurements, load tests, and soak results.

## Documentation

| Document | Description |
| --- | --- |
| [Architecture](docs/architecture.md) | Event loop, concurrency, and ownership |
| [API Reference](docs/api.md) | Zig API and C ABI |
| [Protocol](docs/protocol.md) | Wire format and delivery semantics |
| [Security](docs/security.md) | Authentication, threat model, and limitations |
| [Deployment](docs/deployment.md) | Configuration and deployment |
| [Benchmarks](docs/benchmarks.md) | Performance and verification |

## Development

```sh
zig build unit-test  # Unit tests only
zig build test
zig build examples
zig build interop
```

<details>
<summary><strong>Additional Verification</strong></summary>

```sh
zig build test -Doptimize=ReleaseSafe
zig build test -Doptimize=ReleaseFast
zig build test -Dsanitize-thread=true
zig build fuzz -Doptimize=ReleaseSafe --fuzz
```

The test suite covers framing, partial I/O, backpressure, authentication, deadlines, concurrency, resource exhaustion, and C ABI interoperability.

</details>

## Limitations

- Linux only.
- The Mbed TLS backend does not support TLS 1.3 KeyUpdate. Connections are closed when cryptographic usage limits are reached or a peer requests KeyUpdate.
- Delivery accounting is connection-scoped. Applications requiring exactly-once delivery across reconnects must implement replay handling and deduplication.

Native Linux release validation, physical ARM testing, and remote CI verification remain pending.

See [Security](docs/security.md) and [Deployment](docs/deployment.md) for additional operational constraints.

## Contributing

Bug reports and pull requests are welcome. Changes should include relevant tests and preserve protocol correctness, resource bounds, and performance.

## License

See [LICENSE](LICENSE) and [NOTICE](NOTICE).
