# API and ABI

Iris has two interfaces over the same implementation: the Zig module
`iris` (`src/root.zig`) and a C ABI (`include/iris.h`, `libiris.a`,
`libiris.so`). Ownership, lifetimes and threading are described in
[architecture.md](architecture.md); this page lists the surface and its
compatibility rules.

## Zig

```zig
const iris = @import("iris");

const loop = try iris.Loop.init(gpa, .{});
defer loop.deinit();

_ = try loop.listen(.{
    .endpoint = .{ .unix = "/run/svc/iris.sock" },
    .security = .{ .unix = .{ .uids = &.{1000} } },
});
_ = try loop.connect(.{ // the Conn also arrives with its events
    .endpoint = .{ .unix = "/run/other/iris.sock" },
    .security = .{ .unix = .{} }, // the socket owner must be this user
    .user = 7,
});

while (running) {
    loop.poll(100);
    while (loop.next()) |event| switch (event) {
        .opened => |e| onOpened(e.conn, e.listener, e.user), // listener is null for connect
        .message => |e| use(e.data),                         // borrowed until the next next()/poll()
        .writable => |e| retrySends(e.conn),                 // after error.WouldBlock
        .closed => |e| onClosed(e.conn, e.reason, e.code, e.delivery),
    };
}
```

| function | purpose |
|---|---|
| `Loop.init(gpa, Options)` / `deinit()` | create / destroy (aborts everything, no events) |
| `poll(timeout_ms)` | flush, wait (−1 forever, 0 not at all), read readiness, run deadlines |
| `next() ?Event` | next event; null until the next `poll` |
| `wake()` | thread-safe: make `poll` return |
| `pollFd()`, `timeoutMs()` | embed in another event loop |
| `flush()` | write queued messages now |
| `listen(ListenOptions) !Listener` | Unix path, TCP address, or inherited socket |
| `closeListener`, `listenerFd`, `listenerAddress` | listener management |
| `connect(ConnectOptions) !Conn` | result arrives as `opened` or `closed` |
| `send(conn, data) !u64` | queue one message, copying what is not written at once; returns its sequence number |
| `close(conn, .graceful / .abort)` | a `closed` event always follows |
| `setPaused(conn, bool)` | stop/resume delivery and reading |
| `setUser(conn, u64)` | user value reported with events |
| `delivery(conn)`, `queued(conn)`, `peer(conn)` | per-connection state; null for stale handles |
| `shutdown()` | graceful close of everything, listeners stopped |
| `connectionCount()`, `getStats()` | observability |

`send` errors: `InvalidHandle`, `NotOpen` (before `opened`), `Closed`,
`MessageTooLarge` (over the peer's advertised limit), `WouldBlock` (queue
full: wait for `writable`), `OutOfMemory`. On any error nothing was queued.

`Security` selects authentication: `.unix` (a `UnixPolicy` of allowed UIDs
and primary GIDs; empty means this process's effective UID), `.tls` (a
`tls.Context`), or `.insecure_plaintext` (benchmarks and tests only).

TLS contexts:

```zig
const ctx = try iris.tls.Context.create(gpa, .{
    .role = .server,
    .ca_pem = ca, .cert_pem = cert, .key_pem = key,
    .authorization = .{ .names = &.{"spiffe://prod/proxy"} },
});
defer ctx.release(); // listeners and connections keep their own reference
```

`Authorization` allows a verified peer if any rule matches: `any_verified`,
`names` (SAN DNS names, case-insensitive, or URIs, exact; a rule
containing `:` only matches URIs),
`spki_sha256` pins, or `callback` (runs on the loop thread during the
handshake and must not call into Iris). At least one rule is required.
Clients usually also set `server_name`.

Defaults for `Options` and `ConnOptions` are documented in `src/Loop.zig`
and summarized in [architecture.md](architecture.md). In `ConnOptions`, 0
disables `idle_timeout_ms`, `heartbeat_ms` and `tcp_keepalive_idle_s`.
`send_high_watermark` is at most `ConnOptions.max_send_watermark` (1 GiB),
and keepalive and socket buffer values must fit in a C `int`; other values
fail with `error.InvalidOptions`. `Loop.init` rejects zero counts and
intervals and a receive budget smaller than `buffer_size`; `listen` and
`connect` reject a `max_message` that does not fit in the receive budget.

The Zig API follows the package version in `build.zig.zon` (currently
0.1.0) and may change between minor versions before 1.0.

## C ABI

`include/iris.h` is self-documenting; the rules that matter:

- **Versioning.** `IRIS_ABI_VERSION` (and `iris_abi_version()`) changes only
  on incompatible changes. Within an ABI version, functions are only added,
  enum values are only added, and option structs only grow at the end.
  `libiris.so` carries the soname version `libiris.so.0`.
- **Option structs** (`iris_loop_options`, `iris_conn_options`,
  `iris_unix_bind`, `iris_tls_options`) start with `struct_size`. Set it to
  `sizeof` the struct you compiled against and zero every field you do not
  use: zero selects the default. The ABI 1 size is the minimum. A library
  accepts structs from older headers of the same ABI version (fields they
  lack take defaults) and from newer headers as long as every field it
  does not know is zero; otherwise the call fails with
  `IRIS_E_INVALID_ARGUMENT` rather than ignore an option. Since zero means
  "default", `UINT32_MAX` disables `idle_timeout_ms`, `heartbeat_ms` and
  `tcp_keepalive_idle_s`, and `tcp_delay` is the inverse of `tcp_nodelay`.
- **Fixed layouts.** `iris_event`, `iris_peer`, `iris_tls_peer`,
  `iris_delivery` and `iris_unix_policy` do not change within an ABI
  version. `iris_stats` may grow; `iris_loop_stats` copies
  `min(size, sizeof(iris_stats))` bytes.
- **Status codes.** Functions return `IRIS_OK` (0) or a negative
  `iris_status`; `iris_status_string` describes one. NULL pointers and bad
  lengths are rejected with `IRIS_E_INVALID_ARGUMENT`, never dereferenced.
  Unknown future codes should be treated as failures.
- **Handles.** `iris_conn` and `iris_listener` are non-zero 64-bit values;
  a value repeats only after its slot has been reused 2³² times. Stale
  handles return `IRIS_E_INVALID_HANDLE`.
- **Events.** `iris_next` fills an `iris_event`. `data` of a MESSAGE is
  valid until the next `iris_next` or `iris_poll`. After CLOSED the handle
  is invalid from the next call on.
- **Threading.** A loop and its objects belong to one thread at a time;
  calls must not overlap. `iris_wake` is safe from any thread while the
  loop exists; stop waking threads before `iris_loop_destroy`. An
  `iris_tls` may be shared by loops on different threads.
- **Callbacks.** The only callback is `iris_tls_options.authorize`, run
  during a handshake on the thread of the loop doing it, so concurrently
  if loops on several threads share the context. It must not call into
  Iris and must not unwind (no C++ exceptions, no `longjmp`) across the
  library.
- **Allocation.** The library uses `malloc`/`free` internally and never
  hands the caller memory to free.

### Linking

`zig build` installs `include/iris.h`, `lib/libiris.a` and
`lib/libiris.so` (with the `.so.0` and `.so.0.1.0` links). Both carry
their own copy of Mbed TLS. In ReleaseSafe and ReleaseFast builds the
shared library exports only `iris_*` symbols (Debug builds also export
the UBSan runtime's weak handlers). The static archive keeps Mbed TLS
symbols global (hidden visibility only affects dynamic linking), so a
program that also links another Mbed TLS statically must use
`libiris.so` instead. Programs link libc (and `-lpthread` for
`libiris.a` with glibc older than 2.34).

```sh
cc app.c -Izig-out/include zig-out/lib/libiris.a -o app
cc app.c -Izig-out/include -Lzig-out/lib -liris -Wl,-rpath,'$ORIGIN' -o app
```

The header compiles as C99 and C++ (`extern "C"`) with `-pedantic
-Wall -Wextra -Werror`; `zig build test` checks both.
