# Architecture, ownership and threading

## Components

| file | role |
|---|---|
| `src/Loop.zig` | event loop: connections, listeners, framing, delivery accounting, backpressure, deadlines |
| `src/frame.zig` | wire codec (see [protocol.md](protocol.md)) |
| `src/Buffer.zig` | linear byte queues and the buffer pool |
| `src/tls.zig` | TLS 1.3 contexts and sessions over Mbed TLS, authorization |
| `src/tls/iris_mbedtls_config.h` | the Mbed TLS build configuration |
| `src/unix.zig` | safe Unix socket binding and peer credential policy |
| `src/sys.zig` | thin Linux syscall wrappers (EINTR handled) |
| `src/c_api.zig`, `include/iris.h` | the C ABI |

The runtime is Linux-only (epoll, `SO_PEERCRED`, `/proc`). The codec is
portable.

## The loop

A `Loop` owns an epoll instance, every connection and listener created
through it, and all their buffers. There is no thread per connection and no
internal thread at all: the application drives the loop.

```zig
while (running) {
    loop.poll(timeout_ms);        // flush sends, wait, read, run deadlines
    while (loop.next()) |event| { // opened / message / writable / closed
        handle(event);
    }
}
```

`poll` writes queued data, waits on epoll for at most `timeout_ms` (less if
a deadline is due), records which connections are readable, runs deadline
checks and writes again. `next` produces events lazily: it reads and parses
a connection's input only when the application asks for the next event, so
input is never buffered faster than the application consumes it.

Two ways to drive it:

- **Worker mode**: a thread runs the loop above with a timeout of, say,
  100 ms or `-1`.
- **External mode**: embed the loop's epoll descriptor (`pollFd()`) in an
  existing event loop with `timeoutMs()` as the timeout; when it is
  readable or the timeout expires, call `poll(0)` and drain `next()`.
  `timeoutMs()` is 0 while sends are queued, events are pending or a
  budget left work over, so replies sent while draining go out on the
  next iteration (or call `flush()` right away).

`wake()` is the only thread-safe function: it makes a blocked or future
`poll` return promptly (an eventfd), for example to hand the loop work from
another thread through the application's own queue.

### Bounded work per iteration

- `next` delivers at most 16 messages from one connection before moving to
  the next ready one, processes at most 64 reads or frames without events
  (PING, PONG, ACK, extension frames) per step, and takes at most
  `max_events_per_poll` steps per `poll`, so one busy peer cannot starve
  the others or keep `next` from returning.
- At most `handshakes_per_poll` TLS handshake steps run per `poll` (each
  may cost a millisecond of public-key work), so a connection burst cannot
  stall traffic on open connections. `max_handshakes` caps connections in
  handshake, and `max_handshakes_per_source` those from one TCP source
  (an IPv4 address or IPv6 /64; over it they are closed at accept); at the
  global cap, and at `max_connections`, listeners stop accepting
  until there is room. Running out of descriptors or memory in `accept`
  pauses the listener for 100 ms instead of spinning.
- Deadlines are checked by a sweep over all connections every
  `sweep_interval_ms`. A sweep does a bounded amount of work per `poll` and
  resumes where it stopped, so timer-driven ACKs, pings and timeouts for
  thousands of connections are interleaved with traffic rather than sent in
  one burst.
- Readiness is edge-triggered for connections, with an explicit ready list
  so input left unread because of a budget is not lost. Listeners are
  level-triggered with `EPOLLEXCLUSIVE`, so several loops can share one.

### Multi-core

A loop uses one core. To use more, run one loop per thread and spread
connections between them:

- **TCP**: listen on the same port from every loop with `reuse_port`; the
  kernel distributes connections.
- **Unix (or TCP)**: listen once, then give the other loops the same socket
  with `Endpoint{ .inherit = listenerFd(...) }`; each loop accepts from the
  shared queue (`EPOLLEXCLUSIVE` wakes one).
- Clients simply open connections from the loop that will use them.

A `tls.Context` is reference-counted and may be shared by loops on
different threads; everything else belongs to one loop.

## Ownership and lifetimes

- A `Loop` is created with an allocator and destroyed by `deinit`, which
  aborts every connection and closes every listener (removing Unix socket
  files it created). It must not be in use on another thread.
- `Conn` and `Listener` are generation-tagged handles (`u64`). A handle
  stays valid until its `closed` event has been returned and the next
  `next` or `poll` starts; after that every function treats it as invalid
  (`error.InvalidHandle` or a no-op), even if its slot is reused. The
  generation is 32 bits, so a handle value repeats only after its slot
  has been reused 2³² times.
- `listen` copies the Unix UID/GID policy; the caller's slices need not
  outlive the call.
- `send` copies the message into the connection's send queue, except that a
  message of 16 KiB or more for an idle plaintext socket is written straight
  from the caller's buffer. A pending ACK follows the payload in the same
  vectored write. Only the unsent bytes need queue storage.
  Either way the caller keeps ownership of its buffer.
- A `message` event's `data` borrows the loop's receive buffer and is valid
  until the next `next` or `poll` call. Copy it to keep it.
- `listen` with TLS takes its own reference to the `tls.Context`, so the
  application may release its reference right after.
- Accepted connections are invisible until authorized and opened. Failures
  before that (handshake errors, refused peers, timeouts) are counted in
  `getStats()` but produce no events, so a scan or flood cannot make the
  application do work.
- Every connection that produced `opened` produces exactly one `closed`,
  with a reason, a close code (the peer's if the peer closed first,
  otherwise the one this side sent; when both close at once, this side's)
  and final delivery counts.
  A connection that fails before opening on the client side produces a
  `closed` event (e.g. `connect_failed`, `handshake_failed`,
  `unauthorized`) without `opened`.

## Backpressure and memory

Each connection has a send queue with a high and a low watermark
(defaults 256 KiB / 64 KiB):

- `send` accepts a whole message whenever the queue is below the high
  watermark (so one large message is never split or refused for being
  larger than the watermark), and otherwise returns `error.WouldBlock`
  without queuing anything.
- After a refusal, a `writable` event follows once the queue drains to the
  low watermark. A sender that respects this never buffers more than the
  high watermark plus one message per connection. At most one `writable`
  event per connection is pending at a time.
- A partial write retains the send buffer until the queue empties. The loop
  refuses sends when queued bytes reach `max_send_queue_bytes` or active
  send capacity reaches twice that value. These senders get `writable` once
  capacity is below its limit and queued bytes have drained to half.
- Receive buffers are bounded per connection by the largest message plus a
  header, and across the loop by `max_receive_buffer_bytes`. A connection
  whose buffer would push the total over it stops reading and waits in a
  first-come, first-served queue. Released memory wakes only the waiters
  whose need fits, and is set aside for them until they read; meanwhile
  other connections queue behind them, and connections that have a buffer
  read no further than the frame in progress, so buffers are handed over
  at frame boundaries instead of being held by busy peers. If waiting
  connections hold all receive memory (so none would ever be released),
  the first waiter already holding a buffer may grow it to finish its
  frame. This can exceed the budget by one buffer.
- `setPaused(conn, true)` stops delivering (and therefore reading) a
  connection's messages, letting TCP flow control push back on its peer.
  The idle and frame timeouts do not apply while a connection is paused or
  waiting for receive memory (the peer's traffic is waiting unread); they
  restart when it reads again. A paused connection still notices its peer
  hanging up or its transport failing (from epoll, without reading): it
  is then closed after `idle_timeout_ms` unless resumed first, so what the
  peer sent is not lost to a short pause. On TCP, `TCP_USER_TIMEOUT` is set
  to the keepalive time (but at least `write_timeout_ms`), so a dead peer
  is detected in about a minute even while a PING is unacknowledged.
- A peer that stops reading cannot hold memory forever: if queued data
  makes no progress for `write_timeout_ms` the connection is closed.

Buffers come from a pool of fixed-size chunks (`buffer_size`). The default
fits a 16 KiB payload plus 16 bytes for DATA framing and an ACK. A receive
budget of 16384 to 16399 bytes keeps the previous 16 KiB default. Larger
messages get dedicated buffers that are freed once empty. Idle connections
hold no buffers.

## Deadlines

| option | default | closes when |
|---|---|---|
| `handshake_timeout_ms` | 10 s | not open this long after creation (TLS and preface included) |
| `heartbeat_ms` | 15 s | — sends a PING after this much silence |
| `idle_timeout_ms` | 45 s | nothing received for this long |
| `frame_timeout_ms` | 30 s | a started frame does not complete in time (slowloris) |
| `write_timeout_ms` | 30 s | queued data makes no progress (timed from when the queue became non-empty, or from the last progress) |
| `drain_timeout_ms` | 5 s | a graceful close does not finish |

Deadlines are checked every `sweep_interval_ms` (100 ms), so they fire up
to one interval late (more if a sweep pass is spread over several polls
with very many connections). A connection with input that has arrived but
not yet been read is judged at the next pass instead, so a stall of the
process (or of the application between `next` calls) does not turn input
that is already waiting, such as the peer's CLOSE, into a timeout. This
grace lasts one pass only, so a peer that never stops sending cannot evade
its deadlines, and it never applies to `write_timeout`, which input cannot
satisfy.

## Observability

`getStats()` returns cheap counters (connections, handshakes, accepted,
opened, closed, rejected, auth/handshake failures, protocol errors,
timeouts, messages and bytes in each direction, refused sends, queued and
buffered bytes, polls, wakeups). `delivery(conn)`, `queued(conn)` and
`peer(conn)` describe one connection. The library does not log; every
failure reaches the application as a `closed` reason, an error return or a
counter, so it can be logged with the application's own policy.
