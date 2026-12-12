# Benchmarks

`zig build bench -Doptimize=ReleaseFast` runs everything below
(`-- --quick` for short runs, `-- <filter>` to select scenarios by name,
e.g. `-- "latency tls"`). The program is `bench/main.zig`.

## Method

- **One process, two threads.** A receiving loop runs on its own thread and
  the sending loop on the main thread, connected over loopback, so one-way
  latency is measured with a single monotonic clock. Both endpoints'
  costs are on the same machine.
- **Transports.** `unix`, `tcp` (plaintext TCP, the benchmark-only
  `insecure_plaintext` mode, to separate framing and loop costs from TLS)
  and `tls` (TCP with mutual TLS 1.3, AES-128-GCM, ECDSA P-256), each with
  the full Iris stack: framing, acknowledgements, heartbeats, deadlines
  and backpressure. Security settings are the defaults; nothing is turned
  off for speed.
- **Raw baselines.** `raw_unix` and `raw_tcp` send the same 4-byte-header
  framing over blocking sockets with no event loop, acknowledgements,
  authentication or encryption. Throughput baselines batch whole frames
  into 256 KiB writes, an upper bound for streaming.
- **Throughput.** The sender keeps every connection's send queue full
  (respecting `WouldBlock`/`writable`) for 3 s; the rate is counted from
  the first send to the last message received.
- **Latency, open loop.** Message *i* is due at `start + i / rate` and
  carries that due time; latency is receive time minus due time. A sender
  that falls behind does not skip or reschedule messages, so stalls show
  up in the distribution instead of being hidden (no coordinated
  omission). The first second is warmup and is not recorded; 3 s are
  recorded. Many-connection runs send round-robin over all connections.
  *Late sends* counts recorded messages handed to `send` more than 1 ms
  after their due time; when it approaches *samples* the sender itself is
  saturated and the latencies measure the backlog.
- **Histogram.** Log-linear, 32 sub-buckets per power of two (about 3%
  resolution); the maximum is exact.
- **CPU** is per-thread CPU time (`CLOCK_THREAD_CPUTIME`-style clocks)
  over the measured interval, as a percentage of one core. **Peak RSS** is
  the process high-water mark, reset (with `malloc_trim` and
  `/proc/self/clear_refs`) before each scenario; it covers both endpoints.
- **Connection setup** opens connections with 64 in flight and measures
  from `connect` to `opened` (TLS handshake and preface included), then
  aborts them.

## Environment

The numbers below are from one run on 2026-12-11:

- AMD Ryzen 5 5500 (6 cores, 12 threads; AES-NI, PCLMUL, AVX2, SHA-NI)
- Windows 11 host, WSL2 kernel 6.18.58.1-microsoft-standard-WSL2, 7.7 GiB
  visible to the VM
- Zig 0.17.0, ReleaseFast, `-Dcpu=native`, Mbed TLS 3.6.7

**The host was not idle.** Another workload (a `qemu-system-x86` VM using
about one core) ran throughout, and the load average was 2.4–5. That
mostly affects latency tails: on a quieter moment earlier the same day,
`tcp` with 10,000 connections at 10,000 msg/s measured p50 44 µs and p99
1.2 ms, against 5 ms and 121 ms in the run below. Treat p99 and beyond
here as an upper bound, and rerun on dedicated hardware before relying on
tails. WSL2's virtualized networking and timers also differ from bare
metal.

## Results

### Throughput (msg/s; CPU % of one core)

| transport | size | conns | msg/s | MiB/s | receiver CPU % | sender CPU % | peak RSS MiB |
|---|---|---|---|---|---|---|---|
| raw_unix | 16 | 1 | 37846399 | 577.5 | 100 | 11 | 4 |
| raw_unix | 64 | 1 | 29645037 | 1809.4 | 100 | 33 | 5 |
| raw_unix | 256 | 1 | 17184598 | 4195.5 | 92 | 73 | 5 |
| raw_unix | 1024 | 1 | 1451443 | 1417.4 | 61 | 76 | 5 |
| raw_unix | 8192 | 1 | 327147 | 2555.8 | 66 | 65 | 5 |
| raw_unix | 65536 | 1 | 119200 | 7450.0 | 85 | 92 | 5 |
| raw_unix | 1048576 | 1 | 5211 | 5211.2 | 71 | 81 | 6 |
| raw_tcp | 16 | 1 | 38621233 | 589.3 | 100 | 13 | 5 |
| raw_tcp | 64 | 1 | 30033269 | 1833.1 | 100 | 33 | 5 |
| raw_tcp | 256 | 1 | 21120422 | 5156.4 | 97 | 86 | 5 |
| raw_tcp | 1024 | 1 | 2330772 | 2276.1 | 57 | 95 | 5 |
| raw_tcp | 8192 | 1 | 297930 | 2327.6 | 64 | 89 | 5 |
| raw_tcp | 65536 | 1 | 42861 | 2678.8 | 68 | 90 | 5 |
| raw_tcp | 1048576 | 1 | 3367 | 3366.6 | 59 | 97 | 6 |
| unix | 16 | 1 | 14113959 | 215.4 | 96 | 100 | 6 |
| unix | 64 | 1 | 10665081 | 650.9 | 88 | 100 | 6 |
| unix | 256 | 1 | 11270225 | 2751.5 | 99 | 100 | 6 |
| unix | 1024 | 1 | 4516665 | 4410.8 | 96 | 100 | 6 |
| unix | 8192 | 1 | 307080 | 2399.1 | 98 | 100 | 6 |
| unix | 65536 | 1 | 51253 | 3203.3 | 58 | 100 | 6 |
| unix | 1048576 | 1 | 3694 | 3694.4 | 60 | 100 | 9 |
| tcp | 16 | 1 | 15082331 | 230.1 | 99 | 99 | 6 |
| tcp | 64 | 1 | 13864956 | 846.2 | 99 | 100 | 6 |
| tcp | 256 | 1 | 5344823 | 1304.9 | 91 | 100 | 6 |
| tcp | 1024 | 1 | 2788523 | 2723.2 | 90 | 100 | 6 |
| tcp | 8192 | 1 | 221301 | 1728.9 | 98 | 100 | 6 |
| tcp | 65536 | 1 | 44583 | 2786.5 | 57 | 100 | 6 |
| tcp | 1048576 | 1 | 3814 | 3814.4 | 57 | 99 | 7 |
| tls | 16 | 1 | 7730614 | 118.0 | 100 | 99 | 6 |
| tls | 64 | 1 | 2467624 | 150.6 | 97 | 99 | 6 |
| tls | 256 | 1 | 956001 | 233.4 | 100 | 99 | 6 |
| tls | 1024 | 1 | 259614 | 253.5 | 86 | 100 | 5 |
| tls | 8192 | 1 | 46656 | 364.5 | 96 | 100 | 6 |
| tls | 65536 | 1 | 4619 | 288.7 | 75 | 100 | 6 |
| tls | 1048576 | 1 | 298 | 298.4 | 76 | 100 | 7 |
| unix | 64 | 100 | 8953761 | 546.5 | 100 | 99 | 59 |
| unix | 8192 | 100 | 215051 | 1680.1 | 100 | 100 | 66 |
| tcp | 64 | 100 | 2385737 | 145.6 | 100 | 86 | 44 |
| tcp | 8192 | 100 | 70486 | 550.7 | 53 | 100 | 32 |
| tls | 64 | 100 | 2029615 | 123.9 | 100 | 84 | 12 |
| tls | 8192 | 100 | 32291 | 252.3 | 72 | 100 | 38 |

### Latency, open loop (µs, one way)

The raw rows were rerun a few minutes after the main run (load average
5–7.6) with a corrected late-send count; the main run had counted the
warmup second for them.

| transport | size | conns | msg/s | samples | p50 | p90 | p99 | p99.9 | max | late sends | receiver CPU % | peak RSS MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw_unix | 16 | 1 | 10000 | 30000 | 39.4 | 614.4 | 16384.0 | 29098.0 | 31949.8 | 1369 | 14 | 3 |
| raw_unix | 16 | 1 | 100000 | 300000 | 20.2 | 40.4 | 1196.0 | 2785.3 | 3778.8 | 212 | 31 | 3 |
| raw_unix | 1024 | 1 | 10000 | 30000 | 33.3 | 48.6 | 1040.4 | 2981.9 | 4210.0 | 0 | 10 | 3 |
| raw_unix | 1024 | 1 | 100000 | 300000 | 20.2 | 40.4 | 438.3 | 958.5 | 1316.8 | 4 | 30 | 3 |
| raw_tcp | 16 | 1 | 10000 | 30000 | 60.9 | 137.2 | 3047.4 | 5701.6 | 6645.9 | 338 | 23 | 3 |
| raw_tcp | 16 | 1 | 100000 | 300000 | 60293.1 | 169869.3 | 199229.4 | 199229.4 | 202375.4 | 297359 | 60 | 3 |
| raw_tcp | 1024 | 1 | 10000 | 30000 | 47.6 | 57.9 | 85.0 | 761.9 | 2697.6 | 23 | 18 | 3 |
| raw_tcp | 1024 | 1 | 100000 | 300000 | 33.3 | 598.0 | 7536.6 | 9044.0 | 9205.1 | 23309 | 56 | 3 |
| unix | 16 | 1 | 10000 | 30000 | 46.6 | 115.7 | 4784.1 | 25428.0 | 28621.8 | 137 | 18 | 4 |
| unix | 16 | 1 | 100000 | 300000 | 39.4 | 1622.0 | 12714.0 | 15859.7 | 16633.2 | 14562 | 45 | 4 |
| unix | 1024 | 1 | 10000 | 30000 | 48.6 | 438.3 | 6750.2 | 17039.4 | 19974.0 | 670 | 22 | 4 |
| unix | 1024 | 1 | 100000 | 300000 | 37.4 | 299.0 | 4030.5 | 7667.7 | 9711.3 | 2098 | 45 | 5 |
| tcp | 16 | 1 | 10000 | 30000 | 256.0 | 13238.3 | 34078.7 | 40370.2 | 43211.9 | 6561 | 29 | 4 |
| tcp | 16 | 1 | 100000 | 300000 | 565.2 | 9830.4 | 32243.7 | 42467.3 | 45389.3 | 64403 | 51 | 4 |
| tcp | 1024 | 1 | 10000 | 30000 | 87.0 | 2719.7 | 16646.1 | 28573.7 | 29993.5 | 1818 | 30 | 5 |
| tcp | 1024 | 1 | 100000 | 300000 | 64.0 | 421.9 | 3047.4 | 4915.2 | 7091.7 | 1211 | 56 | 5 |
| tls | 16 | 1 | 10000 | 30000 | 74.8 | 630.8 | 3375.1 | 7012.4 | 8878.5 | 162 | 30 | 4 |
| tls | 16 | 1 | 100000 | 300000 | 46.6 | 251.9 | 2129.9 | 7929.9 | 9651.4 | 1541 | 69 | 4 |
| tls | 1024 | 1 | 10000 | 30000 | 348.2 | 15335.4 | 34078.7 | 38273.0 | 39609.8 | 9315 | 34 | 5 |
| tls | 1024 | 1 | 100000 | 300000 | 101.4 | 2785.3 | 9830.4 | 13762.6 | 16100.3 | 22264 | 74 | 5 |
| unix | 256 | 100 | 10000 | 30000 | 454.7 | 14286.8 | 24379.4 | 38273.0 | 41344.4 | 11291 | 32 | 5 |
| unix | 256 | 100 | 50000 | 150000 | 23.3 | 41.5 | 68.6 | 243.7 | 716.8 | 0 | 39 | 5 |
| unix | 256 | 1000 | 10000 | 30000 | 44.5 | 56.8 | 307.2 | 3833.9 | 5535.9 | 50 | 17 | 8 |
| unix | 256 | 1000 | 50000 | 150000 | 22.3 | 39.4 | 62.0 | 227.3 | 575.4 | 0 | 40 | 8 |
| unix | 256 | 10000 | 10000 | 30000 | 40.4 | 49.7 | 794.6 | 2129.9 | 3859.2 | 163 | 17 | 19 |
| unix | 256 | 10000 | 50000 | 150000 | 471.0 | 15335.4 | 29622.3 | 38273.0 | 40684.9 | 40465 | 56 | 24 |
| tcp | 256 | 100 | 10000 | 30000 | 60.9 | 190.5 | 2981.9 | 3899.4 | 5214.2 | 0 | 22 | 6 |
| tcp | 256 | 100 | 50000 | 150000 | 827.4 | 10354.7 | 43515.9 | 63438.8 | 74217.9 | 38904 | 62 | 7 |
| tcp | 256 | 1000 | 10000 | 30000 | 66.6 | 97.3 | 1024.0 | 2129.9 | 3484.2 | 24 | 27 | 11 |
| tcp | 256 | 1000 | 50000 | 150000 | 137.2 | 3506.2 | 9830.4 | 12189.7 | 13201.2 | 10939 | 56 | 13 |
| tcp | 256 | 10000 | 10000 | 30000 | 5046.3 | 64487.4 | 120586.2 | 136314.9 | 139866.1 | 13238 | 41 | 25 |
| tcp | 256 | 10000 | 50000 | 150000 | 348127.2 | 507510.8 | 562036.7 | 562036.7 | 575660.3 | 149500 | 65 | 64 |
| tls | 256 | 100 | 10000 | 30000 | 60.9 | 438.3 | 2916.4 | 3768.3 | 4116.3 | 5 | 25 | 12 |
| tls | 256 | 100 | 50000 | 150000 | 174.1 | 1523.7 | 5439.5 | 10354.7 | 14254.6 | 5863 | 69 | 13 |
| tls | 256 | 1000 | 10000 | 30000 | 65.0 | 82.9 | 1024.0 | 1982.5 | 3464.5 | 0 | 25 | 77 |
| tls | 256 | 1000 | 50000 | 150000 | 80.9 | 2326.5 | 29622.3 | 36175.9 | 36960.3 | 14461 | 63 | 86 |
| tls | 256 | 10000 | 10000 | 30000 | 53.8 | 811.0 | 6488.1 | 12976.1 | 15690.6 | 316 | 26 | 720 |
| tls | 256 | 10000 | 50000 | 150000 | 322961.4 | 465567.7 | 578814.0 | 612368.4 | 622667.7 | 149500 | 54 | 769 |

### Connection setup (connect to opened, then abort)

| transport | connections | in flight | conn/s | p50 ms | p99 ms | max ms | failed | peak RSS MiB |
|---|---|---|---|---|---|---|---|---|
| unix | 5000 | 64 | 67950 | 0.50 | 0.94 | 3.58 | 0 | 4 |
| tcp | 5000 | 64 | 21966 | 1.56 | 3.77 | 4.71 | 0 | 4 |
| tls | 2000 | 64 | 401 | 157.29 | 207.62 | 242.74 | 0 | 10 |

## Reading the results

- **Throughput.** On one connection Iris reaches 14–15 million 16-byte
  messages per second over Unix sockets and plaintext TCP, up to 4.3 GiB/s
  (1 KiB messages over Unix) and 3.6–3.7 GiB/s for 1 MiB messages,
  limited by the single sending thread (100% CPU in every Iris row). The
  raw baselines, which write pre-built 256 KiB batches and do no
  per-message work, are 1.5–4 times faster for messages up to 256 bytes;
  Iris is faster at 1 KiB; from 64 KiB up raw Unix is faster (5.1 against
  3.6 GiB/s at 1 MiB) and TCP is on par. Single runs vary by tens of
  percent here.
- **TLS** costs roughly 7.7 million msg/s for 16-byte messages, and for
  bulk data it is bounded at about 250–365 MiB/s per connection by Mbed
  TLS's AES-GCM (the sender is at 100% CPU encrypting). Spread work over
  connections and loops on several threads for more.
- **Latency.** At 10,000–100,000 msg/s on one connection the median
  one-way latency is 37–101 µs in most Iris rows, against 20–61 µs for the
  raw baselines where they keep up. Three rows (tcp 16 B at both rates,
  tls 1 KiB at 10,000 msg/s) show medians of 256–565 µs with tails to
  tens of milliseconds; the raw baselines show tails of the same size in
  this environment (raw_unix 16 B at 10,000 msg/s: p99 16 ms), so the tails
  here mostly measure host contention. A blocking raw TCP sender cannot
  sustain 100,000 16-byte messages per second here (one `write` each).
- **Many connections.** With round-robin sends over 100–10,000
  connections each message is a separate write. Unix sustains 50,000
  msg/s over 100 and 1,000 connections with no late sends and p99 62–69
  µs. Plaintext TCP and TLS over 10,000 connections cannot sustain 50,000
  msg/s from one sending thread on this machine (nearly every send is
  late), which is a sender-side limit, not queueing inside Iris. Some rows
  are clearly contaminated: Unix over 100 connections at 10,000 msg/s had
  11,291 of 30,000 sends late (p50 454 µs) while the same setup at 50,000
  msg/s had none, which points to the sending thread being descheduled.
  Use the late-send fraction to judge a row: with many late sends the
  latency shows the sender's backlog, not Iris.
- **Memory.** Unix and TCP connections cost about 2 KiB each at low rates
  (10,000 connections at 10,000 msg/s: 19–25 MiB peak for both
  endpoints). TLS connections hold
  Mbed TLS record buffers: 10,000 connections, both endpoints, peak at
  about 720–770 MiB, so about 37 KiB per connection per side.
- **Connection setup.** Unix accepts about 68,000 and TCP about 22,000
  connections per second. TLS setup is about 400 per second with both
  sides' handshakes (ECDSA P-256 signatures and verification, ECDHE) in
  this one process, one thread each; the server-only rate was not
  measured.

## System calls

`strace -f -c` over the 16-byte single-connection latency runs (10,000 and
100,000 msg/s; about 165,000 messages including warmup), both endpoints:

| transport | read | sendmsg / write | epoll_pwait | total |
|---|---|---|---|---|
| raw_unix | 145,952 | 165,007 | — | 311,088 |
| raw_tcp | 153,754 | 165,007 | — | 318,892 |
| unix | 16,740 | 10,768 | 13,311 | 41,012 |
| tcp | 16,872 | 10,998 | 13,684 | 41,737 |
| tls | 24,385 | 12,134 | 12,518 | 49,291 |

Tracing makes every system call far slower, so the traced Iris loops
batch many more messages per call than untraced ones; these counts show
the structure (one `sendmsg` per connection per flush, `read` until
`EAGAIN`, one `epoll_pwait` per `poll`, no other calls in steady state),
not untraced per-message costs. The raw baselines do one `write` and
about one `read` per message by construction. Iris reads the clock
through the vDSO, so `clock_gettime` does not appear.

## Soak

`iris-bench --soak <seconds>` (build with `-Doptimize=ReleaseSafe` to keep
safety checks on) runs 100 Unix and 100 TLS connections, each transport at
5,000 msg/s round-robin with sizes cycling through 16 B, 200 B, 1,500 B and
16 KiB, and gracefully closes and replaces one connection per transport
every 100 ms. Every 10 s it samples RSS, open descriptors and the client
loops' buffered bytes. It fails if any close is not the graceful one it
started, if a closed connection's peer did not acknowledge everything it
accepted, if the servers did not receive exactly the accepted total, or if
RSS (last third of samples against the first) or descriptors grow.

Two 45-minute runs on the machine above (2026-12-11):

- **First run: failed.** At about 30 minutes one connection on each
  transport closed with `drain_timeout` at the same moment, with 478 of
  500 messages acknowledged. Received-message counts show a gap of a few
  seconds and the sender's refused sends show the catch-up burst after it,
  consistent with the whole process being stalled (the host was busy). It
  exposed a real flaw: after a stall, deadlines were judged before input
  that had already arrived (here the peer's CLOSE) was read. That is fixed,
  with a test that reproduces it. No message was lost or duplicated in
  that run either (accepted equals received on both transports).
- **Second run, after the fix: passed.** 26,992,447 messages (Unix
  13,499,975, TLS 13,492,472; all accepted messages received), 27,000
  connection replacements per transport, no unexpected closes on either
  side. RSS stayed between 15.7 and 17.9 MiB (first third 17,358 KiB, last
  third 17,332 KiB), descriptors at 417 throughout. Sends refused while a
  replacement connection was still opening: 22 (Unix) and 7,525 (TLS); they
  were never accepted and are not counted as sent. Whether this run had a
  stall like the first is unknown.
- **Third run, 20 minutes, after bounding the deferral to one pass:
  passed.** The deferral fix from the first run let a peer that never
  stopped sending postpone its deadlines forever. It now lasts one sweep
  pass and never applies to `write_timeout`. Results: 11,997,084 messages
  (Unix 5,999,998, TLS 5,997,086; all accepted messages received), 12,000
  connection replacements per transport, no unexpected closes. RSS stayed
  between 15.6 and 17.8 MiB (first third 17,266 KiB, last third
  17,289 KiB), descriptors at 415 throughout. This run did not exercise a
  real stall.

## Not measured

- **rtc-zig and NetherNet** (the WebRTC transports Iris replaces) are not
  compared: building them in this benchmark would mean changing those
  repositories, which this project does not do. Comparing them on the same
  machine with the same message sizes and the open-loop method above is
  the obvious next step.
- Separate machines, real NICs, or more than one loop per process (each
  loop is single-threaded; multi-core scaling comes from more loops).
- Soak runs longer than 45 minutes, or at the 10,000-connection scale.
