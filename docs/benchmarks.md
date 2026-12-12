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

The numbers below are from one run on 2026-12-11 at commit 3cc8a23:

- AMD Ryzen 5 5500 (6 cores, 12 threads; AES-NI, PCLMUL, AVX2, SHA-NI)
- Windows 11 host, WSL2 kernel 6.18.58.1-microsoft-standard-WSL2, 7.7 GiB
  visible to the VM
- Zig 0.17.0, ReleaseFast, `-Dcpu=native`, Mbed TLS 3.6.7

**WSL2, not native Linux, and the host was not idle.** Other workloads (a
UDP traffic generator and test suites of other projects) ran throughout;
the load average was 1.7–3.2. The raw baselines, whose code did not change,
moved by up to 35% between this run and the one a few minutes later used
for the comparison below, so treat single-run differences under about a
third as noise, and p99 and beyond as an upper bound. WSL2's virtualized
networking and timers also differ from bare metal; rerun on dedicated
native Linux before relying on any of these numbers.

## Results

### Throughput (msg/s; CPU % of one core)

| transport | size | conns | msg/s | MiB/s | receiver CPU % | sender CPU % | peak RSS MiB |
|---|---|---|---|---|---|---|---|
| raw_unix | 16 | 1 | 37809007 | 576.9 | 100 | 12 | 4 |
| raw_unix | 64 | 1 | 28018616 | 1710.1 | 98 | 36 | 5 |
| raw_unix | 256 | 1 | 17535620 | 4281.2 | 92 | 75 | 5 |
| raw_unix | 1024 | 1 | 5046574 | 4928.3 | 66 | 93 | 5 |
| raw_unix | 8192 | 1 | 1041279 | 8135.0 | 80 | 91 | 5 |
| raw_unix | 65536 | 1 | 121601 | 7600.1 | 84 | 90 | 5 |
| raw_unix | 1048576 | 1 | 4257 | 4256.7 | 68 | 77 | 6 |
| raw_tcp | 16 | 1 | 37826052 | 577.2 | 100 | 14 | 5 |
| raw_tcp | 64 | 1 | 31004514 | 1892.4 | 100 | 32 | 5 |
| raw_tcp | 256 | 1 | 19406454 | 4737.9 | 95 | 93 | 5 |
| raw_tcp | 1024 | 1 | 3645606 | 3560.2 | 62 | 100 | 5 |
| raw_tcp | 8192 | 1 | 425488 | 3324.1 | 66 | 97 | 5 |
| raw_tcp | 65536 | 1 | 55004 | 3437.8 | 71 | 99 | 5 |
| raw_tcp | 1048576 | 1 | 3795 | 3794.8 | 58 | 99 | 6 |
| unix | 16 | 1 | 16337828 | 249.3 | 99 | 100 | 6 |
| unix | 64 | 1 | 14056769 | 858.0 | 98 | 100 | 6 |
| unix | 256 | 1 | 10753935 | 2625.5 | 97 | 100 | 6 |
| unix | 1024 | 1 | 3233597 | 3157.8 | 90 | 100 | 6 |
| unix | 8192 | 1 | 231980 | 1812.3 | 94 | 100 | 6 |
| unix | 65536 | 1 | 117315 | 7332.2 | 91 | 100 | 6 |
| unix | 1048576 | 1 | 7649 | 7648.9 | 83 | 100 | 8 |
| tcp | 16 | 1 | 8565286 | 130.7 | 92 | 100 | 6 |
| tcp | 64 | 1 | 9426319 | 575.3 | 92 | 100 | 6 |
| tcp | 256 | 1 | 4929262 | 1203.4 | 89 | 100 | 6 |
| tcp | 1024 | 1 | 3007763 | 2937.3 | 86 | 100 | 6 |
| tcp | 8192 | 1 | 247666 | 1934.9 | 96 | 100 | 6 |
| tcp | 65536 | 1 | 26427 | 1651.7 | 44 | 100 | 5 |
| tcp | 1048576 | 1 | 4158 | 4157.9 | 69 | 99 | 8 |
| tls | 16 | 1 | 6602134 | 100.7 | 97 | 99 | 6 |
| tls | 64 | 1 | 3251828 | 198.5 | 94 | 99 | 6 |
| tls | 256 | 1 | 1401424 | 342.1 | 96 | 100 | 6 |
| tls | 1024 | 1 | 315859 | 308.5 | 83 | 100 | 5 |
| tls | 8192 | 1 | 49720 | 388.4 | 97 | 100 | 6 |
| tls | 65536 | 1 | 4565 | 285.3 | 71 | 100 | 6 |
| tls | 1048576 | 1 | 295 | 295.3 | 72 | 100 | 7 |
| unix | 64 | 100 | 10287994 | 627.9 | 100 | 100 | 61 |
| unix | 8192 | 100 | 250738 | 1958.9 | 99 | 100 | 68 |
| tcp | 64 | 100 | 4535055 | 276.8 | 100 | 91 | 59 |
| tcp | 8192 | 100 | 140819 | 1100.1 | 51 | 100 | 33 |
| tls | 64 | 100 | 2520201 | 153.8 | 100 | 82 | 12 |
| tls | 8192 | 100 | 35249 | 275.4 | 72 | 100 | 39 |

### Latency, open loop (µs, one way)

| transport | size | conns | msg/s | samples | p50 | p90 | p99 | p99.9 | max | late sends | receiver CPU % | peak RSS MiB |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| raw_unix | 16 | 1 | 10000 | 30000 | 30.5 | 36.4 | 54.8 | 78.8 | 813.7 | 0 | 8 | 6 |
| raw_unix | 16 | 1 | 100000 | 300000 | 19.7 | 35.3 | 141.3 | 364.5 | 1362.1 | 0 | 28 | 6 |
| raw_unix | 1024 | 1 | 10000 | 30000 | 35.3 | 46.6 | 1523.7 | 7929.9 | 10971.3 | 136 | 10 | 6 |
| raw_unix | 1024 | 1 | 100000 | 300000 | 19.7 | 33.3 | 282.6 | 4030.5 | 5439.9 | 1444 | 28 | 6 |
| raw_tcp | 16 | 1 | 10000 | 30000 | 46.6 | 56.8 | 109.6 | 827.4 | 2143.0 | 3 | 17 | 4 |
| raw_tcp | 16 | 1 | 100000 | 300000 | 42.5 | 16646.1 | 37224.4 | 42467.3 | 43290.5 | 97366 | 55 | 4 |
| raw_tcp | 1024 | 1 | 10000 | 30000 | 46.6 | 55.8 | 76.8 | 1622.0 | 4589.5 | 0 | 17 | 4 |
| raw_tcp | 1024 | 1 | 100000 | 300000 | 40.4 | 31195.1 | 68157.4 | 72351.7 | 73442.3 | 90036 | 56 | 4 |
| unix | 16 | 1 | 10000 | 30000 | 35.3 | 41.5 | 62.0 | 89.1 | 827.0 | 0 | 13 | 4 |
| unix | 16 | 1 | 100000 | 300000 | 18.2 | 36.4 | 62.0 | 991.2 | 3271.2 | 198 | 39 | 4 |
| unix | 1024 | 1 | 10000 | 30000 | 35.3 | 42.5 | 66.6 | 215.0 | 383.4 | 0 | 14 | 4 |
| unix | 1024 | 1 | 100000 | 300000 | 18.7 | 37.4 | 56.8 | 227.3 | 427.9 | 0 | 39 | 4 |
| tcp | 16 | 1 | 10000 | 30000 | 50.7 | 56.8 | 80.9 | 243.7 | 357.0 | 0 | 18 | 4 |
| tcp | 16 | 1 | 100000 | 300000 | 25.9 | 48.6 | 78.8 | 503.8 | 1718.6 | 0 | 55 | 4 |
| tcp | 1024 | 1 | 10000 | 30000 | 50.7 | 59.9 | 107.5 | 380.9 | 2828.0 | 0 | 17 | 4 |
| tcp | 1024 | 1 | 100000 | 300000 | 27.4 | 50.7 | 85.0 | 1556.5 | 4427.3 | 0 | 55 | 4 |
| tls | 16 | 1 | 10000 | 30000 | 53.8 | 58.9 | 82.9 | 107.5 | 345.4 | 0 | 20 | 4 |
| tls | 16 | 1 | 100000 | 300000 | 24.8 | 45.6 | 68.6 | 130.0 | 439.7 | 0 | 62 | 4 |
| tls | 1024 | 1 | 10000 | 30000 | 48.6 | 58.9 | 93.2 | 1720.3 | 4383.6 | 27 | 17 | 4 |
| tls | 1024 | 1 | 100000 | 300000 | 40.4 | 80.9 | 372.7 | 4259.8 | 5966.5 | 731 | 70 | 5 |
| unix | 256 | 100 | 10000 | 30000 | 35.3 | 44.5 | 66.6 | 860.2 | 1843.5 | 1 | 14 | 5 |
| unix | 256 | 100 | 50000 | 150000 | 21.8 | 36.4 | 99.3 | 3440.6 | 6181.3 | 1 | 36 | 5 |
| unix | 256 | 1000 | 10000 | 30000 | 36.4 | 40.4 | 68.6 | 462.8 | 1463.6 | 6 | 13 | 8 |
| unix | 256 | 1000 | 50000 | 150000 | 20.7 | 36.4 | 56.8 | 282.6 | 2039.8 | 0 | 37 | 8 |
| unix | 256 | 10000 | 10000 | 30000 | 36.4 | 44.5 | 581.6 | 2048.0 | 3392.5 | 106 | 14 | 20 |
| unix | 256 | 10000 | 50000 | 150000 | 21.8 | 39.4 | 1261.6 | 2523.1 | 4941.2 | 1511 | 38 | 20 |
| tcp | 256 | 100 | 10000 | 30000 | 51.7 | 58.9 | 93.2 | 4653.1 | 6946.8 | 88 | 18 | 6 |
| tcp | 256 | 100 | 50000 | 150000 | 34.3 | 52.7 | 239.6 | 860.2 | 1204.3 | 9 | 47 | 6 |
| tcp | 256 | 1000 | 10000 | 30000 | 52.7 | 62.0 | 107.5 | 958.5 | 1231.0 | 0 | 19 | 10 |
| tcp | 256 | 1000 | 50000 | 150000 | 37.4 | 74.8 | 548.9 | 5570.6 | 6639.5 | 0 | 49 | 12 |
| tcp | 256 | 10000 | 10000 | 30000 | 43.5 | 66.6 | 1261.6 | 2195.5 | 2792.9 | 0 | 17 | 22 |
| tcp | 256 | 10000 | 50000 | 150000 | 241172.5 | 297795.6 | 331350.0 | 348127.2 | 351276.6 | 149300 | 37 | 62 |
| tls | 256 | 100 | 10000 | 30000 | 60.9 | 1228.8 | 10354.7 | 23330.8 | 25488.3 | 1305 | 24 | 13 |
| tls | 256 | 100 | 50000 | 150000 | 251.9 | 9306.1 | 32243.7 | 47710.2 | 52497.0 | 35081 | 63 | 14 |
| tls | 256 | 1000 | 10000 | 30000 | 62.0 | 190.5 | 1654.8 | 4259.8 | 5239.3 | 215 | 27 | 77 |
| tls | 256 | 1000 | 50000 | 150000 | 63.0 | 6619.1 | 16384.0 | 19660.8 | 20305.2 | 19095 | 64 | 88 |
| tls | 256 | 10000 | 10000 | 30000 | 49.7 | 397.3 | 1916.9 | 3768.3 | 4783.0 | 142 | 23 | 719 |
| tls | 256 | 10000 | 50000 | 150000 | 220201.0 | 331350.0 | 373293.1 | 381681.7 | 384042.1 | 149300 | 48 | 768 |

### Connection setup (connect to opened, then abort)

| transport | connections | in flight | conn/s | p50 ms | p99 ms | max ms | failed | peak RSS MiB |
|---|---|---|---|---|---|---|---|---|
| unix | 5000 | 64 | 65252 | 0.53 | 1.23 | 2.11 | 0 | 4 |
| tcp | 5000 | 64 | 22378 | 1.56 | 2.92 | 3.62 | 0 | 4 |
| tls | 2000 | 64 | 375 | 161.48 | 232.78 | 317.99 | 0 | 11 |

### Before and after

Commit f0f37c0 (before this round of changes) against 3cc8a23, each run
once back to back on the same machine. The main change in throughput is
that a message of 16 KiB or more for an idle plaintext socket is now
written from the caller's buffer instead of being copied into the send
queue first.

| scenario | before msg/s | after msg/s | ratio |
|---|---|---|---|
| unix 16 B, 1 conn | 18274233 | 16337828 | 0.89 |
| unix 1024 B, 1 conn | 4297259 | 3233597 | 0.75 |
| unix 8192 B, 1 conn | 316179 | 231980 | 0.73 |
| unix 65536 B, 1 conn | 56952 | 117315 | 2.06 |
| unix 1048576 B, 1 conn | 6031 | 7649 | 1.27 |
| tcp 16 B, 1 conn | 9792060 | 8565286 | 0.87 |
| tcp 1024 B, 1 conn | 2189485 | 3007763 | 1.37 |
| tcp 65536 B, 1 conn | 34268 | 26427 | 0.77 |
| tcp 1048576 B, 1 conn | 2554 | 4158 | 1.63 |
| tls 64 B, 1 conn | 4418540 | 3251828 | 0.74 |
| tls 1048576 B, 1 conn | 297 | 295 | 0.99 |
| unix 8192 B, 100 conn | 234703 | 250738 | 1.07 |
| tls 64 B, 100 conn | 1932902 | 2520201 | 1.30 |
| raw_unix 65536 B, 1 conn | 151318 | 121601 | 0.80 |
| raw_unix 1048576 B, 1 conn | 5782 | 4257 | 0.74 |

Single runs are noisy (see the raw rows, whose code is identical). Repeated
alternating runs (`--quick`, seven of each, medians) put the current code
at 1.04× for unix 1 KiB, 1.13× for unix 8 KiB over 100 connections, 0.96×
for TLS 64 B over 100 connections, 1.79× for TCP 64 KiB and 0.88× for unix
16 B. TCP 64 KiB is the one row where the full run disagrees: run alone
(five alternating 3 s runs) it is 1.80× faster with a spread of ±4%
(15,800 against 28,500 msg/s), while inside the full suite the earlier
commit itself measures twice its standalone rate, so that row depends on
what ran before it. A follow-up isolated glibc heap churn on `0c3e95a`.
Setting both `MALLOC_TRIM_THRESHOLD_` and `MALLOC_MMAP_THRESHOLD_` to
8388608 for the standalone case reduced median minor faults from 254,210
to 547 and raised throughput from 12,226 to 40,170 msg/s (three
`--quick` runs each). The library leaves allocator settings alone.

Against the commit just before the direct write, alternating runs gave
2× at 16 KiB and 2.4–2.7× at 32 KiB on both Unix and TCP; a 4 KiB threshold
made TCP 4 KiB two to five times slower, so the threshold stays at 16 KiB.
Under Callgrind (deterministic, sender and receiver together) instructions
per message fell from 19,776 to 11,469 for unix 64 KiB, from 18,204 to 9,842
for TCP 64 KiB and from 48,368 to 38,512 for unix 1 MiB. The unix 16 B
difference came from `send` no longer being inlined into the benchmark's
loop; `send` is now always inlined into Zig callers, which brought unix
16 B back to 1.01× (seven alternating runs each; tcp 16 B 0.98×, unix
1 KiB 1.00×). The tables above predate that change.

## Reading the results

- **Throughput.** On one connection Iris reaches 16 million 16-byte
  messages per second over Unix sockets and 8.6 million over plaintext
  TCP, limited by the single sending thread (100% CPU in every Iris row).
  The raw baselines, which write pre-built 256 KiB batches and do no
  per-message work, are 1.2–4.5 times faster for messages up to 8 KiB. From
  64 KiB up Iris writes messages straight from the caller's buffer and is
  on par with or ahead of the raw baselines here: 7.2 GiB/s at 64 KiB and
  7.5 GiB/s at 1 MiB over Unix, 4.1 GiB/s at 1 MiB over TCP. Single runs
  vary by tens of percent.
- **TLS** costs roughly 6.6 million msg/s for 16-byte messages, and for
  bulk data it is bounded at about 285–390 MiB/s per connection by Mbed
  TLS's AES-GCM (the sender is at 100% CPU encrypting). Spread work over
  connections and loops on several threads for more.
- **Latency.** At 10,000–100,000 msg/s on one connection the median
  one-way latency is 18–54 µs in every Iris row, with p99 57–108 µs in
  most and at most 373 µs; the raw baselines show 20–47 µs medians where
  they keep up. A blocking raw TCP sender cannot sustain 100,000 messages
  per second here (one `write` each), hence its huge tails.
- **Many connections.** With round-robin sends over 100–10,000
  connections each message is a separate write. Unix sustains 50,000
  msg/s over 1,000 connections with no late sends and p99 57 µs, and TCP
  10,000 msg/s over 1,000 connections with p99 108 µs. TCP and TLS over
  10,000 connections cannot sustain 50,000 msg/s from one sending thread
  on this machine (nearly every send is late), a sender-side limit rather
  than queueing inside Iris. The TLS rows over 100 connections had over a
  thousand late sends and p99 in milliseconds, against none and 110 µs for
  the earlier commit in the run after it. Five more alternating runs gave
  overlapping p99 ranges (116–6,750 µs before, 244–1,884 µs after), and a
  second full run on a quieter host the next morning showed the reverse:
  p99 75 µs with no late sends now, against 99 µs and 84 late sends
  before. That points to host contention, not a regression. Use the late-send fraction to judge a row: with
  many late sends the latency shows the sender's backlog, not Iris.
- **Memory.** Unix and TCP connections cost about 2 KiB each at low rates
  (10,000 connections at 10,000 msg/s: 20–22 MiB peak for both
  endpoints). TLS connections hold Mbed TLS record buffers: 10,000
  connections, both endpoints, peak at about 720–770 MiB, so about 37 KiB
  per connection per side.
- **Connection setup.** Unix accepts about 65,000 and TCP about 22,000
  connections per second. TLS setup is about 375 per second with both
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

Runs on the machine above:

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

- **Fourth run, 60 minutes, before the audit (2026-12-12): passed.**
  35,991,085 messages (Unix 17,999,994, TLS 17,991,091; all accepted
  messages received), 36,000 connection replacements per transport, no
  unexpected closes. Descriptors stayed at 417. RSS was 16.8 MiB for the
  first 1,300 s, stepped once to 18.7 MiB and stayed there for the
  remaining 2,100 s (first third 17,199 KiB, last third 19,184 KiB).
  A separate instrumented run reproduced a smaller step after a 275 ms
  stall. RSS rose from 16.6 to 17.5 MiB while glibc `mallinfo2` showed
  927,328 more free arena bytes and only 2,464 more in use. This explains
  how a burst can leave RSS higher. The original run had no heap trace.
  An earlier attempt was cut short at 36 minutes by a host restart, with
  no failure up to that point.

## Audit comparison

At `1e728ce`, three 3 s runs per transport with one connection, 64 KiB
messages and CPU affinity 4,8 on WSL2 gave median MiB/s of 3,362 for
batched raw TCP, 1,287 for Iris TCP, 192 for Iris TLS and 103 for the
existing rtc-zig binary (`rtc-bench throughput 65536 3 reliable`).
The protocols and batching differ. Other verification ran concurrently.

## Not measured

- Open-loop latency against rtc-zig or NetherNet.
- Separate machines, real NICs, or more than one loop per process (each
  loop is single-threaded; multi-core scaling comes from more loops).
- Soak runs longer than 60 minutes, or at the 10,000-connection scale.
