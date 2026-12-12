# Iris wire protocol, version 1

Iris carries discrete messages over a reliable, ordered byte stream: a Unix
stream socket, or TCP protected by TLS 1.3 with mutual certificate
authentication. Both transports use the same bytes; TLS only encrypts them.
All integers are big-endian. The codec lives in `src/frame.zig`.

## Connection establishment

1. Transport: Unix `connect`/`accept`, or TCP followed by a TLS 1.3 handshake
   in which both sides present certificates (no fallback to any other
   version, no session resumption, no 0-RTT data).
2. Authorization (see [security.md](security.md)): Unix peers by kernel
   credentials, TLS peers by certificate identity. A refused peer is
   disconnected before any Iris bytes are exchanged.
3. Preface: each side sends 12 bytes immediately, without waiting for the
   other:

   | offset | size | field |
   |---|---|---|
   | 0 | 4 | magic `"IRIS"` |
   | 4 | 1 | lowest protocol version supported (≥ 1) |
   | 5 | 1 | highest protocol version supported (≥ lowest) |
   | 6 | 2 | flags: sent as 0 in version 1; unknown bits are ignored |
   | 8 | 4 | largest DATA payload this side accepts (1 to 2²⁴−1) |

   The version used is `min(max_a, max_b)`; it must be at least
   `max(min_a, min_b)`, otherwise both sides close (`version_mismatch`). A
   wrong magic or an invalid preface is a protocol error.

4. The connection is open. The application sees an `opened` event only
   now, so nothing it sends or receives ever precedes authorization.

## Frames

Every later byte belongs to a frame:

| offset | size | field |
|---|---|---|
| 0 | 1 | type |
| 1 | 3 | payload length (0 to 2²⁴−1) |
| 4 | n | payload |

| type | name | payload | meaning |
|---|---|---|---|
| 0x00 | DATA | 0..limit bytes | one application message |
| 0x01 | PING | 8 bytes, opaque | liveness probe; the peer answers with a PONG carrying the same bytes |
| 0x02 | PONG | 8 bytes | answer to the latest PING |
| 0x03 | ACK | u64 | cumulative count of DATA frames the sender's application has consumed |
| 0x04 | CLOSE | u16 close code | the sender sends no further frames |
| 0x05–0x7F | reserved | | protocol error |
| 0x80–0xFF | extension | any | skipped by receivers that do not understand it |

Rules:

- DATA larger than the limit the receiver advertised in its preface is a
  `message_too_large` error. A control frame (PING, PONG, ACK, CLOSE) with
  the wrong payload length, or a reserved type, is a protocol error.
- Extension frames are skipped as they stream in, without buffering, so a
  large one costs no memory. New mandatory behavior must come with a new
  protocol version, not an extension frame.
- PINGs may arrive faster than they are answered; only the latest one is
  answered. Each side sends a PING after a quiet period (heartbeat) and
  closes the connection after a longer one (idle timeout).
- A frame that starts arriving must complete within the frame timeout, so
  a peer cannot hold memory by trickling bytes.

## Delivery accounting

Each side numbers its DATA frames 1, 2, 3, … in send order, so a message's
sequence number is the same on both ends. Iris tracks per connection:

- **accepted**: messages the application handed to `send`;
- **transmitted**: messages whose last byte was handed to the kernel (or to
  TLS for encryption);
- **acknowledged**: the highest count from the peer's ACK frames;
- **received**: messages delivered to this application.

An ACK reports how many messages the peer *application* has taken from its
loop (`next()` returned them), not merely how many arrived. ACK values must
never decrease and never exceed what this side has transmitted; anything
else is a protocol error. A receiver sends an ACK alongside outgoing
traffic, after every 32 unacknowledged messages, within about a second of
the oldest unacknowledged delivery on a quiet connection, and before CLOSE.

After a close, messages up to `acknowledged` certainly reached the peer
application, messages after `transmitted` certainly did not leave this
process, and the fate of those in between is unknown. Iris never reports a
message as delivered that was not, and never silently drops one it
accepted: every accepted message is in exactly one of those ranges.

## Closing

Graceful close (`close(.graceful)`, loop shutdown, or the encryption limit):

1. The closing side sends ACK (if any deliveries are unacknowledged) and
   CLOSE with its code, then shuts down its write direction (for TLS, after
   a `close_notify` alert). It keeps reading.
2. The other side reports `closed` with reason `peer` and the code, answers
   with ACK and CLOSE (code `normal`), and shuts down its write direction.
3. The closing side reports `closed` with reason `local` once the peer's
   stream ends. If that takes longer than the drain timeout, the connection
   is aborted (`drain_timeout`).

Any frame after CLOSE, extension frames included, is a protocol error. A stream that ends without a CLOSE frame
(including in the middle of a frame) is reported as `peer_eof`. A protocol
violation closes the connection immediately, without a CLOSE frame.

Close codes:

| code | name | meaning |
|---|---|---|
| 0 | normal | the application closed the connection |
| 1 | going_away | the loop is shutting down |
| 2 | rekey | the TLS session reached its encryption limit; reconnect |
| 3 | protocol_error | |
| 4 | message_too_large | |
| 5 | timeout | |

Unknown codes are passed to the application unchanged.

### TLS encryption limit

The TLS stack used (Mbed TLS 3.6) does not implement TLS 1.3 KeyUpdate: an
implementation never sends one, and a peer that sends one is disconnected
(checked against OpenSSL 3.0 `s_client`, both `k` and `K`). To stay inside
AES-GCM's usage limits, a connection closes gracefully with code `rekey`
once either direction's key has protected a configurable number of 16-byte
blocks plus one per record (default and maximum 2³⁴, about 256 GiB, 70% of
the RFC 8446 §5.5 limit of 2²⁴·⁵ full records). Incoming use is counted
from the ciphertext record lengths, so padding and empty records count.
A key used past the RFC limit (a peer that keeps sending through the
graceful close) closes the connection at once. Applications reconnect;
messages are accounted as with any other close.

## Compatibility

A peer that implements this document interoperates with Iris; the test
suite includes an independent Python implementation
(`tests/interop/interop.py`) running against Iris over OpenSSL TLS.
Version 1 implementations send flags 0, ignore unknown flag bits, skip
extension frames, and pass unknown close codes through.
