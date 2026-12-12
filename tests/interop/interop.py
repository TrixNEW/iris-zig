#!/usr/bin/env python3
"""Interop tests: Iris (C ABI peer) against Python's ssl module (OpenSSL)
with an independent implementation of the Iris v1 wire format, and
certificates issued by the OpenSSL CLI.

usage: interop.py <path-to-peer>
"""
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

DATA, PING, PONG, ACK, CLOSE = 0, 1, 2, 3, 4
MAX_MESSAGE = 1 << 20
PREFACE = b"IRIS" + struct.pack(">BBHI", 1, 1, 0, MAX_MESSAGE)
TIMEOUT = 20


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_pki(d):
    p = lambda name: os.path.join(d, name)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", p("ca.key"), "-out", p("ca.pem"), "-days", "2", "-subj", "/CN=interop ca",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    for name, san in [("server", "DNS:server.interop"), ("client", "URI:spiffe://interop/client"),
                      ("rogue", "URI:spiffe://interop/client")]:
        openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", p(name + ".key"), "-out", p(name + ".csr"), "-subj", "/CN=" + name)
        ext = p(name + ".ext")
        with open(ext, "w") as f:
            f.write(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n")
        signer = ["-CA", p("ca.pem"), "-CAkey", p("ca.key")] if name != "rogue" else ["-key", p("rogue.key")]
        openssl("x509", "-req", "-in", p(name + ".csr"), *signer, "-out", p(name + ".pem"),
                "-days", "2", "-extfile", ext)


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"eof after {len(buf)} of {n} bytes")
        buf += chunk
    return bytes(buf)


def send_frame(s, kind, payload=b""):
    s.sendall(struct.pack(">I", kind << 24 | len(payload)) + payload)


def read_frame(s):
    (h,) = struct.unpack(">I", recv_exact(s, 4))
    kind, n = h >> 24, h & 0xFFFFFF
    return kind, recv_exact(s, n)


def handshake(s):
    s.sendall(PREFACE)
    p = recv_exact(s, 12)
    magic, lo, hi, flags, peer_max = struct.unpack(">4sBBHI", p)
    assert magic == b"IRIS" and lo <= 1 <= hi and flags == 0, p
    return peer_max


def message(i):
    sizes = [8, 9, 255, 4096, 16384, 16385, 65536, 1 << 20]
    n = sizes[i % len(sizes)]
    return struct.pack("<Q", i) + bytes((i * 31 + j) & 0xFF for j in range(8, n))


def tls_context(d, server, name, maximum=ssl.TLSVersion.TLSv1_3):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = min(ssl.TLSVersion.TLSv1_3, maximum)
    ctx.maximum_version = maximum
    ctx.load_verify_locations(os.path.join(d, "ca.pem"))
    if name:
        ctx.load_cert_chain(os.path.join(d, name + ".pem"), os.path.join(d, name + ".key"))
    if server:
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def connect(ctx, port):
    raw = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    return ctx.wrap_socket(raw, server_hostname="server.interop")


def python_client_against_iris(d, port, peer_out):
    """Python drives an Iris server: data, ping, ack, graceful close."""
    sized, small = 16, 200
    count = sized + small
    with connect(tls_context(d, False, "client"), port) as s:
        assert s.version() == "TLSv1.3", s.version()
        assert handshake(s) == MAX_MESSAGE
        expected = []
        echoed, pong, acked = 0, False, 0

        def read_until(n, want_pong=False):
            nonlocal echoed, pong, acked
            while echoed < n or (want_pong and not pong):
                kind, payload = read_frame(s)
                if kind == DATA:
                    assert payload == expected[echoed], f"echo {echoed} differs"
                    echoed += 1
                elif kind == PONG:
                    assert payload == b"12345678"
                    pong = True
                elif kind == ACK:
                    (a,) = struct.unpack(">Q", payload)
                    assert acked <= a <= len(expected), (acked, a)
                    acked = a
                else:
                    raise AssertionError(f"unexpected frame {kind}")

        # Up to 1 MiB messages in lockstep: this client does not read while
        # it writes, so it must not outrun the server's send queue.
        for i in range(sized):
            expected.append(message(i))
            send_frame(s, DATA, expected[-1])
            read_until(len(expected))
        # A pipelined burst of small messages, a ping and an extension frame.
        for i in range(small):
            expected.append(struct.pack("<Q", i) * 8)
        s.sendall(b"".join(struct.pack(">I", 64) + m for m in expected[sized:]))
        send_frame(s, PING, b"12345678")
        send_frame(s, 0x9F, b"extension frames are skipped")
        read_until(count, want_pong=True)
        send_frame(s, ACK, struct.pack(">Q", count))
        send_frame(s, CLOSE, struct.pack(">H", 0))
        while True:
            kind, payload = read_frame(s)
            if kind == ACK:
                (a,) = struct.unpack(">Q", payload)
                assert acked <= a <= count, (acked, a)
                acked = a
            elif kind == CLOSE:
                assert payload == b"\0\0", payload
                break
        assert acked == count, acked
        assert s.recv(1) == b"", "expected close_notify after CLOSE"
    assert next(peer_out) == "opened spiffe://interop/client"
    # The server saw our CLOSE (reason 1 = peer) and our ACK of every echo.
    assert next(peer_out) == f"closed reason 1 received {count} acknowledged {count}", "server close line"


def key_update(d, port, peer_out):
    """Mbed TLS 3.6 rejects both forms of TLS 1.3 KeyUpdate."""
    def event():
        if not select.select([peer_out], [], [], TIMEOUT)[0]:
            raise TimeoutError("waiting for Iris server event")
        return peer_out.readline().strip()

    args = ["openssl", "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_3",
            "-verify_hostname", "server.interop", "-verify_return_error", "-CAfile", "ca.pem",
            "-cert", "client.pem", "-key", "client.key", "-msg"]
    for request, command in enumerate((b"k\n", b"K\n")):
        with tempfile.TemporaryFile() as trace, subprocess.Popen(
            args, cwd=d, stdin=subprocess.PIPE, stdout=trace, stderr=subprocess.STDOUT
        ) as client:
            try:
                client.stdin.write(PREFACE)
                client.stdin.flush()
                assert event() == "opened spiffe://interop/client"
                client.stdin.write(command)
                client.stdin.flush()
                assert event() == "closed reason 9 received 0 acknowledged 0"
                client.wait(TIMEOUT)
            finally:
                client.kill()
            trace.seek(0)
            assert f"KeyUpdate 18 00 00 01 0{request}".encode() in b" ".join(trace.read().split())


def refused(d, port, ctx, what):
    try:
        with connect(ctx, port) as s:
            # A rejected TLS 1.3 client certificate surfaces after the
            # client's handshake completes.
            s.sendall(PREFACE)
            data = s.recv(64)
            if data == b"":
                return
    except (ssl.SSLError, ConnectionError, EOFError):
        return
    raise AssertionError(f"{what} was not refused")


def python_server_for_iris(d, peer, ctx):
    """An Iris client drives a Python server that echoes and acknowledges."""
    count = 40
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    errors = []

    def serve():
        try:
            raw, _ = srv.accept()
            raw.settimeout(TIMEOUT)
            with ctx.wrap_socket(raw, server_side=True) as s:
                assert s.version() == "TLSv1.3"
                handshake(s)
                received = 0
                while True:
                    kind, payload = read_frame(s)
                    if kind == DATA:
                        received += 1
                        send_frame(s, DATA, payload)
                        if received % 8 == 0:
                            send_frame(s, ACK, struct.pack(">Q", received))
                    elif kind == PING:
                        send_frame(s, PONG, payload)
                    elif kind == CLOSE:
                        send_frame(s, ACK, struct.pack(">Q", received))
                        send_frame(s, CLOSE, struct.pack(">H", 0))
                        break
                assert received == count, received
                s.unwrap()
        except Exception as e:  # reported by the main thread
            errors.append(e)

    t = threading.Thread(target=serve)
    t.start()
    r = subprocess.run([peer, "client", d, str(port), str(count)], capture_output=True, text=True, timeout=60)
    t.join(TIMEOUT)
    srv.close()
    assert not errors, errors
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert r.stdout.strip() == f"closed reason 0 acknowledged {count}", r.stdout


def main():
    peer = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory() as d:
        make_pki(d)
        proc = subprocess.Popen([peer, "server", d], stdout=subprocess.PIPE, text=True)
        try:
            lines = (line.strip() for line in proc.stdout)
            port = int(next(lines).split()[1])
            python_client_against_iris(d, port, lines)
            print("ok python client -> iris server")
            key_update(d, port, proc.stdout)
            print("ok iris server closes on peer KeyUpdate")

            refused(d, port, tls_context(d, False, "client", ssl.TLSVersion.TLSv1_2), "TLS 1.2 downgrade")
            refused(d, port, tls_context(d, False, None), "client without a certificate")
            refused(d, port, tls_context(d, False, "rogue"), "certificate from an untrusted issuer")
            print("ok iris server refuses downgrade, missing and untrusted client certificates")
        finally:
            proc.kill()
            proc.wait()

        python_server_for_iris(d, peer, tls_context(d, True, "server"))
        print("ok iris client -> python server")
        # OpenSSL servers send TLS 1.3 session tickets by default.
        ctx = tls_context(d, True, "server")
        ctx.num_tickets = 0
        python_server_for_iris(d, peer, ctx)
        print("ok iris client -> python server without tickets")


if __name__ == "__main__":
    main()
