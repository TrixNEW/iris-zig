/* Iris side of the interop tests, driven through the C ABI.
 *
 *   peer server <pki-dir>               echo server on 127.0.0.1, prints
 *                                       "port N", then one line per
 *                                       opened/closed connection
 *   peer client <pki-dir> <port> <n>    sends n messages, checks each echo,
 *                                       closes gracefully
 *
 * <pki-dir> holds ca.pem and {server,client}.{pem,key}. The server accepts
 * only spiffe://interop/client; the client requires DNS server.interop. */
#define _GNU_SOURCE
#include <iris.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char *what, int rc) {
    fprintf(stderr, "peer: %s: %s\n", what, rc ? iris_status_string(rc) : "failed");
    exit(1);
}

static char *slurp(const char *dir, const char *name, size_t *len) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) die(path, 0);
    char *buf = malloc(65536);
    if (!buf) die("malloc", 0);
    *len = fread(buf, 1, 65536, f);
    fclose(f);
    return buf;
}

static iris_tls *tls(const char *dir, int server) {
    static const char *client_names[] = {"spiffe://interop/client"};
    static const char *server_names[] = {"server.interop"};
    iris_tls_options o = {.struct_size = sizeof o, .role = server ? IRIS_TLS_SERVER : IRIS_TLS_CLIENT};
    o.ca_pem = slurp(dir, "ca.pem", &o.ca_pem_len);
    o.cert_pem = slurp(dir, server ? "server.pem" : "client.pem", &o.cert_pem_len);
    o.key_pem = slurp(dir, server ? "server.key" : "client.key", &o.key_pem_len);
    o.server_name = server ? NULL : "server.interop";
    o.names = server ? client_names : server_names;
    o.name_count = 1;
    iris_tls *t;
    int rc = iris_tls_create(&o, &t);
    if (rc != IRIS_OK) die("iris_tls_create", rc);
    free((void *)o.ca_pem);
    free((void *)o.cert_pem);
    free((void *)o.key_pem);
    return t;
}

/* Message i: 8-byte index then a pattern; lengths cycle through edge sizes. */
static size_t message(uint8_t *buf, uint64_t i) {
    static const size_t sizes[] = {8, 9, 255, 4096, 16384, 16385, 65536, 1 << 20};
    size_t len = sizes[i % (sizeof sizes / sizeof sizes[0])];
    memcpy(buf, &i, 8);
    for (size_t j = 8; j < len; j++) buf[j] = (uint8_t)(i * 31 + j);
    return len;
}

static int server(const char *dir) {
    iris_loop *loop;
    int rc = iris_loop_create(NULL, &loop);
    if (rc != IRIS_OK) die("iris_loop_create", rc);
    iris_tls *t = tls(dir, 1);
    iris_listener l;
    if ((rc = iris_listen_tcp(loop, "127.0.0.1", 0, t, 0, NULL, &l)) != IRIS_OK) die("iris_listen_tcp", rc);
    iris_tls_release(t);
    uint16_t port;
    iris_listener_port(loop, l, &port);
    printf("port %u\n", port);
    fflush(stdout);
    for (;;) {
        if ((rc = iris_poll(loop, 1000)) != IRIS_OK) die("iris_poll", rc);
        iris_event ev;
        while (iris_next(loop, &ev) == 1) {
            if (ev.type == IRIS_EVENT_OPENED) {
                iris_peer p;
                iris_peer_info(loop, ev.conn, &p);
                printf("opened %.*s\n", p.tls.name_len, p.tls.name);
            } else if (ev.type == IRIS_EVENT_MESSAGE) {
                if (iris_send(loop, ev.conn, ev.data, ev.len, NULL) != IRIS_OK) iris_close(loop, ev.conn, IRIS_CLOSE_MODE_ABORT);
            } else if (ev.type == IRIS_EVENT_CLOSED) {
                printf("closed reason %u received %llu acknowledged %llu\n", ev.reason,
                       (unsigned long long)ev.delivery.received, (unsigned long long)ev.delivery.acknowledged);
            }
            fflush(stdout);
        }
    }
}

static int client(const char *dir, uint16_t port, uint64_t count) {
    iris_loop *loop;
    int rc = iris_loop_create(NULL, &loop);
    if (rc != IRIS_OK) die("iris_loop_create", rc);
    iris_tls *t = tls(dir, 0);
    iris_conn conn;
    if ((rc = iris_connect_tcp(loop, "127.0.0.1", port, t, 0, NULL, 0, &conn)) != IRIS_OK) die("iris_connect_tcp", rc);
    iris_tls_release(t);
    uint8_t *buf = malloc(1 << 20), *want = malloc(1 << 20);
    if (!buf || !want) die("malloc", 0);
    uint64_t sent = 0, echoed = 0;
    int open = 0, closing = 0;
    for (;;) {
        while (open && !closing && sent < count) {
            size_t len = message(buf, sent);
            rc = iris_send(loop, conn, buf, len, NULL);
            if (rc == IRIS_E_WOULD_BLOCK) break;
            if (rc != IRIS_OK) die("iris_send", rc);
            sent++;
        }
        if (!closing && echoed == count) {
            iris_close(loop, conn, IRIS_CLOSE_MODE_GRACEFUL);
            closing = 1;
        }
        if ((rc = iris_poll(loop, 1000)) != IRIS_OK) die("iris_poll", rc);
        iris_event ev;
        while (iris_next(loop, &ev) == 1) {
            if (ev.type == IRIS_EVENT_OPENED) {
                open = 1;
            } else if (ev.type == IRIS_EVENT_MESSAGE) {
                size_t len = message(want, echoed);
                if (ev.len != len || memcmp(ev.data, want, len) != 0) die("echo mismatch", 0);
                echoed++;
            } else if (ev.type == IRIS_EVENT_CLOSED) {
                printf("closed reason %u acknowledged %llu\n", ev.reason, (unsigned long long)ev.delivery.acknowledged);
                return ev.reason == IRIS_CLOSE_LOCAL && ev.delivery.acknowledged == count ? 0 : 1;
            }
        }
    }
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "server") == 0) return server(argv[2]);
    if (argc == 5 && strcmp(argv[1], "client") == 0)
        return client(argv[2], (uint16_t)atoi(argv[3]), strtoull(argv[4], NULL, 10));
    fprintf(stderr, "usage: peer server <dir> | peer client <dir> <port> <count>\n");
    return 2;
}
