/* Exercises the C ABI end to end: Unix and plaintext TCP connections,
 * events, delivery accounting, peer info and argument validation. */
#define _GNU_SOURCE
#include <iris.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x)                                                                      \
    do {                                                                              \
        if (!(x)) {                                                                   \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x);     \
            exit(1);                                                                  \
        }                                                                             \
    } while (0)

typedef struct {
    iris_conn client;
    iris_conn server;
    int client_open;
    int echoed;
    int client_closed;
    int server_closed;
    iris_event last_client_close;
} state;

static void drain(iris_loop *loop, state *s) {
    CHECK(iris_poll(loop, 5) == IRIS_OK);
    iris_event ev;
    while (iris_next(loop, &ev) == 1) {
        int is_client = ev.conn == s->client;
        switch (ev.type) {
        case IRIS_EVENT_OPENED:
            if (is_client) {
                CHECK(ev.listener == 0);
                CHECK(ev.user == 42);
                s->client_open = 1;
            } else {
                CHECK(ev.listener != 0);
                s->server = ev.conn;
            }
            break;
        case IRIS_EVENT_MESSAGE:
            if (is_client) {
                CHECK(ev.user == 42);
                CHECK(ev.len == 5 && memcmp(ev.data, "hello", 5) == 0);
                CHECK(ev.seq == (uint64_t)s->echoed + 1);
                s->echoed++;
            } else {
                CHECK(iris_send(loop, ev.conn, ev.data, ev.len, NULL) == IRIS_OK);
            }
            break;
        case IRIS_EVENT_CLOSED:
            if (is_client) {
                s->client_closed = 1;
                s->last_client_close = ev;
            } else {
                s->server_closed = 1;
            }
            break;
        default:
            break;
        }
    }
}

static void run(iris_loop *loop, state *s, int (*done)(state *)) {
    for (int i = 0; i < 2000 && !done(s); i++) drain(loop, s);
    CHECK(done(s));
}

static int opened(state *s) { return s->client_open && s->server != 0; }
static int echoed3(state *s) { return s->echoed == 3; }
static int closed(state *s) { return s->client_closed && s->server_closed; }

static void exchange(iris_loop *loop, state *s) {
    run(loop, s, opened);
    for (int i = 0; i < 3; i++) {
        uint64_t seq = 0;
        CHECK(iris_send(loop, s->client, "hello", 5, &seq) == IRIS_OK);
        CHECK(seq == (uint64_t)i + 1);
    }
    run(loop, s, echoed3);
    CHECK(iris_close(loop, s->client, IRIS_CLOSE_MODE_GRACEFUL) == IRIS_OK);
    run(loop, s, closed);
    CHECK(s->last_client_close.reason == IRIS_CLOSE_LOCAL);
    CHECK(s->last_client_close.delivery.accepted == 3);
    CHECK(s->last_client_close.delivery.transmitted == 3);
    CHECK(s->last_client_close.delivery.acknowledged == 3);
    CHECK(s->last_client_close.delivery.received == 3);
}

int main(void) {
    CHECK(iris_abi_version() == IRIS_ABI_VERSION);
    CHECK(strcmp(iris_status_string(IRIS_E_WOULD_BLOCK), "send queue full") == 0);

    iris_loop *loop = NULL;
    CHECK(iris_loop_create(NULL, NULL) == IRIS_E_INVALID_ARGUMENT);
    iris_loop_options bad = {0};
    CHECK(iris_loop_create(&bad, &loop) == IRIS_E_INVALID_ARGUMENT);
    /* Smaller than ABI 1 is refused; a newer, longer struct is accepted
     * only while its unknown fields are zero. */
    struct {
        iris_loop_options known;
        uint64_t newer;
    } ext = {0};
    ext.known.struct_size = offsetof(iris_loop_options, max_events_per_poll);
    CHECK(iris_loop_create(&ext.known, &loop) == IRIS_E_INVALID_ARGUMENT);
    ext.known.struct_size = sizeof ext;
    CHECK(iris_loop_create(&ext.known, &loop) == IRIS_OK);
    iris_loop_destroy(loop);
    ext.newer = 1;
    CHECK(iris_loop_create(&ext.known, &loop) == IRIS_E_INVALID_ARGUMENT);
    iris_loop_options lo = {0};
    lo.struct_size = sizeof lo;
    lo.sweep_interval_ms = 10;
    CHECK(iris_loop_create(&lo, &loop) == IRIS_OK);
    CHECK(iris_loop_fd(loop) >= 0);

    char dir[] = "/tmp/iris-c-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[128];
    snprintf(path, sizeof path, "%s/c.sock", dir);

    /* Unix socket. */
    iris_listener ul = 0;
    CHECK(iris_listen_unix(loop, NULL, NULL, NULL, NULL, &ul) == IRIS_E_INVALID_ARGUMENT);
    CHECK(iris_listen_unix(loop, "relative.sock", NULL, NULL, NULL, &ul) == IRIS_E_INVALID_ARGUMENT);
    CHECK(iris_listen_unix(loop, path, NULL, NULL, NULL, &ul) == IRIS_OK);
    CHECK(iris_listen_unix(loop, path, NULL, NULL, NULL, &ul) == IRIS_E_ADDRESS_IN_USE);

    state s = {0};
    iris_conn_options co = {0};
    co.struct_size = sizeof co;
    co.heartbeat_ms = UINT32_MAX;
    /* Values a socket option cannot take are refused, not truncated. */
    co.tcp_keepalive_interval_s = UINT32_MAX;
    CHECK(iris_connect_unix(loop, path, NULL, &co, 42, &s.client) == IRIS_E_INVALID_ARGUMENT);
    co.tcp_keepalive_interval_s = 0;
    CHECK(iris_connect_unix(loop, path, NULL, &co, 42, &s.client) == IRIS_OK);
    CHECK(s.client != 0);
    CHECK(iris_send(loop, s.client, "x", 1, NULL) == IRIS_E_NOT_OPEN);
    iris_peer peer;
    CHECK(iris_peer_info(loop, s.client, &peer) == IRIS_E_NOT_OPEN);
    run(loop, &s, opened);
    CHECK(iris_peer_info(loop, s.server, &peer) == IRIS_OK);
    CHECK(peer.kind == IRIS_PEER_UNIX);
    CHECK(peer.uid == getuid());
    CHECK(peer.pid == getpid());

    CHECK(iris_send(loop, 12345, "x", 1, NULL) == IRIS_E_INVALID_HANDLE);
    CHECK(iris_send(loop, s.client, NULL, 5, NULL) == IRIS_E_INVALID_ARGUMENT);
    CHECK(iris_close(loop, s.client, 7) == IRIS_E_INVALID_ARGUMENT);
    uint32_t queued = 99;
    CHECK(iris_queued(loop, s.client, &queued) == IRIS_OK);
    exchange(loop, &s);
    CHECK(iris_send(loop, s.client, "x", 1, NULL) == IRIS_E_INVALID_HANDLE);

    /* The client refuses a server owned by another user. */
    uint32_t other = getuid() + 1;
    iris_unix_policy deny = {.uids = &other, .uid_count = 1};
    iris_conn denied;
    CHECK(iris_connect_unix(loop, path, &deny, NULL, 0, &denied) == IRIS_E_UNAUTHORIZED);
    iris_unix_policy broken = {.uids = NULL, .uid_count = 1};
    CHECK(iris_connect_unix(loop, path, &broken, NULL, 0, &denied) == IRIS_E_INVALID_ARGUMENT);

    iris_listener_close(loop, ul);
    CHECK(access(path, F_OK) != 0);

    /* Plaintext TCP must be requested explicitly. */
    iris_listener tl;
    CHECK(iris_listen_tcp(loop, "127.0.0.1", 0, NULL, 0, NULL, &tl) == IRIS_E_INVALID_ARGUMENT);
    CHECK(iris_listen_tcp(loop, "not an address", 0, NULL, IRIS_TCP_INSECURE_PLAINTEXT, NULL, &tl) == IRIS_E_INVALID_ARGUMENT);
    CHECK(iris_listen_tcp(loop, "127.0.0.1", 0, NULL, IRIS_TCP_INSECURE_PLAINTEXT, NULL, &tl) == IRIS_OK);
    uint16_t port = 0;
    CHECK(iris_listener_port(loop, tl, &port) == IRIS_OK && port != 0);
    memset(&s, 0, sizeof s);
    CHECK(iris_connect_tcp(loop, "127.0.0.1", port, NULL, IRIS_TCP_INSECURE_PLAINTEXT, NULL, 42, &s.client) == IRIS_OK);
    run(loop, &s, opened);
    CHECK(iris_peer_info(loop, s.server, &peer) == IRIS_OK);
    CHECK(peer.kind == IRIS_PEER_PLAINTEXT);
    CHECK(strcmp(peer.address, "127.0.0.1") == 0);
    exchange(loop, &s);

    /* TLS configuration errors are reported, not crashed on. */
    iris_tls *tls = NULL;
    iris_tls_options to = {0};
    to.struct_size = sizeof to;
    CHECK(iris_tls_create(&to, &tls) == IRIS_E_NO_AUTHORIZATION_RULE);
    to.allow_any_verified = 1;
    to.role = 5;
    CHECK(iris_tls_create(&to, &tls) == IRIS_E_INVALID_ARGUMENT);
    to.role = IRIS_TLS_SERVER;
    to.ca_pem = "garbage";
    to.ca_pem_len = 7;
    CHECK(iris_tls_create(&to, &tls) == IRIS_E_INVALID_TRUST_ROOTS);

    iris_stats st;
    CHECK(iris_loop_stats(loop, &st, sizeof st) == IRIS_OK);
    CHECK(st.opened == 4);
    CHECK(st.closed == 4);
    CHECK(st.messages_received == 12);
    CHECK(st.auth_failures == 1);
    CHECK(iris_connection_count(loop) == 0);

    iris_loop_destroy(loop);
    /* The lock file outlives listeners by design. */
    char lock[160];
    snprintf(lock, sizeof lock, "%s.lock", path);
    CHECK(unlink(lock) == 0);
    CHECK(rmdir(dir) == 0);
    puts("c abi ok");
    return 0;
}
