/* Unix-socket echo through the C ABI: one loop runs a listener and a
 * client, the server side echoes every message, and the client verifies
 * each reply. Real deployments run each side in its own process. */
#define _GNU_SOURCE
#include <iris.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define COUNT 10000u

typedef struct {
    iris_conn client;
    int open;
    int closed;
    uint32_t echoed;
    iris_event close_event;
} state;

static int drive(iris_loop *loop, state *s) {
    int rc = iris_poll(loop, 100);
    if (rc != IRIS_OK) return rc;
    iris_event ev;
    while (iris_next(loop, &ev) == 1) {
        int is_client = ev.conn == s->client;
        switch (ev.type) {
        case IRIS_EVENT_OPENED:
            if (is_client) s->open = 1;
            break;
        case IRIS_EVENT_MESSAGE:
            if (is_client) {
                uint32_t n;
                if (ev.len < sizeof n) return IRIS_E_INVALID_ARGUMENT;
                memcpy(&n, ev.data, sizeof n);
                if (n != s->echoed) return IRIS_E_INVALID_ARGUMENT;
                s->echoed++;
            } else if (iris_send(loop, ev.conn, ev.data, ev.len, NULL) != IRIS_OK) {
                /* A real server would pause reading with iris_set_paused. */
                iris_close(loop, ev.conn, IRIS_CLOSE_MODE_ABORT);
            }
            break;
        case IRIS_EVENT_CLOSED:
            if (is_client) {
                s->closed = 1;
                s->close_event = ev;
            }
            break;
        default:
            break;
        }
    }
    return IRIS_OK;
}

static int fail(const char *what, int rc) {
    fprintf(stderr, "%s: %s\n", what, iris_status_string(rc));
    return 1;
}

int main(void) {
    char dir[] = "/tmp/iris-echo-XXXXXX";
    if (!mkdtemp(dir)) return perror("mkdtemp"), 1;
    char path[64];
    snprintf(path, sizeof path, "%s/echo.sock", dir);

    iris_loop *loop;
    int rc = iris_loop_create(NULL, &loop);
    if (rc != IRIS_OK) return fail("iris_loop_create", rc);

    /* NULL options: mode 0600, peers must run as our effective UID. */
    iris_listener listener;
    rc = iris_listen_unix(loop, path, NULL, NULL, NULL, &listener);
    if (rc != IRIS_OK) return fail("iris_listen_unix", rc);
    state s = {0};
    rc = iris_connect_unix(loop, path, NULL, NULL, 0, &s.client);
    if (rc != IRIS_OK) return fail("iris_connect_unix", rc);

    while (!s.open && !s.closed)
        if ((rc = drive(loop, &s)) != IRIS_OK) return fail("poll", rc);
    if (!s.open) return fail("connect", IRIS_E_CLOSED);

    char msg[256];
    memset(msg, 0xab, sizeof msg);
    uint32_t sent = 0;
    while (s.echoed < COUNT) {
        /* Queue until the high watermark, then let the loop drain. */
        for (; sent < COUNT; sent++) {
            memcpy(msg, &sent, sizeof sent);
            rc = iris_send(loop, s.client, msg, sizeof msg, NULL);
            if (rc == IRIS_E_WOULD_BLOCK) break;
            if (rc != IRIS_OK) return fail("iris_send", rc);
        }
        if ((rc = drive(loop, &s)) != IRIS_OK) return fail("poll", rc);
        if (s.closed) return fail("connection", IRIS_E_CLOSED);
    }

    iris_close(loop, s.client, IRIS_CLOSE_MODE_GRACEFUL);
    while (!s.closed)
        if ((rc = drive(loop, &s)) != IRIS_OK) return fail("poll", rc);
    iris_delivery d = s.close_event.delivery;
    printf("echoed %u messages; close reason %d; accepted %llu, transmitted %llu, acknowledged %llu, received %llu\n",
           s.echoed, (int)s.close_event.reason, (unsigned long long)d.accepted, (unsigned long long)d.transmitted,
           (unsigned long long)d.acknowledged, (unsigned long long)d.received);

    iris_listener_close(loop, listener);
    iris_loop_destroy(loop);
    /* The listener leaves its lock file behind by design. */
    char lock[80];
    snprintf(lock, sizeof lock, "%s.lock", path);
    unlink(lock);
    rmdir(dir);
    return s.close_event.reason == IRIS_CLOSE_LOCAL && d.acknowledged == COUNT ? 0 : 1;
}
