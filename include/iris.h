/* Iris C API.
 *
 * Compatibility: IRIS_ABI_VERSION changes only on incompatible changes.
 * Option structs start with `struct_size`; set it to sizeof the struct you
 * compiled against, and zero every field you do not set (zero selects the
 * default). Libraries accept structs from older headers of the same ABI
 * version, and from newer headers if every field they do not know is zero.
 * Event, peer and delivery layouts are fixed for an ABI version.
 *
 * Threading: a loop and everything created through it belong to the thread
 * that calls into it; calls must not overlap. Only iris_wake may be called
 * concurrently, from any thread. Distinct loops are independent.
 *
 * Handles: connections and listeners are 64-bit handles, never 0. A handle
 * repeats only after its slot has been reused 2^32 times. Using a stale
 * handle returns IRIS_E_INVALID_HANDLE.
 *
 * Errors: functions return IRIS_OK (0) or a negative iris_status. Invalid
 * arguments (NULL pointers, bad lengths) are rejected, never dereferenced.
 * Nothing unwinds across this API.
 */
#ifndef IRIS_H
#define IRIS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IRIS_ABI_VERSION 1

typedef struct iris_loop iris_loop;
typedef struct iris_tls iris_tls;
typedef uint64_t iris_conn;
typedef uint64_t iris_listener;

typedef enum iris_status {
    IRIS_OK = 0,
    IRIS_E_INVALID_ARGUMENT = -1,
    IRIS_E_INVALID_HANDLE = -2,
    IRIS_E_NO_MEMORY = -3,
    IRIS_E_WOULD_BLOCK = -4,
    IRIS_E_NOT_OPEN = -5,
    IRIS_E_CLOSED = -6,
    IRIS_E_MESSAGE_TOO_LARGE = -7,
    IRIS_E_SYSTEM = -8,
    IRIS_E_ADDRESS_IN_USE = -9,
    IRIS_E_ACCESS_DENIED = -10,
    IRIS_E_UNSAFE_PATH = -11,
    IRIS_E_CONNECTION_REFUSED = -12,
    IRIS_E_NOT_FOUND = -13,
    IRIS_E_UNAUTHORIZED = -14,
    IRIS_E_UNREACHABLE = -15,
    IRIS_E_TOO_MANY_CONNECTIONS = -16,
    IRIS_E_INVALID_CERTIFICATE = -17,
    IRIS_E_INVALID_KEY = -18,
    IRIS_E_INVALID_TRUST_ROOTS = -19,
    IRIS_E_NO_AUTHORIZATION_RULE = -20,
    IRIS_E_CRYPTO = -21,
    IRIS_E_ADDRESS_UNAVAILABLE = -22
} iris_status;

/* A short, static description of a status code. */
const char *iris_status_string(int status);
uint32_t iris_abi_version(void);

/* ---- Loop ---------------------------------------------------------------- */

typedef struct iris_loop_options {
    uint32_t struct_size;
    uint32_t max_connections;
    uint32_t max_handshakes;
    uint32_t max_events_per_poll;
    uint32_t buffer_size;
    uint32_t pooled_buffers;
    uint32_t sweep_interval_ms;
    uint32_t accept_batch;
    /* Sends also block when active send buffers retain twice this many bytes. */
    uint64_t max_send_queue_bytes;
    uint64_t max_receive_buffer_bytes;
    uint32_t handshakes_per_poll;
    uint32_t max_handshakes_per_source;
} iris_loop_options;

/* options may be NULL for defaults. */
int iris_loop_create(const iris_loop_options *options, iris_loop **out);
/* Closes everything immediately, without events. */
void iris_loop_destroy(iris_loop *loop);
/* Waits up to timeout_ms (-1 forever, 0 not at all). Then drain iris_next. */
int iris_poll(iris_loop *loop, int32_t timeout_ms);
/* Interrupts iris_poll. Safe from any thread, but only while the loop
 * exists: the application must stop such threads (or otherwise ensure they
 * are done calling iris_wake) before iris_loop_destroy. */
void iris_wake(iris_loop *loop);
/* For embedding: a descriptor readable when the loop has work, and the
 * longest wait before iris_poll is needed (-1: none). */
int iris_loop_fd(const iris_loop *loop);
int32_t iris_loop_timeout_ms(const iris_loop *loop);
/* Writes queued messages now instead of at the next iris_poll. */
void iris_flush(iris_loop *loop);
/* Starts a graceful close of everything and stops listeners. */
void iris_shutdown(iris_loop *loop);
uint32_t iris_connection_count(const iris_loop *loop);

typedef struct iris_stats {
    uint64_t connections, handshaking, accepted, opened, closed, rejected;
    uint64_t accept_errors, auth_failures, handshake_failures, protocol_errors, timeouts;
    uint64_t messages_sent, messages_received, bytes_sent, bytes_received;
    uint64_t send_would_block, send_queue_bytes, buffer_bytes, polls, wakeups;
    uint64_t source_limited;
} iris_stats;

/* Copies min(size, sizeof(iris_stats)) bytes of statistics. */
int iris_loop_stats(const iris_loop *loop, iris_stats *out, size_t size);

/* ---- Per-connection options ---------------------------------------------- */

typedef struct iris_conn_options {
    uint32_t struct_size;
    uint32_t max_message;
    uint32_t send_high_watermark;
    uint32_t send_low_watermark;
    uint32_t handshake_timeout_ms;
    /* For idle_timeout_ms and heartbeat_ms, UINT32_MAX disables. */
    uint32_t idle_timeout_ms;
    uint32_t heartbeat_ms;
    uint32_t frame_timeout_ms;
    uint32_t write_timeout_ms;
    uint32_t drain_timeout_ms;
    /* Non-zero disables TCP_NODELAY. */
    uint32_t tcp_delay;
    /* UINT32_MAX disables keepalive. */
    uint32_t tcp_keepalive_idle_s;
    uint32_t tcp_keepalive_interval_s;
    uint32_t tcp_keepalive_count;
    uint32_t send_buffer_bytes;
    uint32_t receive_buffer_bytes;
} iris_conn_options;

/* Unix peers are allowed by UID or primary GID. With both lists empty only
 * this process's effective UID is allowed. PIDs are never used. */
typedef struct iris_unix_policy {
    const uint32_t *uids;
    size_t uid_count;
    const uint32_t *gids;
    size_t gid_count;
} iris_unix_policy;

typedef struct iris_unix_bind {
    uint32_t struct_size;
    /* Socket file mode; 0 means 0600. */
    uint32_t mode;
    /* Non-zero allows a group- or world-writable parent directory; it must
     * have the sticky bit. */
    uint32_t allow_shared_directory;
    uint32_t backlog;
} iris_unix_bind;

/* ---- TLS ------------------------------------------------------------------ */

typedef enum iris_tls_role { IRIS_TLS_SERVER = 0, IRIS_TLS_CLIENT = 1 } iris_tls_role;

typedef struct iris_tls_peer {
    uint8_t spki_sha256[32];
    uint8_t name_len;
    char name[255];
} iris_tls_peer;

typedef struct iris_tls_options {
    uint32_t struct_size;
    uint32_t role; /* iris_tls_role */
    const char *ca_pem;
    size_t ca_pem_len;
    const char *cert_pem;
    size_t cert_pem_len;
    const char *key_pem;
    size_t key_pem_len;
    /* Client only: required DNS name of the server certificate, or NULL. */
    const char *server_name;
    /* Authorization: a verified peer is allowed if any rule matches. */
    uint32_t allow_any_verified;
    const char *const *names; /* SAN DNS names or URIs */
    size_t name_count;
    const uint8_t (*spki_sha256)[32];
    size_t spki_count;
    /* Called during the handshake for peers no other rule allowed, on the
     * thread of the loop running it: concurrently from several threads if
     * loops on different threads share this context. */
    bool (*authorize)(void *ctx, const iris_tls_peer *peer);
    void *authorize_ctx;
    /* Close after this many cipher blocks per direction; 0 = 2^34, the most. */
    uint64_t rekey_blocks;
} iris_tls_options;

int iris_tls_create(const iris_tls_options *options, iris_tls **out);
/* Drops the caller's reference; listeners and connections keep their own. */
void iris_tls_release(iris_tls *tls);

/* ---- Listeners and connections -------------------------------------------- */

#define IRIS_TCP_REUSE_PORT 1u
#define IRIS_TCP_DUAL_STACK 2u
/* Plaintext, unauthenticated TCP: isolated benchmarks and tests only. */
#define IRIS_TCP_INSECURE_PLAINTEXT 4u

int iris_listen_unix(iris_loop *loop, const char *path, const iris_unix_policy *policy,
                     const iris_unix_bind *bind, const iris_conn_options *options,
                     iris_listener *out);
/* host is a numeric IPv4 or IPv6 address. tls may be NULL only with
 * IRIS_TCP_INSECURE_PLAINTEXT. */
int iris_listen_tcp(iris_loop *loop, const char *host, uint16_t port, iris_tls *tls,
                    uint32_t flags, const iris_conn_options *options, iris_listener *out);
/* Accepts on a duplicate of an already listening socket (another loop's, or
 * one from a service manager). Unix sockets need policy (and tls NULL,
 * flags 0); TCP sockets need tls, or IRIS_TCP_INSECURE_PLAINTEXT. */
int iris_listen_fd(iris_loop *loop, int fd, const iris_unix_policy *policy, iris_tls *tls,
                   uint32_t flags, const iris_conn_options *options, iris_listener *out);
void iris_listener_close(iris_loop *loop, iris_listener listener);
int iris_listener_fd(iris_loop *loop, iris_listener listener);
/* The bound port, e.g. after binding port 0. */
int iris_listener_port(iris_loop *loop, iris_listener listener, uint16_t *out);

int iris_connect_unix(iris_loop *loop, const char *path, const iris_unix_policy *policy,
                      const iris_conn_options *options, uint64_t user, iris_conn *out);
int iris_connect_tcp(iris_loop *loop, const char *host, uint16_t port, iris_tls *tls,
                     uint32_t flags, const iris_conn_options *options, uint64_t user,
                     iris_conn *out);

/* Queues one message; the caller keeps its buffer. On success *seq (if non-NULL) receives its
 * sequence number. IRIS_E_WOULD_BLOCK: retry after an IRIS_EVENT_WRITABLE. */
int iris_send(iris_loop *loop, iris_conn conn, const void *data, size_t len, uint64_t *seq);

#define IRIS_CLOSE_MODE_GRACEFUL 0
#define IRIS_CLOSE_MODE_ABORT 1
int iris_close(iris_loop *loop, iris_conn conn, int mode);
int iris_set_paused(iris_loop *loop, iris_conn conn, int paused);
int iris_set_user(iris_loop *loop, iris_conn conn, uint64_t user);
/* Bytes queued for sending. */
int iris_queued(iris_loop *loop, iris_conn conn, uint32_t *out);

typedef struct iris_delivery {
    uint64_t accepted;     /* messages accepted by iris_send */
    uint64_t transmitted;  /* fully handed to the kernel or TLS */
    uint64_t acknowledged; /* consumed by the peer application */
    uint64_t received;     /* delivered to this application */
} iris_delivery;

int iris_delivery_info(iris_loop *loop, iris_conn conn, iris_delivery *out);

typedef enum iris_peer_kind { IRIS_PEER_UNIX = 0, IRIS_PEER_TLS = 1, IRIS_PEER_PLAINTEXT = 2 } iris_peer_kind;

typedef struct iris_peer {
    uint32_t kind; /* iris_peer_kind */
    /* Unix peers. */
    int32_t pid;
    uint32_t uid;
    uint32_t gid;
    /* TCP peers: numeric address and port. */
    char address[48];
    uint16_t port;
    /* TLS peers. */
    iris_tls_peer tls;
} iris_peer;

/* Fails with IRIS_E_NOT_OPEN unless the connection is open or closing
 * (also after it has closed). */
int iris_peer_info(iris_loop *loop, iris_conn conn, iris_peer *out);

/* ---- Events --------------------------------------------------------------- */

typedef enum iris_event_type {
    IRIS_EVENT_OPENED = 1,
    IRIS_EVENT_MESSAGE = 2,
    IRIS_EVENT_WRITABLE = 3,
    IRIS_EVENT_CLOSED = 4
} iris_event_type;

typedef enum iris_close_reason {
    IRIS_CLOSE_LOCAL = 0,
    IRIS_CLOSE_PEER = 1,
    IRIS_CLOSE_ABORTED = 2,
    IRIS_CLOSE_PEER_EOF = 3,
    IRIS_CLOSE_RESET = 4,
    IRIS_CLOSE_IO_ERROR = 5,
    IRIS_CLOSE_CONNECT_FAILED = 6,
    IRIS_CLOSE_HANDSHAKE_FAILED = 7,
    IRIS_CLOSE_UNAUTHORIZED = 8,
    IRIS_CLOSE_PROTOCOL_ERROR = 9,
    IRIS_CLOSE_MESSAGE_TOO_LARGE = 10,
    IRIS_CLOSE_HANDSHAKE_TIMEOUT = 11,
    IRIS_CLOSE_IDLE_TIMEOUT = 12,
    IRIS_CLOSE_FRAME_TIMEOUT = 13,
    IRIS_CLOSE_WRITE_TIMEOUT = 14,
    IRIS_CLOSE_DRAIN_TIMEOUT = 15,
    IRIS_CLOSE_VERSION_MISMATCH = 16,
    IRIS_CLOSE_OUT_OF_MEMORY = 17
} iris_close_reason;

typedef struct iris_event {
    uint32_t type;   /* iris_event_type */
    uint32_t reason; /* CLOSED: iris_close_reason */
    iris_conn conn;
    uint64_t user;
    iris_listener listener; /* OPENED: accepting listener, 0 for connect */
    /* MESSAGE: valid until the next iris_next or iris_poll call. */
    const uint8_t *data;
    size_t len;
    uint64_t seq;
    uint32_t code; /* CLOSED: close code sent by the peer or us */
    uint32_t reserved0;
    iris_delivery delivery; /* CLOSED */
} iris_event;

/* Returns 1 and fills *out, or 0 when there is nothing until the next
 * iris_poll. After CLOSED the handle is invalid from the next call on. */
int iris_next(iris_loop *loop, iris_event *out);

#ifdef __cplusplus
}
#endif

#endif
