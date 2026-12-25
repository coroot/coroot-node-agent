#define PROTOCOL_UNKNOWN     0
#define PROTOCOL_HTTP	     1
#define PROTOCOL_POSTGRES    2
#define PROTOCOL_REDIS	     3
#define PROTOCOL_MEMCACHED   4
#define PROTOCOL_MYSQL       5
#define PROTOCOL_MONGO       6
#define PROTOCOL_KAFKA       7
#define PROTOCOL_CASSANDRA   8
#define PROTOCOL_RABBITMQ    9
#define PROTOCOL_NATS       10
#define PROTOCOL_HTTP2	    11
#define PROTOCOL_DUBBO2     12
#define PROTOCOL_DNS        13
#define PROTOCOL_CLICKHOUSE 14
#define PROTOCOL_ZOOKEEPER  15
#define PROTOCOL_FOUNDATIONDB 16

#define STATUS_UNKNOWN  0
#define STATUS_OK       200
#define STATUS_FAILED   500

#define METHOD_UNKNOWN              0
#define METHOD_PRODUCE              1
#define METHOD_CONSUME              2
#define METHOD_STATEMENT_PREPARE    3
#define METHOD_STATEMENT_CLOSE      4
#define METHOD_HTTP2_CLIENT_FRAMES  5
#define METHOD_HTTP2_SERVER_FRAMES  6

#define TRUNCATE_PAYLOAD_SIZE(size) ({                                  \
    size = MIN(size, MAX_PAYLOAD_SIZE-1);                               \
    asm volatile ("%0 &= %1" : "+r"(size) : "i"(MAX_PAYLOAD_SIZE-1));   \
})
#define COPY_PAYLOAD(dst, size, src) ({     \
    TRUNCATE_PAYLOAD_SIZE(size);            \
    if (bpf_probe_read(dst, size, src)) {   \
        return 0;                           \
    }                                       \
})

#define IOVEC_BUF_SIZE MAX_PAYLOAD_SIZE * 2  // must be double of MAX_PAYLOAD_SIZE
#define MAX_IOVEC_SIZE 32

#include "http.c"
#include "postgres.c"
#include "redis.c"
#include "memcached.c"
#include "mysql.c"
#include "mongo.c"
#include "kafka.c"
#include "cassandra.c"
#include "rabbitmq.c"
#include "nats.c"
#include "http2.c"
#include "dubbo2.c"
#include "dns.c"
#include "clickhouse.c"
#include "zookeeper.c"
#include "foundationdb.c"

struct l7_event {
    __u64 fd;
    __u64 connection_timestamp;
    __u32 pid;
    __s32 status;
    __u64 duration;
    __u8 protocol;
    __u8 method;
    __u8 is_inbound;
    __u8 padding;
    __u32 statement_id;
    __u64 payload_size;
    char payload[MAX_PAYLOAD_SIZE];
};

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, struct l7_event);
     __uint(max_entries, 1);
} l7_event_heap SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
} l7_events SEC(".maps");

struct read_args {
    __u64 fd;
    char* buf;
    __u64* ret;
    __u64 iovlen;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct read_args));
    __uint(max_entries, 10240);
} active_reads SEC(".maps");

struct ssl_args {
    char *buf;
    __u64 size;
    __u64 fd;
    __u64 *ret_ptr;
    __u8 is_read;
};

#define TLS_RECORD_HDR_LEN 5
#define TLS_PREFIX_MIN 21
#define TLS_PREFIX_MAX 32
#define TLS_PREFIX_MAX_AGE_NS 1000000000ULL

struct ssl_ptr_key {
    __u64 ptr;
    __u32 pid;
    __u32 pad;
};

struct ssl_conn {
    __u64 fd;
    __u64 timestamp;
};

struct tls_prefix_key {
    __u8 bytes[TLS_PREFIX_MAX];
    __u32 pid;
    __u8 len;
    __u8 pad[3];
};

struct tls_prefix_val {
    __u64 ssl;
    __u64 ts_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ssl_ptr_key));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 32768);
} bio_to_ssl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ssl_ptr_key));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 32768);
} ssl_to_wbio SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct tls_prefix_key));
    __uint(value_size, sizeof(struct tls_prefix_val));
    __uint(max_entries, 8192);
} tls_prefix_to_ssl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ssl_ptr_key));
    __uint(value_size, sizeof(struct ssl_conn));
    __uint(max_entries, 32768);
} ssl_to_fd SEC(".maps");

static __always_inline int make_tls_prefix_key(struct tls_prefix_key *key, __u32 pid, const char *buf, __u64 copied, __u64 avail) {
    if (copied < TLS_PREFIX_MIN || avail < TLS_PREFIX_MIN) {
        return 0;
    }
    __u8 hdr[TLS_RECORD_HDR_LEN];
    if (bpf_probe_read(hdr, sizeof(hdr), buf)) {
        return 0;
    }
    if (hdr[0] < 0x14 || hdr[0] > 0x17 || hdr[1] != 0x03 || hdr[2] > 0x04) {
        return 0;
    }
    __u32 frag_len = ((__u32)hdr[3] << 8) | hdr[4];
    if (frag_len == 0) {
        return 0;
    }
    __u32 rec_len = TLS_RECORD_HDR_LEN + frag_len;
    __u32 key_len = rec_len < avail ? rec_len : (__u32)avail;
    if (key_len > copied) {
        key_len = (__u32)copied;
    }
    if (key_len < TLS_PREFIX_MIN) {
        return 0;
    }
    if (key_len > TLS_PREFIX_MAX) {
        key_len = TLS_PREFIX_MAX;
    }
    switch (key_len) {
    case 32: if (bpf_probe_read(key->bytes, 32, buf)) return 0; break;
    case 31: if (bpf_probe_read(key->bytes, 31, buf)) return 0; break;
    case 30: if (bpf_probe_read(key->bytes, 30, buf)) return 0; break;
    case 29: if (bpf_probe_read(key->bytes, 29, buf)) return 0; break;
    case 28: if (bpf_probe_read(key->bytes, 28, buf)) return 0; break;
    case 27: if (bpf_probe_read(key->bytes, 27, buf)) return 0; break;
    case 26: if (bpf_probe_read(key->bytes, 26, buf)) return 0; break;
    case 25: if (bpf_probe_read(key->bytes, 25, buf)) return 0; break;
    case 24: if (bpf_probe_read(key->bytes, 24, buf)) return 0; break;
    case 23: if (bpf_probe_read(key->bytes, 23, buf)) return 0; break;
    case 22: if (bpf_probe_read(key->bytes, 22, buf)) return 0; break;
    case 21: if (bpf_probe_read(key->bytes, 21, buf)) return 0; break;
    default: return 0;
    }
    key->pid = pid;
    key->len = (__u8)key_len;
    return 1;
}

static __always_inline void tls_prefix_try_bind(struct connection_id cid, struct connection *conn, const char *payload, __u64 copied, __u64 avail) {
    if (!bpf_map_lookup_elem(&tls_bio_pids, &cid.pid)) {
        return;
    }
    struct tls_prefix_key key = {};
    if (!make_tls_prefix_key(&key, cid.pid, payload, copied, avail)) {
        return;
    }
    struct tls_prefix_val *val = bpf_map_lookup_elem(&tls_prefix_to_ssl, &key);
    if (!val) {
        return;
    }
    __u64 ssl = val->ssl;
    __u64 ts_ns = val->ts_ns;
    bpf_map_delete_elem(&tls_prefix_to_ssl, &key);
    if (bpf_ktime_get_ns() - ts_ns > TLS_PREFIX_MAX_AGE_NS) {
        return;
    }
    struct ssl_ptr_key sk = {};
    sk.pid = cid.pid;
    sk.ptr = ssl;
    struct ssl_conn sc = {};
    sc.fd = cid.fd;
    sc.timestamp = conn->timestamp;
    bpf_map_update_elem(&ssl_to_fd, &sk, &sc, BPF_ANY);
    conn->is_tls_bound = 1;
}

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct ssl_args));
    __uint(max_entries, 10240);
} ssl_pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 10240);
} rustls_last_read_fd SEC(".maps");

struct java_tls_read {
    __u64 fd;
    char *buf;
    __u64 iovlen;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct java_tls_read));
    __uint(max_entries, 10240);
} java_tls_last_read SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct ssl_args));
    __uint(max_entries, 10240);
} rustls_write_pending SEC(".maps");

#if defined(__TARGET_ARCH_x86)
#define RUSTLS_RET_IS_OK(x) (PT_REGS_RC(x) == 0)
#define RUSTLS_RET_SIZE(x) ((x)->dx)
#elif defined(__TARGET_ARCH_arm64)
#define RUSTLS_RET_IS_OK(x) (PT_REGS_RC(x) == 0)
#define RUSTLS_RET_SIZE(x) (((PT_REGS_ARM64 *)(x))->regs[1])
#endif

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, struct l7_request);
     __uint(max_entries, 1);
} l7_request_heap SEC(".maps");

struct {
     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
     __type(key, int);
     __type(value, char[IOVEC_BUF_SIZE]);
     __uint(max_entries, 1);
} iovec_buf_heap SEC(".maps");

struct trace_event_raw_sys_enter_rw__stub {
    __u64 unused;
    __u64 unused2;
    __u64 fd;
    char* buf;
    __u64 size;
};

struct iovec {
    char* buf;
    __u64 size;
};

struct user_msghdr {
	void *msg_name;
	int msg_namelen;
	struct iovec *msg_iov;
	__u64 msg_iovlen;
	void *msg_control;
    __u64 msg_controllen;
    __u32 msg_flags;
};

static inline __attribute__((__always_inline__))
void send_event(void *ctx, struct l7_event *e, struct connection_id cid, struct connection *conn) {
    e->connection_timestamp = conn->timestamp;
    e->fd = cid.fd;
    e->pid = cid.pid;
    __u64 size = e->payload_size;
    TRUNCATE_PAYLOAD_SIZE(size);
    bpf_perf_event_output(ctx, &l7_events, BPF_F_CURRENT_CPU, e, __builtin_offsetof(struct l7_event, payload) + size);
}

static inline __attribute__((__always_inline__))
int report_unanswered_l7_request(void *ctx, struct connection_id cid, struct connection *conn, struct l7_request *req) {
    int zero = 0;
    struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
    if (!e) {
        return 0;
    }
    e->protocol = req->protocol;
    e->status = STATUS_FAILED;
    e->method = METHOD_UNKNOWN;
    e->statement_id = 0;
    e->is_inbound = 0;
    e->duration = bpf_ktime_get_ns() - req->ns;
    __u64 size = req->payload_size;
    e->payload_size = size;
    COPY_PAYLOAD(e->payload, size, req->payload);
    send_event(ctx, e, cid, conn);
    return 0;
}

static inline __attribute__((__always_inline__))
void close_pending_l7_request(void *ctx, struct connection_id cid, struct connection *conn, struct l7_request_key *k) {
    struct l7_request *req = bpf_map_lookup_elem(&active_l7_requests, k);
    if (!req) {
        return;
    }
    if (conn && !conn->is_inbound && req->protocol != PROTOCOL_UNKNOWN) {
        report_unanswered_l7_request(ctx, cid, conn, req);
    }
    bpf_map_delete_elem(&active_l7_requests, k);
}

static inline __attribute__((__always_inline__))
void close_pending_l7_requests(void *ctx, struct connection_id cid, struct connection *conn) {
    struct l7_request_key k = {.pid = cid.pid, .fd = cid.fd, .is_tls = 0, .stream_id = -1};
    close_pending_l7_request(ctx, cid, conn, &k);
    k.is_tls = 1;
    close_pending_l7_request(ctx, cid, conn, &k);

    if (!conn) {
        return;
    }
    k.is_tls = 0;
    k.stream_id = conn->dns_prev;
    close_pending_l7_request(ctx, cid, conn, &k);
    k.stream_id = conn->dns_last;
    close_pending_l7_request(ctx, cid, conn, &k);
}

static inline __attribute__((__always_inline__))
__u64 read_iovec(char *iovec, __u64 iovlen, __u64 ret, char *buf, __u64 *total_size) {
    struct iovec iov = {};
    __u64 max = (ret) ? MIN(ret, MAX_PAYLOAD_SIZE) : MAX_PAYLOAD_SIZE;
    __u64 offset = 0;
    __u64 size = 0;
    #pragma unroll
    for (int i = 0; i < MAX_IOVEC_SIZE; i++) {
        if (i >= iovlen) {
            break;
        }
        if (bpf_probe_read(&iov, sizeof(iov), (void *)(iovec+i*sizeof(iov)))) {
            return 0;
        }
        if (iov.size <= 0) {
            continue;
        }
        *total_size += iov.size;
        if (offset < max) {
            size = MIN(iov.size, max-offset);
            TRUNCATE_PAYLOAD_SIZE(size);
            TRUNCATE_PAYLOAD_SIZE(offset);
            if (bpf_probe_read(buf + offset, size, (void *)iov.buf)) {
                return 0;
            }
            offset += size;
        }
    }
    return offset;
}

static inline __attribute__((__always_inline__))
int handle_request(void *ctx, struct connection_id cid, struct connection *conn,
                   __u16 is_tls, char *payload, __u64 size, __u64 total_size);

static inline __attribute__((__always_inline__))
int handle_response(void *ctx, struct connection_id cid, struct connection *conn,
                    __u16 is_tls, char *payload, __u64 ret, __u64 total_size);

static inline __attribute__((__always_inline__))
int trace_enter_write(void *ctx, __u64 fd, __u16 is_tls, __u8 socket_only, char *buf, __u64 size, __u64 iovlen) {
    __u64 id = bpf_get_current_pid_tgid();
    char *plain_buf = 0;
    __u64 plain_size = 0;
    if (!is_tls) {
        struct ssl_args *rw = bpf_map_lookup_elem(&rustls_write_pending, &id);
        if (rw) {
            plain_buf = rw->buf;
            plain_size = rw->size;
            bpf_map_delete_elem(&rustls_write_pending, &id);
        }
    }
    __u32 zero = 0;
    struct connection_id cid = {};
    cid.pid = id >> 32;
    cid.fd = fd;
    __u64 total_size = size;

    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        if (!socket_only) {
            return 0;
        }
        struct connection new_conn = {};
        new_conn.timestamp = bpf_ktime_get_ns();
        new_conn.is_inbound = 0;
        bpf_map_update_elem(&active_connections, &cid, &new_conn, BPF_NOEXIST);
        conn = bpf_map_lookup_elem(&active_connections, &cid);
        if (!conn) {
            return 0;
        }
    }

    char* payload = buf;
    if (iovlen) {
        payload = bpf_map_lookup_elem(&iovec_buf_heap, &zero);
        if (!payload) {
            return 0;
        }
        total_size = 0;
        size = read_iovec(buf, iovlen, 0, payload, &total_size);
    }
    if (!size) {
        return 0;
    }

    if (!is_tls) {
        __sync_fetch_and_add(&conn->bytes_sent, total_size);
    }

    if (plain_buf) {
        payload = plain_buf;
        size = plain_size;
        is_tls = 1;
    } else if (!is_tls) {
        if (!conn->is_tls_bound && size >= TLS_PREFIX_MIN) {
            tls_prefix_try_bind(cid, conn, payload, size, total_size);
        }
        if (conn->is_tls_bound) {
            return 0;
        }
    }

    if (conn->is_inbound) {
        return handle_response(ctx, cid, conn, is_tls, payload, size, total_size);
    }
    return handle_request(ctx, cid, conn, is_tls, payload, size, total_size);
}

static inline __attribute__((__always_inline__))
int handle_request(void *ctx, struct connection_id cid, struct connection *conn,
                   __u16 is_tls, char *payload, __u64 size, __u64 total_size) {
    __u32 zero = 0;
    struct l7_request_key k = {.pid = cid.pid, .fd = cid.fd, .is_tls = is_tls, .stream_id = -1};

    struct l7_request *pending = bpf_map_lookup_elem(&active_l7_requests, &k);
    if (pending && pending->protocol == PROTOCOL_UNKNOWN && pending->partial == 1) {
        bpf_map_delete_elem(&active_l7_requests, &k);
    }
    if (pending && pending->protocol == PROTOCOL_HTTP && pending->payload_size < 64 && !is_http_request(payload)) { // only the beginning of the request line has been read: append the rest
        __u64 offset = pending->payload_size;
        asm volatile ("%0 &= %1" : "+r"(offset) : "i"(63));
        size = MIN(size, MAX_PAYLOAD_SIZE/2-1);
        asm volatile ("%0 &= %1" : "+r"(size) : "i"(MAX_PAYLOAD_SIZE/2-1));
        if (bpf_probe_read(pending->payload + offset, size, payload) == 0) {
            pending->payload_size = offset + size;
        }
        return 0;
    }

    struct l7_request *req = bpf_map_lookup_elem(&l7_request_heap, &zero);
    if (!req) {
        return 0;
    }
    req->protocol = PROTOCOL_UNKNOWN;
    req->partial = 0;
    req->request_id = 0;
    req->request_type = 0;
    req->ns = 0;
    req->payload_size = size;

    if (is_http_request(payload)) {
        req->protocol = PROTOCOL_HTTP;
    } else if (is_postgres_query(payload, size, &req->request_type)) {
        if (req->request_type == POSTGRES_FRAME_CLOSE) {
            if (conn->is_inbound) {
                return 0;
            }
            struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
            if (!e) {
                return 0;
            }
            e->protocol = PROTOCOL_POSTGRES;
            e->method = METHOD_STATEMENT_CLOSE;
            e->is_inbound = 0;
            e->payload_size = size;
            COPY_PAYLOAD(e->payload, size, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        }
        req->protocol = PROTOCOL_POSTGRES;
    } else if (is_redis_query(payload, size)) {
        req->protocol = PROTOCOL_REDIS;
    } else if (is_memcached_query(payload, size)) {
        req->protocol = PROTOCOL_MEMCACHED;
    } else if (is_mysql_query(payload, size, &req->request_type, pending)) {
        if (req->request_type == MYSQL_COM_STMT_CLOSE) {
            if (conn->is_inbound) {
                return 0;
            }
            struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
            if (!e) {
                return 0;
            }
            e->protocol = PROTOCOL_MYSQL;
            e->method = METHOD_STATEMENT_CLOSE;
            e->is_inbound = 0;
            e->payload_size = size;
            COPY_PAYLOAD(e->payload, size, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        }
        req->protocol = PROTOCOL_MYSQL;
    } else if (is_mongo_query(payload, size)) {
        req->protocol = PROTOCOL_MONGO;
    } else if (is_rabbitmq_method_frame(payload, size)) {
        if (!conn->is_inbound && rabbitmq_method_matches(payload, RABBITMQ_METHOD_PUBLISH)) {
            struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
            if (!e) {
                return 0;
            }
            e->protocol = PROTOCOL_RABBITMQ;
            e->method = METHOD_PRODUCE;
            e->status = STATUS_OK;
            e->is_inbound = 0;
            send_event(ctx, e, cid, conn);
        }
        return 0;
    } else if (!conn->is_inbound && nats_method(payload, size) == METHOD_PRODUCE) {
        struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
        if (!e) {
            return 0;
        }
        e->protocol = PROTOCOL_NATS;
        e->method = METHOD_PRODUCE;
        e->status = STATUS_OK;
        e->is_inbound = 0;
        send_event(ctx, e, cid, conn);
        return 0;
    } else if (is_cassandra_request(payload, size, &k.stream_id)) {
        req->protocol = PROTOCOL_CASSANDRA;
    } else if (looks_like_http2_frame(payload, size, METHOD_HTTP2_CLIENT_FRAMES)) {
        struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
        if (!e) {
            return 0;
        }
        e->protocol = PROTOCOL_HTTP2;
        e->method = METHOD_HTTP2_CLIENT_FRAMES;
        e->is_inbound = conn->is_inbound;
        e->duration = bpf_ktime_get_ns();
        e->payload_size = size;
        COPY_PAYLOAD(e->payload, size, payload);
        send_event(ctx, e, cid, conn);
        return 0;
    } else if (is_clickhouse_query(payload, size)) {
        req->protocol = PROTOCOL_CLICKHOUSE;
    } else if (is_zk_request(payload, total_size)) {
        req->protocol = PROTOCOL_ZOOKEEPER;
    } else if (is_kafka_request(payload, size, &req->request_id)) {
        req->protocol = PROTOCOL_KAFKA;
        struct l7_request *prev_req = bpf_map_lookup_elem(&active_l7_requests, &k);
        if (prev_req && prev_req->protocol == PROTOCOL_KAFKA) {
            req->ns = prev_req->ns;
        }
    } else if (is_dubbo2_request(payload, size)) {
        req->protocol = PROTOCOL_DUBBO2;
    } else if (is_dns_request(payload, size, &k.stream_id)) {
        req->protocol = PROTOCOL_DNS;
        if (conn->dns_last != k.stream_id) {
            if (conn->dns_prev != k.stream_id) {
                struct l7_request_key prev = {.pid = cid.pid, .fd = cid.fd, .is_tls = 0, .stream_id = conn->dns_prev};
                bpf_map_delete_elem(&active_l7_requests, &prev);
            }
            conn->dns_prev = conn->dns_last;
            conn->dns_last = k.stream_id;
        }
    } else if (is_foundationdb_request(payload, size)) {
        req->protocol = PROTOCOL_FOUNDATIONDB;
    }

    if (req->protocol == PROTOCOL_UNKNOWN) {
        __u32 payload_length;
        if (conn->is_inbound && is_mysql_partial_header(payload, size, &payload_length)) {
            req->partial = 1;
            req->payload_size = payload_length;
            req->ns = bpf_ktime_get_ns();
            bpf_map_update_elem(&active_l7_requests, &k, req, BPF_NOEXIST);
        }
        return 0;
    }
    if (req->ns == 0) {
        req->ns = bpf_ktime_get_ns();
    }
    COPY_PAYLOAD(req->payload, size, payload);
    bpf_map_update_elem(&active_l7_requests, &k, req, BPF_NOEXIST);
    return 0;
}

#define JAVA_TLS_RECORD_TAG_SIZE 24

struct java_tls_record {
    __u64 tag;
    __u32 pid;
    __u32 padding;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct java_tls_record));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 32768);
} java_tls_record_fds SEC(".maps");

static inline __attribute__((__always_inline__))
void java_tls_index_record(__u64 id, __u32 pid, long int ret) {
    if (ret < JAVA_TLS_RECORD_TAG_SIZE || !bpf_map_lookup_elem(&java_tls_pids, &pid)) {
        return;
    }
    struct java_tls_read *r = bpf_map_lookup_elem(&java_tls_last_read, &id);
    if (!r) {
        return;
    }
    char *buf = r->buf;
    if (r->iovlen) {
        struct iovec iov = {};
        if (bpf_probe_read(&iov, sizeof(iov), buf) || iov.size < JAVA_TLS_RECORD_TAG_SIZE) {
            return;
        }
        buf = iov.buf;
    }
    __u64 head[3];
    if (bpf_probe_read(&head, sizeof(head), buf)) {
        return;
    }
    __u8 type = head[0], major = head[0] >> 8, minor = head[0] >> 16;
    if (type < 20 || type > 23 || major != 3 || minor > 4) {
        return;
    }
    struct java_tls_record record = {.pid = pid};
    record.tag = head[0] ^ (head[1] << 17 | head[1] >> 47) ^ (head[2] << 31 | head[2] >> 33);
    __u64 fd = r->fd;
    bpf_map_update_elem(&java_tls_record_fds, &record, &fd, BPF_ANY);
}

static inline __attribute__((__always_inline__))
int trace_enter_read(__u64 id, __u32 pid, __u64 fd, __u8 socket_only, char *buf, __u64 *ret, __u64 iovlen) {
    if (bpf_map_lookup_elem(&rustls_pids, &pid)) {
        bpf_map_update_elem(&rustls_last_read_fd, &id, &fd, BPF_ANY);
    }
    if (bpf_map_lookup_elem(&java_tls_pids, &pid)) {
        struct java_tls_read r = {.fd = fd, .buf = buf, .iovlen = iovlen};
        bpf_map_update_elem(&java_tls_last_read, &id, &r, BPF_ANY);
    }

    if (!socket_only) {
        struct connection_id cid = {};
        cid.pid = pid;
        cid.fd = fd;
        if (!bpf_map_lookup_elem(&active_connections, &cid)) {
            return 0;
        }
    }

    struct read_args args = {};
    args.fd = fd;
    args.buf = buf;
    args.ret = ret;
    args.iovlen = iovlen;
    bpf_map_update_elem(&active_reads, &id, &args, BPF_ANY);
    return 0;
}

static inline __attribute__((__always_inline__))
int trace_exit_read(void *ctx, __u64 id, __u32 pid, __u16 is_tls, long int ret) {
    if (!is_tls) {
        java_tls_index_record(id, pid, ret);
    }
    struct read_args *args = bpf_map_lookup_elem(&active_reads, &id);
    if (!args) {
        return 0;
    }
    struct connection_id cid = {};
    cid.pid = pid;
    cid.fd = args->fd;
    bpf_map_delete_elem(&active_reads, &id);

    if (ret <= 0) {
        return 0;
    }
    if (args->ret) {
        if (bpf_probe_read(&ret, sizeof(ret), (void*)args->ret)) {
            return 0;
        };
        if (ret <= 0) {
            return 0;
        }
    }

    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        struct connection new_conn = {};
        new_conn.timestamp = bpf_ktime_get_ns();
        new_conn.is_inbound = 1;
        bpf_map_update_elem(&active_connections, &cid, &new_conn, BPF_NOEXIST);
        conn = bpf_map_lookup_elem(&active_connections, &cid);
        if (!conn) {
            return 0;
        }
    }
    __u64 total_size = ret;
    __u64 iov_size = 0;
    int zero = 0;
    char* payload = args->buf;
    if (args->iovlen) {
        payload = bpf_map_lookup_elem(&iovec_buf_heap, &zero);
        if (!payload) {
            return 0;
        }
        ret = read_iovec(args->buf, args->iovlen, ret, payload, &iov_size);
        if (!ret) {
            return 0;
        }
    }

    if (!is_tls) {
        __sync_fetch_and_add(&conn->bytes_received, total_size);
    }

    if (conn->is_inbound) {
        return handle_request(ctx, cid, conn, is_tls, payload, ret, total_size);
    }
    return handle_response(ctx, cid, conn, is_tls, payload, ret, total_size);
}

static inline __attribute__((__always_inline__))
int handle_response(void *ctx, struct connection_id cid, struct connection *conn,
                    __u16 is_tls, char *payload, __u64 ret, __u64 total_size) {
    int zero = 0;
    struct l7_request_key k = {.pid = cid.pid, .fd = cid.fd, .is_tls = is_tls, .stream_id = -1};
    struct l7_event *e = bpf_map_lookup_elem(&l7_event_heap, &zero);
    if (!e) {
        return 0;
    }
    e->protocol = PROTOCOL_UNKNOWN;
    e->status = STATUS_UNKNOWN;
    e->method = METHOD_UNKNOWN;
    e->statement_id = 0;
    e->payload_size = 0;
    e->is_inbound = conn->is_inbound;

    if (!conn->is_inbound) {
        if (is_rabbitmq_method_frame(payload, ret)) {
            if (rabbitmq_method_matches(payload, RABBITMQ_METHOD_DELIVER)) {
                e->protocol = PROTOCOL_RABBITMQ;
                e->method = METHOD_CONSUME;
                e->status = STATUS_OK;
                send_event(ctx, e, cid, conn);
            }
            return 0;
        }
        if (nats_method(payload, ret) == METHOD_CONSUME) {
            e->protocol = PROTOCOL_NATS;
            e->method = METHOD_CONSUME;
            e->status = STATUS_OK;
            send_event(ctx, e, cid, conn);
            return 0;
        }
    }

    struct l7_request *req = bpf_map_lookup_elem(&active_l7_requests, &k);
    int response = 0;
    if (!req) {
        if (is_dns_response(payload, ret, &k.stream_id, &e->status)) {
            req = bpf_map_lookup_elem(&active_l7_requests, &k);
            if (!req) {
                return 0;
            }
            e->protocol = PROTOCOL_DNS;
            e->duration = bpf_ktime_get_ns() - req->ns;
            bpf_map_delete_elem(&active_l7_requests, &k);
            e->payload_size = ret;
            COPY_PAYLOAD(e->payload, ret, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        } else if (is_cassandra_response(payload, ret, &k.stream_id, &e->status)) {
            req = bpf_map_lookup_elem(&active_l7_requests, &k);
            if (!req) {
                return 0;
            }
            response = 1;
        } else if (looks_like_http2_frame(payload, ret, METHOD_HTTP2_SERVER_FRAMES)) {
            e->protocol = PROTOCOL_HTTP2;
            e->method = METHOD_HTTP2_SERVER_FRAMES;
            e->duration = bpf_ktime_get_ns();
            e->payload_size = ret;
            COPY_PAYLOAD(e->payload, ret, payload);
            send_event(ctx, e, cid, conn);
            return 0;
        } else {
            return 0;
        }
    }

    e->protocol = req->protocol;
    e->payload_size = req->payload_size;
    COPY_PAYLOAD(e->payload, req->payload_size, req->payload);
    if (e->protocol == PROTOCOL_HTTP) {
        response = is_http_response(payload, &e->status);
    } else if (e->protocol == PROTOCOL_POSTGRES) {
        response = is_postgres_response(payload, ret, &e->status);
        if (req->request_type == POSTGRES_FRAME_PARSE) {
            e->method = METHOD_STATEMENT_PREPARE;
        }
    } else if (e->protocol == PROTOCOL_REDIS) {
        response = is_redis_response(payload, ret, &e->status);
    } else if (e->protocol == PROTOCOL_MEMCACHED) {
        response = is_memcached_response(payload, ret, &e->status);
    } else if (e->protocol == PROTOCOL_MYSQL) {
        response = is_mysql_response(payload, ret, req->request_type, &e->statement_id, &e->status);
        if (req->request_type == MYSQL_COM_STMT_PREPARE) {
            e->method = METHOD_STATEMENT_PREPARE;
        }
    } else if (e->protocol == PROTOCOL_MONGO) {
        response = is_mongo_response(payload, ret, req->partial);
        if (response == 2) { // partial
            req->partial = 1;
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_KAFKA) {
        response = is_kafka_response(payload, req->request_id);
    } else if (e->protocol == PROTOCOL_CLICKHOUSE) {
        response = is_clickhouse_response(payload, ret, &e->status);
        if (!response) {
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_ZOOKEEPER) {
        response = is_zk_response(payload, total_size, &e->status, req->partial);
        if (response == 2) { // partial
            req->partial = 1;
            return 0; // keeping the query in the map
        }
    } else if (e->protocol == PROTOCOL_DUBBO2) {
        response = is_dubbo2_response(payload, &e->status);
    } else if (e->protocol == PROTOCOL_FOUNDATIONDB) {
        response = is_foundationdb_response(payload, ret, &e->status);
        if (response == 2) { // partial
            return 0; // keeping the query in the map
        }
    }
    bpf_map_delete_elem(&active_l7_requests, &k);
    if (!response) {
        return 0;
    }
    e->duration = bpf_ktime_get_ns() - req->ns;
    send_event(ctx, e, cid, conn);
    return 0;
}

static inline __attribute__((__always_inline__))
int ssl_check_write(__u64 tid, void *ctx, __u64 fd) {
    struct ssl_args *args = bpf_map_lookup_elem(&ssl_pending, &tid);
    if (!args || args->is_read) {
        return -1;
    }
    char *buf = args->buf;
    __u64 size = args->size;
    bpf_map_delete_elem(&ssl_pending, &tid);
    return trace_enter_write(ctx, fd, 1, 1, buf, size, 0);
}

static inline __attribute__((__always_inline__))
int ssl_check_read_enter(__u64 tid, __u64 fd) {
    struct ssl_args *args = bpf_map_lookup_elem(&ssl_pending, &tid);
    if (!args || !args->is_read) {
        return -1;
    }
    if (!args->fd) {
        args->fd = fd;
        bpf_map_update_elem(&ssl_last_fd, &tid, &fd, BPF_ANY);
        return 0;
    }
    return -1;
}

static inline __attribute__((__always_inline__))
int ssl_check_read_exit(__u64 tid) {
    struct ssl_args *args = bpf_map_lookup_elem(&ssl_pending, &tid);
    if (!args || !args->is_read) {
        return -1;
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int sys_enter_write(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    if (ssl_check_write(tid, ctx, ctx->fd) >= 0) {
        return 0;
    }
    return trace_enter_write(ctx, ctx->fd, 0, 0, ctx->buf, ctx->size, 0);
}

SEC("tracepoint/syscalls/sys_enter_writev")
int sys_enter_writev(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    if (ssl_check_write(tid, ctx, ctx->fd) >= 0) {
        return 0;
    }
    return trace_enter_write(ctx, ctx->fd, 0, 0, ctx->buf, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int sys_enter_sendmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    if (ssl_check_write(tid, ctx, ctx->fd) >= 0) {
        return 0;
    }
    struct user_msghdr msghdr = {};
    if (bpf_probe_read(&msghdr, sizeof(msghdr), (void *)ctx->buf)) {
        return 0;
    }
    return trace_enter_write(ctx, ctx->fd, 0, 1, (char*)msghdr.msg_iov, 0, msghdr.msg_iovlen);
}

struct mmsghdr {
	struct user_msghdr msg_hdr;
	__u32 msg_len;
};

SEC("tracepoint/syscalls/sys_enter_sendmmsg")
int sys_enter_sendmmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    if (ssl_check_write(tid, ctx, ctx->fd) >= 0) {
        return 0;
    }
    __u64 offset = 0;
    #pragma unroll
    for (int i = 0; i <= 1; i++) {
        if (i >= ctx->size) {
            break;
        }
        struct mmsghdr h = {};
        if (bpf_probe_read(&h , sizeof(h), (void *)(ctx->buf + offset))) {
            return 0;
        }
        offset += sizeof(h);
        trace_enter_write(ctx, ctx->fd, 0, 1, (char*)h.msg_hdr.msg_iov, 0, h.msg_hdr.msg_iovlen);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int sys_enter_sendto(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 tid = bpf_get_current_pid_tgid();
    if (ssl_check_write(tid, ctx, ctx->fd) >= 0) {
        return 0;
    }
    return trace_enter_write(ctx, ctx->fd, 0, 1, ctx->buf, ctx->size, 0);
}

SEC("tracepoint/syscalls/sys_enter_read")
int sys_enter_read(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    if (ssl_check_read_enter(id, ctx->fd) >= 0) {
        return 0;
    }
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, 0, ctx->buf, 0, 0);
}

SEC("tracepoint/syscalls/sys_enter_readv")
int sys_enter_readv(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    if (ssl_check_read_enter(id, ctx->fd) >= 0) {
        return 0;
    }
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, 0, ctx->buf, 0, ctx->size);
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int sys_enter_recvmsg(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    if (ssl_check_read_enter(id, ctx->fd) >= 0) {
        return 0;
    }
    struct user_msghdr msghdr = {};
    if (bpf_probe_read(&msghdr, sizeof(msghdr), (void *)ctx->buf)) {
        return 0;
    }
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, 1, (char*)msghdr.msg_iov, 0, msghdr.msg_iovlen);
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int sys_enter_recvfrom(struct trace_event_raw_sys_enter_rw__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    if (ssl_check_read_enter(id, ctx->fd) >= 0) {
        return 0;
    }
    __u32 pid = id >> 32;
    return trace_enter_read(id, pid, ctx->fd, 1, ctx->buf, 0, 0);
}

SEC("tracepoint/syscalls/sys_exit_read")
int sys_exit_read(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (ssl_check_read_exit(pid_tgid) >= 0) {
        return 0;
    }
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_readv")
int sys_exit_readv(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (ssl_check_read_exit(pid_tgid) >= 0) {
        return 0;
    }
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_recvmsg")
int sys_exit_recvmsg(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (ssl_check_read_exit(pid_tgid) >= 0) {
        return 0;
    }
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int sys_exit_recvfrom(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (ssl_check_read_exit(pid_tgid) >= 0) {
        return 0;
    }
    __u32 pid = pid_tgid >> 32;
    return trace_exit_read(ctx, pid_tgid, pid, 0, ctx->ret);
}
