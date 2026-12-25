#define MAX_CONNECTIONS 1000000
#define MAX_PAYLOAD_SIZE 1024 // must be power of 2

struct tcp_event {
    __u64 fd;
    __u64 timestamp;
    __u64 duration;
    __u32 type;
    __u32 pid;
    __u64 bytes_sent;
    __u64 bytes_received;
    __u16 sport;
    __u16 dport;
    __u16 aport;
    __u8 saddr[16];
    __u8 daddr[16];
    __u8 aaddr[16];
    __u8 is_inbound;
    __u8 pad[7];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
} tcp_listen_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(int));
    __uint(value_size, sizeof(int));
} tcp_connect_events SEC(".maps");

struct trace_event_raw_inet_sock_set_state__stub {
    __u64 unused;
#if defined(__CTX_EXTRA_PADDING)
    __u64 unused2;
#endif
    void *skaddr;
    int oldstate;
    int newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
#if __KERNEL_FROM >= 506
    __u16 protocol;
#else
    __u8 protocol;
#endif
    __u8 saddr[4];
    __u8 daddr[4];
    __u8 saddr_v6[16];
    __u8 daddr_v6[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 10240);
} fd_by_pid_tgid SEC(".maps");

struct connection_id {
    __u64 fd;
    __u32 pid;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(void *));
    __uint(value_size, sizeof(struct connection_id));
    __uint(max_entries, MAX_CONNECTIONS);
} connection_id_by_socket SEC(".maps");

struct connection {
    __u64 timestamp;
    __u64 bytes_sent;
    __u64 bytes_received;
    __u8 is_inbound;
    __u8 is_tls_bound;
    __s16 dns_prev;
    __s16 dns_last;
    __u8 pad2[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct connection_id));
    __uint(value_size, sizeof(struct connection));
    __uint(max_entries, MAX_CONNECTIONS);
} active_connections SEC(".maps");

struct l7_request_key {
    __u64 fd;
    __u32 pid;
    __u16 is_tls;
    __s16 stream_id;
};

struct l7_request {
    __u64 ns;
    __u8 protocol;
    __u8 partial;
    __u8 request_type;
    __s32 request_id;
    __u64 payload_size;
    char payload[MAX_PAYLOAD_SIZE];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct l7_request_key));
    __uint(value_size, sizeof(struct l7_request));
    __uint(max_entries, 32768);
} active_l7_requests SEC(".maps");

static inline __attribute__((__always_inline__))
int handle_inet_sock_set_state(void *ctx, struct trace_event_raw_inet_sock_set_state__stub args)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;

    if (args.oldstate == BPF_TCP_CLOSE && args.newstate == BPF_TCP_SYN_SENT) {
        __u64 *fdp = bpf_map_lookup_elem(&fd_by_pid_tgid, &id);

        if (!fdp) {
            return 0;
        }
        struct connection_id cid = {};
        cid.pid = pid;
        cid.fd = *fdp;

        struct connection conn = {};
        conn.timestamp = bpf_ktime_get_ns();

        bpf_map_delete_elem(&fd_by_pid_tgid, &id);
        bpf_map_update_elem(&connection_id_by_socket, &args.skaddr, &cid, BPF_ANY);
        bpf_map_update_elem(&active_connections, &cid, &conn, BPF_ANY);
        return 0;
    }

    __u64 fd = 0;
    __u32 type = 0;
    __u64 timestamp = 0;
    __u64 duration = 0;
    void *map = &tcp_connect_events;

    struct tcp_event e = {};

    if (args.oldstate == BPF_TCP_SYN_SENT) {
        struct connection_id *cid = bpf_map_lookup_elem(&connection_id_by_socket, &args.skaddr);
        if (!cid) {
            return 0;
        }
        struct connection *conn = bpf_map_lookup_elem(&active_connections, cid);
        if (!conn) {
            return 0;
        }
        if (args.newstate == BPF_TCP_ESTABLISHED) {
            timestamp = conn->timestamp;
            type = EVENT_TYPE_CONNECTION_OPEN;
        } else if (args.newstate == BPF_TCP_CLOSE) {
            bpf_map_delete_elem(&connection_id_by_socket, &args.skaddr);
            bpf_map_delete_elem(&active_connections, cid);
            type = EVENT_TYPE_CONNECTION_ERROR;
        }
        duration = bpf_ktime_get_ns() - conn->timestamp;
        pid = cid->pid;
        fd = cid->fd;
    }
    if (args.oldstate == BPF_TCP_ESTABLISHED && (args.newstate == BPF_TCP_FIN_WAIT1 || args.newstate == BPF_TCP_CLOSE_WAIT)) {
        bpf_map_delete_elem(&connection_id_by_socket, &args.skaddr);
    }
    if (args.oldstate == BPF_TCP_CLOSE && args.newstate == BPF_TCP_LISTEN) {
        type = EVENT_TYPE_LISTEN_OPEN;
        map = &tcp_listen_events;
    }
    if (args.oldstate == BPF_TCP_LISTEN && args.newstate == BPF_TCP_CLOSE) {
        type = EVENT_TYPE_LISTEN_CLOSE;
        map = &tcp_listen_events;
    }

    if (type == 0) {
        return 0;
    }
    e.type = type;
    e.duration = duration;
    e.timestamp = timestamp;
    e.pid = pid;
    e.sport = args.sport;
    e.dport = args.dport;
    e.fd = fd;
    __builtin_memcpy(&e.saddr, &args.saddr_v6, sizeof(e.saddr));
    __builtin_memcpy(&e.daddr, &args.daddr_v6, sizeof(e.saddr));

    struct ipPort src = {};
    __builtin_memcpy(&src.ip, &args.saddr_v6, sizeof(args.saddr_v6));
    src.port = args.sport;

    struct ipPort *actualDst = bpf_map_lookup_elem(&actual_destinations, &src);
    if (actualDst) {
        e.aport = actualDst->port;
        __builtin_memcpy(&e.aaddr, &actualDst->ip, sizeof(e.aaddr));
    }
    bpf_perf_event_output(ctx, map, BPF_F_CURRENT_CPU, &e, sizeof(e));
    return 0;
}

#if __KERNEL_FROM >= 416
SEC("tracepoint/sock/inet_sock_set_state")
int inet_sock_set_state(void *ctx)
{
    struct trace_event_raw_inet_sock_set_state__stub args = {};
    if (bpf_probe_read(&args, sizeof(args), ctx) < 0) {
        return 0;
    }
    if (args.protocol != IPPROTO_TCP) {
        return 0;
    }
    return handle_inet_sock_set_state(ctx, args);
}
#else
struct sock_common__stub {
    __u8 daddr[4];
    __u8 rcv_saddr[4];
    __u32 hash;
    __u16 dport;
    __u16 num;
    __u16 family;
    __u8 state;
    __u8 pad[37];
    __u8 v6_daddr[16];
    __u8 v6_rcv_saddr[16];
};

static inline __attribute__((__always_inline__))
int read_sock(void *sk, struct trace_event_raw_inet_sock_set_state__stub *args)
{
    struct sock_common__stub skc = {};
    if (bpf_probe_read(&skc, sizeof(skc), sk) < 0) {
        return -1;
    }
    args->skaddr = sk;
    args->oldstate = skc.state;
    args->sport = skc.num;
    args->dport = bpf_ntohs(skc.dport);
    args->family = skc.family;
    if (skc.family == AF_INET) {
        args->saddr_v6[10] = 0xff;
        args->saddr_v6[11] = 0xff;
        __builtin_memcpy(&args->saddr_v6[12], skc.rcv_saddr, 4);
        args->daddr_v6[10] = 0xff;
        args->daddr_v6[11] = 0xff;
        __builtin_memcpy(&args->daddr_v6[12], skc.daddr, 4);
    } else {
        __builtin_memcpy(&args->saddr_v6, skc.v6_rcv_saddr, 16);
        __builtin_memcpy(&args->daddr_v6, skc.v6_daddr, 16);
    }
    return 0;
}

SEC("kprobe/tcp_set_state")
int tcp_set_state(struct pt_regs *ctx)
{
    struct trace_event_raw_inet_sock_set_state__stub args = {};
    if (read_sock((void *)PT_REGS_PARM1(ctx), &args) < 0) {
        return 0;
    }
    args.newstate = (int)PT_REGS_PARM2(ctx);
    return handle_inet_sock_set_state(ctx, args);
}

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(void *));
    __uint(max_entries, 10240);
} listen_sock_by_pid_tgid SEC(".maps");

SEC("kprobe/inet_csk_listen_start")
int inet_csk_listen_start(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    void *sk = (void *)PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&listen_sock_by_pid_tgid, &id, &sk, BPF_ANY);
    return 0;
}

SEC("kretprobe/inet_csk_listen_start")
int inet_csk_listen_start_ret(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    void **skp = bpf_map_lookup_elem(&listen_sock_by_pid_tgid, &id);
    if (!skp) {
        return 0;
    }
    void *sk = *skp;
    bpf_map_delete_elem(&listen_sock_by_pid_tgid, &id);
    if (PT_REGS_RC(ctx) != 0) {
        return 0;
    }
    struct trace_event_raw_inet_sock_set_state__stub args = {};
    if (read_sock(sk, &args) < 0) {
        return 0;
    }
    args.oldstate = BPF_TCP_CLOSE;
    args.newstate = BPF_TCP_LISTEN;
    return handle_inet_sock_set_state(ctx, args);
}
#endif

struct trace_event_raw_args_with_fd__stub {
    __u64 unused;
    __u64 unused2;
    __u64 fd;
};

SEC("tracepoint/syscalls/sys_enter_connect")
int sys_enter_connect(void *ctx) {
    struct trace_event_raw_args_with_fd__stub args = {};
    if (bpf_probe_read(&args, sizeof(args), ctx) < 0) {
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&fd_by_pid_tgid, &id, &args.fd, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int sys_exit_connect(struct trace_event_raw_sys_exit__stub* ctx) {
    __u64 id = bpf_get_current_pid_tgid();
    __u64 *fdp = bpf_map_lookup_elem(&fd_by_pid_tgid, &id);
    if (!fdp) {
        return 0;
    }
    struct connection_id cid = {};
    cid.pid = id >> 32;
    cid.fd = *fdp;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn && ctx->ret == 0) { // non-TCP connection
        struct connection conn = {};
        conn.timestamp = bpf_ktime_get_ns();
        bpf_map_update_elem(&active_connections, &cid, &conn, BPF_ANY);
    }

    struct l7_request_key k = {
        .fd = cid.fd,
        .pid = cid.pid,
        .is_tls = 0,
        .stream_id = -1,
    };
    bpf_map_delete_elem(&active_l7_requests, &k);

    k.is_tls = 1;
    bpf_map_delete_elem(&active_l7_requests, &k);

    bpf_map_delete_elem(&fd_by_pid_tgid, &id);
    return 0;
}

static inline __attribute__((__always_inline__))
void delete_pending_l7_requests(struct connection_id cid) {
    struct l7_request_key k = {
        .fd = cid.fd,
        .pid = cid.pid,
        .is_tls = 0,
        .stream_id = -1,
    };
    bpf_map_delete_elem(&active_l7_requests, &k);
    k.is_tls = 1;
    bpf_map_delete_elem(&active_l7_requests, &k);
}

#if __KERNEL_FROM >= 416
static inline __attribute__((__always_inline__))
void close_pending_l7_requests(void *ctx, struct connection_id cid, struct connection *conn);
#endif

SEC("tracepoint/syscalls/sys_enter_close")
int sys_enter_close(void *ctx) {
    struct trace_event_raw_args_with_fd__stub args = {};
    if (bpf_probe_read(&args, sizeof(args), ctx) < 0) {
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    struct connection_id cid = {};
    cid.pid = id >> 32;
    cid.fd = args.fd;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
#if __KERNEL_FROM >= 416
    close_pending_l7_requests(ctx, cid, conn);
#endif
    if (conn) {
        struct tcp_event e = {};
        e.type = EVENT_TYPE_CONNECTION_CLOSE;
        e.pid = cid.pid;
        e.fd = cid.fd;
        e.bytes_sent = conn->bytes_sent;
        e.bytes_received = conn->bytes_received;
        e.timestamp = conn->timestamp;
        e.is_inbound = conn->is_inbound;
        bpf_perf_event_output(ctx, &tcp_connect_events, BPF_F_CURRENT_CPU, &e, sizeof(e));
        bpf_map_delete_elem(&active_connections, &cid);
    }
    delete_pending_l7_requests(cid);
    return 0;
}

static inline __attribute__((__always_inline__))
int handle_accept_exit(long int ret) {
    if (ret < 0) {
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    struct connection_id cid = {};
    cid.pid = id >> 32;
    cid.fd = (__u64)ret;
    struct connection conn = {};
    conn.timestamp = bpf_ktime_get_ns();
    conn.is_inbound = 1;
    bpf_map_update_elem(&active_connections, &cid, &conn, BPF_ANY);
    delete_pending_l7_requests(cid);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept")
int sys_exit_accept(struct trace_event_raw_sys_exit__stub* ctx) {
    return handle_accept_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int sys_exit_accept4(struct trace_event_raw_sys_exit__stub* ctx) {
    return handle_accept_exit(ctx->ret);
}
