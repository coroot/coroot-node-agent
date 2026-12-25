struct ssl_write_args {
    __u64 ssl;
    char *buf;
    __u64 size;
    __u64 fd;
    __u64 conn_timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct ssl_write_args));
    __uint(max_entries, 10240);
} ssl_write_args SEC(".maps");

static __always_inline void ssl_forget_bios(__u32 pid, __u64 ssl) {
    struct ssl_ptr_key sk = {};
    sk.pid = pid;
    sk.ptr = ssl;
    __u64 *old_wbio = bpf_map_lookup_elem(&ssl_to_wbio, &sk);
    if (old_wbio && *old_wbio) {
        struct ssl_ptr_key bk = {};
        bk.pid = pid;
        bk.ptr = *old_wbio;
        bpf_map_delete_elem(&bio_to_ssl, &bk);
    }
    bpf_map_delete_elem(&ssl_to_wbio, &sk);
    bpf_map_delete_elem(&ssl_to_fd, &sk);
}

struct ssl_read_args {
    char *buf;
    __u64 *ret_ptr;
    __u64 fd;
    __u64 conn_timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(struct ssl_read_args));
    __uint(max_entries, 10240);
} ssl_read_args SEC(".maps");

UPROBE_NO_PREEMPT(openssl_SSL_set_bio) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    __u64 rbio = PT_REGS_PARM2(ctx);
    __u64 wbio = PT_REGS_PARM3(ctx);
    if (!ssl) {
        return 0;
    }
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    ssl_forget_bios(pid, ssl);

    struct ssl_ptr_key sk = {};
    sk.pid = pid;
    sk.ptr = ssl;
    if (rbio != wbio && wbio) {
        bpf_map_update_elem(&ssl_to_wbio, &sk, &wbio, BPF_ANY);
        struct ssl_ptr_key bk = {};
        bk.pid = pid;
        bk.ptr = wbio;
        bpf_map_update_elem(&bio_to_ssl, &bk, &ssl, BPF_ANY);
        __u8 one = 1;
        bpf_map_update_elem(&tls_bio_pids, &pid, &one, BPF_ANY);
    } else {
        __u64 zero = 0;
        bpf_map_update_elem(&ssl_to_wbio, &sk, &zero, BPF_ANY);
    }
    return 0;
}

SEC("uprobe/openssl_SSL_free")
int openssl_SSL_free(struct pt_regs *ctx) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    if (!ssl) {
        return 0;
    }
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    ssl_forget_bios(pid, ssl);
    return 0;
}

UPROBE_NO_PREEMPT(openssl_BIO_write) {
    int len = (int)PT_REGS_PARM3(ctx);
    if (len < TLS_RECORD_HDR_LEN) {
        return 0;
    }
    __u64 bio = PT_REGS_PARM1(ctx);
    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    if (!bio || !buf) {
        return 0;
    }
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 pid = tid >> 32;

    __u64 ssl = 0;
    struct ssl_ptr_key bk = {};
    bk.pid = pid;
    bk.ptr = bio;
    __u64 *ssl_ptr = bpf_map_lookup_elem(&bio_to_ssl, &bk);
    if (ssl_ptr) {
        ssl = *ssl_ptr;
        struct ssl_ptr_key sk = {};
        sk.pid = pid;
        sk.ptr = ssl;
        __u64 *wbio = bpf_map_lookup_elem(&ssl_to_wbio, &sk);
        if (!wbio || *wbio != bio) {
            bpf_map_delete_elem(&bio_to_ssl, &bk);
            return 0;
        }
    } else {
        struct ssl_write_args *w = bpf_map_lookup_elem(&ssl_write_args, &tid);
        if (!w) {
            return 0;
        }
        if (w->fd) {
            struct ssl_ptr_key sk = {};
            sk.pid = pid;
            sk.ptr = w->ssl;
            __u64 *wbio = bpf_map_lookup_elem(&ssl_to_wbio, &sk);
            if (!wbio || *wbio != bio) {
                return 0;
            }
            ssl = w->ssl;
            bpf_map_update_elem(&bio_to_ssl, &bk, &ssl, BPF_ANY);
        } else {
            struct ssl_args *pending = bpf_map_lookup_elem(&ssl_pending, &tid);
            if (!pending || pending->is_read) {
                bpf_map_delete_elem(&ssl_write_args, &tid);
                return 0;
            }
            bpf_map_delete_elem(&ssl_pending, &tid);
            ssl = w->ssl;
            struct ssl_ptr_key sk = {};
            sk.pid = pid;
            sk.ptr = ssl;
            bpf_map_update_elem(&ssl_to_wbio, &sk, &bio, BPF_ANY);
            bpf_map_update_elem(&bio_to_ssl, &bk, &ssl, BPF_ANY);
            __u8 one = 1;
            bpf_map_update_elem(&tls_bio_pids, &pid, &one, BPF_ANY);
            bpf_map_delete_elem(&ssl_write_args, &tid);
        }
    }

    struct ssl_write_args *w = bpf_map_lookup_elem(&ssl_write_args, &tid);
    if (w && w->ssl == ssl && w->fd) {
        __u8 content_type = 0;
        if (bpf_probe_read(&content_type, sizeof(content_type), buf)) {
            return 0;
        }
        if (content_type != 0x17) {
            return 0;
        }
        char *plain_buf = w->buf;
        __u64 plain_size = w->size;
        __u64 fd = w->fd;
        __u64 conn_ts = w->conn_timestamp;
        bpf_map_delete_elem(&ssl_write_args, &tid);

        struct connection_id cid = {};
        cid.pid = pid;
        cid.fd = fd;
        struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
        if (!conn || conn->timestamp != conn_ts) {
            return 0;
        }
        if (conn->is_inbound) {
            return handle_response(ctx, cid, conn, 1, plain_buf, plain_size, plain_size);
        }
        return handle_request(ctx, cid, conn, 1, plain_buf, plain_size, plain_size);
    }

    struct ssl_ptr_key sk = {};
    sk.pid = pid;
    sk.ptr = ssl;
    if (bpf_map_lookup_elem(&ssl_to_fd, &sk)) {
        return 0;
    }
    if (len < TLS_PREFIX_MIN) {
        return 0;
    }
    struct tls_prefix_key key = {};
    if (!make_tls_prefix_key(&key, pid, buf, (__u64)len, (__u64)len)) {
        return 0;
    }
    struct tls_prefix_val val = {};
    val.ssl = ssl;
    val.ts_ns = bpf_ktime_get_ns();
    bpf_map_update_elem(&tls_prefix_to_ssl, &key, &val, BPF_ANY);
    return 0;
}

static __always_inline int openssl_write_enter_common(__u64 ssl, char *buf, __u64 size) {
    if (!buf || size == 0) {
        return 0;
    }
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 pid = tid >> 32;

    if (!bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
        struct ssl_args args = {};
        args.buf = buf;
        args.size = size;
        args.is_read = 0;
        bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);
        return 0;
    }

    struct ssl_ptr_key sk = {};
    sk.pid = pid;
    sk.ptr = ssl;
    struct ssl_conn *sc = bpf_map_lookup_elem(&ssl_to_fd, &sk);
    if (sc) {
        struct ssl_write_args w = {};
        w.ssl = ssl;
        w.buf = buf;
        w.size = size;
        w.fd = sc->fd;
        w.conn_timestamp = sc->timestamp;
        bpf_map_update_elem(&ssl_write_args, &tid, &w, BPF_ANY);
        return 0;
    }

    __u64 *wbio = bpf_map_lookup_elem(&ssl_to_wbio, &sk);
    if (wbio && *wbio) {
        struct ssl_write_args w = {};
        w.ssl = ssl;
        w.buf = buf;
        w.size = size;
        bpf_map_update_elem(&ssl_write_args, &tid, &w, BPF_ANY);
        return 0;
    }

    struct ssl_args args = {};
    args.buf = buf;
    args.size = size;
    args.is_read = 0;
    bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);

    if (!wbio) {
        struct ssl_write_args w = {};
        w.ssl = ssl;
        w.buf = buf;
        w.size = size;
        bpf_map_update_elem(&ssl_write_args, &tid, &w, BPF_ANY);
    }
    return 0;
}

UPROBE_NO_PREEMPT(openssl_SSL_write_enter) {
    int len = (int)PT_REGS_PARM3(ctx);
    if (len <= 0) {
        return 0;
    }
    return openssl_write_enter_common(PT_REGS_PARM1(ctx), (char *)PT_REGS_PARM2(ctx), (__u64)len);
}

UPROBE_NO_PREEMPT(openssl_SSL_write_ex_enter) {
    return openssl_write_enter_common(PT_REGS_PARM1(ctx), (char *)PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx));
}

static __always_inline int openssl_read_enter_common(struct pt_regs *ctx, __u64 *ret_ptr) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    char *buf = (char *)PT_REGS_PARM2(ctx);
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 pid = tid >> 32;

    if (!bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
        struct ssl_args args = {};
        args.buf = buf;
        args.ret_ptr = ret_ptr;
        args.is_read = 1;
        bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);
        return 0;
    }

    bpf_map_delete_elem(&ssl_write_args, &tid);

    struct ssl_ptr_key sk = {};
    sk.pid = pid;
    sk.ptr = ssl;
    struct ssl_conn *sc = bpf_map_lookup_elem(&ssl_to_fd, &sk);
    if (sc) {
        struct ssl_read_args r = {};
        r.buf = buf;
        r.ret_ptr = ret_ptr;
        r.fd = sc->fd;
        r.conn_timestamp = sc->timestamp;
        bpf_map_update_elem(&ssl_read_args, &tid, &r, BPF_ANY);
        return 0;
    }

    __u64 *wbio = bpf_map_lookup_elem(&ssl_to_wbio, &sk);
    if (wbio && *wbio) {
        return 0;
    }

    struct ssl_args args = {};
    args.buf = buf;
    args.ret_ptr = ret_ptr;
    args.is_read = (!wbio) ? 2 : 1;
    bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);
    return 0;
}

UPROBE_NO_PREEMPT(openssl_SSL_read_enter) {
    return openssl_read_enter_common(ctx, 0);
}

UPROBE_NO_PREEMPT(openssl_SSL_read_ex_enter) {
    return openssl_read_enter_common(ctx, (__u64 *)PT_REGS_PARM4(ctx));
}

UPROBE_NO_PREEMPT(openssl_SSL_read_exit) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    char *buf = 0;
    __u64 *ret_ptr = 0;
    __u64 fd = 0;
    __u64 conn_ts = 0;

    struct ssl_read_args *r = bpf_map_lookup_elem(&ssl_read_args, &pid_tgid);
    if (r) {
        buf = r->buf;
        ret_ptr = r->ret_ptr;
        fd = r->fd;
        conn_ts = r->conn_timestamp;
        bpf_map_delete_elem(&ssl_read_args, &pid_tgid);
    } else {
        struct ssl_args *args = bpf_map_lookup_elem(&ssl_pending, &pid_tgid);
        if (!args || !args->is_read) {
            bpf_map_delete_elem(&ssl_pending, &pid_tgid);
            return 0;
        }
        fd = args->fd;
        if (!fd) {
            if (args->is_read == 2) {
                bpf_map_delete_elem(&ssl_pending, &pid_tgid);
                return 0;
            }
            __u64 *last = bpf_map_lookup_elem(&ssl_last_fd, &pid_tgid);
            if (last) {
                fd = *last;
            }
            if (!fd) {
                bpf_map_delete_elem(&ssl_pending, &pid_tgid);
                return 0;
            }
        }
        buf = args->buf;
        ret_ptr = args->ret_ptr;
        bpf_map_delete_elem(&ssl_pending, &pid_tgid);
    }

    int ret = (int)PT_REGS_RC(ctx);
    if (ret <= 0) {
        return 0;
    }
    __u64 size = (__u64)ret;
    if (ret_ptr) {
        if (bpf_probe_read(&size, sizeof(size), (void *)ret_ptr) || (__s64)size <= 0) {
            return 0;
        }
    }

    struct connection_id cid = {};
    cid.pid = pid;
    cid.fd = fd;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        if (conn_ts) {
            return 0;
        }
        struct connection new_conn = {};
        new_conn.timestamp = bpf_ktime_get_ns();
        new_conn.is_inbound = 1;
        bpf_map_update_elem(&active_connections, &cid, &new_conn, BPF_NOEXIST);
        conn = bpf_map_lookup_elem(&active_connections, &cid);
        if (!conn) {
            return 0;
        }
    } else if (conn_ts && conn->timestamp != conn_ts) {
        return 0;
    }

    if (conn->is_inbound) {
        return handle_request(ctx, cid, conn, 1, buf, size, size);
    }
    return handle_response(ctx, cid, conn, 1, buf, size, size);
}
