static __always_inline int nodejs_tls_fd(char *stream) {
    // TLSWrap embeds a StreamListener 64 bytes after StreamBase. The parent must point back to it.
    char *parent, *listener, *handle;
    if (!stream || bpf_probe_read_user(&parent, sizeof(parent), stream + 72) || !parent ||
        bpf_probe_read_user(&listener, sizeof(listener), parent + 8) || listener != stream + 64) {
        return -1;
    }

    // TCPWrap stores its uv_tcp_t immediately after the handle pointer.
    int type, fd;
    if (bpf_probe_read_user(&handle, sizeof(handle), parent + 64) || handle != parent + 72 ||
        bpf_probe_read_user(&type, sizeof(type), handle + 16) || type != 12 /* UV_TCP */ ||
        bpf_probe_read_user(&fd, sizeof(fd), handle + 184)) {
        return -1;
    }
    return fd;
}

UPROBE_NO_PREEMPT(nodejs_tls_write) {
    int fd = nodejs_tls_fd((char *)PT_REGS_PARM1(ctx));
    if (fd < 0) {
        return 0;
    }
    return trace_enter_write(ctx, fd, 1, 0, (char *)PT_REGS_PARM3(ctx), 0, PT_REGS_PARM4(ctx));
}

UPROBE_NO_PREEMPT(nodejs_tls_read) {
    long size = PT_REGS_PARM2(ctx);
    char *stream, *buf;
    if (size <= 0 || bpf_probe_read_user(&stream, sizeof(stream), (char *)PT_REGS_PARM1(ctx) + 8)) {
        return 0;
    }
    int fd = nodejs_tls_fd(stream);
    if (fd < 0 || bpf_probe_read_user(&buf, sizeof(buf), (void *)PT_REGS_PARM3(ctx)) || !buf) {
        return 0;
    }
    struct connection_id cid = {};
    cid.pid = bpf_get_current_pid_tgid() >> 32;
    cid.fd = fd;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        return 0;
    }
    if (conn->is_inbound) {
        return handle_request(ctx, cid, conn, 1, buf, size, size);
    }
    return handle_response(ctx, cid, conn, 1, buf, size, size);
}
