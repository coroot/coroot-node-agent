#include <uapi/linux/bpf.h>
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define EVENT_TYPE_PROCESS_START	    1
#define EVENT_TYPE_PROCESS_EXIT		    2
#define EVENT_TYPE_CONNECTION_OPEN	    3
#define EVENT_TYPE_CONNECTION_CLOSE	    4
#define EVENT_TYPE_CONNECTION_ERROR	    5
#define EVENT_TYPE_LISTEN_OPEN		    6
#define EVENT_TYPE_LISTEN_CLOSE 	    7
#define EVENT_TYPE_FILE_OPEN		    8
#define EVENT_TYPE_TCP_RETRANSMIT	    9
#define EVENT_TYPE_PYTHON_THREAD_LOCK	11

#define EVENT_REASON_OOM_KILL		1

#define MIN(a,b) (((a)<(b))?(a):(b))

#define bpf_read(src, dst)                            \
({                                                    \
    if (bpf_probe_read(&dst, sizeof(dst), src) < 0) { \
        return 0;                                     \
    }                                                 \
})

#define bpf_printk(fmt, ...)                                   \
({                                                             \
    char ____fmt[] = fmt;                                      \
    bpf_trace_printk(____fmt, sizeof(____fmt), ##__VA_ARGS__); \
})

struct trace_event_raw_sys_exit__stub {
	__u64 unused;
	__u64 unused2;
	long int ret;
};

#if __KERNEL_FROM >= 610
extern void bpf_preempt_disable(void) __weak __ksym;
extern void bpf_preempt_enable(void) __weak __ksym;

// classic uprobes run with preemption enabled, so concurrent tasks on the same CPU can overwrite a per-CPU private BPF stack or scratch map
#define UPROBE_NO_PREEMPT(name)                                                   \
static __always_inline int name##_body(struct pt_regs *ctx);                      \
SEC("uprobe/" #name)                                                              \
int name(struct pt_regs *ctx) {                                                   \
    _Static_assert(!__builtin_constant_p(!!bpf_preempt_disable), "must be weak"); \
    _Static_assert(!__builtin_constant_p(!!bpf_preempt_enable), "must be weak");  \
    if (bpf_preempt_disable) {                                                    \
        bpf_preempt_disable();                                                    \
    }                                                                             \
    asm volatile("" : "+r"(ctx) :: "memory");                                     \
    int ret = name##_body(ctx);                                                   \
    asm volatile("" : "+r"(ret) :: "memory");                                     \
    if (bpf_preempt_enable) {                                                     \
        bpf_preempt_enable();                                                     \
    }                                                                             \
    return ret;                                                                   \
}                                                                                 \
static __always_inline int name##_body(struct pt_regs *ctx)
#else
#define UPROBE_NO_PREEMPT(name)                                                   \
SEC("uprobe/" #name)                                                              \
int name(struct pt_regs *ctx)
#endif

#include "nodejs.c"
#include "python.c"
#include "proc.c"
#include "file.c"
#include "tcp/conntrack.c"
#include "tcp/state.c"
#include "tcp/retransmit.c"
#if __KERNEL_FROM >= 416
#include "l7/l7.c"
#include "l7/gotls.c"
#include "l7/openssl.c"
#include "l7/rustls.c"
#include "l7/java_tls.c"
#if __KERNEL_FROM >= 506
#include "l7/nodejs.c"
#endif
#else
#include "tcp/bytes.c"
#endif

char _license[] SEC("license") = "GPL";
