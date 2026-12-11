#include "bpf_minimal.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, u32);
    __type(value, u8);
} dnsproxy_pids SEC(".maps");

static __always_inline int is_dnsproxyd_path(const char *path)
{
    return path[0] == '/' && path[1] == 'd' && path[2] == 'e' && path[3] == 'v'
        && path[4] == '/' && path[5] == 's' && path[6] == 'o' && path[7] == 'c'
        && path[8] == 'k' && path[9] == 'e' && path[10] == 't' && path[11] == '/'
        && path[12] == 'd' && path[13] == 'n' && path[14] == 's';
}

SEC("kprobe/security_socket_connect")
int handle_socket_connect(struct pt_regs *ctx)
{
    struct socket *sock = (struct socket *)PT_REGS_PARM1(ctx);
    struct sockaddr *address = (struct sockaddr *)PT_REGS_PARM2(ctx);
    u16 family = 0;
    if (!address)
        return 0;
    bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);

    if (family == AF_UNIX) {
        struct sockaddr_un un_addr = {};
        u32 pid = (u32)(bpf_get_current_pid_tgid() >> 32);
        u8 marker = 1;
        bpf_probe_read_kernel(&un_addr, sizeof(un_addr), address);
        if (is_dnsproxyd_path(un_addr.sun_path)) {
            bpf_map_update_elem(&dnsproxy_pids, &pid, &marker, BPF_ANY);
            struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
            if (!evt)
                return 0;
            __builtin_memset(evt, 0, sizeof(*evt));
            fill_common_header(evt, EVT_DNS_PROXY, 0);
            evt->family = AF_UNIX;
            bpf_probe_read_kernel_str(evt->path, sizeof(evt->path), un_addr.sun_path);
            bpf_ringbuf_submit(evt, 0);
        }
        return 0;
    }

    if (family != AF_INET && family != AF_INET6)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_NET_CONN, 0);
    evt->family = family;

    if (sock) {
        short stype = 0;
        CORE_READ(&stype, &sock->type);
        evt->proto = stype == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
    }

    if (family == AF_INET) {
        struct sockaddr_in in4 = {};
        bpf_probe_read_kernel(&in4, sizeof(in4), address);
        evt->ip_v4 = in4.sin_addr;
        evt->port = bpf_ntohs(in4.sin_port);
    } else {
        struct sockaddr_in6 in6 = {};
        bpf_probe_read_kernel(&in6, sizeof(in6), address);
        __builtin_memcpy(evt->ip_v6, in6.sin6_addr, 16);
        evt->port = bpf_ntohs(in6.sin6_port);
    }

    if (evt->port == 0) {
        bpf_ringbuf_discard(evt, 0);
        return 0;
    }

    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/security_socket_listen")
int handle_socket_listen(struct pt_regs *ctx)
{
    struct socket *sock = (struct socket *)PT_REGS_PARM1(ctx);
    struct sock *sk = 0;
    u16 family = 0;
    u16 port = 0;
    if (!sock)
        return 0;
    CORE_READ(&sk, &sock->sk);
    if (!sk)
        return 0;
    CORE_READ(&family, &sk->__sk_common.skc_family);
    if (family != AF_INET && family != AF_INET6)
        return 0;
    CORE_READ(&port, &sk->__sk_common.skc_num);
    if (port == 0)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_NET_LISTEN, 0);
    evt->family = family;
    evt->port = port;
    evt->proto = IPPROTO_TCP;
    bpf_ringbuf_submit(evt, 0);
    return 0;
}
