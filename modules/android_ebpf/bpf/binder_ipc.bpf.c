#include "bpf_minimal.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key, u32);
    __type(value, u8);
} critical_service_pids SEC(".maps");

SEC("tracepoint/binder/binder_transaction")
int handle_binder_transaction(struct trace_event_raw_binder_transaction *ctx)
{
    u32 uid = (u32)bpf_get_current_uid_gid();
    if (uid < ANDROID_APP_UID_THRESHOLD)
        return 0;
    if (ctx->reply != 0 || ctx->to_proc <= 0)
        return 0;
    u32 to_pid = (u32)ctx->to_proc;
    if (!bpf_map_lookup_elem(&critical_service_pids, &to_pid))
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_BINDER_IPC, 0);
    evt->target_pid = to_pid;
    evt->binder_code = ctx->code;
    bpf_ringbuf_submit(evt, 0);
    return 0;
}
