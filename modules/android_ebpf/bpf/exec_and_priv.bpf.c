#include "bpf_minimal.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, u32);
    __type(value, u8);
} protected_pids SEC(".maps");

SEC("kprobe/security_bprm_check")
int handle_bprm_check(struct pt_regs *ctx)
{
    struct linux_binprm *bprm = (struct linux_binprm *)PT_REGS_PARM1(ctx);
    const char *filename = 0;
    u32 uid = (u32)bpf_get_current_uid_gid();
    if (!bprm)
        return 0;
    CORE_READ(&filename, &bprm->filename);
    if (!filename)
        return 0;
    if (uid < ANDROID_APP_UID_THRESHOLD && uid != 2000)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_EXEC_PROC, 0);
    bpf_probe_read_kernel_str(evt->path, sizeof(evt->path), filename);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/commit_creds")
int handle_commit_creds(struct pt_regs *ctx)
{
    struct cred *new_cred = (struct cred *)PT_REGS_PARM1(ctx);
    u32 current_uid = (u32)bpf_get_current_uid_gid();
    kuid_t new_uid = { .val = 1 };
    if (!new_cred || current_uid == 0)
        return 0;
    CORE_READ(&new_uid, &new_cred->uid);
    if (new_uid.val != 0)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_PRIV_ESC, AND_FLAG_ROOT_TRANSITION);
    __builtin_memcpy(evt->detail, "commit_creds_root", 18);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/security_file_mprotect")
int handle_file_mprotect(struct pt_regs *ctx)
{
    struct vm_area_struct *vma = (struct vm_area_struct *)PT_REGS_PARM1(ctx);
    unsigned long prot = (unsigned long)PT_REGS_PARM3(ctx);
    unsigned long vm_flags = 0;
    struct file *vm_file = 0;
    u32 uid = (u32)bpf_get_current_uid_gid();
    if (!vma || uid < ANDROID_APP_UID_THRESHOLD)
        return 0;
    if ((prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC))
        return 0;
    CORE_READ(&vm_flags, &vma->vm_flags);
    CORE_READ(&vm_file, &vma->vm_file);
    if ((vm_flags & VM_EXEC) != 0 || vm_file == 0)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_DANGEROUS_SC, AND_FLAG_NON_JIT_RWX);
    __builtin_memcpy(evt->detail, "mprotect_file_rwx", 18);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/security_ptrace_access_check")
int handle_ptrace(struct pt_regs *ctx)
{
    struct task_struct *child = (struct task_struct *)PT_REGS_PARM1(ctx);
    u32 uid = (u32)bpf_get_current_uid_gid();
    int child_pid = 0;
    if (!child || uid < ANDROID_APP_UID_THRESHOLD)
        return 0;
    CORE_READ(&child_pid, &child->tgid);

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_DANGEROUS_SC, AND_FLAG_PTRACE);
    evt->target_pid = child_pid > 0 ? (u32)child_pid : 0;
    __builtin_memcpy(evt->detail, "ptrace", 7);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/group_send_sig_info")
int handle_signal_tamper(struct pt_regs *ctx)
{
    int sig = (int)PT_REGS_PARM1(ctx);
    struct task_struct *target = (struct task_struct *)PT_REGS_PARM3(ctx);
    int target_tgid = 0;
    u32 key = 0;
    if (sig != SIGKILL && sig != SIGTERM && sig != SIGSTOP)
        return 0;
    if (!target)
        return 0;
    CORE_READ(&target_tgid, &target->tgid);
    if (target_tgid <= 0)
        return 0;
    key = (u32)target_tgid;
    if (!bpf_map_lookup_elem(&protected_pids, &key))
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_SENSOR_TAMPER, AND_FLAG_TAMPER);
    evt->target_pid = key;
    evt->signal = (u8)sig;
    bpf_probe_read_kernel_str(evt->detail, sizeof(evt->detail), target->comm);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}
