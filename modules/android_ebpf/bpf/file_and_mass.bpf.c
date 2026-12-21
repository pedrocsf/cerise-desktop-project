#include "bpf_minimal.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u32);
    __type(value, struct mass_file_state);
} mass_ops_by_uid SEC(".maps");

static __always_inline int is_dex_jar_apk_so(const char *name, long read_len)
{
    if (read_len < 5 || read_len > 64)
        return 0;
    u32 len = (u32)(read_len - 1);
    if (len >= 3 && len <= 63) {
        char c0 = name[(len - 3) & 63];
        char c1 = name[(len - 2) & 63];
        char c2 = name[(len - 1) & 63];
        if (c0 == '.' && c1 == 's' && c2 == 'o')
            return 1;
    }
    if (len >= 4 && len <= 63) {
        char dot = name[(len - 4) & 63];
        char a = name[(len - 3) & 63];
        char b = name[(len - 2) & 63];
        char c = name[(len - 1) & 63];
        if (dot != '.')
            return 0;
        if (a == 'd' && b == 'e' && c == 'x')
            return 1;
        if (a == 'j' && b == 'a' && c == 'r')
            return 1;
        if (a == 'a' && b == 'p' && c == 'k')
            return 1;
    }
    return 0;
}

static __always_inline int is_root_binary_name(const char *name)
{
    if (name[0] == 's' && name[1] == 'u' && name[2] == '\0')
        return 1;
    if (name[0] == 'm' && name[1] == 'a' && name[2] == 'g' && name[3] == 'i' && name[4] == 's' && name[5] == 'k')
        return 1;
    return 0;
}

static __always_inline void record_mass_op(u32 uid, const char *op_name)
{
    if (uid < ANDROID_APP_UID_THRESHOLD)
        return;
    u64 now = bpf_ktime_get_ns();
    struct mass_file_state *st = bpf_map_lookup_elem(&mass_ops_by_uid, &uid);
    if (!st) {
        struct mass_file_state fresh = { .window_start_ns = now, .count = 1, .emitted_window = 0 };
        bpf_map_update_elem(&mass_ops_by_uid, &uid, &fresh, BPF_ANY);
        return;
    }
    if (now - st->window_start_ns >= ANDROID_MASS_WINDOW_NS) {
        st->window_start_ns = now;
        st->count = 1;
        st->emitted_window = 0;
        return;
    }
    st->count += 1;
    if (st->count >= ANDROID_MASS_FILE_THRESHOLD && st->emitted_window == 0) {
        st->emitted_window = 1;
        struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
        if (!evt)
            return;
        __builtin_memset(evt, 0, sizeof(*evt));
        fill_common_header(evt, EVT_MASS_FILE, AND_FLAG_WRITE);
        evt->count = st->count;
        __builtin_memcpy(evt->detail, op_name, 8);
        bpf_ringbuf_submit(evt, 0);
    }
}

SEC("kprobe/security_file_open")
int handle_file_open(struct pt_regs *ctx)
{
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    struct dentry *dentry = 0;
    struct dentry *parent = 0;
    const unsigned char *name_ptr = 0;
    const unsigned char *parent_ptr = 0;
    unsigned int f_flags = 0;
    u32 uid = (u32)bpf_get_current_uid_gid();
    char fname[64] = {};
    char pname[32] = {};
    long read_len = 0;

    if (!file)
        return 0;
    CORE_READ(&f_flags, &file->f_flags);
    CORE_READ(&dentry, &file->f_path.dentry);
    if (!dentry)
        return 0;
    CORE_READ(&name_ptr, &dentry->d_name.name);
    if (!name_ptr)
        return 0;
    read_len = bpf_probe_read_kernel_str(fname, sizeof(fname), name_ptr);

    CORE_READ(&parent, &dentry->d_parent);
    if (parent) {
        CORE_READ(&parent_ptr, &parent->d_name.name);
        if (parent_ptr)
            bpf_probe_read_kernel_str(pname, sizeof(pname), parent_ptr);
    }

    int is_write = (f_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) != 0;
    if (is_write && uid >= ANDROID_APP_UID_THRESHOLD)
        record_mass_op(uid, "open_wr");

    u32 flags = 0;
    if (is_dex_jar_apk_so(fname, read_len)) {
        if (uid >= ANDROID_APP_UID_THRESHOLD && !(pname[0] == 'l' && pname[1] == 'i' && pname[2] == 'b'))
            flags |= AND_FLAG_DEX_SO;
    }
    if (is_root_binary_name(fname))
        flags |= AND_FLAG_SENSITIVE_PATH;
    if (is_write)
        flags |= AND_FLAG_WRITE;

    if ((flags & (AND_FLAG_DEX_SO | AND_FLAG_SENSITIVE_PATH)) == 0)
        return 0;

    struct android_event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
    if (!evt)
        return 0;
    __builtin_memset(evt, 0, sizeof(*evt));
    fill_common_header(evt, EVT_FILE_OPEN, flags);
    __builtin_memcpy(evt->path, fname, sizeof(fname));
    __builtin_memcpy(evt->detail, pname, sizeof(pname));
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("kprobe/do_unlinkat")
int handle_unlinkat(struct pt_regs *ctx)
{
    (void)ctx;
    record_mass_op((u32)bpf_get_current_uid_gid(), "unlink");
    return 0;
}

SEC("kprobe/do_renameat2")
int handle_renameat2(struct pt_regs *ctx)
{
    (void)ctx;
    record_mass_op((u32)bpf_get_current_uid_gid(), "rename");
    return 0;
}
