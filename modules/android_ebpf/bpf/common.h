#ifndef MALTRACE_ANDROID_EBPF_COMMON_H
#define MALTRACE_ANDROID_EBPF_COMMON_H

#ifdef __BPF__
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed int s32;
#else
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
#endif

enum android_event_type {
    EVT_NET_CONN = 1,
    EVT_NET_LISTEN = 2,
    EVT_DNS_PROXY = 3,
    EVT_FILE_OPEN = 4,
    EVT_MASS_FILE = 5,
    EVT_EXEC_PROC = 6,
    EVT_PRIV_ESC = 7,
    EVT_DANGEROUS_SC = 8,
    EVT_BINDER_IPC = 9,
    EVT_SENSOR_TAMPER = 10
};

enum android_event_flags {
    AND_FLAG_EXTERNAL = 1u << 0,
    AND_FLAG_DEX_SO = 1u << 1,
    AND_FLAG_SENSITIVE_PATH = 1u << 2,
    AND_FLAG_WRITE = 1u << 3,
    AND_FLAG_ROOT_TRANSITION = 1u << 4,
    AND_FLAG_NON_JIT_RWX = 1u << 5,
    AND_FLAG_MEMFD = 1u << 6,
    AND_FLAG_PTRACE = 1u << 7,
    AND_FLAG_MODULE_LOAD = 1u << 8,
    AND_FLAG_TAMPER = 1u << 9
};

enum {
    ANDROID_COMM_LEN = 16,
    ANDROID_PATH_LEN = 128,
    ANDROID_DETAIL_LEN = 64,
    ANDROID_APP_UID_THRESHOLD = 10000,
    ANDROID_MASS_FILE_THRESHOLD = 40,
    ANDROID_MASS_WINDOW_NS = 1000000000ULL
};

struct android_event {
    u32 type;
    u32 flags;
    u64 ts_ns;
    u32 uid;
    u32 pid;
    u32 ppid;
    u32 target_pid;
    u32 count;
    u32 binder_code;
    u16 family;
    u16 port;
    u16 src_port;
    u8 proto;
    u8 signal;
    u32 ip_v4;
    u8 ip_v6[16];
    char comm[ANDROID_COMM_LEN];
    char path[ANDROID_PATH_LEN];
    char detail[ANDROID_DETAIL_LEN];
};

struct mass_file_state {
    u64 window_start_ns;
    u32 count;
    u32 emitted_window;
};

#endif
