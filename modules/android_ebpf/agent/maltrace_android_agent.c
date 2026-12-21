#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "frame_auth.h"
#include "../bpf/common.h"

enum {
    MAX_UID_ENTRIES = 1024,
    MAX_PACKAGE_NAME_LEN = 128,
    MAX_BPF_OBJECTS = 8,
    MAX_BPF_LINKS = 32,
    OUTPUT_QUEUE_CAPACITY = 1024,
    MAX_LINE_BYTES = 1024,
    HEARTBEAT_DEFAULT_SECONDS = 5,
    RINGBUF_POLL_MS = 200,
    PACKAGES_RELOAD_SECONDS = 15,
    FRAME_OUTPUT_CAPACITY = FA_MAX_PLAIN_BYTES + 128
};

struct uid_pkg_entry {
    u32 uid;
    char package_name[MAX_PACKAGE_NAME_LEN];
};

struct uid_pkg_table {
    pthread_mutex_t lock;
    size_t count;
    struct uid_pkg_entry entries[MAX_UID_ENTRIES];
};

struct output_queue {
    pthread_mutex_t lock;
    size_t head;
    size_t tail;
    size_t size;
    u64 dropped;
    char lines[OUTPUT_QUEUE_CAPACITY][MAX_LINE_BYTES];
};

struct bpf_object;
struct bpf_program;
struct bpf_map;
struct bpf_link;
struct ring_buffer;

typedef int (*ring_buffer_sample_fn)(void *ctx, void *data, size_t size);

struct libbpf_api {
    void *handle;
    struct bpf_object *(*open_file)(const char *path, const void *opts);
    int (*load)(struct bpf_object *obj);
    void (*close)(struct bpf_object *obj);
    struct bpf_program *(*next_program)(const struct bpf_object *obj, struct bpf_program *prog);
    struct bpf_link *(*attach)(struct bpf_program *prog);
    void (*link_destroy)(struct bpf_link *link);
    struct bpf_map *(*find_map_by_name)(const struct bpf_object *obj, const char *name);
    int (*map_fd)(const struct bpf_map *map);
    int (*map_update_elem)(int fd, const void *key, const void *value, uint64_t flags);
    struct ring_buffer *(*ringbuf_new)(int map_fd, ring_buffer_sample_fn cb, void *ctx, const void *opts);
    int (*ringbuf_poll)(struct ring_buffer *rb, int timeout_ms);
    void (*ringbuf_free)(struct ring_buffer *rb);
};

struct agent_context {
    int out_fd;
    int authenticated;
    fa_keys keys;
    uint64_t frame_counter;
    uint32_t heartbeat_seq;
    int heartbeat_interval_sec;
    const char *packages_list_path;
    struct uid_pkg_table uid_table;
    struct output_queue queue;
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload_packages = 0;

static void handle_signal(int sig)
{
    if (sig == SIGHUP) {
        g_reload_packages = 1;
        return;
    }
    g_stop = 1;
}

static void format_utc_clock(char *buf, size_t cap)
{
    time_t now = time(NULL);
    struct tm utc_tm;
    if (gmtime_r(&now, &utc_tm) == NULL) {
        snprintf(buf, cap, "00:00:00Z");
        return;
    }
    snprintf(buf, cap, "%02d:%02d:%02dZ", utc_tm.tm_hour, utc_tm.tm_min, utc_tm.tm_sec);
}

static size_t json_escape_into(const char *src, char *dst, size_t dst_cap)
{
    size_t out = 0;
    if (!src || !dst || dst_cap == 0)
        return 0;
    for (size_t i = 0; src[i] != '\0' && out + 2 < dst_cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            if (out + 3 >= dst_cap)
                break;
            dst[out++] = '\\';
            dst[out++] = (char)ch;
        } else if (ch < 0x20 || ch >= 0x7f) {
            dst[out++] = '_';
        } else {
            dst[out++] = (char)ch;
        }
    }
    dst[out] = '\0';
    return out;
}

static int parse_packages_list_file(const char *path, struct uid_pkg_table *table)
{
    FILE *fp = fopen(path, "r");
    char line[512];
    size_t loaded = 0;
    if (!fp)
        return -1;
    pthread_mutex_lock(&table->lock);
    table->count = 0;
    while (fgets(line, sizeof(line), fp) != NULL && loaded < MAX_UID_ENTRIES) {
        char pkg[MAX_PACKAGE_NAME_LEN];
        unsigned long uid_val = 0;
        if (sscanf(line, "%127s %lu", pkg, &uid_val) == 2) {
            table->entries[loaded].uid = (u32)uid_val;
            snprintf(table->entries[loaded].package_name, MAX_PACKAGE_NAME_LEN, "%s", pkg);
            loaded++;
        }
    }
    table->count = loaded;
    pthread_mutex_unlock(&table->lock);
    fclose(fp);
    return (int)loaded;
}

static void resolve_uid_package(struct uid_pkg_table *table, u32 uid, char *out, size_t cap)
{
    if (uid == 0) {
        snprintf(out, cap, "root");
        return;
    }
    if (uid == 1000) {
        snprintf(out, cap, "android.uid.system");
        return;
    }
    if (uid == 2000) {
        snprintf(out, cap, "com.android.shell");
        return;
    }
    pthread_mutex_lock(&table->lock);
    for (size_t i = 0; i < table->count; i++) {
        if (table->entries[i].uid == uid) {
            snprintf(out, cap, "%s", table->entries[i].package_name);
            pthread_mutex_unlock(&table->lock);
            return;
        }
    }
    pthread_mutex_unlock(&table->lock);
    if (uid >= ANDROID_APP_UID_THRESHOLD) {
        snprintf(out, cap, "u0_a%u", uid - ANDROID_APP_UID_THRESHOLD);
        return;
    }
    snprintf(out, cap, "uid_%u", uid);
}

static int queue_push(struct output_queue *q, const char *line)
{
    int pushed = 0;
    pthread_mutex_lock(&q->lock);
    if (q->size >= OUTPUT_QUEUE_CAPACITY) {
        q->dropped++;
    } else {
        snprintf(q->lines[q->tail], MAX_LINE_BYTES, "%s", line);
        q->tail = (q->tail + 1) % OUTPUT_QUEUE_CAPACITY;
        q->size++;
        pushed = 1;
    }
    pthread_mutex_unlock(&q->lock);
    return pushed;
}

static int queue_pop(struct output_queue *q, char *out, size_t cap, u64 *dropped_out)
{
    int has_item = 0;
    pthread_mutex_lock(&q->lock);
    if (dropped_out) {
        *dropped_out = q->dropped;
        q->dropped = 0;
    }
    if (q->size > 0) {
        snprintf(out, cap, "%s", q->lines[q->head]);
        q->head = (q->head + 1) % OUTPUT_QUEUE_CAPACITY;
        q->size--;
        has_item = 1;
    }
    pthread_mutex_unlock(&q->lock);
    return has_item;
}

static ssize_t write_all_nonblocking(int fd, const unsigned char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return (ssize_t)sent;
}

static int emit_line_to_fd(struct agent_context *ctx, const char *line)
{
    size_t line_len = strlen(line);
    if (!ctx->authenticated) {
        if (write_all_nonblocking(ctx->out_fd, (const unsigned char *)line, line_len) < 0)
            return -1;
        return 0;
    }
    unsigned char frame[FRAME_OUTPUT_CAPACITY];
    size_t frame_len = 0;
    ctx->frame_counter++;
    int status = fa_build_frame(
        &ctx->keys,
        ctx->frame_counter,
        (const unsigned char *)line,
        line_len,
        frame,
        sizeof(frame),
        &frame_len
    );
    if (status != FA_OK)
        return -1;
    if (write_all_nonblocking(ctx->out_fd, frame, frame_len) < 0)
        return -1;
    return 0;
}

static void flush_queue(struct agent_context *ctx)
{
    char line[MAX_LINE_BYTES];
    u64 dropped = 0;
    while (queue_pop(&ctx->queue, line, sizeof(line), &dropped)) {
        if (dropped > 0) {
            char lost_line[160];
            char ts[16];
            format_utc_clock(ts, sizeof(ts));
            snprintf(lost_line, sizeof(lost_line), "%s Lost %llu events\n", ts, (unsigned long long)dropped);
            (void)emit_line_to_fd(ctx, lost_line);
            dropped = 0;
        }
        (void)emit_line_to_fd(ctx, line);
    }
}

static void emit_heartbeat(struct agent_context *ctx, int alive)
{
    char line[192];
    ctx->heartbeat_seq++;
    snprintf(
        line,
        sizeof(line),
        "{\"e\":\"hb\",\"s\":\"android_ebpf\",\"q\":%u,\"a\":%d}\n",
        ctx->heartbeat_seq,
        alive ? 1 : 0
    );
    (void)queue_push(&ctx->queue, line);
    flush_queue(ctx);
}

static const char *event_name_for(u32 type)
{
    switch (type) {
    case EVT_NET_CONN: return "and_net";
    case EVT_NET_LISTEN: return "and_listen";
    case EVT_DNS_PROXY: return "and_dns_proxy";
    case EVT_FILE_OPEN: return "and_file";
    case EVT_MASS_FILE: return "and_mass";
    case EVT_EXEC_PROC: return "and_exec";
    case EVT_PRIV_ESC: return "and_priv";
    case EVT_DANGEROUS_SC: return "and_sc";
    case EVT_BINDER_IPC: return "and_binder";
    case EVT_SENSOR_TAMPER: return "sensor_tamper";
    default: return "and_unknown";
    }
}

static int is_external_ipv4(uint32_t addr_be)
{
    uint32_t ip = ntohl(addr_be);
    uint8_t a = (uint8_t)(ip >> 24);
    uint8_t b = (uint8_t)((ip >> 16) & 0xff);
    if (a == 10 || a == 127 || a == 0)
        return 0;
    if (a == 169 && b == 254)
        return 0;
    if (a == 172 && b >= 16 && b <= 31)
        return 0;
    if (a == 192 && b == 168)
        return 0;
    return 1;
}

static int is_ipv4_mapped_v6(const u8 ip6[16])
{
    static const u8 prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(ip6, prefix, 12) == 0;
}

static void format_android_event_json(struct agent_context *ctx, const struct android_event *evt, char *out, size_t cap)
{
    char ts[16];
    char pkg_raw[MAX_PACKAGE_NAME_LEN];
    char pkg_esc[MAX_PACKAGE_NAME_LEN * 2];
    char comm_esc[ANDROID_COMM_LEN * 2];
    char path_esc[ANDROID_PATH_LEN * 2];
    char detail_esc[ANDROID_DETAIL_LEN * 2];
    char ip_str[INET6_ADDRSTRLEN];
    u32 flags = evt->flags;

    format_utc_clock(ts, sizeof(ts));
    resolve_uid_package(&ctx->uid_table, evt->uid, pkg_raw, sizeof(pkg_raw));
    json_escape_into(pkg_raw, pkg_esc, sizeof(pkg_esc));
    json_escape_into(evt->comm, comm_esc, sizeof(comm_esc));
    json_escape_into(evt->path, path_esc, sizeof(path_esc));
    json_escape_into(evt->detail, detail_esc, sizeof(detail_esc));

    ip_str[0] = '\0';
    if (evt->family == AF_INET) {
        struct in_addr addr4;
        addr4.s_addr = evt->ip_v4;
        (void)inet_ntop(AF_INET, &addr4, ip_str, sizeof(ip_str));
        if (evt->type == EVT_NET_CONN && is_external_ipv4(evt->ip_v4))
            flags |= AND_FLAG_EXTERNAL;
    } else if (evt->family == AF_INET6) {
        if (is_ipv4_mapped_v6(evt->ip_v6)) {
            struct in_addr addr4;
            memcpy(&addr4.s_addr, evt->ip_v6 + 12, 4);
            (void)inet_ntop(AF_INET, &addr4, ip_str, sizeof(ip_str));
            if (evt->type == EVT_NET_CONN && is_external_ipv4(addr4.s_addr))
                flags |= AND_FLAG_EXTERNAL;
        } else {
            (void)inet_ntop(AF_INET6, evt->ip_v6, ip_str, sizeof(ip_str));
            if (evt->type == EVT_NET_CONN && (evt->ip_v6[0] & 0xe0) == 0x20)
                flags |= AND_FLAG_EXTERNAL;
        }
    }

    if (evt->type == EVT_SENSOR_TAMPER) {
        snprintf(
            out,
            cap,
            "{\"e\":\"sensor_tamper\",\"ts\":\"%s\",\"prov\":\"kernel_ebpf\",\"c\":\"%s\",\"p\":%u,\"u\":%u,\"s\":%u,\"tp\":%u,\"t\":\"%s\"}\n",
            ts,
            comm_esc,
            evt->pid,
            evt->uid,
            (unsigned int)evt->signal,
            evt->target_pid,
            detail_esc
        );
        return;
    }

    snprintf(
        out,
        cap,
        "{\"e\":\"%s\",\"ts\":\"%s\",\"prov\":\"kernel_ebpf\",\"attr\":\"direct_uid\","
        "\"u\":%u,\"pkg\":\"%s\",\"p\":%u,\"pp\":%u,\"c\":\"%s\","
        "\"ip\":\"%s\",\"port\":%u,\"proto\":%u,\"f\":%u,\"n\":%u,"
        "\"tp\":%u,\"bc\":%u,\"path\":\"%s\",\"d\":\"%s\"}\n",
        event_name_for(evt->type),
        ts,
        evt->uid,
        pkg_esc,
        evt->pid,
        evt->ppid,
        comm_esc,
        ip_str,
        (unsigned int)evt->port,
        (unsigned int)evt->proto,
        flags,
        evt->count,
        evt->target_pid,
        evt->binder_code,
        path_esc,
        detail_esc
    );
}

static int handle_ringbuf_sample(void *raw_ctx, void *data, size_t size)
{
    struct agent_context *ctx = (struct agent_context *)raw_ctx;
    char line[MAX_LINE_BYTES];
    if (size < sizeof(struct android_event))
        return 0;
    format_android_event_json(ctx, (const struct android_event *)data, line, sizeof(line));
    (void)queue_push(&ctx->queue, line);
    return 0;
}

static int load_libbpf_api(struct libbpf_api *api)
{
    memset(api, 0, sizeof(*api));
    api->handle = dlopen("libbpf.so.1", RTLD_LAZY);
    if (!api->handle)
        api->handle = dlopen("libbpf.so", RTLD_LAZY);
    if (!api->handle)
        return -1;
    api->open_file = dlsym(api->handle, "bpf_object__open_file");
    api->load = dlsym(api->handle, "bpf_object__load");
    api->close = dlsym(api->handle, "bpf_object__close");
    api->next_program = dlsym(api->handle, "bpf_object__next_program");
    api->attach = dlsym(api->handle, "bpf_program__attach");
    api->link_destroy = dlsym(api->handle, "bpf_link__destroy");
    api->find_map_by_name = dlsym(api->handle, "bpf_object__find_map_by_name");
    api->map_fd = dlsym(api->handle, "bpf_map__fd");
    api->map_update_elem = dlsym(api->handle, "bpf_map_update_elem");
    api->ringbuf_new = dlsym(api->handle, "ring_buffer__new");
    api->ringbuf_poll = dlsym(api->handle, "ring_buffer__poll");
    api->ringbuf_free = dlsym(api->handle, "ring_buffer__free");
    if (!api->open_file || !api->load || !api->close || !api->next_program || !api->attach
        || !api->find_map_by_name || !api->map_fd || !api->ringbuf_new || !api->ringbuf_poll || !api->ringbuf_free) {
        dlclose(api->handle);
        api->handle = NULL;
        return -1;
    }
    return 0;
}

static int is_critical_service_cmdline(const char *cmd)
{
    static const char *const targets[] = {
        "system_server",
        "com.android.phone",
        "mediaserver",
        "netd",
        "servicemanager",
        "android.hardware.audio",
        NULL
    };
    for (int i = 0; targets[i] != NULL; i++) {
        if (strstr(cmd, targets[i]) != NULL)
            return 1;
    }
    return 0;
}

static void populate_critical_service_pids(struct libbpf_api *api, int map_fd)
{
    DIR *dir = opendir("/proc");
    struct dirent *ent;
    if (!dir || map_fd < 0 || !api->map_update_elem)
        return;
    while ((ent = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0]))
            continue;
        char path[300];
        char cmd[256];
        snprintf(path, sizeof(path), "/proc/%.255s/cmdline", ent->d_name);
        FILE *fp = fopen(path, "r");
        if (!fp)
            continue;
        size_t n = fread(cmd, 1, sizeof(cmd) - 1, fp);
        fclose(fp);
        if (n == 0)
            continue;
        cmd[n] = '\0';
        if (is_critical_service_cmdline(cmd)) {
            u32 pid = (u32)strtoul(ent->d_name, NULL, 10);
            u8 val = 1;
            (void)api->map_update_elem(map_fd, &pid, &val, 0);
        }
    }
    closedir(dir);
}

static int run_self_test(void)
{
    struct agent_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.uid_table.lock, NULL);
    pthread_mutex_init(&ctx.queue.lock, NULL);
    ctx.uid_table.count = 1;
    ctx.uid_table.entries[0].uid = 10142;
    snprintf(ctx.uid_table.entries[0].package_name, MAX_PACKAGE_NAME_LEN, "com.example.maltrace");

    struct android_event evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = EVT_NET_CONN;
    evt.flags = AND_FLAG_EXTERNAL;
    evt.uid = 10142;
    evt.pid = 4201;
    evt.ppid = 910;
    evt.family = AF_INET;
    evt.port = 443;
    evt.proto = 6;
    (void)inet_pton(AF_INET, "185.220.101.47", &evt.ip_v4);
    snprintf(evt.comm, sizeof(evt.comm), "bad\"name");

    char json_out[MAX_LINE_BYTES];
    format_android_event_json(&ctx, &evt, json_out, sizeof(json_out));
    if (!strstr(json_out, "\"pkg\":\"com.example.maltrace\"")
        || !strstr(json_out, "\"ip\":\"185.220.101.47\"")
        || !strstr(json_out, "bad\\\"name")) {
        fprintf(stderr, "self-test failed: unexpected json: %s\n", json_out);
        return 1;
    }

    struct android_event v6_mapped;
    memset(&v6_mapped, 0, sizeof(v6_mapped));
    v6_mapped.type = EVT_NET_CONN;
    v6_mapped.uid = 10142;
    v6_mapped.family = AF_INET6;
    v6_mapped.port = 4444;
    v6_mapped.proto = 6;
    (void)inet_pton(AF_INET6, "::ffff:198.51.100.47", v6_mapped.ip_v6);
    char mapped_out[MAX_LINE_BYTES];
    format_android_event_json(&ctx, &v6_mapped, mapped_out, sizeof(mapped_out));
    if (!strstr(mapped_out, "\"ip\":\"198.51.100.47\"") || !strstr(mapped_out, "\"f\":1")) {
        fprintf(stderr, "self-test failed: v4-mapped v6 normalization: %s\n", mapped_out);
        return 1;
    }

    const char *test_key = "00112233445566778899aabbccddeeff";
    if (fa_derive_keys(test_key, &ctx.keys) != FA_OK) {
        fprintf(stderr, "self-test failed: fa_derive_keys\n");
        return 1;
    }
    unsigned char frame[FRAME_OUTPUT_CAPACITY];
    size_t frame_len = 0;
    if (fa_build_frame(&ctx.keys, 7, (const unsigned char *)json_out, strlen(json_out), frame, sizeof(frame), &frame_len) != FA_OK) {
        fprintf(stderr, "self-test failed: fa_build_frame\n");
        return 1;
    }
    uint64_t counter_out = 0;
    unsigned char plain_out[MAX_LINE_BYTES];
    size_t plain_len = 0;
    if (fa_open_body(&ctx.keys, frame + FA_PREFIX_BYTES, frame_len - FA_PREFIX_BYTES, &counter_out, plain_out, sizeof(plain_out) - 1, &plain_len) != FA_OK) {
        fprintf(stderr, "self-test failed: fa_open_body\n");
        return 1;
    }
    plain_out[plain_len] = '\0';
    if (counter_out != 7 || strcmp((const char *)plain_out, json_out) != 0) {
        fprintf(stderr, "self-test failed: payload mismatch\n");
        return 1;
    }

    for (size_t i = 0; i < OUTPUT_QUEUE_CAPACITY + 5; i++)
        (void)queue_push(&ctx.queue, "x\n");
    char popped[16];
    u64 dropped = 0;
    (void)queue_pop(&ctx.queue, popped, sizeof(popped), &dropped);
    if (dropped != 5) {
        fprintf(stderr, "self-test failed: expected 5 dropped, got %llu\n", (unsigned long long)dropped);
        return 1;
    }

    printf("maltrace_android_agent self-test passed\n");
    return 0;
}

int main(int argc, char **argv)
{
    const char *bpf_dir = "/data/local/tmp/maltrace_bpf";
    const char *serial_path = NULL;
    const char *key_hex = NULL;
    struct agent_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out_fd = STDOUT_FILENO;
    ctx.heartbeat_interval_sec = HEARTBEAT_DEFAULT_SECONDS;
    ctx.packages_list_path = "/data/system/packages.list";
    pthread_mutex_init(&ctx.uid_table.lock, NULL);
    pthread_mutex_init(&ctx.queue.lock, NULL);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            return run_self_test();
        } else if (strcmp(argv[i], "--bpf-dir") == 0 && i + 1 < argc) {
            bpf_dir = argv[++i];
        } else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc) {
            serial_path = argv[++i];
        } else if (strcmp(argv[i], "--key-hex") == 0 && i + 1 < argc) {
            key_hex = argv[++i];
        } else if (strcmp(argv[i], "--packages-list") == 0 && i + 1 < argc) {
            ctx.packages_list_path = argv[++i];
        } else if (strcmp(argv[i], "--heartbeat-sec") == 0 && i + 1 < argc) {
            int val = atoi(argv[++i]);
            if (val > 0 && val <= 60)
                ctx.heartbeat_interval_sec = val;
        }
    }

    if (!key_hex)
        key_hex = getenv("MALTRACE_ANDROID_SESSION_KEY");
    if (key_hex && key_hex[0] != '\0') {
        if (fa_derive_keys(key_hex, &ctx.keys) != FA_OK) {
            fprintf(stderr, "invalid session key\n");
            return 2;
        }
        ctx.authenticated = 1;
    }

    if (serial_path) {
        ctx.out_fd = open(serial_path, O_WRONLY | O_NOCTTY);
        if (ctx.out_fd < 0) {
            perror("open serial");
            return 3;
        }
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGHUP, handle_signal);

    (void)parse_packages_list_file(ctx.packages_list_path, &ctx.uid_table);

    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    (void)setrlimit(RLIMIT_MEMLOCK, &rlim);

    struct libbpf_api api;
    if (load_libbpf_api(&api) != 0) {
        fprintf(stderr, "libbpf.so.1 not available\n");
        return 4;
    }

    static const char *const obj_names[] = {
        "network_uid.bpf.o",
        "file_and_mass.bpf.o",
        "exec_and_priv.bpf.o",
        "binder_ipc.bpf.o",
        NULL
    };

    struct bpf_object *objects[MAX_BPF_OBJECTS] = {0};
    struct ring_buffer *ringbufs[MAX_BPF_OBJECTS] = {0};
    struct bpf_link *links[MAX_BPF_LINKS] = {0};
    size_t loaded_count = 0;
    size_t link_count = 0;

    for (size_t i = 0; obj_names[i] != NULL && loaded_count < MAX_BPF_OBJECTS; i++) {
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", bpf_dir, obj_names[i]);
        struct bpf_object *obj = api.open_file(path, NULL);
        if (!obj) {
            fprintf(stderr, "failed to open %s\n", path);
            continue;
        }
        if (api.load(obj) != 0) {
            fprintf(stderr, "failed to load %s\n", path);
            api.close(obj);
            continue;
        }
        struct bpf_map *prot_map = api.find_map_by_name(obj, "protected_pids");
        if (prot_map && api.map_update_elem) {
            u32 self_pid = (u32)getpid();
            u8 val = 1;
            (void)api.map_update_elem(api.map_fd(prot_map), &self_pid, &val, 0);
        }
        struct bpf_map *svc_map = api.find_map_by_name(obj, "critical_service_pids");
        if (svc_map)
            populate_critical_service_pids(&api, api.map_fd(svc_map));

        struct bpf_program *prog = NULL;
        while ((prog = api.next_program(obj, prog)) != NULL) {
            struct bpf_link *link = api.attach(prog);
            if (link && link_count < MAX_BPF_LINKS)
                links[link_count++] = link;
        }

        struct bpf_map *ev_map = api.find_map_by_name(obj, "events");
        if (ev_map)
            ringbufs[loaded_count] = api.ringbuf_new(api.map_fd(ev_map), handle_ringbuf_sample, &ctx, NULL);

        objects[loaded_count++] = obj;
    }

    emit_heartbeat(&ctx, 1);
    time_t last_hb = time(NULL);
    time_t last_pkg_reload = last_hb;

    while (!g_stop) {
        for (size_t i = 0; i < loaded_count; i++) {
            if (ringbufs[i])
                (void)api.ringbuf_poll(ringbufs[i], RINGBUF_POLL_MS);
        }
        if (loaded_count == 0)
            usleep(RINGBUF_POLL_MS * 1000);
        flush_queue(&ctx);
        time_t now = time(NULL);
        if (now - last_hb >= ctx.heartbeat_interval_sec) {
            emit_heartbeat(&ctx, 1);
            last_hb = now;
        }
        if (g_reload_packages || now - last_pkg_reload >= PACKAGES_RELOAD_SECONDS) {
            g_reload_packages = 0;
            (void)parse_packages_list_file(ctx.packages_list_path, &ctx.uid_table);
            last_pkg_reload = now;
        }
    }

    emit_heartbeat(&ctx, 0);
    for (size_t i = 0; i < link_count; i++) {
        if (links[i] && api.link_destroy)
            api.link_destroy(links[i]);
    }
    for (size_t i = 0; i < loaded_count; i++) {
        if (ringbufs[i])
            api.ringbuf_free(ringbufs[i]);
        if (objects[i])
            api.close(objects[i]);
    }
    if (serial_path && ctx.out_fd >= 0)
        close(ctx.out_fd);
    OPENSSL_cleanse(&ctx.keys, sizeof(ctx.keys));
    return 0;
}
