#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static int run_open(const char *path, int flags)
{
    int fd = open(path, flags, 0600);
    if (fd >= 0) {
        close(fd);
    }
    return 0;
}

static int run_connect4(const char *ip, int port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return 1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(fd);
        return 1;
    }
    (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return 0;
}

static int run_connect6(const char *ip, int port)
{
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        return 1;
    }
    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons((uint16_t)port);
    if (inet_pton(AF_INET6, ip, &addr.sin6_addr) != 1) {
        close(fd);
        return 1;
    }
    (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return 0;
}

static int run_connect_unix(const char *path)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t n = strlen(path);
    if (n >= sizeof(addr.sun_path)) {
        close(fd);
        return 1;
    }
    memcpy(addr.sun_path, path, n + 1);
    (void)connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return 0;
}

static int run_memfd(const char *name)
{
    long fd = syscall(SYS_memfd_create, name, 0);
    if (fd >= 0) {
        close((int)fd);
    }
    return 0;
}

static int run_init_module(void)
{
    char dummy[4] = {0, 0, 0, 0};
    (void)syscall(SYS_init_module, dummy, sizeof(dummy), "");
    return 0;
}

static int run_finit_module(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return 1;
    }
    (void)syscall(SYS_finit_module, fd, "", 0);
    close(fd);
    return 0;
}

static int run_listen4(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 1;
    }
    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        (void)listen(fd, 1);
    }
    close(fd);
    return 0;
}

static int run_mprotect_exec(void)
{
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return 1;
    }
    (void)mprotect(p, 4096, PROT_READ | PROT_EXEC);
    (void)munmap(p, 4096);
    return 0;
}

static int run_mmap_rwx(void)
{
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return 1;
    }
    (void)munmap(p, 4096);
    return 0;
}

static int run_mass_chmod(const char *path, int count)
{
    for (int i = 0; i < count; i++) {
        (void)chmod(path, 0600);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        return 2;
    }
    const char *mode = argv[1];
    if (strcmp(mode, "open") == 0 && argc >= 3) {
        return run_open(argv[2], O_RDONLY);
    }
    if (strcmp(mode, "open_wr") == 0 && argc >= 3) {
        return run_open(argv[2], O_WRONLY | O_CREAT | O_TRUNC);
    }
    if (strcmp(mode, "connect4") == 0 && argc >= 4) {
        return run_connect4(argv[2], atoi(argv[3]));
    }
    if (strcmp(mode, "connect6") == 0 && argc >= 4) {
        return run_connect6(argv[2], atoi(argv[3]));
    }
    if (strcmp(mode, "connect_unix") == 0 && argc >= 3) {
        return run_connect_unix(argv[2]);
    }
    if (strcmp(mode, "memfd") == 0 && argc >= 3) {
        return run_memfd(argv[2]);
    }
    if (strcmp(mode, "init_module") == 0) {
        return run_init_module();
    }
    if (strcmp(mode, "finit_module") == 0 && argc >= 3) {
        return run_finit_module(argv[2]);
    }
    if (strcmp(mode, "listen4") == 0 && argc >= 3) {
        return run_listen4(atoi(argv[2]));
    }
    if (strcmp(mode, "mprotect_exec") == 0) {
        return run_mprotect_exec();
    }
    if (strcmp(mode, "mmap_rwx") == 0) {
        return run_mmap_rwx();
    }
    if (strcmp(mode, "mass_chmod") == 0 && argc >= 4) {
        return run_mass_chmod(argv[2], atoi(argv[3]));
    }
    return 2;
}
