#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/aes.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <signal.h>
#include <arpa/inet.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/select.h>
#include <poll.h>
#include <time.h>
#include "frame_auth.h"

#define SUPERVISOR_SCRIPT_PATH "./supervisor/supervisor.py"
#define SUPERVISOR_SENSOR_NAME "network_supervisor"
#define PORT_PREFIX "/dev/vport0p"
#define PORT_MIN 1
#define PORT_MAX 20
#define MAX_EVENT_SIZE FA_MAX_PLAIN_BYTES
#define PIPE_CHUNK_SIZE 4096
#define HEARTBEAT_INTERVAL_SECONDS 5
#define HEARTBEAT_MESSAGE_MAX 160
#define HEARTBEAT_FORMAT "{\"e\":\"hb\",\"s\":\"%s\",\"q\":%u,\"a\":%d}\n"
#define DMI_TYPE11_PATH "/sys/firmware/dmi/tables/DMI"
#define DMI_RAW_MAX_BYTES 65536
#define SMBIOS_TYPE_OEM_STRINGS 11
#define SESSION_KEY_NAME "cerisekey"
#define FRAME_OVERHEAD_MARGIN 128
#define FRAME_BUFFER_SIZE (MAX_EVENT_SIZE + FRAME_OVERHEAD_MARGIN)
#define NANOSECONDS_PER_SECOND 1000000000ULL
#define WRITE_TIMEOUT_MS 5000L
#define SELECT_POLL_USEC 200000

static const uint8_t key[] = {'C', 'E', 'R', 'I', 'S', 'E', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static const uint8_t iv[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static pid_t supervisor_pid = -1;
static fa_keys session_keys;
static int authenticated_mode = 0;
static uint64_t last_frame_counter = 0;
static unsigned char dmi_table_buffer[DMI_RAW_MAX_BYTES + 1];

static int find_available_port(char *out_path, size_t out_size)
{
    for (int i = PORT_MIN; i <= PORT_MAX; i++)
    {
        char path[128];
        snprintf(path, sizeof(path), "%s%d", PORT_PREFIX, i);
        int fd = open(path, O_WRONLY | O_NONBLOCK);
        if (fd >= 0)
        {
            close(fd);
            snprintf(out_path, out_size, "%s", path);
            return 0;
        }
    }
    return -1;
}

static void handle_openssl_errors(void)
{
    fprintf(stderr, "OpenSSL Error:\n");
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static int encrypt_legacy(unsigned char *plaintext, int plaintext_len, const unsigned char *aes_key,
                          const unsigned char *aes_iv, unsigned char *ciphertext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int ciphertext_len;

    if (!(ctx = EVP_CIPHER_CTX_new()))
        handle_openssl_errors();

    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, aes_key, aes_iv))
        handle_openssl_errors();

    if (1 != EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len))
        handle_openssl_errors();
    ciphertext_len = len;

    if (1 != EVP_EncryptFinal_ex(ctx, ciphertext + len, &len))
        handle_openssl_errors();
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return ciphertext_len;
}

static ssize_t write_exact(int fd, const void *buf, size_t count)
{
    size_t bytes_written_total = 0;
    struct timespec start_ts;
    struct timespec now_ts;

    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    while (bytes_written_total < count)
    {
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        long elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000L +
                          (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000L;
        if (elapsed_ms >= WRITE_TIMEOUT_MS)
        {
            return (ssize_t)bytes_written_total;
        }

        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(fd, &wfds);

        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = SELECT_POLL_USEC;

        int ready = select(fd + 1, NULL, &wfds, NULL, &tv);
        if (ready < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (ready == 0)
            continue;

        ssize_t bytes_written_now = write(fd, (const char *)buf + bytes_written_total, count - bytes_written_total);
        if (bytes_written_now < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        if (bytes_written_now == 0)
            continue;
        bytes_written_total += (size_t)bytes_written_now;
    }

    return (ssize_t)bytes_written_total;
}

static FILE *execute_command_and_get_pipe(const char *file, char *const argv[], pid_t *child_pid_out)
{
    int pipefd[2];
    pid_t pid;

    if (pipe(pipefd) == -1)
    {
        perror("pipe");
        return NULL;
    }

    pid = fork();
    if (pid == -1)
    {
        perror("fork in execute_command");
        close(pipefd[0]);
        close(pipefd[1]);
        return NULL;
    }

    if (pid == 0)
    {
        if (setsid() < 0)
        {
            perror("setsid");
            exit(EXIT_FAILURE);
        }

        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);

        int dev_null_fd = open("/dev/null", O_RDONLY);
        if (dev_null_fd != -1)
        {
            dup2(dev_null_fd, STDIN_FILENO);
            close(dev_null_fd);
        }

        close(pipefd[1]);
        execvp(file, argv);
        perror("execvp");
        exit(127);
    }

    close(pipefd[1]);
    *child_pid_out = pid;

    FILE *stream = fdopen(pipefd[0], "r");
    if (stream == NULL)
    {
        perror("fdopen");
        close(pipefd[0]);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return NULL;
    }
    return stream;
}

static uint64_t next_frame_counter(void)
{
    struct timespec now;
    uint64_t counter;

    clock_gettime(CLOCK_MONOTONIC, &now);
    counter = (uint64_t)now.tv_sec * NANOSECONDS_PER_SECOND + (uint64_t)now.tv_nsec;
    if (counter <= last_frame_counter)
        counter = last_frame_counter + 1;
    last_frame_counter = counter;
    return counter;
}

static ssize_t read_dmi_raw(unsigned char *buffer, size_t capacity)
{
    int dmi_fd = open(DMI_TYPE11_PATH, O_RDONLY);
    if (dmi_fd < 0)
        return -1;

    size_t total_bytes = 0;
    while (total_bytes < capacity)
    {
        ssize_t read_bytes = read(dmi_fd, buffer + total_bytes, capacity - total_bytes);
        if (read_bytes < 0)
        {
            close(dmi_fd);
            return -1;
        }
        if (read_bytes == 0)
            break;
        total_bytes += (size_t)read_bytes;
    }
    close(dmi_fd);
    return (ssize_t)total_bytes;
}

static int load_session_keys(void)
{
    char session_key_hex[FA_SESSION_KEY_HEX_LEN + 1];
    const unsigned char *structure = NULL;
    size_t structure_len = 0;
    int status;

    ssize_t raw_len = read_dmi_raw(dmi_table_buffer, sizeof(dmi_table_buffer));
    if (raw_len <= 0 || (size_t)raw_len > DMI_RAW_MAX_BYTES)
    {
        OPENSSL_cleanse(dmi_table_buffer, sizeof(dmi_table_buffer));
        return -1;
    }
    status = fa_find_smbios_structure(dmi_table_buffer, (size_t)raw_len, SMBIOS_TYPE_OEM_STRINGS, &structure, &structure_len);
    if (status == FA_OK)
        status = fa_parse_dmi_type11(structure, structure_len, SESSION_KEY_NAME, session_key_hex, sizeof(session_key_hex));
    if (status == FA_OK)
        status = fa_derive_keys(session_key_hex, &session_keys);
    OPENSSL_cleanse(session_key_hex, sizeof(session_key_hex));
    OPENSSL_cleanse(dmi_table_buffer, sizeof(dmi_table_buffer));
    return status == FA_OK ? 0 : -1;
}

static int send_authenticated_line(int serial_fd, const char *line, size_t line_len)
{
    unsigned char frame[FRAME_BUFFER_SIZE];
    size_t frame_len = 0;

    int status = fa_build_frame(&session_keys, next_frame_counter(), (const unsigned char *)line, line_len,
                                frame, sizeof(frame), &frame_len);
    if (status != FA_OK)
        return -1;

    ssize_t written_bytes = write_exact(serial_fd, frame, frame_len);
    if (written_bytes < 0 || (size_t)written_bytes < frame_len)
        return -1;
    return 0;
}

static int send_encrypted_line(int serial_fd, const char *line, size_t line_len)
{
    if (authenticated_mode)
        return send_authenticated_line(serial_fd, line, line_len);

    unsigned char ciphertext[MAX_EVENT_SIZE + AES_BLOCK_SIZE] = {0};
    unsigned char message_to_send[sizeof(uint16_t) + sizeof(ciphertext)] = {0};
    int ciphertext_len = encrypt_legacy((unsigned char *)line, (int)line_len, key, iv, ciphertext);

    uint16_t payload_len_net = htons((uint16_t)ciphertext_len);
    memcpy(message_to_send, &payload_len_net, sizeof(payload_len_net));
    memcpy(message_to_send + sizeof(payload_len_net), ciphertext, (size_t)ciphertext_len);

    size_t total_to_write = sizeof(payload_len_net) + (size_t)ciphertext_len;
    ssize_t written_bytes = write_exact(serial_fd, message_to_send, total_to_write);
    if (written_bytes < 0 || (size_t)written_bytes < total_to_write)
        return -1;
    return 0;
}

static int child_is_alive(pid_t *child_pid)
{
    if (*child_pid <= 0)
        return 0;
    pid_t result = waitpid(*child_pid, NULL, WNOHANG);
    if (result == 0)
        return 1;
    *child_pid = -1;
    return 0;
}

static int send_heartbeat(int serial_fd, unsigned int sequence, int alive)
{
    char message[HEARTBEAT_MESSAGE_MAX];
    int length = snprintf(message, sizeof(message), HEARTBEAT_FORMAT, SUPERVISOR_SENSOR_NAME, sequence, alive);
    if (length <= 0 || (size_t)length >= sizeof(message))
        return -1;
    return send_encrypted_line(serial_fd, message, (size_t)length);
}

static int forward_event_line(int serial_fd, const char *line, size_t line_len)
{
    if (send_encrypted_line(serial_fd, line, line_len) < 0)
    {
        fprintf(stderr, "[supervisor_monitor] Error writing to serial device\n");
        return -1;
    }
    return 0;
}

static int drain_pipe_chunk(int serial_fd, const char *chunk, ssize_t chunk_len, char *line, size_t *line_len)
{
    for (ssize_t index = 0; index < chunk_len; index++)
    {
        line[(*line_len)++] = chunk[index];
        if (chunk[index] != '\n' && *line_len < MAX_EVENT_SIZE - 1)
            continue;
        line[*line_len] = '\0';
        int status = forward_event_line(serial_fd, line, *line_len);
        *line_len = 0;
        if (status < 0)
            return -1;
    }
    return 0;
}

static int next_poll_timeout_ms(time_t next_heartbeat)
{
    time_t remaining = next_heartbeat - time(NULL);
    if (remaining < 1)
        return 1;
    return (int)(remaining * 1000);
}

static void cleanup_handler(int signum)
{
    (void)signum;
    if (supervisor_pid > 0)
    {
        kill(supervisor_pid, SIGTERM);
        waitpid(supervisor_pid, NULL, 0);
    }
    exit(0);
}

int main(void)
{
    fprintf(stdout, "[supervisor_monitor] Starting...\n");
    fflush(stdout);

    if (geteuid() != 0)
    {
        fprintf(stderr, "Error: This program must run as root\n");
        exit(EXIT_FAILURE);
    }

    authenticated_mode = load_session_keys() == 0;
    printf(authenticated_mode ? "authenticated mode\n" : "legacy mode\n");
    fflush(stdout);

    signal(SIGINT, cleanup_handler);
    signal(SIGTERM, cleanup_handler);

    char serial_device_path[128];
    if (find_available_port(serial_device_path, sizeof(serial_device_path)) < 0)
    {
        fprintf(stderr, "[supervisor_monitor] No available serial port found (%s%d - %s%d)\n",
                PORT_PREFIX, PORT_MIN, PORT_PREFIX, PORT_MAX);
        exit(EXIT_FAILURE);
    }

    fprintf(stdout, "[supervisor_monitor] Opening serial device %s...\n", serial_device_path);
    fflush(stdout);

    int serial_fd = open(serial_device_path, O_WRONLY | O_NONBLOCK);
    if (serial_fd < 0)
    {
        fprintf(stdout, "[supervisor_monitor] Failed to open serial device: %s\n", strerror(errno));
        fflush(stdout);
        perror("Error opening serial device");
        exit(EXIT_FAILURE);
    }

    char *const supervisor_argv[] = {
        "/usr/bin/python3",
        "-u",
        SUPERVISOR_SCRIPT_PATH,
        NULL};

    FILE *command_pipe = execute_command_and_get_pipe(supervisor_argv[0], supervisor_argv, &supervisor_pid);
    if (command_pipe == NULL)
    {
        fprintf(stderr, "Failed to execute supervisor script.\n");
        close(serial_fd);
        exit(EXIT_FAILURE);
    }

    int pipe_fd = fileno(command_pipe);
    char line[MAX_EVENT_SIZE];
    size_t line_len = 0;
    unsigned int heartbeat_sequence = 0;
    time_t next_heartbeat = 0;
    int serial_failed = 0;
    int stream_open = 1;

    fprintf(stdout, "[supervisor_monitor] Supervisor script started (PID %d). Monitoring active.\n", supervisor_pid);
    fflush(stdout);

    while (stream_open && !serial_failed)
    {
        if (time(NULL) >= next_heartbeat)
        {
            int alive = child_is_alive(&supervisor_pid);
            if (send_heartbeat(serial_fd, heartbeat_sequence++, alive) < 0)
                serial_failed = 1;
            next_heartbeat = time(NULL) + HEARTBEAT_INTERVAL_SECONDS;
            if (serial_failed || !alive)
                break;
        }

        struct pollfd pipe_poll = {.fd = pipe_fd, .events = POLLIN, .revents = 0};
        int ready = poll(&pipe_poll, 1, next_poll_timeout_ms(next_heartbeat));
        if (ready < 0)
        {
            if (errno == EINTR)
                continue;
            perror("poll");
            break;
        }
        if (ready == 0)
            continue;

        char chunk[PIPE_CHUNK_SIZE];
        ssize_t chunk_len = read(pipe_fd, chunk, sizeof(chunk));
        if (chunk_len < 0)
        {
            if (errno == EINTR)
                continue;
            perror("read");
            break;
        }
        if (chunk_len == 0)
        {
            stream_open = 0;
            continue;
        }
        if (drain_pipe_chunk(serial_fd, chunk, chunk_len, line, &line_len) < 0)
            serial_failed = 1;
    }

    if (!serial_failed && line_len > 0)
    {
        line[line_len] = '\0';
        forward_event_line(serial_fd, line, line_len);
    }

    child_is_alive(&supervisor_pid);
    if (!serial_failed)
        send_heartbeat(serial_fd, heartbeat_sequence, 0);

    fclose(command_pipe);
    close(serial_fd);

    if (supervisor_pid > 0)
        waitpid(supervisor_pid, NULL, 0);

    return EXIT_SUCCESS;
}
