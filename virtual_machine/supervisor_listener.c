#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/aes.h>
#include <unistd.h>
#include <fcntl.h>
#include <termios.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <sys/select.h>
#include "frame_auth.h"

#define MAX_EVENT_SIZE 16384
#define SESSION_KEY_FILE_ENV "CERISE_SESSION_KEY_FILE"
#define DEFAULT_SESSION_KEY_FILE ".session_key"
#define AUTH_EXTRA_BUFFER_BYTES 128
#define AUTH_FAIL_INTERVAL_SECONDS 1
#define SESSION_KEY_LINE_CAPACITY 128
#define SELECT_TIMEOUT_SECONDS 2

enum { AUTH_FAIL_BAD_MAC = 0, AUTH_FAIL_REPLAY, AUTH_FAIL_REASON_COUNT };

static const char *const auth_fail_reason_names[AUTH_FAIL_REASON_COUNT] = {"bad_mac", "replay"};

typedef struct
{
    time_t last_emit;
    unsigned long pending;
} auth_fail_limiter;

typedef struct
{
    uint64_t last_counter;
    auth_fail_limiter limiters[AUTH_FAIL_REASON_COUNT];
} auth_port_state;

static const uint8_t key[] = {'C', 'E', 'R', 'I', 'S', 'E', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static const uint8_t iv[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

static fa_keys session_keys;
static int authenticated_mode = 0;

static void handle_openssl_errors(void)
{
    unsigned long err_code;
    while ((err_code = ERR_get_error()) != 0)
    {
        const char *err_str = ERR_reason_error_string(err_code);
        fprintf(stderr, "OpenSSL Error: %s\n", err_str ? err_str : "Unknown");
    }
}

static int decrypt_legacy(unsigned char *ciphertext, int ciphertext_len, const unsigned char *aes_key,
                          const unsigned char *aes_iv, unsigned char *plaintext)
{
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;

    if (!(ctx = EVP_CIPHER_CTX_new()))
    {
        handle_openssl_errors();
        return -1;
    }
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, aes_key, aes_iv))
    {
        handle_openssl_errors();
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    if (1 != EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len))
    {
        handle_openssl_errors();
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len = len;
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext + len, &len))
    {
        handle_openssl_errors();
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
}

static int load_session_keys(void)
{
    const char *path = getenv(SESSION_KEY_FILE_ENV);
    char line[SESSION_KEY_LINE_CAPACITY];
    FILE *key_file;

    if (path == NULL)
        path = DEFAULT_SESSION_KEY_FILE;
    key_file = fopen(path, "r");
    if (key_file == NULL)
        return 0;
    if (fgets(line, sizeof(line), key_file) == NULL)
    {
        fclose(key_file);
        return 0;
    }
    fclose(key_file);
    line[strcspn(line, "\r\n")] = '\0';
    int derived = fa_derive_keys(line, &session_keys) == FA_OK;
    OPENSSL_cleanse(line, sizeof(line));
    return derived;
}

static void trim_trailing_space(char *text, size_t length)
{
    while (length > 0 && isspace((unsigned char)text[length - 1]))
    {
        text[length - 1] = '\0';
        length--;
    }
}

static void record_auth_failure(auth_port_state *state, int reason)
{
    auth_fail_limiter *limiter = &state->limiters[reason];
    time_t now = time(NULL);

    limiter->pending++;
    if (limiter->last_emit != 0 && now - limiter->last_emit < AUTH_FAIL_INTERVAL_SECONDS)
        return;
    printf("{\"e\":\"auth_fail\",\"why\":\"%s\",\"n\":%lu}\n", auth_fail_reason_names[reason], limiter->pending);
    fflush(stdout);
    limiter->pending = 0;
    limiter->last_emit = now;
}

static void process_authenticated_frame(auth_port_state *state, const unsigned char *body, size_t body_len,
                                        unsigned char *plain, size_t plain_capacity)
{
    uint64_t counter = 0;
    size_t plain_len = 0;
    int status = fa_open_body(&session_keys, body, body_len, &counter, plain, plain_capacity - 1, &plain_len);

    if (status != FA_OK)
    {
        record_auth_failure(state, AUTH_FAIL_BAD_MAC);
        return;
    }
    if (counter <= state->last_counter)
    {
        record_auth_failure(state, AUTH_FAIL_REPLAY);
        return;
    }
    state->last_counter = counter;
    plain[plain_len] = '\0';
    trim_trailing_space((char *)plain, plain_len);
    printf("%s\n", (char *)plain);
    fflush(stdout);
}

int main(int argc, char *argv[])
{
    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <serial_device_path>\n", argv[0]);
        fprintf(stderr, "Example: %s /dev/pts/10\n", argv[0]);
        return EXIT_FAILURE;
    }

    authenticated_mode = load_session_keys();
    printf(authenticated_mode ? "authenticated mode\n" : "legacy mode\n");
    fflush(stdout);

    const char *serial_device_path = argv[1];
    int serial_fd = -1;
    struct termios old_tty, tty;

    unsigned char read_buffer[(MAX_EVENT_SIZE + AUTH_EXTRA_BUFFER_BYTES) * 2];
    unsigned char decrypted_buffer[MAX_EVENT_SIZE + AES_BLOCK_SIZE];
    const size_t max_body_len = authenticated_mode ? (FA_MAX_PLAIN_BYTES + AUTH_EXTRA_BUFFER_BYTES) : (MAX_EVENT_SIZE + AES_BLOCK_SIZE);
    size_t buffered = 0;
    auth_port_state auth_state;
    memset(&auth_state, 0, sizeof(auth_state));

    printf("Waiting for encrypted JSON supervisor data on %s...\n", serial_device_path);
    fflush(stdout);

    serial_fd = open(serial_device_path, O_RDONLY | O_NONBLOCK);
    if (serial_fd < 0)
    {
        perror("Error opening serial device");
        return EXIT_FAILURE;
    }

    if (tcgetattr(serial_fd, &tty) != 0)
    {
        perror("Error in tcgetattr");
        close(serial_fd);
        return EXIT_FAILURE;
    }
    old_tty = tty;
    cfmakeraw(&tty);
    tty.c_cflag |= (CREAD | CLOCAL);
    if (tcsetattr(serial_fd, TCSANOW, &tty) != 0)
    {
        perror("Error in tcsetattr");
        close(serial_fd);
        return EXIT_FAILURE;
    }
    tcflush(serial_fd, TCIFLUSH);

    while (1)
    {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(serial_fd, &rfds);

        struct timeval tv;
        tv.tv_sec = SELECT_TIMEOUT_SECONDS;
        tv.tv_usec = 0;

        int sel = select(serial_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0)
        {
            if (errno == EINTR)
                continue;
            perror("select");
            break;
        }
        if (sel == 0)
            continue;

        if (buffered == sizeof(read_buffer))
        {
            memmove(read_buffer, read_buffer + (buffered / 2), buffered - (buffered / 2));
            buffered = buffered - (buffered / 2);
        }

        ssize_t n = read(serial_fd, read_buffer + buffered, sizeof(read_buffer) - buffered);
        if (n < 0)
        {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            perror("read");
            break;
        }
        if (n == 0)
            continue;

        buffered += (size_t)n;

        size_t pos = 0;
        while (buffered - pos >= sizeof(uint16_t))
        {
            uint16_t payload_len_net;
            memcpy(&payload_len_net, read_buffer + pos, sizeof(payload_len_net));
            uint16_t payload_len = ntohs(payload_len_net);

            if (payload_len == 0 || payload_len > max_body_len ||
                (!authenticated_mode && payload_len % AES_BLOCK_SIZE != 0))
            {
                pos += 1;
                continue;
            }

            if (buffered - pos < sizeof(uint16_t) + payload_len)
                break;

            if (authenticated_mode)
            {
                process_authenticated_frame(&auth_state, read_buffer + pos + sizeof(uint16_t), payload_len,
                                            decrypted_buffer, sizeof(decrypted_buffer));
                pos += sizeof(uint16_t) + payload_len;
                continue;
            }

            int decrypted_len = decrypt_legacy(read_buffer + pos + sizeof(uint16_t), payload_len, key, iv, decrypted_buffer);
            if (decrypted_len < 0)
            {
                pos += 1;
                continue;
            }

            decrypted_buffer[decrypted_len] = '\0';
            trim_trailing_space((char *)decrypted_buffer, (size_t)decrypted_len);
            printf("%s\n", (char *)decrypted_buffer);
            fflush(stdout);

            pos += sizeof(uint16_t) + payload_len;
        }

        if (pos > 0)
        {
            memmove(read_buffer, read_buffer + pos, buffered - pos);
            buffered -= pos;
        }
    }

    printf("\nConnection closed.\n");
    tcsetattr(serial_fd, TCSANOW, &old_tty);
    close(serial_fd);
    return EXIT_SUCCESS;
}
