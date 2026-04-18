#include "auth.h"
#include "crypto.h"
#include "stego.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USERS_DB_PATH "data/users.db"
#define ERROR_BUFFER_SIZE 256

static void print_usage(void) {
    fprintf(stderr, "Usage:\n");
    fprintf(stderr, "  webcli register <username> <password>\n");
    fprintf(stderr, "  webcli login <username> <password>\n");
    fprintf(stderr, "  webcli embed <input-bmp> <output-bmp> <message-file> <encryption-password>\n");
    fprintf(stderr, "  webcli extract <input-bmp> <encryption-password>\n");
}

static int command_register(const char *username, const char *password) {
    char error[ERROR_BUFFER_SIZE] = {0};

    if (!register_user(USERS_DB_PATH, username, password, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }

    printf("registered\n");
    return 0;
}

static int command_login(const char *username, const char *password) {
    char error[ERROR_BUFFER_SIZE] = {0};

    if (!authenticate_user(USERS_DB_PATH, username, password, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }

    printf("authenticated\n");
    return 0;
}

static int command_embed(
    const char *input_path,
    const char *output_path,
    const char *message_path,
    const char *encryption_password
) {
    char error[ERROR_BUFFER_SIZE] = {0};
    unsigned char *message = NULL;
    size_t message_len = 0;
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    int exit_code = 1;

    if (!read_binary_file(message_path, &message, &message_len, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        goto cleanup;
    }

    if (message_len == 0) {
        fprintf(stderr, "Secret message cannot be empty.\n");
        goto cleanup;
    }

    if (!encrypt_message_with_password(
            encryption_password,
            message,
            message_len,
            &payload,
            &payload_len,
            error,
            sizeof(error)
        )) {
        fprintf(stderr, "%s\n", error);
        goto cleanup;
    }

    if (!hide_payload_in_bmp(input_path, payload, payload_len, output_path, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        goto cleanup;
    }

    printf("embedded\n");
    exit_code = 0;

cleanup:
    if (message != NULL) {
        zero_memory(message, message_len);
        free(message);
    }
    if (payload != NULL) {
        zero_memory(payload, payload_len);
        free(payload);
    }
    return exit_code;
}

static int command_extract(const char *input_path, const char *encryption_password) {
    char error[ERROR_BUFFER_SIZE] = {0};
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0;
    int exit_code = 1;

    if (!extract_payload_from_bmp(input_path, &payload, &payload_len, error, sizeof(error))) {
        fprintf(stderr, "%s\n", error);
        goto cleanup;
    }

    if (!decrypt_message_with_password(
            encryption_password,
            payload,
            payload_len,
            &plaintext,
            &plaintext_len,
            error,
            sizeof(error)
        )) {
        fprintf(stderr, "%s\n", error);
        goto cleanup;
    }

    if (plaintext_len > 0) {
        fwrite(plaintext, 1, plaintext_len, stdout);
    }
    exit_code = 0;

cleanup:
    if (payload != NULL) {
        zero_memory(payload, payload_len);
        free(payload);
    }
    if (plaintext != NULL) {
        zero_memory(plaintext, plaintext_len + 1);
        free(plaintext);
    }
    return exit_code;
}

int main(int argc, char *argv[]) {
    if (!ensure_data_directory()) {
        fprintf(stderr, "Unable to create the data folder.\n");
        return 1;
    }

    if (argc < 2) {
        print_usage();
        return 1;
    }

    if (strcmp(argv[1], "register") == 0) {
        if (argc != 4) {
            print_usage();
            return 1;
        }
        return command_register(argv[2], argv[3]);
    }

    if (strcmp(argv[1], "login") == 0) {
        if (argc != 4) {
            print_usage();
            return 1;
        }
        return command_login(argv[2], argv[3]);
    }

    if (strcmp(argv[1], "embed") == 0) {
        if (argc != 6) {
            print_usage();
            return 1;
        }
        return command_embed(argv[2], argv[3], argv[4], argv[5]);
    }

    if (strcmp(argv[1], "extract") == 0) {
        if (argc != 4) {
            print_usage();
            return 1;
        }
        return command_extract(argv[2], argv[3]);
    }

    print_usage();
    return 1;
}
