#include "auth.h"

#include "crypto.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PASSWORD_HASH_ROUNDS 5000

static int is_valid_username(const char *username) {
    size_t i;
    size_t length;

    if (username == NULL) {
        return 0;
    }

    length = strlen(username);
    if (length == 0 || length > USERNAME_MAX_LEN) {
        return 0;
    }

    for (i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)username[i];
        if (!(isalnum(ch) || ch == '_' || ch == '-' || ch == '.')) {
            return 0;
        }
    }

    return 1;
}

static int secure_equals(const unsigned char *left, const unsigned char *right, size_t size) {
    unsigned char diff = 0;
    size_t i;

    for (i = 0; i < size; ++i) {
        diff |= (unsigned char)(left[i] ^ right[i]);
    }

    return diff == 0;
}

static int compute_password_hash(
    const unsigned char salt[AUTH_SALT_SIZE],
    const char *password,
    unsigned char out_hash[HASH_SIZE],
    char *error,
    size_t error_size
) {
    unsigned char *initial_buffer = NULL;
    unsigned char round_buffer[AUTH_SALT_SIZE + HASH_SIZE];
    size_t password_len;
    size_t initial_size;
    int round;
    int success = 0;

    if (password == NULL || password[0] == '\0') {
        snprintf(error, error_size, "Password cannot be empty.");
        return 0;
    }

    password_len = strlen(password);
    initial_size = AUTH_SALT_SIZE + password_len;
    initial_buffer = (unsigned char *)malloc(initial_size);
    if (initial_buffer == NULL) {
        snprintf(error, error_size, "Out of memory while hashing the password.");
        return 0;
    }

    memcpy(initial_buffer, salt, AUTH_SALT_SIZE);
    memcpy(initial_buffer + AUTH_SALT_SIZE, password, password_len);

    if (!sha256_buffer(initial_buffer, initial_size, out_hash, error, error_size)) {
        goto cleanup;
    }

    memcpy(round_buffer, salt, AUTH_SALT_SIZE);
    for (round = 1; round < PASSWORD_HASH_ROUNDS; ++round) {
        memcpy(round_buffer + AUTH_SALT_SIZE, out_hash, HASH_SIZE);
        if (!sha256_buffer(round_buffer, sizeof(round_buffer), out_hash, error, error_size)) {
            goto cleanup;
        }
    }

    success = 1;

cleanup:
    if (initial_buffer != NULL) {
        zero_memory(initial_buffer, initial_size);
        free(initial_buffer);
    }
    zero_memory(round_buffer, sizeof(round_buffer));
    return success;
}

static int user_exists(FILE *file, const char *username) {
    char line[256];

    rewind(file);
    while (fgets(line, sizeof(line), file) != NULL) {
        char *record_username;
        trim_newline(line);

        record_username = strtok(line, ":");
        if (record_username != NULL && strcmp(record_username, username) == 0) {
            return 1;
        }
    }

    return 0;
}

int register_user(const char *db_path, const char *username, const char *password, char *error, size_t error_size) {
    FILE *file;
    unsigned char salt[AUTH_SALT_SIZE];
    unsigned char password_hash[HASH_SIZE];
    char salt_hex[(AUTH_SALT_SIZE * 2) + 1];
    char hash_hex[(HASH_SIZE * 2) + 1];
    int success = 0;

    if (!is_valid_username(username)) {
        snprintf(error, error_size, "Username must be 1-%d characters and use letters, numbers, ., _, or - only.", USERNAME_MAX_LEN);
        return 0;
    }

    if (password == NULL || password[0] == '\0') {
        snprintf(error, error_size, "Password cannot be empty.");
        return 0;
    }

    if (!ensure_data_directory()) {
        snprintf(error, error_size, "Unable to create the data folder.");
        return 0;
    }

    file = fopen(db_path, "a+");
    if (file == NULL) {
        snprintf(error, error_size, "Unable to open user database: %s", db_path);
        return 0;
    }

    if (user_exists(file, username)) {
        snprintf(error, error_size, "That username already exists.");
        goto cleanup;
    }

    if (!random_bytes(salt, sizeof(salt), error, error_size)) {
        goto cleanup;
    }

    if (!compute_password_hash(salt, password, password_hash, error, error_size)) {
        goto cleanup;
    }

    bytes_to_hex(salt, sizeof(salt), salt_hex);
    bytes_to_hex(password_hash, sizeof(password_hash), hash_hex);

    if (fprintf(file, "%s:%s:%s\n", username, salt_hex, hash_hex) < 0) {
        snprintf(error, error_size, "Unable to save the user record.");
        goto cleanup;
    }

    success = 1;

cleanup:
    fclose(file);
    zero_memory(salt, sizeof(salt));
    zero_memory(password_hash, sizeof(password_hash));
    zero_memory(salt_hex, sizeof(salt_hex));
    zero_memory(hash_hex, sizeof(hash_hex));
    return success;
}

int authenticate_user(const char *db_path, const char *username, const char *password, char *error, size_t error_size) {
    FILE *file;
    char line[256];
    int found = 0;
    int authenticated = 0;

    if (!is_valid_username(username)) {
        snprintf(error, error_size, "Enter a valid username.");
        return 0;
    }

    if (password == NULL || password[0] == '\0') {
        snprintf(error, error_size, "Password cannot be empty.");
        return 0;
    }

    file = fopen(db_path, "r");
    if (file == NULL) {
        snprintf(error, error_size, "No users found yet. Register an account first.");
        return 0;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        char *record_username;
        char *salt_hex;
        char *hash_hex;
        unsigned char salt[AUTH_SALT_SIZE];
        unsigned char expected_hash[HASH_SIZE];
        unsigned char computed_hash[HASH_SIZE];

        trim_newline(line);
        record_username = strtok(line, ":");
        salt_hex = strtok(NULL, ":");
        hash_hex = strtok(NULL, ":");

        if (record_username == NULL || salt_hex == NULL || hash_hex == NULL) {
            continue;
        }

        if (strcmp(record_username, username) != 0) {
            continue;
        }

        found = 1;

        if (!hex_to_bytes(salt_hex, salt, sizeof(salt)) || !hex_to_bytes(hash_hex, expected_hash, sizeof(expected_hash))) {
            zero_memory(salt, sizeof(salt));
            zero_memory(expected_hash, sizeof(expected_hash));
            snprintf(error, error_size, "User database is corrupted.");
            break;
        }

        if (!compute_password_hash(salt, password, computed_hash, error, error_size)) {
            zero_memory(salt, sizeof(salt));
            zero_memory(expected_hash, sizeof(expected_hash));
            zero_memory(computed_hash, sizeof(computed_hash));
            break;
        }

        authenticated = secure_equals(expected_hash, computed_hash, sizeof(expected_hash));
        zero_memory(salt, sizeof(salt));
        zero_memory(expected_hash, sizeof(expected_hash));
        zero_memory(computed_hash, sizeof(computed_hash));
        break;
    }

    fclose(file);

    if (!found && error[0] == '\0') {
        snprintf(error, error_size, "User not found.");
    } else if (found && !authenticated && error[0] == '\0') {
        snprintf(error, error_size, "Incorrect account password.");
    }

    return authenticated;
}
