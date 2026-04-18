#include "auth.h"
#include "crypto.h"
#include "stego.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    const char *db_path = "data/test_users.db";
    const char *username = "demo_user";
    const char *account_password = "AccountPass123";
    const char *encryption_password = "SecretKey456";
    const unsigned char message[] = "Hello from the smoke test.";
    unsigned char *payload = NULL;
    unsigned char *extracted_payload = NULL;
    unsigned char *decoded_message = NULL;
    size_t payload_len = 0;
    size_t extracted_payload_len = 0;
    size_t decoded_message_len = 0;
    char error[256] = {0};

    ensure_data_directory();
    remove(db_path);
    remove("sample_hidden.bmp");

    if (!register_user(db_path, username, account_password, error, sizeof(error))) {
        printf("register_user failed: %s\n", error);
        return 1;
    }

    error[0] = '\0';
    if (!authenticate_user(db_path, username, account_password, error, sizeof(error))) {
        printf("authenticate_user failed: %s\n", error);
        return 1;
    }

    error[0] = '\0';
    if (!encrypt_message_with_password(
            encryption_password,
            message,
            strlen((const char *)message),
            &payload,
            &payload_len,
            error,
            sizeof(error)
        )) {
        printf("encrypt_message_with_password failed: %s\n", error);
        return 1;
    }

    error[0] = '\0';
    if (!hide_payload_in_bmp("sample.bmp", payload, payload_len, "sample_hidden.bmp", error, sizeof(error))) {
        printf("hide_payload_in_bmp failed: %s\n", error);
        return 1;
    }

    error[0] = '\0';
    if (!extract_payload_from_bmp("sample_hidden.bmp", &extracted_payload, &extracted_payload_len, error, sizeof(error))) {
        printf("extract_payload_from_bmp failed: %s\n", error);
        return 1;
    }

    error[0] = '\0';
    if (!decrypt_message_with_password(
            encryption_password,
            extracted_payload,
            extracted_payload_len,
            &decoded_message,
            &decoded_message_len,
            error,
            sizeof(error)
        )) {
        printf("decrypt_message_with_password failed: %s\n", error);
        return 1;
    }

    if (decoded_message_len != strlen((const char *)message) || memcmp(decoded_message, message, decoded_message_len) != 0) {
        printf("Decoded message does not match the original.\n");
        return 1;
    }

    printf("Smoke test passed.\n");

    free(payload);
    free(extracted_payload);
    free(decoded_message);
    return 0;
}
