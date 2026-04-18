#include "auth.h"
#include "crypto.h"
#include "stego.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USERS_DB_PATH "data/users.db"
#define ERROR_BUFFER_SIZE 256

static int login_flow(char *username, size_t username_size, char *account_password, size_t password_size) {
    char error[ERROR_BUFFER_SIZE] = {0};

    if (!prompt_line("Username: ", username, username_size)) {
        printf("Input cancelled.\n");
        return 0;
    }

    if (!prompt_password("Account password: ", account_password, password_size)) {
        printf("Input cancelled.\n");
        return 0;
    }

    if (!authenticate_user(USERS_DB_PATH, username, account_password, error, sizeof(error))) {
        printf("Login failed: %s\n", error);
        return 0;
    }

    printf("Login successful.\n");
    return 1;
}

static void register_flow(void) {
    char username[USERNAME_MAX_LEN + 1];
    char password[PASSWORD_MAX_LEN + 1];
    char confirm_password[PASSWORD_MAX_LEN + 1];
    char error[ERROR_BUFFER_SIZE] = {0};

    print_separator();
    printf("Register New User\n");
    print_separator();

    if (!prompt_line("Choose username: ", username, sizeof(username))) {
        printf("Input cancelled.\n");
        return;
    }

    if (!prompt_password("Choose account password: ", password, sizeof(password))) {
        printf("Input cancelled.\n");
        return;
    }

    if (!prompt_password("Confirm account password: ", confirm_password, sizeof(confirm_password))) {
        printf("Input cancelled.\n");
        zero_memory(password, sizeof(password));
        return;
    }

    if (strcmp(password, confirm_password) != 0) {
        printf("Passwords do not match.\n");
        zero_memory(password, sizeof(password));
        zero_memory(confirm_password, sizeof(confirm_password));
        return;
    }

    if (!register_user(USERS_DB_PATH, username, password, error, sizeof(error))) {
        printf("Registration failed: %s\n", error);
    } else {
        printf("User '%s' registered successfully.\n", username);
    }

    zero_memory(password, sizeof(password));
    zero_memory(confirm_password, sizeof(confirm_password));
}

static void encrypt_flow(void) {
    char username[USERNAME_MAX_LEN + 1];
    char account_password[PASSWORD_MAX_LEN + 1];
    char input_path[PATH_MAX_LEN + 1];
    char output_path[PATH_MAX_LEN + 1];
    char message[MESSAGE_MAX_LEN + 1];
    char encryption_password[PASSWORD_MAX_LEN + 1];
    char error[ERROR_BUFFER_SIZE] = {0};
    unsigned char *payload = NULL;
    size_t payload_len = 0;

    print_separator();
    printf("Encryption Flow\n");
    print_separator();

    if (!login_flow(username, sizeof(username), account_password, sizeof(account_password))) {
        zero_memory(account_password, sizeof(account_password));
        return;
    }

    if (!prompt_line("Input BMP image path: ", input_path, sizeof(input_path))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (!prompt_line("Output BMP image path: ", output_path, sizeof(output_path))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (!prompt_line("Secret message: ", message, sizeof(message))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (message[0] == '\0') {
        printf("Secret message cannot be empty.\n");
        goto cleanup;
    }

    if (!prompt_password("Encryption password (used for DES key): ", encryption_password, sizeof(encryption_password))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (!encrypt_message_with_password(
            encryption_password,
            (const unsigned char *)message,
            strlen(message),
            &payload,
            &payload_len,
            error,
            sizeof(error)
        )) {
        printf("Encryption failed: %s\n", error);
        goto cleanup;
    }

    if (!hide_payload_in_bmp(input_path, payload, payload_len, output_path, error, sizeof(error))) {
        printf("Steganography failed: %s\n", error);
        goto cleanup;
    }

    printf("Success. Encrypted message hidden in '%s'.\n", output_path);

cleanup:
    if (payload != NULL) {
        zero_memory(payload, payload_len);
        free(payload);
    }
    zero_memory(account_password, sizeof(account_password));
    zero_memory(encryption_password, sizeof(encryption_password));
}

static void decrypt_flow(void) {
    char username[USERNAME_MAX_LEN + 1];
    char account_password[PASSWORD_MAX_LEN + 1];
    char input_path[PATH_MAX_LEN + 1];
    char encryption_password[PASSWORD_MAX_LEN + 1];
    char error[ERROR_BUFFER_SIZE] = {0};
    unsigned char *payload = NULL;
    size_t payload_len = 0;
    unsigned char *plaintext = NULL;
    size_t plaintext_len = 0;

    print_separator();
    printf("Decryption Flow\n");
    print_separator();

    if (!login_flow(username, sizeof(username), account_password, sizeof(account_password))) {
        zero_memory(account_password, sizeof(account_password));
        return;
    }

    if (!prompt_line("Stego BMP image path: ", input_path, sizeof(input_path))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (!prompt_password("Decryption password: ", encryption_password, sizeof(encryption_password))) {
        printf("Input cancelled.\n");
        goto cleanup;
    }

    if (!extract_payload_from_bmp(input_path, &payload, &payload_len, error, sizeof(error))) {
        printf("Extraction failed: %s\n", error);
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
        printf("Decryption failed: %s\n", error);
        goto cleanup;
    }

    print_separator();
    printf("Recovered Message:\n");
    printf("%s\n", plaintext);
    print_separator();

cleanup:
    if (payload != NULL) {
        zero_memory(payload, payload_len);
        free(payload);
    }
    if (plaintext != NULL) {
        zero_memory(plaintext, plaintext_len + 1);
        free(plaintext);
    }
    zero_memory(account_password, sizeof(account_password));
    zero_memory(encryption_password, sizeof(encryption_password));
}

static int prompt_choice(void) {
    char buffer[16];

    if (!prompt_line("Enter your choice: ", buffer, sizeof(buffer))) {
        return 4;
    }

    return atoi(buffer);
}

int main(void) {
    int running = 1;

    printf("Secure Image Steganography (C Project)\n");
    printf("Supports user login, DES encryption, and BMP steganography.\n");
    printf("Note: use uncompressed 24-bit BMP images.\n");

    while (running) {
        int choice;

        print_separator();
        printf("1. Register\n");
        printf("2. Login + Encrypt message into image\n");
        printf("3. Login + Decrypt message from image\n");
        printf("4. Exit\n");
        print_separator();

        choice = prompt_choice();

        switch (choice) {
            case 1:
                register_flow();
                break;
            case 2:
                encrypt_flow();
                break;
            case 3:
                decrypt_flow();
                break;
            case 4:
                running = 0;
                printf("Exiting application.\n");
                break;
            default:
                printf("Please choose 1, 2, 3, or 4.\n");
                break;
        }
    }

    return 0;
}
