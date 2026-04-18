#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>

#define AUTH_SALT_SIZE 16
#define HASH_SIZE 32
#define DES_KEY_SIZE 8
#define DES_IV_SIZE 8

int random_bytes(unsigned char *buffer, size_t size, char *error, size_t error_size);
int sha256_buffer(const unsigned char *data, size_t data_len, unsigned char out_hash[HASH_SIZE], char *error, size_t error_size);

int encrypt_message_with_password(
    const char *password,
    const unsigned char *plaintext,
    size_t plaintext_len,
    unsigned char **out_payload,
    size_t *out_payload_len,
    char *error,
    size_t error_size
);

int decrypt_message_with_password(
    const char *password,
    const unsigned char *payload,
    size_t payload_len,
    unsigned char **out_plaintext,
    size_t *out_plaintext_len,
    char *error,
    size_t error_size
);

#endif
