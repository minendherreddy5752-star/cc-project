#include "crypto.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wincrypt.h>

#ifndef MS_ENH_RSA_AES_PROV_A
#define MS_ENH_RSA_AES_PROV_A "Microsoft Enhanced RSA and AES Cryptographic Provider"
#endif

#ifndef ALG_SID_SHA_256
#define ALG_SID_SHA_256 12
#endif

#ifndef CALG_SHA_256
#define CALG_SHA_256 (ALG_CLASS_HASH | ALG_TYPE_ANY | ALG_SID_SHA_256)
#endif

#define OUTER_MAGIC "STEGDES1"
#define OUTER_MAGIC_LEN 8
#define INNER_MAGIC "MSG1"
#define INNER_MAGIC_LEN 4
#define DWORD_LIMIT 0xFFFFFFFFUL

typedef struct {
    BLOBHEADER header;
    DWORD key_size;
    unsigned char key_data[DES_KEY_SIZE];
} DES_KEY_BLOB;

static void write_u32_le(unsigned char *buffer, uint32_t value) {
    buffer[0] = (unsigned char)(value & 0xFFu);
    buffer[1] = (unsigned char)((value >> 8) & 0xFFu);
    buffer[2] = (unsigned char)((value >> 16) & 0xFFu);
    buffer[3] = (unsigned char)((value >> 24) & 0xFFu);
}

static uint32_t read_u32_le(const unsigned char *buffer) {
    return (uint32_t)buffer[0]
        | ((uint32_t)buffer[1] << 8)
        | ((uint32_t)buffer[2] << 16)
        | ((uint32_t)buffer[3] << 24);
}

static int acquire_provider(HCRYPTPROV *provider, char *error, size_t error_size) {
    if (CryptAcquireContextA(provider, NULL, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return 1;
    }

    if (CryptAcquireContextA(provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return 1;
    }

    snprintf(error, error_size, "Unable to access Windows crypto provider (error %lu).", GetLastError());
    return 0;
}

int random_bytes(unsigned char *buffer, size_t size, char *error, size_t error_size) {
    HCRYPTPROV provider = 0;
    int success = 0;

    if (size > DWORD_LIMIT) {
        snprintf(error, error_size, "Requested random buffer is too large.");
        return 0;
    }

    if (!acquire_provider(&provider, error, error_size)) {
        return 0;
    }

    if (!CryptGenRandom(provider, (DWORD)size, buffer)) {
        snprintf(error, error_size, "Unable to generate random bytes (error %lu).", GetLastError());
        goto cleanup;
    }

    success = 1;

cleanup:
    if (provider != 0) {
        CryptReleaseContext(provider, 0);
    }
    return success;
}

int sha256_buffer(const unsigned char *data, size_t data_len, unsigned char out_hash[HASH_SIZE], char *error, size_t error_size) {
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    DWORD hash_length = HASH_SIZE;
    int success = 0;

    if (data_len > DWORD_LIMIT) {
        snprintf(error, error_size, "Input is too large to hash.");
        return 0;
    }

    if (!acquire_provider(&provider, error, error_size)) {
        return 0;
    }

    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        snprintf(error, error_size, "Unable to create SHA-256 hash (error %lu).", GetLastError());
        goto cleanup;
    }

    if (data_len > 0 && !CryptHashData(hash, (BYTE *)data, (DWORD)data_len, 0)) {
        snprintf(error, error_size, "Unable to hash input data (error %lu).", GetLastError());
        goto cleanup;
    }

    if (!CryptGetHashParam(hash, HP_HASHVAL, out_hash, &hash_length, 0)) {
        snprintf(error, error_size, "Unable to read hash value (error %lu).", GetLastError());
        goto cleanup;
    }

    success = 1;

cleanup:
    if (hash != 0) {
        CryptDestroyHash(hash);
    }
    if (provider != 0) {
        CryptReleaseContext(provider, 0);
    }
    return success;
}

static unsigned char set_odd_parity(unsigned char value) {
    unsigned char parity = 0;
    unsigned char cursor = value;
    int i;

    for (i = 0; i < 8; ++i) {
        parity ^= (cursor & 0x01u);
        cursor >>= 1;
    }

    if (parity == 0) {
        value ^= 0x01u;
    }

    return value;
}

static int derive_des_key(const char *password, unsigned char out_key[DES_KEY_SIZE], char *error, size_t error_size) {
    unsigned char digest[HASH_SIZE];
    size_t password_length;
    size_t i;

    if (password == NULL) {
        snprintf(error, error_size, "Password is required.");
        return 0;
    }

    password_length = strlen(password);
    if (password_length == 0) {
        snprintf(error, error_size, "Password cannot be empty.");
        return 0;
    }

    if (!sha256_buffer((const unsigned char *)password, password_length, digest, error, error_size)) {
        return 0;
    }

    for (i = 0; i < DES_KEY_SIZE; ++i) {
        out_key[i] = set_odd_parity(digest[i]);
    }

    return 1;
}

static int import_des_key(HCRYPTPROV provider, const unsigned char key_bytes[DES_KEY_SIZE], HCRYPTKEY *key, char *error, size_t error_size) {
    DES_KEY_BLOB blob;

    memset(&blob, 0, sizeof(blob));
    blob.header.bType = PLAINTEXTKEYBLOB;
    blob.header.bVersion = CUR_BLOB_VERSION;
    blob.header.reserved = 0;
    blob.header.aiKeyAlg = CALG_DES;
    blob.key_size = DES_KEY_SIZE;
    memcpy(blob.key_data, key_bytes, DES_KEY_SIZE);

    if (!CryptImportKey(provider, (BYTE *)&blob, sizeof(blob), 0, CRYPT_EXPORTABLE, key)) {
        snprintf(error, error_size, "Unable to import DES key (error %lu).", GetLastError());
        return 0;
    }

    return 1;
}

static int configure_des_key(HCRYPTKEY key, const unsigned char iv[DES_IV_SIZE], char *error, size_t error_size) {
    DWORD mode = CRYPT_MODE_CBC;

    if (!CryptSetKeyParam(key, KP_MODE, (BYTE *)&mode, 0)) {
        snprintf(error, error_size, "Unable to set DES mode (error %lu).", GetLastError());
        return 0;
    }

    if (!CryptSetKeyParam(key, KP_IV, (BYTE *)iv, 0)) {
        snprintf(error, error_size, "Unable to set DES IV (error %lu).", GetLastError());
        return 0;
    }

    return 1;
}

static int build_inner_payload(
    const unsigned char *plaintext,
    size_t plaintext_len,
    unsigned char **out_inner,
    size_t *out_inner_len,
    char *error,
    size_t error_size
) {
    unsigned char *buffer;
    unsigned char digest[HASH_SIZE];
    size_t total_size;

    if (plaintext_len > UINT32_MAX) {
        snprintf(error, error_size, "Message is too large.");
        return 0;
    }

    if (!sha256_buffer(plaintext, plaintext_len, digest, error, error_size)) {
        return 0;
    }

    total_size = INNER_MAGIC_LEN + sizeof(uint32_t) + plaintext_len + HASH_SIZE;
    buffer = (unsigned char *)malloc(total_size);
    if (buffer == NULL) {
        snprintf(error, error_size, "Out of memory while preparing the message.");
        return 0;
    }

    memcpy(buffer, INNER_MAGIC, INNER_MAGIC_LEN);
    write_u32_le(buffer + INNER_MAGIC_LEN, (uint32_t)plaintext_len);
    if (plaintext_len > 0) {
        memcpy(buffer + INNER_MAGIC_LEN + sizeof(uint32_t), plaintext, plaintext_len);
    }
    memcpy(buffer + INNER_MAGIC_LEN + sizeof(uint32_t) + plaintext_len, digest, HASH_SIZE);

    *out_inner = buffer;
    *out_inner_len = total_size;
    return 1;
}

int encrypt_message_with_password(
    const char *password,
    const unsigned char *plaintext,
    size_t plaintext_len,
    unsigned char **out_payload,
    size_t *out_payload_len,
    char *error,
    size_t error_size
) {
    HCRYPTPROV provider = 0;
    HCRYPTKEY key = 0;
    unsigned char key_bytes[DES_KEY_SIZE];
    unsigned char iv[DES_IV_SIZE];
    unsigned char *inner = NULL;
    size_t inner_len = 0;
    unsigned char *ciphertext = NULL;
    DWORD ciphertext_len;
    DWORD ciphertext_capacity = 0;
    unsigned char *payload = NULL;
    size_t payload_len;
    int success = 0;

    if (out_payload == NULL || out_payload_len == NULL) {
        snprintf(error, error_size, "Invalid encryption output buffers.");
        return 0;
    }

    *out_payload = NULL;
    *out_payload_len = 0;

    if (!build_inner_payload(plaintext, plaintext_len, &inner, &inner_len, error, error_size)) {
        goto cleanup;
    }

    if (inner_len > DWORD_LIMIT - DES_IV_SIZE) {
        snprintf(error, error_size, "Message is too large to encrypt.");
        goto cleanup;
    }

    if (!random_bytes(iv, sizeof(iv), error, error_size)) {
        goto cleanup;
    }

    if (!derive_des_key(password, key_bytes, error, error_size)) {
        goto cleanup;
    }

    if (!acquire_provider(&provider, error, error_size)) {
        goto cleanup;
    }

    if (!import_des_key(provider, key_bytes, &key, error, error_size)) {
        goto cleanup;
    }

    if (!configure_des_key(key, iv, error, error_size)) {
        goto cleanup;
    }

    ciphertext_capacity = (DWORD)(inner_len + DES_IV_SIZE);
    ciphertext = (unsigned char *)malloc(ciphertext_capacity);
    if (ciphertext == NULL) {
        snprintf(error, error_size, "Out of memory during encryption.");
        goto cleanup;
    }

    memcpy(ciphertext, inner, inner_len);
    ciphertext_len = (DWORD)inner_len;

    if (!CryptEncrypt(key, 0, TRUE, 0, ciphertext, &ciphertext_len, ciphertext_capacity)) {
        snprintf(error, error_size, "DES encryption failed (error %lu).", GetLastError());
        goto cleanup;
    }

    payload_len = OUTER_MAGIC_LEN + sizeof(uint32_t) + DES_IV_SIZE + ciphertext_len;
    payload = (unsigned char *)malloc(payload_len);
    if (payload == NULL) {
        snprintf(error, error_size, "Out of memory while storing encrypted data.");
        goto cleanup;
    }

    memcpy(payload, OUTER_MAGIC, OUTER_MAGIC_LEN);
    write_u32_le(payload + OUTER_MAGIC_LEN, ciphertext_len);
    memcpy(payload + OUTER_MAGIC_LEN + sizeof(uint32_t), iv, DES_IV_SIZE);
    memcpy(payload + OUTER_MAGIC_LEN + sizeof(uint32_t) + DES_IV_SIZE, ciphertext, ciphertext_len);

    *out_payload = payload;
    *out_payload_len = payload_len;
    payload = NULL;
    success = 1;

cleanup:
    if (payload != NULL) {
        free(payload);
    }
    if (ciphertext != NULL) {
        memset(ciphertext, 0, ciphertext_capacity);
        free(ciphertext);
    }
    if (inner != NULL) {
        memset(inner, 0, inner_len);
        free(inner);
    }
    if (key != 0) {
        CryptDestroyKey(key);
    }
    if (provider != 0) {
        CryptReleaseContext(provider, 0);
    }
    memset(key_bytes, 0, sizeof(key_bytes));
    memset(iv, 0, sizeof(iv));
    return success;
}

int decrypt_message_with_password(
    const char *password,
    const unsigned char *payload,
    size_t payload_len,
    unsigned char **out_plaintext,
    size_t *out_plaintext_len,
    char *error,
    size_t error_size
) {
    HCRYPTPROV provider = 0;
    HCRYPTKEY key = 0;
    unsigned char key_bytes[DES_KEY_SIZE];
    unsigned char iv[DES_IV_SIZE];
    uint32_t ciphertext_len_u32;
    const unsigned char *ciphertext_src;
    unsigned char *ciphertext = NULL;
    DWORD ciphertext_len;
    unsigned char *message = NULL;
    uint32_t message_len_u32;
    unsigned char digest[HASH_SIZE];
    int success = 0;

    if (out_plaintext == NULL || out_plaintext_len == NULL) {
        snprintf(error, error_size, "Invalid decryption output buffers.");
        return 0;
    }

    *out_plaintext = NULL;
    *out_plaintext_len = 0;

    if (payload == NULL || payload_len < OUTER_MAGIC_LEN + sizeof(uint32_t) + DES_IV_SIZE) {
        snprintf(error, error_size, "Hidden data is incomplete or missing.");
        return 0;
    }

    if (memcmp(payload, OUTER_MAGIC, OUTER_MAGIC_LEN) != 0) {
        snprintf(error, error_size, "This image does not contain a valid encrypted payload.");
        return 0;
    }

    ciphertext_len_u32 = read_u32_le(payload + OUTER_MAGIC_LEN);
    if ((size_t)ciphertext_len_u32 != payload_len - OUTER_MAGIC_LEN - sizeof(uint32_t) - DES_IV_SIZE) {
        snprintf(error, error_size, "Encrypted payload length is invalid.");
        return 0;
    }

    memcpy(iv, payload + OUTER_MAGIC_LEN + sizeof(uint32_t), DES_IV_SIZE);
    ciphertext_src = payload + OUTER_MAGIC_LEN + sizeof(uint32_t) + DES_IV_SIZE;
    ciphertext_len = ciphertext_len_u32;

    if (!derive_des_key(password, key_bytes, error, error_size)) {
        goto cleanup;
    }

    if (!acquire_provider(&provider, error, error_size)) {
        goto cleanup;
    }

    if (!import_des_key(provider, key_bytes, &key, error, error_size)) {
        goto cleanup;
    }

    if (!configure_des_key(key, iv, error, error_size)) {
        goto cleanup;
    }

    ciphertext = (unsigned char *)malloc(ciphertext_len);
    if (ciphertext == NULL) {
        snprintf(error, error_size, "Out of memory during decryption.");
        goto cleanup;
    }

    memcpy(ciphertext, ciphertext_src, ciphertext_len);

    if (!CryptDecrypt(key, 0, TRUE, 0, ciphertext, &ciphertext_len)) {
        snprintf(error, error_size, "Unable to decrypt the message. Check the password and image (error %lu).", GetLastError());
        goto cleanup;
    }

    if (ciphertext_len < INNER_MAGIC_LEN + sizeof(uint32_t) + HASH_SIZE) {
        snprintf(error, error_size, "Decrypted message is invalid.");
        goto cleanup;
    }

    if (memcmp(ciphertext, INNER_MAGIC, INNER_MAGIC_LEN) != 0) {
        snprintf(error, error_size, "Wrong password or corrupted hidden data.");
        goto cleanup;
    }

    message_len_u32 = read_u32_le(ciphertext + INNER_MAGIC_LEN);
    if ((size_t)message_len_u32 != ciphertext_len - INNER_MAGIC_LEN - sizeof(uint32_t) - HASH_SIZE) {
        snprintf(error, error_size, "Decrypted message length does not match.");
        goto cleanup;
    }

    if (!sha256_buffer(
            ciphertext + INNER_MAGIC_LEN + sizeof(uint32_t),
            message_len_u32,
            digest,
            error,
            error_size
        )) {
        goto cleanup;
    }

    if (memcmp(
            digest,
            ciphertext + INNER_MAGIC_LEN + sizeof(uint32_t) + message_len_u32,
            HASH_SIZE
        ) != 0) {
        snprintf(error, error_size, "Wrong password or hidden data has been tampered with.");
        goto cleanup;
    }

    message = (unsigned char *)malloc((size_t)message_len_u32 + 1);
    if (message == NULL) {
        snprintf(error, error_size, "Out of memory while decoding the message.");
        goto cleanup;
    }

    if (message_len_u32 > 0) {
        memcpy(message, ciphertext + INNER_MAGIC_LEN + sizeof(uint32_t), message_len_u32);
    }
    message[message_len_u32] = '\0';

    *out_plaintext = message;
    *out_plaintext_len = message_len_u32;
    message = NULL;
    success = 1;

cleanup:
    if (message != NULL) {
        free(message);
    }
    if (ciphertext != NULL) {
        memset(ciphertext, 0, ciphertext_len_u32);
        free(ciphertext);
    }
    if (key != 0) {
        CryptDestroyKey(key);
    }
    if (provider != 0) {
        CryptReleaseContext(provider, 0);
    }
    memset(key_bytes, 0, sizeof(key_bytes));
    memset(iv, 0, sizeof(iv));
    memset(digest, 0, sizeof(digest));
    return success;
}
