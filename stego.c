#include "stego.h"

#include "util.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t read_u16_le(const unsigned char *buffer) {
    return (uint16_t)buffer[0] | ((uint16_t)buffer[1] << 8);
}

static uint32_t read_u32_le(const unsigned char *buffer) {
    return (uint32_t)buffer[0]
        | ((uint32_t)buffer[1] << 8)
        | ((uint32_t)buffer[2] << 16)
        | ((uint32_t)buffer[3] << 24);
}

static void write_u32_le(unsigned char *buffer, uint32_t value) {
    buffer[0] = (unsigned char)(value & 0xFFu);
    buffer[1] = (unsigned char)((value >> 8) & 0xFFu);
    buffer[2] = (unsigned char)((value >> 16) & 0xFFu);
    buffer[3] = (unsigned char)((value >> 24) & 0xFFu);
}

static int validate_bmp(const unsigned char *bmp, size_t bmp_size, size_t *pixel_offset, size_t *pixel_capacity, char *error, size_t error_size) {
    uint32_t offset;
    uint32_t dib_size;
    uint16_t bits_per_pixel;
    uint32_t compression;

    if (bmp == NULL || bmp_size < 54) {
        snprintf(error, error_size, "BMP file is too small.");
        return 0;
    }

    if (bmp[0] != 'B' || bmp[1] != 'M') {
        snprintf(error, error_size, "Only BMP images are supported.");
        return 0;
    }

    offset = read_u32_le(bmp + 10);
    dib_size = read_u32_le(bmp + 14);
    bits_per_pixel = read_u16_le(bmp + 28);
    compression = read_u32_le(bmp + 30);

    if (dib_size < 40) {
        snprintf(error, error_size, "Unsupported BMP header format.");
        return 0;
    }

    if (bits_per_pixel != 24) {
        snprintf(error, error_size, "Use a 24-bit BMP image for this project.");
        return 0;
    }

    if (compression != 0) {
        snprintf(error, error_size, "Compressed BMP files are not supported.");
        return 0;
    }

    if (offset >= bmp_size) {
        snprintf(error, error_size, "BMP pixel data offset is invalid.");
        return 0;
    }

    *pixel_offset = offset;
    *pixel_capacity = bmp_size - offset;
    return 1;
}

static void embed_bytes(unsigned char *bmp, size_t start_offset, const unsigned char *data, size_t data_len) {
    size_t bit_index;

    for (bit_index = 0; bit_index < data_len * 8; ++bit_index) {
        unsigned char bit = (unsigned char)((data[bit_index / 8] >> (bit_index % 8)) & 0x01u);
        bmp[start_offset + bit_index] = (unsigned char)((bmp[start_offset + bit_index] & 0xFEu) | bit);
    }
}

static void extract_bytes(const unsigned char *bmp, size_t start_offset, unsigned char *data, size_t data_len) {
    size_t bit_index;

    memset(data, 0, data_len);
    for (bit_index = 0; bit_index < data_len * 8; ++bit_index) {
        unsigned char bit = (unsigned char)(bmp[start_offset + bit_index] & 0x01u);
        data[bit_index / 8] |= (unsigned char)(bit << (bit_index % 8));
    }
}

int hide_payload_in_bmp(
    const char *input_path,
    const unsigned char *payload,
    size_t payload_len,
    const char *output_path,
    char *error,
    size_t error_size
) {
    unsigned char *bmp = NULL;
    size_t bmp_size = 0;
    unsigned char *output_bmp = NULL;
    size_t output_bmp_size = 0;
    int success = 0;

    if (!read_binary_file(input_path, &bmp, &bmp_size, error, error_size)) {
        return 0;
    }

    if (!hide_payload_in_bmp_buffer(
            bmp,
            bmp_size,
            payload,
            payload_len,
            &output_bmp,
            &output_bmp_size,
            error,
            error_size
        )) {
        goto cleanup;
    }

    if (!write_binary_file(output_path, output_bmp, output_bmp_size, error, error_size)) {
        goto cleanup;
    }

    success = 1;

cleanup:
    if (bmp != NULL) {
        free(bmp);
    }
    if (output_bmp != NULL) {
        free(output_bmp);
    }
    return success;
}

int hide_payload_in_bmp_buffer(
    const unsigned char *input_bmp,
    size_t input_bmp_size,
    const unsigned char *payload,
    size_t payload_len,
    unsigned char **output_bmp,
    size_t *output_bmp_size,
    char *error,
    size_t error_size
) {
    size_t pixel_offset = 0;
    size_t pixel_capacity = 0;
    unsigned char *full_payload = NULL;
    size_t full_payload_len;
    unsigned char *bmp_copy = NULL;

    if (output_bmp == NULL || output_bmp_size == NULL) {
        snprintf(error, error_size, "Invalid BMP output buffers.");
        return 0;
    }

    *output_bmp = NULL;
    *output_bmp_size = 0;

    if (payload == NULL || payload_len == 0) {
        snprintf(error, error_size, "Nothing to hide in the image.");
        return 0;
    }

    if (payload_len > UINT32_MAX) {
        snprintf(error, error_size, "Payload is too large.");
        return 0;
    }

    if (!validate_bmp(input_bmp, input_bmp_size, &pixel_offset, &pixel_capacity, error, error_size)) {
        return 0;
    }

    full_payload_len = sizeof(uint32_t) + payload_len;
    if (full_payload_len * 8 > pixel_capacity) {
        snprintf(
            error,
            error_size,
            "Image is too small. Need %lu bytes of capacity but only %lu are available.",
            (unsigned long)full_payload_len,
            (unsigned long)(pixel_capacity / 8)
        );
        return 0;
    }

    bmp_copy = (unsigned char *)malloc(input_bmp_size);
    if (bmp_copy == NULL) {
        snprintf(error, error_size, "Out of memory while copying the BMP image.");
        return 0;
    }

    full_payload = (unsigned char *)malloc(full_payload_len);
    if (full_payload == NULL) {
        free(bmp_copy);
        snprintf(error, error_size, "Out of memory while preparing hidden data.");
        return 0;
    }

    memcpy(bmp_copy, input_bmp, input_bmp_size);
    write_u32_le(full_payload, (uint32_t)payload_len);
    memcpy(full_payload + sizeof(uint32_t), payload, payload_len);
    embed_bytes(bmp_copy, pixel_offset, full_payload, full_payload_len);

    *output_bmp = bmp_copy;
    *output_bmp_size = input_bmp_size;

    zero_memory(full_payload, full_payload_len);
    free(full_payload);
    return 1;
}

int extract_payload_from_bmp(
    const char *input_path,
    unsigned char **payload,
    size_t *payload_len,
    char *error,
    size_t error_size
) {
    unsigned char *bmp = NULL;
    size_t bmp_size = 0;
    int success = 0;

    if (!read_binary_file(input_path, &bmp, &bmp_size, error, error_size)) {
        return 0;
    }

    success = extract_payload_from_bmp_buffer(
        bmp,
        bmp_size,
        payload,
        payload_len,
        error,
        error_size
    );

cleanup:
    if (bmp != NULL) {
        free(bmp);
    }
    return success;
}

int extract_payload_from_bmp_buffer(
    const unsigned char *input_bmp,
    size_t input_bmp_size,
    unsigned char **payload,
    size_t *payload_len,
    char *error,
    size_t error_size
) {
    size_t pixel_offset = 0;
    size_t pixel_capacity = 0;
    unsigned char length_bytes[sizeof(uint32_t)];
    uint32_t extracted_length_u32;
    unsigned char *extracted_payload = NULL;

    if (payload == NULL || payload_len == NULL) {
        snprintf(error, error_size, "Invalid output buffers for extraction.");
        return 0;
    }

    *payload = NULL;
    *payload_len = 0;

    if (!validate_bmp(input_bmp, input_bmp_size, &pixel_offset, &pixel_capacity, error, error_size)) {
        return 0;
    }

    if (pixel_capacity < sizeof(uint32_t) * 8) {
        snprintf(error, error_size, "Image is too small to contain hidden data.");
        return 0;
    }

    extract_bytes(input_bmp, pixel_offset, length_bytes, sizeof(length_bytes));
    extracted_length_u32 = read_u32_le(length_bytes);

    if (extracted_length_u32 == 0) {
        snprintf(error, error_size, "No hidden payload was found in this image.");
        return 0;
    }

    if (((size_t)extracted_length_u32 + sizeof(uint32_t)) * 8 > pixel_capacity) {
        snprintf(error, error_size, "Hidden payload length is invalid for this image.");
        return 0;
    }

    extracted_payload = (unsigned char *)malloc(extracted_length_u32);
    if (extracted_payload == NULL) {
        snprintf(error, error_size, "Out of memory while extracting hidden data.");
        return 0;
    }

    extract_bytes(
        input_bmp,
        pixel_offset + (sizeof(uint32_t) * 8),
        extracted_payload,
        extracted_length_u32
    );

    *payload = extracted_payload;
    *payload_len = extracted_length_u32;
    return 1;
}
