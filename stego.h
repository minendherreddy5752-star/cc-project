#ifndef STEGO_H
#define STEGO_H

#include <stddef.h>

int hide_payload_in_bmp(
    const char *input_path,
    const unsigned char *payload,
    size_t payload_len,
    const char *output_path,
    char *error,
    size_t error_size
);

int hide_payload_in_bmp_buffer(
    const unsigned char *input_bmp,
    size_t input_bmp_size,
    const unsigned char *payload,
    size_t payload_len,
    unsigned char **output_bmp,
    size_t *output_bmp_size,
    char *error,
    size_t error_size
);

int extract_payload_from_bmp(
    const char *input_path,
    unsigned char **payload,
    size_t *payload_len,
    char *error,
    size_t error_size
);

int extract_payload_from_bmp_buffer(
    const unsigned char *input_bmp,
    size_t input_bmp_size,
    unsigned char **payload,
    size_t *payload_len,
    char *error,
    size_t error_size
);

#endif
