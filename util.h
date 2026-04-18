#ifndef UTIL_H
#define UTIL_H

#include <stddef.h>

#define USERNAME_MAX_LEN 63
#define PASSWORD_MAX_LEN 127
#define PATH_MAX_LEN 511
#define MESSAGE_MAX_LEN 4095

int ensure_data_directory(void);
int read_binary_file(const char *path, unsigned char **data, size_t *size, char *error, size_t error_size);
int write_binary_file(const char *path, const unsigned char *data, size_t size, char *error, size_t error_size);
int base64_encode(const unsigned char *data, size_t size, char **encoded, size_t *encoded_size, char *error, size_t error_size);
int base64_decode(const char *text, unsigned char **decoded, size_t *decoded_size, char *error, size_t error_size);

void bytes_to_hex(const unsigned char *bytes, size_t length, char *hex_out);
int hex_to_bytes(const char *hex, unsigned char *bytes_out, size_t bytes_len);

void trim_newline(char *text);
int prompt_line(const char *label, char *buffer, size_t size);
int prompt_password(const char *label, char *buffer, size_t size);
void zero_memory(void *data, size_t size);
void print_separator(void);

#endif
