#include "util.h"

#include <ctype.h>
#include <conio.h>
#include <direct.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char BASE64_ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int ensure_data_directory(void) {
    if (_mkdir("data") == 0 || errno == EEXIST) {
        return 1;
    }

    return 0;
}

int read_binary_file(const char *path, unsigned char **data, size_t *size, char *error, size_t error_size) {
    FILE *file;
    long file_size;
    unsigned char *buffer;
    size_t bytes_read;

    if (path == NULL || data == NULL || size == NULL) {
        snprintf(error, error_size, "Invalid file read request.");
        return 0;
    }

    file = fopen(path, "rb");
    if (file == NULL) {
        snprintf(error, error_size, "Unable to open file: %s", path);
        return 0;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        snprintf(error, error_size, "Unable to seek file: %s", path);
        return 0;
    }

    file_size = ftell(file);
    if (file_size < 0) {
        fclose(file);
        snprintf(error, error_size, "Unable to determine file size: %s", path);
        return 0;
    }

    if (fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        snprintf(error, error_size, "Unable to rewind file: %s", path);
        return 0;
    }

    buffer = (unsigned char *)malloc((size_t)(file_size == 0 ? 1 : file_size));
    if (buffer == NULL) {
        fclose(file);
        snprintf(error, error_size, "Out of memory while reading %s", path);
        return 0;
    }

    bytes_read = fread(buffer, 1, (size_t)file_size, file);
    fclose(file);

    if (bytes_read != (size_t)file_size) {
        free(buffer);
        snprintf(error, error_size, "Failed to read file contents: %s", path);
        return 0;
    }

    *data = buffer;
    *size = (size_t)file_size;
    return 1;
}

int write_binary_file(const char *path, const unsigned char *data, size_t size, char *error, size_t error_size) {
    FILE *file;
    size_t bytes_written;

    if (path == NULL || (data == NULL && size != 0)) {
        snprintf(error, error_size, "Invalid file write request.");
        return 0;
    }

    file = fopen(path, "wb");
    if (file == NULL) {
        snprintf(error, error_size, "Unable to create file: %s", path);
        return 0;
    }

    bytes_written = fwrite(data, 1, size, file);
    fclose(file);

    if (bytes_written != size) {
        snprintf(error, error_size, "Failed to write file contents: %s", path);
        return 0;
    }

    return 1;
}

int base64_encode(const unsigned char *data, size_t size, char **encoded, size_t *encoded_size, char *error, size_t error_size) {
    size_t output_size;
    char *output;
    size_t input_index = 0;
    size_t output_index = 0;

    if (encoded == NULL || encoded_size == NULL) {
        snprintf(error, error_size, "Invalid base64 encode request.");
        return 0;
    }

    output_size = ((size + 2) / 3) * 4;
    output = (char *)malloc(output_size + 1);
    if (output == NULL) {
        snprintf(error, error_size, "Out of memory during base64 encoding.");
        return 0;
    }

    while (input_index < size) {
        size_t chunk_size = size - input_index >= 3 ? 3 : size - input_index;
        unsigned int octet_a = data[input_index++];
        unsigned int octet_b = input_index < size ? data[input_index++] : 0;
        unsigned int octet_c = input_index < size ? data[input_index++] : 0;
        unsigned int triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        output[output_index++] = BASE64_ALPHABET[(triple >> 18) & 0x3F];
        output[output_index++] = BASE64_ALPHABET[(triple >> 12) & 0x3F];
        output[output_index++] = chunk_size > 1 ? BASE64_ALPHABET[(triple >> 6) & 0x3F] : '=';
        output[output_index++] = chunk_size > 2 ? BASE64_ALPHABET[triple & 0x3F] : '=';
    }

    output[output_index] = '\0';
    *encoded = output;
    *encoded_size = output_index;
    return 1;
}

static int base64_value(char c) {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return 26 + (c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 52 + (c - '0');
    }
    if (c == '+') {
        return 62;
    }
    if (c == '/') {
        return 63;
    }
    return -1;
}

int base64_decode(const char *text, unsigned char **decoded, size_t *decoded_size, char *error, size_t error_size) {
    size_t length;
    size_t index;
    unsigned char *output;
    size_t output_capacity;
    size_t output_index = 0;

    if (text == NULL || decoded == NULL || decoded_size == NULL) {
        snprintf(error, error_size, "Invalid base64 decode request.");
        return 0;
    }

    length = strlen(text);
    if (length == 0 || (length % 4) != 0) {
        snprintf(error, error_size, "Invalid base64 input.");
        return 0;
    }

    output_capacity = (length / 4) * 3;
    output = (unsigned char *)malloc(output_capacity == 0 ? 1 : output_capacity);
    if (output == NULL) {
        snprintf(error, error_size, "Out of memory during base64 decoding.");
        return 0;
    }

    for (index = 0; index < length; index += 4) {
        int value_a = base64_value(text[index]);
        int value_b = base64_value(text[index + 1]);
        int value_c = text[index + 2] == '=' ? -2 : base64_value(text[index + 2]);
        int value_d = text[index + 3] == '=' ? -2 : base64_value(text[index + 3]);
        unsigned int triple;

        if (value_a < 0 || value_b < 0 || value_c == -1 || value_d == -1) {
            free(output);
            snprintf(error, error_size, "Invalid base64 characters in request.");
            return 0;
        }

        triple = ((unsigned int)value_a << 18) | ((unsigned int)value_b << 12);
        if (value_c >= 0) {
            triple |= ((unsigned int)value_c << 6);
        }
        if (value_d >= 0) {
            triple |= (unsigned int)value_d;
        }

        output[output_index++] = (unsigned char)((triple >> 16) & 0xFF);
        if (value_c >= 0) {
            output[output_index++] = (unsigned char)((triple >> 8) & 0xFF);
        }
        if (value_d >= 0) {
            output[output_index++] = (unsigned char)(triple & 0xFF);
        }
    }

    *decoded = output;
    *decoded_size = output_index;
    return 1;
}

void bytes_to_hex(const unsigned char *bytes, size_t length, char *hex_out) {
    static const char HEX_DIGITS[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < length; ++i) {
        hex_out[(i * 2)] = HEX_DIGITS[(bytes[i] >> 4) & 0x0F];
        hex_out[(i * 2) + 1] = HEX_DIGITS[bytes[i] & 0x0F];
    }

    hex_out[length * 2] = '\0';
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

int hex_to_bytes(const char *hex, unsigned char *bytes_out, size_t bytes_len) {
    size_t i;

    if (hex == NULL || bytes_out == NULL) {
        return 0;
    }

    if (strlen(hex) != bytes_len * 2) {
        return 0;
    }

    for (i = 0; i < bytes_len; ++i) {
        int high = hex_value(hex[i * 2]);
        int low = hex_value(hex[(i * 2) + 1]);

        if (high < 0 || low < 0) {
            return 0;
        }

        bytes_out[i] = (unsigned char)((high << 4) | low);
    }

    return 1;
}

void trim_newline(char *text) {
    size_t length;

    if (text == NULL) {
        return;
    }

    length = strlen(text);
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r')) {
        text[length - 1] = '\0';
        --length;
    }
}

int prompt_line(const char *label, char *buffer, size_t size) {
    if (label == NULL || buffer == NULL || size == 0) {
        return 0;
    }

    printf("%s", label);
    fflush(stdout);

    if (fgets(buffer, (int)size, stdin) == NULL) {
        return 0;
    }

    trim_newline(buffer);
    return 1;
}

int prompt_password(const char *label, char *buffer, size_t size) {
    size_t index = 0;
    int ch;

    if (label == NULL || buffer == NULL || size == 0) {
        return 0;
    }

    printf("%s", label);
    fflush(stdout);

    while (1) {
        ch = _getch();

        if (ch == '\r' || ch == '\n') {
            break;
        }

        if (ch == 3) {
            buffer[0] = '\0';
            printf("\n");
            return 0;
        }

        if (ch == '\b') {
            if (index > 0) {
                --index;
                printf("\b \b");
                fflush(stdout);
            }
            continue;
        }

        if (ch == 0 || ch == 224) {
            (void)_getch();
            continue;
        }

        if (isprint((unsigned char)ch) && index + 1 < size) {
            buffer[index++] = (char)ch;
            printf("*");
            fflush(stdout);
        }
    }

    buffer[index] = '\0';
    printf("\n");
    return 1;
}

void zero_memory(void *data, size_t size) {
    volatile unsigned char *cursor = (volatile unsigned char *)data;
    size_t i;

    if (data == NULL) {
        return;
    }

    for (i = 0; i < size; ++i) {
        cursor[i] = 0;
    }
}

void print_separator(void) {
    printf("------------------------------------------------------------\n");
}
