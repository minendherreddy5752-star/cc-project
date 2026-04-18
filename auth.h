#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>

int register_user(const char *db_path, const char *username, const char *password, char *error, size_t error_size);
int authenticate_user(const char *db_path, const char *username, const char *password, char *error, size_t error_size);

#endif
