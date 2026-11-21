#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void *malloc(size_t size);
void  free(void *ptr);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);

[[noreturn]] void exit(int status);
[[noreturn]] void abort(void);

int   atoi(const char *nptr);
long  atol(const char *nptr);

#ifdef __cplusplus
}
#endif
