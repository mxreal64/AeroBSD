#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int64_t ssize_t;
typedef int32_t pid_t;

#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2

ssize_t write(int fd, const void *buf, size_t count);
ssize_t read(int fd, void *buf, size_t count);
int64_t lseek(int fd, int64_t offset, int whence);
int     close(int fd);
int     fsync(int fd);
int     unlink(const char *pathname);
int     rmdir(const char *pathname);
int     mkdir(const char *pathname, uint32_t mode);
int     dup(int oldfd);
int     dup2(int oldfd, int newfd);
int     pipe(int pipefd[2]);
pid_t   getpid(void);
int     isatty(int fd);
unsigned int usleep(uint32_t usec);

#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

#ifdef __cplusplus
}
#endif
