/* Test-only link wrappers. No fault injection code enters the product binary. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int inject(const char *name)
{
    const char *fault = getenv("TEST_CLI_FAILURE");
    return fault != NULL && strcmp(fault, name) == 0;
}

void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
    return inject("malloc") ? NULL : __real_malloc(size);
}

/* Deliver a global header, a record header and two bytes, then fail the read. */
static int input_fd;
static size_t remaining = 24 + 16 + 2;

static ssize_t short_read(void *cookie, char *buffer, size_t size)
{
    if (remaining == 0) {
        errno = EIO;
        return -1;
    }
    const ssize_t n = read(*(int *)cookie, buffer, size < remaining ? size : remaining);
    if (n > 0) {
        remaining -= (size_t)n;
    }
    return n;
}

static int close_input(void *cookie)
{
    return close(*(int *)cookie);
}

FILE *__real_fdopen(int fd, const char *mode);
FILE *__wrap_fdopen(int fd, const char *mode)
{
    if (!inject("read")) {
        return __real_fdopen(fd, mode);
    }
    input_fd = fd;
    const cookie_io_functions_t ops = {.read = short_read, .close = close_input};
    return fopencookie(&input_fd, mode, ops);
}

int __real_fclose(FILE *stream);
int __wrap_fclose(FILE *stream)
{
    const int fail = inject(stream == stdout ? "close_output" : "close_input");
    const int status = __real_fclose(stream);
    if (fail) {
        errno = EIO;
        return EOF;
    }
    return status;
}
