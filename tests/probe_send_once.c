/* Test-only: inject ENOBUFS on attempt one, retain real UDP for the rest. */
#include <errno.h>
#include <sys/socket.h>

ssize_t __real_send(int fd, const void *buf, size_t size, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t size, int flags)
{
    static int attempted;
    if (!attempted) {
        attempted = 1;
        errno = ENOBUFS;
        return -1;
    }
    return __real_send(fd, buf, size, flags);
}
