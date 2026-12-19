/*
 * LD_PRELOAD shim used by newapi_source_fallback_test.sh.
 *
 * Simulates an environment where open_tree(2) cannot clone an O_PATH source
 * descriptor via AT_EMPTY_PATH and the /proc/self/fd magic-link fallback is
 * unavailable. A safe new-API bind mount implementation must fail rather
 * than re-resolve the untrusted source path.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef long (*syscall_fn)(long, ...);
static syscall_fn real_syscall;

__attribute__((constructor)) static void resolve_real_syscall(void) {
	real_syscall = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
}

long syscall(long number, ...) {
	va_list ap;
	va_start(ap, number);
	unsigned long a0 = va_arg(ap, unsigned long);
	unsigned long a1 = va_arg(ap, unsigned long);
	unsigned long a2 = va_arg(ap, unsigned long);
	unsigned long a3 = va_arg(ap, unsigned long);
	unsigned long a4 = va_arg(ap, unsigned long);
	unsigned long a5 = va_arg(ap, unsigned long);
	va_end(ap);

	if (number == __NR_open_tree) {
		/* Callers pass int dirfds (AT_FDCWD is -100), so sign-extend. */
		const int dfd = (int)a0;
		const char* path = (const char*)a1;
		const unsigned int flags = (unsigned int)a2;
		/* Simulate a kernel where open_tree(fd, "", AT_EMPTY_PATH) is unsupported. */
		if (dfd != AT_FDCWD && (flags & AT_EMPTY_PATH)) {
			errno = EINVAL;
			return -1;
		}
		/* Simulate an environment where /proc/self/fd is not available. */
		if (dfd == AT_FDCWD && path != NULL &&
		    strncmp(path, "/proc/self/fd/", sizeof("/proc/self/fd/") - 1) == 0) {
			errno = ENOENT;
			return -1;
		}
	}

	if (real_syscall == NULL) {
		real_syscall = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
		if (real_syscall == NULL) {
			errno = ENOSYS;
			return -1;
		}
	}
	return real_syscall(number, a0, a1, a2, a3, a4, a5);
}
