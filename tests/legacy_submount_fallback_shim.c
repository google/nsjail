/*
 * LD_PRELOAD shim used by legacy_submount_failclosed_test.sh.
 *
 * Simulates a kernel/seccomp policy where mount_setattr(2) is unavailable
 * (forcing the legacy backend's /proc/self/mountinfo fallback) and where
 * remounting a nested bind submount fails. A mandatory mount must then fail
 * closed instead of leaving the nested mount without the requested flags.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef long (*syscall_fn)(long, ...);
typedef int (*mount_fn)(const char*, const char*, const char*, unsigned long, const void*);
static syscall_fn real_syscall;
static mount_fn real_mount;

__attribute__((constructor)) static void resolve_real_calls(void) {
	real_syscall = (syscall_fn)dlsym(RTLD_NEXT, "syscall");
	real_mount = (mount_fn)dlsym(RTLD_NEXT, "mount");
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

	if (number == __NR_mount_setattr) {
		errno = EOPNOTSUPP;
		return -1;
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

int mount(const char* source, const char* target, const char* filesystemtype,
    unsigned long mountflags, const void* data) {
	if (target != NULL && strstr(target, "/nsjail-legacy-check/nested") != NULL) {
		errno = EPERM;
		return -1;
	}
	if (real_mount == NULL) {
		real_mount = (mount_fn)dlsym(RTLD_NEXT, "mount");
		if (real_mount == NULL) {
			errno = ENOSYS;
			return -1;
		}
	}
	return real_mount(source, target, filesystemtype, mountflags, data);
}
