/*
 * LD_PRELOAD shim used by legacy_source_anchor_test.sh.
 *
 * Simulates either an environment where /proc/self/fd is unavailable (so the
 * legacy mount backend cannot anchor a bind source descriptor) or a failure to
 * open the O_PATH source descriptor in prepareMountPoint(). A safe legacy
 * backend must fail closed instead of re-resolving the bind source path.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum TestMode {
	TEST_NONE,
	TEST_NO_PROC_FD,
	TEST_FAIL_OPEN,
};

static int test_mode;

typedef int (*open_fn)(const char*, int, ...);
typedef int (*access_fn)(const char*, int);
static open_fn real_open;
static open_fn real_open64;
static access_fn real_access;

__attribute__((constructor)) static void resolve_real_calls(void) {
	const char* mode = getenv("NSJAIL_LEGACY_SOURCE_ANCHOR_TEST");
	if (mode != NULL && strcmp(mode, "no_proc") == 0) {
		test_mode = TEST_NO_PROC_FD;
	} else if (mode != NULL && strcmp(mode, "fail_open") == 0) {
		test_mode = TEST_FAIL_OPEN;
	}
	real_open = (open_fn)dlsym(RTLD_NEXT, "open");
	real_open64 = (open_fn)dlsym(RTLD_NEXT, "open64");
	real_access = (access_fn)dlsym(RTLD_NEXT, "access");
}

static int do_open(open_fn fn, const char* path, int flags, mode_t mode) {
	if (test_mode == TEST_FAIL_OPEN && (flags & O_PATH)) {
		errno = EACCES;
		return -1;
	}
	if (fn == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return fn(path, flags, mode);
}

int open(const char* path, int flags, ...) {
	mode_t mode = 0;
	if (flags & (O_CREAT | O_TMPFILE)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	return do_open(real_open, path, flags, mode);
}

int open64(const char* path, int flags, ...) {
	mode_t mode = 0;
	if (flags & (O_CREAT | O_TMPFILE)) {
		va_list ap;
		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	return do_open(real_open64 != NULL ? real_open64 : real_open, path, flags, mode);
}

int access(const char* path, int mode) {
	if (test_mode == TEST_NO_PROC_FD && strcmp(path, "/proc/self/fd") == 0) {
		errno = ENOENT;
		return -1;
	}
	if (real_access == NULL) {
		errno = ENOSYS;
		return -1;
	}
	return real_access(path, mode);
}
