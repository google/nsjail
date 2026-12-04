/*
 * Helper for tests/unotify_empty_path.sh. Looks at an open file descriptor and at a pipe the
 * way libuv, musl and Rust's standard library do: with an empty path and AT_EMPTY_PATH.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

int main(int argc, char** argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: %s FILE\n", argv[0]);
		return 2;
	}

	int fd = open(argv[1], O_RDONLY);
	if (fd == -1) {
		perror("open");
		return 1;
	}
	int pipefd[2];
	if (pipe(pipefd) == -1) {
		perror("pipe");
		return 1;
	}

	struct stat st;
	if (fstatat(fd, "", &st, AT_EMPTY_PATH) == -1) {
		perror("fstatat(file)");
		return 1;
	}
	if (fstatat(pipefd[0], "", &st, AT_EMPTY_PATH) == -1) {
		perror("fstatat(pipe)");
		return 1;
	}
#ifdef SYS_statx
	char stx[256];
	if (syscall(SYS_statx, fd, "", AT_EMPTY_PATH, 0xfffU, stx) == -1) {
		perror("statx(file)");
		return 1;
	}
#endif
	return 0;
}
