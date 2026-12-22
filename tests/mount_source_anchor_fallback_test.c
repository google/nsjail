/*
 * Reproduces the open-failure pathname fallback in doBindMountAt()
 * (Sequence C below) — the TOCTOU that the fail-closed fix in this series
 * closes.
 *
 * The bug (before the fix): doBindMountAt() fell back to
 * open_tree(AT_FDCWD, src, ...) whenever prepareMountPoint()'s
 * open(src, O_PATH | O_CLOEXEC) had failed, leaving src_fd == -1. A source
 * that is transiently absent at the moment open(O_PATH) runs — then swapped
 * for a symlink before the fallback open_tree() — is re-resolved by pathname
 * and the attacker's directory is mounted. This is exactly the rename/symlink
 * substitution that the O_PATH anchor (doBindMountAt, mnt_newapi.cc) was added
 * to prevent, and it re-opens the race on every bind mount whose source cannot
 * be opened.
 *
 * Sequence C (open-failure fallback, the vulnerable path):
 *     rename(src, src.saved)   -> src now absent
 *     open(src, O_PATH)        -> ENOENT, src_fd == -1  (prepareMountPoint)
 *     symlink(evil -> src)     -> attacker swaps in their directory
 *     open_tree(AT_FDCWD, src) -> follows the symlink    (doBindMountAt)
 *                               => attacker's directory is mounted
 *
 * Sequence D (fail-closed, after the fix): when open(src, O_PATH) fails, the
 * mount is aborted (src_fd == -1 is a hard error) instead of re-resolving the
 * pathname. That behavior lives in nsjail itself and is not exercised here;
 * this program reproduces Sequence C only.
 *
 * Needs root (mount(2) in a private mount namespace); skips when not root.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef OPEN_TREE_CLONE
#define OPEN_TREE_CLONE 1
#endif
#ifndef OPEN_TREE_CLOEXEC
#define OPEN_TREE_CLOEXEC 02000000
#endif
#ifndef MOVE_MOUNT_F_EMPTY_PATH
#define MOVE_MOUNT_F_EMPTY_PATH 0x00000004
#endif

struct fixture {
	char base[256];
	char root[512];   /* configured bind source path */
	char saved[512];  /* root renamed here to make open() fail */
	char evil[512];   /* attacker's directory */
	char mnt[512];    /* mount destination */
	char file[600];   /* mnt/root.txt */
};

static int make_dir(const char* path) {
	return (mkdir(path, 0755) == 0 || errno == EEXIST) ? 0 : -1;
}

static int make_file(const char* path, char c) {
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0) return -1;
	int ok = write(fd, &c, 1) == 1;
	close(fd);
	return ok ? 0 : -1;
}

static int prepare(struct fixture* f, const char* base) {
	snprintf(f->base, sizeof(f->base), "%s", base);
	snprintf(f->root, sizeof(f->root), "%s/root", base);
	snprintf(f->saved, sizeof(f->saved), "%s/root.saved", base);
	snprintf(f->evil, sizeof(f->evil), "%s/evil", base);
	snprintf(f->mnt, sizeof(f->mnt), "%s/mnt", base);
	snprintf(f->file, sizeof(f->file), "%s/root.txt", f->mnt);
	if (make_dir(f->root) || make_dir(f->evil) || make_dir(f->mnt)) return -1;
	char p[600];
	snprintf(p, sizeof(p), "%s/root.txt", f->root);
	if (make_file(p, 'R')) return -1;
	snprintf(p, sizeof(p), "%s/root.txt", f->evil);
	return make_file(p, 'E');
}

static char mounted_first_byte(const char* file) {
	char c = '?';
	int fd = open(file, O_RDONLY);
	if (fd < 0) return '?';
	if (read(fd, &c, 1) != 1) c = '?';
	close(fd);
	return c;
}

/*
 * Simulates the vulnerable doBindMountAt() fallback:
 *   src_fd = open(src, O_PATH) fails (src was renamed away) -> src_fd == -1
 *   attacker symlinks evil -> src
 *   open_tree(AT_FDCWD, src) follows the symlink and clones the attacker dir
 * Returns the first byte of the mounted file, or '?' on error.
 */
static char vulnerable_fallback_mount(struct fixture* f) {
	/* Make the source absent so open(O_PATH) fails, as in prepareMountPoint. */
	if (rename(f->root, f->saved) != 0) return '?';

	int src_fd = open(f->root, O_PATH | O_CLOEXEC);
	if (src_fd >= 0) {
		/* Unreachable in this scenario; close to model the code faithfully. */
		close(src_fd);
		src_fd = -1;
	}

	/* Attacker swaps a symlink to their directory in place of the source. */
	if (symlink(f->evil, f->root) != 0) return '?';

	/* Vulnerable fallback: re-resolve the pathname (follows the symlink). */
	int tree = syscall(__NR_open_tree, AT_FDCWD, f->root,
	    OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
	if (tree < 0) return '?';
	if (syscall(__NR_move_mount, tree, "", AT_FDCWD, f->mnt,
		MOVE_MOUNT_F_EMPTY_PATH) != 0) {
		close(tree);
		return '?';
	}
	close(tree);
	return mounted_first_byte(f->file);
}

int main(void) {
	if (geteuid() != 0) {
		printf("SKIP: needs root for mount(2)\n");
		return 0;
	}
	if (unshare(CLONE_NEWNS) != 0) {
		printf("SKIP: cannot create a mount namespace: %s\n", strerror(errno));
		return 0;
	}
	mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

	char base[] = "/tmp/nsjail-srcanchor-C.XXXXXX";
	if (!mkdtemp(base)) {
		perror("mkdtemp");
		return 1;
	}

	struct fixture f;
	if (prepare(&f, base) != 0) {
		perror("prepare");
		return 1;
	}

	char result = vulnerable_fallback_mount(&f);

	printf("open-failure fallback mounts : '%c'  ('E' = attacker's directory, "
	       "'R' = validated source)\n",
	    result);

	/*
	 * With the vulnerable fallback, the attacker's directory ('E') is mounted.
	 * With the fail-closed fix, open(O_PATH) failing is a hard error, so no
	 * path-based re-resolution happens and the substitution is impossible.
	 */
	int ok = (result == 'E');
	printf("%s\n",
	    ok ? "PASS: reproduced the open-failure pathname fallback (vulnerable)"
	       : "UNEXPECTED: fallback did not mount the substituted directory");
	return ok ? 0 : 1;
}
