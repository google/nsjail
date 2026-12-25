/*
 * Regression test for the staging-tmpfs mount leak: a recursive bind of an
 * ancestor directory of nsjail's own staging tmpfs (e.g. a config mount with
 * src:"/tmp" when the staging dir is under /tmp) used to sweep that tmpfs
 * into its own copy_tree() clone, carrying its contents along with it.
 *
 * Fix: mark the staging tmpfs MS_UNBINDABLE right after creating it, before
 * any config mount is processed. Per Documentation/filesystems/sharedsubtree.rst,
 * an unbindable mount is pruned from any later recursive bind's copy_tree.
 *
 * This reproduces the staging setup and the ancestor bind directly with
 * mount(2), rather than linking mnt_legacy.cc/mnt_newapi.cc, so it can run as
 * a standalone binary (same approach as tests/mount_source_anchor_test.c).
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
#include <unistd.h>

static int make_dir(const char* path) {
	return mkdir(path, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

static int write_marker(const char* path) {
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);
	if (fd < 0) return -1;
	int ok = write(fd, "S", 1) == 1;
	close(fd);
	return ok ? 0 : -1;
}

static int marker_visible(const char* path) {
	return access(path, F_OK) == 0;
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

	char base[] = "/tmp/nsjail-stagingubnd.XXXXXX";
	if (!mkdtemp(base)) {
		perror("mkdtemp");
		return 1;
	}

	char staging[512], clone_a[512], clone_b[512];
	char marker[600], marker_a[600], marker_b[600];
	snprintf(staging, sizeof(staging), "%s/staging", base);
	snprintf(marker, sizeof(marker), "%s/marker", staging);
	snprintf(clone_a, sizeof(clone_a), "%s/clone_a", base);
	snprintf(marker_a, sizeof(marker_a), "%s/staging/marker", clone_a);
	snprintf(clone_b, sizeof(clone_b), "%s/clone_b", base);
	snprintf(marker_b, sizeof(marker_b), "%s/staging/marker", clone_b);

	/* Mirror buildMountTree: create destdir and mount a tmpfs on it. */
	if (make_dir(staging) != 0) { perror("mkdir(staging)"); return 1; }
	if (mount(NULL, staging, "tmpfs", 0, "size=1048576") != 0) {
		perror("mount(staging, tmpfs)");
		return 1;
	}
	if (write_marker(marker) != 0) { perror("write marker"); return 1; }

	/* A: before the fix is applied, a recursive bind of the ancestor (base)
	 * sweeps the staging tmpfs into its clone. */
	if (make_dir(clone_a) != 0) { perror("mkdir(clone_a)"); return 1; }
	if (mount(base, clone_a, NULL, MS_BIND | MS_REC, NULL) != 0) {
		perror("mount(base -> clone_a, MS_BIND|MS_REC)");
		return 1;
	}
	int leaked = marker_visible(marker_a);
	umount2(clone_a, MNT_DETACH);

	/* Apply the fix: mark the staging tmpfs unbindable. */
	if (mount(NULL, staging, NULL, MS_UNBINDABLE, NULL) != 0) {
		perror("mount(staging, MS_UNBINDABLE)");
		return 1;
	}

	/* B: after the fix, the same ancestor bind must not carry the staging
	 * tmpfs (or its contents) along with it. */
	if (make_dir(clone_b) != 0) { perror("mkdir(clone_b)"); return 1; }
	if (mount(base, clone_b, NULL, MS_BIND | MS_REC, NULL) != 0) {
		perror("mount(base -> clone_b, MS_BIND|MS_REC)");
		return 1;
	}
	int still_leaked = marker_visible(marker_b);
	umount2(clone_b, MNT_DETACH);

	/* C: dynamic-content tmpfs scoped to mount + immediate detach. The bound
	 * file retains its content after unlink and MNT_DETACH, and a later
	 * recursive bind of the ancestor (base) does not carry tmpdir along. */
	char dyn_dir[512], dyn_src[600], dyn_dst[600], clone_c[512], dyn_leaked[650];
	snprintf(dyn_dir, sizeof(dyn_dir), "%s/dyn_tmp", base);
	snprintf(dyn_src, sizeof(dyn_src), "%s/dynamic.1", dyn_dir);
	snprintf(dyn_dst, sizeof(dyn_dst), "%s/bound_file", base);
	snprintf(clone_c, sizeof(clone_c), "%s/clone_c", base);
	snprintf(dyn_leaked, sizeof(dyn_leaked), "%s/dyn_tmp/marker", clone_c);
	char dyn_marker[600];
	snprintf(dyn_marker, sizeof(dyn_marker), "%s/marker", dyn_dir);

	if (make_dir(dyn_dir) != 0) { perror("mkdir(dyn_dir)"); return 1; }
	if (mount(NULL, dyn_dir, "tmpfs", 0, "size=1048576") != 0) {
		perror("mount(dyn_dir, tmpfs)");
		return 1;
	}
	if (write_marker(dyn_src) != 0) { perror("write dyn_src"); return 1; }
	if (write_marker(dyn_marker) != 0) { perror("write dyn_marker"); return 1; }
	if (write_marker(dyn_dst) != 0) { perror("write dyn_dst"); return 1; }
	if (mount(dyn_src, dyn_dst, NULL, MS_BIND | MS_REC | MS_PRIVATE, NULL) != 0) {
		perror("mount(dyn_src -> dyn_dst, MS_BIND)");
		return 1;
	}
	unlink(dyn_src);
	if (umount2(dyn_dir, MNT_DETACH) != 0) {
		perror("umount2(dyn_dir, MNT_DETACH)");
		return 1;
	}
	int dyn_preserved = marker_visible(dyn_dst);
	if (make_dir(clone_c) != 0) { perror("mkdir(clone_c)"); return 1; }
	if (mount(base, clone_c, NULL, MS_BIND | MS_REC, NULL) != 0) {
		perror("mount(base -> clone_c, MS_BIND|MS_REC)");
		return 1;
	}
	int dyn_leaked_after_detach = marker_visible(dyn_leaked);
	umount2(clone_c, MNT_DETACH);
	umount2(dyn_dst, MNT_DETACH);

	printf("before fix: ancestor bind %s the staging tmpfs's contents\n",
	    leaked ? "carried along" : "did NOT carry along");
	printf("after  fix: ancestor bind %s the staging tmpfs's contents\n",
	    still_leaked ? "carried along" : "did NOT carry along");
	printf("dyn detach: bound file %s, ancestor bind %s dyn_tmp\n",
	    dyn_preserved ? "preserved" : "LOST",
	    dyn_leaked_after_detach ? "carried along" : "did NOT carry along");

	int ok = leaked && !still_leaked && dyn_preserved && !dyn_leaked_after_detach;
	printf("%s\n", ok ? "PASS: MS_UNBINDABLE and detached tmpdir prevent staging-mount leaks"
			  : "FAIL: staging-mount leak not reproduced/fixed as expected");
	return ok ? 0 : 1;
}
