/*
 * unotify_policy_test.cc — pin the unotify kafel policy table against the FS
 * syscalls the sandbox is expected to trace.
 *
 * The unotify policy is generated from kTracedSyscalls (unotify/syscall_defs.h)
 * with "USE unotify DEFAULT ALLOW": every syscall NOT in the table runs without
 * a notification. If the table misses a filesystem syscall the kernel grew
 * (fsopen, fsmount, move_mount, open_tree, mount_setattr, ...) the supervisor
 * is blind to it while the tool still claims to trace filesystem operations.
 * This test pins the critical FS syscall numbers so a missing entry fails.
 */

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sys/types.h>

#include <string>

#include "unotify/syscall_defs.h"

static int failures = 0;

#define EXPECT(cond)                                                                              \
	do {                                                                                          \
		if (!(cond)) {                                                                            \
			fprintf(stderr, "%s:%d: EXPECT(%s) failed\n", __FILE__, __LINE__, #cond);             \
			failures++;                                                                           \
		}                                                                                         \
	} while (0)

static bool traced(int nr) {
	for (const auto& def : unotify::kTracedSyscalls) {
		if (def.nr == nr) {
			return true;
		}
	}
	return false;
}

static void expectTraced(int nr, const char* what) {
	if (!traced(nr)) {
		fprintf(stderr,
		    "unotify policy: %s (__NR=%d) is not in kTracedSyscalls; with DEFAULT ALLOW "
		    "it would run untraced. Add it to the table.\n",
		    what, nr);
		failures++;
	}
}

int main() {
	/* Path-taking FS syscalls that mutate filesystem state.
	 * All entries are guarded: aarch64 and other clean ABIs have no
	 * legacy open/stat/chown/lchown/mknod syscalls at all. */
	expectTraced(__NR_openat, "openat");
#ifdef __NR_open
	expectTraced(__NR_open, "open");
#endif
#ifdef __NR_openat2
	expectTraced(__NR_openat2, "openat2");
#endif
	expectTraced(__NR_mkdirat, "mkdirat");
#ifdef __NR_mkdir
	expectTraced(__NR_mkdir, "mkdir");
#endif
#ifdef __NR_rmdir
	expectTraced(__NR_rmdir, "rmdir");
#endif
	expectTraced(__NR_unlinkat, "unlinkat");
#ifdef __NR_unlink
	expectTraced(__NR_unlink, "unlink");
#endif
	expectTraced(__NR_renameat, "renameat");
	expectTraced(__NR_renameat2, "renameat2");
#ifdef __NR_rename
	expectTraced(__NR_rename, "rename");
#endif
#ifdef __NR_link
	expectTraced(__NR_link, "link");
#endif
	expectTraced(__NR_linkat, "linkat");
#ifdef __NR_symlink
	expectTraced(__NR_symlink, "symlink");
#endif
	expectTraced(__NR_symlinkat, "symlinkat");
#ifdef __NR_chmod
	expectTraced(__NR_chmod, "chmod");
#endif
	expectTraced(__NR_fchmodat, "fchmodat");
#ifdef __NR_chown
	expectTraced(__NR_chown, "chown");
#endif
	expectTraced(__NR_fchownat, "fchownat");
#ifdef __NR_lchown
	expectTraced(__NR_lchown, "lchown");
#endif
	expectTraced(__NR_mknodat, "mknodat");
#ifdef __NR_mknod
	expectTraced(__NR_mknod, "mknod");
#endif
#ifdef __NR_mount
	expectTraced(__NR_mount, "mount");
#endif
#ifdef __NR_umount2
	expectTraced(__NR_umount2, "umount2");
#endif
	/* fd-based mutation paths. */
#ifdef __NR_fchmod
	expectTraced(__NR_fchmod, "fchmod");
#endif
#ifdef __NR_fchown
	expectTraced(__NR_fchown, "fchown");
#endif
#ifdef __NR_ftruncate
	expectTraced(__NR_ftruncate, "ftruncate");
#endif
	/* New mount API — bypasses the classic mount() path entirely. */
#ifdef __NR_fsopen
	expectTraced(__NR_fsopen, "fsopen");
#endif
#ifdef __NR_fsmount
	expectTraced(__NR_fsmount, "fsmount");
#endif
#ifdef __NR_move_mount
	expectTraced(__NR_move_mount, "move_mount");
#endif
#ifdef __NR_open_tree
	expectTraced(__NR_open_tree, "open_tree");
#endif
#ifdef __NR_mount_setattr
	expectTraced(__NR_mount_setattr, "mount_setattr");
#endif

	if (failures) {
		fprintf(stderr, "%d expectation(s) failed\n", failures);
		return 1;
	}
	printf("unotify policy: %zu traced syscalls, all pinned FS entries present\n",
	    sizeof(unotify::kTracedSyscalls) / sizeof(unotify::kTracedSyscalls[0]));
	return 0;
}
