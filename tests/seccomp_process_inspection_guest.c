/* Helper for tests/seccomp_process_inspection_test.sh: reports whether a
 * process inspection syscall returns inside the jail, or whether the jail's
 * seccomp policy stops the process before the syscall completes.
 *
 * Must be built statically: it runs inside the jail without a chroot, so
 * there is no dynamic loader available.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

struct probe {
	const char* name;
	long nr;
	long args[6];
};

static const struct probe probes[] = {
#ifdef __NR_process_madvise
    /* pidfd=-1, iovec=NULL, vlen=0, advice=MADV_DONTNEED, flags=0 */
    {"process_madvise", __NR_process_madvise, {-1, 0, 0, 4, 0, 0}},
#endif
#ifdef __NR_process_mrelease
    /* pidfd=-1, flags=0 */
    {"process_mrelease", __NR_process_mrelease, {-1, 0, 0, 0, 0, 0}},
#endif
#ifdef __NR_pidfd_getfd
    /* pidfd=-1, targetfd=-1, flags=0 */
    {"pidfd_getfd", __NR_pidfd_getfd, {-1, -1, 0, 0, 0, 0}},
#endif
#ifdef __NR_kcmp
    /* pid1=0, pid2=0, type=0, idx1=0, idx2=0 */
    {"kcmp", __NR_kcmp, {0, 0, 0, 0, 0, 0}},
#endif
    {NULL, 0, {0, 0, 0, 0, 0, 0}},
};

int main(int argc, char** argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: %s <syscall-name|ok>\n", argv[0]);
		return 1;
	}

	if (strcmp(argv[1], "ok") == 0) {
		printf("JAIL OK pid=%d\n", (int)getpid());
		fflush(stdout);
		return 0;
	}

	for (const struct probe* p = probes; p->name != NULL; ++p) {
		if (strcmp(p->name, argv[1]) != 0) {
			continue;
		}
		errno = 0;
		long ret = syscall(p->nr, p->args[0], p->args[1], p->args[2], p->args[3],
		    p->args[4], p->args[5]);
		printf("SURVIVED %s ret=%ld errno=%d\n", p->name, ret, errno);
		fflush(stdout);
		return 0;
	}

	fprintf(stderr, "UNAVAILABLE %s (not defined for this architecture)\n", argv[1]);
	return 2;
}
