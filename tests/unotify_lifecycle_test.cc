/*
 * Regression test for the seccomp_unotify worker lifecycle.
 *
 * unotify::stop() must return even while a traced task still keeps the seccomp
 * filter alive. The notifier fd only reports EPOLLHUP once every task using the
 * filter has exited, so a traced process that outlives the jail's direct child
 * (e.g. a daemonized grandchild outside the PID namespace) used to make the
 * worker's poll() block forever and stop() hang on the thread join.
 *
 * Requires Linux and a kernel with SECCOMP_FILTER_FLAG_NEW_LISTENER. Exits with
 * 77 when the listener cannot be created (e.g. seccomp disabled), so the test
 * can be skipped without privileges.
 */

#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>

#include "nsjail.h"
#include "unotify/unotify.h"
#include "util.h"

static int failures = 0;

#define EXPECT(cond)                                                                               \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "%s:%d: EXPECT(%s) failed\n", __FILE__, __LINE__, #cond);  \
			failures++;                                                                \
		}                                                                                  \
	} while (0)

static void onAlarm(int) {
	fprintf(stderr, "FAIL: unotify::stop() hung while a traced task was alive\n");
	_exit(1);
}

/*
 * Counts SIGUSR1 deliveries. stop() must never use SIGUSR1: it is the signal
 * nsjail's own handler treats as "show process info", and its default action
 * in a standalone binary is termination.
 */
static std::atomic<int> g_usr1_count{0};
static void onSigusr1(int) {
	g_usr1_count.fetch_add(1, std::memory_order_relaxed);
}

/* Fork a child that installs a USER_NOTIF filter and stays alive. Returns the
 * listener fd, or -1 with *skip set when NEW_LISTENER is unavailable. */
static int spawnTracedChild(pid_t* child, bool* skip) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == -1) {
		perror("socketpair");
		_exit(1);
	}

	pid_t pid = fork();
	if (pid == -1) {
		perror("fork");
		_exit(1);
	}
	if (pid == 0) {
		close(sv[0]);
		struct sock_filter filter[] = {
		    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
		    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
		    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
		};
		struct sock_fprog prog = {
		    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])), .filter = filter};
		if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1) {
			util::sendMsg(sv[1], /*ok=*/0, /*fd=*/-1);
			_exit(0);
		}
		int lfd = (int)syscall(__NR_seccomp, (uintptr_t)SECCOMP_SET_MODE_FILTER,
		    (uintptr_t)SECCOMP_FILTER_FLAG_NEW_LISTENER, (uintptr_t)&prog);
		if (lfd < 0) {
			util::sendMsg(sv[1], /*ok=*/0, /*fd=*/-1);
			_exit(0);
		}
		util::sendMsg(sv[1], /*ok=*/1, lfd);
		close(lfd);
		close(sv[1]);
		/* Stay alive: the filter must still have a user while stop() runs. */
		for (;;) {
			pause();
		}
	}

	close(sv[1]);
	uint32_t ok = 0;
	int lfd = -1;
	if (!util::recvMsg(sv[0], &ok, &lfd)) {
		fprintf(stderr, "recvMsg() from child failed\n");
		kill(pid, SIGKILL);
		waitpid(pid, nullptr, 0);
		close(sv[0]);
		_exit(1);
	}
	close(sv[0]);
	if (ok != 1) {
		*skip = true;
		kill(pid, SIGKILL);
		waitpid(pid, nullptr, 0);
		return -1;
	}
	*child = pid;
	return lfd;
}

int main(void) {
	/*
	 * Simulate a host that handles SIGUSR1 (nsjail's showProc handler): any
	 * stray SIGUSR1 would be counted and fail the test.
	 */
	struct sigaction sa = {};
	sa.sa_handler = onSigusr1;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, nullptr) == -1) {
		perror("sigaction(SIGUSR1)");
		return 1;
	}

	signal(SIGALRM, onAlarm);

	/*
	 * Repeat start/stop to exercise teardown of many worker generations and
	 * race the poll() to SECCOMP_IOCTL_NOTIF_RECV window. The last round runs
	 * with SIGUSR1 at its default disposition (as in a standalone binary that
	 * does not run nsjail's main), so a stray SIGUSR1 would kill the test.
	 */
	for (int round = 0; round < 12; round++) {
		bool skip = false;
		pid_t child = -1;
		int lfd = spawnTracedChild(&child, &skip);
		if (skip) {
			fprintf(stderr, "SKIP: seccomp NEW_LISTENER is not available here\n");
			return 77;
		}

		/* Simulate a host that does not handle SIGUSR2 at all. */
		signal(SIGUSR2, SIG_DFL);
		if (round == 11) {
			signal(SIGUSR1, SIG_DFL);
		}

		nsj_t nsj;
		if (!unotify::start(&nsj, lfd)) {
			fprintf(stderr, "unotify::start() failed\n");
			kill(child, SIGKILL);
			waitpid(child, nullptr, 0);
			return 1;
		}

		alarm(10);
		unotify::stop(&nsj);
		alarm(0);

		/* The SIGUSR2 disposition must be restored exactly as it was. */
		struct sigaction cur = {};
		if (sigaction(SIGUSR2, nullptr, &cur) == -1) {
			perror("sigaction(SIGUSR2, NULL)");
			return 1;
		}
		EXPECT(cur.sa_handler == SIG_DFL);

		kill(child, SIGKILL);
		waitpid(child, nullptr, 0);
	}

	/* SIGUSR1 was never used as a wake signal. */
	EXPECT(g_usr1_count.load() == 0);

	EXPECT(failures == 0);

	if (failures != 0) {
		return 1;
	}
	printf("PASS: 12 start/stop rounds, no SIGUSR1 delivered, SIGUSR2 restored\n");
	return 0;
}
