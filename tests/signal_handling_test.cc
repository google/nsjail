#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cinttypes>
#include <string>
#include <vector>

#include "logs.h"
#include "nsjail.h"
#include "subproc.h"

extern char** environ;

static int g_failures = 0;

#define EXPECT(cond)                                                                               \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			g_failures++;                                                              \
		}                                                                                  \
	} while (0)

static uint64_t sigBit(int sig) {
	return 1ULL << (sig - 1);
}

static uint64_t expectedSupervisorMask() {
	return sigBit(SIGINT) | sigBit(SIGQUIT) | sigBit(SIGUSR1) | sigBit(SIGALRM) |
	       sigBit(SIGCHLD) | sigBit(SIGTERM);
}

static uint64_t nowMs() {
	struct timespec ts = {};
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
	       static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

static bool waitForExit(pid_t pid, int timeout_ms, int* status_out) {
	const uint64_t deadline = nowMs() + static_cast<uint64_t>(timeout_ms);
	for (;;) {
		int status = 0;
		pid_t r = waitpid(pid, &status, WNOHANG);
		if (r == pid) {
			if (status_out) {
				*status_out = status;
			}
			return true;
		}
		if (r == -1) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (nowMs() >= deadline) {
			return false;
		}
		usleep(20000);
	}
}

static std::vector<pid_t> listTaskTids(pid_t pid) {
	std::vector<pid_t> tids;
	std::string dir_path = "/proc/" + std::to_string(pid) + "/task";
	DIR* d = opendir(dir_path.c_str());
	if (!d) {
		return tids;
	}
	while (struct dirent* ent = readdir(d)) {
		if (ent->d_name[0] == '.') {
			continue;
		}
		char* end = nullptr;
		long tid = strtol(ent->d_name, &end, 10);
		if (end != ent->d_name && *end == '\0' && tid > 0) {
			tids.push_back(static_cast<pid_t>(tid));
		}
	}
	closedir(d);
	return tids;
}

static pid_t waitForWorkerTid(pid_t pid, int timeout_ms) {
	const uint64_t deadline = nowMs() + static_cast<uint64_t>(timeout_ms);
	while (nowMs() < deadline) {
		for (pid_t tid : listTaskTids(pid)) {
			if (tid != pid) {
				/* Allow glibc pthread_create startup to restore inherited SigBlk.
				 */
				usleep(50000);
				return tid;
			}
		}
		usleep(20000);
	}
	return -1;
}

static bool readThreadSigBlk(pid_t pid, pid_t tid, uint64_t* mask_out) {
	std::string path =
	    "/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/status";
	FILE* f = fopen(path.c_str(), "re");
	if (!f) {
		return false;
	}
	char line[256];
	bool found = false;
	while (fgets(line, sizeof(line), f)) {
		unsigned long long val = 0;
		if (sscanf(line, "SigBlk:\t%llx", &val) == 1) {
			*mask_out = static_cast<uint64_t>(val);
			found = true;
			break;
		}
	}
	fclose(f);
	return found;
}

static pid_t spawnNsjail(
    const char* bin, const std::vector<std::string>& args, int* stdout_fd_out) {
	int pipefd[2] = {-1, -1};
	if (stdout_fd_out) {
		if (pipe2(pipefd, O_CLOEXEC) != 0) {
			return -1;
		}
	}

	std::vector<std::string> storage;
	storage.push_back(bin);
	for (const auto& a : args) {
		storage.push_back(a);
	}
	std::vector<char*> argv;
	for (auto& s : storage) {
		argv.push_back(s.data());
	}
	argv.push_back(nullptr);

	pid_t pid = fork();
	if (pid == 0) {
		if (stdout_fd_out) {
			close(pipefd[0]);
			dup2(pipefd[1], STDOUT_FILENO);
			close(pipefd[1]);
		}
		execv(bin, argv.data());
		perror("execv(nsjail)");
		_exit(127);
	}
	if (stdout_fd_out) {
		close(pipefd[1]);
		*stdout_fd_out = pipefd[0];
	}
	return pid;
}

static bool readLineTimeout(int fd, int timeout_ms, std::string* out) {
	out->clear();
	const uint64_t deadline = nowMs() + static_cast<uint64_t>(timeout_ms);
	for (;;) {
		uint64_t now = nowMs();
		if (now >= deadline) {
			return false;
		}
		struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
		int pr = poll(&pfd, 1, static_cast<int>(deadline - now));
		if (pr == -1 && errno == EINTR) {
			continue;
		}
		if (pr <= 0) {
			return false;
		}
		char ch = 0;
		ssize_t n = read(fd, &ch, 1);
		if (n <= 0) {
			return !out->empty();
		}
		if (ch == '\n') {
			return true;
		}
		out->push_back(ch);
	}
}

static uint16_t pickFreeLoopbackPort() {
	int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0) {
		return 0;
	}
	struct sockaddr_in6 sin6 = {};
	sin6.sin6_family = AF_INET6;
	sin6.sin6_addr = in6addr_loopback;
	sin6.sin6_port = 0;
	if (bind(s, reinterpret_cast<struct sockaddr*>(&sin6), sizeof(sin6)) != 0) {
		close(s);
		return 0;
	}
	socklen_t len = sizeof(sin6);
	if (getsockname(s, reinterpret_cast<struct sockaddr*>(&sin6), &len) != 0) {
		close(s);
		return 0;
	}
	close(s);
	return ntohs(sin6.sin6_port);
}

/*
 * Test 1: Worker threads spawned for --user_net (nstun) and --seccomp_unotify (unotify)
 * must block all async supervisor signals so the kernel always delivers SIGTERM/SIGINT/
 * SIGUSR1/SIGQUIT/SIGALRM/SIGCHLD to the main supervisor thread.
 */
static void testWorkerThreadSignalMaskAndShutdown(const char* bin, const char* feature_flag) {
	pid_t pid = spawnNsjail(bin,
	    {"-q", "-Mo", "--chroot", "/", "--disable_proc", "--disable_rlimits", feature_flag,
		"-t", "30", "--", "/bin/sleep", "30"},
	    nullptr);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}

	pid_t worker_tid = waitForWorkerTid(pid, 3000);
	EXPECT(worker_tid > 0);
	if (worker_tid > 0) {
		uint64_t mask = 0;
		bool ok = readThreadSigBlk(pid, worker_tid, &mask);
		EXPECT(ok);
		if (ok) {
			const uint64_t want = expectedSupervisorMask();
			if ((mask & want) != want) {
				fprintf(stderr,
				    "FAIL [%s]: worker tid=%d SigBlk=0x%" PRIx64
				    " does not block supervisor signals 0x%" PRIx64 "\n",
				    feature_flag, worker_tid, mask, want);
				g_failures++;
			}
			EXPECT((mask & sigBit(SIGPIPE)) == 0);
		}
	}

	/* SIGUSR1 must be handled cleanly without terminating the jail. */
	EXPECT(kill(pid, SIGUSR1) == 0);
	usleep(150000);
	int status = 0;
	EXPECT(waitpid(pid, &status, WNOHANG) == 0);

	/* Process-directed SIGTERM must terminate nsjail with 128 + SIGTERM. */
	EXPECT(kill(pid, SIGTERM) == 0);
	bool exited = waitForExit(pid, 3000, &status);
	EXPECT(exited);
	if (!exited) {
		kill(pid, SIGKILL);
		waitForExit(pid, 1000, &status);
	} else {
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGTERM);
	}
}

/*
 * Test 2: SIGINT terminates a multithreaded --user_net jail with 128 + SIGINT.
 */
static void testUserNetSigintShutdown(const char* bin) {
	pid_t pid = spawnNsjail(bin,
	    {"-q", "-Mo", "--chroot", "/", "--disable_proc", "--disable_rlimits", "--user_net",
		"-t", "30", "--", "/bin/sleep", "30"},
	    nullptr);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}
	EXPECT(waitForWorkerTid(pid, 3000) > 0);
	EXPECT(kill(pid, SIGINT) == 0);
	int status = 0;
	bool exited = waitForExit(pid, 3000, &status);
	EXPECT(exited);
	if (!exited) {
		kill(pid, SIGKILL);
		waitForExit(pid, 1000, &status);
	} else {
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGINT);
	}
}

/*
 * Test 3: End-to-end --forward_signals across ITIMER_REAL SIGALRM ticks must forward
 * SIGTERM exactly once instead of re-sending on every SIGALRM EINTR.
 */
static void testForwardSignalsSingleDelivery(const char* bin) {
	const char* sh_script = "cnt=0; "
				"trap 'cnt=$((cnt+1))' TERM; "
				"echo READY; "
				"while [ \"$cnt\" -eq 0 ]; do sleep 0.05; done; "
				"i=0; while [ \"$i\" -lt 22 ]; do sleep 0.1; i=$((i+1)); done; "
				"echo COUNT=$cnt";

	int out_fd = -1;
	pid_t pid = spawnNsjail(bin,
	    {"-q", "-Mo", "--forward_signals", "--chroot", "/", "--disable_proc",
		"--disable_rlimits", "--", "/bin/sh", "-c", sh_script},
	    &out_fd);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}

	std::string line;
	EXPECT(readLineTimeout(out_fd, 3000, &line) && line == "READY");
	EXPECT(kill(pid, SIGTERM) == 0);

	std::string count_line;
	EXPECT(readLineTimeout(out_fd, 5000, &count_line));
	if (count_line != "COUNT=1") {
		fprintf(stderr,
		    "FAIL [forward_signals]: expected COUNT=1 after single SIGTERM, got '%s'\n",
		    count_line.c_str());
		g_failures++;
	}
	close(out_fd);

	int status = 0;
	bool exited = waitForExit(pid, 3000, &status);
	EXPECT(exited);
	if (!exited) {
		kill(pid, SIGKILL);
		waitForExit(pid, 1000, &status);
	} else {
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGTERM);
	}
}

/*
 * Test 4: Mode::RERUN shuts down cleanly on SIGTERM without respawning.
 */
static void testRerunModeShutdown(const char* bin) {
	pid_t pid = spawnNsjail(bin,
	    {"-q", "-Mr", "--chroot", "/", "--disable_proc", "--disable_rlimits", "--",
		"/bin/sleep", "0.05"},
	    nullptr);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}
	usleep(150000);
	EXPECT(kill(pid, SIGTERM) == 0);
	int status = 0;
	bool exited = waitForExit(pid, 3000, &status);
	EXPECT(exited);
	if (!exited) {
		kill(pid, SIGKILL);
		waitForExit(pid, 1000, &status);
	} else {
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 128 + SIGTERM);
	}
}

/*
 * Test 5: Mode::LISTEN with --user_net masks supervisor signals on worker threads,
 * enforces --time_limit, and shuts down cleanly on SIGTERM.
 */
static void testListenModeUserNetAndShutdown(const char* bin) {
	const uint16_t port = pickFreeLoopbackPort();
	EXPECT(port > 0);
	if (port == 0) {
		return;
	}

	pid_t pid = spawnNsjail(bin,
	    {"-q", "-Ml", "--bindhost", "::1", "--port", std::to_string(port), "--chroot", "/",
		"--disable_proc", "--disable_rlimits", "--user_net", "-t", "2", "--", "/bin/sleep",
		"30"},
	    nullptr);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}

	int conn = -1;
	const uint64_t deadline = nowMs() + 3000;
	while (nowMs() < deadline) {
		int s = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (s < 0) {
			break;
		}
		struct sockaddr_in6 sin6 = {};
		sin6.sin6_family = AF_INET6;
		sin6.sin6_addr = in6addr_loopback;
		sin6.sin6_port = htons(port);
		if (connect(s, reinterpret_cast<struct sockaddr*>(&sin6), sizeof(sin6)) == 0) {
			conn = s;
			break;
		}
		close(s);
		usleep(20000);
	}
	EXPECT(conn >= 0);

	if (conn >= 0) {
		pid_t worker_tid = waitForWorkerTid(pid, 3000);
		EXPECT(worker_tid > 0);
		if (worker_tid > 0) {
			uint64_t mask = 0;
			bool ok = readThreadSigBlk(pid, worker_tid, &mask);
			EXPECT(ok);
			if (ok) {
				const uint64_t want = expectedSupervisorMask();
				if ((mask & want) != want) {
					fprintf(stderr,
					    "FAIL [LISTEN --user_net]: worker tid=%d "
					    "SigBlk=0x%" PRIx64
					    " missing supervisor mask 0x%" PRIx64 "\n",
					    worker_tid, mask, want);
					g_failures++;
				}
			}
		}

		/* Connection must close when --time_limit 2 kills the jail. */
		struct pollfd pfd = {.fd = conn, .events = POLLIN, .revents = 0};
		int pr = poll(&pfd, 1, 4500);
		EXPECT(pr > 0);
		if (pr > 0) {
			char buf[64];
			ssize_t n = read(conn, buf, sizeof(buf));
			EXPECT(n == 0);
		}
		close(conn);
	}

	EXPECT(kill(pid, SIGTERM) == 0);
	int status = 0;
	bool exited = waitForExit(pid, 3000, &status);
	EXPECT(exited);
	if (!exited) {
		kill(pid, SIGKILL);
		waitForExit(pid, 1000, &status);
	} else {
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
	}
}

/*
 * Test 6: Sandboxed children in both Mode::ONCE and Mode::EXECVE must start with an
 * unblocked signal mask (SigBlk == 0).
 */
static void testSandboxedChildSignalMask(const char* bin, const char* mode_flag) {
	std::vector<std::string> args = {"-q", mode_flag, "--chroot", "/", "--disable_rlimits"};
	if (strcmp(mode_flag, "-Me") == 0) {
		args.push_back("--disable_proc");
	}
	args.push_back("--");
	args.push_back("/usr/bin/awk");
	args.push_back("/^SigBlk:/ { print $2 }");
	args.push_back("/proc/self/status");

	int out_fd = -1;
	pid_t pid = spawnNsjail(bin, args, &out_fd);
	EXPECT(pid > 0);
	if (pid <= 0) {
		return;
	}
	std::string line;
	EXPECT(readLineTimeout(out_fd, 3000, &line));
	EXPECT(line == "0000000000000000");
	close(out_fd);

	int status = 0;
	EXPECT(waitForExit(pid, 3000, &status));
	EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/*
 * Test 7 (Unit): subproc::systemExe() must start helper processes with unblocked signals
 * even when the supervisor parent has async supervisor signals blocked.
 */
static void testSystemExeUnblocksSignals() {
	sigset_t block_set;
	sigemptyset(&block_set);
	sigaddset(&block_set, SIGINT);
	sigaddset(&block_set, SIGQUIT);
	sigaddset(&block_set, SIGUSR1);
	sigaddset(&block_set, SIGALRM);
	sigaddset(&block_set, SIGCHLD);
	sigaddset(&block_set, SIGTERM);

	sigset_t saved_set;
	EXPECT(pthread_sigmask(SIG_BLOCK, &block_set, &saved_set) == 0);

	std::vector<std::string> args = {
	    "/usr/bin/awk",
	    "/^SigBlk:/ { exit ($2 == \"0000000000000000\" ? 0 : 1) }",
	    "/proc/self/status",
	};
	int rc = subproc::systemExe(args, environ);

	EXPECT(pthread_sigmask(SIG_SETMASK, &saved_set, nullptr) == 0);
	if (rc != 0) {
		fprintf(stderr,
		    "FAIL [systemExe]: child inherited blocked supervisor signals (rc=%d)\n", rc);
		g_failures++;
	}
}

static std::atomic<int> g_child_term_count{0};
static void childTermHandler(int) {
	g_child_term_count.fetch_add(1, std::memory_order_relaxed);
}
static void noopAlrmHandler(int) {
}

static bool writeExact(int fd, const void* buf, size_t len) {
	const char* p = static_cast<const char*>(buf);
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, p + off, len - off);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		off += static_cast<size_t>(n);
	}
	return true;
}

static bool readExact(int fd, void* buf, size_t len) {
	char* p = static_cast<char*>(buf);
	size_t off = 0;
	while (off < len) {
		ssize_t n = read(fd, p + off, len - off);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		if (n == 0) {
			return false;
		}
		off += static_cast<size_t>(n);
	}
	return true;
}

/*
 * Test 8 (Unit): subproc::killAndReapAll() must retry wait4() on EINTR instead of
 * repeatedly re-sending the forwarded signal on every SIGALRM tick.
 */
static void testKillAndReapAllEintrNoResignal() {
	int res_pipe[2];
	EXPECT(pipe2(res_pipe, O_CLOEXEC) == 0);

	pid_t tester = fork();
	EXPECT(tester >= 0);
	if (tester == 0) {
		close(res_pipe[0]);
		struct sigaction sa = {};
		sa.sa_handler = noopAlrmHandler;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0; /* intentionally no SA_RESTART */
		sigaction(SIGALRM, &sa, nullptr);

		int ready_pipe[2];
		if (pipe2(ready_pipe, O_CLOEXEC) != 0) {
			_exit(2);
		}
		int cnt_pipe[2];
		if (pipe2(cnt_pipe, O_CLOEXEC) != 0) {
			_exit(2);
		}

		pid_t child = fork();
		if (child == 0) {
			close(res_pipe[1]);
			close(ready_pipe[0]);
			close(cnt_pipe[0]);

			struct sigaction csa = {};
			csa.sa_handler = childTermHandler;
			sigemptyset(&csa.sa_mask);
			csa.sa_flags = 0;
			sigaction(SIGTERM, &csa, nullptr);

			const char r = 'R';
			if (!writeExact(ready_pipe[1], &r, 1)) {
				_exit(3);
			}
			close(ready_pipe[1]);

			while (g_child_term_count.load(std::memory_order_relaxed) == 0) {
				usleep(10000);
			}
			const uint64_t end = nowMs() + 650;
			while (nowMs() < end) {
				usleep(20000);
			}
			int final_cnt = g_child_term_count.load(std::memory_order_relaxed);
			if (!writeExact(cnt_pipe[1], &final_cnt, sizeof(final_cnt))) {
				_exit(4);
			}
			close(cnt_pipe[1]);
			_exit(0);
		}
		close(ready_pipe[1]);
		close(cnt_pipe[1]);

		char ready = 0;
		if (!readExact(ready_pipe[0], &ready, 1)) {
			_exit(5);
		}
		close(ready_pipe[0]);

		struct itimerval it = {};
		it.it_interval.tv_usec = 150000;
		it.it_value.tv_usec = 150000;
		setitimer(ITIMER_REAL, &it, nullptr);

		nsj_t nsj = {};
		nsj.njc.set_use_cgroupv2(true);
		pids_t p = {};
		p.pid = child;
		p.pid_syscall_fd = -1;
		p.pasta_pid = -1;
		p.remote_txt = "unit-test";
		nsj.pids.emplace(child, p);

		subproc::killAndReapAll(&nsj, SIGTERM);

		struct itimerval zero_it = {};
		setitimer(ITIMER_REAL, &zero_it, nullptr);

		int final_cnt = -1;
		if (!readExact(cnt_pipe[0], &final_cnt, sizeof(final_cnt))) {
			final_cnt = -2;
		}
		close(cnt_pipe[0]);

		if (!writeExact(res_pipe[1], &final_cnt, sizeof(final_cnt))) {
			_exit(6);
		}
		close(res_pipe[1]);
		_exit(nsj.pids.empty() ? 0 : 1);
	}

	close(res_pipe[1]);
	int status = 0;
	bool exited = waitForExit(tester, 4000, &status);
	EXPECT(exited);
	int sigterm_count = -1;
	if (exited) {
		EXPECT(readExact(res_pipe[0], &sigterm_count, sizeof(sigterm_count)));
		EXPECT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
		if (sigterm_count != 1) {
			fprintf(stderr,
			    "FAIL [killAndReapAll EINTR]: expected 1 SIGTERM, child received %d\n",
			    sigterm_count);
			g_failures++;
		}
	} else {
		kill(tester, SIGKILL);
		waitForExit(tester, 1000, &status);
	}
	close(res_pipe[0]);
}

/*
 * Test 9 (Unit): subproc::killAndReapAll() must terminate cleanly instead of spinning
 * forever if wait4() fails with ECHILD while kill() still returns 0.
 */
static void testKillAndReapAllEchildTerminates() {
	int gc_pipe[2];
	EXPECT(pipe2(gc_pipe, O_CLOEXEC) == 0);

	/* Spawn a detached grandchild owned by our UID that is NOT a direct child of tester. */
	pid_t mid = fork();
	EXPECT(mid >= 0);
	if (mid == 0) {
		close(gc_pipe[0]);
		pid_t gc = fork();
		if (gc == 0) {
			close(gc_pipe[1]);
			sleep(30);
			_exit(0);
		}
		if (!writeExact(gc_pipe[1], &gc, sizeof(gc))) {
			_exit(2);
		}
		close(gc_pipe[1]);
		_exit(0);
	}
	close(gc_pipe[1]);
	pid_t grandchild = -1;
	EXPECT(read(gc_pipe[0], &grandchild, sizeof(grandchild)) ==
	       static_cast<ssize_t>(sizeof(grandchild)));
	close(gc_pipe[0]);
	int mid_status = 0;
	EXPECT(waitForExit(mid, 2000, &mid_status));
	EXPECT(grandchild > 0);
	if (grandchild <= 0) {
		return;
	}

	pid_t tester = fork();
	EXPECT(tester >= 0);
	if (tester == 0) {
		alarm(2);
		nsj_t nsj = {};
		nsj.njc.set_use_cgroupv2(true);
		pids_t p = {};
		p.pid = grandchild;
		p.pid_syscall_fd = -1;
		p.pasta_pid = -1;
		p.remote_txt = "echild-test";
		nsj.pids.emplace(grandchild, p);

		/* SIGCONT succeeds (returns 0), but wait4(grandchild) fails with ECHILD. */
		subproc::killAndReapAll(&nsj, SIGCONT);
		_exit(nsj.pids.empty() ? 0 : 1);
	}

	int status = 0;
	bool exited = waitForExit(tester, 3000, &status);
	kill(grandchild, SIGKILL);
	EXPECT(exited);
	if (!exited) {
		kill(tester, SIGKILL);
		waitForExit(tester, 1000, &status);
	} else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr,
		    "FAIL [killAndReapAll ECHILD]: tester did not exit cleanly (status=0x%x, "
		    "signaled=%d, termsig=%d)\n",
		    status, WIFSIGNALED(status) ? 1 : 0,
		    WIFSIGNALED(status) ? WTERMSIG(status) : 0);
		g_failures++;
	}
}

int main(int argc, char** argv) {
	const char* bin = (argc > 1 && argv[1][0] != '\0') ? argv[1] : "./nsjail";
	logs::setLogLevel(logs::ERROR);

	testWorkerThreadSignalMaskAndShutdown(bin, "--user_net");
	testWorkerThreadSignalMaskAndShutdown(bin, "--seccomp_unotify");
	testUserNetSigintShutdown(bin);
	testForwardSignalsSingleDelivery(bin);
	testRerunModeShutdown(bin);
	testListenModeUserNetAndShutdown(bin);
	testSandboxedChildSignalMask(bin, "-Mo");
	testSandboxedChildSignalMask(bin, "-Me");
	testSystemExeUnblocksSignals();
	testKillAndReapAllEintrNoResignal();
	testKillAndReapAllEchildTerminates();

	if (g_failures > 0) {
		fprintf(stderr, "signal_handling_test: %d check(s) failed\n", g_failures);
		return 1;
	}
	puts("signal_handling_test: passed");
	return 0;
}
