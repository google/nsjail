#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>

#include "logs.h"
#include "nsjail.h"
#include "subproc.h"
#include "util.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

static pid_t spawn_sleeper() {
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		for (;;) {
			pause();
		}
		_exit(0);
	}
	return pid;
}

static pids_t make_proc_entry(pid_t pid, time_t wall_start, uint64_t monotonic_start_usec) {
	pids_t p = {};
	p.pid = pid;
	p.start = wall_start;
	p.start_monotonic_usec = monotonic_start_usec;
	p.remote_txt = "test";
	p.pid_syscall_fd = -1;
	p.pasta_pid = -1;
	p.nstun = nullptr;
	return p;
}

static void test_backward_wall_clock_does_not_kill_child() {
	nsj_t nsj = {};
	nsj.njc.set_time_limit(60);

	pid_t pid = spawn_sleeper();
	/* Wall-clock start in the future simulates a backward NTP step;
	 * monotonic start is now, so elapsed monotonic time is ~0s < 60s. */
	nsj.pids.insert({pid, make_proc_entry(pid, time(NULL) + 3600, util::timeUsec())});

	CHECK(subproc::reapProc(&nsj) == 0);
	CHECK(nsj.pids.count(pid) == 1);

	int status = 0;
	CHECK(waitpid(pid, &status, WNOHANG) == 0);
	CHECK(kill(pid, 0) == 0);

	subproc::killAndReapAll(&nsj, SIGKILL);
	CHECK(nsj.pids.empty());
}

static void test_monotonic_future_start_does_not_underflow() {
	nsj_t nsj = {};
	nsj.njc.set_time_limit(1);

	pid_t pid = spawn_sleeper();
	nsj.pids.insert({pid, make_proc_entry(pid, time(NULL), util::timeUsec() + 5000000ULL)});

	CHECK(subproc::reapProc(&nsj) == 0);
	CHECK(nsj.pids.count(pid) == 1);

	int status = 0;
	CHECK(waitpid(pid, &status, WNOHANG) == 0);

	subproc::killAndReapAll(&nsj, SIGKILL);
	CHECK(nsj.pids.empty());
}

static void test_monotonic_time_limit_kills_child() {
	nsj_t nsj = {};
	nsj.njc.set_time_limit(2);

	pid_t pid = spawn_sleeper();
	uint64_t now_usec = util::timeUsec();
	uint64_t past_usec = (now_usec > 5000000ULL) ? (now_usec - 5000000ULL) : 0;
	/* Wall-clock start is in the future, yet monotonic time already exceeds 2s. */
	nsj.pids.insert({pid, make_proc_entry(pid, time(NULL) + 3600, past_usec)});

	subproc::reapProc(&nsj);

	int status = 0;
	pid_t waited = -1;
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited == -1 && errno == EINTR);
	CHECK(waited == pid);
	CHECK(WIFSIGNALED(status));
	CHECK(WTERMSIG(status) == SIGKILL);

	nsj.pids.erase(pid);
}

static void test_unlimited_time_limit_does_not_kill_child() {
	nsj_t nsj = {};
	nsj.njc.set_time_limit(0);

	pid_t pid = spawn_sleeper();
	nsj.pids.insert({pid, make_proc_entry(pid, time(NULL) + 3600, 0)});

	CHECK(subproc::reapProc(&nsj) == 0);
	CHECK(nsj.pids.count(pid) == 1);

	int status = 0;
	CHECK(waitpid(pid, &status, WNOHANG) == 0);

	subproc::killAndReapAll(&nsj, SIGKILL);
	CHECK(nsj.pids.empty());
}

static void test_display_proc_clamps_time_left_without_underflow() {
	char tmpl[] = "/tmp/nsjail-subproc-display-XXXXXX";
	int fd = mkstemp(tmpl);
	CHECK(fd >= 0);
	unlink(tmpl);

	logs::setLogLevel(logs::INFO);
	logs::logFile("", fd);

	nsj_t nsj = {};
	nsj.njc.set_time_limit(5);

	uint64_t now_usec = util::timeUsec();
	uint64_t past_usec = (now_usec > 10000000ULL) ? (now_usec - 10000000ULL) : 0;
	nsj.pids.insert({12345, make_proc_entry(12345, time(NULL) + 3600, past_usec)});

	subproc::displayProc(&nsj);

	CHECK(lseek(fd, 0, SEEK_SET) == 0);
	std::string out;
	char buf[1024];
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n <= 0) {
			break;
		}
		out.append(buf, static_cast<size_t>(n));
	}
	close(fd);

	CHECK(out.find("pid=12345") != std::string::npos);
	CHECK(out.find("(time left: 0 s.)") != std::string::npos);
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_backward_wall_clock_does_not_kill_child();
	test_monotonic_future_start_does_not_underflow();
	test_monotonic_time_limit_kills_child();
	test_unlimited_time_limit_does_not_kill_child();
	test_display_proc_clamps_time_left_without_underflow();
	printf("subproc_time_limit_test: passed\n");
	return 0;
}
