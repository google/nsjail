#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <fstream>
#include <string>
#include <vector>

#include "logs.h"
#include "net.h"
#include "nsjail.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

#if defined(__NR_close_range)

enum class TestMode {
	kBaseline,
	kCloseRangeBlocked,
	kBothBlocked,
};

static const char* modeName(TestMode mode) {
	switch (mode) {
	case TestMode::kBaseline:
		return "baseline";
	case TestMode::kCloseRangeBlocked:
		return "fallback";
	case TestMode::kBothBlocked:
		return "failclosed";
	}
	abort();
}

static void installSeccompFilter(bool also_block_open_dir) {
	CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
	std::vector<struct sock_filter> filter;
	filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
	filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_close_range, 0, 1));
	filter.push_back(
	    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)));
	if (also_block_open_dir) {
#if defined(__NR_openat)
		filter.push_back(
		    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
		filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 3));
		filter.push_back(
		    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])));
		filter.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_DIRECTORY, 0, 1));
		filter.push_back(
		    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)));
#endif
#if defined(__NR_open)
		filter.push_back(
		    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
		filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open, 0, 3));
		filter.push_back(
		    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])));
		filter.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, O_DIRECTORY, 0, 1));
		filter.push_back(
		    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)));
#endif
	}
	filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

	struct sock_fprog prog = {
	    .len = static_cast<unsigned short>(filter.size()),
	    .filter = filter.data(),
	};
	CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0);
}

static int openHighFd(int secret_fd) {
	constexpr rlim_t kPreferredHighFd = 1100;
	constexpr rlim_t kDesiredNofile = 1200;

	struct rlimit lim {};
	CHECK(getrlimit(RLIMIT_NOFILE, &lim) == 0);

	if (lim.rlim_cur != RLIM_INFINITY && lim.rlim_cur < kDesiredNofile) {
		rlim_t target = kDesiredNofile;
		if (lim.rlim_max != RLIM_INFINITY && lim.rlim_max < target) {
			target = lim.rlim_max;
		}
		if (target > lim.rlim_cur) {
			struct rlimit raised = lim;
			raised.rlim_cur = target;
			if (setrlimit(RLIMIT_NOFILE, &raised) == 0) {
				CHECK(getrlimit(RLIMIT_NOFILE, &lim) == 0);
			}
		}
	}

	int start_fd = static_cast<int>(kPreferredHighFd);
	if (lim.rlim_cur != RLIM_INFINITY && lim.rlim_cur <= kPreferredHighFd + 16) {
		/*
		 * Hard RLIMIT_NOFILE is too low to allocate an FD above 1024 (for example,
		 * under a fixed ulimit -n 1024). Pick an unused descriptor near the top of
		 * the active limit while leaving headroom for pipes and /proc/self/fd.
		 */
		if (lim.rlim_cur > 32) {
			start_fd = static_cast<int>(lim.rlim_cur) - 16;
		} else if (lim.rlim_cur > 4) {
			start_fd = static_cast<int>(lim.rlim_cur) - 4;
		} else {
			start_fd = secret_fd;
		}
	}

	for (int candidate = start_fd; candidate > secret_fd + 1; --candidate) {
		if (fcntl(candidate, F_GETFD) == -1 && errno == EBADF) {
			int high_fd = dup2(secret_fd, candidate);
			CHECK(high_fd == candidate);
			return high_fd;
		}
	}

	int fallback_fd = dup(secret_fd);
	CHECK(fallback_fd > STDERR_FILENO && fallback_fd != secret_fd);
	return fallback_fd;
}

static bool writeInspectScript(const std::string& script_path, const std::string& report_path) {
	std::ofstream out(script_path);
	if (!out.is_open()) {
		return false;
	}
	out << "#!/bin/sh\n";
	out << "out=" << report_path << "\n";
	out << "echo RAN > \"$out\"\n";
	out << "for fd in \"$NSJAIL_TEST_FD1\" \"$NSJAIL_TEST_FD2\"; do\n";
	out << "  if [ -e \"/proc/self/fd/$fd\" ]; then\n";
	out << "    target=$(readlink \"/proc/self/fd/$fd\" 2>/dev/null || true)\n";
	out << "    if [ \"$target\" = \"$NSJAIL_TEST_SECRET\" ]; then\n";
	out << "      echo \"LEAK:$fd:$target\" >> \"$out\"\n";
	out << "    fi\n";
	out << "  fi\n";
	out << "done\n";
	out.close();
	return chmod(script_path.c_str(), 0755) == 0;
}

static std::string readFile(const std::string& path) {
	std::ifstream in(path);
	if (!in.is_open()) {
		return "";
	}
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static void runCase(const std::string& tmpdir, TestMode mode) {
	const char* suffix = modeName(mode);
	const std::string script_path = tmpdir + "/mock_pasta_" + suffix + ".sh";
	const std::string report_path = tmpdir + "/report_" + suffix + ".txt";
	const std::string secret_path = tmpdir + "/secret_token.txt";
	{
		std::ofstream s(secret_path);
		s << "TOP_SECRET_FD_CONTENT\n";
	}
	CHECK(writeInspectScript(script_path, report_path));

	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		logs::setLogLevel(logs::ERROR);
		/*
		 * Open two non-O_CLOEXEC descriptors: a low FD and a high FD
		 * (> 1024 when RLIMIT_NOFILE permits, otherwise near rlim_cur).
		 */
		int secret_fd = open(secret_path.c_str(), O_RDONLY);
		CHECK(secret_fd > STDERR_FILENO);
		CHECK((fcntl(secret_fd, F_GETFD) & FD_CLOEXEC) == 0);
		int high_fd = openHighFd(secret_fd);
		CHECK(high_fd > STDERR_FILENO && high_fd != secret_fd);
		CHECK((fcntl(high_fd, F_GETFD) & FD_CLOEXEC) == 0);

		CHECK(setenv("NSJAIL_PASTA_PATH", script_path.c_str(), 1) == 0);
		CHECK(setenv("NSJAIL_TEST_SECRET", secret_path.c_str(), 1) == 0);
		CHECK(setenv("NSJAIL_TEST_FD1", std::to_string(secret_fd).c_str(), 1) == 0);
		CHECK(setenv("NSJAIL_TEST_FD2", std::to_string(high_fd).c_str(), 1) == 0);
		if (mode == TestMode::kCloseRangeBlocked) {
			installSeccompFilter(/*also_block_open_dir=*/false);
		} else if (mode == TestMode::kBothBlocked) {
			installSeccompFilter(/*also_block_open_dir=*/true);
		}

		nsj_t nsj{};
		nsj.njc.set_clone_newnet(true);
		nsj.njc.mutable_user_net()->set_backend(nsjail::NsJailConfig_UserNet_Backend_PASTA);
		nsj.njc.mutable_user_net()->mutable_pasta();
		nsj.pids[getpid()].pasta_pid = -1;

		bool ok = net::initParent(&nsj, getpid(), -1);
		if (nsj.pids[getpid()].pasta_pid > 0) {
			waitpid(nsj.pids[getpid()].pasta_pid, nullptr, 0);
		}
		_exit(ok ? 0 : 10);
	}

	int status = 0;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status));
	int code = WEXITSTATUS(status);
	std::string report = readFile(report_path);

	if (mode == TestMode::kBothBlocked) {
		if (code != 10 || !report.empty()) {
			fprintf(stderr,
			    "FAIL: expected fail-closed when both close_range and /proc/self/fd "
			    "fail (exit=%d, report=%s)\n",
			    code, report.c_str());
			abort();
		}
	} else {
		CHECK(code == 0);
		CHECK(report.find("RAN") != std::string::npos);
		if (report.find("LEAK:") != std::string::npos) {
			fprintf(stderr, "FAIL: leaked FDs to pasta (%s):\n%s\n", suffix,
			    report.c_str());
			abort();
		}
	}
}

int main() {
	char dir_tmpl[] = "/tmp/nsjail_pasta_fd_XXXXXX";
	char* dir = mkdtemp(dir_tmpl);
	CHECK(dir != nullptr);

	runCase(dir, TestMode::kBaseline);
	runCase(dir, TestMode::kCloseRangeBlocked);
	runCase(dir, TestMode::kBothBlocked);

	unlink((std::string(dir) + "/mock_pasta_baseline.sh").c_str());
	unlink((std::string(dir) + "/report_baseline.txt").c_str());
	unlink((std::string(dir) + "/mock_pasta_fallback.sh").c_str());
	unlink((std::string(dir) + "/report_fallback.txt").c_str());
	unlink((std::string(dir) + "/mock_pasta_failclosed.sh").c_str());
	unlink((std::string(dir) + "/report_failclosed.txt").c_str());
	unlink((std::string(dir) + "/secret_token.txt").c_str());
	rmdir(dir);
	printf("pasta_fd_cloexec_test: passed\n");
	return 0;
}

#else
int main() {
	printf("pasta_fd_cloexec_test: skipped (no __NR_close_range)\n");
	return 0;
}
#endif
