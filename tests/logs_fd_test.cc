#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <string>

#include "logs.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

size_t countOpenFds() {
	DIR* dir = opendir("/proc/self/fd");
	CHECK(dir != nullptr);
	size_t count = 0;
	while (const auto* entry = readdir(dir)) {
		if (entry->d_name[0] != '.') {
			count++;
		}
	}
	closedir(dir);
	return count;
}

void assertFdClosed(int fd) {
	errno = 0;
	CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
}

void assertFdCloexec(int fd) {
	int flags = fcntl(fd, F_GETFD);
	CHECK(flags != -1 && (flags & FD_CLOEXEC) != 0);
}

std::string readFile(const std::string& path) {
	int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
	CHECK(fd >= 0);
	std::string out;
	char buf[512];
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		CHECK(n >= 0);
		if (n == 0) {
			break;
		}
		out.append(buf, static_cast<size_t>(n));
	}
	close(fd);
	return out;
}

template <typename Fn>
void runInChild(const char* name, Fn fn) {
	fflush(nullptr);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		fn();
		_exit(0);
	}
	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "FAIL: %s (status=0x%x)\n", name, status);
		exit(1);
	}
}

void testLogFileClosedStdinStderr(const std::string& log_path) {
	CHECK(close(STDIN_FILENO) == 0);
	CHECK(close(STDERR_FILENO) == 0);

	logs::logFile(log_path, STDERR_FILENO);
	int lfd = logs::logFd();
	CHECK(lfd > STDERR_FILENO);
	assertFdCloexec(lfd);
	int fl = fcntl(lfd, F_GETFL);
	CHECK(fl != -1 && (fl & O_ACCMODE) == O_WRONLY && (fl & O_APPEND) != 0);
	assertFdClosed(STDIN_FILENO);
	assertFdClosed(STDERR_FILENO);
}

void testLogFileAllStdioClosed(const std::string& log_path) {
	CHECK(close(STDIN_FILENO) == 0);
	CHECK(close(STDOUT_FILENO) == 0);
	CHECK(close(STDERR_FILENO) == 0);

	logs::logFile(log_path, STDERR_FILENO);
	int lfd = logs::logFd();
	CHECK(lfd > STDERR_FILENO);
	assertFdCloexec(lfd);
	int fl = fcntl(lfd, F_GETFL);
	CHECK(fl != -1 && (fl & O_ACCMODE) == O_WRONLY);
	assertFdClosed(STDIN_FILENO);
	assertFdClosed(STDOUT_FILENO);
	assertFdClosed(STDERR_FILENO);
}

void testLogFdClosedStdinStdout(const std::string& log_path) {
	int raw_fd = open(log_path.c_str(), O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0640);
	CHECK(raw_fd > STDERR_FILENO);
	CHECK(close(STDIN_FILENO) == 0);
	CHECK(close(STDOUT_FILENO) == 0);

	logs::logFile("", raw_fd);
	int lfd = logs::logFd();
	CHECK(lfd > STDERR_FILENO);
	CHECK(lfd != raw_fd);
	assertFdCloexec(lfd);
	assertFdClosed(STDIN_FILENO);
	assertFdClosed(STDOUT_FILENO);
	close(raw_fd);
}

void testLogStderrLevelDoesNotOccupyStdio(
    const std::string& log_path, const std::string& err_path, bool stderr_first) {
	int err_fd = open(err_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0640);
	CHECK(err_fd >= 0);
	CHECK(dup2(err_fd, STDERR_FILENO) == STDERR_FILENO);
	close(err_fd);

	CHECK(close(STDIN_FILENO) == 0);
	CHECK(close(STDOUT_FILENO) == 0);

	if (stderr_first) {
		CHECK(logs::setLogStderrLevel(logs::INFO));
		logs::logFile(log_path, STDERR_FILENO);
	} else {
		logs::logFile(log_path, STDERR_FILENO);
		CHECK(logs::setLogStderrLevel(logs::INFO));
	}

	CHECK(logs::logFd() > STDERR_FILENO);
	assertFdCloexec(logs::logFd());
	assertFdClosed(STDIN_FILENO);
	assertFdClosed(STDOUT_FILENO);

	int client_pipe[2];
	CHECK(pipe2(client_pipe, O_CLOEXEC) == 0);
	int read_end = fcntl(client_pipe[0], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
	CHECK(read_end > STDERR_FILENO);
	close(client_pipe[0]);
	if (client_pipe[1] != STDOUT_FILENO) {
		CHECK(dup2(client_pipe[1], STDOUT_FILENO) == STDOUT_FILENO);
		close(client_pipe[1]);
	}

	logs::setLogLevel(logs::INFO);
	LOG_I("LOGS_FD_TEST_MARKER");
	close(STDOUT_FILENO);

	char buf[64];
	ssize_t n = read(read_end, buf, sizeof(buf));
	close(read_end);
	CHECK(n == 0);

	logs::closeLogStderr();
}

void testRepeatedLogFileDoesNotLeak(const std::string& log_path) {
	CHECK(close(STDIN_FILENO) == 0);
	CHECK(close(STDOUT_FILENO) == 0);

	logs::logFile(log_path, STDERR_FILENO);
	size_t baseline = countOpenFds();
	for (int i = 0; i < 8; i++) {
		logs::logFile(log_path, STDERR_FILENO);
		CHECK(logs::logFd() > STDERR_FILENO);
		assertFdClosed(STDIN_FILENO);
		assertFdClosed(STDOUT_FILENO);
	}
	CHECK(countOpenFds() == baseline);
}

void testClosedFallbackDoesNotReuseStdio() {
	CHECK(close(STDERR_FILENO) == 0);
	logs::logFile("", STDERR_FILENO);
	CHECK(logs::logFd() == -1);
	assertFdClosed(STDERR_FILENO);

	int client_pipe[2];
	CHECK(pipe2(client_pipe, O_CLOEXEC) == 0);
	int read_end = fcntl(client_pipe[0], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
	CHECK(read_end > STDERR_FILENO);
	close(client_pipe[0]);
	if (client_pipe[1] != STDERR_FILENO) {
		CHECK(dup2(client_pipe[1], STDERR_FILENO) == STDERR_FILENO);
		close(client_pipe[1]);
	}

	logs::setLogLevel(logs::INFO);
	LOG_I("SHOULD_NOT_WRITE_TO_REUSED_STDERR");
	close(STDERR_FILENO);

	char buf[64];
	ssize_t n = read(read_end, buf, sizeof(buf));
	close(read_end);
	CHECK(n == 0);
}

void testFatalStillExitsWhenLogDisabled() {
	fflush(nullptr);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(close(STDERR_FILENO) == 0);
		logs::logFile("", STDERR_FILENO);
		CHECK(logs::logFd() == -1);
		LOG_F("fatal with closed stderr");
		_exit(0);
	}
	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0xff);
}

}  // namespace

int main(int argc, char** argv) {
	if (argc == 2 && strcmp(argv[1], "--check-ctor") == 0) {
		CHECK(logs::logFd() > STDERR_FILENO);
		assertFdCloexec(logs::logFd());
		assertFdClosed(STDIN_FILENO);
		assertFdClosed(STDOUT_FILENO);
		return 0;
	}

	runInChild("ctor_closed_stdin_stdout", [&]() {
		CHECK(close(STDIN_FILENO) == 0);
		CHECK(close(STDOUT_FILENO) == 0);
		execl("/proc/self/exe", argv[0], "--check-ctor", nullptr);
		_exit(127);
	});

	char dir_tmpl[] = "/tmp/nsjail-logs-fd-test.XXXXXX";
	char* dir = mkdtemp(dir_tmpl);
	CHECK(dir != nullptr);
	std::string base(dir);
	std::string log1 = base + "/log1";
	std::string log2 = base + "/log2";
	std::string log3 = base + "/log3";
	std::string log4 = base + "/log4";
	std::string err4 = base + "/err4";
	std::string log5 = base + "/log5";
	std::string err5 = base + "/err5";

	runInChild("closed_stdin_stderr", [&]() { testLogFileClosedStdinStderr(log1); });
	runInChild("all_stdio_closed", [&]() { testLogFileAllStdioClosed(log2); });
	runInChild("log_fd_closed_stdin_stdout", [&]() { testLogFdClosedStdinStdout(log3); });
	runInChild("stderr_level_after_logfile",
	    [&]() { testLogStderrLevelDoesNotOccupyStdio(log4, err4, /* stderr_first= */ false); });
	CHECK(readFile(log4).find("LOGS_FD_TEST_MARKER") != std::string::npos);
	CHECK(readFile(err4).find("LOGS_FD_TEST_MARKER") != std::string::npos);

	runInChild("stderr_level_before_logfile",
	    [&]() { testLogStderrLevelDoesNotOccupyStdio(log5, err5, /* stderr_first= */ true); });
	CHECK(readFile(log5).find("LOGS_FD_TEST_MARKER") != std::string::npos);
	CHECK(readFile(err5).find("LOGS_FD_TEST_MARKER") != std::string::npos);

	runInChild("repeated_logfile_no_leak", [&]() { testRepeatedLogFileDoesNotLeak(log1); });
	runInChild("closed_fallback_no_reuse", []() { testClosedFallbackDoesNotReuseStdio(); });
	testFatalStillExitsWhenLogDisabled();

	unlink(log1.c_str());
	unlink(log2.c_str());
	unlink(log3.c_str());
	unlink(log4.c_str());
	unlink(err4.c_str());
	unlink(log5.c_str());
	unlink(err5.c_str());
	rmdir(base.c_str());

	puts("logs_fd_test: passed");
	return 0;
}
