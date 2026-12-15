#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "logs.h"
#include "nsjail.h"
#include "subproc.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static pid_t waitpidRetry(pid_t pid, int* status) {
	pid_t res;
	do {
		res = waitpid(pid, status, 0);
	} while (res == -1 && errno == EINTR);
	return res;
}

static void registerChildForTest(nsj_t* nsj, pid_t pid) {
	pids_t p = {};
	p.pid = pid;
	p.start = time(nullptr);
	p.pidfd = -1;
	p.remote_txt = "127.0.0.1:12345";
	p.pid_syscall_fd = -1;
	p.pasta_pid = -1;
	p.nstun = nullptr;
	nsj->pids.emplace(pid, p);
}

static void testReapProcClearsStalePipePid() {
	nsj_t nsj = {};
	nsj.njc.set_use_cgroupv2(false);

	pid_t exited_pid = fork();
	CHECK(exited_pid >= 0);
	if (exited_pid == 0) {
		_exit(0);
	}

	/* Wait until the child becomes a reapable zombie without reaping it yet. */
	siginfo_t si = {};
	for (;;) {
		si = {};
		int rc = waitid(P_PID, static_cast<id_t>(exited_pid), &si, WEXITED | WNOWAIT);
		if (rc == 0) {
			break;
		}
		CHECK(errno == EINTR);
	}

	const pid_t unrelated_pid = exited_pid + 100000;
	registerChildForTest(&nsj, exited_pid);
	nsj.pipes.push_back({
	    .sock_fd = 100,
	    .pipe_in = 101,
	    .pipe_out = 102,
	    .pid = exited_pid,
	});
	nsj.pipes.push_back({
	    .sock_fd = 200,
	    .pipe_in = 201,
	    .pipe_out = 202,
	    .pid = unrelated_pid,
	});

	(void)subproc::reapProc(&nsj);

	CHECK(nsj.pids.empty());
	CHECK(nsj.pipes.size() == 2);
	CHECK(nsj.pipes[0].pid == -1);
	CHECK(nsj.pipes[1].pid == unrelated_pid);
}

static void testKillAndReapAllClearsPipePid() {
	nsj_t nsj = {};
	nsj.njc.set_use_cgroupv2(false);

	pid_t child_pid = fork();
	CHECK(child_pid >= 0);
	if (child_pid == 0) {
		for (;;) {
			pause();
		}
	}

	registerChildForTest(&nsj, child_pid);
	nsj.pipes.push_back({
	    .sock_fd = 300,
	    .pipe_in = 301,
	    .pipe_out = 302,
	    .pid = child_pid,
	});

	subproc::killAndReapAll(&nsj, SIGKILL);

	CHECK(nsj.pids.empty());
	CHECK(nsj.pipes.size() == 1);
	CHECK(nsj.pipes[0].pid == -1);
}

static uint16_t reserveLoopbackPort() {
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(fd >= 0);
	int one = 1;
	CHECK(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) == 0);

	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	CHECK(bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);

	socklen_t len = sizeof(addr);
	CHECK(getsockname(fd, reinterpret_cast<struct sockaddr*>(&addr), &len) == 0);
	const uint16_t port = ntohs(addr.sin_port);
	CHECK(port != 0);
	close(fd);
	return port;
}

static bool readFdFlags(pid_t pid, const char* fd_name, unsigned long* flags_out) {
	std::string path = "/proc/" + std::to_string(pid) + "/fdinfo/" + std::string(fd_name);
	FILE* f = fopen(path.c_str(), "re");
	if (f == nullptr) {
		return false;
	}
	char line[256];
	bool found = false;
	while (fgets(line, sizeof(line), f) != nullptr) {
		unsigned long val = 0;
		if (sscanf(line, "flags: %lo", &val) == 1) {
			*flags_out = val;
			found = true;
			break;
		}
	}
	fclose(f);
	return found;
}

static void verifyAllListenPipesAreCloexec(pid_t nsjail_pid) {
	std::string fd_dir_path = "/proc/" + std::to_string(nsjail_pid) + "/fd";
	DIR* dir = opendir(fd_dir_path.c_str());
	CHECK(dir != nullptr);

	size_t pipe_count = 0;
	while (struct dirent* ent = readdir(dir)) {
		if (ent->d_name[0] == '.') {
			continue;
		}
		int fd_num = atoi(ent->d_name);
		if (fd_num < 3) {
			continue;
		}
		std::string link_path = fd_dir_path + "/" + ent->d_name;
		char target[PATH_MAX];
		ssize_t n = readlink(link_path.c_str(), target, sizeof(target) - 1);
		if (n < 0) {
			continue;
		}
		target[n] = '\0';
		if (strncmp(target, "pipe:[", 6) != 0) {
			continue;
		}
		unsigned long flags = 0;
		CHECK(readFdFlags(nsjail_pid, ent->d_name, &flags));
		if ((flags & O_CLOEXEC) == 0) {
			fprintf(stderr, "Pipe fd %d (%s) missing O_CLOEXEC: flags=0%lo\n", fd_num,
			    target, flags);
		}
		CHECK((flags & O_CLOEXEC) != 0);
		pipe_count++;
	}
	closedir(dir);

	/* Both parent-side ends (in[1] and out[0]) for the active connection must be present. */
	CHECK(pipe_count >= 2);
}

static void testLiveListenModePipesAreCloexec(const char* nsjail_bin) {
	const uint16_t port = reserveLoopbackPort();
	const std::string port_str = std::to_string(port);

	pid_t nsjail_pid = fork();
	CHECK(nsjail_pid >= 0);
	if (nsjail_pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			(void)dup2(devnull, STDIN_FILENO);
			(void)dup2(devnull, STDOUT_FILENO);
			(void)dup2(devnull, STDERR_FILENO);
		}
		for (int fd = 3; fd < 1024; ++fd) {
			close(fd);
		}
		const char* const argv[] = {
		    nsjail_bin,
		    "-q",
		    "-Ml",
		    "--bindhost",
		    "127.0.0.1",
		    "--port",
		    port_str.c_str(),
		    "--disable_clone_newuser",
		    "--disable_clone_newnet",
		    "--disable_clone_newcgroup",
		    "--disable_clone_newns",
		    "--disable_clone_newpid",
		    "--disable_clone_newipc",
		    "--disable_clone_newuts",
		    "--disable_proc",
		    "--",
		    "/bin/sh",
		    "-c",
		    "echo READY; read line",
		    nullptr,
		};
		execv(nsjail_bin, const_cast<char* const*>(argv));
		_exit(127);
	}

	struct ChildGuard {
		pid_t pid;
		~ChildGuard() {
			if (pid > 0) {
				(void)kill(pid, SIGKILL);
				int st = 0;
				(void)waitpidRetry(pid, &st);
			}
		}
	} guard{nsjail_pid};

	int conn = -1;
	struct sockaddr_in dst = {};
	dst.sin_family = AF_INET;
	dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	dst.sin_port = htons(port);

	for (int attempt = 0; attempt < 100; ++attempt) {
		int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(fd >= 0);
		if (connect(fd, reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst)) == 0) {
			conn = fd;
			break;
		}
		close(fd);
		usleep(20000);
	}
	CHECK(conn >= 0);

	std::string banner;
	char buf[64];
	while (banner.find("READY\n") == std::string::npos) {
		struct pollfd pfd = {.fd = conn, .events = POLLIN, .revents = 0};
		int pr = poll(&pfd, 1, 5000);
		CHECK(pr > 0);
		ssize_t n = read(conn, buf, sizeof(buf));
		CHECK(n > 0);
		banner.append(buf, static_cast<size_t>(n));
	}

	verifyAllListenPipesAreCloexec(nsjail_pid);

	const char* bye = "bye\n";
	CHECK(write(conn, bye, strlen(bye)) == static_cast<ssize_t>(strlen(bye)));
	close(conn);

	CHECK(kill(nsjail_pid, SIGTERM) == 0);
	int status = 0;
	CHECK(waitpidRetry(nsjail_pid, &status) == nsjail_pid);
	guard.pid = -1;
}

int main(int argc, char* argv[]) {
	const char* nsjail_bin = (argc >= 2) ? argv[1] : "./nsjail";
	logs::setLogLevel(logs::FATAL);

	testReapProcClearsStalePipePid();
	testKillAndReapAllClearsPipePid();
	testLiveListenModePipesAreCloexec(nsjail_bin);

	puts("listen_pipe_safety_test: passed");
	return 0;
}
