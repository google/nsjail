#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <fstream>
#include <memory>
#include <string>
#include <vector>

#include "cmdline.h"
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

static std::unique_ptr<nsj_t> parseCmdline(const std::vector<std::string>& args) {
	std::vector<std::string> storage;
	storage.reserve(args.size() + 1);
	storage.push_back("nsjail");
	for (const auto& a : args) {
		storage.push_back(a);
	}
	std::vector<char*> argv;
	argv.reserve(storage.size() + 1);
	for (auto& s : storage) {
		argv.push_back(s.data());
	}
	argv.push_back(nullptr);

	optind = 0;
	opterr = 0;
	auto nsj = cmdline::parseArgs(static_cast<int>(storage.size()), argv.data());
	CHECK(nsj != nullptr);
	return nsj;
}

static bool writeMockPastaScript(const std::string& script_path, const std::string& pid_file) {
	std::ofstream out(script_path);
	if (!out.is_open()) {
		return false;
	}
	out << "#!/bin/sh\n";
	out << "echo $$ > " << pid_file << "\n";
	out << "exec sleep 30\n";
	out.close();
	return chmod(script_path.c_str(), 0755) == 0;
}

static pid_t readPidFile(const std::string& pid_file) {
	for (int i = 0; i < 100; ++i) {
		std::ifstream in(pid_file);
		pid_t p = -1;
		if (in >> p && p > 0) {
			return p;
		}
		usleep(10000);
	}
	return -1;
}

static bool isPidGone(pid_t pid) {
	for (int i = 0; i < 50; ++i) {
		if (kill(pid, 0) == -1 && errno == ESRCH) {
			return true;
		}
		usleep(10000);
	}
	return false;
}

static void testChildErrorRollback(int devnull) {
	auto nsj = parseCmdline({
	    "-q",
	    "-Mo",
	    "--max_conns",
	    "1",
	    "--rlimit_as",
	    "inf",
	    "--disable_clone_newnet",
	    "--disable_clone_newuser",
	    "--disable_clone_newns",
	    "--disable_clone_newpid",
	    "--disable_clone_newipc",
	    "--disable_clone_newuts",
	    "--disable_clone_newcgroup",
	    "--disable_proc",
	    "--",
	    "/nonexistent/nsjail_subproc_cleanup_missing_bin",
	});

	pid_t rv = subproc::runChild(nsj.get(), -1, devnull, devnull, devnull);
	CHECK(rv == -1);
	if (subproc::countProc(nsj.get()) != 0) {
		fprintf(stderr,
		    "FAIL: leaked child entry in nsj->pids after kSubprocErrorChar "
		    "(countProc=%d)\n",
		    subproc::countProc(nsj.get()));
		abort();
	}
	CHECK(waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);

	/* Verify max_conns=1 slot is immediately reusable after the failed launch. */
	nsj->njc.mutable_exec_bin()->set_path("/bin/true");
	nsj->argv = {"/bin/true"};
	pid_t ok_pid = subproc::runChild(nsj.get(), -1, devnull, devnull, devnull);
	CHECK(ok_pid > 0);
	CHECK(subproc::countProc(nsj.get()) == 1);
	for (int i = 0; i < 200 && subproc::countProc(nsj.get()) > 0; ++i) {
		subproc::reapProc(nsj.get());
		usleep(10000);
	}
	CHECK(subproc::countProc(nsj.get()) == 0);
	fprintf(stderr, "PASS: testChildErrorRollback\n");
}

static void testNetInitFailureCleansPastaAndChild(int devnull, const std::string& tmpdir) {
	const std::string script_path = tmpdir + "/mock_pasta_net.sh";
	const std::string pid_file = tmpdir + "/pasta_net.pid";
	CHECK(writeMockPastaScript(script_path, pid_file));
	CHECK(setenv("NSJAIL_PASTA_PATH", script_path.c_str(), 1) == 0);

	auto nsj = parseCmdline({
	    "-q",
	    "-Mo",
	    "--max_conns",
	    "1",
	    "--rlimit_as",
	    "inf",
	    "--disable_clone_newuser",
	    "--disable_clone_newns",
	    "--disable_clone_newpid",
	    "--disable_clone_newipc",
	    "--disable_clone_newuts",
	    "--disable_clone_newcgroup",
	    "--disable_proc",
	    "--iface_own",
	    "nsjail_nonexistent_if0",
	    "--",
	    "/bin/true",
	});
	nsj->njc.mutable_user_net()->set_backend(nsjail::NsJailConfig_UserNet_Backend_PASTA);
	nsj->njc.mutable_user_net()->mutable_pasta();

	pid_t rv = subproc::runChild(nsj.get(), -1, devnull, devnull, devnull);
	if (rv == -1 && (errno == EPERM || errno == EACCES)) {
		fprintf(stderr, "SKIP: testNetInitFailureCleansPastaAndChild (no CLONE_NEWNET)\n");
		unsetenv("NSJAIL_PASTA_PATH");
		return;
	}
	CHECK(rv == -1);
	if (subproc::countProc(nsj.get()) != 0) {
		fprintf(stderr,
		    "FAIL: leaked child entry after net::initParent failure (countProc=%d)\n",
		    subproc::countProc(nsj.get()));
		abort();
	}
	CHECK(waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);

	pid_t pasta_pid = readPidFile(pid_file);
	if (pasta_pid > 0 && !isPidGone(pasta_pid)) {
		fprintf(stderr, "FAIL: leaked pasta helper pid=%d after net::initParent failure\n",
		    pasta_pid);
		kill(pasta_pid, SIGKILL);
		abort();
	}
	unsetenv("NSJAIL_PASTA_PATH");
	fprintf(stderr, "PASS: testNetInitFailureCleansPastaAndChild\n");
}

static void testUserInitFailureCleansPastaAndChild(int devnull, const std::string& tmpdir) {
	const std::string script_path = tmpdir + "/mock_pasta_user.sh";
	const std::string pid_file = tmpdir + "/pasta_user.pid";
	CHECK(writeMockPastaScript(script_path, pid_file));
	CHECK(setenv("NSJAIL_PASTA_PATH", script_path.c_str(), 1) == 0);

	auto nsj = parseCmdline({
	    "-q",
	    "-Mo",
	    "--max_conns",
	    "1",
	    "--rlimit_as",
	    "inf",
	    "--disable_clone_newns",
	    "--disable_clone_newpid",
	    "--disable_clone_newipc",
	    "--disable_clone_newuts",
	    "--disable_clone_newcgroup",
	    "--disable_proc",
	    "--",
	    "/bin/true",
	});
	nsj->njc.mutable_user_net()->set_backend(nsjail::NsJailConfig_UserNet_Backend_PASTA);
	nsj->njc.mutable_user_net()->mutable_pasta();
	/* Overlapping UID maps force /proc/<pid>/uid_map write() to fail with EINVAL. */
	nsj->uids.clear();
	nsj->uids.push_back({.inside_id = 0, .outside_id = 0, .count = 1, .is_newidmap = false});
	nsj->uids.push_back({.inside_id = 0, .outside_id = 1, .count = 1, .is_newidmap = false});

	pid_t rv = subproc::runChild(nsj.get(), -1, devnull, devnull, devnull);
	if (rv == -1 && (errno == EPERM || errno == EACCES)) {
		fprintf(stderr, "SKIP: testUserInitFailureCleansPastaAndChild (no namespaces)\n");
		unsetenv("NSJAIL_PASTA_PATH");
		return;
	}
	CHECK(rv == -1);
	if (subproc::countProc(nsj.get()) != 0) {
		fprintf(stderr,
		    "FAIL: leaked child entry after user::initNsFromParent failure "
		    "(countProc=%d)\n",
		    subproc::countProc(nsj.get()));
		abort();
	}
	CHECK(waitpid(-1, nullptr, WNOHANG) == -1 && errno == ECHILD);

	pid_t pasta_pid = readPidFile(pid_file);
	if (pasta_pid > 0 && !isPidGone(pasta_pid)) {
		fprintf(stderr,
		    "FAIL: leaked pasta helper pid=%d after user::initNsFromParent failure\n",
		    pasta_pid);
		kill(pasta_pid, SIGKILL);
		abort();
	}
	unsetenv("NSJAIL_PASTA_PATH");
	fprintf(stderr, "PASS: testUserInitFailureCleansPastaAndChild\n");
}

int main() {
	logs::setLogLevel(logs::ERROR);
	int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
	CHECK(devnull >= 0);

	char dir_tmpl[] = "/tmp/nsjail_subproc_cleanup_XXXXXX";
	char* dir = mkdtemp(dir_tmpl);
	CHECK(dir != nullptr);

	testChildErrorRollback(devnull);
	testNetInitFailureCleansPastaAndChild(devnull, dir);
	testUserInitFailureCleansPastaAndChild(devnull, dir);

	close(devnull);
	unlink((std::string(dir) + "/mock_pasta_net.sh").c_str());
	unlink((std::string(dir) + "/pasta_net.pid").c_str());
	unlink((std::string(dir) + "/mock_pasta_user.sh").c_str());
	unlink((std::string(dir) + "/pasta_user.pid").c_str());
	rmdir(dir);
	printf("subproc_cleanup_test: passed\n");
	return 0;
}
