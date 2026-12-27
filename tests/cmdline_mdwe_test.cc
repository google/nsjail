#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <memory>
#include <string>
#include <vector>

#include "cmdline.h"
#include "config.h"
#include "logs.h"
#include "missing_defs.h"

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
	return cmdline::parseArgs(static_cast<int>(storage.size()), argv.data());
}

static void writeAll(int fd, const char* data, size_t len) {
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			CHECK(n >= 0);
		}
		CHECK(n > 0);
		off += static_cast<size_t>(n);
	}
}

static pid_t waitpidRetry(pid_t pid, int* status) {
	pid_t res;
	do {
		res = waitpid(pid, status, 0);
	} while (res == -1 && errno == EINTR);
	return res;
}

struct TempFile {
	std::string path;
	explicit TempFile(std::string p) : path(std::move(p)) {}
	~TempFile() {
		if (!path.empty()) {
			unlink(path.c_str());
		}
	}
	TempFile(const TempFile&) = delete;
	TempFile& operator=(const TempFile&) = delete;
};

static std::string tempPathTemplate() {
	const char* tmpdir = getenv("TMPDIR");
	if (tmpdir == nullptr || tmpdir[0] == '\0') {
		tmpdir = "/tmp";
	}
	return std::string(tmpdir) + "/nsjail-cmdline-mdwe-XXXXXX";
}

static TempFile writeTempConfig(const std::string& content) {
	std::string path = tempPathTemplate();
	int fd = mkstemp(path.data());
	CHECK(fd >= 0);
	writeAll(fd, content.data(), content.size());
	CHECK(close(fd) == 0);
	return TempFile(std::move(path));
}

static int runNsjailCapture(const char* nsjail_bin, const std::vector<std::string>& args,
    std::string* stderr_output) {
	std::vector<std::string> storage;
	storage.reserve(args.size() + 1);
	storage.push_back(nsjail_bin);
	for (const auto& a : args) {
		storage.push_back(a);
	}
	std::vector<char*> argv;
	argv.reserve(storage.size() + 1);
	for (auto& s : storage) {
		argv.push_back(s.data());
	}
	argv.push_back(nullptr);

	int stderr_pipe[2];
	if (stderr_output != nullptr) {
		CHECK(pipe(stderr_pipe) == 0);
	}
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		if (stderr_output != nullptr) {
			close(stderr_pipe[0]);
			if (stderr_pipe[1] != STDERR_FILENO) {
				int fd;
				do {
					fd = dup2(stderr_pipe[1], STDERR_FILENO);
				} while (fd == -1 && errno == EINTR);
				if (fd == -1) {
					_exit(127);
				}
				close(stderr_pipe[1]);
			}
		}
		execv(nsjail_bin, argv.data());
		perror("execv(nsjail)");
		_exit(127);
	}

	if (stderr_output != nullptr) {
		close(stderr_pipe[1]);
		stderr_output->clear();
		char buf[4096];
		for (;;) {
			ssize_t n = read(stderr_pipe[0], buf, sizeof(buf));
			if (n == -1 && errno == EINTR) {
				continue;
			}
			CHECK(n >= 0);
			if (n == 0) {
				break;
			}
			stderr_output->append(buf, static_cast<size_t>(n));
		}
		close(stderr_pipe[0]);
	}

	int status = 0;
	CHECK(waitpidRetry(pid, &status) == pid);
	CHECK(WIFEXITED(status));
	return WEXITSTATUS(status);
}

static int runNsjail(const char* nsjail_bin, const std::vector<std::string>& args) {
	return runNsjailCapture(nsjail_bin, args, nullptr);
}

static void verifyMdweEnforced() {
	const long page_size = sysconf(_SC_PAGESIZE);
	CHECK(page_size > 0);
	const size_t len = static_cast<size_t>(page_size);

	/* (a) PR_GET_MDWE reports PR_MDWE_REFUSE_EXEC_GAIN */
	int mdwe = prctl(PR_GET_MDWE, 0UL, 0UL, 0UL, 0UL);
	CHECK(mdwe >= 0);
	CHECK((static_cast<unsigned long>(mdwe) & PR_MDWE_REFUSE_EXEC_GAIN) != 0);

	/* (b) mmap(PROT_WRITE | PROT_EXEC) fails with EACCES */
	errno = 0;
	void* wx = mmap(nullptr, len, PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(wx == MAP_FAILED);
	CHECK(errno == EACCES);

	errno = 0;
	void* rwx = mmap(
	    nullptr, len, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(rwx == MAP_FAILED);
	CHECK(errno == EACCES);

	/* (c) mmap(PROT_READ | PROT_WRITE) -> mprotect(PROT_READ | PROT_EXEC) fails with EACCES */
	void* rw = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(rw != MAP_FAILED);
	errno = 0;
	int mp_res = mprotect(rw, len, PROT_READ | PROT_EXEC);
	CHECK(mp_res == -1);
	CHECK(errno == EACCES);
	CHECK(munmap(rw, len) == 0);

	/* (d) prctl(PR_SET_MDWE, 0, ...) fails with EPERM (one-way lock) */
	errno = 0;
	int clr_res = prctl(PR_SET_MDWE, 0UL, 0UL, 0UL, 0UL);
	CHECK(clr_res == -1);
	CHECK(errno == EPERM);
}

static void probeMdweDisabled() {
	int mdwe = prctl(PR_GET_MDWE, 0UL, 0UL, 0UL, 0UL);
	CHECK(mdwe == 0);
}

static void probeMdweEnabled() {
	verifyMdweEnforced();

	/* (e) MDWE is inherited across fork() into a child process */
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		verifyMdweEnforced();
		_exit(0);
	}
	int status = 0;
	CHECK(waitpidRetry(pid, &status) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void testOomScoreAdjParsing() {
	auto nsj = parseCmdline({"-Mo", "--disable_proc", "--", "/bin/true"});
	CHECK(nsj != nullptr);
	CHECK(!nsj->njc.has_oom_score_adj());

	for (const char* content : {"name: \"oom-omitted\"\n", "{\"name\": \"oom-omitted\"}\n"}) {
		TempFile file = writeTempConfig(content);
		nsj_t parsed{};
		CHECK(config::parseFile(&parsed, file.path.c_str()));
		CHECK(!parsed.njc.has_oom_score_adj());
	}

	for (int score : {-1001, -1000, 0, 1000, 1001}) {
		const std::string value = std::to_string(score);
		const bool valid = score >= -1000 && score <= 1000;
		nsj = parseCmdline({"-Mo", "--disable_proc", "--oom_score_adj", value, "--", "/bin/true"});
		CHECK((nsj != nullptr) == valid);
		if (valid) {
			CHECK(nsj->njc.has_oom_score_adj());
			CHECK(nsj->njc.oom_score_adj() == score);
		}

		const auto checkConfig = [score, valid](const std::string& content) {
			TempFile file = writeTempConfig(content);
			nsj_t parsed{};
			CHECK(config::parseFile(&parsed, file.path.c_str()) == valid);
			if (valid) {
				CHECK(parsed.njc.has_oom_score_adj());
				CHECK(parsed.njc.oom_score_adj() == score);
			}
		};
		checkConfig("oom_score_adj: " + value + "\n");
		checkConfig("{\"oomScoreAdj\": " + value + "}\n");
	}
}

static void testCmdlineMdweParsing() {
	/* Disabled by default */
	auto nsj = parseCmdline({"-Mo", "--disable_proc", "--", "/bin/true"});
	CHECK(nsj != nullptr);
	CHECK(!nsj->njc.memory_deny_write_execute());

	/* Enabled by --memory_deny_write_execute */
	nsj = parseCmdline(
	    {"-Mo", "--disable_proc", "--memory_deny_write_execute", "--", "/bin/true"});
	CHECK(nsj != nullptr);
	CHECK(nsj->njc.memory_deny_write_execute());

	/* Rejected at startup when combined with --persona_read_implies_exec */
	CHECK(parseCmdline({"-Mo", "--disable_proc", "--memory_deny_write_execute",
		  "--persona_read_implies_exec", "--", "/bin/true"}) == nullptr);
	CHECK(parseCmdline({"-Mo", "--disable_proc", "--persona_read_implies_exec",
		  "--memory_deny_write_execute", "--", "/bin/true"}) == nullptr);
	CHECK(
	    parseCmdline({"-Ml", "--port", "31337", "--disable_proc", "--memory_deny_write_execute",
		"--persona_read_implies_exec", "--", "/bin/true"}) == nullptr);

	/* Rejected when combined across config file and CLI, or within a single config */
	TempFile cfg_mdwe = writeTempConfig("mode: ONCE\nmemory_deny_write_execute: true\n");
	nsj = parseCmdline({"--config", cfg_mdwe.path, "--", "/bin/true"});
	CHECK(nsj != nullptr);
	CHECK(nsj->njc.memory_deny_write_execute());
	CHECK(parseCmdline({"--config", cfg_mdwe.path, "--persona_read_implies_exec", "--",
		  "/bin/true"}) == nullptr);

	TempFile cfg_persona = writeTempConfig("mode: ONCE\npersona_read_implies_exec: true\n");
	CHECK(parseCmdline({"--config", cfg_persona.path, "--memory_deny_write_execute", "--",
		  "/bin/true"}) == nullptr);

	TempFile cfg_both = writeTempConfig(
	    "mode: ONCE\nmemory_deny_write_execute: true\npersona_read_implies_exec: true\n");
	CHECK(parseCmdline({"--config", cfg_both.path, "--", "/bin/true"}) == nullptr);
}

static void testCmdlineBindMountOptions() {
	/* Valid -R specifications */
	{
		auto nsj = parseCmdline({"-Mo", "--disable_proc", "-R", "/src", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/src");
		CHECK(m.is_bind());
		CHECK(!m.rw());
		CHECK(!m.has_options());
	}
	{
		auto nsj =
		    parseCmdline({"-Mo", "--disable_proc", "-R", "/src:", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/src");
		CHECK(!m.rw());
		CHECK(!m.has_options());
	}
	{
		auto nsj = parseCmdline(
		    {"-Mo", "--disable_proc", "-R", "/src::noexec", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/src");
		CHECK(!m.rw());
		CHECK(m.has_options());
		CHECK(m.options() == "noexec");
	}
	{
		auto nsj = parseCmdline({"-Mo", "--disable_proc", "-R",
		    "/src:/dst:noexec,nosuid,nodev,ro", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/dst");
		CHECK(!m.rw());
		CHECK(m.has_options());
		CHECK(m.options() == "noexec,nosuid,nodev,ro");
	}

	/* Valid -B specifications */
	{
		auto nsj =
		    parseCmdline({"-Mo", "--disable_proc", "-B", "/src:", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/src");
		CHECK(m.is_bind());
		CHECK(m.rw());
		CHECK(!m.has_options());
	}
	{
		auto nsj = parseCmdline(
		    {"-Mo", "--disable_proc", "-B", "/src::noexec", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/src");
		CHECK(m.rw());
		CHECK(m.has_options());
		CHECK(m.options() == "noexec");
	}
	{
		auto nsj = parseCmdline({"-Mo", "--disable_proc", "-B",
		    "/src:/dst:rw,noexec,nosuid,nodev", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		const auto& m = nsj->njc.mount(0);
		CHECK(m.src() == "/src");
		CHECK(m.dst() == "/dst");
		CHECK(m.rw());
		CHECK(m.has_options());
		CHECK(m.options() == "rw,noexec,nosuid,nodev");
	}
	{
		auto nsj = parseCmdline(
		    {"-Mo", "--disable_proc", "-B", "/src:/dst:ro", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.mount_size() == 1);
		CHECK(nsj->njc.mount(0).options() == "ro");
	}

	/* -R rejects rw in options */
	const char* const ro_rw_specs[] = {
	    "/src:/dst:rw",
	    "/src::rw",
	    "/src:/dst:noexec,rw",
	    "/src:/dst:rw,ro",
	};
	for (const char* spec : ro_rw_specs) {
		CHECK(parseCmdline({"-Mo", "--disable_proc", "-R", spec, "--", "/bin/true"}) ==
		      nullptr);
	}

	/* Both -R and -B reject malformed colons, empty src, empty or unknown option tokens */
	const char* const bad_specs[] = {
	    "",
	    ":/dst",
	    ":/dst:noexec",
	    "/src:/dst:",
	    "/src::",
	    "/src:/dst:noexec:extra",
	    "/src:/dst::extra",
	    "/src:/dst:noexc",
	    "/src:/dst:nosymfollow",
	    "/src:/dst:size=4194304",
	    "/src:/dst: noexec",
	    "/src:/dst:noexec ",
	    "/src:/dst:,noexec",
	    "/src:/dst:noexec,",
	    "/src:/dst:noexec,,nosuid",
	    "/src:/dst:,",
	};
	for (const char* flag : {"-R", "-B"}) {
		for (const char* spec : bad_specs) {
			CHECK(parseCmdline({"-Mo", "--disable_proc", flag, spec, "--",
				  "/bin/true"}) == nullptr);
		}
	}
}

static void testLiveOomScoreAdjFailClosed(const char* nsjail_bin) {
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		int fd;
		do {
			fd = open("/proc/self/oom_score_adj", O_WRONLY);
		} while (fd == -1 && errno == EINTR);
		if (fd == -1) {
			_exit(errno);
		}
		ssize_t n;
		do {
			n = write(fd, "-1000", 5);
		} while (n == -1 && errno == EINTR);
		_exit(n == -1 ? errno : (n == 5 ? 0 : EIO));
	}
	int status = 0;
	CHECK(waitpidRetry(pid, &status) == pid);
	CHECK(WIFEXITED(status));
	const int probe_rc = WEXITSTATUS(status);
	if (probe_rc == 0) {
		puts("cmdline_mdwe_test: skipping live oom_score_adj fail-closed assertions "
		     "(-1000 write permitted here)");
		return;
	}
	if (probe_rc != EPERM && probe_rc != EACCES) {
		printf("cmdline_mdwe_test: skipping live oom_score_adj fail-closed assertions "
		       "(-1000 probe failed: %s)\n",
		    strerror(probe_rc));
		return;
	}

	std::string dir = tempPathTemplate();
	CHECK(mkdtemp(dir.data()) != nullptr);
	const int chmod_rc = chmod(dir.c_str(), 0777);
	if (chmod_rc != 0) {
		rmdir(dir.c_str());
	}
	CHECK(chmod_rc == 0);
	const std::string marker = dir + "/marker";
	std::vector<std::string> args = {"-q", "-Mo", "--chroot", "/", "-B", dir + ":/tmp",
	    "--user", "99999", "--group", "99999", "--disable_proc"};
	const size_t command_offset = args.size();
	args.insert(args.end(), {"--", "/bin/sh", "-c", ": > /tmp/marker"});
	const int control_rc = runNsjail(nsjail_bin, args);
	const bool control_created_marker = unlink(marker.c_str()) == 0;

	int denied_rc = -1;
	std::string stderr_output;
	if (control_rc == 0 && control_created_marker) {
		args.insert(args.begin() + command_offset, {"--oom_score_adj", "-1000"});
		denied_rc = runNsjailCapture(nsjail_bin, args, &stderr_output);
	}
	struct stat st;
	const bool marker_absent = lstat(marker.c_str(), &st) == -1 && errno == ENOENT;
	if (!marker_absent) {
		unlink(marker.c_str());
	}
	const int rmdir_rc = rmdir(dir.c_str());

	CHECK(control_rc == 0);
	CHECK(control_created_marker);
	const bool has_diagnostic =
	    stderr_output.find("Couldn't set /proc/self/oom_score_adj to '-1000'") != std::string::npos;
	if (denied_rc != 255 || !has_diagnostic || !marker_absent) {
		fprintf(stderr, "cmdline_mdwe_test: denied launch exit=%d, marker absent=%d\n%s",
		    denied_rc, marker_absent, stderr_output.c_str());
	}
	CHECK(denied_rc == 255);
	CHECK(has_diagnostic);
	CHECK(marker_absent);
	CHECK(rmdir_rc == 0);
}

static void testLiveNsjailMdwe(const char* nsjail_bin) {
	/* Incompatible flags fail fast via real nsjail binary regardless of kernel version */
	CHECK(runNsjail(
		  nsjail_bin, {"-q", "-Mo", "--memory_deny_write_execute",
				  "--persona_read_implies_exec", "--chroot", "/", "--user", "99999",
				  "--group", "99999", "--disable_proc", "--", "/bin/true"}) == 255);
	CHECK(runNsjail(nsjail_bin, {"-q", "-Ml", "--port", "0", "--memory_deny_write_execute",
					"--persona_read_implies_exec", "--", "/bin/true"}) == 255);

	/* Check kernel support for PR_GET_MDWE / PR_SET_MDWE (Linux >= 6.3) */
	errno = 0;
	int host_mdwe = prctl(PR_GET_MDWE, 0UL, 0UL, 0UL, 0UL);
	if (host_mdwe == -1 && errno == EINVAL) {
		puts("cmdline_mdwe_test: skipping live kernel MDWE assertions (kernel < 6.3)");
		return;
	}
	CHECK(host_mdwe >= 0);

	char self_path[PATH_MAX];
	CHECK(realpath("/proc/self/exe", self_path) != nullptr);
	const std::string self_bind = std::string(self_path) + ":/tmp/mdwe_probe";

	/* Disabled by default: PR_GET_MDWE == 0 */
	if (host_mdwe == 0) {
		CHECK(runNsjail(
			  nsjail_bin, {"-q", "-Mo", "--chroot", "/", "-T", "/tmp", "-R", self_bind,
					  "--user", "99999", "--group", "99999", "--disable_proc",
					  "--", "/tmp/mdwe_probe", "--mdwe-probe-disabled"}) == 0);
	}

	/* Enabled via CLI: enforces PR_MDWE_REFUSE_EXEC_GAIN, one-way lock, fork inheritance */
	CHECK(runNsjail(nsjail_bin,
		  {"-q", "-Mo", "--chroot", "/", "-T", "/tmp", "-R", self_bind, "--user", "99999",
		      "--group", "99999", "--disable_proc", "--memory_deny_write_execute", "--",
		      "/tmp/mdwe_probe", "--mdwe-probe-enabled"}) == 0);

	/* Enabled via config file: enforces identical MDWE semantics */
	std::string cfg_content = "mode: ONCE\n"
				  "memory_deny_write_execute: true\n"
				  "mount { src: \"/\" dst: \"/\" is_bind: true }\n"
				  "mount { dst: \"/tmp\" fstype: \"tmpfs\" rw: true }\n"
				  "mount { src: \"" +
				  std::string(self_path) +
				  "\" dst: \"/tmp/mdwe_probe\" is_bind: true rw: false }\n";
	TempFile cfg_file = writeTempConfig(cfg_content);
	int cfg_rc = runNsjail(
	    nsjail_bin, {"-q", "--user", "99999", "--group", "99999", "--disable_proc", "--config",
			    cfg_file.path, "--", "/tmp/mdwe_probe", "--mdwe-probe-enabled"});
	CHECK(cfg_rc == 0);
}

int main(int argc, char* argv[]) {
	if (argc >= 2 && strcmp(argv[1], "--mdwe-probe-disabled") == 0) {
		probeMdweDisabled();
		return 0;
	}
	if (argc >= 2 && strcmp(argv[1], "--mdwe-probe-enabled") == 0) {
		probeMdweEnabled();
		return 0;
	}

	const char* nsjail_bin = (argc >= 2) ? argv[1] : "./nsjail";
	logs::setLogLevel(logs::FATAL);

	testOomScoreAdjParsing();
	testCmdlineMdweParsing();
	testCmdlineBindMountOptions();
	testLiveOomScoreAdjFailClosed(nsjail_bin);
	testLiveNsjailMdwe(nsjail_bin);

	puts("cmdline_mdwe_test: passed");
	return 0;
}
