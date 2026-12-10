#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sstream>
#include <string>
#include <vector>

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

struct CmdResult {
	int exit_code = -1;
	std::string out;
};

struct TempFile {
	std::string path;
	explicit TempFile(std::string p) : path(std::move(p)) {
	}
	~TempFile() {
		if (!path.empty()) {
			unlink(path.c_str());
		}
	}
	TempFile(const TempFile&) = delete;
	TempFile& operator=(const TempFile&) = delete;
};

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

static TempFile writeTempConfig(const std::string& dir, const std::string& content) {
	std::string tmpl = dir + "/nsjail-dyn-stage-XXXXXX";
	std::vector<char> buf(tmpl.begin(), tmpl.end());
	buf.push_back('\0');
	int fd = mkstemp(buf.data());
	CHECK(fd >= 0);
	writeAll(fd, content.data(), content.size());
	CHECK(close(fd) == 0);
	return TempFile(std::string(buf.data()));
}

static CmdResult runCmdFd(int bin_fd, const std::vector<std::string>& args) {
	int pipefd[2];
	CHECK(pipe2(pipefd, O_CLOEXEC) == 0);

	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(dup2(pipefd[1], STDOUT_FILENO) != -1);
		CHECK(dup2(pipefd[1], STDERR_FILENO) != -1);
		close(pipefd[0]);
		close(pipefd[1]);

		std::vector<std::string> storage = args;
		std::vector<char*> argv;
		argv.reserve(storage.size() + 1);
		for (auto& s : storage) {
			argv.push_back(s.data());
		}
		argv.push_back(nullptr);

		syscall(__NR_execveat, bin_fd, "", argv.data(), environ, AT_EMPTY_PATH);
		perror("execveat");
		_exit(127);
	}

	close(pipefd[1]);
	CmdResult res;
	char buf[4096];
	for (;;) {
		ssize_t n = read(pipefd[0], buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR) {
				continue;
			}
			CHECK(n >= 0);
		}
		if (n == 0) {
			break;
		}
		res.out.append(buf, static_cast<size_t>(n));
	}
	close(pipefd[0]);

	int status = 0;
	CHECK(waitpidRetry(pid, &status) == pid);
	if (WIFEXITED(status)) {
		res.exit_code = WEXITSTATUS(status);
	} else if (WIFSIGNALED(status)) {
		res.exit_code = 128 + WTERMSIG(status);
	}
	return res;
}

static bool hasLeakedStagingMount(const std::string& mountinfo) {
	std::istringstream iss(mountinfo);
	std::string line;
	while (std::getline(iss, line)) {
		std::istringstream ls(line);
		std::string id, pid, majmin, root, mp;
		if (!(ls >> id >> pid >> majmin >> root >> mp)) {
			continue;
		}
		const std::string uid_str = std::to_string(geteuid());
		const std::string tmp_tag = "/nsjail." + uid_str + ".tmp";
		const std::string root_tag = "/nsjail." + uid_str + ".root";
		if (mp.ends_with("/nsjail/tmp") || mp.find("/nsjail/tmp/") != std::string::npos ||
		    mp.ends_with("/nsjail/root") || mp.find("/nsjail/root/") != std::string::npos ||
		    mp.ends_with(tmp_tag) || mp.find(tmp_tag + "/") != std::string::npos ||
		    mp.ends_with(root_tag) || mp.find(root_tag + "/") != std::string::npos) {
			return true;
		}
	}
	return false;
}

static bool mountHasFlags(const std::string& mountinfo, const std::string& target,
    const std::vector<std::string>& required_flags) {
	std::istringstream iss(mountinfo);
	std::string line;
	std::string found_opts;
	while (std::getline(iss, line)) {
		std::istringstream ls(line);
		std::string id, pid, majmin, root, mp, opts;
		if (!(ls >> id >> pid >> majmin >> root >> mp >> opts)) {
			continue;
		}
		if (mp == target) {
			found_opts = opts;
		}
	}
	if (found_opts.empty()) {
		return false;
	}
	std::string padded = "," + found_opts + ",";
	for (const auto& flag : required_flags) {
		if (padded.find("," + flag + ",") == std::string::npos) {
			return false;
		}
	}
	return true;
}

static bool kernelSupportsNewApi(int bin_fd) {
	struct utsname u = {};
	if (uname(&u) != 0) {
		return false;
	}
	int major = 0, minor = 0;
	if (sscanf(u.release, "%d.%d", &major, &minor) != 2) {
		return false;
	}
	if (major < 6 || (major == 6 && minor < 3)) {
		return false;
	}
	CmdResult r = runCmdFd(bin_fd, {
					   "nsjail",
					   "--experimental_mnt=new",
					   "-Mo",
					   "--disable_proc",
					   "--chroot",
					   "/",
					   "--",
					   "/bin/true",
				       });
	if (r.out.find("fsopen('tmpfs'): Function not implemented") != std::string::npos) {
		return false;
	}
	return r.exit_code == 0;
}

static bool canMountProc(int bin_fd, const std::string& mode) {
	CmdResult r = runCmdFd(bin_fd, {
					   "nsjail",
					   "--experimental_mnt=" + mode,
					   "-q",
					   "-Mo",
					   "--chroot",
					   "/",
					   "--",
					   "/bin/sh",
					   "-c",
					   "test -r /proc/self/mountinfo",
				       });
	return r.exit_code == 0;
}

static void testChrootNoStagingLeak(int bin_fd, const std::string& mode, bool have_proc) {
	if (!have_proc) {
		return;
	}
	for (bool rw : {false, true}) {
		std::vector<std::string> args = {
		    "nsjail",
		    "--experimental_mnt=" + mode,
		    "-q",
		    "-Mo",
		    "--chroot",
		    "/",
		};
		if (rw) {
			args.push_back("--rw");
		}
		args.push_back("--");
		args.push_back("/bin/cat");
		args.push_back("/proc/self/mountinfo");

		CmdResult r = runCmdFd(bin_fd, args);
		if (r.exit_code != 0) {
			fprintf(stderr, "FAIL(%s, rw=%d): chroot exited %d:\n%s\n", mode.c_str(),
			    rw ? 1 : 0, r.exit_code, r.out.c_str());
			CHECK(r.exit_code == 0);
		}
		if (hasLeakedStagingMount(r.out)) {
			fprintf(stderr, "FAIL(%s, rw=%d): leaked staging mount in mountinfo:\n%s\n",
			    mode.c_str(), rw ? 1 : 0, r.out.c_str());
			CHECK(!hasLeakedStagingMount(r.out));
		}
	}
}

static void testSrcContentMount(int bin_fd, const std::string& mode, bool have_proc) {
	const std::string tmp = getenv("TMPDIR") && getenv("TMPDIR")[0] ? getenv("TMPDIR") : "/tmp";

	/* 1. Standalone minimal mounts + RO/RW src_content */
	{
		std::string cfg =
		    "mode: ONCE\n"
		    "mount { src: \"/bin\" dst: \"/bin\" is_bind: true }\n"
		    "mount { src: \"/usr\" dst: \"/usr\" is_bind: true }\n"
		    "mount { src: \"/lib\" dst: \"/lib\" is_bind: true }\n"
		    "mount { src: \"/lib64\" dst: \"/lib64\" is_bind: true mandatory: false }\n"
		    "mount { dst: \"/etc/dyn_ro\" src_content: \"alpha-ro\" rw: false "
		    "noexec: true nosuid: true nodev: true }\n"
		    "mount { dst: \"/etc/dyn_rw\" src_content: \"beta-rw\" rw: true }\n";
		cfg += have_proc ? "mount_proc: true\n" : "mount_proc: false\n";
		TempFile tf = writeTempConfig(tmp, cfg);

		const std::string script =
		    "set -eu; "
		    "test \"$(cat /etc/dyn_ro)\" = \"alpha-ro\"; "
		    "test \"$(cat /etc/dyn_rw)\" = \"beta-rw\"; "
		    "if (echo x > /etc/dyn_ro) 2>/dev/null; then exit 2; fi; "
		    "printf ok > /etc/dyn_rw; "
		    "test \"$(cat /etc/dyn_rw)\" = \"ok\"; "
		    "if [ -r /proc/self/mountinfo ]; then cat /proc/self/mountinfo; fi";
		CmdResult r = runCmdFd(bin_fd, {
						   "nsjail",
						   "--experimental_mnt=" + mode,
						   "-q",
						   "--config",
						   tf.path,
						   "--",
						   "/bin/sh",
						   "-c",
						   script,
					       });
		if (r.exit_code != 0) {
			fprintf(stderr, "FAIL(%s): standalone src_content exited %d:\n%s\n",
			    mode.c_str(), r.exit_code, r.out.c_str());
			CHECK(r.exit_code == 0);
		}
		if (have_proc) {
			CHECK(mountHasFlags(
			    r.out, "/etc/dyn_ro", {"ro", "nosuid", "nodev", "noexec"}));
			CHECK(!hasLeakedStagingMount(r.out));
		}
	}

	/* 2. Combined with root overmount (src:"/" dst:"/") + src_content */
	{
		std::string cfg =
		    "mode: ONCE\n"
		    "mount { src: \"/\" dst: \"/\" is_bind: true rw: true }\n"
		    "mount { dst: \"/tmp\" fstype: \"tmpfs\" rw: true }\n"
		    "mount { dst: \"/tmp/dyn_chroot\" src_content: \"gamma-chroot\" rw: false "
		    "noexec: true nosuid: true nodev: true }\n";
		cfg += have_proc ? "mount_proc: true\n" : "mount_proc: false\n";
		TempFile tf = writeTempConfig(tmp, cfg);

		const std::string script =
		    "set -eu; "
		    "test \"$(cat /tmp/dyn_chroot)\" = \"gamma-chroot\"; "
		    "if [ -r /proc/self/mountinfo ]; then cat /proc/self/mountinfo; fi";
		CmdResult r = runCmdFd(bin_fd, {
						   "nsjail",
						   "--experimental_mnt=" + mode,
						   "-q",
						   "--config",
						   tf.path,
						   "--",
						   "/bin/sh",
						   "-c",
						   script,
					       });
		if (r.exit_code != 0) {
			fprintf(stderr, "FAIL(%s): chroot + src_content exited %d:\n%s\n",
			    mode.c_str(), r.exit_code, r.out.c_str());
			CHECK(r.exit_code == 0);
		}
		if (have_proc) {
			CHECK(mountHasFlags(
			    r.out, "/tmp/dyn_chroot", {"ro", "nosuid", "nodev", "noexec"}));
			CHECK(!hasLeakedStagingMount(r.out));
		}
	}
}

static void testNoExecBypassIsolatedTmp(
    int bin_fd, const std::string& mode, bool with_src_content) {
	/* Run in a private mount namespace where /tmp is mounted noexec,nosuid,nodev
	 * and /run/user is read-only so findWorkDir() selects /tmp/nsjail.<uid>.tmp. */
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		uid_t orig_uid = geteuid();
		gid_t orig_gid = getegid();
		int flags = CLONE_NEWNS;
		bool entered_userns = false;
		if (orig_uid != 0) {
			flags |= CLONE_NEWUSER;
			entered_userns = true;
		}
		if (unshare(flags) != 0) {
			fprintf(stderr, "SKIP(%s): unshare failed: %s\n", mode.c_str(),
			    strerror(errno));
			_exit(77);
		}
		if (entered_userns) {
			int fd = open("/proc/self/setgroups", O_WRONLY);
			if (fd >= 0) {
				writeAll(fd, "deny", 4);
				close(fd);
			}
			std::string umap =
			    std::to_string(orig_uid) + " " + std::to_string(orig_uid) + " 1\n";
			fd = open("/proc/self/uid_map", O_WRONLY);
			CHECK(fd >= 0);
			writeAll(fd, umap.c_str(), umap.size());
			close(fd);
			std::string gmap =
			    std::to_string(orig_gid) + " " + std::to_string(orig_gid) + " 1\n";
			fd = open("/proc/self/gid_map", O_WRONLY);
			CHECK(fd >= 0);
			writeAll(fd, gmap.c_str(), gmap.size());
			close(fd);
		}
		CHECK(mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0);
		CHECK(mount(nullptr, "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
			  "size=16777216") == 0);
		struct stat st = {};
		if (stat("/run/user", &st) == 0 && S_ISDIR(st.st_mode)) {
			CHECK(mount(nullptr, "/run/user", "tmpfs",
				  MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=65536") == 0);
		}
		unsetenv("TMPDIR");

		std::string cfg =
		    "mode: ONCE\n"
		    "mount { src: \"/bin\" dst: \"/bin\" is_bind: true }\n"
		    "mount { src: \"/usr\" dst: \"/usr\" is_bind: true }\n"
		    "mount { src: \"/lib\" dst: \"/lib\" is_bind: true }\n"
		    "mount { src: \"/lib64\" dst: \"/lib64\" is_bind: true mandatory: false }\n"
		    "mount { src: \"/tmp\" dst: \"/host_tmp\" is_bind: true rw: true }\n";
		cfg += "mount_proc: true\n";
		if (with_src_content) {
			cfg +=
			    "mount { dst: \"/etc/dyn_probe\" src_content: \"secret-ok\" rw: false "
			    "noexec: true nosuid: true nodev: true }\n";
		}
		TempFile tf = writeTempConfig("/tmp", cfg);

		std::string uid_str = std::to_string(geteuid());
		std::string check_script =
		    "set -eu; "
		    "cp /bin/true /host_tmp/direct_exec; "
		    "if /host_tmp/direct_exec 2>/dev/null; then exit 10; fi; "
		    "if [ -d /host_tmp/nsjail." +
		    uid_str +
		    ".tmp ]; then "
		    "  cp /bin/true /host_tmp/nsjail." +
		    uid_str +
		    ".tmp/leaked_exec; "
		    "  if /host_tmp/nsjail." +
		    uid_str +
		    ".tmp/leaked_exec 2>/dev/null; then "
		    "    echo NOEXEC_BYPASSED_VIA_LEAKED_TMPDIR; exit 11; "
		    "  fi; "
		    "fi; ";
		if (with_src_content) {
			check_script += "test \"$(cat /etc/dyn_probe)\" = \"secret-ok\"; ";
		}
		check_script += "if [ -r /proc/self/mountinfo ]; then cat /proc/self/mountinfo; fi";

		CmdResult r = runCmdFd(bin_fd, {
						   "nsjail",
						   "--experimental_mnt=" + mode,
						   "-q",
						   "--config",
						   tf.path,
						   "--",
						   "/bin/sh",
						   "-c",
						   check_script,
					       });
		if (r.exit_code != 0) {
			fprintf(stderr,
			    "FAIL(%s, src_content=%d): noexec tmp probe exited %d:\n%s\n",
			    mode.c_str(), with_src_content ? 1 : 0, r.exit_code, r.out.c_str());
			_exit(1);
		}
		if (hasLeakedStagingMount(r.out)) {
			fprintf(stderr,
			    "FAIL(%s, src_content=%d): leaked staging mount in mountinfo:\n%s\n",
			    mode.c_str(), with_src_content ? 1 : 0, r.out.c_str());
			_exit(2);
		}
		_exit(0);
	}

	int status = 0;
	CHECK(waitpidRetry(pid, &status) == pid);
	CHECK(WIFEXITED(status));
	int code = WEXITSTATUS(status);
	if (code == 77) {
		return;
	}
	CHECK(code == 0);
}

int main(int argc, char** argv) {
	const char* nsjail_path = (argc > 1) ? argv[1] : "./nsjail";
	int bin_fd = open(nsjail_path, O_RDONLY | O_CLOEXEC);
	if (bin_fd < 0) {
		perror("open(nsjail)");
		return 1;
	}

	/* Probe whether namespaces are permitted in this environment. */
	CmdResult probe = runCmdFd(bin_fd, {
					       "nsjail",
					       "--experimental_mnt=old",
					       "-q",
					       "-Mo",
					       "--disable_proc",
					       "--chroot",
					       "/",
					       "--",
					       "/bin/true",
					   });
	if (probe.exit_code != 0) {
		fprintf(stderr, "SKIP: cannot run basic nsjail sandbox in this environment:\n%s\n",
		    probe.out.c_str());
		close(bin_fd);
		return 0;
	}

	std::vector<std::string> modes = {"old"};
	if (kernelSupportsNewApi(bin_fd)) {
		modes.push_back("new");
	}

	for (const auto& mode : modes) {
		bool have_proc = canMountProc(bin_fd, mode);
		printf("Testing mnt_dynamic_staging (%s, proc=%s)...\n", mode.c_str(),
		    have_proc ? "yes" : "no");
		fflush(stdout);
		testChrootNoStagingLeak(bin_fd, mode, have_proc);
		testSrcContentMount(bin_fd, mode, have_proc);
		testNoExecBypassIsolatedTmp(bin_fd, mode, /*with_src_content=*/false);
		testNoExecBypassIsolatedTmp(bin_fd, mode, /*with_src_content=*/true);
		printf("PASS: mnt_dynamic_staging (%s)\n", mode.c_str());
		fflush(stdout);
	}

	close(bin_fd);
	return 0;
}
