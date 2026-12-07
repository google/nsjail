/*
 * Tests that a jail's NSJAIL.<pid> cgroup is not reused when an earlier jail with the same PID
 * left it behind. The cgroup mounts are plain temporary directories here: a leftover that still
 * holds files stands in for one that still holds processes, as rmdir() fails on both.
 */

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <iterator>
#include <string>

#include "cgroup.h"
#include "cgroup2.h"
#include "logs.h"
#include "nsjail.h"

static constexpr pid_t kPid = 12345;
static int failures = 0;

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond);   \
			failures++;                                                                \
		}                                                                                  \
	} while (0)

static void writeFile(const std::string& path, const std::string& content) {
	std::ofstream(path) << content;
}

static std::string readFile(const std::string& path) {
	std::ifstream in(path);
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static mode_t dirMode(const std::string& path) {
	struct stat st;
	if (stat(path.c_str(), &st) == -1) {
		return 0;
	}
	return st.st_mode & 0777;
}

static void testCgroup2(const std::string& root) {
	const std::string mount = root + "/v2";
	const std::string cg = mount + "/NSJAIL." + std::to_string(kPid);
	CHECK(mkdir(mount.c_str(), 0755) == 0);

	nsj_t nsj{};
	nsj.njc.set_cgroupv2_mount(mount);
	nsj.njc.set_cgroup_pids_max(64);

	/* A leftover that still holds processes is refused and left as it is. */
	CHECK(mkdir(cg.c_str(), 0755) == 0);
	writeFile(cg + "/cgroup.procs", "999\n");
	writeFile(cg + "/pids.max", "max\n");
	CHECK(!cgroup2::initNsFromParent(&nsj, kPid));
	CHECK(readFile(cg + "/cgroup.procs") == "999\n");
	CHECK(readFile(cg + "/pids.max") == "max\n");
	CHECK(dirMode(cg) == 0755);
	CHECK(unlink((cg + "/cgroup.procs").c_str()) == 0);
	CHECK(unlink((cg + "/pids.max").c_str()) == 0);

	/*
	 * An empty leftover is replaced by a new cgroup (mode 0700). Setup fails afterwards only
	 * because this directory is no cgroup and has no cgroup.procs to add the jail to.
	 */
	CHECK(!cgroup2::initNsFromParent(&nsj, kPid));
	CHECK(dirMode(cg) == 0700);
	CHECK(rmdir(cg.c_str()) == 0);
	CHECK(rmdir(mount.c_str()) == 0);
}

static void testCgroup1(const std::string& root) {
	const std::string mount = root + "/v1";
	const std::string parent = mount + "/NSJAIL";
	const std::string cg = parent + "/NSJAIL." + std::to_string(kPid);
	CHECK(mkdir(mount.c_str(), 0755) == 0);
	CHECK(mkdir(parent.c_str(), 0755) == 0);

	nsj_t nsj{};
	nsj.njc.set_cgroup_pids_mount(mount);
	nsj.njc.set_cgroup_pids_parent("NSJAIL");
	nsj.njc.set_cgroup_pids_max(64);

	/* A leftover that still holds processes is refused and left as it is. */
	CHECK(mkdir(cg.c_str(), 0755) == 0);
	writeFile(cg + "/tasks", "999\n");
	writeFile(cg + "/pids.max", "max\n");
	CHECK(!cgroup::initNsFromParent(&nsj, kPid));
	CHECK(readFile(cg + "/tasks") == "999\n");
	CHECK(readFile(cg + "/pids.max") == "max\n");
	CHECK(dirMode(cg) == 0755);

	/*
	 * A cgroup that already holds the jail's own PID was created by another controller of the
	 * same jail mounted in the same hierarchy, and is used as it is.
	 */
	writeFile(cg + "/tasks", std::to_string(kPid) + "\n");
	writeFile(cg + "/pids.max", "");
	CHECK(cgroup::initNsFromParent(&nsj, kPid));
	CHECK(readFile(cg + "/pids.max") == "64");
	CHECK(dirMode(cg) == 0755);
	CHECK(unlink((cg + "/tasks").c_str()) == 0);
	CHECK(unlink((cg + "/pids.max").c_str()) == 0);

	/* An empty leftover is replaced by a new cgroup (mode 0700). */
	CHECK(!cgroup::initNsFromParent(&nsj, kPid));
	CHECK(dirMode(cg) == 0700);
	CHECK(rmdir(cg.c_str()) == 0);
	CHECK(rmdir(parent.c_str()) == 0);
	CHECK(rmdir(mount.c_str()) == 0);
}

int main() {
	logs::setLogLevel(logs::FATAL);
	umask(022);

	char root[] = "/tmp/cgroup_reuse_test.XXXXXX";
	if (mkdtemp(root) == nullptr) {
		perror("mkdtemp");
		return 1;
	}
	testCgroup2(root);
	testCgroup1(root);
	rmdir(root);

	if (failures > 0) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
