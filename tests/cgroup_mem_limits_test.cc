#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include "cgroup.h"
#include "cgroup2.h"
#include "cgroup_mem.h"
#include "cmdline.h"
#include "logs.h"
#include "nsjail.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static bool pathExists(const std::string& path) {
	struct stat st;
	return lstat(path.c_str(), &st) == 0;
}

static void createEmptyFile(const std::string& path) {
	int fd = open(path.c_str(), O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC, 0644);
	CHECK(fd >= 0);
	CHECK(close(fd) == 0);
}

static std::string readFile(const std::string& path) {
	std::ifstream in(path);
	CHECK(in.good());
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static void writeFile(const std::string& path, const std::string& content) {
	std::ofstream out(path, std::ios::trunc);
	CHECK(out.good());
	out << content;
	CHECK(out.good());
}

struct TempDir {
	std::string path;
	explicit TempDir(const char* prefix) {
		std::string tmpl = std::string("/tmp/") + prefix + ".XXXXXX";
		std::vector<char> buf(tmpl.begin(), tmpl.end());
		buf.push_back('\0');
		CHECK(mkdtemp(buf.data()) != nullptr);
		path = buf.data();
	}
	~TempDir() {
		if (!path.empty()) {
			rmdir(path.c_str());
		}
	}
	TempDir(const TempDir&) = delete;
	TempDir& operator=(const TempDir&) = delete;
};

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

static int runNsjail(const char* nsjail_bin, const std::vector<std::string>& args) {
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

	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		execv(nsjail_bin, argv.data());
		perror("execv(nsjail)");
		_exit(127);
	}

	int status = 0;
	pid_t waited;
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited == -1 && errno == EINTR);
	CHECK(waited == pid);
	CHECK(WIFEXITED(status));
	return WEXITSTATUS(status);
}

static void testCommonValidation() {
	constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();
	constexpr int64_t kI64Max = std::numeric_limits<int64_t>::max();
	constexpr int64_t kI64Min = std::numeric_limits<int64_t>::min();
	std::string err;

	CHECK(cgroup_mem::validateCommonLimits(0, 0, -1, &err));
	CHECK(err.empty());
	CHECK(cgroup_mem::validateCommonLimits(0, 0, 0, &err));
	CHECK(cgroup_mem::validateCommonLimits(kU64Max, 0, kI64Max, &err));
	CHECK(cgroup_mem::validateCommonLimits(kU64Max, kU64Max, -1, &err));
	CHECK(cgroup_mem::validateCommonLimits(0, kU64Max, -1, &err));

	/* Negative swap_max below -1 must fail closed. */
	CHECK(!cgroup_mem::validateCommonLimits(0, 0, -2, &err));
	CHECK(!err.empty());
	CHECK(!cgroup_mem::validateCommonLimits(4096, 0, kI64Min, &err));
	CHECK(!err.empty());

	/* memsw_max and swap_max are mutually exclusive. */
	CHECK(!cgroup_mem::validateCommonLimits(0, 4096, 0, &err));
	CHECK(!err.empty());
	CHECK(!cgroup_mem::validateCommonLimits(4096, 8192, 1024, &err));
	CHECK(!err.empty());

	/* memsw_max cannot be smaller than mem_max. */
	CHECK(!cgroup_mem::validateCommonLimits(200, 100, -1, &err));
	CHECK(!err.empty());
	CHECK(!cgroup_mem::validateCommonLimits(kU64Max, kU64Max - 1, -1, &err));
	CHECK(!err.empty());
}

static void testResolveV1Limits() {
	constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();
	constexpr int64_t kI64Max = std::numeric_limits<int64_t>::max();
	std::string err;
	cgroup_mem::V1Limits lim;

	/* Disabled when nothing is set. */
	CHECK(cgroup_mem::resolveV1Limits(0, 0, -1, &lim, &err));
	CHECK(!lim.enabled);
	CHECK(!lim.has_mem_max);
	CHECK(!lim.has_memsw_max);

	/* RAM-only limit (including > 4 GiB to guard against 32-bit size_t truncation). */
	const uint64_t kFourGiB = 1ULL << 32;
	CHECK(cgroup_mem::resolveV1Limits(kFourGiB, 0, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == kFourGiB);
	CHECK(!lim.has_memsw_max);

	/* memsw-only defaults RAM cap to memsw_max. */
	CHECK(cgroup_mem::resolveV1Limits(0, 8192, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 8192);
	CHECK(lim.has_memsw_max && lim.memsw_max == 8192);

	/* RAM + memsw. */
	CHECK(cgroup_mem::resolveV1Limits(4096, 8192, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 4096);
	CHECK(lim.has_memsw_max && lim.memsw_max == 8192);

	/* RAM + swap=0 disables swap cleanly via memsw == mem. */
	CHECK(cgroup_mem::resolveV1Limits(4096, 0, 0, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 4096);
	CHECK(lim.has_memsw_max && lim.memsw_max == 4096);

	/* RAM + positive swap sums cleanly. */
	CHECK(cgroup_mem::resolveV1Limits(4096, 0, 2048, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 4096);
	CHECK(lim.has_memsw_max && lim.memsw_max == 6144);

	/* Exact uint64_t upper bounds succeed without overflowing. */
	CHECK(cgroup_mem::resolveV1Limits(kU64Max, 0, 0, &lim, &err));
	CHECK(lim.enabled && lim.mem_max == kU64Max && lim.memsw_max == kU64Max);

	CHECK(cgroup_mem::resolveV1Limits(kU64Max - 4096, 0, 4096, &lim, &err));
	CHECK(lim.enabled && lim.mem_max == kU64Max - 4096 && lim.memsw_max == kU64Max);

	const uint64_t kMaxWithI64Swap = kU64Max - static_cast<uint64_t>(kI64Max);
	CHECK(cgroup_mem::resolveV1Limits(kMaxWithI64Swap, 0, kI64Max, &lim, &err));
	CHECK(lim.enabled && lim.mem_max == kMaxWithI64Swap && lim.memsw_max == kU64Max);

	/* Addition overflow must fail closed and leave output untouched. */
	const cgroup_mem::V1Limits sentinel = {true, true, 123, true, 456};
	lim = sentinel;
	CHECK(!cgroup_mem::resolveV1Limits(kU64Max, 0, 1, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.memsw_max == sentinel.memsw_max);

	lim = sentinel;
	CHECK(!cgroup_mem::resolveV1Limits(kU64Max - 4095, 0, 8192, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.memsw_max == sentinel.memsw_max);

	lim = sentinel;
	CHECK(!cgroup_mem::resolveV1Limits(kMaxWithI64Swap + 1, 0, kI64Max, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.memsw_max == sentinel.memsw_max);

	/* Swap-only under cgroup v1 (including swap_max == 0) must fail closed. */
	lim = sentinel;
	CHECK(!cgroup_mem::resolveV1Limits(0, 0, 0, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.memsw_max == sentinel.memsw_max);

	lim = sentinel;
	CHECK(!cgroup_mem::resolveV1Limits(0, 0, 1048576, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.memsw_max == sentinel.memsw_max);

	/* Null output pointer fails closed. */
	CHECK(!cgroup_mem::resolveV1Limits(4096, 0, -1, nullptr, &err));
	CHECK(!err.empty());
}

static void testResolveV2Limits() {
	constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();
	constexpr uint64_t kAboveI64Max = (1ULL << 63) + 4096ULL;
	std::string err;
	cgroup_mem::V2Limits lim;

	/* Disabled when nothing is set. */
	CHECK(cgroup_mem::resolveV2Limits(0, 0, -1, &lim, &err));
	CHECK(!lim.enabled);
	CHECK(!lim.has_mem_max);
	CHECK(!lim.has_swap_max);

	/* RAM-only limit. */
	CHECK(cgroup_mem::resolveV2Limits(4096, 0, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 4096);
	CHECK(!lim.has_swap_max);

	/* Standalone swap_max == 0 and swap_max > 0 are valid on cgroup v2. */
	CHECK(cgroup_mem::resolveV2Limits(0, 0, 0, &lim, &err));
	CHECK(lim.enabled);
	CHECK(!lim.has_mem_max);
	CHECK(lim.has_swap_max && lim.swap_max == 0);

	CHECK(cgroup_mem::resolveV2Limits(0, 0, 8192, &lim, &err));
	CHECK(lim.enabled);
	CHECK(!lim.has_mem_max);
	CHECK(lim.has_swap_max && lim.swap_max == 8192);

	/* RAM + swap. */
	CHECK(cgroup_mem::resolveV2Limits(4096, 0, 2048, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 4096);
	CHECK(lim.has_swap_max && lim.swap_max == 2048);

	/* memsw-only caps RAM to memsw and sets swap to 0. */
	CHECK(cgroup_mem::resolveV2Limits(0, 8192, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 8192);
	CHECK(lim.has_swap_max && lim.swap_max == 0);

	/* Regression: memsw-only > INT64_MAX must NOT wrap negative and disable the controller. */
	CHECK(cgroup_mem::resolveV2Limits(0, kAboveI64Max, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == kAboveI64Max);
	CHECK(lim.has_swap_max && lim.swap_max == 0);

	CHECK(cgroup_mem::resolveV2Limits(0, kU64Max, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == kU64Max);
	CHECK(lim.has_swap_max && lim.swap_max == 0);

	/* Regression: (memsw_max - mem_max) > INT64_MAX must NOT wrap negative and drop swap. */
	const uint64_t kMem = 1048576ULL;
	const uint64_t kLargeSwap = (1ULL << 63);
	CHECK(cgroup_mem::resolveV2Limits(kMem, kMem + kLargeSwap, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == kMem);
	CHECK(lim.has_swap_max && lim.swap_max == kLargeSwap);

	CHECK(cgroup_mem::resolveV2Limits(1ULL, kU64Max, -1, &lim, &err));
	CHECK(lim.enabled);
	CHECK(lim.has_mem_max && lim.mem_max == 1ULL);
	CHECK(lim.has_swap_max && lim.swap_max == kU64Max - 1ULL);

	/* Invalid combinations fail closed and preserve output. */
	const cgroup_mem::V2Limits sentinel = {true, true, 111, true, 222};
	lim = sentinel;
	CHECK(!cgroup_mem::resolveV2Limits(0, 0, -2, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.swap_max == sentinel.swap_max);

	lim = sentinel;
	CHECK(!cgroup_mem::resolveV2Limits(200, 100, -1, &lim, &err));
	CHECK(!err.empty());
	CHECK(lim.mem_max == sentinel.mem_max && lim.swap_max == sentinel.swap_max);

	CHECK(!cgroup_mem::resolveV2Limits(4096, 0, -1, nullptr, &err));
	CHECK(!err.empty());
}

static void testCgroupV1ParentIntegration() {
	constexpr pid_t kPid = 42424;
	constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();
	TempDir root("nsjail-cg1-mem");
	const std::string parent = root.path + "/NSJAIL";
	const std::string cg = parent + "/NSJAIL." + std::to_string(kPid);
	CHECK(mkdir(parent.c_str(), 0755) == 0);

	/* Overflow fails closed before creating any cgroup directory. */
	{
		nsj_t nsj{};
		nsj.njc.set_cgroup_mem_mount(root.path);
		nsj.njc.set_cgroup_mem_parent("NSJAIL");
		nsj.njc.set_cgroup_mem_max(kU64Max);
		nsj.njc.set_cgroup_mem_swap_max(1);
		std::string err;
		CHECK(!cgroup::validateConfig(&nsj, &err));
		CHECK(!err.empty());
		CHECK(!cgroup::initNsFromParent(&nsj, kPid));
		CHECK(!pathExists(cg));
	}

	/* Swap-only (0 or positive) fails closed under v1 before creating any cgroup directory. */
	for (int64_t swap : {int64_t{0}, int64_t{4096}}) {
		nsj_t nsj{};
		nsj.njc.set_cgroup_mem_mount(root.path);
		nsj.njc.set_cgroup_mem_parent("NSJAIL");
		nsj.njc.set_cgroup_mem_swap_max(swap);
		std::string err;
		CHECK(!cgroup::validateConfig(&nsj, &err));
		CHECK(!err.empty());
		CHECK(!cgroup::initNsFromParent(&nsj, kPid));
		CHECK(!pathExists(cg));
	}

	/* Valid RAM + swap writes expected v1 control files and cleans up. */
	{
		CHECK(mkdir(cg.c_str(), 0700) == 0);
		createEmptyFile(cg + "/memory.oom_control");
		createEmptyFile(cg + "/memory.limit_in_bytes");
		createEmptyFile(cg + "/memory.memsw.limit_in_bytes");
		createEmptyFile(cg + "/tasks");

		nsj_t nsj{};
		nsj.njc.set_cgroup_mem_mount(root.path);
		nsj.njc.set_cgroup_mem_parent("NSJAIL");
		nsj.njc.set_cgroup_mem_max(4096);
		nsj.njc.set_cgroup_mem_swap_max(2048);
		CHECK(cgroup::validateConfig(&nsj));
		CHECK(cgroup::initNsFromParent(&nsj, kPid));
		CHECK(readFile(cg + "/memory.oom_control") == "0");
		CHECK(readFile(cg + "/memory.limit_in_bytes") == "4096");
		CHECK(readFile(cg + "/memory.memsw.limit_in_bytes") == "6144");
		CHECK(readFile(cg + "/tasks") == std::to_string(kPid));

		CHECK(unlink((cg + "/memory.oom_control").c_str()) == 0);
		CHECK(unlink((cg + "/memory.limit_in_bytes").c_str()) == 0);
		CHECK(unlink((cg + "/memory.memsw.limit_in_bytes").c_str()) == 0);
		CHECK(unlink((cg + "/tasks").c_str()) == 0);
		cgroup::finishFromParent(&nsj, kPid);
		CHECK(!pathExists(cg));
	}

	CHECK(rmdir(parent.c_str()) == 0);
}

static void testCgroupV2ParentIntegration() {
	constexpr pid_t kPid = 42425;
	constexpr uint64_t kAboveI64Max = (1ULL << 63) + 4096ULL;
	TempDir root("nsjail-cg2-mem");
	const std::string subtree = root.path + "/cgroup.subtree_control";
	const std::string cg = root.path + "/NSJAIL." + std::to_string(kPid);

	/* Regression: memsw_max > INT64_MAX must enable memory in setup() and write limits. */
	{
		writeFile(subtree, "");

		nsj_t nsj{};
		nsj.njc.set_use_cgroupv2(true);
		nsj.njc.set_cgroupv2_mount(root.path);
		nsj.njc.set_cgroup_mem_memsw_max(kAboveI64Max);
		CHECK(cgroup2::setup(&nsj));
		CHECK(readFile(subtree) == "+memory");

		CHECK(mkdir(cg.c_str(), 0700) == 0);
		createEmptyFile(cg + "/cgroup.procs");
		createEmptyFile(cg + "/memory.max");
		createEmptyFile(cg + "/memory.swap.max");

		CHECK(cgroup2::initNsFromParent(&nsj, kPid));
		CHECK(readFile(cg + "/cgroup.procs") == std::to_string(kPid));
		CHECK(readFile(cg + "/memory.max") == std::to_string(kAboveI64Max));
		CHECK(readFile(cg + "/memory.swap.max") == "0");

		CHECK(unlink((cg + "/cgroup.procs").c_str()) == 0);
		CHECK(unlink((cg + "/memory.max").c_str()) == 0);
		CHECK(unlink((cg + "/memory.swap.max").c_str()) == 0);
		cgroup2::finishFromParent(&nsj, kPid);
		CHECK(!pathExists(cg));
	}

	/* Regression: memsw_max - mem_max > INT64_MAX must still write memory.swap.max. */
	{
		const uint64_t kMem = 1048576ULL;
		const uint64_t kSwap = (1ULL << 63);
		writeFile(subtree, "memory\n");

		CHECK(mkdir(cg.c_str(), 0700) == 0);
		createEmptyFile(cg + "/cgroup.procs");
		createEmptyFile(cg + "/memory.max");
		createEmptyFile(cg + "/memory.swap.max");

		nsj_t nsj{};
		nsj.njc.set_use_cgroupv2(true);
		nsj.njc.set_cgroupv2_mount(root.path);
		nsj.njc.set_cgroup_mem_max(kMem);
		nsj.njc.set_cgroup_mem_memsw_max(kMem + kSwap);
		CHECK(cgroup2::setup(&nsj));
		CHECK(cgroup2::initNsFromParent(&nsj, kPid));
		CHECK(readFile(cg + "/memory.max") == std::to_string(kMem));
		CHECK(readFile(cg + "/memory.swap.max") == std::to_string(kSwap));

		CHECK(unlink((cg + "/cgroup.procs").c_str()) == 0);
		CHECK(unlink((cg + "/memory.max").c_str()) == 0);
		CHECK(unlink((cg + "/memory.swap.max").c_str()) == 0);
		cgroup2::finishFromParent(&nsj, kPid);
		CHECK(!pathExists(cg));
	}

	/* Standalone swap_max=0 continues to work on cgroup v2 and cleans up properly. */
	{
		writeFile(subtree, "");

		nsj_t nsj{};
		nsj.njc.set_use_cgroupv2(true);
		nsj.njc.set_cgroupv2_mount(root.path);
		nsj.njc.set_cgroup_mem_swap_max(0);
		CHECK(cgroup2::setup(&nsj));
		CHECK(readFile(subtree) == "+memory");

		CHECK(mkdir(cg.c_str(), 0700) == 0);
		createEmptyFile(cg + "/cgroup.procs");
		createEmptyFile(cg + "/memory.swap.max");

		CHECK(cgroup2::initNsFromParent(&nsj, kPid));
		CHECK(readFile(cg + "/memory.swap.max") == "0");
		CHECK(!pathExists(cg + "/memory.max"));

		CHECK(unlink((cg + "/cgroup.procs").c_str()) == 0);
		CHECK(unlink((cg + "/memory.swap.max").c_str()) == 0);
		cgroup2::finishFromParent(&nsj, kPid);
		CHECK(!pathExists(cg));
	}

	/* Invalid v2 configs fail closed in setup() and initNsFromParent() without side effects. */
	{
		writeFile(subtree, "");
		nsj_t nsj{};
		nsj.njc.set_use_cgroupv2(true);
		nsj.njc.set_cgroupv2_mount(root.path);
		nsj.njc.set_cgroup_mem_swap_max(-2);
		CHECK(!cgroup2::setup(&nsj));
		CHECK(readFile(subtree).empty());
		CHECK(!cgroup2::initNsFromParent(&nsj, kPid));
		CHECK(!pathExists(cg));
	}

	CHECK(unlink(subtree.c_str()) == 0);
}

static void testCmdlineAndConfigParsing() {
	/* CLI rejections. */
	CHECK(parseCmdline({"-Mo", "--cgroup_mem_swap_max=-2", "--", "/bin/true"}) == nullptr);
	CHECK(parseCmdline({"-Mo", "--cgroup_mem_max=200", "--cgroup_mem_memsw_max=100", "--",
		  "/bin/true"}) == nullptr);
	CHECK(parseCmdline({"-Mo", "--cgroup_mem_memsw_max=100", "--cgroup_mem_swap_max=0", "--",
		  "/bin/true"}) == nullptr);

	/* Valid CLI values still parse. */
	{
		auto nsj = parseCmdline({"-Mo", "--cgroup_mem_swap_max=-1", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.cgroup_mem_swap_max() == -1);
	}
	{
		auto nsj = parseCmdline(
		    {"-Mo", "--use_cgroupv2", "--cgroup_mem_swap_max=0", "--", "/bin/true"});
		CHECK(nsj != nullptr);
		CHECK(nsj->njc.cgroup_mem_swap_max() == 0);
	}

	/* Config files (TextProto and ProtoJSON) with cgroup_mem_swap_max < -1 fail closed. */
	TempDir dir("nsjail-cg-cfg");
	const std::string text_cfg = dir.path + "/bad.cfg";
	writeFile(text_cfg, "cgroup_mem_swap_max: -2\nexec_bin { path: \"/bin/true\" }\n");
	CHECK(parseCmdline({"--config", text_cfg}) == nullptr);
	CHECK(unlink(text_cfg.c_str()) == 0);

	const std::string json_cfg = dir.path + "/bad.json";
	writeFile(json_cfg,
	    "{\"cgroup_mem_swap_max\": \"-5\", \"exec_bin\": {\"path\": \"/bin/true\"}}\n");
	CHECK(parseCmdline({"--config", json_cfg}) == nullptr);
	CHECK(unlink(json_cfg.c_str()) == 0);
}

static void testNsjailBinaryFailClosed(const char* nsjail_bin) {
	/* Cgroup v1 swap-only (0) must fail closed, not silently succeed without limits. */
	CHECK(runNsjail(nsjail_bin, {"-q", "-Mo", "--chroot", "/", "--user", "99999", "--group",
					"99999", "--cgroup_mem_mount", "/nonexistent",
					"--cgroup_mem_swap_max", "0", "--", "/bin/true"}) == 255);

	/* Cgroup v1 mem_max + swap_max overflow must fail closed. */
	CHECK(runNsjail(nsjail_bin, {"-q", "-Mo", "--chroot", "/", "--user", "99999", "--group",
					"99999", "--cgroup_mem_mount", "/nonexistent",
					"--cgroup_mem_max", "18446744073709551615",
					"--cgroup_mem_swap_max", "1", "--", "/bin/true"}) == 255);

	/* cgroup_mem_swap_max < -1 must fail closed. */
	CHECK(runNsjail(nsjail_bin, {"-q", "-Mo", "--chroot", "/", "--user", "99999", "--group",
					"99999", "--cgroup_mem_mount", "/nonexistent",
					"--cgroup_mem_swap_max", "-2", "--", "/bin/true"}) == 255);

	/*
	 * Cgroup v2 memsw_max > INT64_MAX must NOT silently bypass memory controller setup.
	 * On a mock directory with an empty subtree_control, nsjail must enable +memory and then
	 * fail closed when cgroup.procs does not exist in the created NSJAIL.<pid> directory.
	 */
	TempDir cg2_dir("nsjail-cg2-bin");
	const std::string subtree = cg2_dir.path + "/cgroup.subtree_control";
	writeFile(subtree, "");
	const int rc = runNsjail(
	    nsjail_bin, {"-q", "-Mo", "--chroot", "/", "--user", "99999", "--group", "99999",
			    "--use_cgroupv2", "--cgroupv2_mount", cg2_dir.path,
			    "--cgroup_mem_memsw_max", "9223372036854779904", "--", "/bin/true"});
	CHECK(rc == 255);
	CHECK(readFile(subtree) == "+memory");

	/* Clean up subtree_control and the NSJAIL.<pid> directory created before cgroup.procs fail.
	 */
	CHECK(unlink(subtree.c_str()) == 0);
	DIR* d = opendir(cg2_dir.path.c_str());
	CHECK(d != nullptr);
	while (struct dirent* ent = readdir(d)) {
		std::string name(ent->d_name);
		if (name.rfind("NSJAIL.", 0) == 0) {
			CHECK(rmdir((cg2_dir.path + "/" + name).c_str()) == 0);
		}
	}
	CHECK(closedir(d) == 0);
}

int main(int argc, char* argv[]) {
	logs::setLogLevel(logs::FATAL);

	testCommonValidation();
	testResolveV1Limits();
	testResolveV2Limits();
	testCgroupV1ParentIntegration();
	testCgroupV2ParentIntegration();
	testCmdlineAndConfigParsing();
	if (argc >= 2) {
		testNsjailBinaryFailClosed(argv[1]);
	}

	puts("cgroup_mem_limits_test: passed");
	return 0;
}
