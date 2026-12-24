#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <limits>
#include <string>

#include "logs.h"
#include "macros.h"
#include "nsjail.h"
#include "user.h"
#include "util.h"

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_RAISE 2
#endif

#ifndef SECBIT_NO_CAP_AMBIENT_RAISE
#define SECBIT_NO_CAP_AMBIENT_RAISE (1 << 6)
#define SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED (1 << 7)
#endif

static int g_failures = 0;

static void reportFail(const char* name, const char* msg) {
	fprintf(stderr, "FAIL [%s]: %s\n", name, msg);
	g_failures++;
}

static bool writeProcFile(const char* path, const std::string& content) {
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd == -1) {
		return false;
	}
	bool ok = util::writeToFd(fd, content.data(), content.size());
	close(fd);
	return ok;
}

static bool procFileContains(const char* path, const char* needle) {
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd == -1) {
		return false;
	}
	char buf[256];
	ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf) - 1));
	close(fd);
	if (n <= 0) {
		return false;
	}
	buf[n] = '\0';
	return strstr(buf, needle) != nullptr;
}

static bool idIsMapped(const char* path, uint64_t target_id) {
	FILE* fp = fopen(path, "re");
	if (fp == nullptr) {
		return false;
	}
	bool mapped = false;
	unsigned long long inside = 0;
	unsigned long long outside = 0;
	unsigned long long length = 0;
	while (fscanf(fp, "%llu %llu %llu", &inside, &outside, &length) == 3) {
		if (target_id >= inside && (target_id - inside) < length) {
			mapped = true;
			break;
		}
	}
	fclose(fp);
	return mapped;
}

static bool canCreateUserNs(int* out_errno) {
	pid_t pid = fork();
	if (pid == -1) {
		*out_errno = errno;
		return false;
	}
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER) == -1) {
			const int err = errno;
			_exit((err > 0 && err < 126) ? err : 126);
		}
		_exit(0);
	}
	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) {
			*out_errno = errno;
			return false;
		}
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		*out_errno = 0;
		return true;
	}
	*out_errno = WIFEXITED(status) ? WEXITSTATUS(status) : EPERM;
	return false;
}

static bool enterTestUserNs(uid_t inside_uid, gid_t inside_gid) {
	const uid_t host_uid = getuid();
	const gid_t host_gid = getgid();
	if (unshare(CLONE_NEWUSER) == -1) {
		perror("unshare(CLONE_NEWUSER)");
		return false;
	}
	if (!writeProcFile("/proc/self/setgroups", "deny")) {
		perror("write(/proc/self/setgroups)");
		return false;
	}
	if (!writeProcFile("/proc/self/uid_map",
		std::to_string(inside_uid) + " " + std::to_string(host_uid) + " 1\n")) {
		perror("write(/proc/self/uid_map)");
		return false;
	}
	if (!writeProcFile("/proc/self/gid_map",
		std::to_string(inside_gid) + " " + std::to_string(host_gid) + " 1\n")) {
		perror("write(/proc/self/gid_map)");
		return false;
	}
	return true;
}

static nsj_t makeUserNsConfig(uid_t target_uid, gid_t target_gid) {
	nsj_t nsj = {};
	nsj.njc.set_clone_newuser(true);
	nsj.orig_uid = 1000;
	nsj.orig_euid = 1000;
	nsj.uids.push_back({
	    .inside_id = target_uid,
	    .outside_id = 1000,
	    .count = 1,
	    .is_newidmap = false,
	});
	nsj.gids.push_back({
	    .inside_id = target_gid,
	    .outside_id = 1000,
	    .count = 1,
	    .is_newidmap = false,
	});
	return nsj;
}

static nsj_t makeNoUserNsRootConfig(uid_t target_uid, gid_t target_gid) {
	nsj_t nsj = {};
	nsj.njc.set_clone_newuser(false);
	nsj.orig_uid = 0;
	nsj.orig_euid = 0;
	nsj.uids.push_back({
	    .inside_id = target_uid,
	    .outside_id = 0,
	    .count = 1,
	    .is_newidmap = false,
	});
	nsj.gids.push_back({
	    .inside_id = target_gid,
	    .outside_id = 0,
	    .count = 1,
	    .is_newidmap = false,
	});
	return nsj;
}

static bool hasEffectiveCap(unsigned int cap) {
	struct __user_cap_header_struct hdr = {
	    .version = _LINUX_CAPABILITY_VERSION_3,
	    .pid = 0,
	};
	std::array<struct __user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data = {};
	if (CAP_TO_INDEX(cap) >= data.size()) {
		return false;
	}
	if (syscall(__NR_capget, &hdr, data.data()) == -1) {
		return false;
	}
	return (data[CAP_TO_INDEX(cap)].effective & CAP_TO_MASK(cap)) != 0;
}

static bool raisePermittedAmbientCaps() {
	struct __user_cap_header_struct hdr = {
	    .version = _LINUX_CAPABILITY_VERSION_3,
	    .pid = 0,
	};
	std::array<struct __user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data = {};
	if (syscall(__NR_capget, &hdr, data.data()) == -1) {
		return false;
	}
	for (auto& word : data) {
		word.inheritable |= word.permitted;
	}
	if (syscall(__NR_capset, &hdr, data.data()) == -1) {
		return false;
	}
	for (size_t i = 0; i < data.size(); ++i) {
		for (unsigned int bit = 0; bit < 32U; ++bit) {
			if ((data[i].permitted & (1U << bit)) == 0U) {
				continue;
			}
			const unsigned long cap = static_cast<unsigned long>(i * 32U + bit);
			if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0UL, 0UL) == -1) {
				return false;
			}
		}
	}
	return true;
}

static bool hasRootDirectSecbitsPrivs() {
	if (geteuid() != 0 || getuid() != 0) {
		return false;
	}
	if (prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL) != 0) {
		return false;
	}
	if (!hasEffectiveCap(CAP_SETPCAP) || !hasEffectiveCap(CAP_SETUID) ||
	    !hasEffectiveCap(CAP_SETGID) || !hasEffectiveCap(CAP_SYS_ADMIN)) {
		return false;
	}
	if (!procFileContains("/proc/self/setgroups", "allow")) {
		return false;
	}
	return idIsMapped("/proc/self/uid_map", 0) && idIsMapped("/proc/self/uid_map", 1000) &&
	       idIsMapped("/proc/self/gid_map", 0) && idIsMapped("/proc/self/gid_map", 1000);
}

enum class AmbientRaiseResult {
	kRaised,
	kPrctlFailed,
	kCapSetupFailed,
};

static AmbientRaiseResult tryRaiseAmbientCap(unsigned int cap, int* out_errno) {
	struct __user_cap_header_struct hdr = {
	    .version = _LINUX_CAPABILITY_VERSION_3,
	    .pid = 0,
	};
	std::array<struct __user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> data = {};
	if (CAP_TO_INDEX(cap) >= data.size()) {
		*out_errno = EINVAL;
		return AmbientRaiseResult::kCapSetupFailed;
	}
	if (syscall(__NR_capget, &hdr, data.data()) == -1) {
		*out_errno = errno;
		return AmbientRaiseResult::kCapSetupFailed;
	}
	data[CAP_TO_INDEX(cap)].inheritable |= CAP_TO_MASK(cap);
	if (syscall(__NR_capset, &hdr, data.data()) == -1) {
		*out_errno = errno;
		return AmbientRaiseResult::kCapSetupFailed;
	}
	errno = 0;
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, static_cast<unsigned long>(cap), 0UL,
		0UL) == -1) {
		*out_errno = errno;
		return AmbientRaiseResult::kPrctlFailed;
	}
	*out_errno = 0;
	return AmbientRaiseResult::kRaised;
}

static std::string readAllFd(int fd) {
	std::string output;
	char buf[4096];
	for (;;) {
		ssize_t n = TEMP_FAILURE_RETRY(read(fd, buf, sizeof(buf)));
		if (n <= 0) {
			break;
		}
		output.append(buf, static_cast<size_t>(n));
	}
	return output;
}

static void runChildCase(const char* name, void (*fn)()) {
	pid_t pid = fork();
	if (pid == -1) {
		reportFail(name, "fork() failed");
		return;
	}
	if (pid == 0) {
		logs::setLogLevel(logs::FATAL);
		fn();
		_exit(0);
	}
	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) {
			reportFail(name, "waitpid() failed");
			return;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		char buf[128];
		snprintf(buf, sizeof(buf), "child exited abnormally (status=0x%x, exit=%d, sig=%d)",
		    status, WIFEXITED(status) ? WEXITSTATUS(status) : -1,
		    WIFSIGNALED(status) ? WTERMSIG(status) : 0);
		reportFail(name, buf);
	}
}

static void failChild(const char* name, const char* msg) {
	fprintf(stderr, "FAIL [%s]: %s\n", name, msg);
	_exit(1);
}

static void assertAmbientRaiseBlocked(const char* name, unsigned int cap) {
	int amb_errno = 0;
	const AmbientRaiseResult res = tryRaiseAmbientCap(cap, &amb_errno);
	if (res == AmbientRaiseResult::kCapSetupFailed) {
		char buf[128];
		snprintf(buf, sizeof(buf),
		    "capget/capset setup failed before PR_CAP_AMBIENT_RAISE (errno=%d)", amb_errno);
		failChild(name, buf);
	}
	if (res != AmbientRaiseResult::kPrctlFailed || amb_errno != EPERM) {
		char buf[128];
		snprintf(buf, sizeof(buf),
		    "PR_CAP_AMBIENT_RAISE was not blocked with EPERM (errno=%d)", amb_errno);
		failChild(name, buf);
	}
}

static void caseDefaultSecurebits() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("default", "enterTestUserNs failed");
	}
	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("default", "user::initNs failed");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits != 0) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits 0x0, got %#x", bits);
		failChild("default", buf);
	}
	if (!hasEffectiveCap(CAP_SYS_ADMIN)) {
		failChild("default", "lost CAP_SYS_ADMIN after user::initNs");
	}
}

static void casePreservesUnlockedHardeningBits() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("unlocked_hardening", "enterTestUserNs failed");
	}
	const unsigned long expected = SECBIT_NOROOT | SECBIT_NO_CAP_AMBIENT_RAISE;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("unlocked_hardening", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("unlocked_hardening", "user::initNs failed");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[128];
		snprintf(buf, sizeof(buf),
		    "expected secbits %#lx, got %#x (inherited policy wiped)", expected, bits);
		failChild("unlocked_hardening", buf);
	}
	if (!hasEffectiveCap(CAP_SYS_ADMIN)) {
		failChild("unlocked_hardening", "lost CAP_SYS_ADMIN after user::initNs");
	}
}

static void caseAmbientRaisePolicyEnforced() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("ambient_raise_enforced", "enterTestUserNs failed");
	}
	if (prctl(PR_SET_SECUREBITS, SECBIT_NO_CAP_AMBIENT_RAISE, 0UL, 0UL, 0UL) == -1) {
		failChild("ambient_raise_enforced", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("ambient_raise_enforced", "user::initNs failed");
	}
	/* SECBIT_NO_CAP_AMBIENT_RAISE must remain active and block ambient cap raising. */
	assertAmbientRaiseBlocked("ambient_raise_enforced", CAP_SYS_ADMIN);
}

static void caseSupportsLockedHardeningBits() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("locked_hardening", "enterTestUserNs failed");
	}
	const unsigned long expected = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED |
				       SECBIT_NO_CAP_AMBIENT_RAISE |
				       SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("locked_hardening", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("locked_hardening",
		    "user::initNs failed under locked NOROOT/NO_CAP_AMBIENT_RAISE");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits %#lx, got %#x", expected, bits);
		failChild("locked_hardening", buf);
	}
	if (!hasEffectiveCap(CAP_SYS_ADMIN)) {
		failChild("locked_hardening", "lost CAP_SYS_ADMIN after user::initNs");
	}
}

static void caseSupportsKeepCapsLockedOff() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("keep_caps_locked_off", "enterTestUserNs failed");
	}
	const unsigned long expected =
	    SECBIT_KEEP_CAPS_LOCKED | SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("keep_caps_locked_off", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild(
		    "keep_caps_locked_off", "user::initNs failed when SECBIT_KEEP_CAPS locked off");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits %#lx, got %#x", expected, bits);
		failChild("keep_caps_locked_off", buf);
	}
	if (!hasEffectiveCap(CAP_SYS_ADMIN)) {
		failChild("keep_caps_locked_off", "lost CAP_SYS_ADMIN after user::initNs");
	}
}

static void caseSupportsKeepCapsLockedOn() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("keep_caps_locked_on", "enterTestUserNs failed");
	}
	const unsigned long expected = SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED | SECBIT_NOROOT;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("keep_caps_locked_on", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild(
		    "keep_caps_locked_on", "user::initNs failed when SECBIT_KEEP_CAPS locked on");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits %#lx, got %#x", expected, bits);
		failChild("keep_caps_locked_on", buf);
	}
}

static void caseClearsPreexistingUnlockedTempBits() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("clear_preexisting_temp", "enterTestUserNs failed");
	}
	const unsigned long initial = SECBIT_KEEP_CAPS | SECBIT_NO_SETUID_FIXUP | SECBIT_NOROOT;
	if (prctl(PR_SET_SECUREBITS, initial, 0UL, 0UL, 0UL) == -1) {
		failChild("clear_preexisting_temp", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeUserNsConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("clear_preexisting_temp", "user::initNs failed");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != SECBIT_NOROOT) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits %#lx, got %#x",
		    (unsigned long)SECBIT_NOROOT, bits);
		failChild("clear_preexisting_temp", buf);
	}
}

static void verifyFailsClosedNoSetuidFixup(const char* name, unsigned long initial) {
	nsj_t nsj = {};
	if (hasRootDirectSecbitsPrivs()) {
		/*
		 * Running as root with UID/GID 1000 mapped: target 1000:1000 from 0:0 so any
		 * premature setresgid()/setresuid() call would visibly mutate credentials.
		 */
		nsj = makeNoUserNsRootConfig(1000, 1000);
	} else {
		if (!enterTestUserNs(1000, 1000)) {
			failChild(name, "enterTestUserNs failed");
		}
		nsj = makeUserNsConfig(1000, 1000);
	}

	if (prctl(PR_SET_SECUREBITS, initial, 0UL, 0UL, 0UL) == -1) {
		failChild(name, "prctl(PR_SET_SECUREBITS) setup failed");
	}

	uid_t ruid_before = 0, euid_before = 0, suid_before = 0;
	gid_t rgid_before = 0, egid_before = 0, sgid_before = 0;
	if (getresuid(&ruid_before, &euid_before, &suid_before) == -1 ||
	    getresgid(&rgid_before, &egid_before, &sgid_before) == -1) {
		failChild(name, "getresuid/getresgid before initNs failed");
	}

	int log_pipe[2];
	if (pipe2(log_pipe, O_CLOEXEC) == -1) {
		failChild(name, "pipe2 failed");
	}
	logs::logFile("", log_pipe[1]);
	close(log_pipe[1]);
	logs::setLogLevel(logs::DEBUG);

	const bool ok = user::initNs(&nsj);

	logs::setLogLevel(logs::FATAL);
	logs::logFile("", STDERR_FILENO);
	const std::string log_output = readAllFd(log_pipe[0]);
	close(log_pipe[0]);

	if (ok) {
		failChild(name, "user::initNs unexpectedly succeeded with NO_SETUID_FIXUP locked");
	}

	uid_t ruid_after = 0, euid_after = 0, suid_after = 0;
	gid_t rgid_after = 0, egid_after = 0, sgid_after = 0;
	if (getresuid(&ruid_after, &euid_after, &suid_after) == -1 ||
	    getresgid(&rgid_after, &egid_after, &sgid_after) == -1) {
		failChild(name, "getresuid/getresgid after initNs failed");
	}
	if (ruid_after != ruid_before || euid_after != euid_before || suid_after != suid_before ||
	    rgid_after != rgid_before || egid_after != egid_before || sgid_after != sgid_before) {
		char buf[192];
		snprintf(buf, sizeof(buf),
		    "credentials mutated on failure: uid (%u,%u,%u)->(%u,%u,%u) "
		    "gid (%u,%u,%u)->(%u,%u,%u)",
		    ruid_before, euid_before, suid_before, ruid_after, euid_after, suid_after,
		    rgid_before, egid_before, sgid_before, rgid_after, egid_after, sgid_after);
		failChild(name, buf);
	}

	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != initial) {
		char buf[96];
		snprintf(
		    buf, sizeof(buf), "expected secbits %#lx unchanged, got %#x", initial, bits);
		failChild(name, buf);
	}

	if (log_output.find("PR_SET_SECUREBITS") != std::string::npos ||
	    log_output.find("setresgid") != std::string::npos ||
	    log_output.find("setgroups") != std::string::npos ||
	    log_output.find("setresuid") != std::string::npos) {
		failChild(name,
		    ("user::initNs attempted securebits/credential mutation before failing:\n" +
			log_output)
			.c_str());
	}
	if (log_output.find("SECBIT_NO_SETUID_FIXUP") == std::string::npos) {
		failChild(
		    name, ("expected diagnostic mentioning SECBIT_NO_SETUID_FIXUP:\n" + log_output)
			      .c_str());
	}
}

static void caseFailsClosedNoSetuidFixupLockedOff() {
	verifyFailsClosedNoSetuidFixup(
	    "fixup_locked_off", SECBIT_NO_SETUID_FIXUP_LOCKED | SECBIT_NOROOT);
}

static void caseFailsClosedNoSetuidFixupLockedOn() {
	verifyFailsClosedNoSetuidFixup("fixup_locked_on",
	    SECBIT_NO_SETUID_FIXUP | SECBIT_NO_SETUID_FIXUP_LOCKED | SECBIT_NOROOT);
}

static void caseFailsClosedNoSetuidFixupLockedOnKeepCapsLockedOff() {
	verifyFailsClosedNoSetuidFixup("fixup_locked_on_keep_caps_locked",
	    SECBIT_NO_SETUID_FIXUP | SECBIT_NO_SETUID_FIXUP_LOCKED | SECBIT_KEEP_CAPS_LOCKED |
		SECBIT_NOROOT);
}

static void caseRestoresSecurebitsOnCredentialFailure() {
	if (!enterTestUserNs(1000, 1000)) {
		failChild("restore_on_failure", "enterTestUserNs failed");
	}
	const unsigned long expected = SECBIT_NOROOT | SECBIT_NO_CAP_AMBIENT_RAISE;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("restore_on_failure", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	/* Target UID 12345 is unmapped, so setresuid() fails after securebits were raised. */
	nsj_t nsj = makeUserNsConfig(12345, 1000);
	if (user::initNs(&nsj)) {
		failChild(
		    "restore_on_failure", "user::initNs unexpectedly succeeded for unmapped UID");
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[128];
		snprintf(buf, sizeof(buf),
		    "expected secbits restored to %#lx on setresuid failure, got %#x", expected,
		    bits);
		failChild("restore_on_failure", buf);
	}
}

static void caseRootUidTransitionKeepCapsLocked() {
	const unsigned long expected = SECBIT_KEEP_CAPS_LOCKED | SECBIT_NOROOT |
				       SECBIT_NOROOT_LOCKED | SECBIT_NO_CAP_AMBIENT_RAISE |
				       SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
	if (prctl(PR_SET_SECUREBITS, expected, 0UL, 0UL, 0UL) == -1) {
		failChild("root_uid_transition", "prctl(PR_SET_SECUREBITS) setup failed");
	}

	nsj_t nsj = makeNoUserNsRootConfig(1000, 1000);
	if (!user::initNs(&nsj)) {
		failChild("root_uid_transition", "user::initNs failed during 0 -> 1000 transition "
						 "under SECBIT_KEEP_CAPS_LOCKED");
	}

	uid_t ruid = 0, euid = 0, suid = 0;
	gid_t rgid = 0, egid = 0, sgid = 0;
	if (getresuid(&ruid, &euid, &suid) == -1 || getresgid(&rgid, &egid, &sgid) == -1) {
		failChild("root_uid_transition", "getresuid/getresgid failed");
	}
	if (ruid != 1000 || euid != 1000 || suid != 1000 || rgid != 1000 || egid != 1000 ||
	    sgid != 1000) {
		char buf[128];
		snprintf(buf, sizeof(buf),
		    "expected uid/gid 1000, got uid=(%u,%u,%u) gid=(%u,%u,%u)", ruid, euid, suid,
		    rgid, egid, sgid);
		failChild("root_uid_transition", buf);
	}
	int bits = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (bits < 0 || static_cast<unsigned long>(bits) != expected) {
		char buf[96];
		snprintf(buf, sizeof(buf), "expected secbits %#lx, got %#x", expected, bits);
		failChild("root_uid_transition", buf);
	}
	if (!hasEffectiveCap(CAP_SYS_ADMIN)) {
		failChild("root_uid_transition",
		    "lost CAP_SYS_ADMIN across 0 -> 1000 transition under SECBIT_KEEP_CAPS_LOCKED");
	}
	assertAmbientRaiseBlocked("root_uid_transition", CAP_SYS_ADMIN);
}

static bool parseStrictUnsignedLong(const char* str, int base, unsigned long* out) {
	if (str == nullptr || str[0] == '\0') {
		return false;
	}
	const unsigned char first = static_cast<unsigned char>(str[0]);
	if (isspace(first) || first == '-' || first == '+' || !isdigit(first)) {
		return false;
	}
	char* end = nullptr;
	errno = 0;
	const unsigned long val = strtoul(str, &end, base);
	if (errno != 0 || end == str || *end != '\0') {
		return false;
	}
	*out = val;
	return true;
}

static int runProbeSecbits(int argc, char* argv[]) {
	if (argc != 3 && argc != 5) {
		fprintf(
		    stderr, "usage: %s --probe-secbits <expected_secbits> [uid gid]\n", argv[0]);
		return 2;
	}
	unsigned long expected = 0;
	if (!parseStrictUnsignedLong(argv[2], 0, &expected)) {
		fprintf(stderr, "probe: invalid expected secbits '%s'\n", argv[2]);
		return 2;
	}
	int cur = prctl(PR_GET_SECUREBITS, 0UL, 0UL, 0UL, 0UL);
	if (cur < 0) {
		perror("probe: prctl(PR_GET_SECUREBITS)");
		return 3;
	}
	if (static_cast<unsigned long>(cur) != expected) {
		fprintf(stderr, "probe: expected secbits %#lx, got %#x\n", expected, cur);
		return 4;
	}
	if (argc == 5) {
		unsigned long exp_uid_ul = 0;
		unsigned long exp_gid_ul = 0;
		if (!parseStrictUnsignedLong(argv[3], 10, &exp_uid_ul) ||
		    exp_uid_ul > std::numeric_limits<uid_t>::max()) {
			fprintf(stderr, "probe: invalid expected uid '%s'\n", argv[3]);
			return 2;
		}
		if (!parseStrictUnsignedLong(argv[4], 10, &exp_gid_ul) ||
		    exp_gid_ul > std::numeric_limits<gid_t>::max()) {
			fprintf(stderr, "probe: invalid expected gid '%s'\n", argv[4]);
			return 2;
		}
		const uid_t exp_uid = static_cast<uid_t>(exp_uid_ul);
		const gid_t exp_gid = static_cast<gid_t>(exp_gid_ul);
		uid_t ruid = 0, euid = 0, suid = 0;
		gid_t rgid = 0, egid = 0, sgid = 0;
		if (getresuid(&ruid, &euid, &suid) == -1 || getresgid(&rgid, &egid, &sgid) == -1) {
			perror("probe: getresuid/getresgid");
			return 5;
		}
		if (ruid != exp_uid || euid != exp_uid || suid != exp_uid || rgid != exp_gid ||
		    egid != exp_gid || sgid != exp_gid) {
			fprintf(stderr,
			    "probe: expected uid/gid %lu/%lu, got uid=(%u,%u,%u) gid=(%u,%u,%u)\n",
			    exp_uid_ul, exp_gid_ul, ruid, euid, suid, rgid, egid, sgid);
			return 6;
		}
	}
	return 0;
}

static void testLiveNsjailRootEndToEnd(
    const char* name, const char* nsjail_bin, unsigned long secbits) {
	char self_path[PATH_MAX];
	if (realpath("/proc/self/exe", self_path) == nullptr) {
		reportFail(name, "realpath(/proc/self/exe) failed");
		return;
	}
	const std::string self_bind = std::string(self_path) + ":/tmp/secbits_probe";
	char expected_hex[32];
	snprintf(expected_hex, sizeof(expected_hex), "%#lx", secbits);

	int pipefd[2];
	if (pipe2(pipefd, O_CLOEXEC) == -1) {
		reportFail(name, "pipe2 failed");
		return;
	}

	pid_t pid = fork();
	if (pid == -1) {
		close(pipefd[0]);
		close(pipefd[1]);
		reportFail(name, "fork failed");
		return;
	}
	if (pid == 0) {
		close(pipefd[0]);
		if (dup2(pipefd[1], STDERR_FILENO) == -1) {
			_exit(126);
		}
		close(pipefd[1]);
		/*
		 * Running as root with /proc/self/setgroups = "allow" and UID/GID 1000 mapped:
		 * raise permitted capabilities into the ambient set before enabling SECBIT_NOROOT
		 * (matching privileged launchers such as systemd AmbientCapabilities= +
		 * SecureBits=noroot) so nsjail retains capabilities across execv() and exercises
		 * the real 0 -> 1000 transition, mount setup, capability drop, and sandboxee
		 * execve().
		 */
		if (!raisePermittedAmbientCaps()) {
			perror("raisePermittedAmbientCaps");
			_exit(123);
		}
		if (prctl(PR_SET_SECUREBITS, secbits, 0UL, 0UL, 0UL) == -1) {
			perror("prctl(PR_SET_SECUREBITS)");
			_exit(124);
		}
		const char* const argv[] = {
		    nsjail_bin,
		    "-Mo",
		    "--disable_clone_newuser",
		    "--disable_clone_newnet",
		    "--chroot",
		    "/",
		    "-T",
		    "/tmp",
		    "-R",
		    self_bind.c_str(),
		    "--disable_proc",
		    "--rlimit_as",
		    "hard",
		    "--user",
		    "1000",
		    "--group",
		    "1000",
		    "--",
		    "/tmp/secbits_probe",
		    "--probe-secbits",
		    expected_hex,
		    "1000",
		    "1000",
		    nullptr,
		};
		execv(nsjail_bin, const_cast<char* const*>(argv));
		_exit(127);
	}

	close(pipefd[1]);
	const std::string err_output = readAllFd(pipefd[0]);
	close(pipefd[0]);

	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) {
			reportFail(name, "waitpid failed");
			return;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		char msg[128];
		snprintf(msg, sizeof(msg),
		    "root live nsjail failed (status=0x%x, exit=%d, sig=%d):\n", status,
		    WIFEXITED(status) ? WEXITSTATUS(status) : -1,
		    WIFSIGNALED(status) ? WTERMSIG(status) : 0);
		reportFail(name, (std::string(msg) + err_output).c_str());
		return;
	}
	if (err_output.find("Mode: STANDALONE_ONCE") == std::string::npos) {
		reportFail(name, ("nsjail did not start as expected:\n" + err_output).c_str());
		return;
	}
	if (err_output.find("PR_SET_SECUREBITS") != std::string::npos) {
		reportFail(name, ("nsjail failed on PR_SET_SECUREBITS:\n" + err_output).c_str());
	}
}

static void testLiveNsjailLockedSecbitsNonRoot(
    const char* name, const char* nsjail_bin, unsigned long secbits) {
	int pipefd[2];
	if (pipe2(pipefd, O_CLOEXEC) == -1) {
		reportFail(name, "pipe2 failed");
		return;
	}

	pid_t pid = fork();
	if (pid == -1) {
		close(pipefd[0]);
		close(pipefd[1]);
		reportFail(name, "fork failed");
		return;
	}
	if (pid == 0) {
		close(pipefd[0]);
		if (dup2(pipefd[1], STDERR_FILENO) == -1) {
			_exit(126);
		}
		close(pipefd[1]);
		if (!enterTestUserNs(0, 0)) {
			_exit(125);
		}
		if (!raisePermittedAmbientCaps()) {
			perror("raisePermittedAmbientCaps");
			_exit(123);
		}
		if (prctl(PR_SET_SECUREBITS, secbits, 0UL, 0UL, 0UL) == -1) {
			perror("prctl(PR_SET_SECUREBITS)");
			_exit(124);
		}
		const char* const argv[] = {
		    nsjail_bin,
		    "-Mo",
		    "--disable_clone_newuser",
		    "--disable_clone_newnet",
		    "--chroot",
		    "/",
		    "--user",
		    "0",
		    "--group",
		    "0",
		    "--",
		    "/bin/true",
		    nullptr,
		};
		execv(nsjail_bin, const_cast<char* const*>(argv));
		_exit(127);
	}

	close(pipefd[1]);
	const std::string err_output = readAllFd(pipefd[0]);
	close(pipefd[0]);

	int status = 0;
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) {
			reportFail(name, "waitpid failed");
			return;
		}
	}
	/*
	 * In an unprivileged user namespace, Linux requires writing "deny" to /proc/self/setgroups
	 * before /proc/self/gid_map can be populated. Raising permitted ambient capabilities before
	 * enabling SECBIT_NOROOT | SECBIT_NOROOT_LOCKED verifies the ambient-cap handoff across
	 * execv(nsjail_bin) (otherwise nsjail starts with zero capabilities and fails clone() with
	 * EPERM). Under --disable_clone_newuser, nsjail then intentionally fails closed with exit
	 * 255 when setgroups(0, []) returns EPERM. Asserting that stderr reaches setgroups(0, [])
	 * EPERM (with no PR_SET_SECUREBITS error) proves clone(), PR_SET_SECUREBITS, and
	 * setResGid() all succeeded under the locked securebits policy; full end-to-end execution
	 * through execve() is verified when running as root.
	 */
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 255) {
		char msg[128];
		snprintf(msg, sizeof(msg),
		    "expected exit 255 at setgroups=deny boundary (status=0x%x, exit=%d, "
		    "sig=%d):\n",
		    status, WIFEXITED(status) ? WEXITSTATUS(status) : -1,
		    WIFSIGNALED(status) ? WTERMSIG(status) : 0);
		reportFail(name, (std::string(msg) + err_output).c_str());
		return;
	}
	if (err_output.find("Mode: STANDALONE_ONCE") == std::string::npos) {
		reportFail(name, ("nsjail did not start as expected:\n" + err_output).c_str());
		return;
	}
	if (err_output.find("PR_SET_SECUREBITS") != std::string::npos) {
		reportFail(name, ("nsjail failed on PR_SET_SECUREBITS:\n" + err_output).c_str());
		return;
	}
	const std::string expected_setgroups_err =
	    std::string("setgroups(0, []) failed: ") + strerror(EPERM);
	if (err_output.find(expected_setgroups_err) == std::string::npos) {
		reportFail(
		    name, ("expected nsjail to pass PR_SET_SECUREBITS + setResGid() and reach '" +
			      expected_setgroups_err + "':\n" + err_output)
			      .c_str());
	}
}

static void testLiveNsjailLockedSecbits(const char* nsjail_bin) {
	if (hasRootDirectSecbitsPrivs()) {
		testLiveNsjailRootEndToEnd("live_nsjail_root_unlocked_hardening", nsjail_bin,
		    SECBIT_NOROOT | SECBIT_NO_CAP_AMBIENT_RAISE);
		testLiveNsjailRootEndToEnd("live_nsjail_root_locked_keep_caps", nsjail_bin,
		    SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_KEEP_CAPS_LOCKED |
			SECBIT_NO_CAP_AMBIENT_RAISE | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED);
	} else {
		testLiveNsjailLockedSecbitsNonRoot("live_nsjail_locked_ambient", nsjail_bin,
		    SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_NO_CAP_AMBIENT_RAISE |
			SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED);
		testLiveNsjailLockedSecbitsNonRoot("live_nsjail_keep_caps_locked", nsjail_bin,
		    SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_KEEP_CAPS_LOCKED |
			SECBIT_NO_CAP_AMBIENT_RAISE | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED);
	}
}

int main(int argc, char* argv[]) {
	if (argc >= 2 && strcmp(argv[1], "--probe-secbits") == 0) {
		return runProbeSecbits(argc, argv);
	}

	int userns_errno = 0;
	if (!canCreateUserNs(&userns_errno)) {
		if (userns_errno == EPERM || userns_errno == EACCES) {
			printf(
			    "SKIP: cannot create a user namespace: %s\n", strerror(userns_errno));
			return 0;
		}
		fprintf(stderr, "FAIL: unshare(CLONE_NEWUSER) probe failed: %s\n",
		    strerror(userns_errno));
		return 1;
	}

	const char* nsjail_bin = (argc >= 2) ? argv[1] : "./nsjail";

	runChildCase("default", caseDefaultSecurebits);
	runChildCase("unlocked_hardening", casePreservesUnlockedHardeningBits);
	runChildCase("ambient_raise_enforced", caseAmbientRaisePolicyEnforced);
	runChildCase("locked_hardening", caseSupportsLockedHardeningBits);
	runChildCase("keep_caps_locked_off", caseSupportsKeepCapsLockedOff);
	runChildCase("keep_caps_locked_on", caseSupportsKeepCapsLockedOn);
	runChildCase("clear_preexisting_temp", caseClearsPreexistingUnlockedTempBits);
	runChildCase("fixup_locked_off", caseFailsClosedNoSetuidFixupLockedOff);
	runChildCase("fixup_locked_on", caseFailsClosedNoSetuidFixupLockedOn);
	runChildCase("fixup_locked_on_keep_caps_locked",
	    caseFailsClosedNoSetuidFixupLockedOnKeepCapsLockedOff);
	runChildCase("restore_on_failure", caseRestoresSecurebitsOnCredentialFailure);

	if (hasRootDirectSecbitsPrivs()) {
		runChildCase("root_uid_transition", caseRootUidTransitionKeepCapsLocked);
	}

	testLiveNsjailLockedSecbits(nsjail_bin);

	if (g_failures > 0) {
		fprintf(stderr, "user_securebits_test: %d check(s) failed\n", g_failures);
		return 1;
	}
	puts("user_securebits_test: passed");
	return 0;
}
