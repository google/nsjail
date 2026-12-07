/*

   nsjail - cgroup2 namespacing
   -----------------------------------------

   Copyright 2014 Google Inc. All Rights Reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

#include "cgroup2.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <sstream>

#include "logs.h"
#include "util.h"

namespace cgroup2 {

static bool addPidToProcList(const std::string& cgroup_path, pid_t pid) {
	std::string pid_str = std::to_string(pid);

	LOG_D("Adding pid='%s' to cgroup.procs", pid_str.c_str());
	if (!util::writeBufToFile((cgroup_path + "/cgroup.procs").c_str(), pid_str.c_str(),
		pid_str.length(), O_WRONLY | O_CLOEXEC)) {
		LOG_W("Could not update cgroup.procs");
		return false;
	}
	return true;
}

static std::string getCgroupPath(nsj_t* nsj, pid_t pid) {
	return nsj->njc.cgroupv2_mount() + "/NSJAIL." + std::to_string(pid);
}
static std::string getJailCgroupPath(nsj_t* nsj) {
	return nsj->njc.cgroupv2_mount() + "/NSJAIL_SELF." + std::to_string(getpid());
}

static bool createCgroup(const std::string& cgroup_path, pid_t pid) {
	LOG_D("Create '%s' for pid=%d", cgroup_path.c_str(), (int)pid);
	if (mkdir(cgroup_path.c_str(), 0700) == -1 && errno != EEXIST) {
		PLOG_W("mkdir('%s', 0700) failed", cgroup_path.c_str());
		return false;
	}
	return true;
}

/*
 * NSJAIL.<pid> can be left over from an earlier jail with the same PID: rmdir() in
 * finishFromParent() fails while processes that jail left behind (e.g. daemonized ones, with
 * clone_newpid disabled) are still in it. Replace an empty leftover, which may still carry the
 * earlier jail's limits, and refuse to put the jail into one that holds processes, which the
 * kernel reports by failing rmdir().
 */
static bool createFreshCgroup(const std::string& cgroup_path, pid_t pid) {
	LOG_D("Create '%s' for pid=%d", cgroup_path.c_str(), (int)pid);
	if (mkdir(cgroup_path.c_str(), 0700) == 0) {
		return true;
	}
	if (errno != EEXIST) {
		PLOG_W("mkdir('%s', 0700) failed", cgroup_path.c_str());
		return false;
	}
	if (rmdir(cgroup_path.c_str()) == -1 && errno != ENOENT) {
		PLOG_E("'%s' is left over from an earlier jail, refusing to reuse it",
		    cgroup_path.c_str());
		return false;
	}
	if (mkdir(cgroup_path.c_str(), 0700) == -1) {
		PLOG_W("mkdir('%s', 0700) failed", cgroup_path.c_str());
		return false;
	}
	return true;
}

static bool moveSelfIntoChildCgroup(nsj_t* nsj) {
	/*
	 * Move ourselves into another group to avoid the 'No internal processes' rule
	 * https://unix.stackexchange.com/a/713343
	 */
	std::string jail_cgroup_path = getJailCgroupPath(nsj);
	LOG_I("nsjail is moving itself to a new child cgroup: %s\n", jail_cgroup_path.c_str());
	RETURN_ON_FAILURE(createCgroup(jail_cgroup_path, getpid()));
	RETURN_ON_FAILURE(addPidToProcList(jail_cgroup_path, 0));
	return true;
}

static bool enableCgroupSubtree(nsj_t* nsj, const std::string& controller, pid_t pid) {
	std::string cgroup_path = nsj->njc.cgroupv2_mount();
	LOG_D("Enable cgroup.subtree_control +'%s' to '%s' for pid=%d", controller.c_str(),
	    cgroup_path.c_str(), pid);
	std::string val = "+" + controller;

	/*
	 * Try once without moving the nsjail process and if that fails then try moving the nsjail
	 * process into a child cgroup before trying a second time.
	 */
	if (util::writeBufToFile((cgroup_path + "/cgroup.subtree_control").c_str(), val.c_str(),
		val.length(), O_WRONLY | O_CLOEXEC, false)) {
		return true;
	}
	if (errno == EBUSY) {
		RETURN_ON_FAILURE(moveSelfIntoChildCgroup(nsj));
		if (util::writeBufToFile((cgroup_path + "/cgroup.subtree_control").c_str(),
			val.c_str(), val.length(), O_WRONLY | O_CLOEXEC)) {
			return true;
		}
	}
	LOG_E(
	    "Could not apply '%s' to cgroup.subtree_control in '%s'. nsjail MUST be run from root "
	    "and the cgroup mount path must refer to the root/host cgroup to use cgroupv2. If you "
	    "use Docker, you may need to run the container with --cgroupns=host so that nsjail can"
	    " access the host/root cgroupv2 hierarchy. An alternative is mounting (or remounting) "
	    "the cgroupv2 filesystem but using the flag is just simpler.",
	    val.c_str(), cgroup_path.c_str());
	return false;
}

static bool writeToCgroup(
    const std::string& cgroup_path, const std::string& resource, const std::string& value) {
	LOG_I("Setting '%s' to '%s'", resource.c_str(), value.c_str());

	if (!util::writeBufToFile(
		(cgroup_path + "/" + resource).c_str(), value.c_str(), value.length(),
		O_WRONLY | O_CLOEXEC)) {
		LOG_W("Could not update %s", resource.c_str());
		return false;
	}
	return true;
}

static void removeCgroup(const std::string& cgroup_path) {
	LOG_D("Remove '%s'", cgroup_path.c_str());
	if (rmdir(cgroup_path.c_str()) == -1) {
		PLOG_W("rmdir('%s') failed", cgroup_path.c_str());
	}
}

static bool needMemoryController(nsj_t* nsj) {
	/*
	 * Check if we need 'memory'
	 * This matches the check in initNsFromParentMem()
	 */
	ssize_t swap_max = nsj->njc.cgroup_mem_swap_max();
	if (nsj->njc.cgroup_mem_memsw_max() > (size_t)0) {
		swap_max = nsj->njc.cgroup_mem_memsw_max() - nsj->njc.cgroup_mem_max();
	}
	if (nsj->njc.cgroup_mem_max() == (size_t)0 && swap_max < (ssize_t)0) {
		return false;
	}
	return true;
}

static bool needPidsController(nsj_t* nsj) {
	return nsj->njc.cgroup_pids_max() != 0;
}

static bool needCpuController(nsj_t* nsj) {
	return nsj->njc.cgroup_cpu_ms_per_sec() != 0U;
}

static bool hasController(const std::string& controllers, const std::string& controller) {
	std::istringstream ss(controllers);
	std::string word;
	while (ss >> word) {
		if (word == controller) {
			return true;
		}
	}
	return false;
}

bool setup(nsj_t* nsj) {
	/*
	 * Read from cgroup.subtree_control in the root to see if
	 * the controllers we need are there.
	 */
	auto p = nsj->njc.cgroupv2_mount() + "/cgroup.subtree_control";
	std::string subtree_control;
	if (!util::readFromFileToStr(p.c_str(), &subtree_control)) {
		LOG_W("cgroupv2 setup: Could not read root subtree_control");
		return false;
	}

	if (needMemoryController(nsj) && !hasController(subtree_control, "memory")) {
		RETURN_ON_FAILURE(enableCgroupSubtree(nsj, "memory", getpid()));
	}
	if (needPidsController(nsj) && !hasController(subtree_control, "pids")) {
		RETURN_ON_FAILURE(enableCgroupSubtree(nsj, "pids", getpid()));
	}
	if (needCpuController(nsj) && !hasController(subtree_control, "cpu")) {
		RETURN_ON_FAILURE(enableCgroupSubtree(nsj, "cpu", getpid()));
	}

	return true;
}

bool detectCgroupv2(nsj_t* nsj) {
	/*
	 * Check cgroupv2_mount, if it is a cgroup2 mount, use it.
	 */
	struct statfs buf;
	if (statfs(nsj->njc.cgroupv2_mount().c_str(), &buf)) {
		LOG_D("statfs %s failed with %d", nsj->njc.cgroupv2_mount().c_str(), errno);
		nsj->njc.set_use_cgroupv2(false);
		return false;
	}
	nsj->njc.set_use_cgroupv2(buf.f_type == CGROUP2_SUPER_MAGIC);
	return true;
}

static bool initNsFromParentMem(nsj_t* nsj, const std::string& cgroup_path) {
	size_t mem_max = nsj->njc.cgroup_mem_max();
	if (mem_max == (size_t)0 && nsj->njc.cgroup_mem_memsw_max() > (size_t)0) {
		/*
		 * cgroup v2 has no combined RAM+swap limit knob (the v1 equivalent is
		 * memory.memsw.limit_in_bytes). Default the RAM limit to the memsw
		 * value: otherwise memory.max would stay unwritten and RAM would be
		 * left unlimited, contradicting the documented "maximum cumulative
		 * size of RAM + swap".
		 */
		mem_max = nsj->njc.cgroup_mem_memsw_max();
	}

	ssize_t swap_max = nsj->njc.cgroup_mem_swap_max();
	if (nsj->njc.cgroup_mem_memsw_max() > (size_t)0) {
		swap_max = nsj->njc.cgroup_mem_memsw_max() - mem_max;
	}

	if (!needMemoryController(nsj)) {
		return true;
	}

	if (mem_max > (size_t)0) {
		RETURN_ON_FAILURE(
		    writeToCgroup(cgroup_path, "memory.max", std::to_string(mem_max)));
	}

	if (swap_max >= (ssize_t)0) {
		RETURN_ON_FAILURE(
		    writeToCgroup(cgroup_path, "memory.swap.max", std::to_string(swap_max)));
	}

	return true;
}

static bool initNsFromParentPids(nsj_t* nsj, const std::string& cgroup_path) {
	if (nsj->njc.cgroup_pids_max() == 0U) {
		return true;
	}
	return writeToCgroup(cgroup_path, "pids.max", std::to_string(nsj->njc.cgroup_pids_max()));
}

static bool initNsFromParentCpu(nsj_t* nsj, const std::string& cgroup_path) {
	if (nsj->njc.cgroup_cpu_ms_per_sec() == 0U) {
		return true;
	}

	/*
	 * The maximum bandwidth limit in the format: `$MAX $PERIOD`.
	 * This indicates that the group may consume up to $MAX in each $PERIOD
	 * duration.
	 */
	std::string cpu_ms_per_sec_str = std::to_string((uint64_t)nsj->njc.cgroup_cpu_ms_per_sec() * 1000ULL);
	cpu_ms_per_sec_str += " 1000000";
	return writeToCgroup(cgroup_path, "cpu.max", cpu_ms_per_sec_str);
}

bool initNsFromParent(nsj_t* nsj, pid_t pid) {
	if (!needMemoryController(nsj) && !needPidsController(nsj) && !needCpuController(nsj)) {
		return true;
	}
	/* All controllers share one cgroup: create it and add the jail to it once. */
	std::string cgroup_path = getCgroupPath(nsj, pid);
	RETURN_ON_FAILURE(createFreshCgroup(cgroup_path, pid));
	RETURN_ON_FAILURE(addPidToProcList(cgroup_path, pid));
	RETURN_ON_FAILURE(initNsFromParentMem(nsj, cgroup_path));
	RETURN_ON_FAILURE(initNsFromParentPids(nsj, cgroup_path));
	return initNsFromParentCpu(nsj, cgroup_path);
}

void finishFromParent(nsj_t* nsj, pid_t pid) {
	if (needMemoryController(nsj) || needPidsController(nsj) || needCpuController(nsj)) {
		removeCgroup(getCgroupPath(nsj, pid));
	}
}

bool initUser(nsj_t* nsj) {
	return true;
}

}  // namespace cgroup2
