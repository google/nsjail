/*

   nsjail - CLONE_PID routines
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

#include "pid.h"
#include <errno.h>
#include <linux/capability.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <unistd.h>

#include "logs.h"
#include "subproc.h"
#include "missing_defs.h"
#include "util.h"
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

namespace pid {

bool initNs(nsj_t* nsj) {
	if (nsj->njc.mode() != nsjail::Mode::EXECVE) {
		return true;
	}
	if (!nsj->njc.clone_newpid()) {
		return true;
	}

	LOG_D("Creating a dummy 'init' process");

	/*
	 * If -Me is used then we need to create permanent init inside PID ns, otherwise only the
	 * first clone/fork will work, and the rest will fail with ENOMEM (see 'man pid_namespaces'
	 * for details on this behavior)
	 */
	pid_t parent_pid = getpid();
	pid_t pid = subproc::cloneProc(CLONE_FS, 0);
	if (pid == -1) {
		PLOG_E("Couldn't create a dummy init process");
		return false;
	}
	if (pid > 0) {
		LOG_D("Created a dummy 'init' process with PID=%d", pid);
		return true;
	}

	if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) == -1) {
		PLOG_W("prctl(PR_SET_PDEATHSIG, SIGKILL) failed");
	}
	if (getppid() != parent_pid) {
		_exit(0);
	}
	if (prctl(PR_SET_NAME, "ns-init", 0UL, 0UL, 0UL) == -1) {
		PLOG_W("prctl(PR_SET_NAME, 'ns-init') failed");
	}
	if (prctl(PR_SET_DUMPABLE, 0UL, 0UL, 0UL, 0UL) == -1) {
		PLOG_W("prctl(PR_SET_DUMPABLE, 0) failed");
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == -1) {
		PLOG_W("prctl(PR_SET_NO_NEW_PRIVS, 1) failed");
	}
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0UL, 0UL, 0UL) == -1 && errno != EINVAL) {
		PLOG_W("prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL) failed");
	}
	{
		const struct __user_cap_header_struct cap_hdr = {
		    .version = _LINUX_CAPABILITY_VERSION_3,
		    .pid = 0,
		};
		struct __user_cap_data_struct cap_data[_LINUX_CAPABILITY_U32S_3] = {};
		if (util::syscall(__NR_capset, (uintptr_t)&cap_hdr, (uintptr_t)cap_data) == -1) {
			PLOG_W("capset() failed in ns-init");
		}
	}
	
	/* Act sort-a like a init by reaping zombie processes */
	struct sigaction sa = {};
	sa.sa_handler = SIG_DFL;
	sa.sa_flags = SA_NOCLDWAIT | SA_NOCLDSTOP;
	sa.sa_restorer = NULL;
	sigemptyset(&sa.sa_mask);

	if (sigaction(SIGCHLD, &sa, NULL) == -1) {
		PLOG_W("Couldn't set sighandler for SIGCHLD");
	}
	/* ns-init never execs and needs no file descriptors; close all inherited FDs */
	if (util::syscall(__NR_close_range, 0U, ~0U, 0U) == -1) {
		long max_fd = sysconf(_SC_OPEN_MAX);
		if (max_fd < 0) {
			max_fd = 1024;
		}
		for (long fd = 0; fd < max_fd; fd++) {
			close((int)fd);
		}
	}
	
	for (;;) {
		pause();
	}
}

}  // namespace pid
