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

#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <sys/wait.h>
#include <unistd.h>

#include "contain.h"
#include "logs.h"
#include "subproc.h"

namespace pid {

static pid_t sandboxeePid = -1;

static void forwardSignal(int signo) {
	if (sandboxeePid > 0) {
		kill(sandboxeePid, signo);
	}
}

bool initNs(nsj_t* nsj, pid_t* expected_parent) {
	if (nsj->njc.mode() != nsjail::Mode::EXECVE) {
		return true;
	}
	if (!nsj->njc.clone_newpid()) {
		return true;
	}

	/*
	 * unshare(CLONE_NEWPID), already called higher up in runChild(), never moves its own
	 * caller into the new PID namespace - the kernel only places a subsequently *forked*
	 * child there, as that child's PID 1 (see 'man unshare', NOTES). Without this fork, the
	 * sandboxed process launched below would silently keep running in the host's PID
	 * namespace, visible to (and able to signal) other host processes of the same uid.
	 */
	pid_t pid = subproc::cloneProc(CLONE_FS, SIGCHLD);
	if (pid == -1) {
		PLOG_E("Couldn't fork the sandboxed process into its own PID namespace");
		return false;
	}
	if (pid == 0) {
		/* We're PID 1 of the new namespace now: continue on to become the sandboxee.
		 * getppid() returns 0 here - our real parent (the wait wrapper below) lives in
		 * the ancestor namespace, which a namespace's own PID 1 cannot see at all (see
		 * 'man pid_namespaces'). Update *expected_parent (threaded down through
		 * containProc()) so the later containPrepareEnv() re-arm of PR_SET_PDEATHSIG -
		 * cleared across this fork(2) - checks against our actual new parent instead of
		 * the stale pre-fork value captured by the top-level EXECVE caller. */
		*expected_parent = getppid();
		return contain::setupParentDeathSignal(-1, *expected_parent);
	}

	/*
	 * We stay behind in the old (host) PID namespace - unavoidable, see above - so act as a
	 * thin wait()+signal-forwarding wrapper instead of running any of the sandbox itself:
	 * forward common termination signals to the sandboxee and exit with its status, so an
	 * external 'kill <nsjail_pid>' or Ctrl-C keeps behaving as it did when this was a single
	 * process.
	 */
	sandboxeePid = pid;
	struct sigaction sa = {};
	sa.sa_handler = forwardSignal;
	sigemptyset(&sa.sa_mask);
	for (int signo : {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2}) {
		if (sigaction(signo, &sa, NULL) == -1) {
			PLOG_W("sigaction(%d) failed, won't forward this signal to the sandboxee",
			    signo);
		}
	}

	int status;
	if (TEMP_FAILURE_RETRY(waitpid(pid, &status, 0)) == -1) {
		PLOG_E("waitpid() on the sandboxed process failed");
		_exit(0xff);
	}
	if (WIFSIGNALED(status)) {
		_exit(128 + WTERMSIG(status));
	}
	_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 0xff);
}

}  // namespace pid
