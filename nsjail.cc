/*

   nsjail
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

#include "nsjail.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <memory>
#include <vector>

#include "cgroup2.h"
#include "cmdline.h"
#include "logs.h"
#include "macros.h"
#include "net.h"
#include "sandbox.h"
#include "subproc.h"
#include "unotify/unotify.h"
#include "util.h"

namespace nsjail {

static std::atomic<int> sigFatal(0);
static std::atomic<bool> showProc(false);
static_assert(std::atomic<int>::is_always_lock_free,
    "sigFatal must be lock-free for async-signal-safe access");
static_assert(std::atomic<bool>::is_always_lock_free,
    "showProc must be lock-free for async-signal-safe access");

static sigset_t supSigMask;
static sigset_t waitSigMask;

static bool isAsyncSupervisorSig(int sig) {
	return sig != SIGPIPE && sig != SIGTTIN && sig != SIGTTOU;
}

static void recordSignal(int sig) {
	if (sig == SIGALRM || sig == SIGCHLD || sig == SIGPIPE) {
		return;
	}
	if (sig == SIGUSR1 || sig == SIGQUIT) {
		showProc.store(true, std::memory_order_relaxed);
		return;
	}
	sigFatal.store(sig, std::memory_order_relaxed);
}

static void sigHandler(int sig) {
	recordSignal(sig);
}

/*
 * Consume any supervisor signals queued while supSigMask is blocked.
 * Returns true if at least one signal was dequeued.
 */
static bool drainPendingSignals(void) {
	bool got_signal = false;
	const struct timespec zero = {.tv_sec = 0, .tv_nsec = 0};
	for (;;) {
		int sig = sigtimedwait(&supSigMask, nullptr, &zero);
		if (sig > 0) {
			recordSignal(sig);
			got_signal = true;
			continue;
		}
		if (errno == EINTR) {
			continue;
		}
		break;
	}
	return got_signal;
}

static bool setSigHandler(int sig) {
	LOG_D("Setting sighandler for signal %s (%d)", util::sigName(sig).c_str(), sig);

	sigset_t smask;
	sigemptyset(&smask);

	struct sigaction sa;
	sa.sa_handler = sigHandler;
	sa.sa_mask = smask;
	sa.sa_flags = 0;
	sa.sa_restorer = NULL;

	if (sig == SIGTTIN || sig == SIGTTOU) {
		sa.sa_handler = SIG_IGN;
	}
	if (sigaction(sig, &sa, NULL) == -1) {
		PLOG_E("sigaction(%d)", sig);
		return false;
	}
	return true;
}

static bool setSigHandlers(void) {
	/*
	 * Block async supervisor signals on the main thread before any background
	 * worker threads (nstun, unotify) are spawned so every worker inherits the
	 * blocked mask. Only the main thread atomically unblocks them inside
	 * sigsuspend()/ppoll(), guaranteeing deterministic delivery and preventing
	 * worker threads from stealing SIGTERM/SIGINT/SIGALRM/SIGCHLD.
	 */
	sigemptyset(&supSigMask);
	for (const auto& i : nssigs) {
		if (isAsyncSupervisorSig(i)) {
			sigaddset(&supSigMask, i);
		}
	}
	sigset_t orig_mask;
	int err = pthread_sigmask(SIG_BLOCK, &supSigMask, &orig_mask);
	if (err != 0) {
		errno = err;
		PLOG_E("pthread_sigmask(SIG_BLOCK)");
		return false;
	}
	waitSigMask = orig_mask;
	for (const auto& i : nssigs) {
		if (isAsyncSupervisorSig(i)) {
			sigdelset(&waitSigMask, i);
		}
	}

	for (const auto& i : nssigs) {
		if (!setSigHandler(i)) {
			return false;
		}
	}
	return true;
}

static bool setTimer(nsj_t* nsj) {
	if (nsj->njc.mode() == nsjail::Mode::EXECVE) {
		return true;
	}

	struct itimerval it = {
	    .it_interval =
		{
		    .tv_sec = 1,
		    .tv_usec = 0,
		},
	    .it_value =
		{
		    .tv_sec = 1,
		    .tv_usec = 0,
		},
	};
	if (setitimer(ITIMER_REAL, &it, NULL) == -1) {
		PLOG_E("setitimer(ITIMER_REAL)");
		return false;
	}
	return true;
}

static bool setFDLimit() {
	constexpr uint64_t kRLimitNoFileDesired = 8192ULL;

	struct rlimit64 rl;
	if (util::getrlimit(RLIMIT_NOFILE, &rl) == -1) {
		return false;
	}
	if (rl.rlim_cur >= kRLimitNoFileDesired) {
		return true;
	}
	uint64_t target = std::min((uint64_t)kRLimitNoFileDesired, (uint64_t)rl.rlim_max);
	if (target <= rl.rlim_cur) {
		return true;
	}
	rl.rlim_cur = target;
	if (util::setrlimit(RLIMIT_NOFILE, rl) == -1) {
		PLOG_W("util::setrlimit(RLIMIT_NOFILE, %" PRIu64 ") failed", (uint64_t)rl.rlim_cur);
		return false;
	}
	LOG_D("Increased RLIMIT_NOFILE to %" PRIu64, (uint64_t)rl.rlim_cur);
	return true;
}

static bool pipeTraffic(nsj_t* nsj, int listenfd) {
	std::vector<struct pollfd> fds;
	fds.reserve(nsj->pipes.size() * 3 + 1);
	for (const auto& p : nsj->pipes) {
		fds.push_back({
		    .fd = p.sock_fd,
		    .events = POLLIN | POLLOUT,
		    .revents = 0,
		});
		fds.push_back({
		    .fd = p.pipe_in,
		    .events = POLLOUT,
		    .revents = 0,
		});
		fds.push_back({
		    .fd = p.pipe_out,
		    .events = POLLIN,
		    .revents = 0,
		});
	}
	fds.push_back({
	    .fd = listenfd,
	    .events = POLLIN,
	    .revents = 0,
	});
	LOG_D("Waiting for fd activity");
	for (;;) {
		if (drainPendingSignals() || sigFatal.load(std::memory_order_relaxed) > 0 ||
		    showProc.load(std::memory_order_relaxed)) {
			break;
		}
		if (ppoll(fds.data(), fds.size(), nullptr, &waitSigMask) <= 0) {
			break;
		}
		if (drainPendingSignals() || sigFatal.load(std::memory_order_relaxed) > 0 ||
		    showProc.load(std::memory_order_relaxed)) {
			break;
		}
		if (fds.back().revents != 0) {
			LOG_D("New connection ready");
			return true;
		}
		bool cleanup = false;
		for (size_t i = 0; i < fds.size() - 1; ++i) {
			if (fds[i].revents & POLLIN) {
				fds[i].events &= ~POLLIN;
			}
			if (fds[i].revents & POLLOUT) {
				fds[i].events &= ~POLLOUT;
			}
		}
		for (size_t i = 0; i < nsj->pipes.size() * 3; i += 3) {
			const size_t pipe_no = i / 3;
			int in, out;
			const char* direction;
			bool closed = false;
			std::tuple<int, int, const char*> direction_map[] = {
			    std::make_tuple(i, i + 1, "in"),
			    std::make_tuple(i + 2, i, "out"),
			};
			for (const auto& entry : direction_map) {
				std::tie(in, out, direction) = entry;
				bool in_ready = (fds[in].events & POLLIN) == 0 ||
						(fds[in].revents & POLLIN) == POLLIN;
				bool out_ready = (fds[out].events & POLLOUT) == 0 ||
						 (fds[out].revents & POLLOUT) == POLLOUT;
				if (in_ready && out_ready) {
					LOG_D("#%zu piping data %s", pipe_no, direction);
					ssize_t rv = splice(fds[in].fd, nullptr, fds[out].fd,
					    nullptr, 4096, SPLICE_F_NONBLOCK);
					if (rv == -1 && errno != EAGAIN) {
						PLOG_E("splice fd pair #%zu {%d, %d}\n", pipe_no,
						    fds[in].fd, fds[out].fd);
					}
					if (rv == 0) {
						closed = true;
					}
					fds[in].events |= POLLIN;
					fds[out].events |= POLLOUT;
				}
				if ((fds[in].revents & (POLLERR | POLLHUP)) != 0 ||
				    (fds[out].revents & (POLLERR | POLLHUP)) != 0) {
					closed = true;
				}
			}
			if (closed) {
				LOG_D("#%zu connection closed", pipe_no);
				cleanup = true;
				close(nsj->pipes[pipe_no].sock_fd);
				close(nsj->pipes[pipe_no].pipe_in);
				close(nsj->pipes[pipe_no].pipe_out);
				if (nsj->pipes[pipe_no].pid > 0) {
					kill(nsj->pipes[pipe_no].pid, SIGKILL);
				}
				nsj->pipes[pipe_no] = {};
			}
		}
		if (cleanup) {
			break;
		}
	}
	nsj->pipes.erase(
	    std::remove(nsj->pipes.begin(), nsj->pipes.end(), pipemap_t{}), nsj->pipes.end());
	return false;
}

static int listenMode(nsj_t* nsj) {
	int listenfd = net::getRecvSocket(nsj);
	if (listenfd == -1) {
		return EXIT_FAILURE;
	}
	for (;;) {
		drainPendingSignals();
		int fatal = sigFatal.load(std::memory_order_relaxed);
		if (fatal > 0) {
			subproc::killAndReapAll(nsj, nsj->njc.forward_signals() ? fatal : SIGKILL);
			logs::logStop(fatal);
			close(listenfd);
			return EXIT_SUCCESS;
		}
		if (showProc.exchange(false, std::memory_order_relaxed)) {
			subproc::displayProc(nsj);
		}
		if (pipeTraffic(nsj, listenfd)) {
			int connfd = net::acceptConn(listenfd);
			if (connfd >= 0) {
				int in[2];
				int out[2];
				if (pipe(in) != 0) {
					PLOG_E("pipe");
					close(connfd);
					continue;
				}
				if (pipe(out) != 0) {
					PLOG_E("pipe");
					close(in[0]);
					close(in[1]);
					close(connfd);
					continue;
				}

				pid_t pid = subproc::runChild(nsj, connfd, in[0], out[1], out[1]);

				close(in[0]);
				close(out[1]);

				if (pid <= 0) {
					close(in[1]);
					close(out[0]);
					close(connfd);
				} else {
					nsj->pipes.push_back({
					    .sock_fd = connfd,
					    .pipe_in = in[1],
					    .pipe_out = out[0],
					    .pid = pid,
					});
				}
			}
		}
		subproc::reapProc(nsj);
	}
}

static int standaloneMode(nsj_t* nsj) {
	for (;;) {
		drainPendingSignals();
		int pre_fatal = sigFatal.load(std::memory_order_relaxed);
		if (pre_fatal > 0) {
			logs::logStop(pre_fatal);
			return (128 + pre_fatal);
		}
		if (subproc::runChild(
			nsj, /* netfd= */ -1, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO) == -1) {
			LOG_E("Couldn't launch the child process");
			return 0xff;
		}
		for (;;) {
			drainPendingSignals();
			int child_status = subproc::reapProc(nsj);
			if (subproc::countProc(nsj) == 0) {
				if (nsj->njc.mode() == nsjail::Mode::ONCE) {
					return child_status;
				}
				int post_fatal = sigFatal.load(std::memory_order_relaxed);
				if (post_fatal > 0) {
					logs::logStop(post_fatal);
					return (128 + post_fatal);
				}
				break;
			}
			if (showProc.exchange(false, std::memory_order_relaxed)) {
				subproc::displayProc(nsj);
			}
			int fatal = sigFatal.load(std::memory_order_relaxed);
			if (fatal > 0) {
				subproc::killAndReapAll(
				    nsj, nsj->njc.forward_signals() ? fatal : SIGKILL);
				logs::logStop(fatal);
				return (128 + fatal);
			}
			sigsuspend(&waitSigMask);
		}
	}
	// not reached
}

std::unique_ptr<struct termios> getTC(int fd) {
	std::unique_ptr<struct termios> trm(new struct termios);

	if (ioctl(fd, TCGETS, trm.get()) == -1) {
		PLOG_D("ioctl(fd=%d, TCGETS) failed", fd);
		return nullptr;
	}
	LOG_D("Saved the current state of the TTY");
	return trm;
}

void setTC(int fd, const struct termios* trm) {
	if (!trm) {
		return;
	}
	if (ioctl(fd, TCSETS, trm) == -1) {
		PLOG_W("ioctl(fd=%d, TCSETS) failed", fd);
		return;
	}
	if (tcflush(fd, TCIFLUSH) == -1) {
		PLOG_W("tcflush(fd=%d, TCIFLUSH) failed", fd);
		return;
	}
}

}  // namespace nsjail

int main(int argc, char* argv[]) {
	std::unique_ptr<nsj_t> nsj = cmdline::parseArgs(argc, argv);
	std::unique_ptr<struct termios> trm = nsjail::getTC(STDIN_FILENO);

	if (!nsj) {
		LOG_F("Couldn't parse cmdline options");
	}
	if (nsj->njc.daemon()) {
		if (daemon(/* nochdir= */ 1, /* noclose= */ 0) == -1) {
			PLOG_F("daemon");
		}
		logs::closeLogStderr();
	}
	cmdline::logParams(nsj.get());
	if (!nsjail::setSigHandlers()) {
		LOG_F("nsjail::setSigHandlers() failed");
	}
	if (!nsjail::setFDLimit()) {
		LOG_E("nsjail::setFDLimit() failed");
	}
	if (!nsjail::setTimer(nsj.get())) {
		LOG_F("nsjail::setTimer() failed");
	}
	if (nsj->njc.detect_cgroupv2()) {
		cgroup2::detectCgroupv2(nsj.get());
		LOG_I("Detected cgroups version: %d", nsj->njc.use_cgroupv2() ? 2 : 1);
	}

	if (nsj->njc.use_cgroupv2()) {
		if (nsj->njc.cgroup_net_cls_classid() != 0U) {
			LOG_E("cgroup_net_cls_classid is not supported with cgroup v2");
			return -1;
		}
		if (!cgroup2::setup(nsj.get())) {
			LOG_E("Couldn't setup parent cgroup (cgroupv2)");
			return -1;
		}
	}

	if (!sandbox::preparePolicy(nsj.get())) {
		LOG_F("Couldn't prepare sandboxing policy");
	}

	int ret = 0;
	if (nsj->njc.mode() == nsjail::Mode::LISTEN) {
		ret = nsjail::listenMode(nsj.get());
	} else {
		ret = nsjail::standaloneMode(nsj.get());
	}

	subproc::killAndReapAll(nsj.get(), SIGKILL);
	sandbox::closePolicy(nsj.get());
	unotify::stop(nsj.get());
	/* Try to restore the underlying console's params in case some program has changed it */
	if (!nsj->njc.daemon()) {
		nsjail::setTC(STDIN_FILENO, trm.get());
	}

	LOG_D("Returning with %d", ret);
	return ret;
}
