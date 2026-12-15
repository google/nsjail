/*
 * Seccomp Unotify subsystem for nsjail.
 * This module allows nsjail to observe and log syscalls made by the sandboxed
 * process using the SECCOMP_USER_NOTIF feature. It runs a background thread
 * that reads notifications, decodes arguments, and aggregates statistics.
 */

#include "unotify.h"

#include <linux/seccomp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#include "logs.h"
#include "missing_defs.h"
#include "unotify/record.h"
#include "unotify/stats.h"
#include "unotify/syscall.h"
#include "util.h"

namespace unotify {

#ifndef SECCOMP_IOCTL_NOTIF_RECV
#define SECCOMP_IOCTL_NOTIF_RECV SECCOMP_IOWR(0, struct seccomp_notif)
#define SECCOMP_IOCTL_NOTIF_SEND SECCOMP_IOWR(1, struct seccomp_notif_resp)
#define SECCOMP_IOCTL_NOTIF_ID_VALID SECCOMP_IOWR(2, __u64)
#endif

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif

static int unotif_fd = -1;
static int stop_fd = -1;
static std::thread* worker_thread = nullptr;
static std::atomic<bool> stop_requested{false};
static std::atomic<bool> worker_exited{false};

/*
 * Dedicated wake signal. SIGUSR2 is not used by nsjail itself, and its handler
 * is a no-op that exists only so the signal interrupts the worker's sleeps
 * instead of terminating the process. SA_RESTART is deliberately not set, so
 * ioctl(SECCOMP_IOCTL_NOTIF_RECV) returns EINTR instead of restarting.
 */
static constexpr int kWakeSignal = SIGUSR2;
static struct sigaction g_prev_wake_sig;
static bool g_wake_handler_installed = false;

static void wakeHandler(int) {
}

static bool isTargetAlive(int fd, __u64 last_id) {
	return ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &last_id) == 0;
}

static void threadMain() {
	/*
	 * The worker inherits the creating thread's signal mask. Make sure the
	 * wake signal stays deliverable even if a caller blocked SIGUSR2.
	 */
	sigset_t wake_mask;
	sigemptyset(&wake_mask);
	sigaddset(&wake_mask, kWakeSignal);
	int mask_ret = pthread_sigmask(SIG_UNBLOCK, &wake_mask, nullptr);
	if (mask_ret != 0) {
		errno = mask_ret;
		PLOG_W("pthread_sigmask(SIG_UNBLOCK, SIGUSR2)");
	}

	LOG_I("Started unotify loop");

	while (true) {
		if (stop_requested) {
			break;
		}
		/*
		 * Wait for either a pending notification or a stop request. A stop
		 * eventfd is needed because the notifier only reports EPOLLHUP once
		 * every task using the filter has exited: a traced process that
		 * outlives the jail's direct child (e.g. a daemonized grandchild
		 * outside the PID namespace) keeps the filter alive, so poll() would
		 * otherwise never return and stop() would hang on the join forever.
		 */
		struct pollfd pfds[2] = {
		    {.fd = unotif_fd, .events = POLLIN, .revents = 0},
		    {.fd = stop_fd, .events = POLLIN, .revents = 0},
		};

		int ret = poll(pfds, 2, -1);
		if (ret == -1) {
			if (errno == EINTR || errno == EAGAIN) continue;
			PLOG_E("poll failed");
			continue;
		}
		if (pfds[1].revents & POLLIN) {
			break; /* stop() was called */
		}
		if (pfds[0].revents == POLLHUP) {
			break;
		}
		/*
		 * Check again right before RECV: if stop() ran between poll() and
		 * here, RECV could sleep forever because the stop eventfd is no
		 * longer being polled.
		 */
		if (stop_requested) {
			break;
		}

		struct seccomp_notif req = {};
		if (ioctl(unotif_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) == -1) {
			if (errno == EINTR) continue;
			PLOG_D("SECCOMP_IOCTL_NOTIF_RECV");
			continue;
		}

		LOG_D("Received seccomp notification for syscall %d", req.data.nr);

		/*
		 * Validate the notification before touching /proc/<pid> or the tracee's
		 * memory. A target that already exited (and whose PID may have been
		 * recycled) must not make the supervisor read another process' memory
		 * or resolve paths inside another process' root.
		 */
		if (!isTargetAlive(unotif_fd, req.id)) {
			continue;
		}

		/*
		 * Pin the tracee with a pidfd for the duration of the decode. The
		 * descriptor is opened while the notification is known to be valid,
		 * so it refers to the task that made the syscall; as long as it is
		 * not readable that task is alive and /proc/<pid>/... plus
		 * process_vm_readv() cannot hit a recycled PID. If pidfd_open() is
		 * unavailable the decode still runs between the two
		 * SECCOMP_IOCTL_NOTIF_ID_VALID checks below.
		 */
		int tracee_pidfd = (int)util::syscall(__NR_pidfd_open, (uintptr_t)req.pid, 0);
		if (tracee_pidfd >= 0 && !isTargetAlive(unotif_fd, req.id)) {
			close(tracee_pidfd);
			continue;
		}

		SyscallRecord rec;
		parseSyscall(&req, &rec, tracee_pidfd);
		if (tracee_pidfd >= 0) {
			close(tracee_pidfd);
		}
		if (!isTargetAlive(unotif_fd, req.id)) {
			continue;
		}
		addStat(rec);

		struct seccomp_notif_resp resp = {};
		resp.id = req.id;
		resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;

		for (;;) {
			if (ioctl(unotif_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) == -1) {
				if (errno == EINTR) {
					continue;
				}
				if (errno == ENOENT) {
					break;
				}
				/*
				 * ENOENT means the thread has moved on (killed or interrupted).
				 * EINPROGRESS indicates either misuse by sending again after
				 * a successful send (which we're not doing) but we also see it
				 * when a process is exiting, perhaps related to thread shutdown.
				 * No need to print for these cases.
				 */
				if (errno != ENOENT && errno != EINPROGRESS) {
					PLOG_E("SECCOMP_IOCTL_NOTIF_SEND failed");
				}
				break;
			}
		}
	}
	worker_exited = true;
}

bool start(nsj_t* nsj, int fd) {
	if (worker_thread) {
		LOG_W("unotify::start() called while already running. "
		      "Concurrent tracing in LISTEN mode is not yet supported. "
		      "Closing notification fd for this process.");
		close(fd);
		return true;
	}
	unotif_fd = fd;
	stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (stop_fd == -1) {
		PLOG_E("eventfd(stop_fd)");
		close(unotif_fd);
		unotif_fd = -1;
		return false;
	}
	stop_requested = false;
	worker_exited = false;

	struct sigaction sa = {};
	sa.sa_handler = wakeHandler;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0; /* no SA_RESTART: RECV must return EINTR */
	if (sigaction(kWakeSignal, &sa, &g_prev_wake_sig) == 0) {
		g_wake_handler_installed = true;
	} else {
		PLOG_W("sigaction(SIGUSR2): stop() will rely on the stop eventfd only");
	}

	worker_thread = new std::thread(threadMain);
	return true;
}

/*
 * Called after killAndReapAll(). The worker thread exits its loop when
 * isTargetAlive() (SECCOMP_IOCTL_NOTIF_ID_VALID) reports the target is dead.
 */
void stop(nsj_t* nsj) {
	if (worker_thread) {
		stop_requested = true;
		/* Wake the worker even if traced tasks still keep the filter alive. */
		if (stop_fd != -1) {
			const uint64_t one = 1;
			if (TEMP_FAILURE_RETRY(write(stop_fd, &one, sizeof(one))) == -1 &&
			    errno != EAGAIN) {
				PLOG_W("write(stop_fd)");
			}
		}
		/*
		 * The worker may be asleep in SECCOMP_IOCTL_NOTIF_RECV, which the
		 * stop eventfd does not cover. The stop_requested check before RECV
		 * closes the poll() to RECV window, and re-signalling until the
		 * worker has actually exited interrupts any RECV that still managed
		 * to start. join() is the final barrier and deliberately has no
		 * timeout: unotif_fd, stop_fd and the statistics all stay alive
		 * until it returns, so teardown cannot race with threadMain().
		 */
		if (g_wake_handler_installed) {
			for (int i = 0; i < 500 && !worker_exited; i++) {
				if (pthread_kill(worker_thread->native_handle(), kWakeSignal) !=
				    0) {
					if (errno != ESRCH) {
						PLOG_W("pthread_kill(worker, SIGUSR2)");
					}
					break;
				}
				if (worker_exited) {
					break;
				}
				usleep(10 * 1000);
			}
		}
		worker_thread->join();
		delete worker_thread;
		worker_thread = nullptr;
	}
	if (g_wake_handler_installed) {
		sigaction(kWakeSignal, &g_prev_wake_sig, nullptr);
		g_wake_handler_installed = false;
	}
	if (stop_fd != -1) {
		close(stop_fd);
		stop_fd = -1;
	}
	if (unotif_fd != -1) {
		close(unotif_fd);
		unotif_fd = -1;
	}
	printStats(nsj);
}

}  // namespace unotify
