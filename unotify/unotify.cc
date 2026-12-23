/*
 * Seccomp Unotify subsystem for nsjail.
 * This module allows nsjail to observe and log syscalls made by the sandboxed
 * process using the SECCOMP_USER_NOTIF feature. It runs a background thread
 * that reads notifications, decodes arguments, and aggregates statistics.
 */

#include "unotify.h"

#include <errno.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <unistd.h>

#include <mutex>
#include <thread>
#include <vector>

#include "logs.h"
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

static std::mutex state_mu;
static std::vector<int> pending_fds;
static int wake_fd = -1;
static bool stop_requested = false;
static std::thread* worker_thread = nullptr;

static bool isTargetAlive(int fd, __u64 last_id) {
	return ioctl(fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &last_id) == 0;
}

static bool wakeWorkerLocked() {
	if (wake_fd == -1) {
		return false;
	}
	const uint64_t one = 1;
	if (TEMP_FAILURE_RETRY(write(wake_fd, &one, sizeof(one))) == -1 && errno != EAGAIN) {
		PLOG_W("write(wake_fd)");
		return false;
	}
	return true;
}

static void handleNotification(int fd) {
	struct seccomp_notif req = {};
	if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &req) == -1) {
		if (errno == EINTR || errno == ENOENT) {
			return;
		}
		PLOG_D("SECCOMP_IOCTL_NOTIF_RECV");
		return;
	}

	LOG_D("Received seccomp notification for syscall %d", req.data.nr);

	SyscallRecord rec;
	parseSyscall(&req, &rec);
	if (!isTargetAlive(fd, req.id)) {
		return;
	}
	addStat(rec);

	struct seccomp_notif_resp resp = {};
	resp.id = req.id;
	resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;

	for (;;) {
		if (ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &resp) == 0) {
			break;
		}
		if (errno == EINTR) {
			continue;
		}
		/*
		 * ENOENT means the thread has moved on (killed or interrupted).
		 * EINPROGRESS can also be seen when a process is exiting.
		 */
		if (errno != ENOENT && errno != EINPROGRESS) {
			PLOG_E("SECCOMP_IOCTL_NOTIF_SEND failed");
		}
		break;
	}
}

static void threadMain(int local_wake_fd) {
	LOG_I("Started unotify loop");

	std::vector<int> active_fds;
	auto drainPending = [&]() -> bool {
		std::lock_guard<std::mutex> lock(state_mu);
		if (!pending_fds.empty()) {
			active_fds.insert(active_fds.end(), pending_fds.begin(), pending_fds.end());
			pending_fds.clear();
		}
		return stop_requested;
	};
	auto isStopRequested = [&]() -> bool {
		std::lock_guard<std::mutex> lock(state_mu);
		return stop_requested;
	};

	while (true) {
		if (drainPending()) {
			break;
		}

		std::vector<struct pollfd> pfds;
		pfds.reserve(active_fds.size() + 1);
		pfds.push_back({.fd = local_wake_fd, .events = POLLIN, .revents = 0});
		for (int fd : active_fds) {
			pfds.push_back({.fd = fd, .events = POLLIN, .revents = 0});
		}

		int ret = poll(pfds.data(), pfds.size(), -1);
		if (ret == -1) {
			if (errno == EINTR || errno == EAGAIN) {
				continue;
			}
			PLOG_E("poll failed");
			continue;
		}

		if (pfds[0].revents & (POLLERR | POLLNVAL)) {
			break;
		}
		if (pfds[0].revents & POLLIN) {
			uint64_t value = 0;
			while (TEMP_FAILURE_RETRY(read(local_wake_fd, &value, sizeof(value))) > 0) {
			}
			if (isStopRequested()) {
				break;
			}
		}

		size_t dst = 0;
		for (size_t i = 0; i < active_fds.size(); ++i) {
			int fd = active_fds[i];
			short revents = pfds[i + 1].revents;
			if (revents & POLLIN) {
				handleNotification(fd);
			}
			if ((revents & (POLLHUP | POLLERR | POLLNVAL)) && !(revents & POLLIN)) {
				close(fd);
				continue;
			}
			active_fds[dst++] = fd;
		}
		active_fds.resize(dst);
	}

	for (int fd : active_fds) {
		close(fd);
	}
}

bool start(nsj_t* nsj, int fd) {
	if (fd < 0) {
		return false;
	}
	std::lock_guard<std::mutex> lock(state_mu);
	if (!worker_thread) {
		wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
		if (wake_fd == -1) {
			PLOG_E("eventfd(EFD_CLOEXEC | EFD_NONBLOCK)");
			return false;
		}
		stop_requested = false;
		pending_fds.push_back(fd);
		worker_thread = new std::thread(threadMain, wake_fd);
		return true;
	}

	pending_fds.push_back(fd);
	if (!wakeWorkerLocked()) {
		pending_fds.pop_back();
		return false;
	}
	return true;
}

/*
 * Called after killAndReapAll(). Signals the worker thread via wake_fd so it
 * exits cleanly and closes any remaining listener descriptors.
 */
void stop(nsj_t* nsj) {
	std::thread* thread_to_join = nullptr;
	{
		std::lock_guard<std::mutex> lock(state_mu);
		if (worker_thread) {
			stop_requested = true;
			wakeWorkerLocked();
			thread_to_join = worker_thread;
			worker_thread = nullptr;
		}
	}
	if (thread_to_join) {
		thread_to_join->join();
		delete thread_to_join;
	}
	{
		std::lock_guard<std::mutex> lock(state_mu);
		for (int fd : pending_fds) {
			close(fd);
		}
		pending_fds.clear();
		if (wake_fd != -1) {
			close(wake_fd);
			wake_fd = -1;
		}
		stop_requested = false;
	}
	printStats(nsj);
}

}  // namespace unotify
