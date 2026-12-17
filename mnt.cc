/*

   nsjail - CLONE_NEWNS routines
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

#include "mnt.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "logs.h"
#include "macros.h"
#include "mnt_legacy.h"
#include "mnt_newapi.h"
#include "subproc.h"
#include "util.h"

namespace mnt {

const std::string flagsToStr(unsigned long flags) {
	std::string res;

	struct {
		uint32_t flag;
		const char* const name;
	} static const mountFlags[] = {
	    NS_VALSTR_STRUCT(MS_RDONLY),
	    NS_VALSTR_STRUCT(MS_NOSUID),
	    NS_VALSTR_STRUCT(MS_NODEV),
	    NS_VALSTR_STRUCT(MS_NOEXEC),
	    NS_VALSTR_STRUCT(MS_SYNCHRONOUS),
	    NS_VALSTR_STRUCT(MS_REMOUNT),
	    NS_VALSTR_STRUCT(MS_MANDLOCK),
	    NS_VALSTR_STRUCT(MS_DIRSYNC),
	    NS_VALSTR_STRUCT(MS_NOSYMFOLLOW),
	    NS_VALSTR_STRUCT(MS_NOATIME),
	    NS_VALSTR_STRUCT(MS_NODIRATIME),
	    NS_VALSTR_STRUCT(MS_BIND),
	    NS_VALSTR_STRUCT(MS_MOVE),
	    NS_VALSTR_STRUCT(MS_REC),
	    NS_VALSTR_STRUCT(MS_SILENT),
	    NS_VALSTR_STRUCT(MS_POSIXACL),
	    NS_VALSTR_STRUCT(MS_UNBINDABLE),
	    NS_VALSTR_STRUCT(MS_PRIVATE),
	    NS_VALSTR_STRUCT(MS_SLAVE),
	    NS_VALSTR_STRUCT(MS_SHARED),
	    NS_VALSTR_STRUCT(MS_RELATIME),
	    NS_VALSTR_STRUCT(MS_KERNMOUNT),
	    NS_VALSTR_STRUCT(MS_I_VERSION),
	    NS_VALSTR_STRUCT(MS_STRICTATIME),
	    NS_VALSTR_STRUCT(MS_LAZYTIME),
	    NS_VALSTR_STRUCT(MS_ACTIVE),
	    NS_VALSTR_STRUCT((uint32_t)MS_NOUSER),  // defined as (1<<31)
	};

	unsigned knownFlagMask = 0U;
	for (const auto& i : mountFlags) {
		if (flags & i.flag) {
			if (!res.empty()) {
				res.append("|");
			}
			res.append(i.name);
		}
		knownFlagMask |= i.flag;
	}

	if (flags & ~(knownFlagMask)) {
		util::StrAppend(&res, "|%#lx", flags & ~(knownFlagMask));
	}

	return res;
}

const std::string describeMountPt(const nsjail::MountPt& mpt) {
	std::string descr;

	descr.append(mpt.src().empty() ? "" : QC(mpt.src()))
	    .append(mpt.src().empty() ? "" : " -> ")
	    .append(QC(mpt.dst()))
	    .append(" type:")
	    .append(QC(mpt.fstype()))
	    .append(" options:")
	    .append(QC(mpt.options()));

	if (mpt.has_is_dir()) {
		descr.append(mpt.is_dir() ? " dir:true" : " dir:false");
	}
	if (!mpt.mandatory()) {
		descr.append(" mandatory:false");
	}
	if (!mpt.src_content().empty()) {
		descr.append(" src_content_len:")
		    .append(std::to_string(mpt.src_content().length()));
	}
	if (mpt.is_symlink()) {
		descr.append(" symlink:true");
	}

	return descr;
}

namespace fs = std::filesystem;

/*
 * The staging work directories live at predictable paths, several of them in
 * world-writable parents (/tmp, /dev/shm, $TMPDIR).  A local attacker who can
 * pre-create such a path must not be able to redirect the privileged staging
 * mount tree: a pre-planted symlink would be followed by mount(2)/
 * move_mount()/pivot_root(), and an attacker-owned directory can be renamed
 * and replaced with a symlink mid-staging (the sticky bit only protects
 * directories owned by the operator), making nsjail create mount targets on
 * the host filesystem outside the staging root.
 *
 * Parent directories (e.g. /tmp itself) only need to be real directories,
 * never symlinks.  The work directory itself must additionally be owned by
 * the uid the jail setup runs as and must not be group- or world-writable.
 * findWorkDir() runs in the child after the uid change, so getuid() is the
 * inside id; a directory created by an earlier run appears under that same
 * id through the uid mapping, while an attacker's directory shows up as an
 * unmapped (overflow) uid.
 */
static bool tryCreateDir(const std::string& path, bool log_errors, bool is_work_dir) {
	if (mkdir(path.c_str(), is_work_dir ? 0700 : 0755) == -1 && errno != EEXIST) {
		if (errno != EROFS || !util::existsAsDir(path.c_str())) {
			if (log_errors) {
				PLOG_D("mkdir('%s')", path.c_str());
			}
			return false;
		}
	}
	struct stat st;
	if (lstat(path.c_str(), &st) == -1) {
		if (log_errors) {
			PLOG_W("lstat('%s')", path.c_str());
		}
		return false;
	}
	if (!S_ISDIR(st.st_mode)) {
		LOG_W("Refusing to use '%s' as a staging directory: not a directory "
		      "(symlink or other file type)",
		    path.c_str());
		return false;
	}
	if (is_work_dir) {
		if (st.st_uid != getuid()) {
			LOG_W("Refusing to use staging directory '%s': owned by uid %lu, "
			      "expected %lu",
			    path.c_str(), (unsigned long)st.st_uid, (unsigned long)getuid());
			return false;
		}
		if (st.st_mode & 0022) {
			LOG_W("Refusing to use staging directory '%s': group/world-writable "
			      "(mode %04o)",
			    path.c_str(), (unsigned)(st.st_mode & 07777));
			return false;
		}
		if (access(path.c_str(), W_OK | X_OK) == -1) {
			if (log_errors) {
				PLOG_W("access('%s', W_OK|X_OK)", path.c_str());
			}
			return false;
		}
	} else if (access(path.c_str(), R_OK) == -1) {
		if (log_errors) {
			PLOG_W("access('%s', R_OK)", path.c_str());
		}
		return false;
	}
	LOG_D("Created directory '%s'", path.c_str());
	return true;
}

static std::string findWritableDirUnderRoot() {
	std::error_code ec;
	for (const auto& entry : fs::directory_iterator("/", ec)) {
		auto name = entry.path().filename().string();
		if (name == "." || name == "..") {
			continue;
		}
		if (!entry.is_directory(ec)) {
			continue;
		}
		if (access(entry.path().c_str(), W_OK | X_OK) == 0) {
			return entry.path().string();
		}
	}
	return "";
}

std::unique_ptr<std::string> findWorkDir(nsj_t* nsj, const char* purpose) {
	const std::string uid = std::to_string(nsj->orig_uid);
	const std::string suffix = "nsjail." + uid + "." + purpose;

	/* Try standard locations */
	std::vector<std::string> candidates = {
	    "/run/user/" + uid + "/nsjail/" + purpose,
	    "/run/user/" + suffix,
	    "/tmp/" + suffix,
	    "/dev/shm/" + suffix,
	};

	if (const char* tmpdir = getenv("TMPDIR")) {
		candidates.insert(candidates.begin() + 3, std::string(tmpdir) + "/" + suffix);
	}

	for (const auto& path : candidates) {
		size_t last_slash = path.rfind('/');
		if (last_slash != std::string::npos && last_slash > 0 &&
		    !tryCreateDir(path.substr(0, last_slash), false, false)) {
			continue;
		}
		if (tryCreateDir(path, true, true)) {
			return std::make_unique<std::string>(path);
		}
	}

	std::string root_dir = findWritableDirUnderRoot();
	if (!root_dir.empty() && tryCreateDir(root_dir, false, false)) {
		std::string candidate = root_dir + "/" + suffix;
		if (tryCreateDir(candidate, false, true)) {
			return std::make_unique<std::string>(candidate);
		}
	}

	std::string fallback = "/tmp/" + suffix + "." + std::to_string(util::rnd64());
	if (tryCreateDir(fallback, true, true)) {
		return std::make_unique<std::string>(fallback);
	}

	LOG_E("Failed to create work directory for '%s'", purpose);
	return nullptr;
}

static bool isSymlinkAt(int dir_fd, const char* name) {
	struct stat st;
	return fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(st.st_mode);
}

bool openParentAtNoFollow(int root_fd, const std::string& dst, bool allow_trailing_slash,
    int* parent_fd_out, std::string* basename_out) {
	if (!util::isSafeContainmentPath(dst)) {
		LOG_E("Mount destination escapes containment via '.'/'..'/NUL: %s", QC(dst));
		return false;
	}

	const char* rel = util::stripLeadingSlashes(dst.c_str());
	if (!rel[0]) {
		*parent_fd_out = TEMP_FAILURE_RETRY(fcntl(root_fd, F_DUPFD_CLOEXEC, 0));
		if (*parent_fd_out < 0) {
			PLOG_W("fcntl(root_fd, F_DUPFD_CLOEXEC)");
			return false;
		}
		*basename_out = ".";
		return true;
	}

	std::string clean_rel(rel);
	if (clean_rel.back() == '/') {
		if (!allow_trailing_slash) {
			LOG_E("Unsafe trailing slash in mount destination %s", QC(dst));
			return false;
		}
		while (!clean_rel.empty() && clean_rel.back() == '/') {
			clean_rel.pop_back();
		}
	}

	const size_t last_slash = clean_rel.find_last_of('/');
	if (last_slash == std::string::npos) {
		*parent_fd_out = TEMP_FAILURE_RETRY(fcntl(root_fd, F_DUPFD_CLOEXEC, 0));
		if (*parent_fd_out < 0) {
			PLOG_W("fcntl(root_fd, F_DUPFD_CLOEXEC)");
			return false;
		}
		*basename_out = clean_rel;
		return true;
	}

	const std::string parent = clean_rel.substr(0, last_slash);
	const std::string basename = clean_rel.substr(last_slash + 1);
	if (basename.empty() || basename == "." || basename == "..") {
		LOG_E("Unsafe mount destination basename in %s", QC(dst));
		return false;
	}

	/*
	 * Walk parent components one at a time with O_NOFOLLOW so symlinks
	 * planted in an earlier bind-mounted source or -s symlink mount cannot
	 * redirect mkdirat/openat outside the staging root before pivot_root.
	 */
	int prev_fd = root_fd;
	bool close_prev = false;
	for (const auto& component : util::strSplit(parent, '/')) {
		if (component.empty()) {
			continue;
		}
		if (component == "." || component == "..") {
			LOG_E("Mount destination escapes containment via '%s' in %s",
			    component.c_str(), QC(dst));
			if (close_prev) {
				close(prev_fd);
			}
			return false;
		}

		int next_fd = TEMP_FAILURE_RETRY(openat(
		    prev_fd, component.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
		if (next_fd == -1 && errno == ENOENT) {
			if (mkdirat(prev_fd, component.c_str(), 0755) == -1 && errno != EEXIST) {
				const int saved_errno = errno;
				if (saved_errno != EROFS ||
				    !util::existsAsDirAt(prev_fd, component.c_str())) {
					errno = saved_errno;
					PLOG_W("mkdirat(%d, '%s') while resolving %s", prev_fd,
					    component.c_str(), QC(dst));
					if (close_prev) {
						close(prev_fd);
					}
					return false;
				}
			}
			next_fd = TEMP_FAILURE_RETRY(openat(prev_fd, component.c_str(),
			    O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
		}
		if (next_fd == -1) {
			int saved = errno;
			if (isSymlinkAt(prev_fd, component.c_str())) {
				LOG_E("Refusing to traverse symlink component '%s' in mount "
				      "destination %s",
				    component.c_str(), QC(dst));
			} else {
				errno = saved;
				PLOG_W("openat(%d, '%s', O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW) "
				       "for %s",
				    prev_fd, component.c_str(), QC(dst));
			}
			if (close_prev) {
				close(prev_fd);
			}
			return false;
		}
		if (close_prev) {
			close(prev_fd);
		}
		prev_fd = next_fd;
		close_prev = true;
	}

	if (!close_prev) {
		prev_fd = TEMP_FAILURE_RETRY(fcntl(root_fd, F_DUPFD_CLOEXEC, 0));
		if (prev_fd < 0) {
			PLOG_W("fcntl(root_fd, F_DUPFD_CLOEXEC)");
			return false;
		}
	}
	*parent_fd_out = prev_fd;
	*basename_out = basename;
	return true;
}

bool createMountTargetAt(int parent_fd, const char* basename, bool is_dir, const std::string& dst,
    bool allow_file_over_symlink) {
	if (is_dir) {
		if (strcmp(basename, ".") == 0) {
			return true;
		}

		struct stat st;
		if (fstatat(parent_fd, basename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
			if (S_ISDIR(st.st_mode)) {
				return true;
			}
			if (S_ISLNK(st.st_mode)) {
				LOG_E("Refusing to follow symlink at directory mount destination "
				      "%s",
				    QC(dst));
				return false;
			}
			LOG_W("Mount destination %s exists and is not a directory", QC(dst));
			return false;
		}
		if (errno != ENOENT) {
			PLOG_W("fstatat(%d, '%s', AT_SYMLINK_NOFOLLOW) for %s", parent_fd, basename,
			    QC(dst));
			return false;
		}

		if (mkdirat(parent_fd, basename, 0711) == -1) {
			const int saved_errno = errno;
			if (saved_errno == EEXIST || saved_errno == EROFS) {
				if (util::existsAsDirAt(parent_fd, basename)) {
					return true;
				}
				if (isSymlinkAt(parent_fd, basename)) {
					LOG_E("Refusing to follow symlink at directory mount "
					      "destination %s",
					    QC(dst));
					return false;
				}
			}
			errno = saved_errno;
			PLOG_W("mkdirat(%d, '%s') for %s", parent_fd, basename, QC(dst));
			return false;
		}
		return true;
	}

	struct stat st;
	if (fstatat(parent_fd, basename, &st, AT_SYMLINK_NOFOLLOW) == 0) {
		if (S_ISLNK(st.st_mode)) {
			if (allow_file_over_symlink) {
				LOG_D("Mount destination %s is a symlink; mounting directly onto "
				      "symlink without following it",
				    QC(dst));
				return true;
			}
			LOG_E("Refusing to follow symlink at mount destination %s", QC(dst));
			return false;
		}
		if (S_ISDIR(st.st_mode)) {
			LOG_W("Mount destination %s exists and is a directory", QC(dst));
			return false;
		}
		return true;
	}
	if (errno != ENOENT) {
		PLOG_W(
		    "fstatat(%d, '%s', AT_SYMLINK_NOFOLLOW) for %s", parent_fd, basename, QC(dst));
		return false;
	}

	int fd = TEMP_FAILURE_RETRY(openat(
	    parent_fd, basename, O_CREAT | O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644));
	if (fd >= 0) {
		close(fd);
		return true;
	}
	if (errno == ELOOP) {
		if (allow_file_over_symlink) {
			LOG_D("Mount destination %s became a symlink; mounting directly onto "
			      "symlink without following it",
			    QC(dst));
			return true;
		}
		LOG_E("Refusing to follow symlink at mount destination %s", QC(dst));
		return false;
	}
	const int saved_errno = errno;
	if ((saved_errno == EROFS || saved_errno == EACCES) &&
	    util::existsAsRegAt(parent_fd, basename)) {
		return true;
	}
	errno = saved_errno;
	PLOG_W("openat(%d, '%s', O_CREAT|O_NOFOLLOW) for %s", parent_fd, basename, QC(dst));
	return false;
}

static bool initNoCloneNs(nsj_t* nsj) {
	/*
	 * If CLONE_NEWNS is not used, we would be changing the global mount namespace, so simply
	 * use --chroot in this case
	 */
	if (nsj->chroot.empty()) {
		return true;
	}
	if (chroot(nsj->chroot.c_str()) == -1) {
		PLOG_E("chroot(%s)", QC(nsj->chroot));
		return false;
	}
	if (chdir("/") == -1) {
		PLOG_E("chdir('/')");
		return false;
	}
	return true;
}

static bool initCloneNs(nsj_t* nsj) {
	std::vector<mount_t> mounted_mpts;
	defer {
		for (auto& p : mounted_mpts) {
			if (p.fd >= 0) {
				close(p.fd);
				p.fd = -1;
			}
			if (p.src_fd >= 0) {
				close(p.src_fd);
				p.src_fd = -1;
			}
		}
	};

	std::unique_ptr<std::string> destdir;

	if (nsj->mnt_newapi) {
		destdir = newapi::buildMountTree(nsj, &mounted_mpts);
	} else {
		destdir = legacy::buildMountTree(nsj, &mounted_mpts);
	}

	if (!destdir) {
		LOG_E("Failed to build mount tree");
		return false;
	}

	/* The legacy backend discovers nested mounts through /proc/self/mountinfo.
	 * Apply its remount pass while the original procfs is still visible; the
	 * final jail may intentionally omit /proc. */
	if (!nsj->mnt_newapi) {
		for (auto& mpt : mounted_mpts) {
			if (!legacy::remountPt(mpt, *destdir) && mpt.mpt->mandatory()) {
				return false;
			}
		}
	}

	if (!nsj->njc.no_pivotroot()) {
		/*
		 * This requires some explanation: It's actually possible to pivot_root('/', '/').
		 * After this operation has been completed, the old root is mounted over the new
		 * root, and it's OK to simply umount('/') now, and to have new_root as '/'. This
		 * allows us not care about providing any special directory for old_root, which is
		 * sometimes not easy, given that e.g. /tmp might not always be present inside
		 * new_root
		 */
		if (util::syscall(__NR_pivot_root, (uintptr_t)destdir->c_str(),
			(uintptr_t)destdir->c_str()) == -1) {
			PLOG_E("pivot_root(%s, %s)", QC(*destdir), QC(*destdir));
			return false;
		}

		if (umount2("/", MNT_DETACH) == -1) {
			PLOG_E("umount2('/', MNT_DETACH)");
			return false;
		}

	} else {
		/*
		 * pivot_root would normally un-mount the old root, however in certain cases this
		 * operation is forbidden. There are systems (mainly embedded) that keep their root
		 * file system in RAM, when initially loaded by the kernel (e.g. initramfs),
		 * and there is no other file system that is mounted on top of it.In such systems,
		 * there is no option to pivot_root!
		 * For more information, see
		 * kernel.org/doc/Documentation/filesystems/ramfs-rootfs-initramfs.txt. switch_root
		 * alternative: Innstead of un-mounting the old rootfs, it is over mounted by moving
		 * the new root to it.
		 */

		/* NOTE: Using mount move and chroot allows escaping back into the old root when
		 * proper capabilities are kept in the user namespace. It can be acheived by
		 * unmounting the new root and using setns to re-enter the mount namespace.
		 */
		LOG_W("Using no_pivotroot is escapable when user posseses relevant capabilities, "
		      "Use it with care!");

		if (chdir(destdir->c_str()) == -1) {
			PLOG_E("chdir(%s)", QC(*destdir));
			return false;
		}

		/* mount moving the new root on top of '/'. This operation is atomic and doesn't
		 *  involve un-mounting '/' at any stage
		 */
		if (mount(".", "/", NULL, MS_MOVE, NULL) == -1) {
			PLOG_E("mount('/', %s, NULL, MS_MOVE, NULL)", QC(*destdir));
			return false;
		}

		if (chroot(".") == -1) {
			PLOG_E("chroot(%s)", QC(*destdir));
			return false;
		}
	}

	/* The new mount API keeps a mount fd, so it does not need /proc inside the jail. */
	for (auto& mpt : mounted_mpts) {
		if (!nsj->mnt_newapi) {
			continue;
		}
		if (!newapi::remountPt(mpt) && mpt.mpt->mandatory()) {
			return false;
		}
	}

	return true;
}

static bool initNsInternal(nsj_t* nsj) {
	if (nsj->njc.clone_newns()) {
		if (!initCloneNs(nsj)) {
			return false;
		}
	} else {
		if (!initNoCloneNs(nsj)) {
			return false;
		}
	}

	if (chdir(nsj->njc.cwd().c_str()) == -1) {
		PLOG_E("chdir(%s)", QC(nsj->njc.cwd()));
		return false;
	}
	return true;
}

/*
 * With mode MODE_STANDALONE_EXECVE it's required to mount /proc inside a new process,
 * as the current process is still in the original PID namespace (man pid_namespaces)
 */
bool initNs(nsj_t* nsj) {
	if (nsj->njc.mode() != nsjail::Mode::EXECVE) {
		return initNsInternal(nsj);
	}

	pid_t pid = subproc::cloneProc(CLONE_FS, SIGCHLD);
	if (pid == -1) {
		return false;
	}

	if (pid == 0) {
		exit(initNsInternal(nsj) ? 0 : 0xff);
	}

	int status;
	while (wait4(pid, &status, 0, NULL) != pid);
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		return true;
	}
	return false;
}

}  // namespace mnt
