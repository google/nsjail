/*
|
|   nsjail - mount namespace routines using the new mount API (fsopen/fsmount/move_mount)
|   -----------------------------------------
|
|   Copyright 2025 Google Inc. All Rights Reserved.
|
|   Licensed under the Apache License, Version 2.0 (the "License");
|   you may not use this file except in compliance with the License.
|   You may obtain a copy of the License at
|
|     http://www.apache.org/licenses/LICENSE-2.0
|
|   Unless required by applicable law or agreed to in writing, software
|   distributed under the License is distributed on an "AS IS" BASIS,
|   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
|   See the License for the specific language governing permissions and
|   limitations under the License.
|
*/

#include "mnt_newapi.h"

#include <fcntl.h>
#include <sys/mount.h>
#include <sys/syscall.h>

#include "logs.h"
#include "missing_defs.h"
#include "util.h"

/*
 * Compile-time feature detection for the new mount API.
 * Requires kernel headers with fsopen/fsconfig/fsmount/move_mount support.
 */
#if defined(__NR_fsopen) && defined(__NR_fsconfig) && defined(__NR_fsmount) &&                     \
    defined(__NR_move_mount) && defined(__NR_open_tree) && defined(__NR_mount_setattr) &&          \
    defined(FSOPEN_CLOEXEC) && defined(FSMOUNT_CLOEXEC) && defined(MOVE_MOUNT_F_EMPTY_PATH) &&     \
    defined(MOUNT_ATTR_RDONLY) && defined(MOUNT_ATTR_NOSUID) && defined(MOUNT_ATTR_NODEV) &&       \
    defined(MOUNT_ATTR_NOEXEC) && defined(AT_EMPTY_PATH) && defined(AT_RECURSIVE)
#define MNT_NEWAPI_SUPPORTED 1
#endif

#if !defined(MNT_NEWAPI_SUPPORTED)

namespace mnt {
namespace newapi {

bool isAvailable() {
	LOG_W("New mount API unavailable: missing compile-time support");
	return false;
}

bool remountPt(mnt::mount_t&) {
	return false;
}

std::unique_ptr<std::string> buildMountTree(nsj_t*, std::vector<mnt::mount_t>*) {
	return nullptr;
}

}  // namespace newapi
}  // namespace mnt

#else /* MNT_NEWAPI_SUPPORTED */

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <cstdint>
#include <string>
#include <vector>

#include "macros.h"
#include "mnt.h"
#include "mnt_options.h"

namespace mnt {
namespace newapi {

static bool applyMountFlags(
    int fd, uintptr_t flags, bool log_error = true, bool recursive = false) {
	struct mount_attr attr = {};

	if (flags & MS_RDONLY) {
		attr.attr_set |= MOUNT_ATTR_RDONLY;
	}
	if (flags & MS_NOSUID) {
		attr.attr_set |= MOUNT_ATTR_NOSUID;
	}
	if (flags & MS_NODEV) {
		attr.attr_set |= MOUNT_ATTR_NODEV;
	}
	if (flags & MS_NOEXEC) {
		attr.attr_set |= MOUNT_ATTR_NOEXEC;
	}

	if (util::syscall(__NR_mount_setattr, (uintptr_t)fd, (uintptr_t)"",
		(uintptr_t)(AT_EMPTY_PATH | (recursive ? AT_RECURSIVE : 0)), (uintptr_t)&attr,
		sizeof(attr)) < 0) {
		const int saved_errno = errno;
		if (log_error) {
			PLOG_W("mount_setattr(fd=%d, flags=0x%" PRIx64 ")", fd,
			    (uint64_t)attr.attr_set);
		}
		errno = saved_errno;
		return false;
	}
	return true;
}

static unsigned long computeLegacyRemountFlags(const mount_t& mpt, const struct statvfs& vfs) {
	struct {
		const unsigned long mount_flag;
		const unsigned long vfs_flag;
	} static const mountPairs[] = {
	    {MS_NOSUID, ST_NOSUID},
	    {MS_NODEV, ST_NODEV},
	    {MS_NOEXEC, ST_NOEXEC},
	    {MS_SYNCHRONOUS, ST_SYNCHRONOUS},
	    {MS_MANDLOCK, ST_MANDLOCK},
	    {MS_NOATIME, ST_NOATIME},
	    {MS_NODIRATIME, ST_NODIRATIME},
	    {MS_RELATIME, ST_RELATIME},
	    {MS_NOSYMFOLLOW, ST_NOSYMFOLLOW},
	};

	const unsigned long per_mountpoint_flags =
	    MS_LAZYTIME | MS_MANDLOCK | MS_NOATIME | MS_NODEV | MS_NODIRATIME | MS_NOEXEC |
	    MS_NOSUID | MS_RELATIME | MS_RDONLY | MS_SYNCHRONOUS | MS_NOSYMFOLLOW;

	unsigned long flags = MS_REMOUNT | MS_BIND | (mpt.flags & per_mountpoint_flags);
	for (const auto& i : mountPairs) {
		if (vfs.f_flag & i.vfs_flag) {
			flags |= i.mount_flag;
		}
	}
	return flags;
}

static bool remountWithLegacyMount(const mount_t& mpt) {
	struct statvfs vfs;
	if (TEMP_FAILURE_RETRY(statvfs(mpt.dst.c_str(), &vfs)) == -1) {
		PLOG_W("statvfs('%s')", mpt.dst.c_str());
		return false;
	}

	unsigned long flags = computeLegacyRemountFlags(mpt, vfs);
	LOG_D("Falling back to legacy remount for '%s' with flags: %s", mpt.dst.c_str(),
	    mnt::flagsToStr(flags).c_str());

	if (mount(mpt.dst.c_str(), mpt.dst.c_str(), nullptr, flags, nullptr) == -1) {
		PLOG_W("mount('%s', flags=%s)", mpt.dst.c_str(), mnt::flagsToStr(flags).c_str());
		return false;
	}
	return true;
}

static int createDetachedTmpfs(size_t size) {
	int fs_fd = util::syscall(__NR_fsopen, (uintptr_t)"tmpfs", (uintptr_t)FSOPEN_CLOEXEC);
	if (fs_fd < 0) {
		PLOG_W("fsopen('tmpfs')");
		return -1;
	}
	defer {
		close(fs_fd);
	};

	const std::string size_str = std::to_string(size);
	if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd, (uintptr_t)FSCONFIG_SET_STRING,
		(uintptr_t)"size", (uintptr_t)size_str.c_str(), (uintptr_t)0) < 0) {
		PLOG_W("fsconfig(size=%s)", size_str.c_str());
		return -1;
	}

	if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd, (uintptr_t)FSCONFIG_CMD_CREATE,
		(uintptr_t)nullptr, (uintptr_t)nullptr, (uintptr_t)0) < 0) {
		PLOG_W("fsconfig(CMD_CREATE)");
		return -1;
	}

	int mnt_fd =
	    util::syscall(__NR_fsmount, (uintptr_t)fs_fd, (uintptr_t)FSMOUNT_CLOEXEC, (uintptr_t)0);
	if (mnt_fd < 0) {
		PLOG_W("fsmount('tmpfs')");
	}
	return mnt_fd;
}

static int createFilesystemMount(const mount_t& mpt) {
	int fs_fd = util::syscall(
	    __NR_fsopen, (uintptr_t)mpt.mpt->fstype().c_str(), (uintptr_t)FSOPEN_CLOEXEC);
	if (fs_fd < 0) {
		PLOG_W("fsopen('%s')", mpt.mpt->fstype().c_str());
		return -1;
	}
	defer {
		close(fs_fd);
	};

	if (!mpt.src.empty() && mpt.src != "none") {
		if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd, (uintptr_t)FSCONFIG_SET_STRING,
			(uintptr_t)"source", (uintptr_t)mpt.src.c_str(), (uintptr_t)0) < 0) {
			PLOG_W("fsconfig(source='%s')", mpt.src.c_str());
			return -1;
		}
	}

	if (!mpt.fs_options.empty()) {
		for (const auto& opt : util::strSplit(mpt.fs_options, ',')) {
			if (opt.empty()) {
				continue;
			}
			auto eq = opt.find('=');
			if (eq != std::string::npos) {
				std::string key = opt.substr(0, eq);
				std::string val = opt.substr(eq + 1);
				if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd,
					(uintptr_t)FSCONFIG_SET_STRING, (uintptr_t)key.c_str(),
					(uintptr_t)val.c_str(), (uintptr_t)0) < 0) {
					PLOG_W("fsconfig(key='%s', value='%s')", key.c_str(),
					    val.c_str());
					return -1;
				}
			} else {
				if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd,
					(uintptr_t)FSCONFIG_SET_FLAG, (uintptr_t)opt.c_str(),
					(uintptr_t)nullptr, (uintptr_t)0) < 0) {
					PLOG_W("fsconfig(flag='%s')", opt.c_str());
					return -1;
				}
			}
		}
	}

	if (util::syscall(__NR_fsconfig, (uintptr_t)fs_fd, (uintptr_t)FSCONFIG_CMD_CREATE,
		(uintptr_t)nullptr, (uintptr_t)nullptr, (uintptr_t)0) < 0) {
		PLOG_W("fsconfig(CMD_CREATE)");
		return -1;
	}

	int mnt_fd =
	    util::syscall(__NR_fsmount, (uintptr_t)fs_fd, (uintptr_t)FSMOUNT_CLOEXEC, (uintptr_t)0);
	if (mnt_fd < 0) {
		PLOG_W("fsmount('%s')", mpt.mpt->fstype().c_str());
	}
	return mnt_fd;
}

static bool mountSymlinkAt(mount_t* mpt, int parent_fd, const char* basename) {
	LOG_D("Creating symlink: %s -> %s (fd-relative)", mpt->src.c_str(), basename);
	if (symlinkat(mpt->src.c_str(), parent_fd, basename) == -1) {
		if (mpt->mpt->mandatory()) {
			PLOG_E("symlinkat('%s' -> '%s')", mpt->src.c_str(), basename);
			return false;
		}
		PLOG_W(
		    "symlinkat('%s' -> '%s') failed (non-mandatory)", mpt->src.c_str(), basename);
	}
	return true;
}

static bool mountDynamicContentAt(mount_t* mpt, int root_fd, int parent_fd, const char* basename) {
	if (root_fd < 0) {
		LOG_E("Dynamic content staging directory not initialized");
		return false;
	}
	static uint64_t counter = 0;
	std::string src_rel = ".dyn." + std::to_string(++counter);

	int src_fd =
	    openat(root_fd, src_rel.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0644);
	if (src_fd < 0) {
		PLOG_W("openat(root_fd, '%s', O_CREAT)", src_rel.c_str());
		return false;
	}

	const auto& content = mpt->mpt->src_content();
	bool ok = util::writeToFd(src_fd, content.data(), content.length());
	close(src_fd);
	if (!ok) {
		LOG_W("Failed to write %zu bytes for dynamic content '%s'", content.length(),
		    basename);
		unlinkat(root_fd, src_rel.c_str(), 0);
		return false;
	}

	int mnt_fd =
	    syscall(__NR_open_tree, root_fd, src_rel.c_str(), OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
	if (mnt_fd < 0) {
		PLOG_W("open_tree('%s')", src_rel.c_str());
		unlinkat(root_fd, src_rel.c_str(), 0);
		return false;
	}

	if (!applyMountFlags(mnt_fd, mpt->flags & ~MS_RDONLY)) {
		LOG_W("Failed to apply mount flags to '%s'", basename);
		if (mpt->flags & (MS_NOSUID | MS_NODEV | MS_NOEXEC)) {
			close(mnt_fd);
			unlinkat(root_fd, src_rel.c_str(), 0);
			return false;
		}
	}

	if (util::syscall(__NR_move_mount, (uintptr_t)mnt_fd, (uintptr_t)"", (uintptr_t)parent_fd,
		(uintptr_t)basename, (uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		PLOG_W("move_mount('%s' -> '%s')", src_rel.c_str(), basename);
		close(mnt_fd);
		unlinkat(root_fd, src_rel.c_str(), 0);
		return false;
	}
	if (unlinkat(root_fd, src_rel.c_str(), 0) == -1) {
		PLOG_W("unlinkat(root_fd, '%s')", src_rel.c_str());
	}

	/* Keep mnt_fd pinned to this attached mount for deferred remountPt(). */
	mpt->fd = mnt_fd;
	mpt->mounted = true;
	return true;
}

static bool doBindMountAt(mount_t* mpt, int parent_fd, const char* basename) {
	unsigned int flags = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC;
	if (mpt->flags & MS_REC) {
		flags |= AT_RECURSIVE;
	}

	/*
	 * Mount the inode that prepareMountPoint() opened and validated, not the
	 * path again: re-resolving mpt->src here would let a rename/symlink swap
	 * between validation and mount substitute an unrelated host directory.
	 */
	if (mpt->src_fd >= 0) {
		LOG_D("open_tree(fd=%d, '%s', flags=0x%x)", mpt->src_fd, mpt->src.c_str(),
		    flags | AT_EMPTY_PATH);
	} else {
		LOG_D("open_tree('%s', flags=0x%x)", mpt->src.c_str(), flags);
	}
	int mnt_fd;
	if (mpt->src_fd >= 0) {
		mnt_fd = syscall(__NR_open_tree, mpt->src_fd, "", flags | AT_EMPTY_PATH);
		if (mnt_fd < 0 && (errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP)) {
			/*
			 * Kernels older than the AT_EMPTY_PATH support in open_tree(2) can
			 * still clone the same inode through the descriptor's magic link.
			 */
			std::string fdpath = "/proc/self/fd/" + std::to_string(mpt->src_fd);
			mnt_fd = syscall(__NR_open_tree, AT_FDCWD, fdpath.c_str(), flags);
			if (mnt_fd >= 0) {
				LOG_D("open_tree('%s', flags=0x%x)", fdpath.c_str(), flags);
			}
		}
		if (mnt_fd < 0) {
			static bool warned = false;
			if (!warned) {
				warned = true;
				LOG_W("open_tree(source fd) failed, falling back to the source path");
			}
			mnt_fd = syscall(__NR_open_tree, AT_FDCWD, mpt->src.c_str(), flags);
		}
	} else {
		mnt_fd = syscall(__NR_open_tree, AT_FDCWD, mpt->src.c_str(), flags);
	}
	if (mnt_fd < 0) {
		PLOG_W("open_tree('%s')", mpt->src.c_str());
		return false;
	}

	/*
	 * Restrict cloned submounts now, but leave the top bind writable during
	 * staging if its source was writable. Later mounts may need to create
	 * targets beneath it. remountPt() makes the top read-only after staging,
	 * while the original nested mounts remain read-only.
	 */
	const bool recursive_ro = (mpt->flags & (MS_REC | MS_RDONLY)) == (MS_REC | MS_RDONLY);
	struct statvfs original_vfs = {};
	if (recursive_ro && fstatvfs(mnt_fd, &original_vfs) == -1) {
		PLOG_W("fstatvfs(bind mount fd) for '%s'", basename);
		close(mnt_fd);
		return false;
	}
	const uintptr_t early_flags = recursive_ro ? mpt->flags : (mpt->flags & ~MS_RDONLY);
	if (!applyMountFlags(mnt_fd, early_flags, true, (mpt->flags & MS_REC) != 0)) {
		LOG_W("Failed to apply mount flags to '%s'", basename);
		if (recursive_ro || (early_flags & (MS_NOSUID | MS_NODEV | MS_NOEXEC))) {
			close(mnt_fd);
			return false;
		}
	}
	if (recursive_ro && !(original_vfs.f_flag & ST_RDONLY)) {
		struct mount_attr writable_top = {};
		writable_top.attr_clr = MOUNT_ATTR_RDONLY;
		if (util::syscall(__NR_mount_setattr, (uintptr_t)mnt_fd, (uintptr_t)"",
			(uintptr_t)AT_EMPTY_PATH, (uintptr_t)&writable_top, sizeof(writable_top)) < 0) {
			PLOG_W("mount_setattr(clear top-level readonly) for '%s'", basename);
			close(mnt_fd);
			return false;
		}
	}

	if (util::syscall(__NR_move_mount, (uintptr_t)mnt_fd, (uintptr_t)"", (uintptr_t)parent_fd,
		(uintptr_t)basename, (uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		PLOG_W("move_mount('%s' -> '%s')", mpt->src.c_str(), basename);
		close(mnt_fd);
		return false;
	}

	/* Keep mnt_fd pinned to this attached mount for deferred remountPt(). */
	mpt->fd = mnt_fd;
	mpt->mounted = true;
	return true;
}

static bool mountSinglePointAt(mount_t* mpt, int root_fd, int staging_fd) {
	LOG_D("Mounting (new API): %s", mnt::describeMountPt(*mpt->mpt).c_str());

	/* The bind source handle is only needed while the mount is being set up. */
	defer {
		if (mpt->src_fd >= 0) {
			close(mpt->src_fd);
			mpt->src_fd = -1;
		}
	};

	int parent_fd = -1;
	std::string basename;
	if (!mnt::openParentAtNoFollow(
		root_fd, mpt->dst, mpt->is_dir && !mpt->mpt->is_symlink(), &parent_fd, &basename)) {
		LOG_W("Failed to resolve mount destination parents for %s", QC(mpt->dst));
		return false;
	}
	defer {
		close(parent_fd);
	};

	if (mpt->mpt->is_symlink()) {
		return mountSymlinkAt(mpt, parent_fd, basename.c_str());
	}

	/*
	 * move_mount() below omits MOVE_MOUNT_T_SYMLINKS, so mounting a file
	 * over a leaf symlink attaches directly to the symlink inode without
	 * following it (supporting e.g. /etc/resolv.conf symlinks safely).
	 */
	if (!mnt::createMountTargetAt(parent_fd, basename.c_str(), mpt->is_dir, mpt->dst,
		/*allow_file_over_symlink=*/true)) {
		return false;
	}

	if (!mpt->mpt->src_content().empty()) {
		/* Dynamic-content scratch must be created on the writable staging tmpfs,
		 * not on root_fd (which, after a root overmount, is the read-only visible
		 * root used only for destination resolution). */
		return mountDynamicContentAt(mpt, staging_fd, parent_fd, basename.c_str());
	}

	if (mpt->flags & MS_BIND) {
		return doBindMountAt(mpt, parent_fd, basename.c_str());
	}

	int mnt_fd = createFilesystemMount(*mpt);
	if (mnt_fd < 0) {
		return false;
	}

	if (!applyMountFlags(mnt_fd, mpt->flags & ~MS_RDONLY)) {
		LOG_W("Failed to apply mount flags to '%s'", basename.c_str());
		if (mpt->flags & (MS_NOSUID | MS_NODEV | MS_NOEXEC)) {
			close(mnt_fd);
			return false;
		}
	}

	if (util::syscall(__NR_move_mount, (uintptr_t)mnt_fd, (uintptr_t)"", (uintptr_t)parent_fd,
		(uintptr_t)basename.c_str(), (uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		PLOG_W("move_mount() for '%s'", basename.c_str());
		close(mnt_fd);
		return false;
	}

	/* Keep mnt_fd pinned to this attached mount for deferred remountPt(). */
	mpt->fd = mnt_fd;
	mpt->mounted = true;
	return true;
}

static bool prepareMountPoint(const nsjail::MountPt& proto, mount_t* out) {
	mount_t mpt = {
	    .mpt = &proto,
	    .src = "",
	    .dst = "",
	    .fs_options = "",
	    .flags = 0,
	    .is_dir = true,
	    .mounted = false,
	    .submounts_restricted = false,
	    .fd = -1,
	    .src_fd = -1,
	};

	if (!proto.prefix_src_env().empty()) {
		if (const char* env = getenv(proto.prefix_src_env().c_str())) {
			mpt.src = env;
		} else {
			LOG_W("Environment variable not set: %s", QC(proto.prefix_src_env()));
			return false;
		}
	}
	mpt.src += proto.src();

	if (!proto.prefix_dst_env().empty()) {
		if (const char* env = getenv(proto.prefix_dst_env().c_str())) {
			mpt.dst = env;
		} else {
			LOG_W("Environment variable not set: %s", QC(proto.prefix_dst_env()));
			return false;
		}
	}
	mpt.dst += proto.dst();

	if (!util::isSafeContainmentPath(mpt.dst)) {
		LOG_E("Mount destination escapes containment via '.'/'..'/NUL: %s", QC(mpt.dst));
		return false;
	}

	mpt.flags = proto.rw() ? 0 : (uintptr_t)MS_RDONLY;
	if (proto.is_bind()) {
		mpt.flags |= MS_BIND | MS_REC | MS_PRIVATE;
	}
	if (proto.nosuid()) {
		mpt.flags |= MS_NOSUID;
	}
	if (proto.nodev()) {
		mpt.flags |= MS_NODEV;
	}
	if (proto.noexec()) {
		mpt.flags |= MS_NOEXEC;
	}
	if (proto.has_options()) {
		const bool is_bind = proto.is_bind() || !proto.src_content().empty();
		std::string err;
		if (!mnt::applyMountOptions(
			proto.options(), is_bind, &mpt.flags, &mpt.fs_options, &err)) {
			LOG_E("Invalid mount options for %s: %s", QC(mpt.dst), err.c_str());
			return false;
		}
	}

	/*
	 * Anchor every bind source to a single O_PATH handle. doBindMountAt()
	 * clones exactly this handle, so the object mounted is the object
	 * inspected here even if the path is concurrently renamed or replaced.
	 */
	bool src_is_dir = false;
	bool src_stat_ok = false;
	if ((mpt.flags & MS_BIND) && !mpt.src.empty() && !mpt.mpt->is_symlink() &&
	    mpt.mpt->src_content().empty()) {
		struct stat st;
		mpt.src_fd = TEMP_FAILURE_RETRY(open(mpt.src.c_str(), O_PATH | O_CLOEXEC));
		if (mpt.src_fd == -1) {
			PLOG_W("open('%s', O_PATH | O_CLOEXEC) for bind source", QC(mpt.src));
		} else if (fstat(mpt.src_fd, &st) == -1) {
			PLOG_W("fstat('%s') for bind source", QC(mpt.src));
			close(mpt.src_fd);
			mpt.src_fd = -1;
		} else {
			src_stat_ok = true;
			src_is_dir = S_ISDIR(st.st_mode);
		}
	}

	if (proto.has_is_dir()) {
		mpt.is_dir = proto.is_dir();
	} else if (!proto.src_content().empty()) {
		mpt.is_dir = false;
	} else if (mpt.src.empty()) {
		mpt.is_dir = true;
	} else if (mpt.flags & MS_BIND) {
		/* An unreadable/absent source keeps is_dir=false so the mount fails. */
		mpt.is_dir = src_stat_ok && src_is_dir;
	} else {
		mpt.is_dir = true;
	}

	*out = mpt;
	return true;
}

bool isAvailable() {
	if (!util::kernelVersionAtLeast(6, 3, 0)) {
		LOG_W("New mount API unavailable (kernel < 6.3)");
		return false;
	}
	/*
	 * Restricted or seccomp-filtered Linux >= 6.3 environments may return
	 * ENOSYS for fsopen(2). EPERM before unshare(CLONE_NEWUSER) is expected
	 * and still indicates that the syscall is supported.
	 */
	int fd = util::syscall(__NR_fsopen, (uintptr_t)"tmpfs", (uintptr_t)FSOPEN_CLOEXEC);
	if (fd >= 0) {
		close(fd);
	} else if (errno == ENOSYS) {
		LOG_W("New mount API unavailable (fsopen returned ENOSYS)");
		return false;
	}
	LOG_D("New mount API available (kernel >= 6.3)");
	return true;
}

bool remountPt(mnt::mount_t& mpt) {
	if (!mpt.mounted || mpt.mpt->is_symlink() || mpt.fd < 0) {
		return true;
	}

	const int fd = mpt.fd;
	mpt.fd = -1;
	defer {
		close(fd);
	};

	/*
	 * Apply final attributes directly to the pinned mount fd without AT_RECURSIVE:
	 * doBindMountAt() already applied recursive attributes to cloned submounts
	 * before attaching, and applying recursively here would clobber later writable
	 * mounts staged beneath this mount point.
	 */
	if (applyMountFlags(fd, mpt.flags, /*log_error=*/true, /*recursive=*/false)) {
		return true;
	}
	if (errno == ENOSYS && remountWithLegacyMount(mpt)) {
		return true;
	}

	LOG_W("Failed to apply final flags to '%s'", mpt.dst.c_str());
	return false;
}

static bool hasDynamicContentMount(const nsj_t* nsj) {
	for (const auto& proto : nsj->njc.mount()) {
		if (!proto.is_symlink() && !proto.src_content().empty()) {
			return true;
		}
	}
	return false;
}

std::unique_ptr<std::string> buildMountTree(nsj_t* nsj, std::vector<mnt::mount_t>* mounted_mpts) {
	if (chdir("/") == -1) {
		PLOG_E("chdir('/')");
		return nullptr;
	}

	/* Make root mount private recursively */
	if (mount("/", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == -1) {
		PLOG_E("mount('/', MS_REC|MS_PRIVATE)");
		return nullptr;
	}

	int root_mfd = createDetachedTmpfs(16 * 1024 * 1024);
	if (root_mfd < 0) {
		LOG_E("Failed to create root tmpfs");
		return nullptr;
	}
	LOG_D("Created detached root tmpfs (fd=%d)", root_mfd);

	if (!applyMountFlags(root_mfd, 0)) {
		LOG_W("mount_setattr(root_mfd, 0) failed");
	}

	auto destdir = mnt::findWorkDir(nsj, "root");
	if (!destdir) {
		close(root_mfd);
		return nullptr;
	}

	/*
	 * Attach the new root to the filesystem *before* populating it.
	 * Attempting to populate a detached mount tree via move_mount() can fail with EINVAL
	 * on some kernels (e.g. 6.12) if the target is not yet attached.
	 */
	if (util::syscall(__NR_move_mount, (uintptr_t)root_mfd, (uintptr_t)"", (uintptr_t)AT_FDCWD,
		(uintptr_t)destdir->c_str(), (uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		PLOG_E("move_mount(root_mfd -> '%s')", destdir->c_str());
		close(root_mfd);
		return nullptr;
	}
	close(root_mfd);

	/*
	 * Keep the staging root out of any later recursive bind. Without this, a config
	 * mount that recursively binds a host directory which happens to be an ancestor
	 * of destdir (e.g. binding "/tmp" while destdir is "/tmp/nsjail.<uid>.root") would
	 * clone this tmpfs into the jail before the per-mount restrictions applied in the
	 * loop below, or the final read-only remount, ever reach it.
	 */
	if (mount(nullptr, destdir->c_str(), nullptr, MS_UNBINDABLE, nullptr) == -1) {
		PLOG_E("mount('%s', MS_UNBINDABLE)", destdir->c_str());
		return nullptr;
	}

	int root_fd =
	    openat(AT_FDCWD, destdir->c_str(), O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY);
	if (root_fd < 0) {
		PLOG_E("openat('%s')", destdir->c_str());
		return nullptr;
	}
	defer {
		close(root_fd);
	};

	/*
	 * Stage dynamic-content backing files on an attached private tmpfs nested
	 * beneath an MS_UNBINDABLE outer shield mount. A detached tmpfs returned by
	 * fsmount(2) cannot be cloned via open_tree(OPEN_TREE_CLONE) (Linux returns
	 * EINVAL for anonymous mounts not attached to the mount namespace), and
	 * files directly inside MS_UNBINDABLE destdir also fail open_tree(). Nesting
	 * an attached private tmpfs under an MS_UNBINDABLE outer mount prunes both
	 * from any ancestor recursive bind while allowing single-file open_tree().
	 */
	std::unique_ptr<std::string> tmpdir;
	bool tmpdir_mounted = false;
	int staging_fd = -1;
	defer {
		if (staging_fd >= 0) {
			close(staging_fd);
		}
		if (tmpdir_mounted && umount2(tmpdir->c_str(), MNT_DETACH) == -1) {
			PLOG_W("umount2('%s', MNT_DETACH)", tmpdir->c_str());
		}
	};

	if (hasDynamicContentMount(nsj)) {
		tmpdir = mnt::findWorkDir(nsj, "tmp");
		if (!tmpdir) {
			return nullptr;
		}

		int shield_mfd = createDetachedTmpfs(64 * 1024);
		if (shield_mfd < 0) {
			LOG_E("Failed to create dynamic-content shield tmpfs");
			return nullptr;
		}
		if (!applyMountFlags(shield_mfd, MS_NOSUID | MS_NODEV | MS_NOEXEC)) {
			LOG_W("mount_setattr(shield_mfd) failed");
		}
		if (util::syscall(__NR_move_mount, (uintptr_t)shield_mfd, (uintptr_t)"",
			(uintptr_t)AT_FDCWD, (uintptr_t)tmpdir->c_str(),
			(uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
			PLOG_E("move_mount(shield_mfd -> '%s')", tmpdir->c_str());
			close(shield_mfd);
			return nullptr;
		}
		close(shield_mfd);
		tmpdir_mounted = true;

		if (mount(nullptr, tmpdir->c_str(), nullptr, MS_UNBINDABLE, nullptr) == -1) {
			PLOG_E("mount('%s', MS_UNBINDABLE)", tmpdir->c_str());
			return nullptr;
		}

		const std::string stage_dir = *tmpdir + "/stage";
		if (mkdir(stage_dir.c_str(), 0700) == -1) {
			PLOG_E("mkdir('%s', 0700)", stage_dir.c_str());
			return nullptr;
		}

		int inner_mfd = createDetachedTmpfs(16 * 1024 * 1024);
		if (inner_mfd < 0) {
			LOG_E("Failed to create dynamic-content staging tmpfs");
			return nullptr;
		}
		if (util::syscall(__NR_move_mount, (uintptr_t)inner_mfd, (uintptr_t)"",
			(uintptr_t)AT_FDCWD, (uintptr_t)stage_dir.c_str(),
			(uintptr_t)MOVE_MOUNT_F_EMPTY_PATH) < 0) {
			PLOG_E("move_mount(staging -> '%s')", stage_dir.c_str());
			close(inner_mfd);
			return nullptr;
		}
		close(inner_mfd);

		if (mount(nullptr, stage_dir.c_str(), nullptr, MS_PRIVATE, nullptr) == -1) {
			PLOG_E("mount('%s', MS_PRIVATE)", stage_dir.c_str());
			return nullptr;
		}

		staging_fd = openat(AT_FDCWD, stage_dir.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
		if (staging_fd < 0) {
			PLOG_E("openat('%s')", stage_dir.c_str());
			return nullptr;
		}
	}

	/* Build entire mount tree using fd-relative operations */
	bool root_overmounted = false;
	for (const auto& proto : nsj->njc.mount()) {
		mount_t mpt;
		if (!prepareMountPoint(proto, &mpt)) {
			if (proto.mandatory()) {
				LOG_E("Failed to prepare mandatory mount point: %s",
				    QC(proto.dst()));
				return nullptr;
			}
			continue;
		}

		if (!mountSinglePointAt(&mpt, root_fd, staging_fd)) {
			if (mpt.mpt->mandatory()) {
				LOG_E("Failed to mount mandatory point: %s", QC(mpt.dst));
				return nullptr;
			}
		}
		mounted_mpts->push_back(mpt);

		/*
		 * A mount whose destination is the jail root -- the src:"/" dst:"/" bind that
		 * --chroot inserts ahead of every other mount, or one from a config file --
		 * is move_mount()ed over the staging root. root_fd was opened before that and
		 * now refers to the tmpfs left *underneath* the new root, so every subsequent
		 * mount point resolved through it is attached out of sight of the sandboxee:
		 * its configured source is silently ignored for a destination that is already
		 * a mount point, and the jail aborts for a plain-directory destination.
		 *
		 * Re-open root_fd against destdir whenever a root-destination mount was
		 * processed so the rest of the tree is built on the now-visible root. This is
		 * keyed on the destination alone, not on the mount having succeeded: if the
		 * root mount half-completed (the overmount happened but the follow-up failed)
		 * root_fd would otherwise be left stale, and if nothing was overmounted the
		 * re-open simply returns an equivalent handle to the staging root.
		 */
		if (util::isSafeContainmentPath(mpt.dst) &&
		    !util::stripLeadingSlashes(mpt.dst.c_str())[0]) {
			if (mpt.mounted && !mpt.mpt->is_symlink()) {
				root_overmounted = true;
			}
			int nroot = openat(AT_FDCWD, destdir->c_str(),
			    O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY);
			if (nroot < 0) {
				PLOG_E("openat('%s') to refresh root fd", destdir->c_str());
				return nullptr;
			}
			close(root_fd);
			root_fd = nroot;
		}
	}

	/*
	 * If no mount replaced '/', harden the staging tmpfs root itself without
	 * AT_RECURSIVE so later writable mounts (and their submounts) are not forced
	 * read-only. When '/' was overmounted (e.g. --chroot /), that mount entry's
	 * doBindMountAt() + remountPt() already control its and its submounts' RO state.
	 */
	if (!nsj->is_root_rw && !root_overmounted) {
		struct mount_attr ro_attr = {};
		ro_attr.attr_set = MOUNT_ATTR_RDONLY;
		if (util::syscall(__NR_mount_setattr, (uintptr_t)root_fd, (uintptr_t)"",
			(uintptr_t)AT_EMPTY_PATH, (uintptr_t)&ro_attr, sizeof(ro_attr)) < 0) {
			PLOG_E("mount_setattr(root_fd, MOUNT_ATTR_RDONLY)");
			return nullptr;
		}
	}

	if (staging_fd >= 0) {
		close(staging_fd);
		staging_fd = -1;
	}
	if (tmpdir_mounted) {
		tmpdir_mounted = false;
		if (umount2(tmpdir->c_str(), MNT_DETACH) == -1) {
			PLOG_E("umount2('%s', MNT_DETACH)", tmpdir->c_str());
			return nullptr;
		}
	}

	return destdir;
}

}  // namespace newapi
}  // namespace mnt

#endif /* MNT_NEWAPI_SUPPORTED */
