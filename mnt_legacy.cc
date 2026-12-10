/*

   nsjail - mount namespace routines using the legacy mount(2) API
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

#include "mnt_legacy.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "logs.h"
#include "macros.h"
#include "missing_defs.h"
#include "mnt.h"
#include "mnt_options.h"
#include "util.h"

namespace mnt {
namespace legacy {

static bool isDirectory(const char* path) {
	if (!path) {
		return true;
	}
	struct stat st;
	return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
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

	if (proto.has_is_dir()) {
		mpt.is_dir = proto.is_dir();
	} else if (!proto.src_content().empty()) {
		mpt.is_dir = false;
	} else if (mpt.src.empty()) {
		mpt.is_dir = true;
	} else if (mpt.flags & MS_BIND) {
		mpt.is_dir = isDirectory(mpt.src.c_str());
	} else {
		mpt.is_dir = true;
	}

	/*
	 * Anchor bind sources to a single O_PATH handle (see mountSinglePoint):
	 * the is_dir decision above and the object mounted below must refer to
	 * the same inode, otherwise a concurrent rename of the source can make
	 * nsjail mount a different host directory than the one it inspected.
	 */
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
		} else if (!proto.has_is_dir()) {
			mpt.is_dir = S_ISDIR(st.st_mode);
		}
	}

	*out = mpt;
	return true;
}

static int tryMountRW(mount_t* mpt, const char* src, const char* dst) {
	int res = mount(
	    src, dst, mpt->mpt->fstype().c_str(), mpt->flags & ~MS_RDONLY, mpt->fs_options.c_str());

	if (res == -1 && errno == EPERM && (mpt->flags & MS_RDONLY)) {
		LOG_W("mount('%s' -> '%s'): RW failed, falling back to RO", src, dst);
		res = mount(
		    src, dst, mpt->mpt->fstype().c_str(), mpt->flags, mpt->fs_options.c_str());
	}
	return res;
}

static bool mountSymlink(
    mount_t* mpt, int parent_fd, const std::string& basename, const std::string& dstpath) {
	LOG_D("Creating symlink: %s -> %s", mpt->src.c_str(), dstpath.c_str());
	if (symlinkat(mpt->src.c_str(), parent_fd, basename.c_str()) == -1) {
		if (mpt->mpt->mandatory()) {
			PLOG_E("symlinkat('%s' -> '%s')", mpt->src.c_str(), dstpath.c_str());
			return false;
		}
		PLOG_W("symlinkat('%s' -> '%s') failed (non-mandatory)", mpt->src.c_str(),
		    dstpath.c_str());
	}
	return true;
}

static bool mountWithDynamicContent(mount_t* mpt, const std::string& mount_dst,
    const std::string& dstpath, const std::string& tmpdir) {
	if (tmpdir.empty()) {
		LOG_E("Dynamic content staging directory not initialized");
		return false;
	}
	static uint64_t counter = 0;
	std::string srcpath = tmpdir + "/dynamic." + std::to_string(++counter);
	defer {
		unlink(srcpath.c_str());
	};

	int fd = TEMP_FAILURE_RETRY(
	    open(srcpath.c_str(), O_CREAT | O_EXCL | O_CLOEXEC | O_WRONLY, 0644));
	if (fd == -1) {
		PLOG_W("open('%s', O_CREAT)", srcpath.c_str());
		return false;
	}

	const auto& content = mpt->mpt->src_content();
	bool write_ok = util::writeToFd(fd, content.data(), content.length());
	close(fd);

	if (!write_ok) {
		LOG_W("Failed to write %zu bytes to '%s'", content.length(), srcpath.c_str());
		return false;
	}

	mpt->flags |= MS_BIND | MS_REC | MS_PRIVATE;
	if (tryMountRW(mpt, srcpath.c_str(), mount_dst.c_str()) == -1) {
		PLOG_W("mount('%s' -> '%s')", srcpath.c_str(), dstpath.c_str());
		return false;
	}

	mpt->mounted = true;
	mpt->submounts_restricted = true;
	return true;
}

static std::string normalizeMountPath(const std::string& path) {
	/* mountinfo reports canonical paths, without repeated or trailing slashes. */
	std::string normalized;
	normalized.reserve(path.size());
	for (char ch : path) {
		if (ch == '/' && !normalized.empty() && normalized.back() == '/') {
			continue;
		}
		normalized.push_back(ch);
	}
	if (normalized.size() > 1 && normalized.back() == '/') {
		normalized.pop_back();
	}
	return normalized;
}

enum class RestrictSubtreeResult {
	kRestricted,
	kUnsupported,
	kFailed,
};

#if defined(__NR_mount_setattr) && defined(MOUNT_ATTR_RDONLY) && defined(MOUNT_ATTR_NOSUID) &&     \
    defined(MOUNT_ATTR_NODEV) && defined(MOUNT_ATTR_NOEXEC) && defined(MOUNT_ATTR_SIZE_VER0) &&    \
    defined(AT_RECURSIVE) && defined(AT_SYMLINK_NOFOLLOW) && defined(AT_NO_AUTOMOUNT) &&           \
    defined(AT_EMPTY_PATH)
static bool applyMountSetattr(const std::string& path, uintptr_t flags, bool recursive) {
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

	unsigned int at_flags = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;
	if (recursive) {
		at_flags |= AT_RECURSIVE;
	}

	if (util::syscall(__NR_mount_setattr, (uintptr_t)AT_FDCWD, (uintptr_t)path.c_str(),
		(uintptr_t)at_flags, (uintptr_t)&attr, sizeof(attr)) < 0) {
		PLOG_D("mount_setattr('%s', flags=0x%" PRIx64 ", recursive=%d)", path.c_str(),
		    (uint64_t)attr.attr_set, recursive ? 1 : 0);
		return false;
	}
	return true;
}

static bool applyMountSetattrFd(int fd, uintptr_t flags, bool recursive) {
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

	unsigned int at_flags = AT_EMPTY_PATH;
	if (recursive) {
		at_flags |= AT_RECURSIVE;
	}

	if (util::syscall(__NR_mount_setattr, (uintptr_t)fd, (uintptr_t)"", (uintptr_t)at_flags,
		(uintptr_t)&attr, sizeof(attr)) < 0) {
		PLOG_D("mount_setattr(fd=%d, flags=0x%" PRIx64 ", recursive=%d)", fd,
		    (uint64_t)attr.attr_set, recursive ? 1 : 0);
		return false;
	}
	return true;
}

/*
 * Apply requested per-mount restrictions recursively to cloned submounts right
 * after the bind mount is attached (before any later mounts are staged beneath
 * it). Anchor the newly attached mount via parent_fd/basename (or newroot when
 * basename is ".") and AT_EMPTY_PATH so intermediate symlinks cannot redirect
 * fstatvfs() or mount_setattr().
 */
static RestrictSubtreeResult restrictSubtreeWithSetattr(int parent_fd, const std::string& basename,
    const char* newroot, const std::string& dst, uintptr_t flags) {
	int mounted_fd = -1;
	if (basename == ".") {
		mounted_fd =
		    TEMP_FAILURE_RETRY(openat(AT_FDCWD, newroot, O_PATH | O_CLOEXEC | O_DIRECTORY));
	} else {
		mounted_fd = TEMP_FAILURE_RETRY(
		    openat(parent_fd, basename.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
	}
	if (mounted_fd < 0) {
		PLOG_D("openat(mounted target) for %s", QC(dst));
		return RestrictSubtreeResult::kUnsupported;
	}
	defer {
		close(mounted_fd);
	};

	const bool recursive_ro = (flags & (MS_REC | MS_RDONLY)) == (MS_REC | MS_RDONLY);

	struct statvfs original_vfs = {};
	if (recursive_ro && TEMP_FAILURE_RETRY(fstatvfs(mounted_fd, &original_vfs)) == -1) {
		PLOG_D("fstatvfs(mounted_fd=%d) before mount_setattr for %s", mounted_fd, QC(dst));
		return RestrictSubtreeResult::kUnsupported;
	}

	if (!applyMountSetattrFd(mounted_fd, flags, /*recursive=*/true)) {
		return RestrictSubtreeResult::kUnsupported;
	}

	if (recursive_ro && !(original_vfs.f_flag & ST_RDONLY)) {
		struct mount_attr writable_top = {};
		writable_top.attr_clr = MOUNT_ATTR_RDONLY;
		if (util::syscall(__NR_mount_setattr, (uintptr_t)mounted_fd, (uintptr_t)"",
			(uintptr_t)AT_EMPTY_PATH, (uintptr_t)&writable_top,
			sizeof(writable_top)) < 0) {
			PLOG_W("mount_setattr(clear top-level readonly) for %s", QC(dst));
			return RestrictSubtreeResult::kFailed;
		}
	}
	return RestrictSubtreeResult::kRestricted;
}
#else
static bool applyMountSetattr(const std::string&, uintptr_t, bool) {
	return false;
}

static RestrictSubtreeResult restrictSubtreeWithSetattr(
    int, const std::string&, const char*, const std::string&, uintptr_t) {
	return RestrictSubtreeResult::kUnsupported;
}
#endif

static bool mountSinglePoint(mount_t* mpt, const char* newroot, const char* tmpdir) {
	LOG_D("Mounting (legacy): %s", mnt::describeMountPt(*mpt->mpt).c_str());

	/* The anchored source handle is only needed while this mount is set up. */
	defer {
		if (mpt->src_fd >= 0) {
			close(mpt->src_fd);
			mpt->src_fd = -1;
		}
	};

	if (!util::isSafeContainmentPath(mpt->dst)) {
		LOG_E("Mount destination escapes containment via '.'/'..'/NUL: %s", QC(mpt->dst));
		return false;
	}

	const std::string dstpath = std::string(newroot) + "/" + mpt->dst;
	if (!util::isSafeContainmentPath(dstpath)) {
		LOG_E("Resolved mount path escapes containment: %s", QC(dstpath));
		return false;
	}
	std::string srcpath = mpt->src.empty() ? "none" : mpt->src;

	static const bool have_proc_self_fd = (access("/proc/self/fd", X_OK) == 0);
	/*
	 * Mount the inode opened by prepareMountPoint(), not the path again: a
	 * rename/symlink swap between validation and mount would otherwise let
	 * an unprivileged user substitute a host directory the operator never
	 * granted to the sandbox. /proc/self/fd is only used as a stable name
	 * for an already-open file descriptor, no path is re-resolved.
	 */
	if (mpt->src_fd >= 0 && !mpt->mpt->is_symlink()) {
		if (have_proc_self_fd) {
			srcpath = "/proc/self/fd/" + std::to_string(mpt->src_fd);
			LOG_D("Bind source anchored to fd=%d %s", mpt->src_fd,
			    QC(mpt->src));
		} else {
			static bool warned = false;
			if (!warned) {
				warned = true;
				LOG_W("Bind source cannot be anchored without /proc/self/fd; "
				      "falling back to the source path");
			}
		}
	}

	int root_fd = TEMP_FAILURE_RETRY(
	    openat(AT_FDCWD, newroot, O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY));
	if (root_fd == -1) {
		PLOG_W("openat('%s', O_PATH|O_DIRECTORY)", newroot);
		return false;
	}
	defer {
		close(root_fd);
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
		return mountSymlink(mpt, parent_fd, basename, dstpath);
	}

	if (!mnt::createMountTargetAt(
		parent_fd, basename.c_str(), mpt->is_dir, mpt->dst, have_proc_self_fd)) {
		return false;
	}

	/*
	 * Anchor the mount target to an O_PATH|O_NOFOLLOW handle via /proc/self/fd
	 * so mount(2) never follows a leaf symlink (neither a pre-existing symlink
	 * nor one raced in by a concurrent tenant). When /proc/self/fd is
	 * unavailable, refuse any final-component symlink before path-based mount(2).
	 */
	std::string mount_dst = dstpath;
	int target_fd = -1;
	defer {
		if (target_fd >= 0) {
			close(target_fd);
		}
	};
	if (have_proc_self_fd) {
		target_fd = TEMP_FAILURE_RETRY(
		    openat(parent_fd, basename.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW));
		if (target_fd == -1) {
			PLOG_W("openat(parent_fd, '%s', O_PATH|O_CLOEXEC|O_NOFOLLOW) for %s",
			    basename.c_str(), QC(mpt->dst));
			return false;
		}
		mount_dst = "/proc/self/fd/" + std::to_string(target_fd);
	} else {
		struct stat st;
		if (fstatat(parent_fd, basename.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
		    S_ISLNK(st.st_mode)) {
			LOG_E("Refusing to follow symlink at mount destination %s without "
			      "/proc/self/fd",
			    QC(mpt->dst));
			return false;
		}
	}

	if (!mpt->mpt->src_content().empty()) {
		return mountWithDynamicContent(mpt, mount_dst, dstpath, tmpdir);
	}

	if (tryMountRW(mpt, srcpath.c_str(), mount_dst.c_str()) == -1) {
		if (errno == EACCES) {
			PLOG_W("mount('%s' -> '%s'): try 'chmod o+x' on source path",
			    srcpath.c_str(), dstpath.c_str());
		} else if (mpt->mpt->fstype() == "proc") {
			PLOG_W("mount('%s' -> '%s'): procfs mount may fail if /proc has "
			       "overmounts (e.g., /dev/null on /proc/kcore)",
			    srcpath.c_str(), dstpath.c_str());
		} else {
			PLOG_W("mount('%s' -> '%s')", srcpath.c_str(), dstpath.c_str());
		}
		return false;
	}

	if (mpt->flags & MS_REC) {
		switch (restrictSubtreeWithSetattr(
		    parent_fd, basename, newroot, mpt->dst, mpt->flags)) {
		case RestrictSubtreeResult::kRestricted:
			mpt->submounts_restricted = true;
			break;
		case RestrictSubtreeResult::kUnsupported:
			break;
		case RestrictSubtreeResult::kFailed:
			return false;
		}
	}

	mpt->mounted = true;
	return true;
}

static unsigned long currentMountFlags(const struct statvfs& vfs) {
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

	unsigned long flags = 0;
	for (const auto& i : mountPairs) {
		if (vfs.f_flag & i.vfs_flag) {
			flags |= i.mount_flag;
		}
	}
	return flags;
}

static unsigned long computeRemountFlags(const mount_t& mpt, const struct statvfs& vfs) {
	const unsigned long per_mountpoint_flags =
	    MS_LAZYTIME | MS_MANDLOCK | MS_NOATIME | MS_NODEV | MS_NODIRATIME | MS_NOEXEC |
	    MS_NOSUID | MS_RELATIME | MS_RDONLY | MS_SYNCHRONOUS | MS_NOSYMFOLLOW;

	return MS_REMOUNT | MS_BIND | (mpt.flags & per_mountpoint_flags) | currentMountFlags(vfs);
}

static bool remountOne(const std::string& path, const mnt::mount_t& mpt) {
	struct statvfs vfs;
	if (TEMP_FAILURE_RETRY(statvfs(path.c_str(), &vfs)) == -1) {
		PLOG_W("statvfs('%s')", path.c_str());
		return false;
	}

	unsigned long flags = computeRemountFlags(mpt, vfs);
	LOG_D("Remounting '%s' with flags: %s", path.c_str(), mnt::flagsToStr(flags).c_str());

	if (mount(path.c_str(), path.c_str(), nullptr, flags, nullptr) == -1) {
		/*
		 * Inside a user namespace, host read-only mounts carry MNT_LOCK_READONLY.
		 * If the config asked for a writable mount with nosuid/nodev/noexec, retry
		 * preserving MS_RDONLY so the security flags still take effect on locked-RO
		 * mounts without preventing non-locked mounts from being restored to RW.
		 */
		if (errno == EPERM && !(flags & MS_RDONLY) && (vfs.f_flag & ST_RDONLY)) {
			unsigned long ro_flags = flags | MS_RDONLY;
			LOG_D("Retrying locked-RO remount '%s' with flags: %s", path.c_str(),
			    mnt::flagsToStr(ro_flags).c_str());
			if (mount(path.c_str(), path.c_str(), nullptr, ro_flags, nullptr) == 0) {
				return true;
			}
			PLOG_W("mount('%s', flags=%s)", path.c_str(),
			    mnt::flagsToStr(ro_flags).c_str());
			return false;
		}
		PLOG_W("mount('%s', flags=%s)", path.c_str(), mnt::flagsToStr(flags).c_str());
		return false;
	}
	return true;
}

/*
 * Mount points in /proc/self/mountinfo escape space, tab, newline and backslash
 * as 3-digit octal sequences (\040, \011, \012, \134). Decode them before prefix
 * matching and calling statvfs()/mount().
 */
static bool decodeMountInfoPath(const char* begin, const char* end, std::string* decoded) {
	decoded->clear();
	decoded->reserve(end - begin);

	for (const char* p = begin; p < end; p++) {
		if (*p != '\\') {
			decoded->push_back(*p);
			continue;
		}
		if (end - p < 4 || p[1] < '0' || p[1] > '3' || p[2] < '0' || p[2] > '7' ||
		    p[3] < '0' || p[3] > '7') {
			return false;
		}
		const unsigned int val = ((p[1] - '0') << 6) | ((p[2] - '0') << 3) | (p[3] - '0');
		if (val == 0) {
			return false;
		}
		decoded->push_back(static_cast<char>(val));
		p += 3;
	}
	return true;
}

bool remountPt(mnt::mount_t& mpt, const std::string& root_dir) {
	if (!mpt.mounted || mpt.mpt->is_symlink()) {
		return true;
	}

	char* canonical_root_ptr = realpath(root_dir.c_str(), nullptr);
	if (!canonical_root_ptr) {
		PLOG_W("realpath('%s')", root_dir.c_str());
		return false;
	}
	const std::string canonical_root = normalizeMountPath(canonical_root_ptr);
	free(canonical_root_ptr);

	const char* relative_dst = util::stripLeadingSlashes(mpt.dst.c_str());
	const std::string expected_dst = normalizeMountPath(
	    relative_dst[0] ? canonical_root + "/" + relative_dst : canonical_root);
	char* canonical_dst_path = realpath(expected_dst.c_str(), nullptr);
	if (!canonical_dst_path) {
		PLOG_W("realpath('%s')", expected_dst.c_str());
		return false;
	}
	std::string dst_path = normalizeMountPath(canonical_dst_path);
	free(canonical_dst_path);
	if (dst_path != expected_dst) {
		LOG_E("Refusing to remount %s: resolved path %s differs from expected %s",
		    QC(mpt.dst), QC(dst_path), QC(expected_dst));
		return false;
	}

	const bool top_ok = ((mpt.flags & MS_RDONLY) &&
				applyMountSetattr(dst_path, mpt.flags, /*recursive=*/false)) ||
			    remountOne(dst_path, mpt);
	if (!top_ok) {
		return false;
	}

	/*
	 * Every bind is forced recursive (MS_REC), so a bind whose source subtree
	 * contains nested mounts clones those submounts into the jail. If
	 * restrictSubtreeWithSetattr() could not lock down the cloned subtree at
	 * mount time (e.g. kernel < 5.12 or seccomp blocking mount_setattr), fall
	 * back to walking /proc/self/mountinfo and re-flagging each submount.
	 */
	if ((mpt.flags & MS_REC) && !mpt.submounts_restricted) {
		FILE* f = fopen("/proc/self/mountinfo", "re");
		if (f == nullptr) {
			PLOG_W("fopen('/proc/self/mountinfo')");
			return false;
		}

		char* line = nullptr;
		size_t len = 0;
		const std::string prefix = dst_path + "/";
		while (getline(&line, &len, f) != -1) {
			/* mountinfo field 5 (0-indexed 4) is the mount point */
			char* p = line;
			for (int i = 0; i < 4 && p != nullptr; i++) {
				p = strchr(p, ' ');
				if (p != nullptr) {
					p++;
				}
			}
			if (p == nullptr) {
				continue;
			}
			char* endp = strchr(p, ' ');
			if (endp == nullptr) {
				continue;
			}
			std::string mp;
			if (!decodeMountInfoPath(p, endp, &mp)) {
				LOG_W("Malformed mount point in /proc/self/mountinfo");
				continue;
			}
			if (mp != dst_path && mp.compare(0, prefix.size(), prefix) == 0 &&
			    !remountOne(mp, mpt)) {
				/* Best-effort; remountOne logs any submount it cannot re-flag */
			}
		}
		if (ferror(f)) {
			PLOG_W("reading '/proc/self/mountinfo'");
		}
		free(line);
		fclose(f);
	}
	return true;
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

	const size_t tmpfsSize = 16 * 1024 * 1024;

	auto destdir = mnt::findWorkDir(nsj, "root");
	if (!destdir) {
		return nullptr;
	}

	if (mount("/", "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == -1) {
		PLOG_E("mount('/', MS_REC|MS_PRIVATE)");
		return nullptr;
	}

	if (mount(nullptr, destdir->c_str(), "tmpfs", 0,
		("size=" + std::to_string(tmpfsSize)).c_str()) == -1) {
		PLOG_E("mount('%s', tmpfs)", destdir->c_str());
		return nullptr;
	}

	/*
	 * Keep the staging root out of any later recursive bind. Without this, a config
	 * mount that recursively binds a host directory which happens to be an ancestor
	 * of destdir (e.g. binding "/tmp" while destdir is "/tmp/nsjail.<uid>.root") would
	 * clone this tmpfs into the jail before its own ro/nosuid/nodev/noexec flags are
	 * applied below, leaking a writable copy of the jail root through the bind.
	 */
	if (mount(nullptr, destdir->c_str(), nullptr, MS_UNBINDABLE, nullptr) == -1) {
		PLOG_E("mount('%s', MS_UNBINDABLE)", destdir->c_str());
		return nullptr;
	}

	std::unique_ptr<std::string> tmpdir;
	std::string stage_dir;
	bool tmpdir_mounted = false;
	defer {
		if (tmpdir_mounted && umount2(tmpdir->c_str(), MNT_DETACH) == -1) {
			PLOG_W("umount2('%s', MNT_DETACH)", tmpdir->c_str());
		}
	};

	if (hasDynamicContentMount(nsj)) {
		tmpdir = mnt::findWorkDir(nsj, "tmp");
		if (!tmpdir) {
			return nullptr;
		}

		/*
		 * Isolate the dynamic-content staging tmpfs behind an MS_UNBINDABLE
		 * outer shield mount. Marking the staging tmpfs itself MS_UNBINDABLE
		 * makes single-file MS_BIND in mountWithDynamicContent() fail with
		 * EINVAL, whereas leaving an unshielded tmpfs under /tmp or
		 * /run/user/<uid> lets any recursive bind of an ancestor directory
		 * (e.g. --chroot / or -B /tmp) clone a writable, executable tmpfs
		 * into the jail.
		 */
		if (mount(nullptr, tmpdir->c_str(), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
			"size=65536") == -1) {
			PLOG_E("mount('%s', tmpfs)", tmpdir->c_str());
			return nullptr;
		}
		tmpdir_mounted = true;

		if (mount(nullptr, tmpdir->c_str(), nullptr, MS_UNBINDABLE, nullptr) == -1) {
			PLOG_E("mount('%s', MS_UNBINDABLE)", tmpdir->c_str());
			return nullptr;
		}

		stage_dir = *tmpdir + "/stage";
		if (mkdir(stage_dir.c_str(), 0700) == -1) {
			PLOG_E("mkdir('%s', 0700)", stage_dir.c_str());
			return nullptr;
		}

		if (mount(nullptr, stage_dir.c_str(), "tmpfs", 0,
			("size=" + std::to_string(tmpfsSize)).c_str()) == -1) {
			PLOG_E("mount('%s', tmpfs)", stage_dir.c_str());
			return nullptr;
		}

		if (mount(nullptr, stage_dir.c_str(), nullptr, MS_PRIVATE, nullptr) == -1) {
			PLOG_E("mount('%s', MS_PRIVATE)", stage_dir.c_str());
			return nullptr;
		}
	}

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

		if (!mountSinglePoint(&mpt, destdir->c_str(), stage_dir.c_str())) {
			if (mpt.mpt->mandatory()) {
				LOG_E("Failed to mount mandatory point: %s", QC(mpt.dst));
				return nullptr;
			}
		}
		mounted_mpts->push_back(mpt);
	}

	if (!nsj->is_root_rw) {
		unsigned long flags = MS_REMOUNT | MS_BIND | MS_RDONLY;
		struct statvfs vfs;
		if (TEMP_FAILURE_RETRY(statvfs(destdir->c_str(), &vfs)) == 0) {
			flags |= currentMountFlags(vfs);
		}
		if (mount(destdir->c_str(), destdir->c_str(), nullptr, flags, nullptr) == -1) {
			PLOG_E("mount('%s', flags=%s)", destdir->c_str(),
			    mnt::flagsToStr(flags).c_str());
			return nullptr;
		}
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

}  // namespace legacy
}  // namespace mnt
