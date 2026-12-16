/*

   nsjail - generic VFS mount option parsing
   -----------------------------------------

   Copyright 2026 Google Inc. All Rights Reserved.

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

#ifndef NS_MNT_OPTIONS_H
#define NS_MNT_OPTIONS_H

#include <stdint.h>
#include <sys/mount.h>

#include <string>

#include "missing_defs.h"

namespace mnt {

inline bool isGenericMountOption(const std::string& opt) {
	return opt == "ro" || opt == "rw" || opt == "nosuid" || opt == "suid" || opt == "nodev" ||
	       opt == "dev" || opt == "noexec" || opt == "exec";
}

inline void applyGenericMountOption(const std::string& opt, uintptr_t* flags) {
	if (opt == "ro") {
		*flags |= MS_RDONLY;
	} else if (opt == "rw") {
		*flags &= ~static_cast<uintptr_t>(MS_RDONLY);
	} else if (opt == "nosuid") {
		*flags |= MS_NOSUID;
	} else if (opt == "suid") {
		*flags &= ~static_cast<uintptr_t>(MS_NOSUID);
	} else if (opt == "nodev") {
		*flags |= MS_NODEV;
	} else if (opt == "dev") {
		*flags &= ~static_cast<uintptr_t>(MS_NODEV);
	} else if (opt == "noexec") {
		*flags |= MS_NOEXEC;
	} else if (opt == "exec") {
		*flags &= ~static_cast<uintptr_t>(MS_NOEXEC);
	}
}

/*
 * Applies generic VFS mount flags (ro/rw/nosuid/suid/nodev/dev/noexec/exec)
 * found in a comma-separated option string to *flags and returns the remaining
 * filesystem-specific options joined by ','.
 */
inline std::string extractGenericMountOptions(const std::string& options, uintptr_t* flags) {
	std::string fs_opts;
	size_t start = 0;
	while (start <= options.size()) {
		size_t comma = options.find(',', start);
		std::string opt = (comma == std::string::npos)
				      ? options.substr(start)
				      : options.substr(start, comma - start);
		if (!opt.empty()) {
			if (isGenericMountOption(opt)) {
				applyGenericMountOption(opt, flags);
			} else {
				if (!fs_opts.empty()) {
					fs_opts.push_back(',');
				}
				fs_opts.append(opt);
			}
		}
		if (comma == std::string::npos) {
			break;
		}
		start = comma + 1;
	}
	return fs_opts;
}

/*
 * Translates per mount flags into mount_setattr() attr_set bits.
 *
 * Fails closed when a requested restriction cannot be expressed with
 * mount_setattr() on this build. MS_NOSYMFOLLOW needs MOUNT_ATTR_NOSYMFOLLOW
 * (Linux >= 6.9); dropping it silently would weaken the mount, so the caller
 * must treat a false return as a failed mount. *attr_set is left untouched on
 * failure.
 */
inline bool mountAttrSetFromFlags(uintptr_t flags, uint64_t* attr_set, std::string* err_msg) {
	if (attr_set == nullptr) {
		if (err_msg != nullptr) {
			*err_msg = "internal error: null attr_set pointer";
		}
		return false;
	}
	uint64_t set = 0;
	if (flags & MS_RDONLY) {
		set |= MOUNT_ATTR_RDONLY;
	}
	if (flags & MS_NOSUID) {
		set |= MOUNT_ATTR_NOSUID;
	}
	if (flags & MS_NODEV) {
		set |= MOUNT_ATTR_NODEV;
	}
	if (flags & MS_NOEXEC) {
		set |= MOUNT_ATTR_NOEXEC;
	}
	if (flags & MS_NOSYMFOLLOW) {
#if defined(MOUNT_ATTR_NOSYMFOLLOW)
		set |= MOUNT_ATTR_NOSYMFOLLOW;
#else
		if (err_msg != nullptr) {
			*err_msg = "MS_NOSYMFOLLOW cannot be applied: the kernel headers do not "
				   "provide MOUNT_ATTR_NOSYMFOLLOW";
		}
		return false;
#endif
	}
	*attr_set = set;
	return true;
}

/*
 * Validates and applies a comma-separated mount option string onto *flags and
 * *fs_options, failing closed on error:
 * - For bind mounts (is_bind == true), every token in a non-empty option string
 *   must be non-empty and a recognized generic VFS mount option.
 * - For all mounts, options cannot clear any restrictive flag
 *   (MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC) already set in *flags.
 *   Tightening flags (e.g. adding ro/noexec to a writable mount) is allowed.
 */
inline bool applyMountOptions(const std::string& options, bool is_bind, uintptr_t* flags,
    std::string* fs_options, std::string* err_msg) {
	if (flags == nullptr) {
		if (err_msg != nullptr) {
			*err_msg = "internal error: null mount flags pointer";
		}
		return false;
	}
	if (err_msg != nullptr) {
		err_msg->clear();
	}

	const uintptr_t required_restrictions =
	    (*flags) & (MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC);

	if (is_bind && !options.empty()) {
		size_t start = 0;
		for (;;) {
			size_t comma = options.find(',', start);
			std::string opt = (comma == std::string::npos)
					      ? options.substr(start)
					      : options.substr(start, comma - start);
			if (opt.empty()) {
				if (err_msg != nullptr) {
					*err_msg = "empty mount option token in '" + options + "'";
				}
				return false;
			}
			if (!isGenericMountOption(opt)) {
				if (err_msg != nullptr) {
					*err_msg = "unsupported bind-mount option '" + opt + "'";
				}
				return false;
			}
			if (comma == std::string::npos) {
				break;
			}
			start = comma + 1;
		}
	}

	uintptr_t new_flags = *flags;
	std::string extracted = extractGenericMountOptions(options, &new_flags);

	const uintptr_t cleared = required_restrictions & ~new_flags;
	if (cleared != 0) {
		if (err_msg != nullptr) {
			std::string relaxed;
			auto appendFlag = [&relaxed](const char* name) {
				if (!relaxed.empty()) {
					relaxed.push_back(',');
				}
				relaxed.append(name);
			};
			if (cleared & MS_RDONLY) {
				appendFlag("ro");
			}
			if (cleared & MS_NOSUID) {
				appendFlag("nosuid");
			}
			if (cleared & MS_NODEV) {
				appendFlag("nodev");
			}
			if (cleared & MS_NOEXEC) {
				appendFlag("noexec");
			}
			*err_msg = "mount options '" + options +
				   "' cannot relax required mount flag(s): " + relaxed;
		}
		return false;
	}

	*flags = new_flags;
	if (fs_options != nullptr) {
		*fs_options = extracted;
	}
	return true;
}

}  // namespace mnt

#endif /* NS_MNT_OPTIONS_H */
