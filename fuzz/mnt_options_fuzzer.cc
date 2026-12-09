#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>

#include <string>

#include "mnt_options.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	if (size > 65536) {
		return 0;
	}

	uintptr_t initial_flags = 0;
	if (size >= sizeof(uintptr_t)) {
		memcpy(&initial_flags, data, sizeof(initial_flags));
		data += sizeof(uintptr_t);
		size -= sizeof(uintptr_t);
	}

	std::string options(reinterpret_cast<const char*>(data), size);
	uintptr_t flags = initial_flags;
	std::string fs_opts = mnt::extractGenericMountOptions(options, &flags);

	constexpr uintptr_t kGenericMask = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
	if ((flags & ~kGenericMask) != (initial_flags & ~kGenericMask)) {
		abort();
	}

	/* Idempotency invariant: remaining fs_opts must contain no generic options. */
	uintptr_t flags_second = flags;
	std::string fs_opts_second = mnt::extractGenericMountOptions(fs_opts, &flags_second);
	if (flags_second != flags || fs_opts_second != fs_opts) {
		abort();
	}

	return 0;
}
