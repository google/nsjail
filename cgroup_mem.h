/*

   nsjail - checked cgroup memory limit resolution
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

#ifndef NS_CGROUP_MEM_H
#define NS_CGROUP_MEM_H

#include <stdint.h>

#include <limits>
#include <string>

namespace cgroup_mem {

struct V1Limits {
	bool enabled = false;
	bool has_mem_max = false;
	uint64_t mem_max = 0;
	bool has_memsw_max = false;
	uint64_t memsw_max = 0;
};

struct V2Limits {
	bool enabled = false;
	bool has_mem_max = false;
	uint64_t mem_max = 0;
	bool has_swap_max = false;
	uint64_t swap_max = 0;
};

/*
 * Validates cgroup memory-limit invariants that apply to both cgroup v1 and v2:
 * - cgroup_mem_swap_max must be -1 (disabled) or >= 0 (byte limit).
 * - cgroup_mem_memsw_max (> 0) and cgroup_mem_swap_max (>= 0) are mutually exclusive.
 * - cgroup_mem_memsw_max (> 0) cannot be smaller than cgroup_mem_max.
 */
inline bool validateCommonLimits(
    uint64_t mem_max, uint64_t memsw_max, int64_t swap_max, std::string* err_msg = nullptr) {
	if (err_msg != nullptr) {
		err_msg->clear();
	}
	if (swap_max < -1) {
		if (err_msg != nullptr) {
			*err_msg = "cgroup_mem_swap_max cannot be smaller than -1";
		}
		return false;
	}
	if (memsw_max > 0U && swap_max >= 0) {
		if (err_msg != nullptr) {
			*err_msg = "cannot set both cgroup_mem_memsw_max and cgroup_mem_swap_max";
		}
		return false;
	}
	if (memsw_max > 0U && memsw_max < mem_max) {
		if (err_msg != nullptr) {
			*err_msg = "cgroup_mem_memsw_max cannot be smaller than cgroup_mem_max";
		}
		return false;
	}
	return true;
}

/*
 * Resolves effective cgroup v1 memory controller limits using checked 64-bit
 * arithmetic, failing closed on overflow or unsupported combinations:
 * - cgroup v1 has no standalone swap-only knob (only memory.limit_in_bytes and
 *   memory.memsw.limit_in_bytes), so cgroup_mem_swap_max >= 0 requires
 *   cgroup_mem_max > 0.
 * - cgroup_mem_max + cgroup_mem_swap_max must not overflow uint64_t.
 * - When only cgroup_mem_memsw_max > 0 is set, RAM is capped to memsw_max so
 *   memory.limit_in_bytes <= memory.memsw.limit_in_bytes holds.
 */
inline bool resolveV1Limits(uint64_t mem_max, uint64_t memsw_max, int64_t swap_max, V1Limits* out,
    std::string* err_msg = nullptr) {
	if (out == nullptr) {
		if (err_msg != nullptr) {
			*err_msg = "internal error: null V1Limits output pointer";
		}
		return false;
	}
	if (!validateCommonLimits(mem_max, memsw_max, swap_max, err_msg)) {
		return false;
	}

	V1Limits res = {};
	if (swap_max >= 0) {
		if (mem_max == 0U) {
			if (err_msg != nullptr) {
				*err_msg = "cgroup_mem_swap_max requires cgroup_mem_max to be set "
					   "under cgroup v1";
			}
			return false;
		}
		const uint64_t swap_u64 = static_cast<uint64_t>(swap_max);
		if (swap_u64 > std::numeric_limits<uint64_t>::max() - mem_max) {
			if (err_msg != nullptr) {
				*err_msg = "cgroup_mem_max + cgroup_mem_swap_max overflows uint64";
			}
			return false;
		}
		res.enabled = true;
		res.has_mem_max = true;
		res.mem_max = mem_max;
		res.has_memsw_max = true;
		res.memsw_max = mem_max + swap_u64;
		*out = res;
		return true;
	}

	if (memsw_max > 0U) {
		res.enabled = true;
		res.has_mem_max = true;
		res.mem_max = (mem_max > 0U) ? mem_max : memsw_max;
		res.has_memsw_max = true;
		res.memsw_max = memsw_max;
		*out = res;
		return true;
	}

	if (mem_max > 0U) {
		res.enabled = true;
		res.has_mem_max = true;
		res.mem_max = mem_max;
		*out = res;
		return true;
	}

	*out = res;
	return true;
}

/*
 * Resolves effective cgroup v2 memory controller limits using unsigned 64-bit
 * arithmetic (avoiding signed ssize_t narrowing that can wrap large values to
 * negative and silently disable memory.max / memory.swap.max enforcement):
 * - When only cgroup_mem_memsw_max > 0 is set, memory.max is capped to
 *   memsw_max and memory.swap.max is set to 0.
 * - When both cgroup_mem_max > 0 and cgroup_mem_memsw_max > 0 are set,
 *   memory.max = mem_max and memory.swap.max = memsw_max - mem_max.
 * - Standalone cgroup_mem_swap_max >= 0 (including 0) is supported directly via
 *   memory.swap.max.
 */
inline bool resolveV2Limits(uint64_t mem_max, uint64_t memsw_max, int64_t swap_max, V2Limits* out,
    std::string* err_msg = nullptr) {
	if (out == nullptr) {
		if (err_msg != nullptr) {
			*err_msg = "internal error: null V2Limits output pointer";
		}
		return false;
	}
	if (!validateCommonLimits(mem_max, memsw_max, swap_max, err_msg)) {
		return false;
	}

	V2Limits res = {};
	if (memsw_max > 0U) {
		const uint64_t eff_mem_max = (mem_max > 0U) ? mem_max : memsw_max;
		res.enabled = true;
		res.has_mem_max = true;
		res.mem_max = eff_mem_max;
		res.has_swap_max = true;
		res.swap_max = memsw_max - eff_mem_max;
		*out = res;
		return true;
	}

	if (mem_max > 0U) {
		res.enabled = true;
		res.has_mem_max = true;
		res.mem_max = mem_max;
	}
	if (swap_max >= 0) {
		res.enabled = true;
		res.has_swap_max = true;
		res.swap_max = static_cast<uint64_t>(swap_max);
	}

	*out = res;
	return true;
}

}  // namespace cgroup_mem

#endif /* NS_CGROUP_MEM_H */
