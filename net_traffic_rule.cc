/*

   nsjail - traffic_rule validation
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

#include "net_traffic_rule.h"

#include <net/if.h>

#include <stdint.h>

#include <string>

namespace net {

static bool validatePortSelector(const char* name, bool has_start, uint32_t start, bool has_end,
    uint32_t end, std::string* err_msg) {
	if (!has_start) {
		if (has_end) {
			*err_msg = std::string(name) + "_end requires " + name;
			return false;
		}
		return true;
	}

	if (start == 0 || start > UINT16_MAX) {
		*err_msg = std::string("invalid ") + name + " value " + std::to_string(start) +
			   " (expected 1-65535)";
		return false;
	}

	const uint32_t range_end = has_end ? end : start;
	if (range_end < start || range_end > UINT16_MAX) {
		*err_msg = std::string("invalid ") + name + " range " + std::to_string(start) +
			   "-" + std::to_string(range_end) + " (expected start <= end <= 65535)";
		return false;
	}
	return true;
}

static bool validateIfnameSelector(const char* name, const std::string& value, std::string* err_msg) {
	if (value.empty()) {
		return true;
	}
	if (value.find('\0') != std::string::npos) {
		*err_msg = std::string(name) + " contains an embedded NUL byte";
		return false;
	}
	if (value.size() >= IFNAMSIZ) {
		*err_msg = std::string(name) + " '" + value + "' is longer than " +
			   std::to_string(IFNAMSIZ - 1) + " characters";
		return false;
	}
	return true;
}

static bool validateCidrSelector(const char* name, const std::string& value, unsigned int max_bits,
    std::string* err_msg) {
	if (value.empty()) {
		return true;
	}
	if (value.find('\0') != std::string::npos) {
		*err_msg = std::string(name) + " contains an embedded NUL byte";
		return false;
	}

	const size_t slash = value.find('/');
	if (slash == std::string::npos) {
		return true;
	}
	if (slash == 0 || slash + 1 >= value.size()) {
		*err_msg = std::string("invalid CIDR in ") + name + ": '" + value + "'";
		return false;
	}

	unsigned int bits = 0;
	for (size_t i = slash + 1; i < value.size(); ++i) {
		const char c = value[i];
		if (c < '0' || c > '9') {
			*err_msg = std::string("invalid CIDR prefix length in ") + name + ": '" +
				   value + "'";
			return false;
		}
		bits = bits * 10 + static_cast<unsigned int>(c - '0');
		if (bits > max_bits) {
			*err_msg = std::string("CIDR prefix length out of range in ") + name + ": '" +
				   value + "'";
			return false;
		}
	}
	return true;
}

bool validateTrafficRule(const nsjail::NsJailConfig_TrafficRule& rule, std::string* err_msg) {
	if (err_msg != nullptr) {
		err_msg->clear();
	}

	if (!validatePortSelector("sport", rule.has_sport(), rule.sport(), rule.has_sport_end(),
		rule.sport_end(), err_msg)) {
		return false;
	}
	if (!validatePortSelector("dport", rule.has_dport(), rule.dport(), rule.has_dport_end(),
		rule.dport_end(), err_msg)) {
		return false;
	}
	if (!validateIfnameSelector("iif", rule.iif(), err_msg)) {
		return false;
	}
	if (!validateIfnameSelector("oif", rule.oif(), err_msg)) {
		return false;
	}

	const unsigned int max_bits =
	    (rule.ip_family() == nsjail::NsJailConfig_TrafficRule::IPV6) ? 128U : 32U;
	if (!validateCidrSelector("src_ip", rule.src_ip(), max_bits, err_msg)) {
		return false;
	}
	if (!validateCidrSelector("dst_ip", rule.dst_ip(), max_bits, err_msg)) {
		return false;
	}
	return true;
}

bool validateTrafficRules(const nsjail::NsJailConfig& config, std::string* err_msg) {
	if (err_msg != nullptr) {
		err_msg->clear();
	}
	for (int i = 0; i < config.traffic_rule_size(); ++i) {
		std::string rule_err;
		if (!validateTrafficRule(config.traffic_rule(i), &rule_err)) {
			if (err_msg != nullptr) {
				*err_msg = "traffic_rule[" + std::to_string(i) + "]: " + rule_err;
			}
			return false;
		}
	}
	return true;
}

}  // namespace net
