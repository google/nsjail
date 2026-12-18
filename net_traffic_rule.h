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

#ifndef NS_NET_TRAFFIC_RULE_H
#define NS_NET_TRAFFIC_RULE_H

#include <string>

#include "config.pb.h"

namespace net {

/*
 * Validate a TrafficRule before it is handed to libnl. Ports and interface
 * names are narrowed to 16-bit values / IFNAMSIZ buffers by libnl; invalid or
 * out-of-range values must fail closed instead of silently dropping a
 * selector from the rule.
 */
bool validateTrafficRule(
    const nsjail::NsJailConfig_TrafficRule& rule, std::string* err_msg);

bool validateTrafficRules(const nsjail::NsJailConfig& config, std::string* err_msg);

}  // namespace net

#endif /* NS_NET_TRAFFIC_RULE_H */
