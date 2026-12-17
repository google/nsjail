#ifndef NSTUN_IFACE_H_
#define NSTUN_IFACE_H_

#include <netinet/in.h>
#include <stdint.h>

#include <string>

#include "net_defs.h"
#include "nstun.h"

struct nsj_t;

namespace nstun {

bool validateIfaceName(const std::string& name);
bool validateTunIp4(uint32_t addr_nbo);
bool validateTunIp6(const uint8_t addr[IPV6_ADDR_LEN]);
uint32_t resolveHostBindAddr4(const nstun_rule_t& rule);
struct in6_addr resolveHostBindAddr6(const nstun_rule_t& rule);
bool configIface(nsj_t* nsj);

} /* namespace nstun */

#endif	// NSTUN_IFACE_H_
