#ifndef NSTUN_IP_H_
#define NSTUN_IP_H_

#include <stddef.h>
#include <stdint.h>

#include <span>

#include "core.h"

namespace nstun {

void handle_ip4(Context* ctx, std::span<const uint8_t> payload);
void handle_ip6(Context* ctx, std::span<const uint8_t> payload);

/*
 * Returns true if a direct, guest-selected destination must not be forwarded
 * because the parent kernel would deliver it locally (RTN_LOCAL /
 * RT_TABLE_LOCAL) through a socket owned by the privileged nstun parent
 * process. The nstun gateway address (ctx->host_ip4/host_ip6) remains
 * reachable by design. Fails closed if the route lookup cannot be answered.
 * `addr` holds the destination in network byte order (4 or 16 bytes).
 */
bool is_blocked_host_local_destination(const Context* ctx, const uint8_t* addr, bool is_ipv6);

}  // namespace nstun

#endif	// NSTUN_IP_H_
