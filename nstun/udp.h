#ifndef NSTUN_UDP_H_
#define NSTUN_UDP_H_

#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <span>

#include "core.h"

namespace nstun {

/*
 * Returns the datagram trimmed to the length in its UDP header.  Returns
 * std::nullopt when the buffer is shorter than a UDP header, when the length
 * field is shorter than a header, or when it claims more bytes than the
 * buffer holds.
 */
inline std::optional<std::span<const uint8_t>> udp_datagram(std::span<const uint8_t> payload) {
	if (payload.size() < sizeof(udp_hdr)) {
		return std::nullopt;
	}
	const udp_hdr* udp = reinterpret_cast<const udp_hdr*>(payload.data());
	const size_t len = ntohs(udp->len);
	if (len < sizeof(udp_hdr) || len > payload.size()) {
		return std::nullopt;
	}
	return payload.first(len);
}

void handle_udp4(Context* ctx, const ip4_hdr* ip, std::span<const uint8_t> payload);
void handle_udp6(Context* ctx, const ip6_hdr* ip, std::span<const uint8_t> payload);
void handle_host_udp_accept(Context* ctx, int listen_fd, const nstun_rule_t& rule);

}  // namespace nstun

#endif	// NSTUN_UDP_H_
