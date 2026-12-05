#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <span>
#include <vector>

#include "logs.h"
#include "nstun/encap.h"
#include "nstun/udp_peer.h"

namespace logs {

void logMsg(enum llevel_t, const char*, int, bool, const char*, ...) {}

enum llevel_t getLogLevel() {
	return ERROR;
}

}  // namespace logs

namespace {

volatile uint8_t g_sink = 0;

void verify_subspan(std::span<const uint8_t> parent, std::span<const uint8_t> child) {
	if (child.empty()) {
		return;
	}
	const uint8_t* p_begin = parent.data();
	const uint8_t* p_end = p_begin + parent.size();
	const uint8_t* c_begin = child.data();
	const uint8_t* c_end = c_begin + child.size();
	if (c_begin < p_begin || c_end > p_end || c_begin > c_end) {
		abort();
	}
	g_sink ^= c_begin[0] ^ c_end[-1];
}

struct MockUdpFlow {
	bool is_ipv6 = false;
	uint32_t orig_dest_ip4 = 0;
	uint8_t orig_dest_ip6[nstun::IPV6_ADDR_LEN] = {};
	uint16_t orig_dest_port = 0;
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	if (size > 65536) {
		return 0;
	}

	std::span<const uint8_t> span(data, size);

	/* 1. SOCKS5 auth reply */
	(void)nstun::parse_socks5_auth_reply(span);

	/* 2. SOCKS5 connect reply */
	nstun::Socks5Reply reply = {};
	if (nstun::parse_socks5_connect_reply(span, &reply)) {
		g_sink ^= reply.atyp ^ static_cast<uint8_t>(reply.bind_port & 0xFF);
	}

	/* 3. HTTP CONNECT header framing & status-line reply */
	std::vector<uint8_t> vec(data, data + size);
	size_t hdr_end = nstun::find_end_of_headers(vec);
	if (hdr_end > vec.size()) {
		abort();
	}
	(void)nstun::parse_http_connect_reply(vec);

	/* 4. SOCKS5 UDP unwrap (IPv4 and IPv6 flows matching wire bytes when present) */
	MockUdpFlow flow4;
	flow4.is_ipv6 = false;
	if (size >= sizeof(nstun::socks5_udp_hdr)) {
		nstun::socks5_udp_hdr hdr = {};
		memcpy(&hdr, data, sizeof(hdr));
		flow4.orig_dest_ip4 = hdr.dst_ip4;
		flow4.orig_dest_port = ntohs(hdr.dst_port);
	}
	std::span<const uint8_t> payload_out;
	if (nstun::socks5_udp_unwrap_for_flow(flow4, span, &payload_out)) {
		verify_subspan(span, payload_out);
	}

	MockUdpFlow flow6;
	flow6.is_ipv6 = true;
	if (size >= sizeof(nstun::socks5_udp_hdr6)) {
		nstun::socks5_udp_hdr6 hdr6 = {};
		memcpy(&hdr6, data, sizeof(hdr6));
		memcpy(flow6.orig_dest_ip6, hdr6.dst_ip6, sizeof(flow6.orig_dest_ip6));
		flow6.orig_dest_port = ntohs(hdr6.dst_port);
	}
	if (nstun::socks5_udp_unwrap_for_flow(flow6, span, &payload_out)) {
		verify_subspan(span, payload_out);
	}

	return 0;
}
