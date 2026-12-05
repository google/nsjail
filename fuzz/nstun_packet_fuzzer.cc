#include <arpa/inet.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <span>
#include <vector>

#include "logs.h"
#include "nstun/core.h"
#include "nstun/icmp.h"
#include "nstun/ip.h"
#include "nstun/net_defs.h"
#include "nstun/policy.h"
#include "nstun/tcp.h"
#include "nstun/tun.h"
#include "nstun/udp.h"

namespace logs {

void logMsg(enum llevel_t, const char*, int, bool, const char*, ...) {}

enum llevel_t getLogLevel() {
	return ERROR;
}

}  // namespace logs

namespace nstun {

namespace {

uint8_t g_policy_mode = 0;
volatile uint8_t g_frame_sink = 0;

RuleResult make_fuzz_rule(bool is_local_icmp) {
	RuleResult r = {};
	switch (g_policy_mode & 0x03) {
	case 0:
		r.action = NSTUN_ACTION_DROP;
		break;
	case 1:
		r.action = NSTUN_ACTION_REJECT;
		break;
	default:
		/*
		 * Allow local host ICMP echo replies so reply-frame construction is
		 * exercised, while keeping non-host traffic on DROP/REJECT so the
		 * fuzzer never creates real host sockets or leaks file descriptors.
		 */
		r.action = is_local_icmp ? NSTUN_ACTION_ALLOW : NSTUN_ACTION_REJECT;
		break;
	}
	return r;
}

}  // namespace

Context::~Context() {}

bool send_to_guest_v(
    Context*, const void* header, size_t header_len, const void* payload, size_t payload_len) {
	if (header_len > NSTUN_MTU || payload_len > NSTUN_MTU - header_len) {
		return false;
	}
	if (header_len > 0 && header == nullptr) {
		abort();
	}
	if (payload_len > 0 && payload == nullptr) {
		abort();
	}
	/* Touch every emitted byte so sanitizers catch OOB/uninitialized reads. */
	uint8_t acc = 0;
	const auto* h = static_cast<const uint8_t*>(header);
	for (size_t i = 0; i < header_len; ++i) {
		acc ^= h[i];
	}
	const auto* p = static_cast<const uint8_t*>(payload);
	for (size_t i = 0; i < payload_len; ++i) {
		acc ^= p[i];
	}
	g_frame_sink ^= acc;
	return true;
}

RuleResult evaluate_rules4(Context* ctx, nstun_direction_t, nstun_proto_t proto, uint32_t,
    uint32_t daddr, uint16_t, uint16_t) {
	bool is_local_icmp = (proto == NSTUN_PROTO_ICMP && daddr == ctx->host_ip4);
	return make_fuzz_rule(is_local_icmp);
}

RuleResult evaluate_rules6(Context* ctx, nstun_direction_t, nstun_proto_t proto, const uint8_t*,
    const uint8_t* daddr, uint16_t, uint16_t) {
	bool is_local_icmp =
	    (proto == NSTUN_PROTO_ICMP && memcmp(daddr, ctx->host_ip6, IPV6_ADDR_LEN) == 0);
	return make_fuzz_rule(is_local_icmp);
}

bool rule_matches4(
    const nstun_rule_t&, nstun_direction_t, nstun_proto_t, uint32_t, uint32_t, uint16_t, uint16_t) {
	return false;
}

bool rule_matches6(const nstun_rule_t&, nstun_direction_t, nstun_proto_t, const uint8_t*,
    const uint8_t*, uint16_t, uint16_t) {
	return false;
}

void handle_tcp4(Context*, const ip4_hdr*, std::span<const uint8_t>) {}
void handle_tcp6(Context*, const ip6_hdr*, std::span<const uint8_t>) {}

void TcpFlow::handle_host_event(Context*, int, uint32_t) {}
void TcpFlow::periodic_check(Context*, time_t) {}
bool TcpFlow::is_stale(time_t) const {
	return false;
}
void TcpFlow::destroy(Context*) {}

}  // namespace nstun

namespace {

nstun::Context& get_fuzz_context() {
	static nstun::Context ctx;
	static bool initialized = false;
	if (!initialized) {
		ctx.tap_fd = -1;
		ctx.epoll_fd = -1;
		inet_pton(AF_INET, "10.255.255.2", &ctx.guest_ip4);
		inet_pton(AF_INET, "10.255.255.1", &ctx.host_ip4);
		ctx.ip4_configured = true;
		inet_pton(AF_INET6, "fd00:1::2", ctx.guest_ip6);
		inet_pton(AF_INET6, "fd00:1::1", ctx.host_ip6);
		ctx.ip6_configured = true;
		initialized = true;
	}
	return ctx;
}

/*
 * Optional structure-aware fixup mode: aligns source IP and recomputes IPv4/L4
 * checksums on a mutable copy so libFuzzer reaches deep past checksum drops
 * into extension-header walking, L4 parsing, and ICMP reply generation.
 */
void fixup_and_dispatch(nstun::Context* ctx, uint8_t mode, std::span<const uint8_t> raw) {
	if (raw.empty()) {
		return;
	}
	std::vector<uint8_t> buf(raw.begin(), raw.end());
	uint8_t version = buf[0] >> 4;
	if (version == 4 && buf.size() >= sizeof(nstun::ip4_hdr)) {
		nstun::ip4_hdr ip = {};
		memcpy(&ip, buf.data(), sizeof(ip));
		uint8_t ihl = nstun::ip4_ihl(&ip) * 4;
		if (ihl >= sizeof(nstun::ip4_hdr) && ihl <= buf.size()) {
			ip.saddr = ctx->guest_ip4;
			if (mode & 0x08) {
				ip.daddr = ctx->host_ip4;
			}
			uint16_t tot_len = ntohs(ip.tot_len);
			if (tot_len < ihl || tot_len > buf.size()) {
				tot_len = static_cast<uint16_t>(
				    buf.size() > 65535 ? 65535 : buf.size());
				ip.tot_len = htons(tot_len);
			}
			ip.check = 0;
			memcpy(buf.data(), &ip, sizeof(ip));
			ip.check = nstun::compute_checksum(buf.data(), ihl);
			memcpy(buf.data(), &ip, sizeof(ip));

			size_t l4_len = tot_len - ihl;
			uint8_t* l4 = buf.data() + ihl;
			if (ip.protocol == IPPROTO_ICMP && l4_len >= sizeof(nstun::icmp4_hdr)) {
				nstun::icmp4_hdr icmp = {};
				memcpy(&icmp, l4, sizeof(icmp));
				icmp.check = 0;
				memcpy(l4, &icmp, sizeof(icmp));
				icmp.check = nstun::compute_checksum(l4, l4_len);
				memcpy(l4, &icmp, sizeof(icmp));
			} else if (ip.protocol == IPPROTO_UDP && l4_len >= sizeof(nstun::udp_hdr)) {
				nstun::udp_hdr udp = {};
				memcpy(&udp, l4, sizeof(udp));
				udp.check = 0;
				memcpy(l4, &udp, sizeof(udp));
				size_t csum_len = l4_len;
				uint16_t ulen = ntohs(udp.len);
				if (ulen >= sizeof(nstun::udp_hdr) && ulen <= l4_len) {
					csum_len = ulen;
				}
				nstun::pseudo_hdr4 ph = {.saddr = ip.saddr,
				    .daddr = ip.daddr,
				    .zero = 0,
				    .protocol = IPPROTO_UDP,
				    .len = htons(static_cast<uint16_t>(csum_len))};
				uint32_t c = nstun::compute_checksum_part(&ph, sizeof(ph), 0);
				c = nstun::compute_checksum_part(l4, csum_len, c);
				uint16_t final_c = nstun::finalize_checksum(c);
				udp.check = (final_c == 0) ? 0xFFFF : final_c;
				memcpy(l4, &udp, sizeof(udp));
			}
		}
		nstun::handle_ip4(ctx, buf);
	} else if (version == 6 && buf.size() >= sizeof(nstun::ip6_hdr)) {
		nstun::ip6_hdr ip6 = {};
		memcpy(&ip6, buf.data(), sizeof(ip6));
		memcpy(ip6.saddr, ctx->guest_ip6, nstun::IPV6_ADDR_LEN);
		if (mode & 0x08) {
			memcpy(ip6.daddr, ctx->host_ip6, nstun::IPV6_ADDR_LEN);
		}
		uint16_t plen = ntohs(ip6.payload_len);
		if (sizeof(nstun::ip6_hdr) + static_cast<size_t>(plen) > buf.size()) {
			size_t avail = buf.size() - sizeof(nstun::ip6_hdr);
			plen = static_cast<uint16_t>(avail > 65535 ? 65535 : avail);
			ip6.payload_len = htons(plen);
		}
		memcpy(buf.data(), &ip6, sizeof(ip6));

		/* Walk up to 8 extension headers to locate L4 for checksum fixup. */
		size_t off = sizeof(nstun::ip6_hdr);
		size_t end = sizeof(nstun::ip6_hdr) + plen;
		int nh = ip6.next_header;
		for (int i = 0; i < 8; ++i) {
			if (nh == IPPROTO_HOPOPTS || nh == IPPROTO_DSTOPTS ||
			    nh == IPPROTO_ROUTING || nh == 139 || nh == 140) {
				if (end - off < 2) {
					nh = -1;
					break;
				}
				size_t ext_len = (static_cast<size_t>(buf[off + 1]) + 1) * 8;
				if (ext_len > end - off) {
					nh = -1;
					break;
				}
				nh = buf[off];
				off += ext_len;
			} else if (nh == IPPROTO_AH) {
				if (end - off < 2) {
					nh = -1;
					break;
				}
				size_t ext_len = (static_cast<size_t>(buf[off + 1]) + 2) * 4;
				if (ext_len > end - off) {
					nh = -1;
					break;
				}
				nh = buf[off];
				off += ext_len;
			} else {
				break;
			}
		}

		size_t l4_len = (off <= end) ? (end - off) : 0;
		uint8_t* l4 = buf.data() + off;
		if (nh == IPPROTO_ICMPV6 && l4_len >= sizeof(nstun::icmp6_hdr)) {
			nstun::icmp6_hdr icmp = {};
			memcpy(&icmp, l4, sizeof(icmp));
			icmp.check = 0;
			memcpy(l4, &icmp, sizeof(icmp));
			nstun::pseudo_hdr6 ph = {};
			memcpy(ph.saddr, ip6.saddr, sizeof(ph.saddr));
			memcpy(ph.daddr, ip6.daddr, sizeof(ph.daddr));
			ph.len = htonl(static_cast<uint32_t>(l4_len));
			ph.next_header = IPPROTO_ICMPV6;
			uint32_t c = nstun::compute_checksum_part(&ph, sizeof(ph), 0);
			c = nstun::compute_checksum_part(l4, l4_len, c);
			icmp.check = nstun::finalize_checksum(c);
			memcpy(l4, &icmp, sizeof(icmp));
		} else if (nh == IPPROTO_UDP && l4_len >= sizeof(nstun::udp_hdr)) {
			nstun::udp_hdr udp = {};
			memcpy(&udp, l4, sizeof(udp));
			udp.check = 0;
			memcpy(l4, &udp, sizeof(udp));
			size_t csum_len = l4_len;
			uint16_t ulen = ntohs(udp.len);
			if (ulen >= sizeof(nstun::udp_hdr) && ulen <= l4_len) {
				csum_len = ulen;
			}
			nstun::pseudo_hdr6 ph = {};
			memcpy(ph.saddr, ip6.saddr, sizeof(ph.saddr));
			memcpy(ph.daddr, ip6.daddr, sizeof(ph.daddr));
			ph.len = htonl(static_cast<uint32_t>(csum_len));
			ph.next_header = IPPROTO_UDP;
			uint32_t c = nstun::compute_checksum_part(&ph, sizeof(ph), 0);
			c = nstun::compute_checksum_part(l4, csum_len, c);
			uint16_t final_c = nstun::finalize_checksum(c);
			udp.check = (final_c == 0) ? 0xFFFF : final_c;
			memcpy(l4, &udp, sizeof(udp));
		}
		nstun::handle_ip6(ctx, buf);
	}
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
	if (size == 0 || size > 65536) {
		return 0;
	}

	nstun::Context& ctx = get_fuzz_context();
	uint8_t mode = data[0];
	nstun::g_policy_mode = static_cast<uint8_t>((mode >> 1) & 0x03);
	std::span<const uint8_t> packet(data + 1, size - 1);

	if (mode & 0x01) {
		fixup_and_dispatch(&ctx, mode, packet);
	} else if (!packet.empty()) {
		uint8_t version = packet[0] >> 4;
		if (version == 4) {
			nstun::handle_ip4(&ctx, packet);
		} else if (version == 6) {
			nstun::handle_ip6(&ctx, packet);
		} else {
			/* Also exercise raw malformed inputs directly against both parsers. */
			nstun::handle_ip4(&ctx, packet);
			nstun::handle_ip6(&ctx, packet);
		}
	}

	return 0;
}
