/*
 * Regression tests for direct guest flows to parent host-local destinations.
 *
 * nstun creates outbound sockets in the parent network namespace. Without a
 * route check, a guest can select a non-loopback address owned by the parent
 * host (e.g. its LAN address); the kernel resolves it as RTN_LOCAL and the
 * parent socket delivers the traffic to services bound to that host address.
 * Direct TCP/UDP/ICMP flows to such destinations must not be created, while
 * ordinary routed destinations and the nstun gateway remain reachable.
 */

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>

#include <memory>
#include <span>
#include <vector>

#include "logs.h"
#include "nstun/core.h"
#include "nstun/icmp.h"
#include "nstun/ip.h"
#include "nstun/net_defs.h"
#include "nstun/tcp.h"
#include "nstun/udp.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

using namespace nstun;

uint32_t parse_ip4(const char* str) {
	uint32_t addr = 0;
	CHECK(inet_pton(AF_INET, str, &addr) == 1);
	return addr;
}

void init_ctx(Context* ctx) {
	ctx->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ctx->epoll_fd >= 0);
	ctx->tap_fd = -1;
	ctx->stop_fd = -1;
	ctx->guest_ip4 = parse_ip4("100.64.0.2");
	ctx->host_ip4 = 0; /* No gateway configured: no exemption */
}

void clear_flows(Context* ctx) {
	ctx->flows_by_fd.clear();
	ctx->ipv4_udp_flows_by_key.clear();
	ctx->ipv4_tcp_flows_by_key.clear();
	ctx->ipv4_icmp_flows_by_key.clear();
}

void send_udp4(Context* ctx, uint32_t dst4) {
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(udp_hdr) + 4, 0);
	auto* ip = reinterpret_cast<ip4_hdr*>(pkt.data());
	auto* udp = reinterpret_cast<udp_hdr*>(pkt.data() + sizeof(ip4_hdr));
	ip4_set_ihl_version(ip, 4, sizeof(ip4_hdr) / 4);
	ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
	ip->ttl = 64;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = ctx->guest_ip4;
	ip->daddr = dst4;
	ip->check = compute_checksum(ip, sizeof(ip4_hdr));
	udp->source = htons(40000);
	udp->dest = htons(9999);
	udp->len = htons(static_cast<uint16_t>(sizeof(udp_hdr) + 4));
	udp->check = 0; /* IPv4 UDP checksum is optional */
	memcpy(pkt.data() + sizeof(ip4_hdr) + sizeof(udp_hdr), "ping", 4);
	handle_udp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

void send_tcp4_syn(Context* ctx, uint32_t dst4) {
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(tcp_hdr), 0);
	auto* ip = reinterpret_cast<ip4_hdr*>(pkt.data());
	auto* tcp = reinterpret_cast<tcp_hdr*>(pkt.data() + sizeof(ip4_hdr));
	ip4_set_ihl_version(ip, 4, sizeof(ip4_hdr) / 4);
	ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = ctx->guest_ip4;
	ip->daddr = dst4;
	ip->check = compute_checksum(ip, sizeof(ip4_hdr));
	tcp->source = htons(40000);
	tcp->dest = htons(8080);
	tcp->seq = htonl(1000);
	tcp_set_doff(tcp, static_cast<uint8_t>(sizeof(tcp_hdr) / 4));
	tcp->flags = NSTUN_TCP_FLAG_SYN;
	tcp->window = htons(65535);
	pseudo_hdr4 phdr = {.saddr = ip->saddr,
	    .daddr = ip->daddr,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(sizeof(tcp_hdr))};
	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(tcp, sizeof(tcp_hdr), sum);
	tcp->check = finalize_checksum(sum);
	handle_tcp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

void send_icmp4_echo(Context* ctx, uint32_t dst4) {
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(icmp4_hdr) + 8, 0);
	auto* ip = reinterpret_cast<ip4_hdr*>(pkt.data());
	auto* icmp = reinterpret_cast<icmp4_hdr*>(pkt.data() + sizeof(ip4_hdr));
	ip4_set_ihl_version(ip, 4, sizeof(ip4_hdr) / 4);
	ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
	ip->ttl = 64;
	ip->protocol = IPPROTO_ICMP;
	ip->saddr = ctx->guest_ip4;
	ip->daddr = dst4;
	ip->check = compute_checksum(ip, sizeof(ip4_hdr));
	icmp->type = 8; /* Echo Request */
	icmp->code = 0;
	icmp->id = htons(0x1234);
	icmp->seq = htons(1);
	icmp->check = compute_checksum(icmp, pkt.size() - sizeof(ip4_hdr));
	handle_icmp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

}  // namespace

int main() {
	Context ctx = {};
	init_ctx(&ctx);

	/* Direct UDP to a host-local (loopback) destination: no flow. */
	send_udp4(&ctx, parse_ip4("127.0.0.1"));
	CHECK(ctx.ipv4_udp_flows_by_key.empty());

	/* Direct UDP to an ordinary routed destination (TEST-NET): flow created. */
	send_udp4(&ctx, parse_ip4("192.0.2.1"));
	CHECK(ctx.ipv4_udp_flows_by_key.size() == 1);
	clear_flows(&ctx);

	/* The nstun gateway address itself stays reachable by design. */
	ctx.host_ip4 = parse_ip4("127.0.0.1");
	send_udp4(&ctx, parse_ip4("127.0.0.1"));
	CHECK(ctx.ipv4_udp_flows_by_key.size() == 1);
	clear_flows(&ctx);
	ctx.host_ip4 = 0;

	/* Direct TCP SYN to a host-local destination: no flow. */
	send_tcp4_syn(&ctx, parse_ip4("127.0.0.1"));
	CHECK(ctx.ipv4_tcp_flows_by_key.empty());

	/* Direct ICMP echo to a host-local destination: no flow. */
	send_icmp4_echo(&ctx, parse_ip4("127.0.0.1"));
	CHECK(ctx.ipv4_icmp_flows_by_key.empty());

	close(ctx.epoll_fd);
	printf("nstun_host_local_test: PASS\n");
	return 0;
}
