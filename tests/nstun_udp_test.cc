#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <span>
#include <vector>

#include "logs.h"
#include "nstun/core.h"
#include "nstun/encap.h"
#include "nstun/icmp.h"
#include "nstun/net_defs.h"
#include "nstun/policy.h"
#include "nstun/tcp.h"
#include "nstun/tun.h"
#include "nstun/udp.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace logs {

void logMsg(enum llevel_t, const char*, int, bool, const char*, ...) {}
enum llevel_t getLogLevel() { return ERROR; }

}  // namespace logs

namespace nstun {

void IcmpFlow::handle_host_event(Context*, int, uint32_t) {}
bool IcmpFlow::is_stale(time_t) const { return false; }
void IcmpFlow::destroy(Context*) {}

void TcpFlow::handle_host_event(Context*, int, uint32_t) {}
void TcpFlow::periodic_check(Context*, time_t) {}
bool TcpFlow::is_stale(time_t) const { return false; }
void TcpFlow::destroy(Context*) {}

Context::~Context() = default;

bool send_to_guest_v(Context*, const void*, size_t, const void*, size_t) { return true; }
void send_icmp4_error(Context*, const ip4_hdr*, size_t, uint8_t, uint8_t) {}
void send_icmp6_error(Context*, const ip6_hdr*, size_t, uint8_t, uint8_t) {}

static RuleResult g_next_rule = {NSTUN_ACTION_ALLOW, 0, 0, false, {}};

RuleResult evaluate_rules4(Context*, nstun_direction_t, nstun_proto_t, uint32_t, uint32_t,
    uint16_t, uint16_t) {
	return g_next_rule;
}

RuleResult evaluate_rules6(Context*, nstun_direction_t, nstun_proto_t, const uint8_t*,
    const uint8_t*, uint16_t, uint16_t) {
	return g_next_rule;
}

bool rule_matches4(const nstun_rule_t&, nstun_direction_t, nstun_proto_t, uint32_t, uint32_t,
    uint16_t, uint16_t) {
	return true;
}

bool rule_matches6(const nstun_rule_t&, nstun_direction_t, nstun_proto_t, const uint8_t*,
    const uint8_t*, uint16_t, uint16_t) {
	return true;
}

}  // namespace nstun

static uint32_t parse_ip4(const char* str) {
	uint32_t addr = 0;
	CHECK(inet_pton(AF_INET, str, &addr) == 1);
	return addr;
}

static std::array<uint8_t, nstun::IPV6_ADDR_LEN> parse_ip6(const char* str) {
	std::array<uint8_t, nstun::IPV6_ADDR_LEN> addr = {};
	CHECK(inet_pton(AF_INET6, str, addr.data()) == 1);
	return addr;
}

static std::vector<uint8_t> build_udp4_payload(uint32_t saddr, uint32_t daddr, uint16_t sport,
    uint16_t dport, uint16_t declared_len, const std::vector<uint8_t>& body,
    const std::vector<uint8_t>& trailing, bool compute_csum) {
	std::vector<uint8_t> buf(sizeof(nstun::udp_hdr) + body.size() + trailing.size(), 0);
	auto* udp = reinterpret_cast<nstun::udp_hdr*>(buf.data());
	udp->source = htons(sport);
	udp->dest = htons(dport);
	udp->len = htons(declared_len);
	udp->check = 0;
	if (!body.empty()) {
		memcpy(buf.data() + sizeof(nstun::udp_hdr), body.data(), body.size());
	}
	if (!trailing.empty()) {
		memcpy(buf.data() + sizeof(nstun::udp_hdr) + body.size(), trailing.data(),
		    trailing.size());
	}
	if (compute_csum && declared_len >= sizeof(nstun::udp_hdr) && declared_len <= buf.size()) {
		nstun::pseudo_hdr4 phdr = {
		    .saddr = saddr,
		    .daddr = daddr,
		    .zero = 0,
		    .protocol = IPPROTO_UDP,
		    .len = htons(declared_len),
		};
		uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
		sum = nstun::compute_checksum_part(buf.data(), declared_len, sum);
		udp->check = nstun::finalize_checksum(sum);
		if (udp->check == 0) {
			udp->check = 0xFFFF;
		}
	}
	return buf;
}

static std::vector<uint8_t> build_udp6_payload(const uint8_t* saddr, const uint8_t* daddr,
    uint16_t sport, uint16_t dport, uint16_t declared_len, const std::vector<uint8_t>& body,
    const std::vector<uint8_t>& trailing) {
	std::vector<uint8_t> buf(sizeof(nstun::udp_hdr) + body.size() + trailing.size(), 0);
	auto* udp = reinterpret_cast<nstun::udp_hdr*>(buf.data());
	udp->source = htons(sport);
	udp->dest = htons(dport);
	udp->len = htons(declared_len);
	udp->check = 0;
	if (!body.empty()) {
		memcpy(buf.data() + sizeof(nstun::udp_hdr), body.data(), body.size());
	}
	if (!trailing.empty()) {
		memcpy(buf.data() + sizeof(nstun::udp_hdr) + body.size(), trailing.data(),
		    trailing.size());
	}
	if (declared_len >= sizeof(nstun::udp_hdr) && declared_len <= buf.size()) {
		nstun::pseudo_hdr6 phdr = {};
		phdr.len = htonl(declared_len);
		phdr.next_header = IPPROTO_UDP;
		memcpy(phdr.saddr, saddr, sizeof(phdr.saddr));
		memcpy(phdr.daddr, daddr, sizeof(phdr.daddr));
		uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
		sum = nstun::compute_checksum_part(buf.data(), declared_len, sum);
		udp->check = nstun::finalize_checksum(sum);
		if (udp->check == 0) {
			udp->check = 0xFFFF;
		}
	}
	return buf;
}

static void test_udp4_length_validation_and_trimming() {
	nstun::Context ctx;
	ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ctx.epoll_fd != -1);

	nstun::ip4_hdr ip = {};
	ip.saddr = parse_ip4("10.0.0.2");
	ip.daddr = parse_ip4("198.51.100.1");

	/* Bind a local loopback UDP sink via REDIRECT so we can verify exact forwarded bytes. */
	int sink_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	CHECK(sink_fd != -1);
	sockaddr_in sink_addr = nstun::init_sockaddr_in(AF_INET);
	sink_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sink_addr.sin_port = 0;
	CHECK(bind(sink_fd, reinterpret_cast<sockaddr*>(&sink_addr), sizeof(sink_addr)) == 0);
	socklen_t sink_len = sizeof(sink_addr);
	CHECK(getsockname(sink_fd, reinterpret_cast<sockaddr*>(&sink_addr), &sink_len) == 0);

	nstun::g_next_rule = {
	    .action = NSTUN_ACTION_REDIRECT,
	    .redirect_ip4 = htonl(INADDR_LOOPBACK),
	    .redirect_port = ntohs(sink_addr.sin_port),
	    .has_redirect_ip6 = false,
	    .redirect_ip6 = {},
	};

	/* 1. udp->len < sizeof(udp_hdr) must be dropped without creating a flow. */
	auto too_small = build_udp4_payload(ip.saddr, ip.daddr, 12345, 53, 4, {'A', 'B'}, {}, false);
	nstun::handle_udp4(&ctx, &ip, too_small);
	CHECK(ctx.ipv4_udp_flows_by_key.empty());

	/* 2. udp->len > payload.size() must be dropped without creating a flow. */
	auto too_large = build_udp4_payload(ip.saddr, ip.daddr, 12346, 53, 64, {'A', 'B'}, {}, false);
	nstun::handle_udp4(&ctx, &ip, too_large);
	CHECK(ctx.ipv4_udp_flows_by_key.empty());

	/* 3. Valid udp->len < payload.size() (trailing IP padding) must validate checksum over
	 *    declared udp->len and forward ONLY the declared UDP body, not trailing bytes. */
	std::vector<uint8_t> body = {'P', 'I', 'N', 'G'};
	std::vector<uint8_t> trailing = {0xDE, 0xAD, 0xBE, 0xEF, 0x42};
	auto padded = build_udp4_payload(ip.saddr, ip.daddr, 12347, 53,
	    sizeof(nstun::udp_hdr) + body.size(), body, trailing, true);
	nstun::handle_udp4(&ctx, &ip, padded);
	CHECK(ctx.ipv4_udp_flows_by_key.size() == 1);

	uint8_t recv_buf[64] = {};
	ssize_t n = recv(sink_fd, recv_buf, sizeof(recv_buf), 0);
	CHECK(n == static_cast<ssize_t>(body.size()));
	CHECK(memcmp(recv_buf, body.data(), body.size()) == 0);

	close(sink_fd);
	close(ctx.epoll_fd);
}

static void test_udp6_length_validation() {
	nstun::Context ctx;
	ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ctx.epoll_fd != -1);

	auto src6 = parse_ip6("2001:db8::2");
	auto dst6 = parse_ip6("2001:db8::1");
	nstun::ip6_hdr ip6 = {};
	memcpy(ip6.saddr, src6.data(), sizeof(ip6.saddr));
	memcpy(ip6.daddr, dst6.data(), sizeof(ip6.daddr));

	nstun::g_next_rule = {NSTUN_ACTION_ALLOW, 0, 0, false, {}};

	/* 1. udp->len < sizeof(udp_hdr) dropped */
	auto too_small = build_udp6_payload(ip6.saddr, ip6.daddr, 20001, 53, 7, {'X'}, {});
	nstun::handle_udp6(&ctx, &ip6, too_small);
	CHECK(ctx.ipv6_udp_flows_by_key.empty());

	/* 2. udp->len > payload.size() dropped */
	auto too_large = build_udp6_payload(ip6.saddr, ip6.daddr, 20002, 53, 40, {'X'}, {});
	nstun::handle_udp6(&ctx, &ip6, too_large);
	CHECK(ctx.ipv6_udp_flows_by_key.empty());

	close(ctx.epoll_fd);
}

static void test_socks5_associate_ipv6_fails_closed() {
	nstun::Context ctx;
	ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ctx.epoll_fd != -1);

	int sv[2] = {-1, -1};
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

	auto flow_ptr = std::make_unique<nstun::UdpFlow>();
	nstun::UdpFlow* flow = flow_ptr.get();
	flow->is_ipv6 = false;
	flow->tcp_fd = sv[0];
	flow->use_socks5 = true;
	flow->state = nstun::UdpSocks5State::SOCKS5_ASSOCIATE;
	flow->key4 = {parse_ip4("10.0.0.2"), parse_ip4("198.51.100.1"), htons(40000), htons(53)};

	epoll_event ev = {.events = EPOLLIN, .data = {.fd = sv[0]}};
	CHECK(epoll_ctl(ctx.epoll_fd, EPOLL_CTL_ADD, sv[0], &ev) == 0);
	ctx.ipv4_udp_flows_by_key[flow->key4] = std::move(flow_ptr);
	ctx.flows_by_fd[sv[0]] = flow;

	/* Send a complete 22-byte SOCKS5 IPv6 reply. Previously the 10-byte peek buffer prevented
	 * reading all 22 bytes so the flow stalled indefinitely instead of failing closed. */
	nstun::socks5_req6 ipv6_reply = {};
	ipv6_reply.ver = nstun::SOCKS5_VERSION;
	ipv6_reply.cmd = nstun::SOCKS5_REP_SUCCESS;
	ipv6_reply.rsv = 0x00;
	ipv6_reply.atyp = nstun::SOCKS5_ATYP_IPV6;
	ipv6_reply.dst_port = htons(5353);
	CHECK(send(sv[1], &ipv6_reply, sizeof(ipv6_reply), 0) ==
	      static_cast<ssize_t>(sizeof(ipv6_reply)));

	flow->handle_host_event(&ctx, sv[0], EPOLLIN);
	CHECK(ctx.ipv4_udp_flows_by_key.empty());
	CHECK(ctx.flows_by_fd.empty());

	close(sv[1]);
	close(ctx.epoll_fd);
}

static void test_socks5_associate_ipv4_succeeds() {
	nstun::Context ctx;
	ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	CHECK(ctx.epoll_fd != -1);

	int sv[2] = {-1, -1};
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

	auto flow_ptr = std::make_unique<nstun::UdpFlow>();
	nstun::UdpFlow* flow = flow_ptr.get();
	flow->is_ipv6 = false;
	flow->tcp_fd = sv[0];
	flow->use_socks5 = true;
	flow->state = nstun::UdpSocks5State::SOCKS5_ASSOCIATE;
	flow->key4 = {parse_ip4("10.0.0.2"), parse_ip4("198.51.100.1"), htons(40001), htons(53)};

	epoll_event ev = {.events = EPOLLIN, .data = {.fd = sv[0]}};
	CHECK(epoll_ctl(ctx.epoll_fd, EPOLL_CTL_ADD, sv[0], &ev) == 0);
	ctx.ipv4_udp_flows_by_key[flow->key4] = std::move(flow_ptr);
	ctx.flows_by_fd[sv[0]] = flow;

	nstun::socks5_req ipv4_reply = {};
	ipv4_reply.ver = nstun::SOCKS5_VERSION;
	ipv4_reply.cmd = nstun::SOCKS5_REP_SUCCESS;
	ipv4_reply.rsv = 0x00;
	ipv4_reply.atyp = nstun::SOCKS5_ATYP_IPV4;
	ipv4_reply.dst_ip4 = htonl(INADDR_LOOPBACK);
	ipv4_reply.dst_port = htons(1080);
	CHECK(send(sv[1], &ipv4_reply, sizeof(ipv4_reply), 0) ==
	      static_cast<ssize_t>(sizeof(ipv4_reply)));

	flow->handle_host_event(&ctx, sv[0], EPOLLIN);
	CHECK(ctx.ipv4_udp_flows_by_key.size() == 1);
	CHECK(flow->state == nstun::UdpSocks5State::ESTABLISHED);
	CHECK(flow->bnd_ip == htonl(INADDR_LOOPBACK));
	CHECK(flow->bnd_port == htons(1080));

	close(sv[1]);
	close(ctx.epoll_fd);
}

int main() {
	test_udp4_length_validation_and_trimming();
	test_udp6_length_validation();
	test_socks5_associate_ipv6_fails_closed();
	test_socks5_associate_ipv4_succeeds();
	printf("nstun_udp_test: all checks passed\n");
	return 0;
}
