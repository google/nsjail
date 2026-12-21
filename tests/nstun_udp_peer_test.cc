#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <span>
#include <vector>

#include "nstun/udp_peer.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

struct FakeUdpFlow {
	bool is_ipv6 = false;
	bool is_redirected = false;
	bool use_socks5 = false;
	union {
		nstun::FlowKey4 key4;
		nstun::FlowKey6 key6;
	};
	uint32_t redirect_ip4 = 0;
	uint8_t redirect_ip6[nstun::IPV6_ADDR_LEN] = {};
	uint16_t redirect_port = 0;
	uint32_t bnd_ip = 0;
	uint16_t bnd_port = 0;
	uint32_t orig_dest_ip4 = 0;
	uint8_t orig_dest_ip6[nstun::IPV6_ADDR_LEN] = {};
	uint16_t orig_dest_port = 0;

	FakeUdpFlow() : key4{} {}
};

static uint32_t parse_ip4(const char* str) {
	uint32_t addr;
	CHECK(inet_pton(AF_INET, str, &addr) == 1);
	return addr;
}

static sockaddr_storage peer4(const char* ip, uint16_t port) {
	sockaddr_storage storage = {};
	auto* addr = reinterpret_cast<sockaddr_in*>(&storage);
	addr->sin_family = AF_INET;
	addr->sin_addr.s_addr = parse_ip4(ip);
	addr->sin_port = htons(port);
	return storage;
}

static sockaddr_storage peer6(const char* ip, uint16_t port) {
	sockaddr_storage storage = {};
	auto* addr = reinterpret_cast<sockaddr_in6*>(&storage);
	addr->sin6_family = AF_INET6;
	CHECK(inet_pton(AF_INET6, ip, &addr->sin6_addr) == 1);
	addr->sin6_port = htons(port);
	return storage;
}

int main() {
	FakeUdpFlow flow4;
	flow4.key4.daddr4 = parse_ip4("203.0.113.10");
	flow4.key4.dport = htons(53);
	CHECK(nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 53)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.11", 53)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 54)));

	flow4.is_redirected = true;
	flow4.redirect_ip4 = parse_ip4("192.0.2.20");
	flow4.redirect_port = 5353;
	CHECK(nstun::udp_peer_matches_flow(flow4, peer4("192.0.2.20", 5353)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 53)));

	/* IPv4 partial redirects: IP-only and port-only */
	flow4.redirect_ip4 = parse_ip4("192.0.2.20");
	flow4.redirect_port = 0;
	CHECK(nstun::udp_peer_matches_flow(flow4, peer4("192.0.2.20", 53)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 53)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("192.0.2.20", 5353)));

	flow4.redirect_ip4 = 0;
	flow4.redirect_port = 5353;
	CHECK(nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 5353)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("203.0.113.10", 53)));
	CHECK(!nstun::udp_peer_matches_flow(flow4, peer4("192.0.2.20", 5353)));

	FakeUdpFlow flow6;
	flow6.is_ipv6 = true;
	memset(&flow6.key6, 0, sizeof(flow6.key6));
	CHECK(inet_pton(AF_INET6, "2001:db8::10", flow6.key6.daddr6) == 1);
	flow6.key6.dport = htons(443);
	CHECK(nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::10", 443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::11", 443)));

	flow6.is_redirected = true;
	CHECK(inet_pton(AF_INET6, "2001:db8::20", flow6.redirect_ip6) == 1);
	flow6.redirect_port = 8443;
	CHECK(nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::20", 8443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::10", 443)));

	/* IPv6 partial redirects: IP-only and port-only */
	flow6.redirect_port = 0;
	CHECK(nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::20", 443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::10", 443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::20", 8443)));

	memset(flow6.redirect_ip6, 0, sizeof(flow6.redirect_ip6));
	flow6.redirect_port = 8443;
	CHECK(nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::10", 8443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::10", 443)));
	CHECK(!nstun::udp_peer_matches_flow(flow6, peer6("2001:db8::20", 8443)));

	FakeUdpFlow socks;
	socks.use_socks5 = true;
	socks.bnd_ip = parse_ip4("198.51.100.9");
	socks.bnd_port = htons(1080);
	socks.orig_dest_ip4 = parse_ip4("8.8.8.8");
	socks.orig_dest_port = 53;
	CHECK(nstun::udp_peer_matches_flow(socks, peer4("198.51.100.9", 1080)));
	CHECK(!nstun::udp_peer_matches_flow(socks, peer4("198.51.100.10", 1080)));
	CHECK(!nstun::udp_peer_matches_flow(socks, peer6("2001:db8::9", 1080)));

	/* SOCKS5 UDP inner peer validation (IPv4) */
	auto make_s5_v4 = [](uint16_t rsv, uint8_t frag, uint8_t atyp, const char* ip,
			      uint16_t port, const char* body) {
		std::vector<uint8_t> pkt(sizeof(nstun::socks5_udp_hdr) + strlen(body));
		nstun::socks5_udp_hdr hdr = {};
		hdr.rsv = rsv;
		hdr.frag = frag;
		hdr.atyp = atyp;
		hdr.dst_ip4 = parse_ip4(ip);
		hdr.dst_port = htons(port);
		memcpy(pkt.data(), &hdr, sizeof(hdr));
		memcpy(pkt.data() + sizeof(hdr), body, strlen(body));
		return pkt;
	};
	std::span<const uint8_t> out;
	auto valid_v4 = make_s5_v4(0, 0, nstun::SOCKS5_ATYP_IPV4, "8.8.8.8", 53, "ok");
	CHECK(nstun::socks5_udp_unwrap_for_flow(socks, valid_v4, &out));
	CHECK(out.size() == 2 && memcmp(out.data(), "ok", 2) == 0);
	auto empty_v4 = make_s5_v4(0, 0, nstun::SOCKS5_ATYP_IPV4, "8.8.8.8", 53, "");
	CHECK(nstun::socks5_udp_unwrap_for_flow(socks, empty_v4, &out));
	CHECK(out.empty());
	CHECK(!nstun::socks5_udp_unwrap_for_flow(
	    socks, make_s5_v4(0, 0, nstun::SOCKS5_ATYP_IPV4, "1.1.1.1", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(
	    socks, make_s5_v4(0, 0, nstun::SOCKS5_ATYP_IPV4, "8.8.8.8", 5353, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(
	    socks, make_s5_v4(1, 0, nstun::SOCKS5_ATYP_IPV4, "8.8.8.8", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(
	    socks, make_s5_v4(0, 1, nstun::SOCKS5_ATYP_IPV4, "8.8.8.8", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks,
	    std::span<const uint8_t>(valid_v4.data(), sizeof(nstun::socks5_udp_hdr) - 1), &out));
	/* Reject DOMAIN header on numeric IPv4 flow */
	const uint8_t domain_pkt[] = {
	    0, 0, 0, nstun::SOCKS5_ATYP_DOMAIN, 3, 'a', '.', 'b', 0, 53, 'x'};
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks, domain_pkt, &out));

	/* SOCKS5 UDP inner peer validation (IPv6) */
	FakeUdpFlow socks6;
	socks6.is_ipv6 = true;
	socks6.use_socks5 = true;
	socks6.bnd_ip = parse_ip4("198.51.100.9");
	socks6.bnd_port = htons(1080);
	CHECK(inet_pton(AF_INET6, "2001:4860:4860::8888", socks6.orig_dest_ip6) == 1);
	socks6.orig_dest_port = 53;

	auto make_s5_v6 = [](uint16_t rsv, uint8_t frag, uint8_t atyp, const char* ip,
			      uint16_t port, const char* body) {
		std::vector<uint8_t> pkt(sizeof(nstun::socks5_udp_hdr6) + strlen(body));
		nstun::socks5_udp_hdr6 hdr = {};
		hdr.rsv = rsv;
		hdr.frag = frag;
		hdr.atyp = atyp;
		CHECK(inet_pton(AF_INET6, ip, hdr.dst_ip6) == 1);
		hdr.dst_port = htons(port);
		memcpy(pkt.data(), &hdr, sizeof(hdr));
		memcpy(pkt.data() + sizeof(hdr), body, strlen(body));
		return pkt;
	};
	auto valid_v6 =
	    make_s5_v6(0, 0, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8888", 53, "v6ok");
	CHECK(nstun::socks5_udp_unwrap_for_flow(socks6, valid_v6, &out));
	CHECK(out.size() == 4 && memcmp(out.data(), "v6ok", 4) == 0);
	auto empty_v6 = make_s5_v6(0, 0, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8888", 53, "");
	CHECK(nstun::socks5_udp_unwrap_for_flow(socks6, empty_v6, &out));
	CHECK(out.empty());
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6,
	    make_s5_v6(0, 0, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8844", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6,
	    make_s5_v6(0, 0, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8888", 54, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6,
	    make_s5_v6(1, 0, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8888", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6,
	    make_s5_v6(0, 1, nstun::SOCKS5_ATYP_IPV6, "2001:4860:4860::8888", 53, "no"), &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6,
	    std::span<const uint8_t>(valid_v6.data(), sizeof(nstun::socks5_udp_hdr6) - 1), &out));
	/* Cross-family mismatch: IPv4 inner header on IPv6 flow and vice versa */
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6, valid_v4, &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks, valid_v6, &out));
	CHECK(!nstun::socks5_udp_unwrap_for_flow(socks6, domain_pkt, &out));

	/* SOCKS5 UDP ASSOCIATE relay address resolution and SSRF checks */
	uint32_t out_ip = 0;
	uint16_t out_port = 0;
	const uint32_t remote_proxy = parse_ip4("198.51.100.9");
	const uint32_t local_proxy = parse_ip4("127.0.0.1");

	/* RFC 1928 wildcard 0.0.0.0 resolves to the configured proxy IP */
	nstun::Socks5Reply wildcard = {nstun::SOCKS5_ATYP_IPV4, htonl(INADDR_ANY), htons(5000)};
	CHECK(nstun::resolve_socks5_udp_relay(remote_proxy, wildcard, &out_ip, &out_port));
	CHECK(out_ip == remote_proxy && out_port == htons(5000));

	/* Wildcard with unset proxy IP fails closed */
	CHECK(!nstun::resolve_socks5_udp_relay(htonl(INADDR_ANY), wildcard, &out_ip, &out_port));

	/* Port 0 and non-IPv4 relay types fail closed */
	nstun::Socks5Reply zero_port = {nstun::SOCKS5_ATYP_IPV4, remote_proxy, 0};
	CHECK(!nstun::resolve_socks5_udp_relay(remote_proxy, zero_port, &out_ip, &out_port));
	nstun::Socks5Reply v6_reply = {nstun::SOCKS5_ATYP_IPV6, remote_proxy, htons(5000)};
	CHECK(!nstun::resolve_socks5_udp_relay(remote_proxy, v6_reply, &out_ip, &out_port));
	nstun::Socks5Reply domain_reply = {nstun::SOCKS5_ATYP_DOMAIN, remote_proxy, htons(5000)};
	CHECK(!nstun::resolve_socks5_udp_relay(remote_proxy, domain_reply, &out_ip, &out_port));

	/* Remote proxy cannot redirect UDP relay to loopback, link-local, multicast, or broadcast */
	for (const char* forbidden : {"127.0.0.1", "169.254.169.254", "224.0.0.1", "255.255.255.255"}) {
		nstun::Socks5Reply bad = {
		    nstun::SOCKS5_ATYP_IPV4, parse_ip4(forbidden), htons(5000)};
		CHECK(!nstun::resolve_socks5_udp_relay(remote_proxy, bad, &out_ip, &out_port));
	}

	/* Remote proxy handing off to another public IP is allowed */
	nstun::Socks5Reply public_relay = {
	    nstun::SOCKS5_ATYP_IPV4, parse_ip4("203.0.113.50"), htons(5001)};
	CHECK(nstun::resolve_socks5_udp_relay(remote_proxy, public_relay, &out_ip, &out_port));
	CHECK(out_ip == parse_ip4("203.0.113.50") && out_port == htons(5001));

	/* Operator-configured loopback proxy returning its own loopback address is allowed */
	nstun::Socks5Reply self_loopback = {nstun::SOCKS5_ATYP_IPV4, local_proxy, htons(5002)};
	CHECK(nstun::resolve_socks5_udp_relay(local_proxy, self_loopback, &out_ip, &out_port));
	CHECK(out_ip == local_proxy && out_port == htons(5002));

	return 0;
}
