#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <algorithm>
#include <array>
#include <limits>

#include "config.pb.h"
#include "nstun/icmp.h"
#include "nstun/policy.h"
#include "nstun/tcp.h"
#include "nstun/udp.h"

namespace nstun {
void UdpFlow::handle_host_event(Context*, int, uint32_t) {}
bool UdpFlow::is_stale(time_t) const { return false; }
void UdpFlow::destroy(Context*) {}

void IcmpFlow::handle_host_event(Context*, int, uint32_t) {}
bool IcmpFlow::is_stale(time_t) const { return false; }
void IcmpFlow::destroy(Context*) {}

void TcpFlow::handle_host_event(Context*, int, uint32_t) {}
void TcpFlow::periodic_check(Context*, time_t) {}
bool TcpFlow::is_stale(time_t) const { return false; }
void TcpFlow::destroy(Context*) {}

Context::~Context() = default;
}  // namespace nstun

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static uint32_t parse_ip4(const char* str) {
	uint32_t addr;
	CHECK(inet_pton(AF_INET, str, &addr) == 1);
	return addr;
}

static void test_ip4_cidr() {
	uint32_t ip = 0;
	uint32_t mask = 0;
	CHECK(nstun::parse_ip4_cidr("192.0.2.128/25", &ip, &mask));
	CHECK(ip == parse_ip4("192.0.2.128"));
	CHECK(mask == parse_ip4("255.255.255.128"));

	const uint32_t sentinel_ip = 0x11223344;
	const uint32_t sentinel_mask = 0x55667788;
	for (const char* invalid :
	    {"192.0.2.1/", "192.0.2.1/-1", "192.0.2.1/33", "192.0.2.1/24junk", "192.0.2.999/24"}) {
		ip = sentinel_ip;
		mask = sentinel_mask;
		CHECK(!nstun::parse_ip4_cidr(invalid, &ip, &mask));
		CHECK(ip == sentinel_ip);
		CHECK(mask == sentinel_mask);
	}
}

static void test_ip6_cidr() {
	std::array<uint8_t, 16> ip = {};
	std::array<uint8_t, 16> mask = {};
	CHECK(nstun::parse_ip6_cidr("2001:db8::/64", ip.data(), mask.data()));

	std::array<uint8_t, 16> expected_ip = {};
	CHECK(inet_pton(AF_INET6, "2001:db8::", expected_ip.data()) == 1);
	CHECK(ip == expected_ip);
	for (size_t i = 0; i < mask.size(); i++) {
		CHECK(mask[i] == (i < 8 ? 0xFF : 0));
	}

	for (const char* invalid : {"2001:db8::/", "2001:db8::/-1", "2001:db8::/129",
		 "2001:db8::/64junk", "2001:db8::xyz/64"}) {
		ip.fill(0x11);
		mask.fill(0x22);
		CHECK(!nstun::parse_ip6_cidr(invalid, ip.data(), mask.data()));
		CHECK(std::all_of(ip.begin(), ip.end(), [](uint8_t v) { return v == 0x11; }));
		CHECK(std::all_of(mask.begin(), mask.end(), [](uint8_t v) { return v == 0x22; }));
	}
}

static nstun::RuleParseStatus parse_common(
    const nsjail::NsJailConfig_UserNet_NstunRule& rule, nstun_rule_t* parsed) {
	*parsed = {};
	return nstun::fill_rule_common(rule, parsed);
}

static void test_ipv6_redirect_presence() {
	nstun::Context ctx{};
	nstun_rule_t rule = {};
	rule.direction = NSTUN_DIR_GUEST_TO_HOST;
	rule.action = NSTUN_ACTION_REDIRECT;
	rule.proto = NSTUN_PROTO_TCP;
	rule.is_ipv6 = true;
	rule.redirect_port = 8443;
	ctx.rules.push_back(rule);

	std::array<uint8_t, 16> src = {};
	std::array<uint8_t, 16> dst = {};
	auto result = nstun::evaluate_rules6(
	    &ctx, NSTUN_DIR_GUEST_TO_HOST, NSTUN_PROTO_TCP, src.data(), dst.data(), 12345, 443);
	CHECK(result.action == NSTUN_ACTION_REDIRECT);
	CHECK(!result.has_redirect_ip6);
	CHECK(result.redirect_port == 8443);

	std::array<uint8_t, 16> redirect = {};
	CHECK(inet_pton(AF_INET6, "2001:db8::1", redirect.data()) == 1);
	std::copy(redirect.begin(), redirect.end(), ctx.rules[0].redirect_ip6);
	result = nstun::evaluate_rules6(
	    &ctx, NSTUN_DIR_GUEST_TO_HOST, NSTUN_PROTO_TCP, src.data(), dst.data(), 12345, 443);
	CHECK(result.has_redirect_ip6);
	CHECK(std::equal(redirect.begin(), redirect.end(), result.redirect_ip6));
}

static void test_port_validation() {
	nsjail::NsJailConfig_UserNet_NstunRule rule;
	nstun_rule_t parsed = {};

	rule.set_dport(53);
	rule.set_dport_end(55);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::OK);
	CHECK(parsed.dport_start == 53);
	CHECK(parsed.dport_end == 55);

	rule.Clear();
	rule.set_dport(std::numeric_limits<uint16_t>::max() + 1U);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::ABORT);

	rule.Clear();
	rule.set_dport_end(80);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::ABORT);

	rule.Clear();
	rule.set_dport(100);
	rule.set_dport_end(99);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::ABORT);

	rule.Clear();
	rule.set_sport(0);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::ABORT);

	rule.Clear();
	rule.set_redirect_port(std::numeric_limits<uint16_t>::max() + 1U);
	CHECK(parse_common(rule, &parsed) == nstun::RuleParseStatus::ABORT);
}

static void test_rule_matches4() {
	nstun_rule_t redirect = {};
	redirect.direction = NSTUN_DIR_HOST_TO_GUEST;
	redirect.action = NSTUN_ACTION_REDIRECT;
	redirect.proto = NSTUN_PROTO_TCP;
	CHECK(nstun::parse_ip4_cidr("192.0.2.0/24", &redirect.src_ip4, &redirect.src_mask4));
	CHECK(nstun::parse_ip4_cidr("127.0.0.1", &redirect.dst_ip4, &redirect.dst_mask4));
	redirect.sport_start = 40000;
	redirect.sport_end = 40010;
	redirect.dport_start = 8080;
	redirect.dport_end = 8080;

	CHECK(nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.42"), parse_ip4("127.0.0.1"), 40000, 8080));
	CHECK(nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.254"), parse_ip4("127.0.0.1"), 40010, 8080));
	CHECK(!nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("198.51.100.1"), parse_ip4("127.0.0.1"), 40000, 8080));
	CHECK(!nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.42"), parse_ip4("127.0.0.2"), 40000, 8080));
	CHECK(!nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    parse_ip4("192.0.2.42"), parse_ip4("127.0.0.1"), 40000, 8080));
	CHECK(!nstun::rule_matches4(redirect, NSTUN_DIR_GUEST_TO_HOST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.42"), parse_ip4("127.0.0.1"), 40000, 8080));
	CHECK(!nstun::rule_matches4(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.42"), parse_ip4("127.0.0.1"), 39999, 8080));

	nstun_rule_t exact_zero = {};
	exact_zero.direction = NSTUN_DIR_HOST_TO_GUEST;
	exact_zero.proto = NSTUN_PROTO_TCP;
	CHECK(nstun::parse_ip4_cidr("0.0.0.0/32", &exact_zero.dst_ip4, &exact_zero.dst_mask4));
	CHECK(nstun::rule_matches4(exact_zero, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.1"), parse_ip4("0.0.0.0"), 1, 1));
	CHECK(!nstun::rule_matches4(exact_zero, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    parse_ip4("192.0.2.1"), parse_ip4("127.0.0.1"), 1, 1));
}

static void test_rule_matches6() {
	nstun_rule_t redirect = {};
	redirect.direction = NSTUN_DIR_HOST_TO_GUEST;
	redirect.action = NSTUN_ACTION_REDIRECT;
	redirect.proto = NSTUN_PROTO_UDP;
	redirect.is_ipv6 = true;
	CHECK(nstun::parse_ip6_cidr("2001:db8::/32", redirect.src_ip6, redirect.src_mask6));
	CHECK(nstun::parse_ip6_cidr("::1", redirect.dst_ip6, redirect.dst_mask6));
	redirect.dport_start = 5353;
	redirect.dport_end = 5353;

	std::array<uint8_t, 16> matching_src = {};
	std::array<uint8_t, 16> other_src = {};
	std::array<uint8_t, 16> loopback = {};
	std::array<uint8_t, 16> other_dst = {};
	CHECK(inet_pton(AF_INET6, "2001:db8::42", matching_src.data()) == 1);
	CHECK(inet_pton(AF_INET6, "2001:db9::42", other_src.data()) == 1);
	CHECK(inet_pton(AF_INET6, "::1", loopback.data()) == 1);
	CHECK(inet_pton(AF_INET6, "::2", other_dst.data()) == 1);

	CHECK(nstun::rule_matches6(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    matching_src.data(), loopback.data(), 40000, 5353));
	CHECK(!nstun::rule_matches6(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    other_src.data(), loopback.data(), 40000, 5353));
	CHECK(!nstun::rule_matches6(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    matching_src.data(), other_dst.data(), 40000, 5353));
	CHECK(!nstun::rule_matches6(redirect, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
	    matching_src.data(), loopback.data(), 40000, 5353));

	nstun_rule_t exact_zero = {};
	exact_zero.direction = NSTUN_DIR_HOST_TO_GUEST;
	exact_zero.proto = NSTUN_PROTO_UDP;
	exact_zero.is_ipv6 = true;
	CHECK(nstun::parse_ip6_cidr("::/128", exact_zero.dst_ip6, exact_zero.dst_mask6));
	std::array<uint8_t, 16> zero = {};
	CHECK(nstun::rule_matches6(exact_zero, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    matching_src.data(), zero.data(), 1, 1));
	CHECK(!nstun::rule_matches6(exact_zero, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_UDP,
	    matching_src.data(), loopback.data(), 1, 1));
}

/* Build the rule message the way nstun_init_parent() consumes it: an entry of
 * user_net().rule4() or user_net().rule6() inside the config. */
static nsjail::NsJailConfig_UserNet_NstunRule* add_rule(nsjail::NsJailConfig* cfg, bool ipv6) {
	return ipv6 ? cfg->mutable_user_net()->add_rule6() : cfg->mutable_user_net()->add_rule4();
}

static nstun::RuleParseStatus parse_rule(
    const nsjail::NsJailConfig& cfg, bool ipv6, nstun_rule_t* parsed) {
	*parsed = {};
	if (ipv6) return nstun::fill_rule_common(cfg.user_net().rule6(0), parsed);
	return nstun::fill_rule_common(cfg.user_net().rule4(0), parsed);
}

static void test_proxy_target_validation() {
	using Rule = nsjail::NsJailConfig_UserNet_NstunRule;

	for (const bool ipv6 : {false, true}) {
		for (const Rule::Action action : {Rule::ENCAP_SOCKS5, Rule::ENCAP_CONNECT}) {
			nsjail::NsJailConfig cfg;
			auto* msg = add_rule(&cfg, ipv6);
			msg->set_action(action);
			msg->set_proto(Rule::TCP);
			nstun_rule_t parsed = {};

			/* The parent uses the proxy only when both redirect_ip4 and
			 * redirect_port are non-zero, so anything less is rejected */
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::ABORT);

			msg->set_redirect_ip("192.0.2.1");
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::ABORT);

			msg->clear_redirect_ip();
			msg->set_redirect_port(1080);
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::ABORT);

			msg->set_redirect_port(0);
			msg->set_redirect_ip("192.0.2.1");
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::ABORT);

			msg->set_redirect_port(1080);
			msg->set_redirect_ip("0.0.0.0");
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::ABORT);

			msg->set_redirect_ip("192.0.2.1");
			CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::OK);
			CHECK(parsed.action == NSTUN_ACTION_ENCAP_SOCKS5 ||
			      parsed.action == NSTUN_ACTION_ENCAP_CONNECT);
			CHECK(parsed.proto == NSTUN_PROTO_TCP);
			CHECK(parsed.direction == NSTUN_DIR_GUEST_TO_HOST);
		}

		/* REDIRECT keeps its meaning: a missing or zero field keeps the original
		 * destination */
		nsjail::NsJailConfig cfg;
		auto* msg = add_rule(&cfg, ipv6);
		msg->set_action(Rule::REDIRECT);
		msg->set_proto(Rule::TCP);
		nstun_rule_t parsed = {};

		CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::OK);
		CHECK(parsed.action == NSTUN_ACTION_REDIRECT);

		msg->set_redirect_port(8443);
		CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::OK);

		msg->set_redirect_ip(ipv6 ? "2001:db8::1" : "192.0.2.1");
		CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::OK);

		msg->set_redirect_port(0);
		msg->set_redirect_ip(ipv6 ? "::" : "0.0.0.0");
		CHECK(parse_rule(cfg, ipv6, &parsed) == nstun::RuleParseStatus::OK);
	}
}

int main() {
	test_ip4_cidr();
	test_ip6_cidr();
	test_ipv6_redirect_presence();
	test_port_validation();
	test_proxy_target_validation();
	test_rule_matches4();
	test_rule_matches6();
	return 0;
}
