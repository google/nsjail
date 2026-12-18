#include <cstdio>
#include <string>

#include "net_traffic_rule.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			return 1;                                                                  \
		}                                                                                  \
	} while (0)

static nsjail::NsJailConfig_TrafficRule makeRule() {
	nsjail::NsJailConfig_TrafficRule rule;
	rule.set_action(nsjail::NsJailConfig_TrafficRule::DROP);
	return rule;
}

int main() {
	std::string err;

	/* Empty selectors are valid. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		CHECK(net::validateTrafficRule(rule, &err));
		CHECK(err.empty());
	}

	/* Valid single ports and ranges. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_sport(1);
		rule.set_sport_end(65535);
		rule.set_dport(443);
		CHECK(net::validateTrafficRule(rule, &err));
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dport(80);
		rule.set_dport_end(85);
		CHECK(net::validateTrafficRule(rule, &err));
	}

	/* Port 0 is libnl's "no selector" sentinel and must not silently widen a rule. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dport(0);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_sport(0);
		rule.set_sport_end(0);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}

	/* Out-of-range ports must not truncate to 16 bits. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dport(65536);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_sport(1);
		rule.set_sport_end(65536);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}

	/* End without start and reversed ranges are rejected rather than ignored by libnl. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dport_end(443);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_sport(5000);
		rule.set_sport_end(4000);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dport(5000);
		rule.set_dport_end(4000);
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}

	/* Interface names use libnl's IFNAMSIZ-1 limit and must not contain NUL. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_iif("abcdefghijklmno"); /* 15 chars */
		rule.set_oif("eth0");
		CHECK(net::validateTrafficRule(rule, &err));
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_iif("abcdefghijklmnop"); /* 16 chars */
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_oif("abcdefghijklmnop");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_iif(std::string("eth0\0x", 6));
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}

	/* Prefix lengths are validated before libnl narrows them to uint8_t. */
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_src_ip("10.0.0.0/8");
		rule.set_dst_ip("192.168.0.0/16");
		CHECK(net::validateTrafficRule(rule, &err));
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_src_ip("10.0.0.0/33");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dst_ip("10.0.0.0/256");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_dst_ip("10.0.0.0/8x");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_src_ip("10.0.0.0/");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_ip_family(nsjail::NsJailConfig_TrafficRule::IPV6);
		rule.set_src_ip("2001:db8::/128");
		rule.set_dst_ip("2001:db8::/0");
		CHECK(net::validateTrafficRule(rule, &err));
	}
	{
		nsjail::NsJailConfig_TrafficRule rule = makeRule();
		rule.set_ip_family(nsjail::NsJailConfig_TrafficRule::IPV6);
		rule.set_src_ip("2001:db8::/129");
		CHECK(!net::validateTrafficRule(rule, &err));
		CHECK(!err.empty());
	}

	/* The collection validator reports the first offending rule index. */
	{
		nsjail::NsJailConfig config;
		*config.add_traffic_rule() = makeRule();
		nsjail::NsJailConfig_TrafficRule bad = makeRule();
		bad.set_dport(65536);
		*config.add_traffic_rule() = bad;
		CHECK(!net::validateTrafficRules(config, &err));
		CHECK(err.find("traffic_rule[1]") != std::string::npos);
	}

	printf("net_traffic_rule_test: PASS\n");
	return 0;
}
