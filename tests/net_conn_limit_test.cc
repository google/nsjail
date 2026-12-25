#include <arpa/inet.h>
#include <getopt.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>

#include <memory>
#include <string>
#include <vector>

#include "cmdline.h"
#include "net.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

static bool same(const char* a, const char* b, unsigned prefix) {
	struct in6_addr a6, b6;
	CHECK(inet_pton(AF_INET6, a, &a6) == 1);
	CHECK(inet_pton(AF_INET6, b, &b6) == 1);
	CHECK(net::isSameClient(a6, b6, prefix) == net::isSameClient(b6, a6, prefix));
	return net::isSameClient(a6, b6, prefix);
}

static std::unique_ptr<nsj_t> parseWithPrefix(const char* prefix) {
	std::vector<std::string> args = {"nsjail", "-Mo", "--disable_proc"};
	if (prefix) {
		args.insert(args.end(), {"--max_conns_per_ip_ipv6_prefix", prefix});
	}
	args.insert(args.end(), {"--", "/bin/true"});
	std::vector<char*> argv;
	for (auto& a : args) {
		argv.push_back(a.data());
	}
	argv.push_back(nullptr);
	optind = 0;
	return cmdline::parseArgs(static_cast<int>(args.size()), argv.data());
}

int main() {
	/* Addresses from one /64 are one client, a neighbouring /64 is another one */
	CHECK(same("2001:db8:1:1::1", "2001:db8:1:1:ffff:ffff:ffff:ffff", 64));
	CHECK(!same("2001:db8:1:1::1", "2001:db8:1:2::1", 64));

	/* Prefixes which don't end on a byte boundary */
	CHECK(same("2001:db8:1:10::1", "2001:db8:1:1f::1", 60));
	CHECK(!same("2001:db8:1:10::1", "2001:db8:1:20::1", 60));
	CHECK(same("2001:db8::2", "2001:db8::3", 127));
	CHECK(!same("2001:db8::1", "2001:db8::2", 127));

	/* 128 compares whole addresses */
	CHECK(same("2001:db8::1", "2001:db8::1", 128));
	CHECK(!same("2001:db8::1", "2001:db8::2", 128));

	/* IPv4 clients are never grouped, neither with each other nor with ::1 */
	CHECK(same("::ffff:192.0.2.1", "::ffff:192.0.2.1", 64));
	CHECK(!same("::ffff:192.0.2.1", "::ffff:192.0.2.2", 64));
	CHECK(!same("::ffff:192.0.2.1", "::1", 64));

	/* Distinct link-local neighbours stay distinct */
	CHECK(same("fe80::1", "fe80::1", 64));
	CHECK(!same("fe80::1", "fe80::2", 64));

	auto nsj = parseWithPrefix(nullptr);
	CHECK(nsj && nsj->njc.max_conns_per_ip_ipv6_prefix() == 64);
	nsj = parseWithPrefix("128");
	CHECK(nsj && nsj->njc.max_conns_per_ip_ipv6_prefix() == 128);
	CHECK(!parseWithPrefix("0"));
	CHECK(!parseWithPrefix("129"));

	puts("net_conn_limit_test: OK");
	return 0;
}
