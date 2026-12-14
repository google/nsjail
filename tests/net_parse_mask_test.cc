/*
 * Regression tests for netmask parsing hardening in net.cc (parseIp / parseIp6).
 *
 * Standalone harness (mirrors net::parseMask policy) so it can run without
 * linking full nsjail.
 *
 *   g++ -std=c++20 -O1 -o net_parse_mask_test tests/net_parse_mask_test.cc
 *   ./net_parse_mask_test
 */

#include <charconv>
#include <cstdio>
#include <string>
#include <system_error>

namespace {

bool parseMask(const std::string& mask_str, int* mask, int max_mask) {
	if (mask_str.empty() || mask_str.find_first_not_of("0123456789") != std::string::npos) {
		return false;
	}
	const char* begin = mask_str.c_str();
	const char* end = begin + mask_str.size();
	long val;
	if (std::from_chars(begin, end, val).ec != std::errc()) {
		return false;
	}
	if (val < 0 || val > max_mask) {
		return false;
	}
	*mask = val;
	return true;
}

}  // namespace

int main() {
	struct {
		const char* str;
		int max_mask;
		bool ok;
		int mask;
	} cases[] = {
	    {"24", 32, true, 24},
	    {"0", 32, true, 0},
	    {"32", 32, true, 32},
	    {"33", 32, false, -1},
	    {"128", 128, true, 128},
	    {"129", 128, false, -1},
	    {"-1", 32, false, -1},
	    {"", 32, false, -1},
	    {" 8", 32, false, -1},
	    {"8 ", 32, false, -1},
	    {"+8", 32, false, -1},
	    {"0x10", 32, false, -1},
	    {"8/8", 32, false, -1},
	    {"2147483648", 32, false, -1},                              // > INT_MAX
	    {"99999999999999999999999", 32, false, -1},                 // out of range
	    {"2147483647", 128, false, -1},                             // valid int, > max
	};

	int failures = 0;
	for (const auto& c : cases) {
		int mask = -1;
		bool ok = parseMask(c.str, &mask, c.max_mask);
		if (ok != c.ok || (ok && mask != c.mask)) {
			fprintf(stderr, "FAIL: parseMask(\"%s\", max=%d): got ok=%d mask=%d, want ok=%d mask=%d\n",
			    c.str, c.max_mask, ok, mask, c.ok, c.mask);
			++failures;
		}
	}
	if (failures == 0) {
		printf("net_parse_mask_test: all %zu cases passed\n", sizeof(cases) / sizeof(cases[0]));
		return 0;
	}
	fprintf(stderr, "net_parse_mask_test: %d failures\n", failures);
	return 1;
}
