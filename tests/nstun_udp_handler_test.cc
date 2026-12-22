#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <vector>

#include "nstun/udp.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

/* A UDP packet whose header declares `declared_len` bytes with `payload_bytes`
 * bytes actually present after the header.  The checksum field is left at 0,
 * which means "not computed" for IPv4 and skips validation. */
std::vector<uint8_t> udp_packet(uint16_t declared_len, size_t payload_bytes) {
	std::vector<uint8_t> buf(sizeof(nstun::udp_hdr) + payload_bytes);
	nstun::udp_hdr hdr = {};
	hdr.source = htons(1234);
	hdr.dest = htons(53);
	hdr.len = htons(declared_len);
	hdr.check = 0;
	memcpy(buf.data(), &hdr, sizeof(hdr));
	return buf;
}

nstun::ip4_hdr ip4_header() {
	nstun::ip4_hdr ip = {};
	ip.tot_len = htons(sizeof(nstun::ip4_hdr) + 20);
	ip.protocol = IPPROTO_UDP;
	CHECK(inet_pton(AF_INET, "10.0.0.1", &ip.saddr) == 1);
	CHECK(inet_pton(AF_INET, "10.0.0.2", &ip.daddr) == 1);
	return ip;
}

}  // namespace

/*
 * A guest packet whose length field is unusable is dropped before the flow
 * table is consulted.  handle_udp4() returns before it touches ctx on that
 * path, so passing nullptr is safe with the fix; without the fix the handler
 * runs on into the policy lookup with an unvalidated length and dereferences
 * ctx.
 */
int main() {
	nstun::ip4_hdr ip = ip4_header();

	/* Length claims more bytes than the buffer holds. */
	auto oversized = udp_packet(sizeof(nstun::udp_hdr) + 16, 4);
	nstun::handle_udp4(nullptr, &ip, oversized);

	/* Length is smaller than the UDP header itself. */
	auto undersized = udp_packet(sizeof(nstun::udp_hdr) - 4, 4);
	nstun::handle_udp4(nullptr, &ip, undersized);

	return 0;
}
