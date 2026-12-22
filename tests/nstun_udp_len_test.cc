#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <optional>
#include <span>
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

/*
 * Builds a UDP packet with a header declaring `declared_len` bytes and
 * `payload_bytes` bytes actually present after the header.  The two differ
 * when the buffer carries bytes the header does not claim.
 */
std::vector<uint8_t> udp_packet(uint16_t declared_len, size_t payload_bytes) {
	std::vector<uint8_t> buf(sizeof(nstun::udp_hdr) + payload_bytes);
	nstun::udp_hdr hdr = {};
	hdr.source = htons(1234);
	hdr.dest = htons(53);
	hdr.len = htons(declared_len);
	hdr.check = 0;
	memcpy(buf.data(), &hdr, sizeof(hdr));
	for (size_t i = 0; i < payload_bytes; i++) {
		buf[sizeof(nstun::udp_hdr) + i] = static_cast<uint8_t>(0x40 + i);
	}
	return buf;
}

/* A datagram whose length field matches the buffer is passed through whole. */
void test_exact_length_is_kept() {
	auto buf = udp_packet(sizeof(nstun::udp_hdr) + 4, 4);
	auto datagram = nstun::udp_datagram(buf);
	CHECK(datagram.has_value());
	CHECK(datagram->size() == sizeof(nstun::udp_hdr) + 4);
	CHECK(datagram->data() == buf.data());
}

/*
 * The guest declares a 4-byte payload but the buffer carries 12 bytes.  Only
 * the 4 declared bytes may be forwarded.
 */
void test_trailing_bytes_are_dropped() {
	auto buf = udp_packet(sizeof(nstun::udp_hdr) + 4, 12);
	auto datagram = nstun::udp_datagram(buf);
	CHECK(datagram.has_value());
	CHECK(datagram->size() == sizeof(nstun::udp_hdr) + 4);
	CHECK(datagram->data() == buf.data());
	CHECK((*datagram)[datagram->size() - 1] == 0x43);
}

/* The same holds for a full-size packet with trailing bytes appended. */
void test_trailing_bytes_are_dropped_on_large_packet() {
	auto buf = udp_packet(sizeof(nstun::udp_hdr) + 1400, 1408);
	auto datagram = nstun::udp_datagram(buf);
	CHECK(datagram.has_value());
	CHECK(datagram->size() == sizeof(nstun::udp_hdr) + 1400);
}

/* An empty payload is legal and keeps the header alone. */
void test_empty_payload_is_kept() {
	auto buf = udp_packet(sizeof(nstun::udp_hdr), 0);
	auto datagram = nstun::udp_datagram(buf);
	CHECK(datagram.has_value());
	CHECK(datagram->size() == sizeof(nstun::udp_hdr));
}

/* A buffer too short to hold a UDP header is rejected. */
void test_short_buffer_is_rejected() {
	std::vector<uint8_t> empty;
	CHECK(!nstun::udp_datagram(empty));

	auto buf = udp_packet(sizeof(nstun::udp_hdr), 0);
	CHECK(!nstun::udp_datagram(std::span<const uint8_t>(buf.data(), sizeof(nstun::udp_hdr) - 1)));
}

/* A length field below the header size is rejected rather than trusted. */
void test_length_below_header_is_rejected() {
	auto zero = udp_packet(0, 4);
	CHECK(!nstun::udp_datagram(zero));

	auto four = udp_packet(4, 4);
	CHECK(!nstun::udp_datagram(four));

	auto header_minus_one = udp_packet(sizeof(nstun::udp_hdr) - 1, 4);
	CHECK(!nstun::udp_datagram(header_minus_one));
}

/* A length field beyond the buffer is rejected, not clamped. */
void test_length_beyond_buffer_is_rejected() {
	auto one_more = udp_packet(sizeof(nstun::udp_hdr) + 5, 4);
	CHECK(!nstun::udp_datagram(one_more));

	auto far_more = udp_packet(sizeof(nstun::udp_hdr) + 16, 4);
	CHECK(!nstun::udp_datagram(far_more));
}

}  // namespace

int main() {
	test_exact_length_is_kept();
	test_trailing_bytes_are_dropped();
	test_trailing_bytes_are_dropped_on_large_packet();
	test_empty_payload_is_kept();
	test_short_buffer_is_rejected();
	test_length_below_header_is_rejected();
	test_length_beyond_buffer_is_rejected();
	return 0;
}
