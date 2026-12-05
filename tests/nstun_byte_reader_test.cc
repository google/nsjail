#include <arpa/inet.h>
#include <assert.h>
#include <limits.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <stdint.h>
#include <string.h>

#include <array>
#include <span>
#include <vector>

#include "logs.h"
#include "nstun/byte_reader.h"
#include "nstun/core.h"
#include "nstun/encap.h"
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

Context::~Context() {}

static int eval4_calls = 0;
static int eval6_calls = 0;
static nstun_proto_t last_eval_proto = NSTUN_PROTO_ANY;

RuleResult evaluate_rules4(Context*, nstun_direction_t, nstun_proto_t proto, uint32_t, uint32_t,
    uint16_t, uint16_t) {
	++eval4_calls;
	last_eval_proto = proto;
	RuleResult r = {};
	r.action = NSTUN_ACTION_DROP;
	return r;
}

RuleResult evaluate_rules6(Context*, nstun_direction_t, nstun_proto_t proto, const uint8_t*,
    const uint8_t*, uint16_t, uint16_t) {
	++eval6_calls;
	last_eval_proto = proto;
	RuleResult r = {};
	r.action = NSTUN_ACTION_DROP;
	return r;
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

static uint32_t parse_ip4(const char* str) {
	uint32_t addr = 0;
	assert(inet_pton(AF_INET, str, &addr) == 1);
	return addr;
}

static void parse_ip6(const char* str, uint8_t out[16]) {
	assert(inet_pton(AF_INET6, str, out) == 1);
}

static void test_byte_reader_primitives() {
	/* Empty reader */
	nstun::ByteReader empty(std::span<const uint8_t>{});
	assert(empty.empty());
	assert(empty.remaining() == 0);
	uint8_t b = 0xAA;
	uint16_t u16 = 0xBBBB;
	uint32_t u32 = 0xCCCCCCCC;
	std::span<const uint8_t> sp;
	assert(!empty.peek_u8(&b) && b == 0xAA);
	assert(!empty.read_u8(&b) && b == 0xAA);
	assert(!empty.read_be16(&u16) && u16 == 0xBBBB);
	assert(!empty.read_be32(&u32) && u32 == 0xCCCCCCCC);
	assert(!empty.peek_bytes(1, &sp));
	assert(!empty.read_bytes(1, &sp));
	assert(!empty.skip(1));
	assert(!empty.skip(SIZE_MAX));
	assert(empty.skip(0));
	assert(empty.truncate(0));
	assert(!empty.truncate(1));

	/* Sequential & unaligned reads */
	alignas(8) const std::array<uint8_t, 9> raw = {
	    0x00, /* offset padding so subsequent reads are unaligned */
	    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
	};
	nstun::ByteReader r(std::span<const uint8_t>(raw).subspan(1));
	assert(r.remaining() == 8);

	/* Null output pointers must fail without advancing cursor */
	assert(!r.peek_u8(nullptr));
	assert(!r.read_u8(nullptr));
	assert(!r.read_be16(nullptr));
	assert(!r.read_be32(nullptr));
	assert(!r.peek_bytes(1, nullptr));
	assert(!r.read_bytes(1, nullptr));
	assert(!r.peek_struct<uint32_t>(nullptr));
	assert(!r.read_struct<uint32_t>(nullptr));
	assert(r.remaining() == 8);

	/* Peek does not advance */
	assert(r.peek_u8(&b) && b == 0x12);
	assert(r.remaining() == 8);

	/* Read u8 + be16 + be32 */
	assert(r.read_u8(&b) && b == 0x12);
	assert(r.read_be16(&u16) && u16 == 0x3456);
	assert(r.read_be32(&u32) && u32 == 0x789ABCDE);
	assert(r.remaining() == 1);

	/* Oversized reads/skips/truncates fail without mutating state */
	assert(!r.read_be16(&u16));
	assert(!r.skip(2));
	assert(!r.skip(SIZE_MAX));
	assert(!r.truncate(2));
	assert(r.remaining() == 1);

	/* Consume final byte */
	assert(r.read_u8(&b) && b == 0xF0);
	assert(r.empty());

	/* Truncate + read_bytes */
	nstun::ByteReader r2(raw);
	assert(r2.truncate(4));
	assert(r2.remaining() == 4);
	assert(r2.read_bytes(2, &sp) && sp.size() == 2 && sp[0] == 0x00 && sp[1] == 0x12);
	assert(r2.remaining() == 2);
}

static std::vector<uint8_t> build_ip4_udp(uint32_t saddr, uint32_t daddr, uint16_t udp_len_field,
    size_t l4_actual_len, bool valid_udp_csum = true, uint8_t ihl_words = 5) {
	size_t ihl = static_cast<size_t>(ihl_words) * 4;
	std::vector<uint8_t> pkt(ihl + l4_actual_len, 0);
	auto* ip = reinterpret_cast<nstun::ip4_hdr*>(pkt.data());
	nstun::ip4_set_ihl_version(ip, 4, ihl_words);
	ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
	ip->ttl = 64;
	ip->protocol = IPPROTO_UDP;
	ip->saddr = saddr;
	ip->daddr = daddr;
	ip->check = nstun::compute_checksum(pkt.data(), ihl);

	if (l4_actual_len >= sizeof(nstun::udp_hdr)) {
		auto* udp = reinterpret_cast<nstun::udp_hdr*>(pkt.data() + ihl);
		udp->source = htons(12345);
		udp->dest = htons(53);
		udp->len = htons(udp_len_field);
		for (size_t i = sizeof(nstun::udp_hdr); i < l4_actual_len; ++i) {
			pkt[ihl + i] = static_cast<uint8_t>(0xA0 + (i & 0x0F));
		}
		if (valid_udp_csum && udp_len_field >= sizeof(nstun::udp_hdr) &&
		    udp_len_field <= l4_actual_len) {
			nstun::pseudo_hdr4 phdr = {
			    .saddr = saddr,
			    .daddr = daddr,
			    .zero = 0,
			    .protocol = IPPROTO_UDP,
			    .len = htons(udp_len_field),
			};
			uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
			sum = nstun::compute_checksum_part(pkt.data() + ihl, udp_len_field, sum);
			udp->check = nstun::finalize_checksum(sum);
			if (udp->check == 0) udp->check = 0xFFFF;
		} else {
			udp->check = 0; /* IPv4 optional UDP checksum */
		}
	}
	return pkt;
}

static std::vector<uint8_t> build_ip6_udp(const uint8_t saddr[16], const uint8_t daddr[16],
    uint16_t udp_len_field, size_t l4_actual_len, const std::vector<uint8_t>& ext_hdrs = {},
    uint8_t first_next_hdr = IPPROTO_UDP) {
	std::vector<uint8_t> pkt(sizeof(nstun::ip6_hdr) + ext_hdrs.size() + l4_actual_len, 0);
	auto* ip6 = reinterpret_cast<nstun::ip6_hdr*>(pkt.data());
	ip6->vtf = htonl(6u << 28);
	ip6->payload_len = htons(static_cast<uint16_t>(ext_hdrs.size() + l4_actual_len));
	ip6->next_header = first_next_hdr;
	ip6->hop_limit = 64;
	memcpy(ip6->saddr, saddr, 16);
	memcpy(ip6->daddr, daddr, 16);

	if (!ext_hdrs.empty()) {
		memcpy(pkt.data() + sizeof(nstun::ip6_hdr), ext_hdrs.data(), ext_hdrs.size());
	}

	size_t l4_off = sizeof(nstun::ip6_hdr) + ext_hdrs.size();
	if (l4_actual_len >= sizeof(nstun::udp_hdr)) {
		auto* udp = reinterpret_cast<nstun::udp_hdr*>(pkt.data() + l4_off);
		udp->source = htons(12345);
		udp->dest = htons(53);
		udp->len = htons(udp_len_field);
		for (size_t i = sizeof(nstun::udp_hdr); i < l4_actual_len; ++i) {
			pkt[l4_off + i] = static_cast<uint8_t>(0xB0 + (i & 0x0F));
		}
		size_t csum_len =
		    (udp_len_field >= sizeof(nstun::udp_hdr) && udp_len_field <= l4_actual_len)
			? udp_len_field
			: l4_actual_len;
		nstun::pseudo_hdr6 phdr = {};
		memcpy(phdr.saddr, saddr, 16);
		memcpy(phdr.daddr, daddr, 16);
		phdr.len = htonl(static_cast<uint32_t>(csum_len));
		phdr.next_header = IPPROTO_UDP;
		uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
		sum = nstun::compute_checksum_part(pkt.data() + l4_off, csum_len, sum);
		udp->check = nstun::finalize_checksum(sum);
		if (udp->check == 0) udp->check = 0xFFFF;
	}
	return pkt;
}

static void test_ip4_and_udp4_bounds() {
	nstun::Context ctx{};
	ctx.guest_ip4 = parse_ip4("10.255.255.2");
	ctx.host_ip4 = parse_ip4("10.255.255.1");
	ctx.ip4_configured = true;
	uint32_t dst = parse_ip4("203.0.113.10");

	/* Null / empty / unknown IP version frames */
	nstun::eval4_calls = 0;
	nstun::handle_tun_frame(&ctx, nullptr, 0);
	nstun::handle_tun_frame(&ctx, nullptr, 10);
	const uint8_t bad_ver[] = {0x50, 0x00};
	nstun::handle_tun_frame(&ctx, bad_ver, sizeof(bad_ver));
	assert(nstun::eval4_calls == 0);

	/* Every truncated IPv4 header size 1..19 */
	std::vector<uint8_t> valid = build_ip4_udp(ctx.guest_ip4, dst, 12, 12);
	for (size_t n = 1; n < sizeof(nstun::ip4_hdr); ++n) {
		nstun::handle_tun_frame(&ctx, valid.data(), n);
	}
	assert(nstun::eval4_calls == 0);

	/* IPv4 IHL < 5 (16 bytes) and IHL > packet size */
	{
		auto bad_ihl = valid;
		nstun::ip4_set_ihl_version(
		    reinterpret_cast<nstun::ip4_hdr*>(bad_ihl.data()), 4, 4);
		nstun::handle_tun_frame(&ctx, bad_ihl.data(), bad_ihl.size());
		nstun::ip4_set_ihl_version(
		    reinterpret_cast<nstun::ip4_hdr*>(bad_ihl.data()), 4, 15);
		nstun::handle_tun_frame(&ctx, bad_ihl.data(), bad_ihl.size());
		assert(nstun::eval4_calls == 0);
	}

	/* IPv4 tot_len < ihl and tot_len > buffer size */
	{
		auto bad_tot = valid;
		auto* ip = reinterpret_cast<nstun::ip4_hdr*>(bad_tot.data());
		ip->tot_len = htons(10);
		ip->check = 0;
		ip->check = nstun::compute_checksum(ip, sizeof(*ip));
		nstun::handle_tun_frame(&ctx, bad_tot.data(), bad_tot.size());

		ip->tot_len = htons(static_cast<uint16_t>(bad_tot.size() + 1));
		ip->check = 0;
		ip->check = nstun::compute_checksum(ip, sizeof(*ip));
		nstun::handle_tun_frame(&ctx, bad_tot.data(), bad_tot.size());
		assert(nstun::eval4_calls == 0);
	}

	/* UDP length validation: udp->len < 8 (0 and 7) must be rejected */
	{
		auto udp_len_zero = build_ip4_udp(ctx.guest_ip4, dst, 0, 12, false);
		auto udp_len_seven = build_ip4_udp(ctx.guest_ip4, dst, 7, 12, false);
		nstun::handle_tun_frame(&ctx, udp_len_zero.data(), udp_len_zero.size());
		nstun::handle_tun_frame(&ctx, udp_len_seven.data(), udp_len_seven.size());
		assert(nstun::eval4_calls == 0);
	}

	/* UDP length validation: udp->len > available L4 bytes must be rejected */
	{
		auto udp_over = build_ip4_udp(ctx.guest_ip4, dst, 20, 12, false);
		nstun::handle_tun_frame(&ctx, udp_over.data(), udp_over.size());
		assert(nstun::eval4_calls == 0);
	}

	/* Truncated UDP header (< 8 bytes of L4 payload) must be rejected */
	{
		auto udp_short = build_ip4_udp(ctx.guest_ip4, dst, 8, 7, false);
		nstun::handle_tun_frame(&ctx, udp_short.data(), udp_short.size());
		assert(nstun::eval4_calls == 0);
	}

	/* Valid UDP with trailing IP padding (udp->len == 12 inside 20-byte L4 payload):
	 * checksum computed over exact udp_len (12) must succeed */
	{
		auto padded = build_ip4_udp(ctx.guest_ip4, dst, 12, 20, true, 6 /* IHL=24 */);
		nstun::handle_tun_frame(&ctx, padded.data(), padded.size());
		assert(nstun::eval4_calls == 1);
		assert(nstun::last_eval_proto == NSTUN_PROTO_UDP);

		/* Corrupting bytes strictly inside the 12-byte UDP datagram must fail checksum;
		 * mutating trailing IP padding past udp->len (bytes 12..19) must not affect it */
		auto padded_mutated_tail = padded;
		padded_mutated_tail.back() ^= 0xFF;
		nstun::eval4_calls = 0;
		nstun::handle_tun_frame(&ctx, padded_mutated_tail.data(), padded_mutated_tail.size());
		assert(nstun::eval4_calls == 1);

		auto padded_corrupt_body = padded;
		padded_corrupt_body[24 + 10] ^= 0xFF;
		nstun::eval4_calls = 0;
		nstun::handle_tun_frame(&ctx, padded_corrupt_body.data(), padded_corrupt_body.size());
		assert(nstun::eval4_calls == 0);
	}

	/* Valid minimal UDP (udp->len == 8) with trailing buffer bytes past IP tot_len */
	{
		auto minimal = build_ip4_udp(ctx.guest_ip4, dst, 8, 8, true);
		minimal.push_back(0xDE);
		minimal.push_back(0xAD);
		nstun::eval4_calls = 0;
		nstun::handle_tun_frame(&ctx, minimal.data(), minimal.size());
		assert(nstun::eval4_calls == 1);
	}
}

static void test_ip6_ext_headers_and_udp6_bounds() {
	nstun::Context ctx{};
	parse_ip6("2001:db8::2", ctx.guest_ip6);
	parse_ip6("2001:db8::1", ctx.host_ip6);
	ctx.ip6_configured = true;
	uint8_t dst[16] = {};
	parse_ip6("2001:db8::10", dst);

	/* Truncated IPv6 headers 1..39 */
	nstun::eval6_calls = 0;
	auto valid6 = build_ip6_udp(ctx.guest_ip6, dst, 12, 12);
	for (size_t n = 1; n < sizeof(nstun::ip6_hdr); ++n) {
		nstun::handle_tun_frame(&ctx, valid6.data(), n);
	}
	assert(nstun::eval6_calls == 0);

	/* IPv6 payload_len exceeding buffer */
	{
		auto bad = valid6;
		reinterpret_cast<nstun::ip6_hdr*>(bad.data())->payload_len =
		    htons(static_cast<uint16_t>(valid6.size()));
		nstun::handle_tun_frame(&ctx, bad.data(), bad.size());
		assert(nstun::eval6_calls == 0);
	}

	/* Valid IPv6 Hop-by-Hop (8B) -> AH (12B: hdr_ext_len=1 => (1+2)*4=12) -> UDP */
	{
		std::vector<uint8_t> exts;
		/* Hop-by-Hop: next=AH, len=0 => 8 bytes */
		exts.push_back(IPPROTO_AH);
		exts.push_back(0);
		exts.insert(exts.end(), 6, 0);
		/* AH: next=UDP, len=1 => 12 bytes */
		exts.push_back(IPPROTO_UDP);
		exts.push_back(1);
		exts.insert(exts.end(), 10, 0);

		auto pkt = build_ip6_udp(ctx.guest_ip6, dst, 12, 12, exts, IPPROTO_HOPOPTS);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 1);
		assert(nstun::last_eval_proto == NSTUN_PROTO_UDP);
	}

	/* Truncated IPv6 extension header (len claims 16 bytes, only 8 present) */
	{
		std::vector<uint8_t> trunc_ext = {IPPROTO_UDP, 1, 0, 0, 0, 0, 0, 0};
		auto pkt = build_ip6_udp(ctx.guest_ip6, dst, 0, 0, trunc_ext, IPPROTO_HOPOPTS);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 0);
	}

	/* IPv6 Fragment extension header must always be dropped */
	{
		std::vector<uint8_t> frag_ext(8, 0);
		frag_ext[0] = IPPROTO_UDP;
		auto pkt = build_ip6_udp(ctx.guest_ip6, dst, 8, 8, frag_ext, IPPROTO_FRAGMENT);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 0);
	}

	/* IPv6 extension header chain exceeding MAX_EXT (8 headers -> 9th rejected) */
	{
		std::vector<uint8_t> deep_exts;
		for (int i = 0; i < 8; ++i) {
			deep_exts.push_back(i == 7 ? static_cast<uint8_t>(IPPROTO_UDP)
						   : static_cast<uint8_t>(IPPROTO_DSTOPTS));
			deep_exts.push_back(0);
			deep_exts.insert(deep_exts.end(), 6, 0);
		}
		auto pkt = build_ip6_udp(ctx.guest_ip6, dst, 8, 8, deep_exts, IPPROTO_HOPOPTS);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 0);
	}

	/* IPv6 UDP length validation: < 8 and > available must be rejected */
	{
		auto bad_small = build_ip6_udp(ctx.guest_ip6, dst, 7, 12);
		auto bad_zero = build_ip6_udp(ctx.guest_ip6, dst, 0, 12);
		auto bad_large = build_ip6_udp(ctx.guest_ip6, dst, 20, 12);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, bad_small.data(), bad_small.size());
		nstun::handle_tun_frame(&ctx, bad_zero.data(), bad_zero.size());
		nstun::handle_tun_frame(&ctx, bad_large.data(), bad_large.size());
		assert(nstun::eval6_calls == 0);
	}

	/* IPv6 UDP with trailing payload padding (udp->len == 12 in 16-byte L4 span) */
	{
		auto padded6 = build_ip6_udp(ctx.guest_ip6, dst, 12, 16);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, padded6.data(), padded6.size());
		assert(nstun::eval6_calls == 1);
	}
}

static void test_icmp4_and_icmp6_bounds() {
	nstun::Context ctx{};
	ctx.guest_ip4 = parse_ip4("10.255.255.2");
	ctx.ip4_configured = true;
	parse_ip6("2001:db8::2", ctx.guest_ip6);
	ctx.ip6_configured = true;

	/* Truncated ICMPv4 (< 8 bytes) rejected; valid Echo Request reaches policy */
	{
		std::vector<uint8_t> pkt(sizeof(nstun::ip4_hdr) + 4, 0);
		auto* ip = reinterpret_cast<nstun::ip4_hdr*>(pkt.data());
		nstun::ip4_set_ihl_version(ip, 4, 5);
		ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
		ip->ttl = 64;
		ip->protocol = IPPROTO_ICMP;
		ip->saddr = ctx.guest_ip4;
		ip->daddr = parse_ip4("203.0.113.10");
		ip->check = nstun::compute_checksum(ip, sizeof(*ip));
		nstun::eval4_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval4_calls == 0);

		pkt.resize(sizeof(nstun::ip4_hdr) + sizeof(nstun::icmp4_hdr) + 4, 0);
		ip = reinterpret_cast<nstun::ip4_hdr*>(pkt.data());
		ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
		ip->check = 0;
		ip->check = nstun::compute_checksum(ip, sizeof(*ip));
		auto* icmp = reinterpret_cast<nstun::icmp4_hdr*>(pkt.data() + sizeof(*ip));
		icmp->type = ICMP_ECHO;
		icmp->code = 0;
		icmp->id = htons(1);
		icmp->seq = htons(1);
		icmp->check =
		    nstun::compute_checksum(pkt.data() + sizeof(*ip), pkt.size() - sizeof(*ip));
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval4_calls == 1);
		assert(nstun::last_eval_proto == NSTUN_PROTO_ICMP);
	}

	/* Truncated ICMPv6 (< 8 bytes) rejected; valid Echo Request reaches policy */
	{
		uint8_t dst6[16] = {};
		parse_ip6("2001:db8::10", dst6);
		std::vector<uint8_t> pkt(sizeof(nstun::ip6_hdr) + 4, 0);
		auto* ip6 = reinterpret_cast<nstun::ip6_hdr*>(pkt.data());
		ip6->vtf = htonl(6u << 28);
		ip6->payload_len = htons(4);
		ip6->next_header = IPPROTO_ICMPV6;
		ip6->hop_limit = 64;
		memcpy(ip6->saddr, ctx.guest_ip6, 16);
		memcpy(ip6->daddr, dst6, 16);
		nstun::eval6_calls = 0;
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 0);

		pkt.resize(sizeof(nstun::ip6_hdr) + sizeof(nstun::icmp6_hdr) + 4, 0);
		ip6 = reinterpret_cast<nstun::ip6_hdr*>(pkt.data());
		ip6->payload_len = htons(static_cast<uint16_t>(pkt.size() - sizeof(*ip6)));
		auto* icmp6 = reinterpret_cast<nstun::icmp6_hdr*>(pkt.data() + sizeof(*ip6));
		icmp6->type = ICMP6_ECHO_REQUEST;
		icmp6->code = 0;
		icmp6->id = htons(2);
		icmp6->seq = htons(1);
		nstun::pseudo_hdr6 phdr = {};
		memcpy(phdr.saddr, ip6->saddr, 16);
		memcpy(phdr.daddr, ip6->daddr, 16);
		phdr.len = htonl(static_cast<uint32_t>(pkt.size() - sizeof(*ip6)));
		phdr.next_header = IPPROTO_ICMPV6;
		uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
		sum = nstun::compute_checksum_part(
		    pkt.data() + sizeof(*ip6), pkt.size() - sizeof(*ip6), sum);
		icmp6->check = nstun::finalize_checksum(sum);
		nstun::handle_tun_frame(&ctx, pkt.data(), pkt.size());
		assert(nstun::eval6_calls == 1);
		assert(nstun::last_eval_proto == NSTUN_PROTO_ICMP);
	}
}

int main() {
	test_byte_reader_primitives();
	test_ip4_and_udp4_bounds();
	test_ip6_ext_headers_and_udp6_bounds();
	test_icmp4_and_icmp6_bounds();
	return 0;
}
