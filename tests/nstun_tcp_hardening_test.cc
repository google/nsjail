#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <array>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "logs.h"
#include "nstun/core.h"
#include "nstun/net_defs.h"
#include "nstun/tcp.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

using namespace nstun;

struct CapturedTcpFrame4 {
	uint32_t saddr = 0;
	uint32_t daddr = 0;
	uint16_t sport = 0;
	uint16_t dport = 0;
	uint32_t seq = 0;
	uint32_t ack = 0;
	uint8_t flags = 0;
	std::vector<uint8_t> payload;
};

static int count_open_fds() {
	DIR* dir = opendir("/proc/self/fd");
	if (!dir) {
		return -1;
	}
	int count = 0;
	while (struct dirent* entry = readdir(dir)) {
		if (entry->d_name[0] != '.') {
			count++;
		}
	}
	closedir(dir);
	return count;
}

static uint32_t parse_ip4(const char* str) {
	uint32_t ip = 0;
	CHECK(inet_pton(AF_INET, str, &ip) == 1);
	return ip;
}

static std::array<uint8_t, IPV6_ADDR_LEN> parse_ip6(const char* str) {
	std::array<uint8_t, IPV6_ADDR_LEN> ip = {};
	CHECK(inet_pton(AF_INET6, str, ip.data()) == 1);
	return ip;
}

static std::vector<CapturedTcpFrame4> drain_tap_frames4(int read_fd) {
	std::vector<CapturedTcpFrame4> frames;
	uint8_t buf[NSTUN_MTU + 64];
	for (;;) {
		ssize_t n = recv(read_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0) {
			break;
		}
		CHECK(static_cast<size_t>(n) >= sizeof(ip4_hdr) + sizeof(tcp_hdr));
		const auto* ip = reinterpret_cast<const ip4_hdr*>(buf);
		CHECK((ip->ihl_version >> 4) == 4);
		CHECK(ip->protocol == IPPROTO_TCP);
		size_t ip_len = static_cast<size_t>(ip->ihl_version & 0x0f) * 4;
		CHECK(ip_len >= sizeof(ip4_hdr));
		CHECK(static_cast<size_t>(n) >= ip_len + sizeof(tcp_hdr));
		const auto* tcp = reinterpret_cast<const tcp_hdr*>(buf + ip_len);
		size_t tcp_len = static_cast<size_t>(tcp_doff(tcp)) * 4;
		CHECK(tcp_len >= sizeof(tcp_hdr));
		CHECK(static_cast<size_t>(n) >= ip_len + tcp_len);
		CapturedTcpFrame4 f;
		f.saddr = ip->saddr;
		f.daddr = ip->daddr;
		f.sport = ntohs(tcp->source);
		f.dport = ntohs(tcp->dest);
		f.seq = ntohl(tcp->seq);
		f.ack = ntohl(tcp->ack_seq);
		f.flags = tcp->flags;
		const uint8_t* data = buf + ip_len + tcp_len;
		size_t data_len = static_cast<size_t>(n) - ip_len - tcp_len;
		f.payload.assign(data, data + data_len);
		frames.push_back(std::move(f));
	}
	return frames;
}

static size_t count_tap_frames(int read_fd) {
	size_t count = 0;
	uint8_t buf[NSTUN_MTU + 64];
	for (;;) {
		ssize_t n = recv(read_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n <= 0) {
			break;
		}
		count++;
	}
	return count;
}

static void inject_guest_tcp4(Context* ctx, const FlowKey4& key4, uint32_t seq, uint32_t ack,
    uint8_t flags, uint16_t window = 65535, const uint8_t* data = nullptr, size_t data_len = 0) {
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(tcp_hdr) + data_len, 0);
	auto* ip = reinterpret_cast<ip4_hdr*>(pkt.data());
	auto* tcp = reinterpret_cast<tcp_hdr*>(pkt.data() + sizeof(ip4_hdr));

	ip4_set_ihl_version(ip, 4, sizeof(ip4_hdr) / 4);
	ip->tot_len = htons(static_cast<uint16_t>(pkt.size()));
	ip->ttl = 64;
	ip->protocol = IPPROTO_TCP;
	ip->saddr = key4.saddr4;
	ip->daddr = key4.daddr4;
	ip->check = compute_checksum(ip, sizeof(ip4_hdr));

	tcp->source = key4.sport;
	tcp->dest = key4.dport;
	tcp->seq = htonl(seq);
	tcp->ack_seq = htonl(ack);
	tcp_set_doff(tcp, static_cast<uint8_t>(sizeof(tcp_hdr) / 4));
	tcp->flags = flags;
	tcp->window = htons(window);
	if (data && data_len > 0) {
		memcpy(pkt.data() + sizeof(ip4_hdr) + sizeof(tcp_hdr), data, data_len);
	}

	pseudo_hdr4 phdr = {
	    .saddr = key4.saddr4,
	    .daddr = key4.daddr4,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(static_cast<uint16_t>(sizeof(tcp_hdr) + data_len)),
	};
	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(tcp, sizeof(tcp_hdr) + data_len, sum);
	tcp->check = finalize_checksum(sum);

	handle_tcp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

static void inject_guest_tcp6(Context* ctx, const FlowKey6& key6, uint32_t seq, uint32_t ack,
    uint8_t flags, uint16_t window = 65535, const uint8_t* data = nullptr, size_t data_len = 0) {
	std::vector<uint8_t> pkt(sizeof(ip6_hdr) + sizeof(tcp_hdr) + data_len, 0);
	auto* ip6 = reinterpret_cast<ip6_hdr*>(pkt.data());
	auto* tcp = reinterpret_cast<tcp_hdr*>(pkt.data() + sizeof(ip6_hdr));

	ip6->vtf = htonl(0x60000000U);
	ip6->payload_len = htons(static_cast<uint16_t>(sizeof(tcp_hdr) + data_len));
	ip6->next_header = IPPROTO_TCP;
	ip6->hop_limit = 64;
	memcpy(ip6->saddr, key6.saddr6, IPV6_ADDR_LEN);
	memcpy(ip6->daddr, key6.daddr6, IPV6_ADDR_LEN);

	tcp->source = key6.sport;
	tcp->dest = key6.dport;
	tcp->seq = htonl(seq);
	tcp->ack_seq = htonl(ack);
	tcp_set_doff(tcp, static_cast<uint8_t>(sizeof(tcp_hdr) / 4));
	tcp->flags = flags;
	tcp->window = htons(window);
	if (data && data_len > 0) {
		memcpy(pkt.data() + sizeof(ip6_hdr) + sizeof(tcp_hdr), data, data_len);
	}

	pseudo_hdr6 phdr = {};
	memcpy(phdr.saddr, key6.saddr6, IPV6_ADDR_LEN);
	memcpy(phdr.daddr, key6.daddr6, IPV6_ADDR_LEN);
	phdr.len = htonl(static_cast<uint32_t>(sizeof(tcp_hdr) + data_len));
	phdr.next_header = IPPROTO_TCP;
	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(tcp, sizeof(tcp_hdr) + data_len, sum);
	tcp->check = finalize_checksum(sum);

	handle_tcp6(ctx, ip6,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip6_hdr), pkt.size() - sizeof(ip6_hdr)));
}

struct TestEnv {
	Context ctx = {};
	int tap_fds[2] = {-1, -1};

	TestEnv() {
		CHECK(socketpair(
			  AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_fds) == 0);
		ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
		CHECK(ctx.epoll_fd >= 0);
		ctx.tap_fd = tap_fds[0];
		ctx.stop_fd = -1;
		ctx.nsj = nullptr;
		ctx.guest_ip4 = parse_ip4("100.64.0.2");
		ctx.host_ip4 = parse_ip4("100.64.0.1");
		ctx.ip4_configured = true;
		auto g6 = parse_ip6("fc00::2");
		auto h6 = parse_ip6("fc00::1");
		memcpy(ctx.guest_ip6, g6.data(), IPV6_ADDR_LEN);
		memcpy(ctx.host_ip6, h6.data(), IPV6_ADDR_LEN);
		ctx.ip6_configured = true;
	}

	~TestEnv() {
		ctx.ipv4_tcp_flows_by_key.clear();
		ctx.ipv6_tcp_flows_by_key.clear();
		ctx.flows_by_fd.clear();
		if (ctx.epoll_fd >= 0) {
			close(ctx.epoll_fd);
		}
		if (tap_fds[0] >= 0) {
			close(tap_fds[0]);
		}
		if (tap_fds[1] >= 0) {
			close(tap_fds[1]);
		}
	}

	TestEnv(const TestEnv&) = delete;
	TestEnv& operator=(const TestEnv&) = delete;
};

static bool has_ipv6_loopback() {
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		return false;
	}
	struct sockaddr_in6 addr = INIT_SOCKADDR_IN6(AF_INET6);
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = 0;
	bool ok = (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
	close(fd);
	return ok;
}

/* 1. Outbound new-flow creation must reject invalid SYN flag combinations
 *    (SYN|RST, SYN|ACK, SYN|FIN) and port 0 for both IPv4 and IPv6, must never
 *    reflect RST in response to SYN|RST, and must still accept ECN SYN. */
static void test_invalid_syn_flags_and_port_zero_rejected() {
	TestEnv env;

	/* Configure a REDIRECT to an actual loopback listener so a leaked connect()
	 * would immediately succeed and allocate a flow, plus a REJECT rule to catch
	 * RFC 793 RST-reflection violations. */
	int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	CHECK(listener >= 0);
	struct sockaddr_in laddr = INIT_SOCKADDR_IN(AF_INET);
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	CHECK(bind(listener, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) == 0);
	CHECK(listen(listener, 16) == 0);
	socklen_t llen = sizeof(laddr);
	CHECK(getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr), &llen) == 0);

	nstun_rule_t redir4 = {};
	redir4.direction = NSTUN_DIR_GUEST_TO_HOST;
	redir4.action = NSTUN_ACTION_REDIRECT;
	redir4.proto = NSTUN_PROTO_TCP;
	redir4.dport_start = 8080;
	redir4.dport_end = 8080;
	redir4.redirect_ip4 = htonl(INADDR_LOOPBACK);
	redir4.redirect_port = ntohs(laddr.sin_port);
	env.ctx.rules.push_back(redir4);

	nstun_rule_t reject4 = {};
	reject4.direction = NSTUN_DIR_GUEST_TO_HOST;
	reject4.action = NSTUN_ACTION_REJECT;
	reject4.proto = NSTUN_PROTO_TCP;
	reject4.dport_start = 9090;
	reject4.dport_end = 9090;
	env.ctx.rules.push_back(reject4);

	nstun_rule_t reject6 = {};
	reject6.is_ipv6 = true;
	reject6.direction = NSTUN_DIR_GUEST_TO_HOST;
	reject6.action = NSTUN_ACTION_REJECT;
	reject6.proto = NSTUN_PROTO_TCP;
	reject6.dport_start = 9090;
	reject6.dport_end = 9090;
	env.ctx.rules.push_back(reject6);

	const uint32_t remote4 = parse_ip4("198.51.100.10");
	const auto remote6 = parse_ip6("2001:db8::10");

	const uint8_t bad_flags[] = {
	    static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_RST),
	    static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK),
	    static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_FIN),
	    static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK | NSTUN_TCP_FLAG_FIN),
	};

	uint16_t sport = 41000;
	for (uint8_t flags : bad_flags) {
		/* Against REDIRECT rule: must not create a flow or open a socket. */
		FlowKey4 k_redir = {env.ctx.guest_ip4, remote4, htons(sport++), htons(8080)};
		inject_guest_tcp4(&env.ctx, k_redir, 1000, 0, flags);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(env.ctx.flows_by_fd.empty());
		CHECK(drain_tap_frames4(env.tap_fds[1]).empty());

		/* Against REJECT rule: must not reflect RST|ACK for bogus SYN flags. */
		FlowKey4 k_rej4 = {env.ctx.guest_ip4, remote4, htons(sport++), htons(9090)};
		inject_guest_tcp4(&env.ctx, k_rej4, 1000, 0, flags);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(drain_tap_frames4(env.tap_fds[1]).empty());

		FlowKey6 k_rej6 = {};
		memcpy(k_rej6.saddr6, env.ctx.guest_ip6, IPV6_ADDR_LEN);
		memcpy(k_rej6.daddr6, remote6.data(), IPV6_ADDR_LEN);
		k_rej6.sport = htons(sport++);
		k_rej6.dport = htons(9090);
		inject_guest_tcp6(&env.ctx, k_rej6, 1000, 0, flags);
		CHECK(env.ctx.ipv6_tcp_flows_by_key.empty());
		CHECK(count_tap_frames(env.tap_fds[1]) == 0U);
	}

	/* Port 0 (source or destination) must be rejected for both IPv4 and IPv6. */
	FlowKey4 zero_sport4 = {env.ctx.guest_ip4, remote4, htons(0), htons(8080)};
	FlowKey4 zero_dport4 = {env.ctx.guest_ip4, remote4, htons(42000), htons(0)};
	inject_guest_tcp4(&env.ctx, zero_sport4, 1000, 0, NSTUN_TCP_FLAG_SYN);
	inject_guest_tcp4(&env.ctx, zero_dport4, 1000, 0, NSTUN_TCP_FLAG_SYN);
	CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
	CHECK(env.ctx.flows_by_fd.empty());

	FlowKey6 zero_sport6 = {};
	memcpy(zero_sport6.saddr6, env.ctx.guest_ip6, IPV6_ADDR_LEN);
	memcpy(zero_sport6.daddr6, remote6.data(), IPV6_ADDR_LEN);
	zero_sport6.sport = htons(0);
	zero_sport6.dport = htons(9090);
	FlowKey6 zero_dport6 = zero_sport6;
	zero_dport6.sport = htons(42001);
	zero_dport6.dport = htons(0);
	inject_guest_tcp6(&env.ctx, zero_sport6, 1000, 0, NSTUN_TCP_FLAG_SYN);
	inject_guest_tcp6(&env.ctx, zero_dport6, 1000, 0, NSTUN_TCP_FLAG_SYN);
	CHECK(env.ctx.ipv6_tcp_flows_by_key.empty());
	CHECK(count_tap_frames(env.tap_fds[1]) == 0U);

	/* RFC 3168 ECN SYN (SYN|ECE|CWR = 0xC2) must still be accepted as a valid SYN. */
	FlowKey4 ecn_syn4 = {env.ctx.guest_ip4, remote4, htons(42002), htons(9090)};
	inject_guest_tcp4(
	    &env.ctx, ecn_syn4, 1000, 0, static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | 0x40 | 0x80));
	auto frames = drain_tap_frames4(env.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));

	close(listener);
}

/* 2. Inbound SYN_SENT must reject SYN|ACK|FIN without transitioning state or
 *    refreshing last_active, then accept a clean SYN|ACK. */
static void test_inbound_syn_ack_with_fin_rejected() {
	TestEnv env;
	int sv[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

	FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(8888), htons(50000)};
	auto fp = std::make_unique<TcpFlow>();
	TcpFlow* flow = fp.get();
	flow->host_fd = sv[0];
	flow->host_fd_in_epoll = false;
	flow->is_ipv6 = false;
	flow->inbound = true;
	flow->key4 = key4;
	flow->state = TcpState::SYN_SENT;
	flow->syn_acked = false;
	flow->seq_to_guest = 2001;
	flow->max_seq_to_guest = 2001;
	flow->ack_from_guest = 2000;
	flow->last_active = 100;
	env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
	env.ctx.flows_by_fd[sv[0]] = flow;

	inject_guest_tcp4(&env.ctx, key4, 7000, 2001,
	    static_cast<uint8_t>(NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK | NSTUN_TCP_FLAG_FIN));
	CHECK(flow->state == TcpState::SYN_SENT);
	CHECK(!flow->syn_acked);
	CHECK(flow->last_active == 100);
	CHECK(drain_tap_frames4(env.tap_fds[1]).empty());

	/* Now send clean SYN|ACK -> completes handshake. */
	inject_guest_tcp4(&env.ctx, key4, 7000, 2001, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
	CHECK(flow->state == TcpState::ESTABLISHED);
	CHECK(flow->syn_acked);
	CHECK(flow->last_active > 100);
	auto frames = drain_tap_frames4(env.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == NSTUN_TCP_FLAG_ACK);

	close(sv[1]);
}

/* 3. Ignored / non-progressing guest packets must not refresh last_active and
 *    pin pre-ESTABLISHED, proxy-handshake, closing, or detached flows past
 *    their idle timeouts. */
static void test_guest_packets_do_not_pin_idle_timers() {
	TestEnv env;

	auto add_flow = [&](uint16_t sport, TcpState state, bool inbound, bool syn_acked,
			    int host_fd) -> TcpFlow* {
		FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(sport), htons(8080)};
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = host_fd;
		flow->host_fd_in_epoll = false;
		flow->is_ipv6 = false;
		flow->inbound = inbound;
		flow->key4 = key4;
		flow->state = state;
		flow->syn_acked = syn_acked;
		flow->seq_to_guest = 1001;
		flow->max_seq_to_guest = 1001;
		flow->ack_from_guest = syn_acked ? 1001 : 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		flow->last_active = 100;
		flow->last_rto_activity = 100;
		env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		if (host_fd != -1) {
			env.ctx.flows_by_fd[host_fd] = flow;
		}
		return flow;
	};

	/* 3a. Pre-ESTABLISHED states: SYN_SENT (outbound/inbound), SOCKS5_INIT,
	 *     SOCKS5_CONNECTING, HTTP_CONNECT_WAIT. */
	const TcpState pre_states[] = {
	    TcpState::SYN_SENT,
	    TcpState::SOCKS5_INIT,
	    TcpState::SOCKS5_CONNECTING,
	    TcpState::HTTP_CONNECT_WAIT,
	};
	uint16_t port = 43000;
	for (TcpState st : pre_states) {
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(port++, st, /*inbound=*/false, /*syn_acked=*/false, sv[0]);
		const uint8_t payload[4] = {'A', 'B', 'C', 'D'};
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK, 8192,
		    payload, sizeof(payload));
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(111));
		close(sv[1]);
	}

	/* 3b. Inbound SYN_SENT with wrong ACK number. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(
		    port++, TcpState::SYN_SENT, /*inbound=*/true, /*syn_acked=*/false, sv[0]);
		inject_guest_tcp4(
		    &env.ctx, flow->key4, 5000, 9999, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(111));
		close(sv[1]);
	}

	/* 3c. Outbound ESTABLISHED awaiting 3rd-handshake ACK (!syn_acked):
	 *     retransmitted SYN or out-of-bounds ACK must not extend TCP_TIMEOUT_CONNECTING. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(
		    port++, TcpState::ESTABLISHED, /*inbound=*/false, /*syn_acked=*/false, sv[0]);
		inject_guest_tcp4(&env.ctx, flow->key4, 4999, 0, NSTUN_TCP_FLAG_SYN);
		CHECK(flow->last_active == 100);
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1050, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(111));
		(void)drain_tap_frames4(env.tap_fds[1]);
		close(sv[1]);
	}

	/* 3d. Established flow: out-of-bounds ACK must not refresh last_active,
	 *     while valid in-bounds keepalive ACK on a live flow DOES refresh it. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(
		    port++, TcpState::ESTABLISHED, /*inbound=*/false, /*syn_acked=*/true, sv[0]);
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1050, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active > 100);
		close(sv[1]);
	}

	/* 3e. Detached flow (host_fd == -1, host_eof == true): zero-progress dup ACK
	 *     must not keep the dead flow alive past TCP_TIMEOUT_FIN (60s). */
	{
		TcpFlow* flow = add_flow(
		    port++, TcpState::ESTABLISHED, /*inbound=*/false, /*syn_acked=*/true, -1);
		flow->host_eof = true;
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(161));
	}

	/* 3f. IPv6 pre-ESTABLISHED flow must also not refresh last_active on ignored packet. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		FlowKey6 key6 = {};
		memcpy(key6.saddr6, env.ctx.guest_ip6, IPV6_ADDR_LEN);
		memcpy(key6.daddr6, env.ctx.host_ip6, IPV6_ADDR_LEN);
		key6.sport = htons(port++);
		key6.dport = htons(8080);
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = sv[0];
		flow->host_fd_in_epoll = false;
		flow->is_ipv6 = true;
		flow->key6 = key6;
		flow->state = TcpState::SOCKS5_INIT;
		flow->syn_acked = false;
		flow->last_active = 100;
		env.ctx.ipv6_tcp_flows_by_key[key6] = std::move(fp);
		env.ctx.flows_by_fd[sv[0]] = flow;

		inject_guest_tcp6(&env.ctx, key6, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(111));
		close(sv[1]);
	}

	/* 3g. CLOSING and TIME_WAIT flows must not be pinned past TCP_TIMEOUT_CLOSING (5s). */
	for (TcpState st : {TcpState::CLOSING, TcpState::TIME_WAIT}) {
		TcpFlow* flow = add_flow(port++, st, /*inbound=*/false, /*syn_acked=*/true, -1);
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(106));
	}

	/* 3h. Half-closed ESTABLISHED flow (host_eof == true, live fd) must not refresh
	 *     last_active on zero-progress duplicate ACKs. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(
		    port++, TcpState::ESTABLISHED, /*inbound=*/false, /*syn_acked=*/true, sv[0]);
		flow->host_eof = true;
		flow->fin_sent = true;
		flow->seq_to_guest = 1002;
		flow->max_seq_to_guest = 1002;
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		close(sv[1]);
	}

	/* 3i. Live half-closed CLOSE_WAIT flow (guest_eof == true, !host_eof, host_fd != -1)
	 *     matches TcpFlow::is_stale() and DOES refresh last_active on valid keepalive ACKs,
	 *     while once host_eof becomes true (or host_fd == -1) keepalive ACKs stop refreshing
	 *     last_active so TCP_TIMEOUT_FIN (60s) still expires the flow. */
	{
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		TcpFlow* flow = add_flow(
		    port++, TcpState::CLOSE_WAIT, /*inbound=*/false, /*syn_acked=*/true, sv[0]);
		flow->guest_eof = true;
		flow->guest_fin_acked = true;
		flow->host_eof = false;
		CHECK(!flow->is_stale(200)); /* 3600s ESTABLISHED timeout applies */
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active > 100);

		/* Once host sends EOF, keepalive ACKs must no longer refresh last_active. */
		flow->host_eof = true;
		flow->last_active = 100;
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(161));
		close(sv[1]);
	}
	{
		TcpFlow* flow = add_flow(
		    port++, TcpState::CLOSE_WAIT, /*inbound=*/false, /*syn_acked=*/true, -1);
		flow->guest_eof = true;
		flow->guest_fin_acked = true;
		flow->host_eof = false;
		inject_guest_tcp4(&env.ctx, flow->key4, 5000, 1001, NSTUN_TCP_FLAG_ACK);
		CHECK(flow->last_active == 100);
		CHECK(flow->is_stale(161));
	}
}

/* 4. Inbound HOST_TO_GUEST TCP accept hardening:
 *    - Rewrite full 127.0.0.0/8 loopback range (e.g. 127.0.0.2) to host_ip4.
 *    - Fail closed (close fd, no flow, no SYN) when guest IP is unspecified (0.0.0.0 / ::)
 *      or when loopback rewrite is needed but gateway host_ip is unspecified.
 *    - Validate peer address family/length and reject duplicate flow keys before
 *      epoll registration or TcpFlow allocation without leaking accepted fds. */
static void test_inbound_tcp_accept_hardening() {
	/* 4a. 127.0.0.2 loopback client must be rewritten to ctx.host_ip4. */
	{
		TestEnv env;
		int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		CHECK(listener >= 0);
		struct sockaddr_in laddr = INIT_SOCKADDR_IN(AF_INET);
		laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		laddr.sin_port = 0;
		CHECK(
		    bind(listener, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) == 0);
		CHECK(listen(listener, 8) == 0);
		socklen_t llen = sizeof(laddr);
		CHECK(
		    getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr), &llen) == 0);

		int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(client >= 0);
		struct sockaddr_in caddr = INIT_SOCKADDR_IN(AF_INET);
		caddr.sin_addr.s_addr = parse_ip4("127.0.0.2");
		caddr.sin_port = 0;
		CHECK(bind(client, reinterpret_cast<struct sockaddr*>(&caddr), sizeof(caddr)) == 0);
		CHECK(connect(client, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) ==
		      0);

		nstun_rule_t rule = {};
		rule.direction = NSTUN_DIR_HOST_TO_GUEST;
		rule.action = NSTUN_ACTION_REDIRECT;
		rule.proto = NSTUN_PROTO_TCP;
		rule.redirect_port = 8080;

		handle_host_tcp_accept(&env.ctx, listener, rule);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.size() == 1U);
		const FlowKey4& created_key = env.ctx.ipv4_tcp_flows_by_key.begin()->first;
		CHECK(created_key.daddr4 == env.ctx.host_ip4);
		CHECK(created_key.saddr4 == env.ctx.guest_ip4);

		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].saddr == env.ctx.host_ip4);
		CHECK(frames[0].daddr == env.ctx.guest_ip4);
		CHECK(frames[0].flags == NSTUN_TCP_FLAG_SYN);

		close(client);
		close(listener);
	}

	/* 4b. Unspecified guest_ip4 (0.0.0.0) or unspecified host_ip4 on loopback must fail
	 *     closed without leaking accepted fds or injecting packets to/from 0.0.0.0. */
	for (int mode = 0; mode < 2; ++mode) {
		TestEnv env;
		if (mode == 0) {
			env.ctx.guest_ip4 = 0;
			env.ctx.ip4_configured = false;
		} else {
			env.ctx.host_ip4 = 0;
		}

		int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		CHECK(listener >= 0);
		struct sockaddr_in laddr = INIT_SOCKADDR_IN(AF_INET);
		laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		laddr.sin_port = 0;
		CHECK(
		    bind(listener, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) == 0);
		CHECK(listen(listener, 8) == 0);
		socklen_t llen = sizeof(laddr);
		CHECK(
		    getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr), &llen) == 0);

		int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(client >= 0);
		CHECK(connect(client, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) ==
		      0);

		nstun_rule_t rule = {};
		rule.direction = NSTUN_DIR_HOST_TO_GUEST;
		rule.action = NSTUN_ACTION_REDIRECT;
		rule.proto = NSTUN_PROTO_TCP;
		rule.redirect_port = 8080;

		int fds_before = count_open_fds();
		handle_host_tcp_accept(&env.ctx, listener, rule);
		int fds_after = count_open_fds();

		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(env.ctx.flows_by_fd.empty());
		CHECK(drain_tap_frames4(env.tap_fds[1]).empty());
		CHECK(fds_before >= 0 && fds_after == fds_before);

		close(client);
		close(listener);
	}

	/* 4c. Same fail-closed check for IPv6 (unspecified guest_ip6 / host_ip6). */
	if (has_ipv6_loopback()) {
		for (int mode = 0; mode < 2; ++mode) {
			TestEnv env;
			if (mode == 0) {
				memset(env.ctx.guest_ip6, 0, IPV6_ADDR_LEN);
				env.ctx.ip6_configured = false;
			} else {
				memset(env.ctx.host_ip6, 0, IPV6_ADDR_LEN);
			}

			int listener =
			    socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			CHECK(listener >= 0);
			struct sockaddr_in6 laddr = INIT_SOCKADDR_IN6(AF_INET6);
			laddr.sin6_addr = in6addr_loopback;
			laddr.sin6_port = 0;
			CHECK(bind(listener, reinterpret_cast<struct sockaddr*>(&laddr),
				  sizeof(laddr)) == 0);
			CHECK(listen(listener, 8) == 0);
			socklen_t llen = sizeof(laddr);
			CHECK(getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr),
				  &llen) == 0);

			int client = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
			CHECK(client >= 0);
			CHECK(connect(client, reinterpret_cast<struct sockaddr*>(&laddr),
				  sizeof(laddr)) == 0);

			nstun_rule_t rule = {};
			rule.is_ipv6 = true;
			rule.direction = NSTUN_DIR_HOST_TO_GUEST;
			rule.action = NSTUN_ACTION_REDIRECT;
			rule.proto = NSTUN_PROTO_TCP;
			rule.redirect_port = 8080;

			int fds_before = count_open_fds();
			handle_host_tcp_accept(&env.ctx, listener, rule);
			int fds_after = count_open_fds();

			CHECK(env.ctx.ipv6_tcp_flows_by_key.empty());
			CHECK(env.ctx.flows_by_fd.empty());
			CHECK(count_tap_frames(env.tap_fds[1]) == 0U);
			CHECK(fds_before >= 0 && fds_after == fds_before);

			close(client);
			close(listener);
		}
	}

	/* 4d. Duplicate inbound flow-key collision must reject the duplicate connection before
	 *     epoll registration / TcpFlow allocation, preserving the existing flow without
	 *     emitting a SYN frame or leaking the accepted fd. */
	{
		TestEnv env;
		int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		CHECK(listener >= 0);
		struct sockaddr_in laddr = INIT_SOCKADDR_IN(AF_INET);
		laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		laddr.sin_port = 0;
		CHECK(
		    bind(listener, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) == 0);
		CHECK(listen(listener, 8) == 0);
		socklen_t llen = sizeof(laddr);
		CHECK(
		    getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr), &llen) == 0);

		int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(client >= 0);
		CHECK(connect(client, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) ==
		      0);
		struct sockaddr_in caddr = INIT_SOCKADDR_IN(AF_INET);
		socklen_t clen = sizeof(caddr);
		CHECK(getsockname(client, reinterpret_cast<struct sockaddr*>(&caddr), &clen) == 0);

		FlowKey4 colliding_key = {
		    .saddr4 = env.ctx.guest_ip4,
		    .daddr4 = env.ctx.host_ip4,
		    .sport = htons(8080),
		    .dport = caddr.sin_port,
		};
		auto existing = std::make_unique<TcpFlow>();
		existing->key4 = colliding_key;
		existing->host_fd = -1;
		TcpFlow* existing_ptr = existing.get();
		env.ctx.ipv4_tcp_flows_by_key[colliding_key] = std::move(existing);

		nstun_rule_t rule = {};
		rule.direction = NSTUN_DIR_HOST_TO_GUEST;
		rule.action = NSTUN_ACTION_REDIRECT;
		rule.proto = NSTUN_PROTO_TCP;
		rule.redirect_port = 8080;

		int fds_before = count_open_fds();
		handle_host_tcp_accept(&env.ctx, listener, rule);
		int fds_after = count_open_fds();

		CHECK(env.ctx.ipv4_tcp_flows_by_key.size() == 1U);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.count(colliding_key) == 1U);
		CHECK(env.ctx.ipv4_tcp_flows_by_key[colliding_key].get() == existing_ptr);
		CHECK(env.ctx.flows_by_fd.empty());
		CHECK(drain_tap_frames4(env.tap_fds[1]).empty());
		CHECK(fds_before >= 0 && fds_after == fds_before);

		close(client);
		close(listener);
	}

	/* 4e. Peer address-family mismatch (AF_INET listener dispatched with rule.is_ipv6=true)
	 *     must fail closed without a sockaddr_in/sockaddr_in6 type-confusion cast or fd
	 *     leak. */
	{
		TestEnv env;
		int listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		CHECK(listener >= 0);
		struct sockaddr_in laddr = INIT_SOCKADDR_IN(AF_INET);
		laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		laddr.sin_port = 0;
		CHECK(
		    bind(listener, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) == 0);
		CHECK(listen(listener, 8) == 0);
		socklen_t llen = sizeof(laddr);
		CHECK(
		    getsockname(listener, reinterpret_cast<struct sockaddr*>(&laddr), &llen) == 0);

		int client = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(client >= 0);
		CHECK(connect(client, reinterpret_cast<struct sockaddr*>(&laddr), sizeof(laddr)) ==
		      0);

		nstun_rule_t rule = {};
		rule.is_ipv6 = true;
		rule.direction = NSTUN_DIR_HOST_TO_GUEST;
		rule.action = NSTUN_ACTION_REDIRECT;
		rule.proto = NSTUN_PROTO_TCP;
		rule.redirect_port = 8080;

		int fds_before = count_open_fds();
		handle_host_tcp_accept(&env.ctx, listener, rule);
		int fds_after = count_open_fds();

		CHECK(env.ctx.ipv6_tcp_flows_by_key.empty());
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(env.ctx.flows_by_fd.empty());
		CHECK(count_tap_frames(env.tap_fds[1]) == 0U);
		CHECK(fds_before >= 0 && fds_after == fds_before);

		close(client);
		close(listener);
	}
}

/* 5. Fail-closed connect/proxy syscall error handling & HTTP CONNECT header cap:
 *    - handle_host_tcp_connected() must fail closed with RST|ACK when getsockopt(SO_ERROR)
 *      or epoll_ctl(EPOLL_CTL_MOD) fails, or when sending the proxy greeting/CONNECT fails.
 *    - Synchronous connect() failure in tcp_do_connect() must emit RST|ACK.
 *    - Multi-chunk HTTP CONNECT response headers exceeding HTTP_PROXY_RESPONSE_MAX must
 *      fail closed with RST|ACK. */
static void test_connect_and_proxy_errors_fail_closed_with_rst() {
	/* 5a. getsockopt(SO_ERROR) failure must fail closed with RST|ACK. */
	{
		TestEnv env;
		int pfd[2];
		CHECK(pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);

		FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(45000), htons(8080)};
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = pfd[1];
		flow->host_fd_in_epoll = false;
		flow->key4 = key4;
		flow->state = TcpState::SYN_SENT;
		flow->proxy_mode = ProxyMode::NONE;
		flow->seq_to_guest = 1000;
		flow->max_seq_to_guest = 1000;
		flow->ack_from_guest = 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		env.ctx.flows_by_fd[pfd[1]] = flow;

		handle_host_tcp(&env.ctx, flow, EPOLLOUT);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));

		close(pfd[0]);
	}

	/* 5b. Proxy send failure (peer closed before greeting/CONNECT) must emit RST|ACK. */
	for (ProxyMode mode : {ProxyMode::SOCKS5, ProxyMode::HTTP_CONNECT}) {
		TestEnv env;
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		struct epoll_event ev = {
		    .events = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP, .data = {.fd = sv[0]}};
		CHECK(epoll_ctl(env.ctx.epoll_fd, EPOLL_CTL_ADD, sv[0], &ev) == 0);
		close(sv[1]); /* Cause send() on sv[0] to fail with EPIPE */

		FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(45001), htons(8080)};
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = sv[0];
		flow->host_fd_in_epoll = true;
		flow->epoll_out_registered = true;
		flow->key4 = key4;
		flow->state = TcpState::SYN_SENT;
		flow->proxy_mode = mode;
		flow->seq_to_guest = 1000;
		flow->max_seq_to_guest = 1000;
		flow->ack_from_guest = 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		env.ctx.flows_by_fd[sv[0]] = flow;

		handle_host_tcp(&env.ctx, flow, EPOLLOUT);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));
	}

	/* 5c. Synchronous connect() failure in tcp_do_connect() must emit RST|ACK. */
	{
		TestEnv env;
		nstun_rule_t redir4 = {};
		redir4.direction = NSTUN_DIR_GUEST_TO_HOST;
		redir4.action = NSTUN_ACTION_REDIRECT;
		redir4.proto = NSTUN_PROTO_TCP;
		redir4.dport_start = 8081;
		redir4.dport_end = 8081;
		/* Broadcast address 255.255.255.255 causes synchronous connect() EACCES/ENETUNREACH
		 */
		redir4.redirect_ip4 = htonl(INADDR_BROADCAST);
		redir4.redirect_port = 8081;
		env.ctx.rules.push_back(redir4);

		FlowKey4 key4 = {
		    env.ctx.guest_ip4, parse_ip4("198.51.100.11"), htons(45002), htons(8081)};
		inject_guest_tcp4(&env.ctx, key4, 1000, 0, NSTUN_TCP_FLAG_SYN);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));
	}

	/* 5d. epoll_ctl(EPOLL_CTL_MOD) failure in handle_host_tcp_connected() must fail closed
	 *     with RST|ACK. */
	{
		TestEnv env;
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
		/* Intentionally omit EPOLL_CTL_ADD so EPOLL_CTL_MOD fails with ENOENT. */
		FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(45004), htons(8080)};
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = sv[0];
		flow->host_fd_in_epoll = false;
		flow->epoll_out_registered = true;
		flow->key4 = key4;
		flow->state = TcpState::SYN_SENT;
		flow->proxy_mode = ProxyMode::NONE;
		flow->seq_to_guest = 1000;
		flow->max_seq_to_guest = 1000;
		flow->ack_from_guest = 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		env.ctx.flows_by_fd[sv[0]] = flow;

		handle_host_tcp(&env.ctx, flow, EPOLLOUT);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));

		close(sv[1]);
	}

	/* 5e. Oversized HTTP CONNECT proxy response headers (> 8 KiB across two chunks where
	 *     \r\n\r\n arrives in the second chunk) must fail closed with RST|ACK. */
	{
		TestEnv env;
		int sv[2];
		CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

		FlowKey4 key4 = {env.ctx.guest_ip4, env.ctx.host_ip4, htons(45005), htons(8080)};
		auto fp = std::make_unique<TcpFlow>();
		TcpFlow* flow = fp.get();
		flow->host_fd = sv[0];
		flow->host_fd_in_epoll = false;
		flow->key4 = key4;
		flow->state = TcpState::HTTP_CONNECT_WAIT;
		flow->proxy_mode = ProxyMode::HTTP_CONNECT;
		flow->seq_to_guest = 1000;
		flow->max_seq_to_guest = 1000;
		flow->ack_from_guest = 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		env.ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		env.ctx.flows_by_fd[sv[0]] = flow;

		std::string chunk1 = "HTTP/1.1 200 OK\r\nX-Pad: ";
		chunk1.append(8192 - chunk1.size(), 'A');
		CHECK(send(sv[1], chunk1.data(), chunk1.size(), MSG_NOSIGNAL) ==
		      static_cast<ssize_t>(chunk1.size()));
		handle_host_tcp(&env.ctx, flow, EPOLLIN);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.count(key4) == 1U);
		CHECK(flow->state == TcpState::HTTP_CONNECT_WAIT);

		const std::string chunk2 = "BBBB\r\n\r\n";
		CHECK(send(sv[1], chunk2.data(), chunk2.size(), MSG_NOSIGNAL) ==
		      static_cast<ssize_t>(chunk2.size()));
		handle_host_tcp(&env.ctx, flow, EPOLLIN);
		CHECK(env.ctx.ipv4_tcp_flows_by_key.empty());
		auto frames = drain_tap_frames4(env.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));

		close(sv[1]);
	}
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_invalid_syn_flags_and_port_zero_rejected();
	test_inbound_syn_ack_with_fin_rejected();
	test_guest_packets_do_not_pin_idle_timers();
	test_inbound_tcp_accept_hardening();
	test_connect_and_proxy_errors_fail_closed_with_rst();
	return 0;
}
