#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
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

struct CapturedTcpFrame {
	uint16_t dport = 0;
	uint32_t seq = 0;
	uint32_t ack = 0;
	uint8_t flags = 0;
	std::vector<uint8_t> payload;
};

static std::vector<CapturedTcpFrame> drain_tap_frames(int read_fd) {
	std::vector<CapturedTcpFrame> frames;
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
		CapturedTcpFrame f;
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

static void inject_guest_tcp4(Context* ctx, const FlowKey4& key4, uint32_t seq, uint32_t ack,
    uint8_t flags, uint16_t window, const uint8_t* data = nullptr, size_t data_len = 0,
    const uint8_t* options = nullptr, size_t opt_len = 0) {
	CHECK(opt_len % 4 == 0U);
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(tcp_hdr) + opt_len + data_len, 0);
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
	tcp_set_doff(tcp, static_cast<uint8_t>((sizeof(tcp_hdr) + opt_len) / 4));
	tcp->flags = flags;
	tcp->window = htons(window);
	if (opt_len > 0) {
		memcpy(pkt.data() + sizeof(ip4_hdr) + sizeof(tcp_hdr), options, opt_len);
	}
	if (data_len > 0) {
		memcpy(pkt.data() + sizeof(ip4_hdr) + sizeof(tcp_hdr) + opt_len, data, data_len);
	}

	pseudo_hdr4 phdr = {
	    .saddr = key4.saddr4,
	    .daddr = key4.daddr4,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(static_cast<uint16_t>(sizeof(tcp_hdr) + opt_len + data_len)),
	};
	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(tcp, sizeof(tcp_hdr) + opt_len + data_len, sum);
	tcp->check = finalize_checksum(sum);

	handle_tcp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

struct TcpFixture {
	Context ctx = {};
	int tap_fds[2] = {-1, -1};
	int host_fds[2] = {-1, -1};
	FlowKey4 key4 = {};
	TcpFlow* flow = nullptr;

	TcpFixture() {
		int rc =
		    socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_fds);
		CHECK(rc == 0);
		rc = socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, host_fds);
		CHECK(rc == 0);
		ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
		CHECK(ctx.epoll_fd >= 0);
		ctx.tap_fd = tap_fds[0];
		ctx.stop_fd = -1;
		ctx.nsj = nullptr;

		rc = inet_pton(AF_INET, "100.64.0.2", &ctx.guest_ip4);
		CHECK(rc == 1);
		rc = inet_pton(AF_INET, "100.64.0.1", &ctx.host_ip4);
		CHECK(rc == 1);

		key4.saddr4 = ctx.guest_ip4;
		key4.daddr4 = ctx.host_ip4;
		key4.sport = htons(40000);
		key4.dport = htons(8081);

		struct epoll_event ev = {};
		ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
		ev.data.fd = host_fds[0];
		rc = epoll_ctl(ctx.epoll_fd, EPOLL_CTL_ADD, host_fds[0], &ev);
		CHECK(rc == 0);

		auto fp = std::make_unique<TcpFlow>();
		flow = fp.get();
		flow->host_fd = host_fds[0];
		flow->host_fd_in_epoll = true;
		flow->key4 = key4;
		flow->is_ipv6 = false;
		flow->state = TcpState::ESTABLISHED;
		flow->syn_acked = true;
		flow->seq_to_guest = 1000;
		flow->max_seq_to_guest = 1000;
		flow->ack_from_guest = 1000;
		flow->seq_from_guest = 5000;
		flow->ack_to_guest = 5000;
		flow->peer_window = 65535;
		flow->peer_wscale = 0;
		flow->last_active = 100;
		flow->last_rto_activity = 100;

		ctx.ipv4_tcp_flows_by_key[key4] = std::move(fp);
		ctx.flows_by_fd[host_fds[0]] = flow;
	}

	~TcpFixture() {
		ctx.ipv4_tcp_flows_by_key.clear();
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
		if (host_fds[1] >= 0) {
			close(host_fds[1]);
		}
	}

	TcpFixture(const TcpFixture&) = delete;
	TcpFixture& operator=(const TcpFixture&) = delete;
};

/* push_to_guest respects peer_window, zero-window ACKs do not retransmit,
 * periodic_check probes at ack_from_guest - 1 without advancing seq_to_guest,
 * and window reopen delivers all bytes without a 1-byte gap. */
static void test_window_respect_and_zero_window_probe() {
	TcpFixture f;
	f.flow->peer_window = 1000;
	std::vector<uint8_t> expected(4000);
	for (size_t i = 0; i < expected.size(); ++i) {
		expected[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
	}
	f.flow->tx_buffer = expected;

	std::vector<uint8_t> received;
	received.reserve(expected.size());

	push_to_guest(&f.ctx, f.flow);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 1000U);
	CHECK(frames[0].payload.size() == 1000U);
	CHECK(f.flow->seq_to_guest == 2000U);
	CHECK(f.flow->max_seq_to_guest == 2000U);
	received.insert(received.end(), frames[0].payload.begin(), frames[0].payload.end());

	/* Guest ACKs the 1000 bytes with window=0 (backpressure) */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 2000, NSTUN_TCP_FLAG_ACK, /*window=*/0);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());
	CHECK(f.flow->peer_window == 0U);
	CHECK(f.flow->seq_to_guest == 2000U);

	/* Repeated zero-window ACKs must not trigger a retransmit storm */
	for (int i = 0; i < 10; ++i) {
		inject_guest_tcp4(&f.ctx, f.key4, 5000, 2000, NSTUN_TCP_FLAG_ACK, /*window=*/0);
	}
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());

	/* Zero-window persist probe sends 1 byte at ack_from_guest - 1 without
	 * advancing seq */
	f.flow->last_rto_activity = 100;
	f.flow->periodic_check(&f.ctx, 102);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 1999U);
	CHECK(frames[0].payload.size() == 1U);
	CHECK(f.flow->seq_to_guest == 2000U);
	CHECK(f.flow->max_seq_to_guest == 2000U);

	/* Window update opens window to 2000: sends full 2000 bytes from seq 2000
	 * (no gap) */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 2000, NSTUN_TCP_FLAG_ACK, /*window=*/2000);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 2000U);
	CHECK(frames[0].payload.size() == 2000U);
	CHECK(f.flow->seq_to_guest == 4000U);
	received.insert(received.end(), frames[0].payload.begin(), frames[0].payload.end());

	/* Guest ACKs bytes 2000..4000 and receives final 1000 bytes intact */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 4000, NSTUN_TCP_FLAG_ACK, /*window=*/2000);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 4000U);
	CHECK(frames[0].payload.size() == 1000U);
	CHECK(f.flow->seq_to_guest == 5000U);
	received.insert(received.end(), frames[0].payload.begin(), frames[0].payload.end());

	CHECK(received == expected);
}

/* Fast retransmit fires once on 3rd dup ACK without clobbering SND.MAX, so a
 * subsequent cumulative ACK covering later buffered segments succeeds cleanly. */
static void test_single_retransmit_on_3_dup_acks_and_cumulative_ack_recovery() {
	TcpFixture f;
	f.flow->peer_window = 256 * 1024;
	f.flow->peer_wscale = 4;
	f.flow->tx_buffer.assign(180 * 1024, 'B');

	push_to_guest(&f.ctx, f.flow);
	auto initial = drain_tap_frames(f.tap_fds[1]);
	CHECK(initial.size() >= 3U);
	const size_t first_seg_len = initial[0].payload.size();
	const uint32_t full_end_seq = 1000U + 180U * 1024U;
	CHECK(f.flow->seq_to_guest == full_end_seq);
	CHECK(f.flow->max_seq_to_guest == full_end_seq);

	uint16_t raw_win = 16384; /* 16384 << 4 == 256 KB */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, raw_win);
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, raw_win);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());

	/* 3rd dup ACK retransmits exactly one segment at ack_from_guest */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, raw_win);
	auto rexmit = drain_tap_frames(f.tap_fds[1]);
	CHECK(rexmit.size() == 1U);
	CHECK(rexmit[0].seq == 1000U);
	CHECK(rexmit[0].payload.size() == first_seg_len);
	CHECK(f.flow->max_seq_to_guest == full_end_seq);

	/* 4th and 5th dup ACKs must not re-blast */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, raw_win);
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, raw_win);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());

	/* RTO also sends 1 segment while preserving max_seq_to_guest */
	f.flow->last_rto_activity = 100;
	f.flow->periodic_check(&f.ctx, 102);
	auto rto = drain_tap_frames(f.tap_fds[1]);
	CHECK(rto.size() == 1U);
	CHECK(rto[0].seq == 1000U);
	CHECK(f.flow->max_seq_to_guest == full_end_seq);

	/* Guest merges out-of-order queue and sends cumulative ACK for all 180KB */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, full_end_seq, NSTUN_TCP_FLAG_ACK, raw_win);
	CHECK(f.flow->ack_from_guest == full_end_seq);
	CHECK(f.flow->seq_to_guest == full_end_seq);
	CHECK(f.flow->tx_buffer.empty());
}

/* Host data arriving before the guest's 3rd-handshake ACK must not skip byte 0. */
static void test_byte0_preserved_before_handshake_ack() {
	TcpFixture f;
	f.flow->syn_acked = false;
	f.flow->ack_from_guest = 1000;
	f.flow->seq_to_guest = 1001;
	f.flow->max_seq_to_guest = 1001;

	const std::string reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
	f.flow->tx_buffer.assign(reply.begin(), reply.end());

	/* Host data arrives before guest ACKs SYN-ACK -> held until handshake
	 * completes */
	push_to_guest(&f.ctx, f.flow);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());

	/* Guest sends 3rd-handshake ACK (ack=1001) -> full reply transmitted from
	 * byte 0 */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1001, NSTUN_TCP_FLAG_ACK, 65535);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 1001U);
	std::string got(frames[0].payload.begin(), frames[0].payload.end());
	CHECK(got == reply);
	CHECK(f.flow->syn_acked);
}

/* Partial send(host_fd) in flush_to_host registers EPOLLOUT, compacts rx_buffer
 * and budget, and delivers all bytes intact once the host socket drains. */
static void test_partial_send_registers_epollout_and_compacts_rx_buffer() {
	TcpFixture f;
	int sndbuf = 4096;
	(void)setsockopt(f.host_fds[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
	int rcvbuf = 4096;
	(void)setsockopt(f.host_fds[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

	const size_t total_len = 1024 * 1024;
	bool reserved = f.ctx.tcp_rx_buffer_budget.try_reserve(total_len);
	CHECK(reserved);
	f.flow->rx_buffer.resize(total_len);
	for (size_t i = 0; i < total_len; ++i) {
		f.flow->rx_buffer[i] = static_cast<uint8_t>((i * 31) & 0xff);
	}
	f.flow->rx_sent_offset = 0;
	f.flow->epoll_out_registered = false;

	bool destroyed = flush_to_host(&f.ctx, f.flow);
	CHECK(!destroyed);
	CHECK(f.flow->rx_sent_offset < f.flow->rx_buffer.size());
	CHECK(f.flow->epoll_out_registered);
	CHECK(f.flow->rx_sent_offset < 65536U);
	CHECK(f.ctx.tcp_rx_buffer_budget.used() == f.flow->rx_buffer.size());

	std::vector<uint8_t> received;
	received.reserve(total_len);
	uint8_t tmp[65536];
	bool saw_compaction = false;
	for (int iter = 0; iter < 4096 && received.size() < total_len; ++iter) {
		ssize_t r = recv(f.host_fds[1], tmp, sizeof(tmp), MSG_DONTWAIT);
		if (r > 0) {
			received.insert(received.end(), tmp, tmp + r);
		}
		if (!f.flow->rx_buffer.empty()) {
			bool dead = flush_to_host(&f.ctx, f.flow);
			CHECK(!dead);
			CHECK(f.flow->rx_sent_offset < 65536U);
			CHECK(f.ctx.tcp_rx_buffer_budget.used() == f.flow->rx_buffer.size());
			if (!f.flow->rx_buffer.empty() && f.flow->rx_buffer.size() < total_len) {
				saw_compaction = true;
			}
		}
	}
	CHECK(saw_compaction);
	CHECK(received.size() == total_len);
	for (size_t i = 0; i < total_len; ++i) {
		CHECK(received[i] == static_cast<uint8_t>((i * 31) & 0xff));
	}
	CHECK(f.flow->rx_buffer.empty());
	CHECK(f.flow->rx_sent_offset == 0U);
	CHECK(!f.flow->epoll_out_registered);
	CHECK(f.ctx.tcp_rx_buffer_budget.used() == 0U);
}

/* Lost SYN-ACK is resent on duplicate guest SYN and on RTO; !syn_acked uses 10s
 * connecting stale timeout; RTO handles 32-bit unsigned sequence wraparound. */
static void test_lost_syn_ack_resend_and_wraparound_rto() {
	TcpFixture f;
	f.flow->syn_acked = false;
	f.flow->ack_from_guest = 0xFFFFFFF0U;
	f.flow->seq_to_guest = 0xFFFFFFF1U;
	f.flow->max_seq_to_guest = 0xFFFFFFF1U;
	f.flow->last_active = 100;
	f.flow->last_rto_activity = 100;

	CHECK(!f.flow->is_stale(110));
	CHECK(f.flow->is_stale(111)); /* TCP_TIMEOUT_CONNECTING == 10s */

	uint8_t syn_opts[4] = {TCPOPT_NOP, TCPOPT_WINDOW, TCPOLEN_WINDOW, 7};
	inject_guest_tcp4(&f.ctx, f.key4, 4999, 0, NSTUN_TCP_FLAG_SYN, 65535, nullptr, 0, syn_opts,
	    sizeof(syn_opts));
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK));
	CHECK(frames[0].seq == 0xFFFFFFF0U);
	CHECK(f.flow->peer_wscale == 7U);

	f.flow->last_rto_activity = 100;
	f.flow->periodic_check(&f.ctx, 102);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK));
	CHECK(frames[0].seq == 0xFFFFFFF0U);

	/* 32-bit sequence wraparound RTO: seq_to_guest (0x100) < ack_from_guest
	 * (0xFFFFFF00) */
	f.flow->syn_acked = true;
	f.flow->ack_from_guest = 0xFFFFFF00U;
	f.flow->seq_to_guest = 0x00000100U;
	f.flow->max_seq_to_guest = 0x00000100U;
	f.flow->peer_window = 65535;
	f.flow->tx_buffer.assign(512, 'W');
	f.flow->tx_acked_offset = 0;
	f.flow->last_rto_activity = 100;

	f.flow->periodic_check(&f.ctx, 102);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 0xFFFFFF00U);
	CHECK(frames[0].payload.size() == 512U);
}

/* tap_fd EAGAIN leaving in_flight == 0 must recover on periodic_check() for
 * both data and FIN. */
static void test_tap_fd_eagain_in_flight_zero_recovery() {
	TcpFixture f;
	int buf_sz = 4096;
	(void)setsockopt(f.tap_fds[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
	(void)setsockopt(f.tap_fds[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

	/* Saturate tap_fds[0] until writev() returns EAGAIN */
	std::vector<uint8_t> filler(2048, 0x55);
	while (send(f.tap_fds[0], filler.data(), filler.size(), MSG_DONTWAIT) > 0) {
	}

	f.flow->tx_buffer.assign(1024, 'E');
	push_to_guest(&f.ctx, f.flow);
	/* Initial send failed with EAGAIN: seq_to_guest stayed at ack_from_guest */
	CHECK(f.flow->seq_to_guest == 1000U);
	CHECK(f.flow->max_seq_to_guest == 1000U);

	/* Drain filler from tap_fds[1], then periodic_check() must recover queued
	 * data */
	uint8_t discard[4096];
	while (recv(f.tap_fds[1], discard, sizeof(discard), MSG_DONTWAIT) > 0) {
	}
	f.flow->last_rto_activity = 100;
	f.flow->periodic_check(&f.ctx, 102);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 1000U);
	CHECK(frames[0].payload.size() == 1024U);

	/* ACK data, saturate tap_fd again, trigger host_eof FIN EAGAIN, drain, and
	 * recover */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 2024, NSTUN_TCP_FLAG_ACK, 65535);
	while (send(f.tap_fds[0], filler.data(), filler.size(), MSG_DONTWAIT) > 0) {
	}
	f.flow->host_eof = true;
	push_to_guest(&f.ctx, f.flow);
	CHECK(!f.flow->fin_sent);

	while (recv(f.tap_fds[1], discard, sizeof(discard), MSG_DONTWAIT) > 0) {
	}
	f.flow->last_rto_activity = 100;
	f.flow->periodic_check(&f.ctx, 102);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));
	CHECK(f.flow->fin_sent);
}

/* Idle flow (>= 2s) sending fresh data resets last_rto_activity to avoid
 * immediate spurious RTO. */
static void test_idle_flow_resets_rto_timer_on_new_flight() {
	TcpFixture f;
	time_t now = time(NULL);
	f.flow->last_rto_activity = now - 10;
	f.flow->tx_buffer.assign(512, 'I');

	push_to_guest(&f.ctx, f.flow);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(f.flow->last_rto_activity >= now);

	/* Calling periodic_check(now) immediately must not fire a spurious RTO */
	f.flow->periodic_check(&f.ctx, now);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());
}

/* Inbound retransmitted SYN|ACK keeps unscaled window and resends ACK at ack_from_guest. */
static void test_inbound_retransmitted_syn_ack_resends_ack_unscaled() {
	TcpFixture f;
	f.flow->inbound = true;
	f.flow->peer_wscale = 7;
	f.flow->peer_window = 32768;
	f.flow->seq_from_guest = 5000;
	f.flow->ack_to_guest = 5000;
	/* Simulate data already sent past ack_from_guest (1000) before the guest's
	 * retransmitted SYN|ACK arrives. */
	f.flow->tx_buffer.assign(4096, 'D');
	f.flow->seq_to_guest = 1000 + 4096;
	f.flow->max_seq_to_guest = f.flow->seq_to_guest;

	inject_guest_tcp4(
	    &f.ctx, f.key4, 4999, 1000, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK, 4096);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == NSTUN_TCP_FLAG_ACK);
	CHECK(frames[0].seq == 1000U);
	CHECK(f.flow->seq_to_guest == 1000U + 4096U);
	CHECK(f.flow->peer_window == 4096U); /* Unscaled per RFC 7323 */
}

/* EPOLLHUP with guest_eof and throttled tx_buffer detaches host_fd without
 * truncating response. */
static void test_epollhup_preserves_unsent_tx_buffer_and_detaches_fd() {
	TcpFixture f;
	f.flow->guest_eof = true;
	f.flow->peer_window = 500;
	f.flow->tx_buffer.assign(1500, 'R');

	handle_host_tcp(&f.ctx, f.flow, EPOLLHUP);
	/* Flow must survive with host_fd detached while remaining 1000 bytes + FIN
	 * drain */
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
	CHECK(f.flow->host_fd == -1);
	CHECK(f.ctx.flows_by_fd.empty());

	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].payload.size() == 500U);

	/* Guest ACKs first 500B and opens window -> receives remaining 1000B */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1500, NSTUN_TCP_FLAG_ACK, 4096);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].payload.size() == 1000U);

	/* Guest ACKs remaining 1000B -> receives FIN */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 2500, NSTUN_TCP_FLAG_ACK, 4096);
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));

	/* Guest ACKs FIN -> flow is cleanly destroyed */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 2501, NSTUN_TCP_FLAG_ACK, 4096);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 0U);
}

/* EPOLLHUP with >256KB buffered in kernel receive queue drains every byte
 * across backpressure. */
static void test_epollhup_drains_over_64kb_and_backpressured_response() {
	TcpFixture f;
	/* Enlarge socket buffer and queue 384KB (6 * 64KB, leaving 64KB unread
	 * in the kernel queue past 256KB backpressure) then close. */
	constexpr size_t kTotalBytes = 384 * 1024;
	int sndbuf = 1024 * 1024;
	CHECK(setsockopt(f.host_fds[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == 0);
	CHECK(setsockopt(f.host_fds[0], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf)) == 0);

	std::vector<uint8_t> expected(kTotalBytes);
	for (size_t i = 0; i < kTotalBytes; ++i) {
		expected[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
	}
	size_t written = 0;
	while (written < kTotalBytes) {
		ssize_t n = send(
		    f.host_fds[1], expected.data() + written, kTotalBytes - written, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		CHECK(n > 0);
		written += static_cast<size_t>(n);
	}
	close(f.host_fds[1]);
	f.host_fds[1] = -1;

	/* Guest half-closed and throttled to 4KB window so tx_buffer hits 256KB
	 * backpressure. */
	f.flow->guest_eof = true;
	f.flow->peer_window = 4096;

	/* First epoll wake delivers EPOLLIN|EPOLLHUP: must pause on backpressure
	 * without closing host_fd. */
	handle_host_tcp(&f.ctx, f.flow, EPOLLIN | EPOLLHUP);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
	CHECK(!f.flow->host_eof);
	CHECK(f.flow->epoll_in_disabled);
	CHECK(!f.flow->host_fd_in_epoll);
	CHECK(f.flow->host_fd != -1);
	CHECK(f.flow->tx_buffer.size() < kTotalBytes);

	/* Guest ACKs data in chunks until FIN arrives, pumping epoll whenever
	 * host_fd is re-added. */
	std::vector<uint8_t> received;
	received.reserve(kTotalBytes);
	bool got_fin = false;
	uint32_t next_expected_seq = 1000;
	for (int iter = 0; iter < 512 && !got_fin; ++iter) {
		for (const auto& frame : drain_tap_frames(f.tap_fds[1])) {
			if (!frame.payload.empty()) {
				CHECK(frame.seq == next_expected_seq);
				received.insert(
				    received.end(), frame.payload.begin(), frame.payload.end());
				next_expected_seq += static_cast<uint32_t>(frame.payload.size());
			}
			if (frame.flags & NSTUN_TCP_FLAG_FIN) {
				got_fin = true;
			}
		}
		if (got_fin) {
			break;
		}
		inject_guest_tcp4(
		    &f.ctx, f.key4, 5000, next_expected_seq, NSTUN_TCP_FLAG_ACK, 32768);
		struct epoll_event evs[4];
		int nfds = epoll_wait(f.ctx.epoll_fd, evs, 4, 0);
		for (int i = 0; i < nfds; ++i) {
			if (evs[i].data.fd == f.flow->host_fd) {
				handle_host_tcp(&f.ctx, f.flow, evs[i].events);
			}
		}
	}

	CHECK(got_fin);
	CHECK(received.size() == expected.size());
	CHECK(received == expected);
	CHECK(f.flow->host_eof);
	CHECK(f.flow->host_fd == -1);
}

/* Inbound SYN_SENT -> ESTABLISHED with early host_eof sends FIN and never
 * re-enables EPOLLIN. */
static void test_inbound_syn_ack_after_early_host_eof_does_not_reenable_epoll_in() {
	TcpFixture f;
	f.flow->inbound = true;
	f.flow->state = TcpState::SYN_SENT;
	f.flow->syn_acked = false;
	f.flow->seq_to_guest = 1001;
	f.flow->max_seq_to_guest = 1001;
	f.flow->ack_from_guest = 1000;

	/* Host closes before guest responds with SYN|ACK */
	close(f.host_fds[1]);
	f.host_fds[1] = -1;
	handle_host_tcp(&f.ctx, f.flow, EPOLLIN);
	CHECK(f.flow->host_eof);
	CHECK(f.flow->epoll_in_disabled);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());

	/* Guest completes handshake with SYN|ACK: must ACK, immediately send FIN,
	 * and keep EPOLLIN off */
	inject_guest_tcp4(
	    &f.ctx, f.key4, 4999, 1001, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK, 8192);
	CHECK(f.flow->epoll_in_disabled);
	CHECK(f.flow->fin_sent);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 2U);
	CHECK(frames[0].flags == NSTUN_TCP_FLAG_ACK);
	CHECK(frames[1].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));

	/* Host half-closed flow with live host_fd must keep TCP_TIMEOUT_ESTABLISHED
	 * (3600s) so guest can still finish sending before closing. */
	f.flow->last_active = 1000;
	CHECK(!f.flow->is_stale(1061));
	CHECK(f.flow->is_stale(4601));
}

/* Client (guest) half-close transitions to CLOSE_WAIT with a live host_fd:
 * slow host responses must keep the 3600s timeout until host_eof/host_fd==-1. */
static void test_client_half_close_close_wait_keeps_established_timeout() {
	TcpFixture f;
	inject_guest_tcp4(&f.ctx, f.key4, f.flow->ack_to_guest, f.flow->seq_to_guest,
	    NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 8192);
	CHECK(f.flow->state == TcpState::CLOSE_WAIT);
	CHECK(f.flow->host_fd != -1);
	CHECK(!f.flow->host_eof);
	(void)drain_tap_frames(f.tap_fds[1]);

	f.flow->last_active = 1000;
	CHECK(!f.flow->is_stale(1061));
	CHECK(!f.flow->is_stale(4600));
	CHECK(f.flow->is_stale(4601));

	/* Once the host also sends EOF, CLOSE_WAIT falls back to TCP_TIMEOUT_FIN
	 * (60s). */
	f.flow->host_eof = true;
	CHECK(!f.flow->is_stale(1060));
	CHECK(f.flow->is_stale(1061));
}

/* Half-closed live flows keep 3600s timeout; detached flows expire at 60s and
 * GC emits RST|ACK instead of silently black-holing the guest. */
static void test_half_closed_flow_stale_timeout_and_gc_rst() {
	TcpFixture f;
	f.flow->host_eof = true;
	f.flow->last_active = 1000;
	/* Live host_fd (guest can still finish sending): 3600s timeout */
	CHECK(!f.flow->is_stale(1061));
	CHECK(f.flow->is_stale(4601));

	/* Detached host_fd == -1 (both host directions dead on EPOLLHUP): 60s */
	CHECK(epoll_ctl(f.ctx.epoll_fd, EPOLL_CTL_DEL, f.flow->host_fd, nullptr) == 0);
	f.ctx.flows_by_fd.erase(f.flow->host_fd);
	close(f.flow->host_fd);
	f.flow->host_fd = -1;
	f.flow->host_fd_in_epoll = false;
	CHECK(!f.flow->is_stale(1050));
	CHECK(f.flow->is_stale(1061));

	/* GC destroy() on established stale flow must send RST|ACK to guest */
	f.flow->destroy(&f.ctx);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 0U);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));
}

/* Concurrent paced host->guest download (with zero-window pauses, dup ACKs,
 * and persist probes) alongside a guest->host upload hitting host EAGAIN and
 * rx_buffer compaction completes cleanly with no retransmit storm. */
static void test_paced_download_with_concurrent_upload_no_retransmit_storm() {
	TcpFixture f;
	constexpr size_t kDownloadBytes = 512 * 1024;
	constexpr size_t kUploadBytes = 128 * 1024;

	/* Flow A (fixture flow, guest port 40000): paced download with wscale=4 */
	f.flow->peer_wscale = 4;
	f.flow->peer_window = 16384;
	std::vector<uint8_t> expected_dl(kDownloadBytes);
	for (size_t i = 0; i < kDownloadBytes; ++i) {
		expected_dl[i] = static_cast<uint8_t>((i * 17 + 3) & 0xff);
	}
	size_t dl_fed = 0;

	/* Flow B (second concurrent flow, guest port 40001): upload through small
	 * host socket buffer to force EAGAIN + EPOLLOUT + rx_buffer compaction */
	int host_b_fds[2] = {-1, -1};
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, host_b_fds) == 0);
	int small_buf = 16384;
	(void)setsockopt(host_b_fds[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf));
	(void)setsockopt(host_b_fds[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));

	FlowKey4 key_b = f.key4;
	key_b.sport = htons(40001);
	auto flow_b_ptr = std::make_unique<TcpFlow>();
	TcpFlow* flow_b = flow_b_ptr.get();
	flow_b->host_fd = host_b_fds[0];
	flow_b->host_fd_in_epoll = true;
	flow_b->is_ipv6 = false;
	flow_b->key4 = key_b;
	flow_b->state = TcpState::ESTABLISHED;
	flow_b->syn_acked = true;
	flow_b->seq_to_guest = 2000;
	flow_b->max_seq_to_guest = 2000;
	flow_b->ack_from_guest = 2000;
	flow_b->seq_from_guest = 9000;
	flow_b->ack_to_guest = 9000;
	flow_b->peer_window = 65535;
	flow_b->last_active = time(NULL);
	flow_b->last_rto_activity = flow_b->last_active;

	struct epoll_event ev_b = {};
	ev_b.events = EPOLLIN | EPOLLERR | EPOLLHUP;
	ev_b.data.fd = flow_b->host_fd;
	CHECK(epoll_ctl(f.ctx.epoll_fd, EPOLL_CTL_ADD, flow_b->host_fd, &ev_b) == 0);
	f.ctx.flows_by_fd[flow_b->host_fd] = flow_b;
	f.ctx.ipv4_tcp_flows_by_key[key_b] = std::move(flow_b_ptr);

	std::vector<uint8_t> expected_ul(kUploadBytes);
	for (size_t i = 0; i < kUploadBytes; ++i) {
		expected_ul[i] = static_cast<uint8_t>((i * 29 + 11) & 0xff);
	}
	size_t ul_sent = 0;
	bool ul_fin_sent = false;
	uint32_t ul_seq = 9000;
	std::vector<uint8_t> got_ul;
	got_ul.reserve(kUploadBytes);
	bool ul_eof = false;

	std::vector<uint8_t> got_dl;
	got_dl.reserve(kDownloadBytes);
	bool dl_fin = false;
	bool dl_fin_acked = false;
	uint32_t dl_next_seq = 1000;
	size_t dl_wire_bytes = 0;
	size_t rst_count = 0;
	bool saw_epollout = false;
	bool saw_rx_backlog_over_64k = false;

	for (int tick = 0; tick < 2000 && (!dl_fin || !ul_eof); ++tick) {
		/* 1. Feed host download chunks into Flow A */
		if (dl_fed < kDownloadBytes && f.host_fds[1] != -1) {
			size_t chunk = std::min<size_t>(32768, kDownloadBytes - dl_fed);
			ssize_t n = send(f.host_fds[1], expected_dl.data() + dl_fed, chunk,
			    MSG_DONTWAIT | MSG_NOSIGNAL);
			if (n > 0) {
				dl_fed += static_cast<size_t>(n);
				if (dl_fed == kDownloadBytes) {
					close(f.host_fds[1]);
					f.host_fds[1] = -1;
				}
			}
		}

		/* 2. Pump host epoll events (both Flow A EPOLLIN and Flow B EPOLLOUT) */
		struct epoll_event evs[8];
		int nfds = epoll_wait(f.ctx.epoll_fd, evs, 8, 0);
		for (int i = 0; i < nfds; ++i) {
			auto it = f.ctx.flows_by_fd.find(evs[i].data.fd);
			if (it != f.ctx.flows_by_fd.end()) {
				it->second->handle_host_event(
				    &f.ctx, evs[i].data.fd, evs[i].events);
			}
		}

		/* 3. Drain frames emitted to guest on shared tap_fd */
		for (const auto& frame : drain_tap_frames(f.tap_fds[1])) {
			if (frame.flags & NSTUN_TCP_FLAG_RST) {
				rst_count++;
			}
			if (frame.dport == 40000) {
				dl_wire_bytes += frame.payload.size();
				if (!frame.payload.empty() && frame.seq == dl_next_seq) {
					got_dl.insert(got_dl.end(), frame.payload.begin(),
					    frame.payload.end());
					dl_next_seq += static_cast<uint32_t>(frame.payload.size());
				}
				if ((frame.flags & NSTUN_TCP_FLAG_FIN) &&
				    frame.seq == dl_next_seq) {
					dl_fin = true;
					dl_next_seq++;
				}
			}
		}

		/* 4. Flow A paced guest ACKs: exercise zero-window hold-off + persist
		 * probes (tick%10==3), non-zero duplicate ACKs (tick%10==6), and steady
		 * 16KB window progress. */
		if (!dl_fin) {
			if (tick % 10 == 3) {
				inject_guest_tcp4(
				    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 0);
				inject_guest_tcp4(
				    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 0);
				f.flow->last_rto_activity = 100;
				f.flow->periodic_check(&f.ctx, 103);
			} else if (tick % 10 == 6) {
				inject_guest_tcp4(
				    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 1024);
				inject_guest_tcp4(
				    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 1024);
			} else {
				/* 1024 << 4 == 16384B window */
				inject_guest_tcp4(
				    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 1024);
			}
		} else if (!dl_fin_acked) {
			inject_guest_tcp4(
			    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 1024);
			dl_fin_acked = true;
		}

		/* 5. Flow B concurrent guest->host upload in 8KB chunks (faster than host
		 * drain so EAGAIN, EPOLLOUT, >64KB rx_buffer compaction, and deferred
		 * SHUT_WR all fire concurrently with Flow A). */
		if (ul_sent < kUploadBytes) {
			size_t seg = std::min<size_t>(8192, kUploadBytes - ul_sent);
			inject_guest_tcp4(&f.ctx, key_b, ul_seq, 2000,
			    NSTUN_TCP_FLAG_ACK | NSTUN_TCP_FLAG_PSH, 65535,
			    expected_ul.data() + ul_sent, seg);
			ul_seq += static_cast<uint32_t>(seg);
			ul_sent += seg;
			if (flow_b->epoll_out_registered) {
				saw_epollout = true;
			}
			if (flow_b->rx_buffer.size() > 65536) {
				saw_rx_backlog_over_64k = true;
			}
		} else if (!ul_fin_sent) {
			inject_guest_tcp4(&f.ctx, key_b, ul_seq, 2000,
			    NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 65535);
			ul_seq++;
			ul_fin_sent = true;
		}

		/* 6. Slowly drain host reader on Flow B while upload is active so EAGAIN
		 * and rx_buffer backpressure fire, then drain steadily after FIN. */
		if (!ul_eof && (ul_fin_sent || tick % 4 == 0)) {
			uint8_t rbuf[4096];
			ssize_t rn = recv(host_b_fds[1], rbuf, sizeof(rbuf), MSG_DONTWAIT);
			if (rn > 0) {
				got_ul.insert(got_ul.end(), rbuf, rbuf + rn);
			} else if (rn == 0) {
				ul_eof = true;
			}
		}
	}

	close(host_b_fds[1]);
	CHECK(rst_count == 0U);
	CHECK(saw_epollout);
	CHECK(saw_rx_backlog_over_64k);
	CHECK(dl_fin);
	CHECK(got_dl.size() == expected_dl.size());
	CHECK(got_dl == expected_dl);
	/* Wire bytes on Flow A must stay near 1x payload (no retransmit storm) */
	CHECK(dl_wire_bytes <= kDownloadBytes + kDownloadBytes / 20);
	CHECK(ul_eof);
	CHECK(got_ul.size() == expected_ul.size());
	CHECK(got_ul == expected_ul);
	CHECK(f.ctx.tcp_rx_buffer_budget.used() == 0U);
}

/* Flow with BOTH >256KB host->guest backlog (causing EPOLLHUP detach under
 * backpressure) AND pending guest->host rx_buffer must re-arm EPOLLOUT when
 * guest ACKs drop tx_buffer below TCP_TX_BUFFER_RESUME, completing both
 * directions without deadlock or spin. */
static void test_epollhup_bidirectional_backpressure_rearms_epollout_no_deadlock() {
	TcpFixture f;
	constexpr size_t kHostToGuestBytes = 384 * 1024;
	constexpr size_t kGuestToHostBytes = 256 * 1024;

	/* Large host->guest direction buffer (for 384KB response, leaving 64KB
	 * unread in the kernel queue past 256KB backpressure), small guest->host
	 * direction buffer (to force EAGAIN + pending rx_buffer). */
	int big_buf = 1024 * 1024;
	int small_buf = 4096;
	CHECK(setsockopt(f.host_fds[1], SOL_SOCKET, SO_SNDBUF, &big_buf, sizeof(big_buf)) == 0);
	CHECK(setsockopt(f.host_fds[0], SOL_SOCKET, SO_RCVBUF, &big_buf, sizeof(big_buf)) == 0);
	CHECK(setsockopt(f.host_fds[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf)) == 0);
	CHECK(setsockopt(f.host_fds[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf)) == 0);

	std::vector<uint8_t> expected_dl(kHostToGuestBytes);
	for (size_t i = 0; i < kHostToGuestBytes; ++i) {
		expected_dl[i] = static_cast<uint8_t>((i * 31 + 7) & 0xff);
	}
	size_t dl_written = 0;
	while (dl_written < kHostToGuestBytes) {
		ssize_t n = send(f.host_fds[1], expected_dl.data() + dl_written,
		    kHostToGuestBytes - dl_written, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		CHECK(n > 0);
		dl_written += static_cast<size_t>(n);
	}
	/* Peer finished writing host->guest response while keeping its read end open
	 * to consume the pending guest->host upload. */
	CHECK(shutdown(f.host_fds[1], SHUT_WR) == 0);

	/* Populate pending guest->host rx_buffer and hit EAGAIN to arm EPOLLOUT. */
	std::vector<uint8_t> expected_ul(kGuestToHostBytes);
	for (size_t i = 0; i < kGuestToHostBytes; ++i) {
		expected_ul[i] = static_cast<uint8_t>((i * 23 + 5) & 0xff);
	}
	CHECK(f.ctx.tcp_rx_buffer_budget.try_reserve(kGuestToHostBytes));
	f.flow->rx_buffer = expected_ul;
	f.flow->rx_sent_offset = 0;
	f.flow->epoll_out_registered = false;

	CHECK(!flush_to_host(&f.ctx, f.flow));
	CHECK(f.flow->rx_sent_offset < f.flow->rx_buffer.size());
	CHECK(f.flow->epoll_out_registered);
	CHECK(f.flow->host_fd_in_epoll);
	(void)drain_tap_frames(f.tap_fds[1]);

	/* Throttle guest window so EPOLLIN|EPOLLHUP pauses on >256KB tx_buffer
	 * backpressure and detaches host_fd from epoll. */
	f.flow->peer_window = 4096;
	handle_host_tcp(&f.ctx, f.flow, EPOLLIN | EPOLLHUP);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
	CHECK(!f.flow->host_eof);
	CHECK(f.flow->epoll_in_disabled);
	CHECK(!f.flow->host_fd_in_epoll);
	CHECK(f.flow->host_fd != -1);
	CHECK(f.flow->tx_buffer.size() < kHostToGuestBytes);
	CHECK(f.flow->rx_sent_offset < f.flow->rx_buffer.size());

	/* Phase 1: guest ACKs tx_buffer below TCP_TX_BUFFER_RESUME (128KB) before
	 * host_fds[1] reads any upload data; host_fd must re-enter epoll with
	 * EPOLLOUT re-armed. */
	std::vector<uint8_t> received_dl;
	received_dl.reserve(kHostToGuestBytes);
	bool got_fin = false;
	uint32_t dl_next_seq = 1000;
	for (int iter = 0; iter < 64 && !f.flow->host_fd_in_epoll; ++iter) {
		for (const auto& frame : drain_tap_frames(f.tap_fds[1])) {
			if (!frame.payload.empty()) {
				CHECK(frame.seq == dl_next_seq);
				received_dl.insert(
				    received_dl.end(), frame.payload.begin(), frame.payload.end());
				dl_next_seq += static_cast<uint32_t>(frame.payload.size());
			}
			if (frame.flags & NSTUN_TCP_FLAG_FIN) {
				got_fin = true;
			}
		}
		inject_guest_tcp4(&f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 32768);
	}
	CHECK(f.flow->host_fd_in_epoll);
	CHECK(!f.flow->epoll_in_disabled);
	CHECK(f.flow->epoll_out_registered);

	/* Phase 2: pump EPOLLIN to consume host EOF while upload buffer is still
	 * full, then verify epoll does not spin while waiting for peer to read. */
	for (int iter = 0; iter < 8 && !f.flow->host_eof; ++iter) {
		struct epoll_event evs[4];
		int nfds = epoll_wait(f.ctx.epoll_fd, evs, 4, 0);
		for (int i = 0; i < nfds; ++i) {
			if (evs[i].data.fd == f.flow->host_fd) {
				handle_host_tcp(&f.ctx, f.flow, evs[i].events);
			}
		}
	}
	CHECK(f.flow->host_eof);
	CHECK(f.flow->epoll_in_disabled);
	CHECK(f.flow->epoll_out_registered);
	{
		struct epoll_event evs[4];
		CHECK(epoll_wait(f.ctx.epoll_fd, evs, 4, 0) == 0);
	}

	/* Phase 3: host peer reads upload and guest finishes ACKing download. Only
	 * kernel-delivered EPOLLOUT wakes flush_to_host. */
	std::vector<uint8_t> received_ul;
	received_ul.reserve(kGuestToHostBytes);
	bool saw_epollout_wake = false;
	for (int iter = 0; iter < 4096 && (!got_fin || received_ul.size() < kGuestToHostBytes);
	    ++iter) {
		uint8_t rbuf[8192];
		ssize_t rn = recv(f.host_fds[1], rbuf, sizeof(rbuf), MSG_DONTWAIT);
		if (rn > 0) {
			received_ul.insert(received_ul.end(), rbuf, rbuf + rn);
		}

		struct epoll_event evs[4];
		int nfds = epoll_wait(f.ctx.epoll_fd, evs, 4, 0);
		for (int i = 0; i < nfds; ++i) {
			if (evs[i].data.fd == f.flow->host_fd) {
				if (evs[i].events & EPOLLOUT) {
					saw_epollout_wake = true;
				}
				handle_host_tcp(&f.ctx, f.flow, evs[i].events);
			}
		}

		for (const auto& frame : drain_tap_frames(f.tap_fds[1])) {
			if (!frame.payload.empty()) {
				CHECK(frame.seq == dl_next_seq);
				received_dl.insert(
				    received_dl.end(), frame.payload.begin(), frame.payload.end());
				dl_next_seq += static_cast<uint32_t>(frame.payload.size());
			}
			if (frame.flags & NSTUN_TCP_FLAG_FIN) {
				got_fin = true;
			}
		}

		if (!got_fin) {
			inject_guest_tcp4(
			    &f.ctx, f.key4, 5000, dl_next_seq, NSTUN_TCP_FLAG_ACK, 32768);
		}
	}

	CHECK(saw_epollout_wake);
	CHECK(got_fin);
	CHECK(received_dl == expected_dl);
	CHECK(received_ul == expected_ul);
	CHECK(f.flow->rx_buffer.empty());
	CHECK(f.flow->rx_sent_offset == 0U);
	CHECK(!f.flow->epoll_out_registered);
	CHECK(f.ctx.tcp_rx_buffer_budget.used() == 0U);
}

/* Destroying a flow that already completed a clean 4-way close (syn_acked,
 * fin_acked, guest_eof, guest_fin_acked) must not emit a spurious RST|ACK frame. */
static void test_clean_four_way_close_destroy_emits_no_spurious_rst() {
	for (TcpState state : {TcpState::CLOSE_WAIT, TcpState::CLOSING}) {
		TcpFixture f;
		f.flow->state = state;
		f.flow->syn_acked = true;
		f.flow->host_eof = true;
		f.flow->guest_eof = true;
		f.flow->guest_fin_acked = true;
		f.flow->fin_sent = true;
		f.flow->fin_acked = true;

		f.flow->destroy(&f.ctx);
		CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 0U);
		CHECK(f.ctx.flows_by_fd.empty());
		CHECK(drain_tap_frames(f.tap_fds[1]).empty());
	}
}

/* When a peer writes >64KB (128KB) to a TCP socket and immediately resets it
 * so epoll delivers EPOLLIN | EPOLLERR | EPOLLHUP with SO_ERROR pending, all
 * buffered response bytes must be drained before any error teardown. */
static void test_epoll_in_err_hup_drains_buffered_response() {
	TcpFixture f;
	constexpr size_t kTotalBytes = 128 * 1024;

	int tap_buf = 512 * 1024;
	(void)setsockopt(f.tap_fds[0], SOL_SOCKET, SO_SNDBUF, &tap_buf, sizeof(tap_buf));
	(void)setsockopt(f.tap_fds[1], SOL_SOCKET, SO_RCVBUF, &tap_buf, sizeof(tap_buf));

	int sock_buf = 512 * 1024;
	int listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(listen_fd >= 0);
	int opt = 1;
	(void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
	(void)setsockopt(listen_fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
	(void)setsockopt(listen_fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));

	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr.sin_port = 0;
	CHECK(bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
	CHECK(listen(listen_fd, 4) == 0);
	socklen_t addr_len = sizeof(addr);
	CHECK(getsockname(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), &addr_len) == 0);

	int client_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(client_fd >= 0);
	(void)setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
	(void)setsockopt(client_fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
	int rc = 0;
	do {
		rc = connect(client_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
	} while (rc < 0 && errno == EINTR);
	CHECK(rc == 0);

	int server_fd = -1;
	do {
		server_fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
	} while (server_fd < 0 && errno == EINTR);
	CHECK(server_fd >= 0);
	close(listen_fd);

	int flags = fcntl(client_fd, F_GETFL, 0);
	CHECK(flags >= 0);
	CHECK(fcntl(client_fd, F_SETFL, flags | O_NONBLOCK) == 0);

	struct timeval snd_tv = {};
	snd_tv.tv_sec = 5;
	(void)setsockopt(server_fd, SOL_SOCKET, SO_SNDTIMEO, &snd_tv, sizeof(snd_tv));

	/* Swap fixture flow's host_fd from unix socketpair to the loopback TCP socket */
	CHECK(epoll_ctl(f.ctx.epoll_fd, EPOLL_CTL_DEL, f.flow->host_fd, nullptr) == 0);
	f.ctx.flows_by_fd.erase(f.flow->host_fd);
	close(f.flow->host_fd);
	f.flow->host_fd = client_fd;

	struct epoll_event ev = {};
	ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
	ev.data.fd = client_fd;
	CHECK(epoll_ctl(f.ctx.epoll_fd, EPOLL_CTL_ADD, client_fd, &ev) == 0);
	f.flow->host_fd_in_epoll = true;
	f.ctx.flows_by_fd[client_fd] = f.flow;

	std::vector<uint8_t> expected(kTotalBytes);
	for (size_t i = 0; i < kTotalBytes; ++i) {
		expected[i] = static_cast<uint8_t>((i * 41 + 13) & 0xff);
	}
	size_t written = 0;
	while (written < kTotalBytes) {
		ssize_t n =
		    send(server_fd, expected.data() + written, kTotalBytes - written, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		CHECK(n > 0);
		written += static_cast<size_t>(n);
	}

	/* Wait until all 128KB has arrived in client_fd's kernel receive queue */
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
	int avail = 0;
	for (;;) {
		CHECK(ioctl(client_fd, FIONREAD, &avail) == 0);
		if (avail >= 0 && static_cast<size_t>(avail) >= kTotalBytes) {
			break;
		}
		CHECK(std::chrono::steady_clock::now() < deadline);
		(void)poll(nullptr, 0, 1);
	}

	/* Trigger active TCP RST so client_fd gets SO_ERROR=ECONNRESET alongside
	 * the 128KB already buffered in its receive queue. */
	struct linger lg = {};
	lg.l_onoff = 1;
	lg.l_linger = 0;
	CHECK(setsockopt(server_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
	close(server_fd);

	/* Wait until kernel delivers EPOLLIN together with EPOLLERR */
	struct epoll_event got_ev = {};
	for (;;) {
		int nfds = epoll_wait(f.ctx.epoll_fd, &got_ev, 1, 100);
		if (nfds < 0 && errno == EINTR) {
			continue;
		}
		if (nfds == 1 && got_ev.data.fd == client_fd && (got_ev.events & EPOLLIN) &&
		    (got_ev.events & EPOLLERR) != 0) {
			break;
		}
		CHECK(std::chrono::steady_clock::now() < deadline);
		(void)poll(nullptr, 0, 1);
	}

	f.flow->peer_window = 256 * 1024;
	handle_host_tcp(&f.ctx, f.flow, got_ev.events);

	std::vector<uint8_t> received;
	received.reserve(kTotalBytes);
	uint32_t next_seq = 1000;
	bool saw_rst = false;
	for (const auto& frame : drain_tap_frames(f.tap_fds[1])) {
		if (frame.flags & NSTUN_TCP_FLAG_RST) {
			saw_rst = true;
			continue;
		}
		if (!frame.payload.empty()) {
			CHECK(!saw_rst);
			CHECK(frame.seq == next_seq);
			received.insert(received.end(), frame.payload.begin(), frame.payload.end());
			next_seq += static_cast<uint32_t>(frame.payload.size());
		}
	}

	CHECK(received.size() == kTotalBytes);
	CHECK(received == expected);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 0U);
	CHECK(saw_rst);
}

/* Simultaneous close where tap_fd EAGAIN drops the ACK for the guest's FIN
 * must preserve the flow until the guest FIN ACK is sent instead of silently
 * destroying the flow when the guest ACKs our FIN. */
static void test_simultaneous_close_tap_eagain_preserves_guest_fin_ack() {
	const uint32_t guest_fin_seq = 5000;
	const auto saturate_tap = [](int write_fd) {
		std::vector<uint8_t> filler(2048, 0x55);
		for (;;) {
			ssize_t n = send(write_fd, filler.data(), filler.size(), MSG_DONTWAIT);
			if (n < 0 && errno == EINTR) {
				continue;
			}
			if (n <= 0) {
				CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
				break;
			}
		}
	};
	const auto drain_raw_tap = [](int read_fd) {
		uint8_t discard[4096];
		for (;;) {
			ssize_t n = recv(read_fd, discard, sizeof(discard), MSG_DONTWAIT);
			if (n < 0 && errno == EINTR) {
				continue;
			}
			if (n <= 0) {
				break;
			}
		}
	};
	const auto has_guest_fin_ack = [&](const std::vector<CapturedTcpFrame>& frames) {
		bool saw_ack = false;
		for (const auto& frame : frames) {
			CHECK((frame.flags & NSTUN_TCP_FLAG_RST) == 0U);
			if (frame.flags == NSTUN_TCP_FLAG_ACK && frame.ack == guest_fin_seq + 1U) {
				saw_ack = true;
			}
		}
		return saw_ack;
	};

	/* Case 1: Guest sends duplicate FIN|ACK ACKing our FIN after tap_fd
	 * becomes writable again. */
	{
		TcpFixture f;
		int buf_sz = 4096;
		(void)setsockopt(f.tap_fds[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
		(void)setsockopt(f.tap_fds[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

		f.flow->host_eof = true;
		push_to_guest(&f.ctx, f.flow);
		auto frames = drain_tap_frames(f.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));
		CHECK(f.flow->fin_sent);
		CHECK(!f.flow->fin_acked);
		CHECK(f.flow->max_seq_to_guest == f.flow->seq_to_guest);
		const uint32_t host_fin_ack = f.flow->max_seq_to_guest;

		saturate_tap(f.tap_fds[0]);

		inject_guest_tcp4(&f.ctx, f.key4, guest_fin_seq, host_fin_ack - 1U,
		    NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 65535);
		CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
		CHECK(f.flow->guest_eof);
		CHECK(!f.flow->guest_fin_acked);
		CHECK(f.flow->ack_to_guest == guest_fin_seq + 1U);

		drain_raw_tap(f.tap_fds[1]);

		inject_guest_tcp4(&f.ctx, f.key4, guest_fin_seq, host_fin_ack,
		    NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 65535);
		CHECK(has_guest_fin_ack(drain_tap_frames(f.tap_fds[1])));
		CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 0U);
	}

	/* Case 2: Guest sends plain ACK for our FIN after tap_fd recovers. */
	{
		TcpFixture f;
		int buf_sz = 4096;
		(void)setsockopt(f.tap_fds[0], SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
		(void)setsockopt(f.tap_fds[1], SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

		f.flow->host_eof = true;
		push_to_guest(&f.ctx, f.flow);
		auto frames = drain_tap_frames(f.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));
		CHECK(f.flow->fin_sent);
		CHECK(!f.flow->fin_acked);
		CHECK(f.flow->max_seq_to_guest == f.flow->seq_to_guest);
		const uint32_t host_fin_ack = f.flow->max_seq_to_guest;

		saturate_tap(f.tap_fds[0]);

		inject_guest_tcp4(&f.ctx, f.key4, guest_fin_seq, host_fin_ack - 1U,
		    NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 65535);
		CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
		CHECK(f.flow->guest_eof);
		CHECK(!f.flow->guest_fin_acked);
		CHECK(f.flow->ack_to_guest == guest_fin_seq + 1U);

		drain_raw_tap(f.tap_fds[1]);

		inject_guest_tcp4(
		    &f.ctx, f.key4, guest_fin_seq + 1U, host_fin_ack, NSTUN_TCP_FLAG_ACK, 65535);
		bool got_ack = has_guest_fin_ack(drain_tap_frames(f.tap_fds[1]));
		CHECK(got_ack || f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);

		if (!got_ack) {
			CHECK(f.flow->fin_acked);
			CHECK(!f.flow->guest_fin_acked);
			f.flow->last_rto_activity = 100;
			f.flow->periodic_check(&f.ctx, 102);
			got_ack = has_guest_fin_ack(drain_tap_frames(f.tap_fds[1]));
		}
		CHECK(got_ack);
		CHECK(f.flow->guest_fin_acked);
	}
}

/* Puts a real TCP connection in place of the fixture's socketpair and returns the peer's end */
static int use_loopback_tcp(TcpFixture* f) {
	int listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(listen_fd >= 0);
	struct sockaddr_in addr = INIT_SOCKADDR_IN(AF_INET);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
	CHECK(listen(listen_fd, 1) == 0);
	socklen_t len = sizeof(addr);
	CHECK(getsockname(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), &len) == 0);

	int host_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(host_fd >= 0);
	CHECK(connect(host_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
	int peer_fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
	CHECK(peer_fd >= 0);
	close(listen_fd);

	CHECK(dup3(host_fd, f->flow->host_fd, O_CLOEXEC) == f->flow->host_fd);
	close(host_fd);
	return peer_fd;
}

/* A guest that resets its connection must not look like one that finished it */
static void test_guest_rst_resets_the_host_side() {
	TcpFixture f;
	int peer_fd = use_loopback_tcp(&f);
	const uint8_t data[] = "half";
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_ACK, 65535, data, 4);
	inject_guest_tcp4(
	    &f.ctx, f.key4, 5004, 1000, NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK, 65535);
	CHECK(f.ctx.ipv4_tcp_flows_by_key.empty());

	char buf[8];
	CHECK(recv(peer_fd, buf, sizeof(buf), 0) == 4);
	CHECK(recv(peer_fd, buf, sizeof(buf), 0) == -1 && errno == ECONNRESET);
	close(peer_fd);
}

/* A guest that finished before its connection goes away did send everything */
static void test_guest_fin_stays_a_fin() {
	TcpFixture f;
	int peer_fd = use_loopback_tcp(&f);
	inject_guest_tcp4(
	    &f.ctx, f.key4, 5000, 1000, NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK, 65535);
	tcp_destroy_flow(&f.ctx, f.flow);

	char buf[8];
	CHECK(recv(peer_fd, buf, sizeof(buf), 0) == 0);
	close(peer_fd);
}

/* Keepalive probes and a SYN that meets an open flow are answered with the current ACK. Ordinary
 * ACKs are not, or the two sides would never stop. */
static void test_segments_outside_the_window_are_acked() {
	TcpFixture f;
	const struct {
		uint32_t seq;
		uint32_t ack;
		uint8_t flags;
		size_t answers;
	} cases[] = {
	    {4999, 1000, NSTUN_TCP_FLAG_ACK, 1}, /* keepalive probe */
	    {77777, 0, NSTUN_TCP_FLAG_SYN, 1},	 /* new connection, same ports */
	    {5000, 0, NSTUN_TCP_FLAG_SYN, 1},
	    {5000, 1000, NSTUN_TCP_FLAG_ACK, 0}, /* next in order */
	};
	for (const auto& c : cases) {
		inject_guest_tcp4(&f.ctx, f.key4, c.seq, c.ack, c.flags, 65535);
		auto frames = drain_tap_frames(f.tap_fds[1]);
		CHECK(frames.size() == c.answers);
		for (const auto& frame : frames) {
			CHECK(frame.flags == NSTUN_TCP_FLAG_ACK);
			CHECK(frame.seq == 1000U);
			CHECK(frame.ack == 5000U);
			CHECK(frame.payload.empty());
		}
		CHECK(f.ctx.ipv4_tcp_flows_by_key.size() == 1U);
	}
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_window_respect_and_zero_window_probe();
	test_single_retransmit_on_3_dup_acks_and_cumulative_ack_recovery();
	test_byte0_preserved_before_handshake_ack();
	test_partial_send_registers_epollout_and_compacts_rx_buffer();
	test_lost_syn_ack_resend_and_wraparound_rto();
	test_tap_fd_eagain_in_flight_zero_recovery();
	test_idle_flow_resets_rto_timer_on_new_flight();
	test_inbound_retransmitted_syn_ack_resends_ack_unscaled();
	test_epollhup_preserves_unsent_tx_buffer_and_detaches_fd();
	test_epollhup_drains_over_64kb_and_backpressured_response();
	test_inbound_syn_ack_after_early_host_eof_does_not_reenable_epoll_in();
	test_client_half_close_close_wait_keeps_established_timeout();
	test_half_closed_flow_stale_timeout_and_gc_rst();
	test_paced_download_with_concurrent_upload_no_retransmit_storm();
	test_epollhup_bidirectional_backpressure_rearms_epollout_no_deadlock();
	test_clean_four_way_close_destroy_emits_no_spurious_rst();
	test_epoll_in_err_hup_drains_buffered_response();
	test_simultaneous_close_tap_eagain_preserves_guest_fin_ack();
	test_guest_rst_resets_the_host_side();
	test_guest_fin_stays_a_fin();
	test_segments_outside_the_window_are_acked();
	return 0;
}
