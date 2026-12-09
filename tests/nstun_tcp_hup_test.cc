/* Regression tests for nstun TCP host hangup handling under tx_buffer
 * backpressure. A peer reset arriving while host reads are paused must be
 * serviced once: the fd is detached from epoll instead of being re-polled
 * forever, and because that wakeup moves nothing forward it must not restart
 * the flow's idle timer, so garbage_collect() can still reap a hung-up flow
 * that the guest refuses to drain. Host events that do make progress keep
 * refreshing the timer. The peer is a real loopback TCP socket. */

#include <arpa/inet.h>
#include <dirent.h>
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
#include <time.h>
#include <unistd.h>

#include <chrono>
#include <memory>
#include <span>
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

constexpr auto kDeadline = std::chrono::seconds(5);

struct CapturedTcpFrame {
	uint32_t seq = 0;
	uint8_t flags = 0;
	size_t payload_len = 0;
};

static std::vector<CapturedTcpFrame> drain_tap_frames(int read_fd) {
	std::vector<CapturedTcpFrame> frames;
	uint8_t buf[NSTUN_MTU + 64];
	for (;;) {
		ssize_t n = recv(read_fd, buf, sizeof(buf), MSG_DONTWAIT);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n <= 0) {
			break;
		}
		CHECK(static_cast<size_t>(n) >= sizeof(ip4_hdr) + sizeof(tcp_hdr));
		const auto* ip = reinterpret_cast<const ip4_hdr*>(buf);
		CHECK((ip->ihl_version >> 4) == 4);
		CHECK(ip->protocol == IPPROTO_TCP);
		size_t ip_len = static_cast<size_t>(ip->ihl_version & 0x0f) * 4;
		CHECK(static_cast<size_t>(n) >= ip_len + sizeof(tcp_hdr));
		const auto* tcp = reinterpret_cast<const tcp_hdr*>(buf + ip_len);
		size_t tcp_len = static_cast<size_t>(tcp_doff(tcp)) * 4;
		CHECK(static_cast<size_t>(n) >= ip_len + tcp_len);
		CapturedTcpFrame frame;
		frame.seq = ntohl(tcp->seq);
		frame.flags = tcp->flags;
		frame.payload_len = static_cast<size_t>(n) - ip_len - tcp_len;
		frames.push_back(frame);
	}
	return frames;
}

static void inject_guest_tcp4(
    Context* ctx, const FlowKey4& key4, uint32_t seq, uint32_t ack, uint8_t flags) {
	std::vector<uint8_t> pkt(sizeof(ip4_hdr) + sizeof(tcp_hdr), 0);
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
	tcp->window = htons(65535);

	pseudo_hdr4 phdr = {
	    .saddr = key4.saddr4,
	    .daddr = key4.daddr4,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(static_cast<uint16_t>(sizeof(tcp_hdr))),
	};
	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(tcp, sizeof(tcp_hdr), sum);
	tcp->check = finalize_checksum(sum);

	handle_tcp4(ctx, ip,
	    std::span<const uint8_t>(pkt.data() + sizeof(ip4_hdr), pkt.size() - sizeof(ip4_hdr)));
}

static int descriptor_count() {
	DIR* dir = opendir("/proc/self/fd");
	if (!dir) return -1;
	int count = 0;
	while (auto* entry = readdir(dir)) {
		if (entry->d_name[0] != '.') ++count;
	}
	closedir(dir);
	return count;
}

/* One epoll_wait(0) round dispatched like nstun.cc handle_host_events().
 * Returns how many flow events were serviced. */
static int service_once(Context* ctx) {
	struct epoll_event evs[8];
	int nfds = epoll_wait(ctx->epoll_fd, evs, 8, 0);
	if (nfds <= 0) {
		return 0;
	}
	int serviced = 0;
	for (int i = 0; i < nfds; ++i) {
		auto it = ctx->flows_by_fd.find(evs[i].data.fd);
		if (it == ctx->flows_by_fd.end()) {
			continue;
		}
		it->second->handle_host_event(ctx, evs[i].data.fd, evs[i].events);
		++serviced;
	}
	return serviced;
}

template <typename Pred>
static void pump_until(Context* ctx, Pred done) {
	auto deadline = std::chrono::steady_clock::now() + kDeadline;
	while (!done()) {
		service_once(ctx);
		if (done()) {
			return;
		}
		CHECK(std::chrono::steady_clock::now() < deadline);
		poll(nullptr, 0, 1);
	}
}

/* An ESTABLISHED flow whose host socket is the client end of a loopback TCP
 * connection; peer_fd is what the host peer holds. */
struct TcpPeerFixture {
	Context ctx = {};
	int tap_fds[2] = {-1, -1};
	int host_fd = -1;
	int peer_fd = -1;
	FlowKey4 key4 = {};
	TcpFlow* flow = nullptr;

	TcpPeerFixture() {
		CHECK(socketpair(
			  AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_fds) == 0);
		ctx.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
		CHECK(ctx.epoll_fd >= 0);
		ctx.tap_fd = tap_fds[0];
		ctx.stop_fd = -1;
		ctx.nsj = nullptr;
		CHECK(inet_pton(AF_INET, "100.64.0.2", &ctx.guest_ip4) == 1);
		CHECK(inet_pton(AF_INET, "100.64.0.1", &ctx.host_ip4) == 1);

		key4.saddr4 = ctx.guest_ip4;
		key4.daddr4 = ctx.host_ip4;
		key4.sport = htons(40000);
		key4.dport = htons(8081);

		int listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
		CHECK(listen_fd >= 0);
		int opt = 1;
		CHECK(setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == 0);
		sockaddr_in addr = {};
		addr.sin_family = AF_INET;
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		CHECK(bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
		CHECK(listen(listen_fd, 4) == 0);
		socklen_t addrlen = sizeof(addr);
		CHECK(getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &addrlen) == 0);

		host_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		CHECK(host_fd >= 0);
		int rc = connect(host_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
		CHECK(rc == 0 || errno == EINPROGRESS);
		auto deadline = std::chrono::steady_clock::now() + kDeadline;
		for (;;) {
			struct pollfd pfd = {};
			pfd.fd = host_fd;
			pfd.events = POLLOUT;
			int pr = poll(&pfd, 1, 100);
			if (pr < 0 && errno == EINTR) {
				continue;
			}
			if (pr > 0) {
				break;
			}
			CHECK(std::chrono::steady_clock::now() < deadline);
		}
		int err = 0;
		socklen_t errlen = sizeof(err);
		CHECK(getsockopt(host_fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0);
		CHECK(err == 0);

		do {
			peer_fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
		} while (peer_fd < 0 && errno == EINTR);
		CHECK(peer_fd >= 0);
		close(listen_fd);

		int sock_buf = 1024 * 1024;
		CHECK(setsockopt(peer_fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf)) == 0);
		CHECK(setsockopt(host_fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf)) == 0);

		struct epoll_event ev = {};
		ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
		ev.data.fd = host_fd;
		CHECK(epoll_ctl(ctx.epoll_fd, EPOLL_CTL_ADD, host_fd, &ev) == 0);

		auto fp = std::make_unique<TcpFlow>();
		flow = fp.get();
		flow->host_fd = host_fd;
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
		ctx.flows_by_fd[host_fd] = flow;
	}

	~TcpPeerFixture() {
		ctx.ipv4_tcp_flows_by_key.clear();
		ctx.flows_by_fd.clear();
		if (peer_fd >= 0) {
			close(peer_fd);
		}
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

	TcpPeerFixture(const TcpPeerFixture&) = delete;
	TcpPeerFixture& operator=(const TcpPeerFixture&) = delete;
};

constexpr size_t kPeerBytes = 384 * 1024;
constexpr size_t kPausedAt = 5 * 64 * 1024; /* Unacked bytes when reads pause */

/* The peer streams kPeerBytes while the guest advertises a 4 KiB window and
 * acknowledges nothing: host reads pause after kPausedAt with 64 KiB left
 * unread in the kernel receive queue, EPOLLIN unregistered. */
static void drive_to_backpressure(TcpPeerFixture& f) {
	std::vector<uint8_t> data(kPeerBytes, 0x41);
	size_t off = 0;
	while (off < kPeerBytes) {
		ssize_t n = send(f.peer_fd, data.data() + off, kPeerBytes - off, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		CHECK(n > 0);
		off += static_cast<size_t>(n);
	}

	/* Wait until every byte sits in the flow socket's receive queue, so each
	 * recv() below returns a full 64 KiB. */
	auto deadline = std::chrono::steady_clock::now() + kDeadline;
	for (;;) {
		int avail = 0;
		CHECK(ioctl(f.host_fd, FIONREAD, &avail) == 0);
		if (avail >= 0 && static_cast<size_t>(avail) >= kPeerBytes) {
			break;
		}
		CHECK(std::chrono::steady_clock::now() < deadline);
		poll(nullptr, 0, 1);
	}

	f.flow->peer_window = 4096;
	pump_until(&f.ctx, [&] { return f.flow->epoll_in_disabled; });

	CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
	CHECK(f.flow->tx_buffer.size() == kPausedAt);
	CHECK(f.flow->tx_acked_offset == 0U);
	CHECK(f.flow->host_fd != -1);
	CHECK(!f.flow->host_eof);
	int avail = 0;
	CHECK(ioctl(f.host_fd, FIONREAD, &avail) == 0);
	CHECK(avail >= 0 && static_cast<size_t>(avail) == kPeerBytes - kPausedAt);
	/* Only the first 4 KiB window left for the guest */
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].seq == 1000U);
	CHECK(frames[0].payload_len == 4096U);
	struct epoll_event quiet[1];
	CHECK(epoll_wait(f.ctx.epoll_fd, quiet, 1, 0) == 0);
}

/* Active reset with 64 KiB still queued on the flow's socket: epoll reports
 * EPOLLERR|EPOLLHUP and keeps reporting it until it is serviced. */
static uint32_t reset_peer(TcpPeerFixture& f) {
	struct linger lg = {};
	lg.l_onoff = 1;
	lg.l_linger = 0;
	CHECK(setsockopt(f.peer_fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
	CHECK(close(f.peer_fd) == 0);
	f.peer_fd = -1;

	struct epoll_event ev = {};
	auto deadline = std::chrono::steady_clock::now() + kDeadline;
	for (;;) {
		int nfds = epoll_wait(f.ctx.epoll_fd, &ev, 1, 100);
		if (nfds < 0 && errno == EINTR) {
			continue;
		}
		if (nfds == 1 && ev.data.fd == f.host_fd && (ev.events & EPOLLERR)) {
			return ev.events;
		}
		CHECK(std::chrono::steady_clock::now() < deadline);
	}
}

/* Service the epoll set the way networkLoop() does and count how often the
 * hung-up flow is reported. */
static int count_servicings(Context* ctx, int polls) {
	int servicings = 0;
	for (int i = 0; i < polls; ++i) {
		servicings += service_once(ctx);
	}
	return servicings;
}

/* Audit N1-C2 (harness nsjail-N1-2.cc): the reset is serviced once, the fd is
 * detached, and because nothing moved forward the idle timer keeps its age so
 * garbage_collect() can reap the flow and answer the guest with RST|ACK. */
static void test_peer_reset_under_backpressure_is_serviced_once_and_keeps_idle_timer() {
	const int fds_before = descriptor_count();
	{
		TcpPeerFixture f;
		drive_to_backpressure(f);
		const uint32_t events = reset_peer(f);
		CHECK((events & (EPOLLERR | EPOLLHUP)) != 0);

		/* The flow went idle longer than TCP_TIMEOUT_ESTABLISHED ago */
		const time_t stale_at = time(NULL) - 5000;
		f.flow->last_active = stale_at;
		CHECK(f.flow->is_stale(time(NULL)));

		CHECK(count_servicings(&f.ctx, 2000) == 1);

		/* Serviced once and detached: no level-triggered re-polling, flow kept
		 * so the guest can still drain what it was sent */
		CHECK(f.ctx.ipv4_tcp_flows_by_key.count(f.key4) == 1U);
		CHECK(f.ctx.flows_by_fd.count(f.host_fd) == 1U);
		CHECK(!f.flow->host_fd_in_epoll);
		CHECK(f.flow->host_fd == f.host_fd);
		CHECK(f.flow->epoll_in_disabled);
		CHECK(!f.flow->host_eof);

		/* The wakeup made no progress, so it must not have stamped last_active */
		CHECK(f.flow->last_active == stale_at);
		CHECK(f.flow->is_stale(time(NULL)));

		/* What garbage_collect() does with a stale flow: RST|ACK to the guest,
		 * fd closed, maps emptied */
		f.flow->destroy(&f.ctx);
		CHECK(f.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(f.ctx.flows_by_fd.empty());
		CHECK(fcntl(f.host_fd, F_GETFD) == -1 && errno == EBADF);
		auto frames = drain_tap_frames(f.tap_fds[1]);
		CHECK(frames.size() == 1U);
		CHECK(frames[0].flags == (NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK));
	}
	CHECK(descriptor_count() == fds_before);
}

/* The same hangup ended by the guest's RST through the real input path. */
static void test_guest_rst_after_hangup_under_backpressure_destroys_flow() {
	const int fds_before = descriptor_count();
	{
		TcpPeerFixture f;
		drive_to_backpressure(f);
		reset_peer(f);
		const time_t stale_at = time(NULL) - 5000;
		f.flow->last_active = stale_at;
		CHECK(count_servicings(&f.ctx, 2000) == 1);
		CHECK(f.flow->last_active == stale_at);

		inject_guest_tcp4(&f.ctx, f.key4, 5000, 0, NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK);
		CHECK(f.ctx.ipv4_tcp_flows_by_key.empty());
		CHECK(f.ctx.flows_by_fd.empty());
		CHECK(fcntl(f.host_fd, F_GETFD) == -1 && errno == EBADF);
	}
	CHECK(descriptor_count() == fds_before);
}

/* Host data and host EOF are progress and keep refreshing the idle timer. */
static void test_host_data_and_eof_refresh_idle_timer() {
	TcpPeerFixture f;
	const time_t now = time(NULL);
	CHECK(send(f.peer_fd, "HELLO", 5, MSG_NOSIGNAL) == 5);
	pump_until(&f.ctx, [&] { return f.flow->tx_buffer.size() == 5U; });
	CHECK(f.flow->last_active >= now);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].payload_len == 5U);

	/* Guest acknowledges HELLO; the flow then goes idle long enough to be
	 * stale again (the guest packet stamped the timer) */
	inject_guest_tcp4(&f.ctx, f.key4, 5000, 1005, NSTUN_TCP_FLAG_ACK);
	CHECK(f.flow->tx_buffer.empty());
	f.flow->last_active = now - 5000;
	CHECK(f.flow->is_stale(now));

	/* Peer closes: learning EOF is progress too, and the FIN follows */
	CHECK(close(f.peer_fd) == 0);
	f.peer_fd = -1;
	pump_until(&f.ctx, [&] { return f.flow->host_eof; });
	CHECK(f.flow->host_eof);
	CHECK(f.flow->last_active >= now);
	CHECK(!f.flow->is_stale(time(NULL)));
	frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK));
}

/* Flushing guest bytes to the host is progress; having nothing to flush is
 * not. */
static void test_flush_progress_refreshes_idle_timer() {
	TcpPeerFixture f;
	const time_t now = time(NULL);
	CHECK(f.ctx.tcp_rx_buffer_budget.try_reserve(4096));
	f.flow->rx_buffer.assign(4096, 'x');
	f.flow->last_active = now - 5000;
	CHECK(!flush_to_host(&f.ctx, f.flow));
	CHECK(f.flow->rx_buffer.empty());
	CHECK(f.flow->last_active >= now);

	f.flow->last_active = now - 5000;
	CHECK(!flush_to_host(&f.ctx, f.flow));
	CHECK(f.flow->last_active == now - 5000);
	CHECK(f.ctx.tcp_rx_buffer_budget.used() == 0U);
}

/* Connect completion is progress. */
static void test_connect_completion_refreshes_idle_timer() {
	TcpPeerFixture f;
	const time_t now = time(NULL);
	f.flow->state = TcpState::SYN_SENT;
	f.flow->syn_acked = false;
	f.flow->seq_to_guest = 1000;
	f.flow->max_seq_to_guest = 1000;
	f.flow->ack_from_guest = 1000;
	f.flow->last_active = now - 5000;

	handle_host_tcp(&f.ctx, f.flow, EPOLLOUT);
	CHECK(f.flow->state == TcpState::ESTABLISHED);
	CHECK(f.flow->last_active >= now);
	CHECK(!f.flow->epoll_out_registered);
	auto frames = drain_tap_frames(f.tap_fds[1]);
	CHECK(frames.size() == 1U);
	CHECK(frames[0].flags == (NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK));
	CHECK(frames[0].seq == 1000U);
}

/* An inbound flow that only drops its EPOLLOUT interest in SYN_SENT moves no
 * data: that wakeup must not stamp the timer either. */
static void test_inbound_epollout_drop_does_not_refresh_idle_timer() {
	TcpPeerFixture f;
	const time_t now = time(NULL);
	f.flow->inbound = true;
	f.flow->state = TcpState::SYN_SENT;
	f.flow->syn_acked = false;
	f.flow->epoll_out_registered = true;
	f.flow->last_active = now - 5000;

	handle_host_tcp(&f.ctx, f.flow, EPOLLOUT);
	CHECK(!f.flow->epoll_out_registered);
	CHECK(f.flow->last_active == now - 5000);
	CHECK(drain_tap_frames(f.tap_fds[1]).empty());
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_peer_reset_under_backpressure_is_serviced_once_and_keeps_idle_timer();
	test_guest_rst_after_hangup_under_backpressure_destroys_flow();
	test_host_data_and_eof_refresh_idle_timer();
	test_flush_progress_refreshes_idle_timer();
	test_connect_completion_refreshes_idle_timer();
	test_inbound_epollout_drop_does_not_refresh_idle_timer();
	return 0;
}
