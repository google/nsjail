#include "tcp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>

#include "encap.h"
#include "flow_limit.h"
#include "logs.h"
#include "macros.h"
#include "net_defs.h"
#include "policy.h"
#include "tun.h"
#include "util.h"

namespace nstun {

void handle_host_tcp_connected(Context* ctx, TcpFlow* flow, int fd);
void handle_host_tcp_data_eof(Context* ctx, TcpFlow* flow, int fd);

typedef void (*HostEventHandler)(Context* ctx, TcpFlow* flow, int fd);
typedef bool (*GuestPacketHandler)(Context* ctx, TcpFlow* flow, std::span<const uint8_t> data);

struct TcpStateHandlers {
	HostEventHandler on_host_data;
	GuestPacketHandler on_guest_packet;
};

static ProxyMode proxy_mode_from_action(nstun_action_t action) {
	switch (action) {
	case NSTUN_ACTION_ENCAP_SOCKS5:
		return ProxyMode::SOCKS5;
	case NSTUN_ACTION_ENCAP_CONNECT:
		return ProxyMode::HTTP_CONNECT;
	default:
		return ProxyMode::NONE;
	}
}

static constexpr uint8_t kTcpHandshakeFlagMask =
    NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK | NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_FIN;

static inline bool is_pure_syn(uint8_t flags) {
	return (flags & kTcpHandshakeFlagMask) == NSTUN_TCP_FLAG_SYN;
}

static inline bool is_pure_syn_ack(uint8_t flags) {
	return (flags & kTcpHandshakeFlagMask) == (NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
}

static constexpr size_t HTTP_PROXY_RESPONSE_MAX = 8192;

/* TCP buffer high-water marks */
static constexpr size_t TCP_TX_BUFFER_HARD_CAP = 8 * 1024 * 1024; /* RST when exceeded  */
static constexpr size_t TCP_TX_BUFFER_BACKPRESSURE = 256 * 1024;  /* pause host reads   */
static constexpr size_t TCP_TX_BUFFER_RESUME = 128 * 1024;	  /* resume host reads  */
static constexpr size_t TCP_RX_BUFFER_HARD_CAP = 8 * 1024 * 1024; /* RST when exceeded  */
static constexpr size_t TCP_RECV_BUF_SIZE = 65536;		  /* max TCP segment    */

/* TCP idle timeouts (seconds) */
static constexpr time_t TCP_TIMEOUT_ESTABLISHED = 3600; /* 1 hour - normal idle        */
static constexpr time_t TCP_TIMEOUT_CONNECTING = 10;	/* SYN / proxy handshake       */
static constexpr time_t TCP_TIMEOUT_FIN = 60;		/* FIN_WAIT_{1,2}, CLOSE_WAIT  */
static constexpr time_t TCP_TIMEOUT_CLOSING = 5;	/* TIME_WAIT, CLOSING          */

static void tcp_send_rst4(Context* ctx, const FlowKey4& key4, uint32_t seq, uint32_t ack) {
	TcpFlow dummy_flow = {};
	dummy_flow.key4 = key4;
	dummy_flow.is_ipv6 = false;
	dummy_flow.seq_to_guest = seq;
	dummy_flow.ack_to_guest = ack;
	tcp_send_packet4(ctx, &dummy_flow, NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK);
}

static void tcp_send_rst6(Context* ctx, const FlowKey6& key6, uint32_t seq, uint32_t ack) {
	TcpFlow dummy_flow = {};
	dummy_flow.key6 = key6;
	dummy_flow.is_ipv6 = true;
	dummy_flow.seq_to_guest = seq;
	dummy_flow.ack_to_guest = ack;
	tcp_send_packet6(ctx, &dummy_flow, NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK);
}

static size_t tcp_build_options(uint8_t flags, uint8_t* options) {
	size_t opt_len = 0;
	if (flags & TH_SYN) {
		tcp_opt_mss* mss_opt = reinterpret_cast<tcp_opt_mss*>(&options[opt_len]);
		*mss_opt = {
		    .kind = TCPOPT_MAXSEG,
		    .len = TCPOLEN_MAXSEG,
		    .mss = htons(65495),
		};
		opt_len += sizeof(tcp_opt_mss);

		options[opt_len++] = TCPOPT_NOP;

		tcp_opt_wscale* wscale_opt = reinterpret_cast<tcp_opt_wscale*>(&options[opt_len]);
		*wscale_opt = {
		    .kind = TCPOPT_WINDOW,
		    .len = TCPOLEN_WINDOW,
		    .shift = 8,
		};
		opt_len += sizeof(tcp_opt_wscale);
	}
	return opt_len;
}

static uint8_t tcp_parse_wscale(const tcp_hdr* tcp, uint8_t doff) {
	if (doff <= sizeof(tcp_hdr)) {
		return 0;
	}
	const uint8_t* opt = reinterpret_cast<const uint8_t*>(tcp) + sizeof(tcp_hdr);
	size_t opt_len = doff - sizeof(tcp_hdr);
	for (size_t i = 0; i < opt_len;) {
		uint8_t kind = opt[i];
		if (kind == TCPOPT_EOL) {
			break;
		}
		if (kind == TCPOPT_NOP) {
			i++;
			continue;
		}
		if (i + 1 >= opt_len) {
			break;
		}
		uint8_t len = opt[i + 1];
		if (len < 2 || i + len > opt_len) {
			break;
		}
		if (kind == TCPOPT_WINDOW && len == TCPOLEN_WINDOW) {
			return std::min<uint8_t>(opt[i + 2], 14);
		}
		i += len;
	}
	return 0;
}

bool tcp_send_packet4(Context* ctx, TcpFlow* flow, uint8_t flags, const uint8_t* data, size_t len) {
	if (len > NSTUN_MTU) {
		LOG_W("tcp_send_packet4: data length too large (%zu)", len);
		return false;
	}

	uint8_t options[40];
	size_t opt_len = tcp_build_options(flags, options);

	/* Single-threaded network loop: use static buffer for header only */
	static thread_local uint8_t frame_buf[sizeof(ip4_hdr) + sizeof(tcp_hdr) + 40];

	ip4_hdr* r_ip = reinterpret_cast<ip4_hdr*>(frame_buf);
	tcp_hdr* r_tcp = reinterpret_cast<tcp_hdr*>(frame_buf + sizeof(ip4_hdr));
	uint8_t* r_opt = frame_buf + sizeof(ip4_hdr) + sizeof(tcp_hdr);

	/* IPv4 */
	ip4_set_ihl_version(r_ip, 4, sizeof(ip4_hdr) / 4);
	r_ip->tos = 0;
	r_ip->tot_len = htons(sizeof(ip4_hdr) + sizeof(tcp_hdr) + opt_len + len);
	r_ip->id = 0;
	r_ip->frag_off = 0;
	r_ip->ttl = 64;
	r_ip->protocol = IPPROTO_TCP;
	r_ip->saddr = flow->key4.daddr4;
	r_ip->daddr = flow->key4.saddr4;
	r_ip->check = 0;
	r_ip->check = compute_checksum(r_ip, sizeof(ip4_hdr));

	/* TCP */
	r_tcp->source = flow->key4.dport;
	r_tcp->dest = flow->key4.sport;
	r_tcp->seq = htonl(flow->seq_to_guest);
	r_tcp->ack_seq = htonl(flow->ack_to_guest);
	tcp_set_doff(r_tcp, (sizeof(tcp_hdr) + opt_len) / 4);
	r_tcp->flags = flags;
	r_tcp->window = htons(65535); /* Large window */
	r_tcp->check = 0;
	r_tcp->urg_ptr = 0;

	if (opt_len > 0) {
		memcpy(r_opt, options, opt_len);
	}

	pseudo_hdr4 phdr = {.saddr = flow->key4.daddr4,
	    .daddr = flow->key4.saddr4,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(sizeof(tcp_hdr) + opt_len + len)};

	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(r_tcp, sizeof(tcp_hdr) + opt_len, sum);
	if (data && len > 0) {
		sum = compute_checksum_part(data, len, sum);
	}
	r_tcp->check = finalize_checksum(sum);

	return send_to_guest_v(
	    ctx, frame_buf, sizeof(ip4_hdr) + sizeof(tcp_hdr) + opt_len, data, len);
}

bool tcp_send_packet6(Context* ctx, TcpFlow* flow, uint8_t flags, const uint8_t* data, size_t len) {
	if (len > NSTUN_MTU) {
		LOG_W("tcp_send_packet6: data length too large (%zu)", len);
		return false;
	}

	uint8_t options[40];
	size_t opt_len = tcp_build_options(flags, options);

	/* Single-threaded network loop: use static buffer to avoid 63KB stack allocation */
	static thread_local uint8_t frame_buf[sizeof(ip6_hdr) + sizeof(tcp_hdr) + 40];

	ip6_hdr* r_ip = reinterpret_cast<ip6_hdr*>(frame_buf);
	tcp_hdr* r_tcp = reinterpret_cast<tcp_hdr*>(frame_buf + sizeof(ip6_hdr));
	uint8_t* r_opt = frame_buf + sizeof(ip6_hdr) + sizeof(tcp_hdr);

	/* IPv6 */
	r_ip->vtf = htonl(0x60000000); /* Version 6 */
	r_ip->payload_len = htons(sizeof(tcp_hdr) + opt_len + len);
	r_ip->next_header = IPPROTO_TCP;
	r_ip->hop_limit = 64;
	memcpy(r_ip->saddr, flow->key6.daddr6, sizeof(r_ip->saddr));
	memcpy(r_ip->daddr, flow->key6.saddr6, sizeof(r_ip->daddr));

	/* TCP */
	r_tcp->source = flow->key6.dport;
	r_tcp->dest = flow->key6.sport;
	r_tcp->seq = htonl(flow->seq_to_guest);
	r_tcp->ack_seq = htonl(flow->ack_to_guest);
	tcp_set_doff(r_tcp, (sizeof(tcp_hdr) + opt_len) / 4);
	r_tcp->flags = flags;
	r_tcp->window = htons(65535); /* Large window */
	r_tcp->check = 0;
	r_tcp->urg_ptr = 0;

	if (opt_len > 0) {
		memcpy(r_opt, options, opt_len);
	}

	pseudo_hdr6 phdr = {
	    .saddr = {0},
	    .daddr = {0},
	    .len = htonl(sizeof(tcp_hdr) + opt_len + len),
	    .zeros = {0},
	    .next_header = IPPROTO_TCP,
	};
	memcpy(phdr.saddr, flow->key6.daddr6, sizeof(phdr.saddr));
	memcpy(phdr.daddr, flow->key6.saddr6, sizeof(phdr.daddr));

	uint32_t sum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = compute_checksum_part(r_tcp, sizeof(tcp_hdr) + opt_len, sum);
	if (data && len > 0) {
		sum = compute_checksum_part(data, len, sum);
	}
	r_tcp->check = finalize_checksum(sum);

	return send_to_guest_v(
	    ctx, frame_buf, sizeof(ip6_hdr) + sizeof(tcp_hdr) + opt_len, data, len);
}

static inline bool tcp_send_packet(
    Context* ctx, TcpFlow* flow, uint8_t flags, const uint8_t* data = nullptr, size_t len = 0) {
	if (flow->is_ipv6) {
		return tcp_send_packet6(ctx, flow, flags, data, len);
	} else {
		return tcp_send_packet4(ctx, flow, flags, data, len);
	}
}

static void tcp_rst_and_destroy(Context* ctx, TcpFlow* flow) {
	tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_RST | NSTUN_TCP_FLAG_ACK);
	tcp_destroy_flow(ctx, flow);
}

static void release_tcp_rx_buffer(Context* ctx, TcpFlow* flow) {
	size_t bytes = flow->rx_buffer.size();
	if (bytes == 0) {
		flow->rx_sent_offset = 0;
		return;
	}
	if (!ctx->tcp_rx_buffer_budget.release(bytes)) {
		LOG_F("TCP rx buffer budget accounting underflow: used=%zu release=%zu",
		    ctx->tcp_rx_buffer_budget.used(), bytes);
		abort();
	}
	flow->rx_buffer.clear();
	flow->rx_sent_offset = 0;
	/* Keep normal-flow allocations reusable, but release large retained buffers. */
	if (flow->rx_buffer.capacity() > TCP_RECV_BUF_SIZE) {
		std::vector<uint8_t>().swap(flow->rx_buffer);
	}
}

static void compact_tcp_rx_buffer(Context* ctx, TcpFlow* flow) {
	if (flow->rx_sent_offset == 0) {
		return;
	}
	if (flow->rx_sent_offset >= flow->rx_buffer.size()) {
		release_tcp_rx_buffer(ctx, flow);
		return;
	}
	size_t sent = flow->rx_sent_offset;
	if (!ctx->tcp_rx_buffer_budget.release(sent)) {
		LOG_F("TCP rx buffer budget accounting underflow: used=%zu release=%zu",
		    ctx->tcp_rx_buffer_budget.used(), sent);
		abort();
	}
	flow->rx_buffer.erase(flow->rx_buffer.begin(), flow->rx_buffer.begin() + sent);
	flow->rx_sent_offset = 0;
}

void tcp_destroy_flow(Context* ctx, TcpFlow* flow) {
	release_tcp_rx_buffer(ctx, flow);
	if (flow->host_fd != -1) {
		if (flow->host_fd_in_epoll) {
			epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, flow->host_fd, nullptr);
			flow->host_fd_in_epoll = false;
		}
		ctx->flows_by_fd.erase(flow->host_fd);
		/* close() is handled by ~TcpFlow via unique_ptr destruction below */
	}
	/* Erase from owning map last - copy key out before unique_ptr runs ~TcpFlow() */
	if (flow->is_ipv6) {
		const FlowKey6 key6 = flow->key6;
		ctx->ipv6_tcp_flows_by_key.erase(key6);
	} else {
		const FlowKey4 key4 = flow->key4;
		ctx->ipv4_tcp_flows_by_key.erase(key4);
	}
}

static inline void tcp_advance_snd_max(TcpFlow* flow) {
	if (static_cast<int32_t>(flow->seq_to_guest - flow->max_seq_to_guest) > 0) {
		flow->max_seq_to_guest = flow->seq_to_guest;
	}
}

static void tcp_maybe_resume_host_read(Context* ctx, TcpFlow* flow) {
	if (flow->host_fd == -1 || !flow->epoll_in_disabled || flow->host_eof) {
		return;
	}
	if (flow->tx_buffer.size() - flow->tx_acked_offset >= TCP_TX_BUFFER_RESUME) {
		return;
	}
	bool want_out = flow->rx_sent_offset < flow->rx_buffer.size();
	struct epoll_event ev = {.events = EPOLLIN |
					   (want_out ? static_cast<uint32_t>(EPOLLOUT) : 0U) |
					   EPOLLERR | EPOLLHUP,
	    .data = {.fd = flow->host_fd}};
	int op = flow->host_fd_in_epoll ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
	if (epoll_ctl(ctx->epoll_fd, op, flow->host_fd, &ev) == 0) {
		flow->host_fd_in_epoll = true;
		flow->epoll_in_disabled = false;
		flow->epoll_out_registered = want_out;
	}
}

void push_to_guest(Context* ctx, TcpFlow* flow, bool single_segment) {
	if (flow->state != TcpState::ESTABLISHED && flow->state != TcpState::CLOSE_WAIT) {
		return;
	}
	/* Wait for the 3-way handshake ACK before sending payload; otherwise
	 * in_flight includes the unacked SYN sequence number (+1) and skips byte 0. */
	if (!flow->syn_acked) {
		return;
	}

	/* Max TCP payload per TUN frame: MTU minus IP and TCP headers */
	size_t max_seg =
	    NSTUN_MTU - (flow->is_ipv6 ? sizeof(ip6_hdr) : sizeof(ip4_hdr)) - sizeof(tcp_hdr);

	bool had_in_flight =
	    static_cast<int32_t>(flow->max_seq_to_guest - flow->ack_from_guest) > 0;

	for (;;) {
		int32_t in_flight = static_cast<int32_t>(flow->seq_to_guest - flow->ack_from_guest);
		size_t available = flow->tx_buffer.size() - flow->tx_acked_offset;

		if (in_flight < 0) {
			/* Guest acked future data? Reset flight */
			flow->seq_to_guest = flow->ack_from_guest;
			tcp_advance_snd_max(flow);
			in_flight = 0;
		}
		if (static_cast<size_t>(in_flight) >= available) {
			if (flow->host_eof && available == 0) {
				if (!flow->fin_sent) {
					/* Stream fully flushed and host closed write-end */
					if (tcp_send_packet(ctx, flow,
						NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK)) {
						if (flow->guest_eof) {
							flow->guest_fin_acked = true;
						}
						flow->seq_to_guest++;
						tcp_advance_snd_max(flow);
						flow->fin_sent = true;
						if (!had_in_flight) {
							flow->last_rto_activity = time(NULL);
							had_in_flight = true;
						}
					}
				}
			}
			return; /* Everything is in flight */
		}

		/* Respect guest receive window to avoid zero-window/dup-ACK retransmit storms */
		size_t usable_window = (static_cast<size_t>(in_flight) < flow->peer_window)
					   ? (flow->peer_window - static_cast<size_t>(in_flight))
					   : 0;
		if (usable_window == 0) {
			return;
		}

		size_t remaining = available - static_cast<size_t>(in_flight);
		size_t to_send = std::min({remaining, usable_window, max_seg});
		const uint8_t* data = flow->tx_buffer.data() + flow->tx_acked_offset + in_flight;
		uint8_t flags = NSTUN_TCP_FLAG_ACK;
		if (to_send >= remaining) {
			flags |= NSTUN_TCP_FLAG_PSH;
		}

		if (!tcp_send_packet(ctx, flow, flags, data, to_send)) {
			return;
		}
		if (flow->guest_eof) {
			flow->guest_fin_acked = true;
		}
		flow->seq_to_guest += to_send;
		tcp_advance_snd_max(flow);
		if (!had_in_flight) {
			flow->last_rto_activity = time(NULL);
			had_in_flight = true;
		}
		if (single_segment) {
			return;
		}
	}
}

/* Returns true if the flow was destroyed (caller must not use flow afterward) */
bool flush_to_host(Context* ctx, TcpFlow* flow) {
	if (flow->rx_sent_offset >= flow->rx_buffer.size()) {
		return false;
	}
	if (flow->host_fd == -1) {
		tcp_rst_and_destroy(ctx, flow);
		return true;
	}

	bool sent_any = false;
	while (flow->rx_sent_offset < flow->rx_buffer.size()) {
		size_t to_send = flow->rx_buffer.size() - flow->rx_sent_offset;
		ssize_t written = send(flow->host_fd, flow->rx_buffer.data() + flow->rx_sent_offset,
		    to_send, MSG_NOSIGNAL);

		if (written > 0) {
			sent_any = true;
			flow->rx_sent_offset += static_cast<size_t>(written);
			if (flow->rx_sent_offset >= flow->rx_buffer.size()) {
				release_tcp_rx_buffer(ctx, flow);
				break;
			}
			if (flow->rx_sent_offset >= 65536) {
				compact_tcp_rx_buffer(ctx, flow);
			}
		} else if (written < 0 && errno == EINTR) {
			continue;
		} else if (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			break;
		} else {
			/* Terminal error, RST the guest */
			tcp_rst_and_destroy(ctx, flow);
			return true;
		}
	}

	bool has_pending = flow->rx_sent_offset < flow->rx_buffer.size();
	uint32_t in_event = flow->epoll_in_disabled ? 0U : static_cast<uint32_t>(EPOLLIN);
	if (has_pending != flow->epoll_out_registered) {
		if (flow->host_fd_in_epoll || has_pending) {
			struct epoll_event ev = {
			    .events = in_event | EPOLLERR | EPOLLHUP |
				      (has_pending ? static_cast<uint32_t>(EPOLLOUT) : 0U),
			    .data = {.fd = flow->host_fd}};
			int op = flow->host_fd_in_epoll ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
			if (epoll_ctl(ctx->epoll_fd, op, flow->host_fd, &ev) == 0) {
				flow->host_fd_in_epoll = true;
				flow->epoll_out_registered = has_pending;
			}
		} else {
			flow->epoll_out_registered = false;
		}
	}

	if (!has_pending && flow->guest_eof) {
		shutdown(flow->host_fd, SHUT_WR);
	}

	if (sent_any) {
		bool ack_sent = tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
		if (ack_sent && flow->guest_eof) {
			flow->guest_fin_acked = true;
		}
	}

	if (!has_pending && flow->guest_eof && flow->guest_fin_acked && flow->fin_acked &&
	    flow->tx_buffer.size() <= flow->tx_acked_offset) {
		tcp_destroy_flow(ctx, flow);
		return true;
	}
	return false;
}

static void handle_socks5_init_host(Context* ctx, TcpFlow* flow, int fd) {
	socks5_auth_reply buf;
	ssize_t recv_len = TEMP_FAILURE_RETRY(
	    recv(fd, &buf, sizeof(buf) - flow->proxy_rx_buffer.size(), MSG_DONTWAIT));
	if (recv_len == 0) {
		tcp_rst_and_destroy(ctx, flow);
		return;
	}
	if (recv_len < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) return;
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	flow->proxy_rx_buffer.insert(flow->proxy_rx_buffer.end(), reinterpret_cast<uint8_t*>(&buf),
	    reinterpret_cast<uint8_t*>(&buf) + recv_len);
	if (flow->proxy_rx_buffer.size() < 2) return;

	if (!nstun::parse_socks5_auth_reply(std::span<const uint8_t>(
		flow->proxy_rx_buffer.data(), flow->proxy_rx_buffer.size()))) {
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	flow->proxy_rx_buffer.clear();
	flow->state = TcpState::SOCKS5_CONNECTING;

	const uint8_t* addr = flow->is_ipv6 ? flow->key6.daddr6
					    : reinterpret_cast<const uint8_t*>(&flow->key4.daddr4);
	uint16_t port = flow->is_ipv6 ? flow->key6.dport : flow->key4.dport;

	if (nstun::send_socks5_connect(fd, addr, port, flow->is_ipv6) < 0) {
		tcp_rst_and_destroy(ctx, flow);
		return;
	}
}

static void handle_socks5_connecting_host(Context* ctx, TcpFlow* flow, int fd) {
	socks5_max_buf buf;
	static_assert(sizeof(buf.data) >= sizeof(socks5_req_domain) + UINT8_MAX + sizeof(uint16_t));
	static_assert(sizeof(buf.data) >= sizeof(socks5_req6));
	while (true) {
		size_t current_len = flow->proxy_rx_buffer.size();
		size_t expected_len = 4; /* Minimum to find ATYP */

		if (current_len >= 4) {
			const auto* reply =
			    reinterpret_cast<const socks5_req*>(flow->proxy_rx_buffer.data());
			if (reply->atyp == SOCKS5_ATYP_IPV4) {
				expected_len = sizeof(socks5_req);
			} else if (reply->atyp == SOCKS5_ATYP_IPV6) {
				expected_len = sizeof(socks5_req6);
			} else if (reply->atyp == SOCKS5_ATYP_DOMAIN) {
				if (current_len >= 5) {
					const auto* dreq =
					    reinterpret_cast<const socks5_req_domain*>(
						flow->proxy_rx_buffer.data());
					expected_len = 5 + dreq->domain_len + 2;
				} else {
					expected_len = 5; /* Need 5th byte to know domain length */
				}
			} else {
				LOG_W("Unknown SOCKS5 ATYP: %u", reply->atyp);
				tcp_rst_and_destroy(ctx, flow);
				return;
			}
		}

		if (current_len >= expected_len) {
			break; /* We have enough data */
		}

		ssize_t recv_len =
		    TEMP_FAILURE_RETRY(recv(fd, &buf, expected_len - current_len, MSG_DONTWAIT));
		if (recv_len == 0) {
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		if (recv_len < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK) return;
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		flow->proxy_rx_buffer.insert(
		    flow->proxy_rx_buffer.end(), buf.data, buf.data + recv_len);
	}

	/* Validate SOCKS5 response */
	nstun::Socks5Reply reply = {};
	if (!nstun::parse_socks5_connect_reply(flow->proxy_rx_buffer, &reply)) {
		uint8_t ver = flow->proxy_rx_buffer.size() > 0 ? flow->proxy_rx_buffer[0] : 0;
		uint8_t rep = flow->proxy_rx_buffer.size() > 1 ? flow->proxy_rx_buffer[1] : 0;
		LOG_W("SOCKS5 connection failed: ver=%u rep=%u", ver, rep);
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	/* Full response received - release buffer and transition to ESTABLISHED */
	flow->proxy_rx_buffer.clear();
	flow->proxy_rx_buffer.shrink_to_fit();
	flow->state = TcpState::ESTABLISHED;
	tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
	flow->seq_to_guest++;
	tcp_advance_snd_max(flow);
	flow->last_rto_activity = time(NULL);
}

static void handle_http_connect_wait_host(Context* ctx, TcpFlow* flow, int fd) {
	uint8_t buf[HTTP_PROXY_RESPONSE_MAX];
	ssize_t recv_len = TEMP_FAILURE_RETRY(recv(fd, buf, sizeof(buf), MSG_DONTWAIT));
	if (recv_len == 0) {
		tcp_rst_and_destroy(ctx, flow);
		return;
	}
	if (recv_len < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) return;
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	auto& rx = flow->proxy_rx_buffer;
	rx.insert(rx.end(), buf, buf + recv_len);

	size_t end_of_headers = nstun::find_end_of_headers(rx);
	if (end_of_headers == 0) {
		if (rx.size() > HTTP_PROXY_RESPONSE_MAX) {
			LOG_E("HTTP proxy response too long");
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		return; /* Wait for more data */
	}
	if (end_of_headers > HTTP_PROXY_RESPONSE_MAX) {
		LOG_E("HTTP proxy response headers too long");
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	if (!nstun::parse_http_connect_reply(rx)) {
		LOG_W("HTTP CONNECT failed: %.*s", (int)std::min(end_of_headers, (size_t)64),
		    rx.data());
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	/* Anything after the headers is tunnelled payload - forward it */
	if (rx.size() > end_of_headers) {
		flow->tx_buffer.insert(
		    flow->tx_buffer.end(), rx.data() + end_of_headers, rx.data() + rx.size());
	}
	/* Release proxy negotiation buffer - no longer needed */
	rx.clear();
	rx.shrink_to_fit();

	flow->state = TcpState::ESTABLISHED;
	tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
	flow->seq_to_guest++;
	tcp_advance_snd_max(flow);
	flow->last_rto_activity = time(NULL);
	/* Any buffered tunnelled payload in tx_buffer is pushed once the guest ACKs SYN-ACK. */
}

static void handle_data_transfer_host(Context* ctx, TcpFlow* flow, int fd) {
	uint8_t buf[TCP_RECV_BUF_SIZE];
	ssize_t recv_len = TEMP_FAILURE_RETRY(recv(fd, buf, sizeof(buf), MSG_DONTWAIT));
	if (recv_len == 0) {
		handle_host_tcp_data_eof(ctx, flow, fd);
		return;
	}
	if (recv_len < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) return;
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	flow->tx_buffer.insert(flow->tx_buffer.end(), buf, buf + recv_len);

	if (flow->tx_buffer.size() > TCP_TX_BUFFER_HARD_CAP) {
		LOG_W("TCP tx_buffer reached %zuMB hard cap, RST",
		    TCP_TX_BUFFER_HARD_CAP / (1024 * 1024));
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	if (flow->state != TcpState::SYN_SENT) {
		push_to_guest(ctx, flow);
	}

	if (flow->tx_buffer.size() - flow->tx_acked_offset > TCP_TX_BUFFER_BACKPRESSURE) {
		if (!flow->epoll_in_disabled) {
			if (flow->host_fd_in_epoll) {
				struct epoll_event ev = {
				    .events = EPOLLERR | EPOLLHUP |
					      (flow->epoll_out_registered ? (uint32_t)EPOLLOUT : 0),
				    .data = {.fd = fd}};
				epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, fd, &ev);
			}
			flow->epoll_in_disabled = true;
		}
	}
}

static bool handle_data_transfer_guest(Context* ctx, TcpFlow* flow, std::span<const uint8_t> data) {
	flow->rx_buffer.insert(flow->rx_buffer.end(), data.begin(), data.end());
	return flush_to_host(ctx, flow);
}

[[noreturn]] static void handle_unsupported_state_host(Context* ctx, TcpFlow* flow, int fd) {
	LOG_F("Unsupported TCP state %d in host event handler", (int)flow->state);
	abort();
}

[[noreturn]] static bool handle_unsupported_state_guest(
    Context* ctx, TcpFlow* flow, std::span<const uint8_t> data) {
	LOG_F("Unsupported TCP state %d in guest packet handler", (int)flow->state);
	abort();
}

static const TcpStateHandlers kStateTable[] = {
    [(int)TcpState::SYN_SENT] = {handle_data_transfer_host, handle_unsupported_state_guest},
    [(int)TcpState::SOCKS5_INIT] = {handle_socks5_init_host, handle_unsupported_state_guest},
    [(int)TcpState::SOCKS5_CONNECTING] = {handle_socks5_connecting_host,
	handle_unsupported_state_guest},
    [(int)TcpState::HTTP_CONNECT_WAIT] = {handle_http_connect_wait_host,
	handle_unsupported_state_guest},
    [(int)TcpState::ESTABLISHED] = {handle_data_transfer_host, handle_data_transfer_guest},
    [(int)TcpState::FIN_WAIT_1] = {handle_data_transfer_host, handle_data_transfer_guest},
    [(int)TcpState::FIN_WAIT_2] = {handle_data_transfer_host, handle_data_transfer_guest},
    [(int)TcpState::CLOSING] = {handle_unsupported_state_host, handle_unsupported_state_guest},
    [(int)TcpState::TIME_WAIT] = {handle_unsupported_state_host, handle_unsupported_state_guest},
    [(int)TcpState::CLOSE_WAIT] = {handle_data_transfer_host, handle_data_transfer_guest},
};

static void tcp_process_data(Context* ctx, TcpFlow* flow, const tcp_hdr* tcp,
    std::span<const uint8_t> payload, uint8_t doff) {
	uint32_t seq = ntohl(tcp->seq);
	uint32_t ack = ntohl(tcp->ack_seq);

	if (tcp->flags & NSTUN_TCP_FLAG_RST) {
		LOG_D("Received RST from guest");
		tcp_destroy_flow(ctx, flow);
		return;
	}

	if (flow->state == TcpState::SYN_SENT) {
		if (!flow->inbound || !is_pure_syn_ack(tcp->flags)) {
			LOG_D("Ignoring packet before the TCP handshake is complete");
			return;
		}
		if (ack != flow->seq_to_guest) {
			LOG_D("Ignoring SYN-ACK with invalid ACK number");
			return;
		}
		flow->state = TcpState::ESTABLISHED;
		flow->ack_from_guest = ack;
		flow->seq_from_guest = seq + 1;
		flow->ack_to_guest = flow->seq_from_guest;
		flow->peer_wscale = tcp_parse_wscale(tcp, doff);
		flow->peer_window = ntohs(tcp->window);
		flow->dup_ack_count = 0;
		flow->last_active = time(NULL);
		flow->last_rto_activity = flow->last_active;
		flow->syn_acked = true;

		tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);

		if (!flow->tx_buffer.empty() || flow->host_eof) {
			push_to_guest(ctx, flow);
		}

		tcp_maybe_resume_host_read(ctx, flow);
		return;
	}

	if (flow->state == TcpState::ESTABLISHED || flow->state == TcpState::FIN_WAIT_1 ||
	    flow->state == TcpState::FIN_WAIT_2 || flow->state == TcpState::CLOSE_WAIT) {
		/* Retransmitted SYN from guest when our SYN-ACK was dropped on tap_fd EAGAIN */
		if (!flow->inbound && !flow->syn_acked && is_pure_syn(tcp->flags) &&
		    seq + 1 == flow->seq_from_guest) {
			flow->peer_wscale = tcp_parse_wscale(tcp, doff);
			flow->peer_window = ntohs(tcp->window);
			flow->seq_to_guest = flow->ack_from_guest;
			tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
			flow->seq_to_guest = flow->ack_from_guest + 1;
			tcp_advance_snd_max(flow);
			flow->last_rto_activity = time(NULL);
			return;
		}

		/* Retransmitted SYN|ACK on inbound flow when our 3rd-handshake ACK was dropped */
		if (flow->inbound && is_pure_syn_ack(tcp->flags) &&
		    seq + 1 == flow->seq_from_guest && ack == flow->ack_from_guest) {
			flow->peer_window = ntohs(tcp->window);
			uint32_t saved_seq = flow->seq_to_guest;
			flow->seq_to_guest = flow->ack_from_guest;
			tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
			flow->seq_to_guest = saved_seq;
			push_to_guest(ctx, flow);
			return;
		}

		const uint8_t* data = payload.data() + doff;
		size_t data_len = payload.size() - doff;

		/* Defense-in-depth: cap to MTU to prevent int32_t overflow in seq arithmetic */
		if (data_len > NSTUN_MTU) {
			return;
		}

		if (data_len > 0 && !flow->guest_eof &&
		    (flow->syn_acked ||
			((tcp->flags & NSTUN_TCP_FLAG_ACK) && ack == flow->max_seq_to_guest))) {
			int32_t diff = seq - flow->ack_to_guest;
			int32_t end_diff = (seq + (uint32_t)data_len) - flow->ack_to_guest;

			if (diff <= 0 && end_diff > 0) {
				uint32_t overlap = flow->ack_to_guest - seq;
				const uint8_t* new_data = data + overlap;
				size_t new_data_len = data_len - overlap;

				if (new_data_len >
				    TCP_RX_BUFFER_HARD_CAP - flow->rx_buffer.size()) {
					LOG_D("TCP rx_buffer reached 8MB limit (DoS protection), "
					      "dropping");
					return;
				}
				if (!ctx->tcp_rx_buffer_budget.try_reserve(new_data_len)) {
					LOG_D("Aggregate TCP rx_buffer reached %zuMB limit (DoS "
					      "protection), dropping",
					    ctx->tcp_rx_buffer_budget.limit() / (1024 * 1024));
					return;
				}

				flow->last_active = time(NULL);
				flow->seq_from_guest += new_data_len;
				flow->ack_to_guest = flow->seq_from_guest;

				size_t state_idx = static_cast<size_t>(flow->state);
				if (state_idx < sizeof(kStateTable) / sizeof(kStateTable[0])) {
					if (kStateTable[state_idx].on_guest_packet(ctx, flow,
						std::span<const uint8_t>(new_data, new_data_len))) {
						return; /* Flow was destroyed */
					}
				}
			} else if (diff > 0) {
				tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
			} else {
				tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
			}
		}

		/* Process ACKs from guest */
		if (tcp->flags & NSTUN_TCP_FLAG_ACK) {
			int32_t acked_bytes = static_cast<int32_t>(ack - flow->ack_from_guest);
			bool ack_in_bounds =
			    acked_bytes >= 0 &&
			    static_cast<int32_t>(ack - flow->max_seq_to_guest) <= 0;

			uint32_t old_window = flow->peer_window;
			uint32_t new_window = old_window;
			if (ack_in_bounds && !(tcp->flags & NSTUN_TCP_FLAG_SYN)) {
				new_window = static_cast<uint32_t>(ntohs(tcp->window))
					     << flow->peer_wscale;
				flow->peer_window = new_window;
			}

			/*
			 * RFC 793: an acceptable ACK must not acknowledge data
			 * we never sent (SEG.ACK <= SND.MAX). Without this the
			 * guest can advance tx_acked_offset past tx_buffer.size(),
			 * which the framing in push_to_guest() relies on staying
			 * within bounds.
			 */
			if (acked_bytes > 0 && ack_in_bounds) {
				flow->ack_from_guest = ack;
				if (static_cast<int32_t>(ack - flow->seq_to_guest) > 0) {
					flow->seq_to_guest = ack;
				}
				flow->dup_ack_count = 0;
				flow->last_active = time(NULL);
				flow->last_rto_activity = flow->last_active;
				if (!flow->syn_acked) {
					flow->syn_acked = true;
					acked_bytes--;
				}
				if (flow->fin_sent && !flow->fin_acked &&
				    ack == flow->max_seq_to_guest) {
					flow->fin_acked = true;
					acked_bytes--;
				}
				/* acked_bytes is now reliably >= 0 after the
				 * SYN/FIN decrements above */
				size_t advance = (acked_bytes > 0) ? (size_t)acked_bytes : 0;
				flow->tx_acked_offset += advance;

				size_t erase_len = flow->tx_acked_offset;
				if (erase_len > flow->tx_buffer.size()) {
					erase_len = flow->tx_buffer.size();
				}

				if (erase_len > 65536 || erase_len == flow->tx_buffer.size()) {
					flow->tx_buffer.erase(flow->tx_buffer.begin(),
					    flow->tx_buffer.begin() + erase_len);
					flow->tx_acked_offset -= erase_len;
				}

				tcp_maybe_resume_host_read(ctx, flow);

				if (flow->fin_acked && flow->guest_eof && flow->guest_fin_acked &&
				    !(tcp->flags & NSTUN_TCP_FLAG_FIN) &&
				    flow->tx_buffer.size() <= flow->tx_acked_offset &&
				    flow->rx_sent_offset >= flow->rx_buffer.size()) {
					tcp_destroy_flow(ctx, flow);
					return;
				}

				push_to_guest(ctx, flow);
			} else if (acked_bytes == 0 && ack_in_bounds &&
				   !(tcp->flags & (NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_SYN |
						      NSTUN_TCP_FLAG_RST))) {
				if (flow->syn_acked && flow->host_fd != -1 && !flow->host_eof &&
				    (flow->state == TcpState::ESTABLISHED ||
					flow->state == TcpState::CLOSE_WAIT)) {
					flow->last_active = time(NULL);
				}
				if (new_window > old_window) {
					/* Window update (pure or piggybacked): resume without
					 * rewinding */
					flow->dup_ack_count = 0;
					push_to_guest(ctx, flow);
				} else if (new_window < old_window) {
					/* RFC 5681 §2: window update (shrink) is not a duplicate
					 * ACK */
					flow->dup_ack_count = 0;
				} else if (data_len == 0) {
					if (new_window == 0) {
						/* Zero-window ACK: hold off until window opens or
						 * persist probe */
						flow->dup_ack_count = 0;
					} else if (flow->syn_acked &&
						   static_cast<int32_t>(flow->max_seq_to_guest -
									flow->ack_from_guest) > 0) {
						/* RFC 5681: fast-retransmit one segment on 3rd dup
						 * ACK without clobbering SND.MAX or rewinding
						 * seq_to_guest. */
						if (flow->dup_ack_count < 255) {
							flow->dup_ack_count++;
						}
						if (flow->dup_ack_count == 3) {
							uint32_t saved_seq = flow->seq_to_guest;
							flow->seq_to_guest = flow->ack_from_guest;
							push_to_guest(
							    ctx, flow, /*single_segment=*/true);
							if (flow->seq_to_guest ==
							    flow->ack_from_guest) {
								/* tap_fd EAGAIN: retry on next dup
								 * ACK */
								flow->dup_ack_count = 2;
							} else {
								flow->last_rto_activity =
								    time(NULL);
							}
							flow->seq_to_guest = saved_seq;
						}
					}
				}
			}

			if (flow->state == TcpState::FIN_WAIT_1 && ack == flow->max_seq_to_guest) {
				flow->state = TcpState::FIN_WAIT_2;
			}
		}

		if ((tcp->flags & NSTUN_TCP_FLAG_FIN) && flow->syn_acked) {
			if (flow->guest_eof) {
				/* Duplicate FIN: re-ACK without incrementing seq_from_guest
				 * again */
				bool ack_sent = tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
				if (ack_sent) {
					flow->guest_fin_acked = true;
				}
				if (ack_sent && flow->guest_fin_acked && flow->fin_acked &&
				    flow->tx_buffer.size() <= flow->tx_acked_offset &&
				    flow->rx_sent_offset >= flow->rx_buffer.size()) {
					tcp_destroy_flow(ctx, flow);
				}
				return;
			}
			/* Only accept FIN once all preceding bytes up to FIN have been received */
			if (seq + static_cast<uint32_t>(data_len) != flow->ack_to_guest) {
				tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);
				return;
			}
			LOG_D("Received FIN from guest");
			flow->last_active = time(NULL);
			flow->seq_from_guest++;
			flow->ack_to_guest = flow->seq_from_guest;

			bool fin_ack_sent = tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_ACK);

			flow->guest_eof = true;
			if (fin_ack_sent) {
				flow->guest_fin_acked = true;
			}
			if (flow->host_fd != -1 && flow->rx_sent_offset >= flow->rx_buffer.size()) {
				shutdown(flow->host_fd, SHUT_WR);
			}

			if (flow->state == TcpState::ESTABLISHED) {
				flow->state = TcpState::CLOSE_WAIT;
			} else if (flow->state == TcpState::FIN_WAIT_1) {
				flow->state = TcpState::CLOSING;
			} else if (flow->state == TcpState::FIN_WAIT_2) {
				flow->state = TcpState::TIME_WAIT;
			}

			if (flow->guest_fin_acked && flow->fin_acked &&
			    flow->tx_buffer.size() <= flow->tx_acked_offset &&
			    flow->rx_sent_offset >= flow->rx_buffer.size()) {
				tcp_destroy_flow(ctx, flow);
				return;
			}

			push_to_guest(ctx, flow);
			return;
		}
	}
}

/*
 * Initialize all common TcpFlow fields for a new outbound connection.
 * Callers set key4/key6 themselves (type-specific) before calling this.
 *
 * seq_from_guest: the SYN sequence number from the guest + 1.
 */
static void init_outbound_flow_common(TcpFlow* flow, int fd, bool is_ipv6, ProxyMode proxy,
    uint32_t seq_from_guest, uint16_t peer_window, uint8_t peer_wscale) {
	flow->host_fd = fd;
	flow->is_ipv6 = is_ipv6;
	flow->state = TcpState::SYN_SENT;
	flow->proxy_mode = proxy;
	flow->host_eof = false;
	flow->guest_eof = false;
	flow->guest_fin_acked = false;
	flow->fin_sent = false;
	flow->syn_acked = false;
	flow->fin_acked = false;
	flow->seq_to_guest = (uint32_t)util::rnd64();
	flow->max_seq_to_guest = flow->seq_to_guest;
	flow->seq_from_guest = seq_from_guest;
	flow->ack_to_guest = seq_from_guest;
	flow->ack_from_guest = flow->seq_to_guest; /* ACK our own SYN */
	flow->peer_window = peer_window;
	flow->peer_wscale = peer_wscale;
	flow->dup_ack_count = 0;
	flow->tx_acked_offset = 0;
	flow->rx_sent_offset = 0;
	flow->epoll_out_registered = true;
	flow->epoll_in_disabled = false;
	flow->host_fd_in_epoll = true;
	flow->inbound = false;
	flow->last_active = time(NULL);
	flow->last_rto_activity = flow->last_active;
}

/*
 * Attempt a non-blocking connect() and dispatch the result.
 *
 * - Immediate success (loopback / same-host): calls handle_host_tcp_connected.
 * - EINPROGRESS: returns; EPOLLOUT will fire when the connection completes.
 * - Any other error: RSTs the guest and destroys the flow.
 */
static void tcp_do_connect(
    Context* ctx, TcpFlow* flow, int fd, const struct sockaddr* addr, socklen_t addrlen) {
	int ret = connect(fd, addr, addrlen);
	if (ret == 0) {
		handle_host_tcp_connected(ctx, flow, fd);
	} else if (errno == EINPROGRESS || errno == EINTR) {
		/* Non-blocking connect proceeds asynchronously; EPOLLOUT fires on completion */
	} else {
		PLOG_E("connect() failed");
		tcp_rst_and_destroy(ctx, flow);
	}
}

void handle_tcp4(Context* ctx, const ip4_hdr* ip, std::span<const uint8_t> payload) {
	if (payload.size() < sizeof(tcp_hdr)) {
		return;
	}

	const tcp_hdr* tcp = reinterpret_cast<const tcp_hdr*>(payload.data());
	uint8_t doff = tcp_doff(tcp) * 4;
	if (doff < sizeof(tcp_hdr) || doff > payload.size()) {
		return;
	}

	/* Validate TCP checksum */
	pseudo_hdr4 phdr = {.saddr = ip->saddr,
	    .daddr = ip->daddr,
	    .zero = 0,
	    .protocol = IPPROTO_TCP,
	    .len = htons(payload.size())};
	uint32_t csum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	csum = compute_checksum_part(payload.data(), payload.size(), csum);
	if (finalize_checksum(csum) != 0) {
		LOG_D("Invalid IPv4 TCP checksum, dropping");
		return;
	}

	FlowKey4 key4 = {ip->saddr, ip->daddr, tcp->source, tcp->dest};

	uint32_t seq = ntohl(tcp->seq);

	auto it = ctx->ipv4_tcp_flows_by_key.find(key4);
	TcpFlow* flow = nullptr;

	if (it != ctx->ipv4_tcp_flows_by_key.end()) {
		flow = it->second.get();
	} else {
		if (!is_pure_syn(tcp->flags) || tcp->source == 0 || tcp->dest == 0) {
			return;
		}
		if (flow_limit_reached(ctx->ipv4_tcp_flows_by_key.size(),
			ctx->ipv6_tcp_flows_by_key.size(), NSTUN_MAX_FLOWS)) {
			LOG_W(
			    "Maximum number of TCP flows (%zu) reached, dropping", NSTUN_MAX_FLOWS);
			return;
		}

		/* SYN: evaluate policies */
		uint16_t guest_port = ntohs(tcp->source);
		uint16_t dest_port = ntohs(tcp->dest);

		RuleResult rule = evaluate_rules4(ctx, NSTUN_DIR_GUEST_TO_HOST, NSTUN_PROTO_TCP,
		    ip->saddr, ip->daddr, guest_port, dest_port);

		if (rule.action == NSTUN_ACTION_DROP) {
			LOG_D("TCP connect to %s:%u dropped by policy",
			    ip4_to_string(ip->daddr).c_str(), dest_port);
			return;
		} else if (rule.action == NSTUN_ACTION_REJECT) {
			LOG_D("TCP connect to %s:%u rejected by policy",
			    ip4_to_string(ip->daddr).c_str(), dest_port);
			tcp_send_rst4(ctx, key4, 0, seq + 1);
			return;
		}

		/* All checks passed: open a socket and connect to the destination. */
		int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd == -1) {
			PLOG_E("socket(AF_INET, SOCK_STREAM)");
			return;
		}

		int opt = 1;
		if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt)) == -1) {
			PLOG_W("setsockopt(TCP_NODELAY)");
		}

		struct sockaddr_in dest_addr = INIT_SOCKADDR_IN(AF_INET);
		if (rule.action == NSTUN_ACTION_REDIRECT) {
			dest_addr.sin_addr.s_addr =
			    rule.redirect_ip4 ? rule.redirect_ip4 : key4.daddr4;
			dest_addr.sin_port =
			    rule.redirect_port ? htons(rule.redirect_port) : tcp->dest;
			LOG_D("Redirecting TCP flow guest %u to host %s:%u via policy (fd=%d)",
			    guest_port, ip4_to_string(dest_addr.sin_addr.s_addr).c_str(),
			    ntohs(dest_addr.sin_port), fd);
		} else if (rule.redirect_ip4 && rule.redirect_port) {
			dest_addr.sin_addr.s_addr = rule.redirect_ip4;
			dest_addr.sin_port = htons(rule.redirect_port);
			LOG_D("Redirecting TCP flow guest %u to host %s:%u via policy (fd=%d)",
			    guest_port, ip4_to_string(rule.redirect_ip4).c_str(),
			    rule.redirect_port, fd);
		} else {
			dest_addr.sin_addr.s_addr = key4.daddr4;
			dest_addr.sin_port = tcp->dest;
			LOG_D("New TCP flow guest %u -> host %s:%u (fd=%d)", guest_port,
			    ip4_to_string(key4.daddr4).c_str(), dest_port, fd);
		}

		struct epoll_event ev = {
		    .events = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP, .data = {.fd = fd}};
		if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
			PLOG_E("epoll_ctl(EPOLL_CTL_ADD)");
			close(fd);
			return;
		}

		std::unique_ptr<TcpFlow> flow_ptr = std::make_unique<TcpFlow>();
		flow = flow_ptr.get();
		flow->key4 = key4;
		init_outbound_flow_common(flow, fd, /*is_ipv6=*/false,
		    proxy_mode_from_action(rule.action), seq + 1, ntohs(tcp->window),
		    tcp_parse_wscale(tcp, doff));

		ctx->ipv4_tcp_flows_by_key[key4] = std::move(flow_ptr);
		ctx->flows_by_fd[fd] = flow;

		tcp_do_connect(ctx, flow, fd, (struct sockaddr*)&dest_addr, sizeof(dest_addr));
		return;
	}

	tcp_process_data(ctx, flow, tcp, payload, doff);
}

void handle_host_tcp_connected(Context* ctx, TcpFlow* flow, int fd) {
	int err = 0;
	socklen_t errlen = sizeof(err);
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == -1 || err != 0) {
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	struct epoll_event ev = {.events = EPOLLIN | EPOLLERR | EPOLLHUP, .data = {.fd = fd}};
	if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, fd, &ev) == -1) {
		PLOG_E("epoll_ctl(EPOLL_CTL_MOD) after connect");
		tcp_rst_and_destroy(ctx, flow);
		return;
	}
	flow->epoll_out_registered = false;

	switch (flow->proxy_mode) {
	case ProxyMode::NONE:
		flow->state = TcpState::ESTABLISHED;
		tcp_send_packet(ctx, flow, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
		flow->seq_to_guest++;
		tcp_advance_snd_max(flow);
		flow->last_rto_activity = time(NULL);
		return;

	case ProxyMode::HTTP_CONNECT: {
		flow->state = TcpState::HTTP_CONNECT_WAIT;
		const uint8_t* addr = flow->is_ipv6
					  ? flow->key6.daddr6
					  : reinterpret_cast<const uint8_t*>(&flow->key4.daddr4);
		uint16_t port = flow->is_ipv6 ? flow->key6.dport : flow->key4.dport;
		if (nstun::send_http_connect(fd, addr, port, flow->is_ipv6) < 0) {
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		return;
	}

	case ProxyMode::SOCKS5:
		flow->state = TcpState::SOCKS5_INIT;
		if (nstun::send_socks5_greeting(fd) < 0) {
			PLOG_E("send() SOCKS5 greeting");
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		return;
	}
}

void handle_host_tcp_data(Context* ctx, TcpFlow* flow, int fd) {
	size_t state_idx = static_cast<size_t>(flow->state);
	if (state_idx >= sizeof(kStateTable) / sizeof(kStateTable[0])) {
		LOG_W("Invalid TCP state: %zu", state_idx);
		tcp_rst_and_destroy(ctx, flow);
		return;
	}

	kStateTable[state_idx].on_host_data(ctx, flow, fd);
}

/* Out-of-switch dispatch for goto targets above */
void handle_host_tcp_data_eof(Context* ctx, TcpFlow* flow, int fd) {
	LOG_D("Handling EOF. host_eof=%d epoll_in_disabled=%d", flow->host_eof,
	    flow->epoll_in_disabled);
	if (!flow->host_eof) {
		flow->host_eof = true;
		if (!flow->epoll_in_disabled) {
			if (flow->host_fd_in_epoll) {
				struct epoll_event ev = {
				    .events = EPOLLERR | EPOLLHUP |
					      (flow->epoll_out_registered ? (uint32_t)EPOLLOUT : 0),
				    .data = {.fd = fd}};
				if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, fd, &ev) == -1) {
					PLOG_E("epoll_ctl(EPOLL_CTL_MOD) failed in eof");
				} else {
					LOG_D("epoll_ctl(EPOLL_CTL_MOD) removed EPOLLIN "
					      "successfully");
				}
			}
			flow->epoll_in_disabled = true;
		}
	}
	push_to_guest(ctx, flow);
}

void handle_host_tcp(Context* ctx, TcpFlow* flow, uint32_t events) {
	int fd = flow->host_fd;
	flow->last_active = time(NULL);

	LOG_D("handle_host_tcp fd=%d, events=0x%x, state=%d", fd, events, (int)flow->state);

	if (flow->state == TcpState::SYN_SENT && (events & EPOLLOUT)) {
		if (flow->inbound) {
			/* Inbound flow already connected, waiting for SYN-ACK from guest.
			 * Avoid immediate EPOLLOUT spin while preserving epoll_in_disabled. */
			if (flow->epoll_out_registered) {
				if (flow->host_fd_in_epoll) {
					struct epoll_event ev_mod = {
					    .events = (flow->epoll_in_disabled
							      ? 0U
							      : static_cast<uint32_t>(EPOLLIN)) |
						      EPOLLERR | EPOLLHUP,
					    .data = {.fd = fd}};
					epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, fd, &ev_mod);
				}
				flow->epoll_out_registered = false;
			}
		} else {
			handle_host_tcp_connected(ctx, flow, fd);
			return;
		}
	}

	if (events & EPOLLIN) {
		handle_host_tcp_data(ctx, flow, fd);
		/* handle_host_tcp_data may destroy the flow (e.g. RST, error) */
		if (ctx->flows_by_fd.find(fd) == ctx->flows_by_fd.end()) {
			return;
		}
	}

	if ((events & EPOLLOUT) && flow->rx_buffer.size() > flow->rx_sent_offset) {
		if (flow->state == TcpState::ESTABLISHED || flow->state == TcpState::CLOSE_WAIT) {
			if (flush_to_host(ctx, flow)) {
				return; /* Flow was destroyed */
			}
		}
	}

	/* Handle EPOLLHUP/EPOLLERR: drain any unread bytes in the kernel receive
	 * queue before checking SO_ERROR or closing host_fd, and detach from epoll
	 * to avoid 100% CPU spin on a hung-up socket while preserving TcpFlow
	 * until tx_buffer and FIN drain. */
	if (events & (EPOLLHUP | EPOLLERR)) {
		if (flow->state == TcpState::SOCKS5_INIT ||
		    flow->state == TcpState::SOCKS5_CONNECTING ||
		    flow->state == TcpState::HTTP_CONNECT_WAIT ||
		    (!flow->inbound && flow->state == TcpState::SYN_SENT)) {
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
		while (!flow->host_eof && !flow->epoll_in_disabled) {
			size_t prev_tx = flow->tx_buffer.size();
			handle_host_tcp_data(ctx, flow, fd);
			if (ctx->flows_by_fd.find(fd) == ctx->flows_by_fd.end()) {
				return;
			}
			if (flow->tx_buffer.size() == prev_tx && !flow->host_eof &&
			    !flow->epoll_in_disabled) {
				/* recv() returned EAGAIN with no unread data */
				if (events & EPOLLERR) {
					int err = 0;
					socklen_t errlen = sizeof(err);
					if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) ==
						0 &&
					    err != 0) {
						tcp_rst_and_destroy(ctx, flow);
						return;
					}
				}
				flow->host_eof = true;
				flow->epoll_in_disabled = true;
				push_to_guest(ctx, flow);
				if (ctx->flows_by_fd.find(fd) == ctx->flows_by_fd.end()) {
					return;
				}
				break;
			}
		}
		if (!flow->host_eof) {
			/* Backpressure paused draining before kernel receive queue reached
			 * EOF. Detach fd from epoll to stop EPOLLHUP/EPOLLERR spin; keep
			 * host_fd open so unread bytes resume once tx_buffer drops below
			 * TCP_TX_BUFFER_RESUME. */
			if (flow->host_fd_in_epoll) {
				epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
				flow->host_fd_in_epoll = false;
				flow->epoll_out_registered = false;
			}
			return;
		}
		if (events & EPOLLERR) {
			int err = 0;
			socklen_t errlen = sizeof(err);
			if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) == 0 && err != 0) {
				tcp_rst_and_destroy(ctx, flow);
				return;
			}
		}
		if (flow->rx_sent_offset < flow->rx_buffer.size()) {
			if (flush_to_host(ctx, flow)) {
				return;
			}
		}
		if (flow->rx_sent_offset >= flow->rx_buffer.size()) {
			/* Both host read and write are done on EPOLLHUP/EPOLLERR: stop
			 * polling fd */
			if (flow->host_fd_in_epoll) {
				epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, fd, nullptr);
				flow->host_fd_in_epoll = false;
			}
			ctx->flows_by_fd.erase(fd);
			flow->epoll_out_registered = false;
			close(fd);
			flow->host_fd = -1;
			if (flow->guest_eof && flow->guest_fin_acked &&
			    flow->tx_buffer.size() <= flow->tx_acked_offset && flow->fin_acked) {
				tcp_destroy_flow(ctx, flow);
				return;
			}
		} else {
			/* Socket reported HUP/ERR yet rx_buffer could not be flushed;
			 * avoid leaving a level-triggered HUP/ERR fd spinning in epoll. */
			tcp_rst_and_destroy(ctx, flow);
			return;
		}
	}
}

void handle_host_tcp_accept(Context* ctx, int listen_fd, const nstun_rule_t& rule) {
	LOG_D("handle_host_tcp_accept listen_fd=%d", listen_fd);
	struct sockaddr_storage client_ss = {};
	socklen_t addrlen = sizeof(client_ss);
	int fd = TEMP_FAILURE_RETRY(accept4(
	    listen_fd, (struct sockaddr*)&client_ss, &addrlen, SOCK_NONBLOCK | SOCK_CLOEXEC));
	if (fd == -1) {
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			PLOG_E("accept4()");
		}
		return;
	}

	bool fd_owned_by_flow = false;
	defer {
		if (!fd_owned_by_flow) {
			close(fd);
		}
	};

	if (flow_limit_reached(ctx->ipv4_tcp_flows_by_key.size(), ctx->ipv6_tcp_flows_by_key.size(),
		NSTUN_MAX_FLOWS)) {
		LOG_W("Max TCP flows (%zu) reached, dropping inbound connection", NSTUN_MAX_FLOWS);
		return;
	}

	/*
	 * A HOST_TO_GUEST listener is created from a REDIRECT rule, but the
	 * accepted peer still has to pass the ordered HOST_TO_GUEST policy.
	 * Validate the peer tuple, resolve the guest/gateway addresses, and
	 * check for flow-key collisions before registering fd in epoll or
	 * allocating a TcpFlow.
	 */
	FlowKey4 key4 = {};
	FlowKey6 key6 = {};
	if (rule.is_ipv6) {
		if (client_ss.ss_family != AF_INET6 || addrlen < sizeof(struct sockaddr_in6)) {
			LOG_W("Unexpected peer address family (%u) on IPv6 listener",
			    client_ss.ss_family);
			return;
		}
		const struct sockaddr_in6* client6 =
		    reinterpret_cast<const struct sockaddr_in6*>(&client_ss);
		struct sockaddr_in6 server6 = INIT_SOCKADDR_IN6(AF_INET6);
		socklen_t servlen6 = sizeof(server6);
		if (getsockname(fd, (struct sockaddr*)&server6, &servlen6) == -1) {
			PLOG_E("getsockname() for inbound TCP6");
			return;
		}
		if (!rule_matches6(rule, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
			client6->sin6_addr.s6_addr, server6.sin6_addr.s6_addr,
			ntohs(client6->sin6_port), ntohs(server6.sin6_port))) {
			LOG_W("Blocking inbound TCP6 connection outside listener REDIRECT rule");
			return;
		}

		RuleResult policy = evaluate_rules6(ctx, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
		    client6->sin6_addr.s6_addr, server6.sin6_addr.s6_addr,
		    ntohs(client6->sin6_port), ntohs(server6.sin6_port));

		if (policy.action == NSTUN_ACTION_DROP || policy.action == NSTUN_ACTION_REJECT) {
			LOG_W("Blocking inbound TCP6 connection by HOST_TO_GUEST policy");
			return;
		}

		const in6_addr redirect_addr = ip6_from_bytes(rule.redirect_ip6);
		const bool has_redirect_ip6 = !IN6_IS_ADDR_UNSPECIFIED(&redirect_addr);
		const uint8_t* target_guest_ip6 =
		    has_redirect_ip6 ? rule.redirect_ip6 : ctx->guest_ip6;
		const in6_addr target_guest_addr = ip6_from_bytes(target_guest_ip6);
		if (IN6_IS_ADDR_UNSPECIFIED(&target_guest_addr)) {
			LOG_W("Dropping inbound TCP6 connection: guest IPv6 address is "
			      "unconfigured");
			return;
		}

		/* Loopback->gateway rewrite for IPv6: prevent martian drops in guest */
		uint8_t client_ip6[IPV6_ADDR_LEN];
		memcpy(client_ip6, &client6->sin6_addr, sizeof(client_ip6));
		if (IN6_IS_ADDR_LOOPBACK(&client6->sin6_addr)) {
			const in6_addr gw_addr = ip6_from_bytes(ctx->host_ip6);
			if (IN6_IS_ADDR_UNSPECIFIED(&gw_addr)) {
				LOG_W("Dropping inbound loopback TCP6 connection: host IPv6 "
				      "gateway is unconfigured");
				return;
			}
			memcpy(client_ip6, ctx->host_ip6, sizeof(client_ip6));
		}

		memcpy(key6.saddr6, target_guest_ip6, sizeof(key6.saddr6));
		memcpy(key6.daddr6, client_ip6, sizeof(key6.daddr6));
		key6.sport = rule.redirect_port ? htons(rule.redirect_port) : server6.sin6_port;
		key6.dport = client6->sin6_port;

		if (ctx->ipv6_tcp_flows_by_key.find(key6) != ctx->ipv6_tcp_flows_by_key.end()) {
			LOG_W("IPv6 flow already exists");
			return;
		}
	} else {
		if (client_ss.ss_family != AF_INET || addrlen < sizeof(struct sockaddr_in)) {
			LOG_W("Unexpected peer address family (%u) on IPv4 listener",
			    client_ss.ss_family);
			return;
		}
		const struct sockaddr_in* client4 =
		    reinterpret_cast<const struct sockaddr_in*>(&client_ss);
		struct sockaddr_in server4 = INIT_SOCKADDR_IN(AF_INET);
		socklen_t servlen4 = sizeof(server4);
		if (getsockname(fd, (struct sockaddr*)&server4, &servlen4) == -1) {
			PLOG_E("getsockname() for inbound TCP");
			return;
		}
		if (!rule_matches4(rule, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
			client4->sin_addr.s_addr, server4.sin_addr.s_addr, ntohs(client4->sin_port),
			ntohs(server4.sin_port))) {
			LOG_W("Blocking inbound TCP connection outside listener REDIRECT rule");
			return;
		}

		RuleResult policy = evaluate_rules4(ctx, NSTUN_DIR_HOST_TO_GUEST, NSTUN_PROTO_TCP,
		    client4->sin_addr.s_addr, server4.sin_addr.s_addr, ntohs(client4->sin_port),
		    ntohs(server4.sin_port));

		if (policy.action == NSTUN_ACTION_DROP || policy.action == NSTUN_ACTION_REJECT) {
			LOG_W("Blocking inbound TCP connection by HOST_TO_GUEST policy");
			return;
		}

		const uint32_t target_guest_ip4 =
		    rule.redirect_ip4 ? rule.redirect_ip4 : ctx->guest_ip4;
		if (target_guest_ip4 == htonl(INADDR_ANY)) {
			LOG_W("Dropping inbound TCP connection: guest IPv4 address is "
			      "unconfigured");
			return;
		}

		uint32_t client_ip = client4->sin_addr.s_addr;
		if (IN_LOOPBACK(ntohl(client_ip))) {
			if (ctx->host_ip4 == htonl(INADDR_ANY)) {
				LOG_W("Dropping inbound loopback TCP connection: host IPv4 "
				      "gateway is unconfigured");
				return;
			}
			client_ip = ctx->host_ip4; /* Prevent martian drops in guest */
		}

		key4 = {
		    .saddr4 = target_guest_ip4,
		    .daddr4 = client_ip,
		    .sport = rule.redirect_port ? htons(rule.redirect_port) : server4.sin_port,
		    .dport = client4->sin_port,
		};

		if (ctx->ipv4_tcp_flows_by_key.find(key4) != ctx->ipv4_tcp_flows_by_key.end()) {
			LOG_W("Flow already exists");
			return;
		}
	}

	LOG_D("Accepted fd=%d", fd);

	int opt = 1;
	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt)) == -1) {
		PLOG_W("setsockopt(TCP_NODELAY)");
	}

	struct epoll_event ev = {.events = EPOLLIN | EPOLLERR | EPOLLHUP, .data = {.fd = fd}};
	if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
		PLOG_E("epoll_ctl(EPOLL_CTL_ADD) for host accept");
		return;
	}

	std::unique_ptr<TcpFlow> flow_ptr = std::make_unique<TcpFlow>();
	TcpFlow* flow = flow_ptr.get();
	flow->host_fd = fd;
	fd_owned_by_flow = true;
	flow->is_ipv6 = rule.is_ipv6;
	flow->host_fd_in_epoll = true;
	flow->state = TcpState::SYN_SENT;
	flow->epoll_out_registered = false;
	flow->epoll_in_disabled = false;
	flow->host_eof = false;
	flow->guest_eof = false;
	flow->guest_fin_acked = false;
	flow->fin_sent = false;
	flow->syn_acked = false;
	flow->fin_acked = false;
	flow->proxy_mode = ProxyMode::NONE; /* Proxies not supported for inbound */
	flow->last_active = time(NULL);
	flow->last_rto_activity = flow->last_active;
	flow->inbound = true;

	flow->seq_from_guest = 0;
	flow->ack_to_guest = 0;
	flow->seq_to_guest = (uint32_t)util::rnd64();
	flow->max_seq_to_guest = flow->seq_to_guest;
	flow->ack_from_guest = flow->seq_to_guest;
	flow->tx_acked_offset = 0;

	if (rule.is_ipv6) {
		flow->key6 = key6;
		ctx->ipv6_tcp_flows_by_key[key6] = std::move(flow_ptr);
		ctx->flows_by_fd[fd] = flow;

		LOG_D("Sending SYN to guest (IPv6)");
		tcp_send_packet6(ctx, flow, NSTUN_TCP_FLAG_SYN);
		flow->seq_to_guest++;
		tcp_advance_snd_max(flow);

		LOG_D("Accepted inbound TCP6 %s:%u -> %s:%u (fd=%d)",
		    ip6_to_string(key6.daddr6).c_str(), ntohs(key6.dport),
		    ip6_to_string(key6.saddr6).c_str(), ntohs(key6.sport), fd);
	} else {
		flow->key4 = key4;
		ctx->ipv4_tcp_flows_by_key[key4] = std::move(flow_ptr);
		ctx->flows_by_fd[fd] = flow;

		/* Initiate the flow to the guest by sending SYN */
		LOG_D("Sending SYN to guest");
		tcp_send_packet4(ctx, flow, NSTUN_TCP_FLAG_SYN);
		flow->seq_to_guest++;
		tcp_advance_snd_max(flow);

		LOG_D("Accepted inbound TCP %s:%u -> %s:%u (fd=%d)",
		    ip4_to_string(key4.daddr4).c_str(), ntohs(key4.dport),
		    ip4_to_string(key4.saddr4).c_str(), ntohs(key4.sport), fd);
	}
}

void handle_tcp6(Context* ctx, const ip6_hdr* ip, std::span<const uint8_t> payload) {
	if (payload.size() < sizeof(tcp_hdr)) return;
	const tcp_hdr* tcp = reinterpret_cast<const tcp_hdr*>(payload.data());
	uint8_t doff = tcp_doff(tcp) * 4;
	if (doff < sizeof(tcp_hdr) || doff > payload.size()) return;

	/* Validate TCP checksum */
	pseudo_hdr6 phdr = {};
	phdr.len = htonl(payload.size());
	phdr.next_header = IPPROTO_TCP;
	memcpy(phdr.saddr, ip->saddr, sizeof(phdr.saddr));
	memcpy(phdr.daddr, ip->daddr, sizeof(phdr.daddr));
	uint32_t csum = compute_checksum_part(&phdr, sizeof(phdr), 0);
	csum = compute_checksum_part(payload.data(), payload.size(), csum);
	if (finalize_checksum(csum) != 0) {
		LOG_D("Invalid IPv6 TCP checksum, dropping");
		return;
	}

	FlowKey6 key6 = {};
	memcpy(key6.saddr6, ip->saddr, sizeof(key6.saddr6));
	memcpy(key6.daddr6, ip->daddr, sizeof(key6.daddr6));
	key6.sport = tcp->source;
	key6.dport = tcp->dest;

	uint32_t seq = ntohl(tcp->seq);

	auto it = ctx->ipv6_tcp_flows_by_key.find(key6);
	TcpFlow* flow = nullptr;

	if (it != ctx->ipv6_tcp_flows_by_key.end()) {
		flow = it->second.get();
	} else {
		if (!is_pure_syn(tcp->flags) || tcp->source == 0 || tcp->dest == 0) return;
		if (flow_limit_reached(ctx->ipv4_tcp_flows_by_key.size(),
			ctx->ipv6_tcp_flows_by_key.size(), NSTUN_MAX_FLOWS)) {
			LOG_W(
			    "Maximum number of TCP flows (%zu) reached, dropping", NSTUN_MAX_FLOWS);
			return;
		}

		uint16_t guest_port = ntohs(tcp->source);
		uint16_t dest_port = ntohs(tcp->dest);

		RuleResult rule = evaluate_rules6(ctx, NSTUN_DIR_GUEST_TO_HOST, NSTUN_PROTO_TCP,
		    ip->saddr, ip->daddr, guest_port, dest_port);

		if (rule.action == NSTUN_ACTION_DROP) {
			LOG_D("IPv6 TCP connect to port %u dropped by policy", dest_port);
			return;
		} else if (rule.action == NSTUN_ACTION_REJECT) {
			LOG_D("IPv6 TCP connect to port %u rejected by policy", dest_port);
			tcp_send_rst6(ctx, key6, 0, seq + 1);
			return;
		}

		bool use_proxy = (rule.action == NSTUN_ACTION_ENCAP_SOCKS5 ||
				  rule.action == NSTUN_ACTION_ENCAP_CONNECT);

		/* Proxy connections always go via an IPv4 socket to the proxy host */
		int family = use_proxy ? AF_INET : AF_INET6;
		int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (fd == -1) {
			PLOG_E("socket() IPv6 TCP outbound");
			return;
		}

		int opt = 1;
		if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt)) == -1) {
			PLOG_W("setsockopt(TCP_NODELAY)");
		}

		struct epoll_event ev = {
		    .events = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP, .data = {.fd = fd}};
		if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
			PLOG_E("epoll_ctl(EPOLL_CTL_ADD) for IPv6 TCP");
			close(fd);
			return;
		}

		std::unique_ptr<TcpFlow> flow_ptr = std::make_unique<TcpFlow>();
		flow = flow_ptr.get();
		flow->key6 = key6;
		init_outbound_flow_common(flow, fd, /*is_ipv6=*/true,
		    proxy_mode_from_action(rule.action), seq + 1, ntohs(tcp->window),
		    tcp_parse_wscale(tcp, doff));

		ctx->ipv6_tcp_flows_by_key[key6] = std::move(flow_ptr);
		ctx->flows_by_fd[fd] = flow;

		if (use_proxy) {
			/* Proxy is always IPv4 */
			struct sockaddr_in dest_addr = INIT_SOCKADDR_IN(AF_INET);
			dest_addr.sin_addr.s_addr = rule.redirect_ip4;
			dest_addr.sin_port = htons(rule.redirect_port);
			LOG_D("Connecting IPv6 TCP flow guest %u to IPv4 proxy port %u (fd=%d)",
			    guest_port, rule.redirect_port, fd);
			tcp_do_connect(
			    ctx, flow, fd, (struct sockaddr*)&dest_addr, sizeof(dest_addr));
		} else {
			/* Direct IPv6 connection (or IPv6 redirect) */
			struct sockaddr_in6 dest_addr = INIT_SOCKADDR_IN6(AF_INET6);
			if (rule.action == NSTUN_ACTION_REDIRECT) {
				memcpy(&dest_addr.sin6_addr,
				    rule.has_redirect_ip6 ? rule.redirect_ip6 : key6.daddr6,
				    sizeof(dest_addr.sin6_addr));
				dest_addr.sin6_port =
				    rule.redirect_port ? htons(rule.redirect_port) : tcp->dest;
				LOG_D("Redirecting IPv6 TCP flow guest %u to %s:%u via policy "
				      "(fd=%d)",
				    guest_port, ip6_to_string(dest_addr.sin6_addr.s6_addr).c_str(),
				    ntohs(dest_addr.sin6_port), fd);
			} else {
				memcpy(
				    &dest_addr.sin6_addr, key6.daddr6, sizeof(dest_addr.sin6_addr));
				dest_addr.sin6_port = tcp->dest;
				LOG_D("New IPv6 TCP flow guest %u -> host %s:%u (fd=%d)",
				    guest_port, ip6_to_string(key6.daddr6).c_str(), dest_port, fd);
			}
			tcp_do_connect(
			    ctx, flow, fd, (struct sockaddr*)&dest_addr, sizeof(dest_addr));
		}
		return;
	}

	return tcp_process_data(ctx, flow, tcp, payload, doff);
}

void TcpFlow::handle_host_event(Context* ctx, int fd, uint32_t events) {
	if (fd == this->host_fd) {
		handle_host_tcp(ctx, this, events);
	}
}

void TcpFlow::periodic_check(Context* ctx, time_t now) {
	if (this->last_rto_activity == 0) {
		this->last_rto_activity = this->last_active;
	}
	if (now - this->last_rto_activity < 2) {
		return;
	}

	/* Unacked SYN-ACK (outbound) or SYN (inbound): retransmit handshake */
	if (!this->syn_acked) {
		if (!this->inbound && this->state == TcpState::ESTABLISHED) {
			this->seq_to_guest = this->ack_from_guest;
			tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_SYN | NSTUN_TCP_FLAG_ACK);
			this->seq_to_guest = this->ack_from_guest + 1;
			tcp_advance_snd_max(this);
			this->last_rto_activity = now;
		} else if (this->inbound && this->state == TcpState::SYN_SENT) {
			this->seq_to_guest = this->ack_from_guest;
			tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_SYN);
			this->seq_to_guest = this->ack_from_guest + 1;
			tcp_advance_snd_max(this);
			this->last_rto_activity = now;
		}
		return;
	}

	/* Wraparound-safe signed difference against SND.MAX */
	int32_t in_flight = static_cast<int32_t>(this->max_seq_to_guest - this->ack_from_guest);
	size_t available = this->tx_buffer.size() - this->tx_acked_offset;

	/* Retransmit unacked FIN regardless of in_flight (handles lost FIN or prior RTO tap_fd
	 * EAGAIN) */
	if (this->fin_sent && !this->fin_acked && available == 0) {
		uint32_t saved_seq = this->seq_to_guest;
		this->seq_to_guest = this->ack_from_guest;
		if (tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_FIN | NSTUN_TCP_FLAG_ACK)) {
			if (this->guest_eof) {
				this->guest_fin_acked = true;
			}
			this->seq_to_guest = this->ack_from_guest + 1;
			tcp_advance_snd_max(this);
		} else {
			this->seq_to_guest = saved_seq;
		}
		this->last_rto_activity = now;
		return;
	}

	bool can_push =
	    (this->state == TcpState::ESTABLISHED || this->state == TcpState::CLOSE_WAIT);

	if (in_flight > 0) {
		LOG_D("TCP RTO triggered for flow (fd=%d)", this->host_fd);
		this->dup_ack_count = 0;
		if (this->peer_window > 0 && can_push &&
		    (available > 0 || (this->host_eof && !this->fin_sent))) {
			this->seq_to_guest = this->ack_from_guest;
			push_to_guest(ctx, this, /*single_segment=*/true);
		} else if (available > 0 && this->peer_window == 0) {
			/* Zero-window persist probe at ack_from_guest - 1 without advancing
			 * seq_to_guest (avoids 1-byte gap when guest reopens window). */
			uint32_t saved_seq = this->seq_to_guest;
			this->seq_to_guest = this->ack_from_guest - 1;
			uint8_t probe_byte = 0;
			if (tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_ACK, &probe_byte, 1) &&
			    this->guest_eof) {
				this->guest_fin_acked = true;
			}
			this->seq_to_guest = saved_seq;
		} else if (this->guest_eof && !this->guest_fin_acked) {
			if (tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_ACK)) {
				this->guest_fin_acked = true;
			}
		}
		this->last_rto_activity = now;
	} else if (available > 0 && this->peer_window == 0) {
		/* Zero-window persist probe at ack_from_guest - 1 to elicit a window update */
		uint32_t saved_seq = this->seq_to_guest;
		this->seq_to_guest = this->ack_from_guest - 1;
		uint8_t probe_byte = 0;
		if (tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_ACK, &probe_byte, 1) &&
		    this->guest_eof) {
			this->guest_fin_acked = true;
		}
		this->seq_to_guest = saved_seq;
		this->last_rto_activity = now;
	} else if (can_push && ((available > 0 && this->peer_window > 0) ||
				   (this->host_eof && available == 0 && !this->fin_sent))) {
		/* Recover from prior tap_fd EAGAIN that left in_flight == 0 */
		push_to_guest(ctx, this);
		this->last_rto_activity = now;
	} else if (this->guest_eof && !this->guest_fin_acked) {
		/* Retry unacked guest FIN ACK after prior tap_fd EAGAIN */
		if (tcp_send_packet(ctx, this, NSTUN_TCP_FLAG_ACK)) {
			this->guest_fin_acked = true;
		}
		this->last_rto_activity = now;
	}
}

bool TcpFlow::is_stale(time_t now) const {
	time_t timeout = TCP_TIMEOUT_ESTABLISHED;
	if (this->state == TcpState::SYN_SENT || this->state == TcpState::SOCKS5_INIT ||
	    this->state == TcpState::SOCKS5_CONNECTING ||
	    this->state == TcpState::HTTP_CONNECT_WAIT || !this->syn_acked) {
		timeout = TCP_TIMEOUT_CONNECTING;
	} else if (this->state == TcpState::TIME_WAIT || this->state == TcpState::CLOSING) {
		timeout = TCP_TIMEOUT_CLOSING;
	} else if ((this->state == TcpState::CLOSE_WAIT && this->host_eof) ||
		   this->state == TcpState::FIN_WAIT_1 || this->state == TcpState::FIN_WAIT_2 ||
		   this->host_fd == -1) {
		timeout = TCP_TIMEOUT_FIN;
	}

	return (now - this->last_active) > timeout;
}

void TcpFlow::destroy(Context* ctx) {
	if (is_ipv6) {
		LOG_D(
		    "GC: stale TCP flow (IPv6, sport=%u, state=%d)", ntohs(key6.sport), (int)state);
	} else {
		LOG_D("GC: stale TCP flow (sport=%u, state=%d)", ntohs(key4.sport), (int)state);
	}
	if (this->syn_acked && this->state != TcpState::TIME_WAIT &&
	    !(this->fin_acked && this->guest_eof && this->guest_fin_acked)) {
		tcp_rst_and_destroy(ctx, this);
		return;
	}
	tcp_destroy_flow(ctx, this);
}

} /* namespace nstun */
