#include "nstun.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <thread>

#include "core.h"
#include "icmp.h"
#include "iface.h"
#include "ip.h"
#include "logs.h"
#include "macros.h"
#include "policy.h"
#include "tcp.h"
#include "tun.h"
#include "udp.h"
#include "util.h"

struct nstun_context_handle {
	nstun::Context* context = nullptr;
	std::thread worker;
};

namespace nstun {

Context::~Context() {
	/* Owning maps (ipv4_udp_flows_by_key, etc.) will self-clean via std::unique_ptr */
	for (auto& [fd, _] : host_listener_fd_to_rule) {
		::close(fd);
	}
}

static void garbage_collect(Context* ctx) {
	time_t now = time(NULL);

	auto do_gc = [&](auto& map) {
		std::vector<Flow*> stale_flows;
		for (auto const& pair : map) {
			Flow* flow = pair.second.get();
			flow->periodic_check(ctx, now);
			if (flow->is_stale(now)) {
				stale_flows.push_back(flow);
			}
		}
		for (Flow* flow : stale_flows) {
			flow->destroy(ctx);
		}
	};

	do_gc(ctx->ipv4_tcp_flows_by_key);
	do_gc(ctx->ipv4_udp_flows_by_key);
	do_gc(ctx->ipv4_icmp_flows_by_key);
	do_gc(ctx->ipv6_tcp_flows_by_key);
	do_gc(ctx->ipv6_udp_flows_by_key);
	do_gc(ctx->ipv6_icmp_flows_by_key);
}

static void handle_host_events(Context* ctx, int fd, uint32_t events) {
	auto it_listener = ctx->host_listener_fd_to_rule.find(fd);
	if (it_listener != ctx->host_listener_fd_to_rule.end()) {
		if (it_listener->second.proto == NSTUN_PROTO_TCP) {
			handle_host_tcp_accept(ctx, fd, it_listener->second);
		} else if (it_listener->second.proto == NSTUN_PROTO_UDP) {
			handle_host_udp_accept(ctx, fd, it_listener->second);
		}
		return;
	}

	auto it = ctx->flows_by_fd.find(fd);
	if (it != ctx->flows_by_fd.end()) {
		it->second->handle_host_event(ctx, fd, events);
		return;
	}

	/* Stale event: fd was already destroyed while processing an earlier event
	 * in the same epoll_wait batch. Just skip it silently. */
	LOG_D("Stale epoll event for fd %d (already closed), skipping", fd);
}

static void networkLoop(Context* ctx) {
	LOG_D("nstun network loop started on tap_fd=%d", ctx->tap_fd);

	defer {
		if (ctx->tap_fd != -1) {
			close(ctx->tap_fd);
			ctx->tap_fd = -1;
		}
		if (ctx->epoll_fd != -1) {
			close(ctx->epoll_fd);
			ctx->epoll_fd = -1;
		}
		/* The owner closes stop_fd after joining. Keeping it open prevents
		 * reuse if the loop exits naturally before child reap. */
	};

	struct epoll_event stop_ev = {.events = EPOLLIN, .data = {.fd = ctx->stop_fd}};
	if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, ctx->stop_fd, &stop_ev) == -1) {
		PLOG_E("epoll_ctl(EPOLL_CTL_ADD, stop_fd)");
		return;
	}

	struct epoll_event ev = {.events = EPOLLIN, .data = {.fd = ctx->tap_fd}};
	if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, ctx->tap_fd, &ev) == -1) {
		PLOG_E("epoll_ctl(EPOLL_CTL_ADD, tap_fd)");
		return;
	}

	/* TUN frames: 4-byte header + up to NSTUN_MTU bytes of L3 payload */
	static constexpr size_t TUN_FRAME_BUF_SIZE = NSTUN_MTU + 4;
	auto buf = std::make_unique<uint8_t[]>(TUN_FRAME_BUF_SIZE);
	struct epoll_event events[64];
	time_t last_gc = time(NULL);

	while (true) {
		int nfds = epoll_wait(ctx->epoll_fd, events, 64, 1000); /* 1s timeout */
		if (nfds == -1) {
			if (errno == EINTR) continue;
			PLOG_E("epoll_wait");
			break;
		}

		bool tap_ready = false;
		for (int i = 0; i < nfds; ++i) {
			int fd = events[i].data.fd;

			if (fd == ctx->stop_fd) {
				uint64_t value;
				(void)TEMP_FAILURE_RETRY(read(ctx->stop_fd, &value, sizeof(value)));
				return;
			} else if (fd == ctx->tap_fd) {
				/* Defer TUN reads until after host events in this
				 * epoll_wait batch so a guest RST+SYN burst cannot
				 * reuse an FD number before stale epoll events for
				 * the closed FD are dispatched. */
				tap_ready = true;
			} else {
				handle_host_events(ctx, fd, events[i].events);
			}
		}

		if (tap_ready) {
			for (int burst = 0; burst < 64; ++burst) {
				ssize_t n = TEMP_FAILURE_RETRY(
				    read(ctx->tap_fd, buf.get(), TUN_FRAME_BUF_SIZE));
				if (n <= 0) {
					if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
						break;
					}
					PLOG_E("read(tap_fd) failed or EOF");
					return;
				}
				handle_tun_frame(ctx, buf.get(), n);
			}
		}

		/* Run GC after draining epoll events and TUN frames so closing a stale
		 * flow FD cannot let accept4()/socket() reuse that FD number before
		 * stale entries in this events[] batch are dispatched. */
		time_t now = time(NULL);
		if (now - last_gc >= 2) {
			garbage_collect(ctx);
			last_gc = now;
		}
	}
}

} /* namespace nstun */

bool nstun_init_child(int sock, nsj_t* nsj) {
	const std::string& ns_iface = nsj->njc.user_net().ns_iface();
	if (!nstun::validateIfaceName(ns_iface)) {
		LOG_E("Invalid user_net interface name: '%s'", ns_iface.c_str());
		return false;
	}

	/* Create TUN device. */
	int tap_fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (tap_fd < 0) {
		PLOG_E("open(/dev/net/tun)");
		return false;
	}

	bool success = false;
	defer {
		if (!success) {
			close(tap_fd);
		}
	};

	struct ifreq ifr = {};
	ifr.ifr_flags = IFF_TUN | IFF_NO_PI; /* TUN, no packet info */
	int written = snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ns_iface.c_str());
	if (written < 0 || static_cast<size_t>(written) >= IFNAMSIZ) {
		LOG_E("Interface name '%s' exceeds IFNAMSIZ (%d)", ns_iface.c_str(), IFNAMSIZ - 1);
		return false;
	}

	if (ioctl(tap_fd, TUNSETIFF, &ifr) < 0) {
		PLOG_E("ioctl(TUNSETIFF)");
		return false;
	}

	/* Configure IP, MAC, UP, route. */
	if (!nstun::configIface(nsj)) {
		LOG_E("nstun::configIface() failed");
		return false;
	}

	/* Send FD to parent */
	if (!util::sendFd(sock, tap_fd)) {
		PLOG_E("util::sendFd(tap_fd)");
		return false;
	}

	success = true;
	close(tap_fd);

	return true;
}

bool nstun_init_parent(int sock, nsj_t* nsj, struct nstun_context_handle** out_handle) {
	if (nsj == nullptr || out_handle == nullptr) {
		LOG_E("nstun_init_parent() requires valid nsj and output handle");
		return false;
	}
	*out_handle = nullptr;
	auto handle = std::make_unique<nstun_context_handle>();

	int tap_fd = util::recvFd(sock);
	if (tap_fd < 0) {
		LOG_E("Failed to receive TAP fd from child");
		return false;
	}

	LOG_I("nstun initialized successfully, tap_fd=%d", tap_fd);

	std::unique_ptr<nstun::Context> ctx = std::make_unique<nstun::Context>();
	ctx->epoll_fd = -1; /* Not used yet */
	ctx->stop_fd = -1;
	ctx->tap_fd = tap_fd;
	ctx->nsj = nsj;

	auto cleanup_and_fail = [&ctx]() -> bool {
		for (auto& [fd, _] : ctx->host_listener_fd_to_rule) {
			close(fd);
		}
		ctx->host_listener_fd_to_rule.clear();
		if (ctx->stop_fd != -1) {
			close(ctx->stop_fd);
			ctx->stop_fd = -1;
		}
		if (ctx->epoll_fd != -1) {
			close(ctx->epoll_fd);
			ctx->epoll_fd = -1;
		}
		if (ctx->tap_fd != -1) {
			close(ctx->tap_fd);
			ctx->tap_fd = -1;
		}
		return false;
	};

	if (!nstun::validateIfaceName(nsj->njc.user_net().ns_iface())) {
		LOG_E("Invalid user_net interface name: '%s'",
		    nsj->njc.user_net().ns_iface().c_str());
		return cleanup_and_fail();
	}

	auto assign_tun_ip4 = [](const std::string& str, const char* field, uint32_t* ip) {
		if (inet_pton(AF_INET, str.c_str(), ip) != 1 || !nstun::validateTunIp4(*ip)) {
			LOG_E("Invalid user_net %s IPv4 address: '%s'", field, str.c_str());
			return false;
		}
		return true;
	};

	auto assign_tun_ip6 = [](const std::string& str, const char* field,
				  uint8_t ip[nstun::IPV6_ADDR_LEN]) {
		if (inet_pton(AF_INET6, str.c_str(), ip) != 1 || !nstun::validateTunIp6(ip)) {
			LOG_E("Invalid user_net %s IPv6 address: '%s'", field, str.c_str());
			return false;
		}
		return true;
	};

	if (!nsj->njc.user_net().ip4().empty()) {
		if (!assign_tun_ip4(nsj->njc.user_net().ip4(), "ip4", &ctx->guest_ip4)) {
			return cleanup_and_fail();
		}
		ctx->ip4_configured = true;
		if (!nsj->njc.user_net().gw4().empty()) {
			if (!assign_tun_ip4(nsj->njc.user_net().gw4(), "gw4", &ctx->host_ip4)) {
				return cleanup_and_fail();
			}
			if (ctx->guest_ip4 == ctx->host_ip4) {
				LOG_E("user_net ip4 and gw4 must be distinct ('%s')",
				    nsj->njc.user_net().ip4().c_str());
				return cleanup_and_fail();
			}
		}
	} else if (nsj->njc.user_net().has_gw4() && !nsj->njc.user_net().gw4().empty()) {
		uint32_t unused_gw4 = 0;
		if (!assign_tun_ip4(nsj->njc.user_net().gw4(), "gw4", &unused_gw4)) {
			return cleanup_and_fail();
		}
	}

	if (!nsj->njc.user_net().ip6().empty()) {
		if (!assign_tun_ip6(nsj->njc.user_net().ip6(), "ip6", ctx->guest_ip6)) {
			return cleanup_and_fail();
		}
		ctx->ip6_configured = true;
		if (!nsj->njc.user_net().gw6().empty()) {
			if (!assign_tun_ip6(nsj->njc.user_net().gw6(), "gw6", ctx->host_ip6)) {
				return cleanup_and_fail();
			}
			if (memcmp(ctx->guest_ip6, ctx->host_ip6, nstun::IPV6_ADDR_LEN) == 0) {
				LOG_E("user_net ip6 and gw6 must be distinct ('%s')",
				    nsj->njc.user_net().ip6().c_str());
				return cleanup_and_fail();
			}
		}
	} else if (nsj->njc.user_net().has_gw6() && !nsj->njc.user_net().gw6().empty()) {
		uint8_t unused_gw6[nstun::IPV6_ADDR_LEN] = {};
		if (!assign_tun_ip6(nsj->njc.user_net().gw6(), "gw6", unused_gw6)) {
			return cleanup_and_fail();
		}
	}

	ctx->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	if (ctx->epoll_fd == -1) {
		PLOG_E("epoll_create1(EPOLL_CLOEXEC)");
		return cleanup_and_fail();
	}
	ctx->stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (ctx->stop_fd == -1) {
		PLOG_E("eventfd(stop_fd)");
		return cleanup_and_fail();
	}

	for (int i = 0; i < nsj->njc.user_net().rule4_size(); i++) {
		const auto& r = nsj->njc.user_net().rule4(i);

		nstun_rule_t nr = {};
		nstun::RuleParseStatus status = nstun::fill_rule_common(r, &nr);
		if (status == nstun::RuleParseStatus::ABORT) return cleanup_and_fail();
		if (status == nstun::RuleParseStatus::IGNORE) continue;

		if (r.has_src_ip()) {
			if (!nstun::parse_ip4_cidr(r.src_ip(), &nr.src_ip4, &nr.src_mask4)) {
				return cleanup_and_fail();
			}
		}
		if (r.has_dst_ip()) {
			if (!nstun::parse_ip4_cidr(r.dst_ip(), &nr.dst_ip4, &nr.dst_mask4)) {
				return cleanup_and_fail();
			}
		}

		if (r.has_redirect_ip()) {
			if (inet_pton(AF_INET, r.redirect_ip().c_str(), &nr.redirect_ip4) != 1) {
				LOG_E("Invalid redirect IPv4 address: %s", r.redirect_ip().c_str());
				return cleanup_and_fail();
			}
			if (nr.action == NSTUN_ACTION_REDIRECT &&
			    nr.redirect_ip4 == htonl(INADDR_ANY)) {
				LOG_E("REDIRECT rule cannot use unspecified IPv4 redirect_ip: %s",
				    r.redirect_ip().c_str());
				return cleanup_and_fail();
			}
		}
		nr.redirect_port = r.has_redirect_port() ? r.redirect_port() : 0;

		ctx->rules.push_back(nr);

		if (nr.direction == NSTUN_DIR_HOST_TO_GUEST && nr.action == NSTUN_ACTION_REDIRECT) {
			if (!ctx->ip4_configured) {
				LOG_E("HOST_TO_GUEST IPv4 REDIRECT requires user_net.ip4 to be "
				      "configured");
				return cleanup_and_fail();
			}
			if (ctx->host_ip4 == htonl(INADDR_ANY)) {
				LOG_E("HOST_TO_GUEST IPv4 REDIRECT requires user_net.gw4 to be "
				      "configured");
				return cleanup_and_fail();
			}
			if (nr.proto != NSTUN_PROTO_TCP && nr.proto != NSTUN_PROTO_UDP) {
				LOG_E("HOST_TO_GUEST REDIRECT only supported for TCP/UDP");
				return cleanup_and_fail();
			}
			if (nr.dport_start == 0) {
				LOG_E("HOST_TO_GUEST REDIRECT requires 'dport' to be specified");
				return cleanup_and_fail();
			}
			const uint32_t bind_ip4 = nstun::resolveHostBindAddr4(nr);
			for (uint32_t port = nr.dport_start; port <= nr.dport_end; port++) {
				int type = (nr.proto == NSTUN_PROTO_TCP) ? SOCK_STREAM : SOCK_DGRAM;
				int fd = socket(AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
				if (fd == -1) {
					PLOG_E("socket(AF_INET) for HOST_TO_GUEST");
					return cleanup_and_fail();
				}

				int opt = 1;
				if (nr.proto == NSTUN_PROTO_TCP) {
					if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt,
						sizeof(opt)) == -1) {
						PLOG_W("setsockopt(TCP_NODELAY)");
					}
				}
				if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) ==
				    -1) {
					PLOG_E("setsockopt(SO_REUSEADDR)");
					close(fd);
					return cleanup_and_fail();
				}

				if (nr.proto == NSTUN_PROTO_UDP) {
					if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &opt,
						sizeof(opt)) == -1) {
						PLOG_E(
						    "setsockopt(IP_PKTINFO) for HOST_TO_GUEST UDP");
						close(fd);
						return cleanup_and_fail();
					}
				}

				struct sockaddr_in addr = INIT_SOCKADDR_IN(AF_INET);
				addr.sin_port = htons(port);
				addr.sin_addr.s_addr = bind_ip4;

				if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == -1) {
					PLOG_E("bind(%s:%u) for HOST_TO_GUEST",
					    nstun::ip4_to_string(bind_ip4).c_str(), port);
					close(fd);
					return cleanup_and_fail();
				}

				if (nr.proto == NSTUN_PROTO_TCP) {
					if (listen(fd, SOMAXCONN) == -1) {
						PLOG_E(
						    "listen() for HOST_TO_GUEST on port %u", port);
						close(fd);
						return cleanup_and_fail();
					}
				}

				struct epoll_event ev = {.events = EPOLLIN, .data = {.fd = fd}};
				if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
					PLOG_E("epoll_ctl(EPOLL_CTL_ADD) for HOST_TO_GUEST");
					close(fd);
					return cleanup_and_fail();
				}

				ctx->host_listener_fd_to_rule[fd] = nr;
				LOG_I("Listening on %s:%u for inbound %s redirection to guest",
				    nstun::ip4_to_string(bind_ip4).c_str(), port,
				    (nr.proto == NSTUN_PROTO_TCP) ? "TCP" : "UDP");
			}
		}
	}

	/* Process IPv6 rules - same NstunRule message, but src_ip4/dst_ip4 parsed as IPv6 */
	for (int i = 0; i < nsj->njc.user_net().rule6_size(); i++) {
		const auto& r = nsj->njc.user_net().rule6(i);

		nstun_rule_t nr = {};
		nr.is_ipv6 = true;
		nstun::RuleParseStatus status = nstun::fill_rule_common(r, &nr);
		if (status == nstun::RuleParseStatus::ABORT) return cleanup_and_fail();
		if (status == nstun::RuleParseStatus::IGNORE) continue;

		if (r.has_src_ip()) {
			if (!nstun::parse_ip6_cidr(r.src_ip(), nr.src_ip6, nr.src_mask6)) {
				return cleanup_and_fail();
			}
		}
		if (r.has_dst_ip()) {
			if (!nstun::parse_ip6_cidr(r.dst_ip(), nr.dst_ip6, nr.dst_mask6)) {
				return cleanup_and_fail();
			}
		}

		if (r.has_redirect_ip()) {
			if (nr.action == NSTUN_ACTION_ENCAP_SOCKS5 ||
			    nr.action == NSTUN_ACTION_ENCAP_CONNECT) {
				/* Proxy is always IPv4 */
				if (inet_pton(AF_INET, r.redirect_ip().c_str(), &nr.redirect_ip4) !=
				    1) {
					LOG_E("Invalid redirect IPv4 address: %s",
					    r.redirect_ip().c_str());
					return cleanup_and_fail();
				}
			} else {
				/* REDIRECT: target is IPv6 */
				if (inet_pton(AF_INET6, r.redirect_ip().c_str(), nr.redirect_ip6) !=
				    1) {
					LOG_E("Invalid redirect IPv6 address: %s",
					    r.redirect_ip().c_str());
					return cleanup_and_fail();
				}
				const struct in6_addr redirect_in6 =
				    nstun::ip6_from_bytes(nr.redirect_ip6);
				if (nr.action == NSTUN_ACTION_REDIRECT &&
				    IN6_IS_ADDR_UNSPECIFIED(&redirect_in6)) {
					LOG_E("REDIRECT rule cannot use unspecified IPv6 "
					      "redirect_ip: %s",
					    r.redirect_ip().c_str());
					return cleanup_and_fail();
				}
			}
		}
		nr.redirect_port = r.has_redirect_port() ? r.redirect_port() : 0;

		ctx->rules.push_back(nr);

		if (nr.direction == NSTUN_DIR_HOST_TO_GUEST && nr.action == NSTUN_ACTION_REDIRECT) {
			if (!ctx->ip6_configured) {
				LOG_E("HOST_TO_GUEST IPv6 REDIRECT requires user_net.ip6 to be "
				      "configured");
				return cleanup_and_fail();
			}
			const struct in6_addr gw6_in6 = nstun::ip6_from_bytes(ctx->host_ip6);
			if (IN6_IS_ADDR_UNSPECIFIED(&gw6_in6)) {
				LOG_E("HOST_TO_GUEST IPv6 REDIRECT requires user_net.gw6 to be "
				      "configured");
				return cleanup_and_fail();
			}
			if (nr.proto != NSTUN_PROTO_TCP && nr.proto != NSTUN_PROTO_UDP) {
				LOG_E("HOST_TO_GUEST REDIRECT only supported for TCP/UDP");
				return cleanup_and_fail();
			}
			if (nr.dport_start == 0) {
				LOG_E("HOST_TO_GUEST REDIRECT requires 'dport' to be specified");
				return cleanup_and_fail();
			}
			const struct in6_addr bind_ip6 = nstun::resolveHostBindAddr6(nr);
			for (uint32_t port = nr.dport_start; port <= nr.dport_end; port++) {
				int type = (nr.proto == NSTUN_PROTO_TCP) ? SOCK_STREAM : SOCK_DGRAM;
				int fd = socket(AF_INET6, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
				if (fd == -1) {
					PLOG_E("socket(AF_INET6) for HOST_TO_GUEST");
					return cleanup_and_fail();
				}

				int opt = 1;
				if (nr.proto == NSTUN_PROTO_TCP) {
					if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt,
						sizeof(opt)) == -1) {
						PLOG_W("setsockopt(TCP_NODELAY)");
					}
				}
				if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) ==
				    -1) {
					PLOG_E("setsockopt(SO_REUSEADDR)");
					close(fd);
					return cleanup_and_fail();
				}
				if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) ==
				    -1) {
					PLOG_E("setsockopt(IPV6_V6ONLY)");
					close(fd);
					return cleanup_and_fail();
				}

				if (nr.proto == NSTUN_PROTO_UDP) {
					if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &opt,
						sizeof(opt)) == -1) {
						PLOG_E("setsockopt(IPV6_RECVPKTINFO) for "
						       "HOST_TO_GUEST UDP6");
						close(fd);
						return cleanup_and_fail();
					}
				}

				struct sockaddr_in6 addr = INIT_SOCKADDR_IN6(AF_INET6);
				addr.sin6_port = htons(port);
				addr.sin6_addr = bind_ip6;

				if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == -1) {
					PLOG_E("bind([%s]:%u) for HOST_TO_GUEST IPv6",
					    nstun::ip6_to_string(bind_ip6.s6_addr).c_str(), port);
					close(fd);
					return cleanup_and_fail();
				}

				if (nr.proto == NSTUN_PROTO_TCP) {
					if (listen(fd, SOMAXCONN) == -1) {
						PLOG_E("listen() for HOST_TO_GUEST IPv6 on port %u",
						    port);
						close(fd);
						return cleanup_and_fail();
					}
				}

				struct epoll_event ev = {.events = EPOLLIN, .data = {.fd = fd}};
				if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) == -1) {
					PLOG_E("epoll_ctl(EPOLL_CTL_ADD) for HOST_TO_GUEST IPv6");
					close(fd);
					return cleanup_and_fail();
				}

				ctx->host_listener_fd_to_rule[fd] = nr;
				LOG_I("Listening on [%s]:%u for inbound %s redirection "
				      "to guest",
				    nstun::ip6_to_string(bind_ip6.s6_addr).c_str(), port,
				    (nr.proto == NSTUN_PROTO_TCP) ? "TCP" : "UDP");
			}
		}
	}

	/* Spawn network loop thread */
	handle->context = ctx.get();
	handle->worker = std::thread(nstun::networkLoop, handle->context);
	ctx.release();
	*out_handle = handle.release();

	return true;
}

void nstun_destroy_parent(struct nstun_context_handle* handle) {
	if (handle == nullptr) {
		return;
	}

	if (handle->context != nullptr && handle->context->stop_fd != -1) {
		const uint64_t one = 1;
		if (TEMP_FAILURE_RETRY(write(handle->context->stop_fd, &one, sizeof(one))) == -1 &&
		    errno != EPIPE) {
			PLOG_W("write(stop_fd)");
		}
	}
	if (handle->worker.joinable()) {
		handle->worker.join();
	}
	if (handle->context != nullptr && handle->context->stop_fd != -1) {
		close(handle->context->stop_fd);
		handle->context->stop_fd = -1;
	}
	delete handle->context;
	handle->context = nullptr;
	delete handle;
}
