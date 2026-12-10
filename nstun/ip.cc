#include "ip.h"

#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "core.h"
#include "icmp.h"
#include "logs.h"
#include "tcp.h"
#include "udp.h"

namespace nstun {

/*
 * Skip IPv6 extension headers to locate the first L4 header.
 *
 * Returns the L4 protocol number (e.g. IPPROTO_TCP) on success,
 * or -1 if the chain is malformed, too deep, or contains a fragment
 * (which nstun does not reassemble).
 *
 * `ptr` and `rem` are advanced past each extension header so the
 * caller can read the L4 header directly from `ptr`.
 */
static int skip_ipv6_ext_headers(int next_header, const uint8_t*& ptr, size_t& rem) {
	constexpr int MAX_EXT = 8; /* Defense: cap chain depth */
	for (int i = 0; i < MAX_EXT; ++i) {
		ssize_t ext_len;
		switch (next_header) {
		case IPPROTO_HOPOPTS: /* Hop-by-Hop Options */
		case IPPROTO_DSTOPTS: /* Destination Options */
		case IPPROTO_ROUTING: /* Routing */
		case 139:	      /* Host Identity Protocol */
		case 140: {	      /* Shim6 */
			if (rem < 2) return -1;
			size_t len = ((size_t)ptr[1] + 1) * 8;
			ext_len = (len <= rem) ? (ssize_t)len : -1;
			break;
		}
		case IPPROTO_FRAGMENT:
			/* nstun does not reassemble fragments. Drop unconditionally
			 * to match IPv4 behavior and prevent L4 port-based rule
			 * bypass via non-first fragments. */
			return -1;
		case IPPROTO_AH: { /* Authentication Header */
			if (rem < 2) return -1;
			size_t len = ((size_t)ptr[1] + 2) * 4;
			ext_len = (len <= rem) ? (ssize_t)len : -1;
			break;
		}
		default:
			ext_len = 0; /* Not an extension header: this is the L4 protocol */
			break;
		}

		if (ext_len < 0) return -1;	      /* Malformed or unsupported */
		if (ext_len == 0) return next_header; /* Reached L4 */

		next_header = ptr[0]; /* Next Header field is first byte of ext header */
		ptr += ext_len;
		rem -= ext_len;
	}
	return -1; /* Extension header chain too deep */
}

/*
 * Parent-namespace route lookup for a single destination.
 *
 * nstun forwards guest traffic through sockets owned by the (privileged)
 * parent process. If the guest selects a destination that the parent kernel
 * routes to itself (RTN_LOCAL -- e.g. the host's LAN address or any address
 * assigned to a parent interface), the parent socket hands the traffic to
 * services listening on that host
 * address, even though the guest is only supposed to reach routed (non-local)
 * destinations. Direct flows must therefore be rejected when the parent
 * routing table resolves the destination locally. Administrator redirects
 * and proxy encapsulation use operator-chosen destinations and are exempt;
 * they never reach this check with a guest-selected destination.
 *
 * The nstun gateway address itself (ctx->host_ip4/host_ip6) stays reachable:
 * it is the guest's next hop and may intentionally serve traffic such as DNS,
 * mirroring the existing ICMP-to-gateway handling in icmp.cc.
 *
 * Failure handling: if the kernel cannot answer the query at all (socket or
 * transport failure) we fail closed. A definitive NLMSG_ERROR answer (e.g.
 * ENETUNREACH) means the destination is not local, so forwarding proceeds and
 * fails naturally at connect()/sendto() time.
 *
 * Note the unavoidable TOCTOU window between this lookup and the subsequent
 * connect()/sendto(): routes are operator-controlled and changes are rare,
 * and the check runs immediately before flow creation.
 */
bool is_blocked_host_local_destination(const Context* ctx, const uint8_t* addr, bool is_ipv6) {
	if (addr == nullptr) {
		return true; /* Fail closed */
	}

	/* The nstun gateway address is the guest's next hop by definition. */
	if (ctx != nullptr) {
		if (!is_ipv6) {
			uint32_t dst4 = 0;
			memcpy(&dst4, addr, sizeof(dst4));
			if (ctx->host_ip4 != 0 && dst4 == ctx->host_ip4) {
				return false;
			}
		} else {
			struct in6_addr host6 = {};
			memcpy(&host6, ctx->host_ip6, IPV6_ADDR_LEN);
			if (!IN6_IS_ADDR_UNSPECIFIED(&host6) &&
			    memcmp(addr, ctx->host_ip6, IPV6_ADDR_LEN) == 0) {
				return false;
			}
		}
	}

	const size_t addr_len = is_ipv6 ? IPV6_ADDR_LEN : sizeof(uint32_t);
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd == -1) {
		PLOG_W("socket(AF_NETLINK, NETLINK_ROUTE) for route lookup");
		return true; /* Fail closed */
	}

	struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	alignas(struct nlmsghdr) uint8_t reqbuf[NLMSG_SPACE(sizeof(struct rtmsg)) +
						RTA_SPACE(IPV6_ADDR_LEN)] = {};
	struct nlmsghdr* nlh = reinterpret_cast<struct nlmsghdr*>(reqbuf);
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)) + RTA_LENGTH(addr_len);
	nlh->nlmsg_type = RTM_GETROUTE;
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq = 1;

	struct rtmsg* rtm = reinterpret_cast<struct rtmsg*>(NLMSG_DATA(nlh));
	rtm->rtm_family = is_ipv6 ? AF_INET6 : AF_INET;
	rtm->rtm_dst_len = is_ipv6 ? 128 : 32;
	rtm->rtm_table = RT_TABLE_UNSPEC;

	struct rtattr* attr =
	    reinterpret_cast<struct rtattr*>(reqbuf + NLMSG_LENGTH(sizeof(struct rtmsg)));
	attr->rta_type = RTA_DST;
	attr->rta_len = RTA_LENGTH(addr_len);
	memcpy(RTA_DATA(attr), addr, addr_len);

	if (send(fd, reqbuf, nlh->nlmsg_len, 0) != (ssize_t)nlh->nlmsg_len) {
		PLOG_W("send() RTM_GETROUTE request");
		close(fd);
		return true; /* Fail closed */
	}

	alignas(struct nlmsghdr) uint8_t respbuf[8192] = {};
	for (;;) {
		ssize_t len = recv(fd, respbuf, sizeof(respbuf), 0);
		if (len < 0) {
			if (errno == EINTR) {
				continue;
			}
			PLOG_W("recv() RTM_GETROUTE reply");
			close(fd);
			return true; /* Fail closed: no answer from the kernel */
		}
		for (struct nlmsghdr* rnlh = reinterpret_cast<struct nlmsghdr*>(respbuf);
		     NLMSG_OK(rnlh, len); rnlh = NLMSG_NEXT(rnlh, len)) {
			if (rnlh->nlmsg_seq != nlh->nlmsg_seq) {
				continue;
			}
			if (rnlh->nlmsg_type == NLMSG_ERROR) {
				/* The kernel answered definitively (e.g. ENETUNREACH):
				 * the destination is not local. */
				close(fd);
				return false;
			}
			/* The kernel answers RTM_GETROUTE queries with RTM_NEWROUTE. */
			if (rnlh->nlmsg_type != RTM_NEWROUTE) {
				continue;
			}
			if (rnlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) {
				close(fd);
				return true; /* Fail closed on a malformed reply */
			}
			const struct rtmsg* rtm2 =
			    reinterpret_cast<const struct rtmsg*>(NLMSG_DATA(rnlh));
			if (rtm2->rtm_type == RTN_LOCAL) {
				close(fd);
				return true;
			}
			int rem = (int)rnlh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(struct rtmsg));
			for (const struct rtattr* a = reinterpret_cast<const struct rtattr*>(
				     reinterpret_cast<const uint8_t*>(rtm2) +
				     NLMSG_ALIGN(sizeof(struct rtmsg)));
			    RTA_OK(a, rem); RTA_NEXT(a, rem)) {
				if (a->rta_type == RTA_TABLE &&
				    a->rta_len >= RTA_LENGTH(sizeof(uint32_t))) {
					uint32_t table = 0;
					memcpy(&table, RTA_DATA(a), sizeof(table));
					if (table == RT_TABLE_LOCAL) {
						close(fd);
						return true;
					}
				}
			}
			close(fd);
			return false;
		}
	}
}

void handle_ip4(Context* ctx, std::span<const uint8_t> payload) {
	if (payload.size() < sizeof(ip4_hdr)) {
		return;
	}

	const ip4_hdr* ip = reinterpret_cast<const ip4_hdr*>(payload.data());
	uint8_t ihl = ip4_ihl(ip) * 4;

	if (ihl < sizeof(ip4_hdr) || ihl > payload.size()) {
		LOG_D("Invalid IPv4 IHL");
		return;
	}

	uint16_t tot_len = ntohs(ip->tot_len);
	if (tot_len < ihl || tot_len > payload.size()) {
		LOG_D("Invalid IPv4 tot_len");
		return;
	}

	size_t l4_len = tot_len - ihl;

	/* Drop IP fragments: nstun does not reassemble, and non-first
	 * fragments have no L4 header - parsing them would bypass rules */
	if (ntohs(ip->frag_off) & 0x3FFF) {
		LOG_W("Dropping IPv4 fragment");
		return;
	}

	/* Validate IPv4 header checksum */
	if (compute_checksum(ip, ihl) != 0) {
		LOG_W("Invalid IPv4 header checksum, dropping");
		return;
	}

	/*
	 * Fail closed on unconfigured families: Context is value-initialized, so
	 * if IPv4 was left unconfigured (user_net.ip4 empty), guest_ip4 defaults
	 * to the unspecified address (0.0.0.0). Without an explicit configured
	 * flag, a guest sending packets FROM 0.0.0.0 would spuriously match
	 * guest_ip4 and be forwarded through the parent namespace despite the
	 * operator never having enabled IPv4. Reject unconditionally.
	 */
	if (!ctx->ip4_configured) {
		LOG_W("Dropping IPv4 packet: IPv4 is not configured for this guest");
		return;
	}

	/*
	 * Independently reject the unspecified source address as invalid rather
	 * than ever treating it as a trusted fallback identity, even if
	 * guest_ip4 were somehow still 0.0.0.0 despite ip4_configured being true
	 * (e.g. a future caller constructing Context by hand).
	 */
	if (ip->saddr == htonl(INADDR_ANY)) {
		LOG_W("Dropping IPv4 packet with unspecified (0.0.0.0) source address");
		return;
	}

	if (ip->saddr != ctx->guest_ip4) {
		LOG_W("Dropping packet with invalid source IP");
		return;
	}

	/* SSRF gate: reject packets to loopback, link-local, multicast, broadcast, or
	 * INADDR_ANY. This is the single authoritative check - L4 handlers rely on this
	 * and do NOT duplicate it. Redirect rules in policy may still target
	 * loopback intentionally (admin-controlled). */
	if (IN_LOOPBACK(ntohl(ip->daddr)) || ip4_is_link_local(ip->daddr) ||
	    ip4_is_multicast(ip->daddr) || ip->daddr == htonl(INADDR_ANY) ||
	    ip->daddr == htonl(INADDR_BROADCAST)) {
		LOG_W("Dropping packet destined to loopback, link-local, multicast, ANY, or "
		      "broadcast: %s",
		    ip4_to_string(ip->daddr).c_str());
		return;
	}
	uint16_t src_port = 0, dest_port = 0;
	auto l4_span = payload.subspan(ihl, l4_len);
	if (ip->protocol == IPPROTO_TCP && l4_span.size() >= sizeof(tcp_hdr)) {
		const tcp_hdr* tcp = reinterpret_cast<const tcp_hdr*>(l4_span.data());
		src_port = ntohs(tcp->source);
		dest_port = ntohs(tcp->dest);
	} else if (ip->protocol == IPPROTO_UDP && l4_span.size() >= sizeof(udp_hdr)) {
		const udp_hdr* udp = reinterpret_cast<const udp_hdr*>(l4_span.data());
		src_port = ntohs(udp->source);
		dest_port = ntohs(udp->dest);
	}

	if (src_port != 0 && dest_port != 0) {
		LOG_D("IP packet: proto=%u, %s:%u -> %s:%u, len=%zu", ip->protocol,
		    ip4_to_string(ip->saddr).c_str(), src_port, ip4_to_string(ip->daddr).c_str(),
		    dest_port, l4_len);
	} else {
		LOG_D("IP packet: proto=%u, %s -> %s, len=%zu", ip->protocol,
		    ip4_to_string(ip->saddr).c_str(), ip4_to_string(ip->daddr).c_str(), l4_len);
	}

	switch (ip->protocol) {
	case IPPROTO_ICMP:
		handle_icmp4(ctx, ip, payload.subspan(ihl, l4_len));
		break;
	case IPPROTO_UDP:
		handle_udp4(ctx, ip, payload.subspan(ihl, l4_len));
		break;
	case IPPROTO_TCP:
		handle_tcp4(ctx, ip, payload.subspan(ihl, l4_len));
		break;
	default:
		LOG_D("Unknown IPv4 protocol: %u", ip->protocol);
		break;
	}
}

void handle_ip6(Context* ctx, std::span<const uint8_t> payload) {
	if (payload.size() < sizeof(ip6_hdr)) {
		return;
	}

	const ip6_hdr* ip6 = reinterpret_cast<const ip6_hdr*>(payload.data());
	uint16_t payload_len = ntohs(ip6->payload_len);

	if (payload_len + sizeof(ip6_hdr) > payload.size()) {
		LOG_D("Invalid IPv6 payload_len");
		return;
	}

	/*
	 * Fail closed on unconfigured families: Context is value-initialized, so
	 * if IPv6 was left unconfigured (user_net.ip6 empty), guest_ip6 defaults
	 * to the unspecified address (::). Without an explicit configured flag,
	 * a guest sending packets FROM :: would make the memcmp() below compare
	 * equal and skip the ENTIRE source-filtering block (including the
	 * link-local/site-local rejection), letting the packet through despite
	 * the operator never having enabled IPv6. Reject unconditionally.
	 */
	if (!ctx->ip6_configured) {
		LOG_W("Dropping IPv6 packet: IPv6 is not configured for this guest");
		return;
	}

	const in6_addr src_addr = ip6_from_bytes(ip6->saddr);
	const in6_addr dst_addr = ip6_from_bytes(ip6->daddr);

	/*
	 * Independently reject the unspecified source address as invalid rather
	 * than ever treating it as a trusted fallback identity, even if
	 * guest_ip6 were somehow still :: despite ip6_configured being true.
	 */
	if (IN6_IS_ADDR_UNSPECIFIED(&src_addr)) {
		LOG_W("Dropping IPv6 packet with unspecified (::) source address");
		return;
	}

	/* Source IP filtering */
	if (memcmp(ip6->saddr, ctx->guest_ip6, IPV6_ADDR_LEN) != 0) {
		if (IN6_IS_ADDR_LINKLOCAL(&src_addr) || IN6_IS_ADDR_SITELOCAL(&src_addr)) {
			LOG_D("Dropping IPv6 packet with link/site-local source address: %s",
			    ip6_to_string(ip6->saddr).c_str());
			return;
		} else {
			LOG_W("Dropping IPv6 packet with spoofed source address: %s",
			    ip6_to_string(ip6->saddr).c_str());
			return;
		}
	}

	/* SSRF gate: reject packets to the unspecified address, loopback, v4-mapped,
	 * local-service, link-local, site-local, or multicast.
	 * This is the single authoritative check - L4 handlers rely on this
	 * and do NOT duplicate it. Redirect rules in policy may still target
	 * ::1 intentionally (admin-controlled). */
	if (IN6_IS_ADDR_UNSPECIFIED(&dst_addr)) {
		/* connect() to :: reaches ::1 on Linux, exactly as connect() to 0.0.0.0
		 * reaches 127.0.0.1. Without this the guest would get at host loopback
		 * services; handle_ip4() rejects INADDR_ANY for the same reason. */
		LOG_W("Dropping IPv6 packet to the unspecified address: %s",
		    ip6_to_string(ip6->daddr).c_str());
		return;
	}
	if (IN6_IS_ADDR_LOOPBACK(&dst_addr)) {
		LOG_D("Dropping IPv6 packet to loopback: %s", ip6_to_string(ip6->daddr).c_str());
		return;
	}
	if (IN6_IS_ADDR_V4MAPPED(&dst_addr)) {
		LOG_D("Dropping IPv6 packet to v4-mapped address (use IPv4 directly): %s",
		    ip6_to_string(ip6->daddr).c_str());
		return;
	}
	if (IN6_IS_ADDR_V4COMPAT(&dst_addr)) {
		LOG_D("Dropping IPv6 packet to v4-compatible address (deprecated): %s",
		    ip6_to_string(ip6->daddr).c_str());
		return;
	}
	if (IN6_IS_ADDR_LINKLOCAL(&dst_addr) ||
	    IN6_IS_ADDR_SITELOCAL(&dst_addr) ||
	    ip6_is_aws_local_service(ip6->daddr)) {
		LOG_D("Dropping IPv6 packet to link/site-local or AWS local-service address: %s",
		    ip6_to_string(ip6->daddr).c_str());
		return;
	}
	if (IN6_IS_ADDR_MULTICAST(&dst_addr)) {
		/* nstun is a TUN (L3) device and joins no groups; forwarding these
		 * would emit guest multicast onto the host's network instead. */
		LOG_D("Dropping IPv6 packet to multicast address: %s",
		    ip6_to_string(ip6->daddr).c_str());
		return;
	}
	/*
	 * Skip IPv6 extension headers to find the actual L4 protocol.
	 *
	 * RFC 8200 §4: Extension headers must be processed in order.
	 * Each header's "Next Header" field identifies what follows.
	 * We only need to find the L4 header, not process the extensions.
	 */
	const uint8_t* l4_payload = payload.data() + sizeof(ip6_hdr);
	size_t remaining = payload_len;

	int l4_proto = skip_ipv6_ext_headers(ip6->next_header, l4_payload, remaining);
	if (l4_proto < 0) {
		LOG_D("Failed to parse IPv6 extension headers");
		return;
	}

	uint16_t src_port = 0, dest_port = 0;
	if (l4_proto == IPPROTO_TCP && remaining >= sizeof(tcp_hdr)) {
		const tcp_hdr* tcp = reinterpret_cast<const tcp_hdr*>(l4_payload);
		src_port = ntohs(tcp->source);
		dest_port = ntohs(tcp->dest);
	} else if (l4_proto == IPPROTO_UDP && remaining >= sizeof(udp_hdr)) {
		const udp_hdr* udp = reinterpret_cast<const udp_hdr*>(l4_payload);
		src_port = ntohs(udp->source);
		dest_port = ntohs(udp->dest);
	}

	if (src_port != 0 && dest_port != 0) {
		LOG_D("IPv6 packet: next_header=%u, %s:%u -> %s:%u, len=%u", l4_proto,
		    ip6_to_string(ip6->saddr).c_str(), src_port, ip6_to_string(ip6->daddr).c_str(),
		    dest_port, payload_len);
	} else {
		LOG_D("IPv6 packet: next_header=%u, %s -> %s, len=%u", l4_proto,
		    ip6_to_string(ip6->saddr).c_str(), ip6_to_string(ip6->daddr).c_str(),
		    payload_len);
	}

	switch (l4_proto) {
	case IPPROTO_ICMPV6:
		handle_icmp6(ctx, ip6, std::span<const uint8_t>(l4_payload, remaining));
		break;
	case IPPROTO_UDP:
		handle_udp6(ctx, ip6, std::span<const uint8_t>(l4_payload, remaining));
		break;
	case IPPROTO_TCP:
		handle_tcp6(ctx, ip6, std::span<const uint8_t>(l4_payload, remaining));
		break;
	default:
		LOG_D("Unknown IPv6 next_header: %u", l4_proto);
		break;
	}
}

}  // namespace nstun
