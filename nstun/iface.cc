#include "iface.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/if.h>
#include <linux/ipv6_route.h>
#include <linux/route.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "logs.h"
#include "macros.h"
#include "net_defs.h"
#include "nsjail.h"
#include "nstun.h"

namespace nstun {

/* Not always exported by userspace headers */
struct in6_ifreq {
	struct in6_addr ifr6_addr;
	uint32_t ifr6_prefixlen;
	int ifr6_ifindex;
};

bool validateIfaceName(const std::string& name) {
	if (name.empty() || name.size() >= IFNAMSIZ) {
		return false;
	}
	if (name == "." || name == "..") {
		return false;
	}
	for (char c : name) {
		unsigned char uc = static_cast<unsigned char>(c);
		/* Reject NUL, path/alias separators, kernel TUNSETIFF format
		 * specifier '%', whitespace, and ASCII control characters. */
		if (uc == '\0' || uc == '/' || uc == ':' || uc == '%' || uc < 0x20 || uc == 0x7f ||
		    isspace(uc)) {
			return false;
		}
	}
	return true;
}

bool validateTunIp4(uint32_t addr_nbo) {
	uint32_t host = ntohl(addr_nbo);
	/* Reject 0.0.0.0/8 ("this network" / unspecified), 127.0.0.0/8 (loopback),
	 * 224.0.0.0/4 (multicast), and 255.255.255.255 (broadcast). */
	if ((host & 0xFF000000U) == 0x00000000U || IN_LOOPBACK(host) ||
	    ip4_is_multicast(addr_nbo) || addr_nbo == htonl(INADDR_BROADCAST)) {
		return false;
	}
	return true;
}

bool validateTunIp6(const uint8_t addr[IPV6_ADDR_LEN]) {
	const struct in6_addr in6 = ip6_from_bytes(addr);
	if (IN6_IS_ADDR_UNSPECIFIED(&in6) || IN6_IS_ADDR_LOOPBACK(&in6) ||
	    IN6_IS_ADDR_MULTICAST(&in6) || IN6_IS_ADDR_V4MAPPED(&in6) ||
	    IN6_IS_ADDR_V4COMPAT(&in6)) {
		return false;
	}
	return true;
}

uint32_t resolveHostBindAddr4(const nstun_rule_t& rule) {
	/* In HOST_TO_GUEST rules, dst_ip selects the local host interface and src_ip
	 * selects remote peers. Bind specifically only when dst_ip is an exact /32
	 * host address; broader CIDRs or unset dst_ip bind INADDR_ANY and rely on
	 * rule_matches4() on accepted/received packets. */
	if (rule.dst_mask4 == htonl(0xFFFFFFFFU)) {
		return rule.dst_ip4;
	}
	return htonl(INADDR_ANY);
}

struct in6_addr resolveHostBindAddr6(const nstun_rule_t& rule) {
	bool exact_host = true;
	for (size_t i = 0; i < IPV6_ADDR_LEN; ++i) {
		if (rule.dst_mask6[i] != 0xFFU) {
			exact_host = false;
			break;
		}
	}
	if (exact_host) {
		return ip6_from_bytes(rule.dst_ip6);
	}
	return in6addr_any;
}

static bool copyIfaceName(char dst[IFNAMSIZ], const std::string& name) {
	if (!validateIfaceName(name)) {
		LOG_E("Invalid user_net interface name '%s'", name.c_str());
		return false;
	}
	int written = snprintf(dst, IFNAMSIZ, "%s", name.c_str());
	if (written < 0 || static_cast<size_t>(written) >= IFNAMSIZ) {
		LOG_E("Interface name '%s' exceeds IFNAMSIZ (%d)", name.c_str(), IFNAMSIZ - 1);
		return false;
	}
	return true;
}

bool configIface(nsj_t* nsj) {
	const std::string& iface_name = nsj->njc.user_net().ns_iface();
	struct ifreq ifr = {};
	if (!copyIfaceName(ifr.ifr_name, iface_name)) {
		return false;
	}

	/* Validate configured IPv4/IPv6 TUN addresses before touching interfaces. */
	struct in_addr ip4_addr = {};
	struct in_addr gw4_addr = {};
	const bool has_ip4 = !nsj->njc.user_net().ip4().empty();
	const bool has_gw4 = !nsj->njc.user_net().gw4().empty();
	if (has_ip4) {
		if (inet_pton(AF_INET, nsj->njc.user_net().ip4().c_str(), &ip4_addr) != 1 ||
		    !validateTunIp4(ip4_addr.s_addr)) {
			LOG_E("Invalid user_net IPv4 address: '%s'",
			    nsj->njc.user_net().ip4().c_str());
			return false;
		}
		if (has_gw4) {
			if (inet_pton(AF_INET, nsj->njc.user_net().gw4().c_str(), &gw4_addr) != 1 ||
			    !validateTunIp4(gw4_addr.s_addr)) {
				LOG_E("Invalid user_net IPv4 GW address: '%s'",
				    nsj->njc.user_net().gw4().c_str());
				return false;
			}
			if (ip4_addr.s_addr == gw4_addr.s_addr) {
				LOG_E("user_net ip4 and gw4 must be distinct ('%s')",
				    nsj->njc.user_net().ip4().c_str());
				return false;
			}
		}
	}

	struct in6_addr ip6_addr = {};
	struct in6_addr gw6_addr = {};
	const bool has_ip6 = !nsj->njc.user_net().ip6().empty();
	const bool has_gw6 = !nsj->njc.user_net().gw6().empty();
	if (has_ip6) {
		if (inet_pton(AF_INET6, nsj->njc.user_net().ip6().c_str(), &ip6_addr) != 1 ||
		    !validateTunIp6(ip6_addr.s6_addr)) {
			LOG_E("Invalid user_net IPv6 address: '%s'",
			    nsj->njc.user_net().ip6().c_str());
			return false;
		}
		if (has_gw6) {
			if (inet_pton(AF_INET6, nsj->njc.user_net().gw6().c_str(), &gw6_addr) !=
				1 ||
			    !validateTunIp6(gw6_addr.s6_addr)) {
				LOG_E("Invalid user_net IPv6 GW address: '%s'",
				    nsj->njc.user_net().gw6().c_str());
				return false;
			}
			if (memcmp(ip6_addr.s6_addr, gw6_addr.s6_addr, IPV6_ADDR_LEN) == 0) {
				LOG_E("user_net ip6 and gw6 must be distinct ('%s')",
				    nsj->njc.user_net().ip6().c_str());
				return false;
			}
		}
	}

	int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_IP);
	if (sock == -1) {
		PLOG_E("socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_IP)");
		return false;
	}
	defer {
		close(sock);
	};

	/* Configure IPv4 address, point-to-point destination, and netmask */
	if (has_ip4) {
		struct sockaddr_in* sa = (struct sockaddr_in*)(&ifr.ifr_addr);
		sa->sin_family = AF_INET;
		sa->sin_addr = ip4_addr;
		if (ioctl(sock, SIOCSIFADDR, &ifr) == -1) {
			PLOG_E("ioctl(SIOCSIFADDR, '%s')", nsj->njc.user_net().ip4().c_str());
			return false;
		}

		/* Set Point-to-Point Destination Address (Host/GW) */
		if (has_gw4) {
			struct sockaddr_in* dst = (struct sockaddr_in*)(&ifr.ifr_dstaddr);
			dst->sin_family = AF_INET;
			dst->sin_addr = gw4_addr;
			if (ioctl(sock, SIOCSIFDSTADDR, &ifr) == -1) {
				PLOG_E("ioctl(SIOCSIFDSTADDR, '%s')",
				    nsj->njc.user_net().gw4().c_str());
				return false;
			}
		}

		/* Set Netmask to /32 for PtP link */
		struct sockaddr_in* netmask = (struct sockaddr_in*)(&ifr.ifr_netmask);
		netmask->sin_family = AF_INET;
		netmask->sin_addr.s_addr = 0xFFFFFFFF;	// 255.255.255.255
		if (ioctl(sock, SIOCSIFNETMASK, &ifr) == -1) {
			PLOG_E("ioctl(SIOCSIFNETMASK, 255.255.255.255)");
			return false;
		}
	}

	/* Bring interface UP */
	if (ioctl(sock, SIOCGIFFLAGS, &ifr) == -1) {
		PLOG_E("ioctl(SIOCGIFFLAGS)");
		return false;
	}
	ifr.ifr_flags |= (IFF_UP | IFF_RUNNING | IFF_POINTOPOINT);
	if (ioctl(sock, SIOCSIFFLAGS, &ifr) == -1) {
		PLOG_E("ioctl(SIOCSIFFLAGS)");
		return false;
	}

	ifr.ifr_mtu = NSTUN_MTU;
	if (ioctl(sock, SIOCSIFMTU, &ifr) == -1) {
		PLOG_W("ioctl(SIOCSIFMTU, %zu)", NSTUN_MTU);
		return false;
	}

	/* Add default IPv4 route out of interface */
	if (has_ip4) {
		struct rtentry rt = {};
		struct sockaddr_in* sdest = (struct sockaddr_in*)(&rt.rt_dst);
		struct sockaddr_in* smask = (struct sockaddr_in*)(&rt.rt_genmask);

		sdest->sin_family = AF_INET;
		sdest->sin_addr.s_addr = INADDR_ANY;
		smask->sin_family = AF_INET;
		smask->sin_addr.s_addr = INADDR_ANY;

		rt.rt_flags = RTF_UP; /* Device route, no gateway necessary for PtP */
		char rt_dev[IFNAMSIZ];
		if (!copyIfaceName(rt_dev, iface_name)) {
			return false;
		}
		rt.rt_dev = rt_dev;

		if (ioctl(sock, SIOCADDRT, &rt) == -1) {
			if (errno != EEXIST && errno != ENETUNREACH) {
				PLOG_E("ioctl(SIOCADDRT, dev %s)", iface_name.c_str());
				return false;
			}
		}
	}

	/* Configure IPv6 address and route */
	if (has_ip6) {
		int sock6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (sock6 == -1) {
			PLOG_E("socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC)");
			return false;
		}
		defer {
			close(sock6);
		};

		/* Get interface index */
		struct ifreq ifr6 = {};
		if (!copyIfaceName(ifr6.ifr_name, iface_name)) {
			return false;
		}
		if (ioctl(sock6, SIOCGIFINDEX, &ifr6) == -1) {
			PLOG_E("ioctl(SIOCGIFINDEX) for IPv6");
			return false;
		}
		int ifindex = ifr6.ifr_ifindex;

		/* Set IPv6 address with /128 prefix */
		struct in6_ifreq ifr6_addr = {};
		ifr6_addr.ifr6_addr = ip6_addr;
		ifr6_addr.ifr6_prefixlen = 128;
		ifr6_addr.ifr6_ifindex = ifindex;

		if (ioctl(sock6, SIOCSIFADDR, &ifr6_addr) == -1) {
			PLOG_E(
			    "ioctl(SIOCSIFADDR) for IPv6 '%s'", nsj->njc.user_net().ip6().c_str());
			return false;
		}

		/* Add default IPv6 route via the interface (device route, no gateway) */
		struct in6_rtmsg rt6 = {};
		rt6.rtmsg_ifindex = ifindex;
		rt6.rtmsg_flags = RTF_UP;
		rt6.rtmsg_metric = 1;
		/* dst = ::0/0 (default route) is already zeroed */

		if (ioctl(sock6, SIOCADDRT, &rt6) == -1) {
			if (errno != EEXIST) {
				PLOG_E("ioctl(SIOCADDRT) for IPv6 default route");
				return false;
			}
		}

		LOG_D("IPv6 configured: %s/128 on %s", nsj->njc.user_net().ip6().c_str(),
		    iface_name.c_str());
	}

	return true;
}

}  // namespace nstun
