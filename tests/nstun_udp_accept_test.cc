#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "nstun/core.h"
#include "nstun/net_defs.h"
#include "nstun/nstun.h"
#include "nstun/tcp.h"
#include "nstun/udp.h"

static int failures = 0;

#define CHECK(cond, msg)                                                                           \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__);            \
			failures++;                                                                 \
		}                                                                                  \
	} while (0)

static uint32_t parse_ip4(const char* str) {
	uint32_t addr = 0;
	if (inet_pton(AF_INET, str, &addr) != 1) {
		fprintf(stderr, "inet_pton failed for %s\n", str);
		_exit(1);
	}
	return addr;
}

/*
 * Exercise the HOST_TO_GUEST UDP accept path directly.  Returns the number of
 * bytes written to the guest tap fd.  An unconfigured target guest or loopback
 * gateway must produce no frame.
 */
static ssize_t run_udp_accept(uint32_t guest_ip4, uint32_t host_ip4) {
	int tap[2] = {-1, -1};
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap) != 0) {
		perror("socketpair");
		return -1;
	}

	int listen_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (listen_fd == -1) {
		perror("socket(listen)");
		close(tap[0]);
		close(tap[1]);
		return -1;
	}
	int one = 1;
	if (setsockopt(listen_fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) != 0) {
		perror("setsockopt(IP_PKTINFO)");
		close(listen_fd);
		close(tap[0]);
		close(tap[1]);
		return -1;
	}
	struct sockaddr_in bind_addr = {};
	bind_addr.sin_family = AF_INET;
	bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bind_addr.sin_port = 0;
	if (bind(listen_fd, reinterpret_cast<struct sockaddr*>(&bind_addr), sizeof(bind_addr)) != 0) {
		perror("bind");
		close(listen_fd);
		close(tap[0]);
		close(tap[1]);
		return -1;
	}
	socklen_t bind_len = sizeof(bind_addr);
	if (getsockname(
		listen_fd, reinterpret_cast<struct sockaddr*>(&bind_addr), &bind_len) != 0) {
		perror("getsockname");
		close(listen_fd);
		close(tap[0]);
		close(tap[1]);
		return -1;
	}

	int client_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (client_fd == -1) {
		perror("socket(client)");
		close(listen_fd);
		close(tap[0]);
		close(tap[1]);
		return -1;
	}
	const char payload[] = "x";
	if (sendto(client_fd, payload, sizeof(payload) - 1, 0,
		reinterpret_cast<struct sockaddr*>(&bind_addr), sizeof(bind_addr)) !=
	    (ssize_t)(sizeof(payload) - 1)) {
		perror("sendto");
		close(client_fd);
		close(listen_fd);
		close(tap[0]);
		close(tap[1]);
		return -1;
	}

	nstun::Context ctx{};
	ctx.epoll_fd = -1;
	ctx.tap_fd = tap[0];
	ctx.guest_ip4 = guest_ip4;
	ctx.host_ip4 = host_ip4;

	nstun_rule_t rule = {};
	rule.direction = NSTUN_DIR_HOST_TO_GUEST;
	rule.action = NSTUN_ACTION_REDIRECT;
	rule.proto = NSTUN_PROTO_UDP;
	rule.is_ipv6 = false;

	nstun::handle_host_udp_accept(&ctx, listen_fd, rule);

	uint8_t frame[nstun::NSTUN_MTU];
	ssize_t n = recv(tap[1], frame, sizeof(frame), MSG_DONTWAIT);
	if (n > 0) {
		auto* ip = reinterpret_cast<const nstun::ip4_hdr*>(frame);
		if ((size_t)n >= sizeof(nstun::ip4_hdr) + sizeof(nstun::udp_hdr) + 1) {
			CHECK(ip->saddr == host_ip4, "unexpected guest-facing source address");
			CHECK(ip->daddr == guest_ip4, "unexpected guest-facing destination address");
		}
	}

	close(client_fd);
	close(listen_fd);
	close(tap[0]);
	close(tap[1]);
	return n;
}

int main() {
	const uint32_t guest = parse_ip4("10.255.255.2");
	const uint32_t gateway = parse_ip4("10.255.255.1");

	/* Positive control: configured addresses still emit an inbound UDP frame. */
	ssize_t configured = run_udp_accept(guest, gateway);
	CHECK(configured > 0, "configured HOST_TO_GUEST UDP datagram was dropped");

	/* Target guest address is unspecified: fail closed. */
	ssize_t no_guest = run_udp_accept(0, gateway);
	CHECK(no_guest <= 0, "inbound UDP datagram emitted with unconfigured guest IPv4");

	/* Loopback client translated to an unspecified gateway: fail closed. */
	ssize_t no_gateway = run_udp_accept(guest, 0);
	CHECK(no_gateway <= 0, "loopback UDP datagram emitted with unconfigured gateway IPv4");

	if (failures != 0) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
