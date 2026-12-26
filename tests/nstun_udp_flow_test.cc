/* Flows over unconnected sockets of the host: who can keep them open */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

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

constexpr time_t kLongAgo = 100;

int bound_udp_socket(const char* ip, struct sockaddr_in* addr) {
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	CHECK(fd >= 0);
	*addr = INIT_SOCKADDR_IN(AF_INET);
	CHECK(inet_pton(AF_INET, ip, &addr->sin_addr) == 1);
	CHECK(bind(fd, reinterpret_cast<struct sockaddr*>(addr), sizeof(*addr)) == 0);
	socklen_t len = sizeof(*addr);
	CHECK(getsockname(fd, reinterpret_cast<struct sockaddr*>(addr), &len) == 0);
	return fd;
}

/* Sends one datagram from a socket to the flow and lets the flow handle it.
 * Returns the number of frames the guest got. */
int deliver(Context* ctx, Flow* flow, int from_fd, int host_fd, const struct sockaddr_in& host_addr,
    int guest_fd) {
	const uint8_t data[sizeof(icmp4_hdr) + 4] = {};
	CHECK(sendto(from_fd, data, sizeof(data), 0,
		  reinterpret_cast<const struct sockaddr*>(&host_addr),
		  sizeof(host_addr)) == sizeof(data));
	flow->handle_host_event(ctx, host_fd, EPOLLIN);

	int frames = 0;
	uint8_t buf[256];
	while (recv(guest_fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {
		frames++;
	}
	return frames;
}

template <typename FlowT>
void test_only_the_peer_refreshes_the_timer(
    Context* ctx, int guest_fd, void (*set_peer)(FlowT*, const struct sockaddr_in&)) {
	struct sockaddr_in host_addr, peer_addr, stranger_addr;
	int host_fd = bound_udp_socket("127.0.0.1", &host_addr);
	int peer_fd = bound_udp_socket("127.0.0.2", &peer_addr);
	int stranger_fd = bound_udp_socket("127.0.0.3", &stranger_addr);

	FlowT flow;
	flow.host_fd = host_fd; /* Closed by ~FlowT() */
	set_peer(&flow, peer_addr);

	flow.last_active = kLongAgo;
	CHECK(deliver(ctx, &flow, stranger_fd, host_fd, host_addr, guest_fd) == 0);
	CHECK(flow.last_active == kLongAgo);

	CHECK(deliver(ctx, &flow, peer_fd, host_fd, host_addr, guest_fd) == 1);
	CHECK(flow.last_active > kLongAgo);

	close(peer_fd);
	close(stranger_fd);
}

/* A datagram from anybody but the flow's peer is dropped, and must not keep the flow (and with it an
 * open port of the host) alive either. */
void test_strangers_dont_refresh_the_idle_timer() {
	int tap_fds[2];
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_fds) == 0);
	Context ctx = {};
	ctx.tap_fd = tap_fds[0];

	test_only_the_peer_refreshes_the_timer<UdpFlow>(
	    &ctx, tap_fds[1], [](UdpFlow* flow, const struct sockaddr_in& peer) {
		    flow->key4 = {.saddr4 = htonl(0x0AFFFF02),
			.daddr4 = peer.sin_addr.s_addr,
			.sport = htons(1111),
			.dport = peer.sin_port};
	    });
	/* A UDP socket stands in for the ping socket, which not every host allows */
	test_only_the_peer_refreshes_the_timer<IcmpFlow>(
	    &ctx, tap_fds[1], [](IcmpFlow* flow, const struct sockaddr_in& peer) {
		    flow->key4 = {.saddr4 = htonl(0x0AFFFF02),
			.daddr4 = peer.sin_addr.s_addr,
			.id = htons(1)};
		    flow->host_peer_ip4 = peer.sin_addr.s_addr;
	    });

	close(tap_fds[0]);
	close(tap_fds[1]);
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_strangers_dont_refresh_the_idle_timer();
	return 0;
}
