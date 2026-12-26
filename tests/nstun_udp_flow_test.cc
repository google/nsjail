/* Flows over unconnected host sockets: who can keep them open, and where answers come from */

#include <arpa/inet.h>
#include <linux/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "config.pb.h"
#include "logs.h"
#include "nsjail.h"
#include "nstun/core.h"
#include "nstun/net_defs.h"
#include "nstun/nstun.h"
#include "nstun/tcp.h"
#include "util.h"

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

/* A datagram from anybody but the flow's peer is dropped, and must not keep the flow (and with it
 * an open port of the host) alive either. */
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

constexpr uint16_t kHostPort = 7000;
constexpr uint16_t kGuestPort = 9000;
constexpr int kTimeoutMs = 5000;

/* Same as in nstun/iface.cc: not always exported by userspace headers */
struct in6_ifreq {
	struct in6_addr ifr6_addr;
	uint32_t ifr6_prefixlen;
	int ifr6_ifindex;
};

struct Family {
	int af;
	const char* host[2];
	const char* client;
};
constexpr Family kIp4 = {AF_INET, {"192.0.2.1", "192.0.2.7"}, "192.0.2.100"};
constexpr Family kIp6 = {AF_INET6, {"2001:db8::1", "2001:db8::7"}, "2001:db8::100"};
constexpr char kLinkLocal[] = "fe80::1";

socklen_t make_addr(int af, const char* ip, uint16_t port, struct sockaddr_storage* out) {
	*out = {};
	out->ss_family = af;
	if (af == AF_INET) {
		auto* sin = reinterpret_cast<struct sockaddr_in*>(out);
		sin->sin_port = htons(port);
		CHECK(inet_pton(af, ip, &sin->sin_addr) == 1);
		return sizeof(*sin);
	}
	auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(out);
	sin6->sin6_port = htons(port);
	CHECK(inet_pton(af, ip, &sin6->sin6_addr) == 1);
	return sizeof(*sin6);
}

bool set_up_loopback(int af) {
	int fd = socket(af, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd == -1) {
		return false;
	}
	bool ok = true;
	struct ifreq ifr = {};
	strcpy(ifr.ifr_name, "lo");
	ifr.ifr_flags = IFF_UP | IFF_RUNNING;
	ok = ok && ioctl(fd, SIOCSIFFLAGS, &ifr) == 0 && ioctl(fd, SIOCGIFINDEX, &ifr) == 0;
	const Family& f = (af == AF_INET) ? kIp4 : kIp6;
	std::vector<const char*> ips = {f.host[0], f.host[1], f.client};
	if (af == AF_INET6) {
		ips.push_back(kLinkLocal);
	}
	int n = 0;
	for (const char* ip : ips) {
		if (af == AF_INET) {
			struct ifreq alias = {};
			snprintf(alias.ifr_name, sizeof(alias.ifr_name), "lo:%d", n++);
			struct sockaddr_storage addr;
			make_addr(af, ip, 0, &addr);
			memcpy(&alias.ifr_addr, &addr, sizeof(alias.ifr_addr));
			ok = ok && ioctl(fd, SIOCSIFADDR, &alias) == 0;
		} else {
			struct in6_ifreq ifr6 = {};
			CHECK(inet_pton(af, ip, &ifr6.ifr6_addr) == 1);
			ifr6.ifr6_prefixlen = 128;
			ifr6.ifr6_ifindex = ifr.ifr_ifindex;
			ok = ok && ioctl(fd, SIOCSIFADDR, &ifr6) == 0;
		}
	}
	close(fd);
	return ok;
}

bool readable(int fd) {
	struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
	return poll(&pfd, 1, kTimeoutMs) == 1;
}

/* Turns a UDP packet that the guest got into the guest's answer: both ends swapped. The checksum
 * stays right, as it only depends on the sum of the fields. */
void swap_ends(uint8_t* frame) {
	size_t addr_len = (ip_version(frame) == 4) ? 4 : 16;
	size_t addr_off = (ip_version(frame) == 4) ? 12 : 8;
	uint8_t* l4 = frame + addr_off + 2 * addr_len;
	uint8_t tmp[16];
	memcpy(tmp, frame + addr_off, addr_len);
	memmove(frame + addr_off, frame + addr_off + addr_len, addr_len);
	memcpy(frame + addr_off + addr_len, tmp, addr_len);
	memcpy(tmp, l4, 2);
	memmove(l4, l4 + 2, 2);
	memcpy(l4 + 2, tmp, 2);
}

/* Asks one address of the host, lets the guest answer, and returns where the answer came from */
std::string ask(int client, int af, const char* host, int guest_fd) {
	struct sockaddr_storage addr;
	socklen_t len = make_addr(af, host, kHostPort, &addr);
	CHECK(sendto(client, "ping", 4, 0, reinterpret_cast<struct sockaddr*>(&addr), len) == 4);

	uint8_t frame[256];
	CHECK(readable(guest_fd));
	ssize_t n = recv(guest_fd, frame, sizeof(frame), 0);
	CHECK(n > 0);
	swap_ends(frame);
	CHECK(send(guest_fd, frame, n, 0) == n);

	char data[8], ip[INET6_ADDRSTRLEN], port[8];
	len = sizeof(addr);
	CHECK(readable(client));
	CHECK(recvfrom(client, data, sizeof(data), 0, reinterpret_cast<struct sockaddr*>(&addr),
		  &len) == 4);
	CHECK(getnameinfo(reinterpret_cast<struct sockaddr*>(&addr), len, ip, sizeof(ip), port,
		  sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV) == 0);
	CHECK(atoi(port) == kHostPort);
	return ip;
}

void check_reply_address(const Family& f, int guest_fd) {
	int client = socket(f.af, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	CHECK(client >= 0);
	struct sockaddr_storage addr;
	socklen_t len = make_addr(f.af, f.client, 0, &addr);
	CHECK(bind(client, reinterpret_cast<struct sockaddr*>(&addr), len) == 0);

	/* The same client port asks one address after the other */
	for (const char* host : f.host) {
		const std::string from = ask(client, f.af, host, guest_fd);
		if (from != host) {
			fprintf(stderr, "Asked %s, but %s answered\n", host, from.c_str());
			exit(1);
		}
	}
	if (f.af == AF_INET6) {
		/* Can't be a source without its interface: the answer may come from elsewhere */
		ask(client, f.af, kLinkLocal, guest_fd);
	}
	close(client);
}

/* A HOST_TO_GUEST client has to get its answer from the address it wrote to, also when the host has
 * several. Moves to a network namespace of its own, where "lo" gets two addresses for the host and
 * one for the client. */
void test_replies_come_from_the_address_asked() {
	if (unshare(CLONE_NEWUSER | CLONE_NEWNET) == -1 || !set_up_loopback(AF_INET)) {
		fprintf(stderr, "SKIP: %s (no network namespace of its own)\n", __func__);
		return;
	}
	const bool have_ip6 = set_up_loopback(AF_INET6);

	nsj_t nsj = {};
	using UserNet = nsjail::NsJailConfig::UserNet;
	UserNet* net = nsj.njc.mutable_user_net();
	for (auto* rule : {net->add_rule4(), have_ip6 ? net->add_rule6() : nullptr}) {
		if (rule) {
			rule->set_direction(UserNet::NstunRule::HOST_TO_GUEST);
			rule->set_action(UserNet::NstunRule::REDIRECT);
			rule->set_proto(UserNet::NstunRule::UDP);
			rule->set_dport(kHostPort);
			rule->set_redirect_port(kGuestPort);
		}
	}

	int tap_fds[2], sync_fds[2];
	CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_fds) == 0);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sync_fds) == 0);
	CHECK(util::sendFd(sync_fds[0], tap_fds[1]));
	close(tap_fds[1]);
	struct nstun_context_handle* handle = nullptr;
	CHECK(nstun_init_parent(sync_fds[1], &nsj, &handle));

	check_reply_address(kIp4, tap_fds[0]);
	if (have_ip6) {
		check_reply_address(kIp6, tap_fds[0]);
	}

	nstun_destroy_parent(handle);
	close(tap_fds[0]);
	close(sync_fds[0]);
	close(sync_fds[1]);
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_strangers_dont_refresh_the_idle_timer();
	test_replies_come_from_the_address_asked();
	return 0;
}
