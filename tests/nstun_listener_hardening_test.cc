/* Regression tests for nstun HOST_TO_GUEST listener binding, interface
 * validation, TUN address validation, and fail-closed policy parsing.
 * Exercises real nstun_init_parent(), nstun_destroy_parent(),
 * nstun::configIface(), and nstun::fill_rule_common(). */

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "config.pb.h"
#include "logs.h"
#include "nsjail.h"
#include "nstun/iface.h"
#include "nstun/net_defs.h"
#include "nstun/nstun.h"
#include "nstun/policy.h"
#include "util.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			return false;                                                              \
		}                                                                                  \
	} while (0)

#define CHECK_MSG(cond, fmt, ...)                                                                  \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s: " fmt "\n", __FILE__,          \
			    __LINE__, #cond __VA_OPT__(, ) __VA_ARGS__);                           \
			return false;                                                              \
		}                                                                                  \
	} while (0)

namespace {

using NstunRule = nsjail::NsJailConfig::UserNet::NstunRule;

constexpr int kIoTimeoutMs = 2000;
constexpr int kQuietTimeoutMs = 100;

class ScopedFd {
       public:
	ScopedFd() = default;
	explicit ScopedFd(int fd) : fd_(fd) {
	}
	~ScopedFd() {
		reset();
	}
	ScopedFd(const ScopedFd&) = delete;
	ScopedFd& operator=(const ScopedFd&) = delete;
	ScopedFd(ScopedFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {
	}
	ScopedFd& operator=(ScopedFd&& other) noexcept {
		if (this != &other) {
			reset(std::exchange(other.fd_, -1));
		}
		return *this;
	}
	int get() const {
		return fd_;
	}
	bool valid() const {
		return fd_ >= 0;
	}
	void reset(int new_fd = -1) {
		if (fd_ >= 0) {
			::close(fd_);
		}
		fd_ = new_fd;
	}

       private:
	int fd_ = -1;
};

static std::set<int> list_open_fds() {
	std::set<int> fds;
	DIR* dir = ::opendir("/proc/self/fd");
	if (dir == nullptr) {
		return fds;
	}
	int dir_fd = ::dirfd(dir);
	while (struct dirent* ent = ::readdir(dir)) {
		if (ent->d_name[0] == '.') {
			continue;
		}
		char* end = nullptr;
		long fd = ::strtol(ent->d_name, &end, 10);
		if (end != ent->d_name && *end == '\0' && fd >= 0 && fd != dir_fd) {
			fds.insert(static_cast<int>(fd));
		}
	}
	::closedir(dir);
	return fds;
}

static bool has_ipv6_loopback() {
	ScopedFd fd(::socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0));
	if (!fd.valid()) {
		return false;
	}
	int opt = 1;
	if (::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) != 0) {
		return false;
	}
	struct sockaddr_in6 addr = {};
	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_loopback;
	addr.sin6_port = 0;
	return ::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0;
}

static bool probe_free_port(int family, int sock_type, const char* ip, uint16_t* out_port) {
	ScopedFd fd(::socket(family, sock_type | SOCK_CLOEXEC, 0));
	if (!fd.valid()) {
		return false;
	}
	if (family == AF_INET6) {
		int opt = 1;
		if (::setsockopt(fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) != 0) {
			return false;
		}
		struct sockaddr_in6 addr = {};
		addr.sin6_family = AF_INET6;
		if (::inet_pton(AF_INET6, ip, &addr.sin6_addr) != 1) {
			return false;
		}
		addr.sin6_port = 0;
		if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
		    0) {
			return false;
		}
		socklen_t len = sizeof(addr);
		if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
			return false;
		}
		*out_port = ntohs(addr.sin6_port);
		return *out_port != 0;
	}
	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	if (::inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
		return false;
	}
	addr.sin_port = 0;
	if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
		return false;
	}
	socklen_t len = sizeof(addr);
	if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
		return false;
	}
	*out_port = ntohs(addr.sin_port);
	return *out_port != 0;
}

static int poll_readable(int fd, int timeout_ms) {
	struct pollfd pfd = {};
	pfd.fd = fd;
	pfd.events = POLLIN;
	int ret;
	do {
		ret = ::poll(&pfd, 1, timeout_ms);
	} while (ret < 0 && errno == EINTR);
	return ret;
}

class NstunSession {
       public:
	NstunSession() = default;
	~NstunSession() {
		stop();
	}
	NstunSession(const NstunSession&) = delete;
	NstunSession& operator=(const NstunSession&) = delete;

	nsjail::NsJailConfig::UserNet* mutable_user_net() {
		return nsj_.njc.mutable_user_net();
	}

	void clear_config() {
		stop();
		nsj_ = {};
	}

	bool start() {
		stop();
		int ipc_raw[2] = {-1, -1};
		if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ipc_raw) != 0) {
			return false;
		}
		ScopedFd ipc_child(ipc_raw[0]);
		ScopedFd ipc_parent(ipc_raw[1]);

		int tap_raw[2] = {-1, -1};
		if (::socketpair(
			AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, tap_raw) != 0) {
			return false;
		}
		ScopedFd guest_end(tap_raw[0]);
		ScopedFd parent_end(tap_raw[1]);

		if (!util::sendFd(ipc_child.get(), parent_end.get())) {
			return false;
		}
		parent_end.reset();

		if (!nstun_init_parent(ipc_parent.get(), &nsj_, &handle_)) {
			handle_ = nullptr;
			return false;
		}
		guest_tap_fd_ = std::move(guest_end);
		return true;
	}

	void stop() {
		if (handle_ != nullptr) {
			nstun_destroy_parent(handle_);
			handle_ = nullptr;
		}
		guest_tap_fd_.reset();
	}

	int guest_tap_fd() const {
		return guest_tap_fd_.get();
	}

       private:
	nsj_t nsj_{};
	ScopedFd guest_tap_fd_;
	nstun_context_handle* handle_ = nullptr;
};

static bool find_new_listener_sockaddr(const std::set<int>& before_fds, int family, int sock_type,
    uint16_t port, struct sockaddr_storage* out_addr) {
	std::set<int> after_fds = list_open_fds();
	for (int fd : after_fds) {
		if (before_fds.count(fd) != 0) {
			continue;
		}
		int type = 0;
		socklen_t type_len = sizeof(type);
		if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &type_len) != 0 ||
		    type != sock_type) {
			continue;
		}
		struct sockaddr_storage ss = {};
		socklen_t ss_len = sizeof(ss);
		if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&ss), &ss_len) != 0) {
			continue;
		}
		if (ss.ss_family != family) {
			continue;
		}
		uint16_t bound_port = 0;
		if (family == AF_INET) {
			bound_port = ntohs(reinterpret_cast<struct sockaddr_in*>(&ss)->sin_port);
		} else if (family == AF_INET6) {
			bound_port = ntohs(reinterpret_cast<struct sockaddr_in6*>(&ss)->sin6_port);
		}
		if (bound_port == port) {
			*out_addr = ss;
			return true;
		}
	}
	return false;
}

static bool test_host_to_guest_ipv4_dst_ip_binds_specifically() {
	for (int proto_idx = 0; proto_idx < 2; ++proto_idx) {
		const bool is_udp = (proto_idx == 1);
		const int sock_type = is_udp ? SOCK_DGRAM : SOCK_STREAM;
		uint16_t port = 0;
		NstunSession session;
		bool started = false;
		std::set<int> before_fds;

		for (int attempt = 0; attempt < 16; ++attempt) {
			if (!probe_free_port(AF_INET, sock_type, "127.0.0.1", &port)) {
				continue;
			}
			session.clear_config();
			auto* un = session.mutable_user_net();
			auto* rule = un->add_rule4();
			rule->set_direction(NstunRule::HOST_TO_GUEST);
			rule->set_action(NstunRule::REDIRECT);
			rule->set_proto(is_udp ? NstunRule::UDP : NstunRule::TCP);
			rule->set_dst_ip("127.0.0.1");
			rule->set_dport(port);
			rule->set_redirect_port(8000);
			before_fds = list_open_fds();
			if (session.start()) {
				started = true;
				break;
			}
		}
		CHECK_MSG(started, "Failed to start IPv4 %s HOST_TO_GUEST listener",
		    is_udp ? "UDP" : "TCP");

		/* Listener must be bound strictly to 127.0.0.1, NOT 0.0.0.0 wildcard. */
		struct sockaddr_storage bound = {};
		CHECK_MSG(find_new_listener_sockaddr(before_fds, AF_INET, sock_type, port, &bound),
		    "Could not locate bound IPv4 %s listener fd", is_udp ? "UDP" : "TCP");
		const auto* bound4 = reinterpret_cast<const struct sockaddr_in*>(&bound);
		uint32_t expected_loopback = 0;
		CHECK(::inet_pton(AF_INET, "127.0.0.1", &expected_loopback) == 1);
		CHECK_MSG(bound4->sin_addr.s_addr == expected_loopback,
		    "IPv4 %s listener bound to %s instead of 127.0.0.1", is_udp ? "UDP" : "TCP",
		    nstun::ip4_to_string(bound4->sin_addr.s_addr).c_str());

		/* Because only 127.0.0.1:port is bound, 127.0.0.2:port must remain free
		 * without SO_REUSEADDR. */
		ScopedFd other_ip(::socket(AF_INET, sock_type | SOCK_CLOEXEC, 0));
		CHECK(other_ip.valid());
		struct sockaddr_in addr2 = {};
		addr2.sin_family = AF_INET;
		CHECK(::inet_pton(AF_INET, "127.0.0.2", &addr2.sin_addr) == 1);
		addr2.sin_port = htons(port);
		CHECK_MSG(::bind(other_ip.get(), reinterpret_cast<struct sockaddr*>(&addr2),
			      sizeof(addr2)) == 0,
		    "127.0.0.2:%u should be free when dst_ip=127.0.0.1 (errno=%d)", port, errno);
		other_ip.reset();

		if (!is_udp) {
			/* Connecting to 127.0.0.2:port must be refused at kernel TCP level. */
			ScopedFd bad_cli(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
			CHECK(bad_cli.valid());
			errno = 0;
			int rc = ::connect(bad_cli.get(),
			    reinterpret_cast<struct sockaddr*>(&addr2), sizeof(addr2));
			CHECK_MSG(rc == -1 && errno == ECONNREFUSED,
			    "connect(127.0.0.2:%u) returned %d errno=%d, expected ECONNREFUSED",
			    port, rc, errno);

			/* Connecting to 127.0.0.1:port must succeed and emit SYN to guest. */
			ScopedFd ok_cli(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
			CHECK(ok_cli.valid());
			struct sockaddr_in addr1 = {};
			addr1.sin_family = AF_INET;
			addr1.sin_addr.s_addr = expected_loopback;
			addr1.sin_port = htons(port);
			CHECK(::connect(ok_cli.get(), reinterpret_cast<struct sockaddr*>(&addr1),
				  sizeof(addr1)) == 0);
			CHECK_MSG(poll_readable(session.guest_tap_fd(), kIoTimeoutMs) > 0,
			    "Expected IPv4 SYN frame on guest tap fd for 127.0.0.1:%u", port);
		} else {
			/* Sending UDP to 127.0.0.1:port must emit frame to guest. */
			ScopedFd ok_cli(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
			CHECK(ok_cli.valid());
			struct sockaddr_in addr1 = {};
			addr1.sin_family = AF_INET;
			addr1.sin_addr.s_addr = expected_loopback;
			addr1.sin_port = htons(port);
			const char msg[] = "hello-udp4";
			CHECK(::sendto(ok_cli.get(), msg, sizeof(msg) - 1, 0,
				  reinterpret_cast<struct sockaddr*>(&addr1),
				  sizeof(addr1)) == static_cast<ssize_t>(sizeof(msg) - 1));
			CHECK_MSG(poll_readable(session.guest_tap_fd(), kIoTimeoutMs) > 0,
			    "Expected IPv4 UDP frame on guest tap fd for 127.0.0.1:%u", port);
		}
		session.stop();
	}
	return true;
}

static bool test_host_to_guest_ipv4_src_ip_allowlist_and_dst_cidr() {
	/* 1. Remote client allowlist src_ip="192.0.2.0/24" + local dst_ip="127.0.0.1"
	 * must bind 127.0.0.1 (NOT fail with EADDRNOTAVAIL on 192.0.2.0) and reject
	 * connections from 127.0.0.1. */
	uint16_t port = 0;
	NstunSession session;
	bool started = false;
	for (int attempt = 0; attempt < 16; ++attempt) {
		if (!probe_free_port(AF_INET, SOCK_STREAM, "127.0.0.1", &port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_src_ip("192.0.2.0/24");
		rule->set_dst_ip("127.0.0.1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started,
	    "HOST_TO_GUEST REDIRECT with remote src_ip=192.0.2.0/24 and dst_ip=127.0.0.1 failed "
	    "to start");

	ScopedFd cli(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	CHECK(cli.valid());
	struct sockaddr_in addr1 = {};
	addr1.sin_family = AF_INET;
	CHECK(::inet_pton(AF_INET, "127.0.0.1", &addr1.sin_addr) == 1);
	addr1.sin_port = htons(port);
	CHECK(::connect(cli.get(), reinterpret_cast<struct sockaddr*>(&addr1), sizeof(addr1)) == 0);
	/* Peer 127.0.0.1 does not match src_ip 192.0.2.0/24 -> must NOT reach guest. */
	CHECK_MSG(poll_readable(session.guest_tap_fd(), kQuietTimeoutMs) == 0,
	    "Connection outside src_ip allowlist unexpectedly reached guest");
	session.stop();

	/* 2. Non-/32 dst_ip CIDR "127.0.0.0/8" with src_ip "127.0.0.0/8" must bind
	 * wildcard 0.0.0.0 and accept connections to both 127.0.0.1 and 127.0.0.2. */
	started = false;
	std::set<int> before_fds;
	for (int attempt = 0; attempt < 16; ++attempt) {
		if (!probe_free_port(AF_INET, SOCK_STREAM, "0.0.0.0", &port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_src_ip("127.0.0.0/8");
		rule->set_dst_ip("127.0.0.0/8");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		before_fds = list_open_fds();
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started, "HOST_TO_GUEST REDIRECT with dst_ip=127.0.0.0/8 failed to start");

	struct sockaddr_storage bound = {};
	CHECK(find_new_listener_sockaddr(before_fds, AF_INET, SOCK_STREAM, port, &bound));
	CHECK(reinterpret_cast<const struct sockaddr_in*>(&bound)->sin_addr.s_addr ==
	      htonl(INADDR_ANY));

	ScopedFd cli2(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	CHECK(cli2.valid());
	struct sockaddr_in addr2 = {};
	addr2.sin_family = AF_INET;
	CHECK(::inet_pton(AF_INET, "127.0.0.2", &addr2.sin_addr) == 1);
	addr2.sin_port = htons(port);
	CHECK(
	    ::connect(cli2.get(), reinterpret_cast<struct sockaddr*>(&addr2), sizeof(addr2)) == 0);
	CHECK(poll_readable(session.guest_tap_fd(), kIoTimeoutMs) > 0);
	session.stop();
	return true;
}

static bool test_host_to_guest_ipv6_dst_ip_and_src_allowlist() {
	if (!has_ipv6_loopback()) {
		fprintf(stderr, "SKIP: %s (no IPv6 loopback)\n", __func__);
		return true;
	}

	/* 1. IPv6 TCP & UDP with dst_ip="::1" must bind strictly ::1, NOT :: wildcard. */
	for (int proto_idx = 0; proto_idx < 2; ++proto_idx) {
		const bool is_udp = (proto_idx == 1);
		const int sock_type = is_udp ? SOCK_DGRAM : SOCK_STREAM;
		uint16_t port = 0;
		NstunSession session;
		bool started = false;
		std::set<int> before_fds;

		for (int attempt = 0; attempt < 16; ++attempt) {
			if (!probe_free_port(AF_INET6, sock_type, "::1", &port)) {
				continue;
			}
			session.clear_config();
			auto* un = session.mutable_user_net();
			auto* rule = un->add_rule6();
			rule->set_direction(NstunRule::HOST_TO_GUEST);
			rule->set_action(NstunRule::REDIRECT);
			rule->set_proto(is_udp ? NstunRule::UDP : NstunRule::TCP);
			rule->set_dst_ip("::1");
			rule->set_dport(port);
			rule->set_redirect_port(8000);
			before_fds = list_open_fds();
			if (session.start()) {
				started = true;
				break;
			}
		}
		CHECK_MSG(started, "Failed to start IPv6 %s HOST_TO_GUEST listener",
		    is_udp ? "UDP" : "TCP");

		struct sockaddr_storage bound = {};
		CHECK(find_new_listener_sockaddr(before_fds, AF_INET6, sock_type, port, &bound));
		const auto* bound6 = reinterpret_cast<const struct sockaddr_in6*>(&bound);
		CHECK_MSG(IN6_IS_ADDR_LOOPBACK(&bound6->sin6_addr),
		    "IPv6 %s listener bound to %s instead of ::1", is_udp ? "UDP" : "TCP",
		    nstun::ip6_to_string(bound6->sin6_addr.s6_addr).c_str());
		session.stop();
	}

	/* 2. Remote client allowlist src_ip="2001:db8::/32" + dst_ip="::1" must succeed
	 * and bind ::1 instead of failing with EADDRNOTAVAIL on 2001:db8::. */
	uint16_t port = 0;
	NstunSession session;
	bool started = false;
	std::set<int> before_fds;
	for (int attempt = 0; attempt < 16; ++attempt) {
		if (!probe_free_port(AF_INET6, SOCK_STREAM, "::1", &port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_src_ip("2001:db8::/32");
		rule->set_dst_ip("::1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		before_fds = list_open_fds();
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started,
	    "IPv6 HOST_TO_GUEST REDIRECT with src_ip=2001:db8::/32 and dst_ip=::1 failed to start");

	struct sockaddr_storage bound = {};
	CHECK(find_new_listener_sockaddr(before_fds, AF_INET6, SOCK_STREAM, port, &bound));
	CHECK(
	    IN6_IS_ADDR_LOOPBACK(&reinterpret_cast<const struct sockaddr_in6*>(&bound)->sin6_addr));
	session.stop();
	return true;
}

static bool test_host_to_guest_unconfigured_family_and_missing_gw_rejected() {
	uint16_t port = 0;
	CHECK(probe_free_port(AF_INET, SOCK_STREAM, "127.0.0.1", &port));

	/* 1. IPv4 disabled (ip4="") with rule4 HOST_TO_GUEST REDIRECT -> must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_ip4("");
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip("127.0.0.1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(),
		    "HOST_TO_GUEST IPv4 REDIRECT accepted when IPv4 is unconfigured");
		CHECK(list_open_fds() == before);
	}

	/* 2. IPv6 disabled (ip6="") with rule6 HOST_TO_GUEST REDIRECT -> must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_ip6("");
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip("::1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(),
		    "HOST_TO_GUEST IPv6 REDIRECT accepted when IPv6 is unconfigured");
		CHECK(list_open_fds() == before);
	}

	/* 3. IPv4 configured but gw4="" with HOST_TO_GUEST REDIRECT -> must fail closed
	 * (loopback rewrite would emit unspecified 0.0.0.0 source). */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_gw4("");
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip("127.0.0.1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(), "HOST_TO_GUEST IPv4 REDIRECT accepted with empty gw4");
		CHECK(list_open_fds() == before);
	}

	/* 4. IPv6 configured but gw6="" with HOST_TO_GUEST REDIRECT -> must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_gw6("");
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip("::1");
		rule->set_dport(port);
		rule->set_redirect_port(8000);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(), "HOST_TO_GUEST IPv6 REDIRECT accepted with empty gw6");
		CHECK(list_open_fds() == before);
	}

	/* 5. Explicit unspecified redirect_ip ("0.0.0.0" / "::") -> must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::GUEST_TO_HOST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_redirect_ip("0.0.0.0");
		rule->set_redirect_port(8080);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(), "REDIRECT with redirect_ip=0.0.0.0 was accepted");
		CHECK(list_open_fds() == before);
	}
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::GUEST_TO_HOST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_redirect_ip("::");
		rule->set_redirect_port(8080);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(), "IPv6 REDIRECT with redirect_ip=:: was accepted");
		CHECK(list_open_fds() == before);
	}
	return true;
}

static bool test_invalid_tun_addresses_rejected() {
	const char* const bad_ip4[] = {
	    "0.0.0.0",
	    "127.0.0.1",
	    "127.0.0.2",
	    "224.0.0.1",
	    "255.255.255.255",
	};
	for (const char* ip : bad_ip4) {
		{
			NstunSession session;
			session.mutable_user_net()->set_ip4(ip);
			const std::set<int> before = list_open_fds();
			CHECK_MSG(!session.start(), "Invalid guest ip4 '%s' was accepted", ip);
			CHECK(list_open_fds() == before);
		}
		{
			NstunSession session;
			session.mutable_user_net()->set_gw4(ip);
			const std::set<int> before = list_open_fds();
			CHECK_MSG(!session.start(), "Invalid gw4 '%s' was accepted", ip);
			CHECK(list_open_fds() == before);
		}
	}

	/* guest ip4 == gw4 collision must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_ip4("10.255.255.1");
		un->set_gw4("10.255.255.1");
		CHECK_MSG(!session.start(), "Colliding ip4 == gw4 was accepted");
	}

	const char* const bad_ip6[] = {
	    "::",
	    "::1",
	    "ff02::1",
	    "::ffff:10.0.0.1",
	    "::10.0.0.1",
	};
	for (const char* ip : bad_ip6) {
		{
			NstunSession session;
			session.mutable_user_net()->set_ip6(ip);
			const std::set<int> before = list_open_fds();
			CHECK_MSG(!session.start(), "Invalid guest ip6 '%s' was accepted", ip);
			CHECK(list_open_fds() == before);
		}
		{
			NstunSession session;
			session.mutable_user_net()->set_gw6(ip);
			const std::set<int> before = list_open_fds();
			CHECK_MSG(!session.start(), "Invalid gw6 '%s' was accepted", ip);
			CHECK(list_open_fds() == before);
		}
	}

	/* guest ip6 == gw6 collision must fail closed. */
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_ip6("fc00::1");
		un->set_gw6("fc00::1");
		CHECK_MSG(!session.start(), "Colliding ip6 == gw6 was accepted");
	}

	/* Valid configurations (dual-stack, IPv4-only, IPv6-only, no-egress) must succeed. */
	{
		NstunSession session;
		session.mutable_user_net();
		CHECK(session.start());
		session.stop();
	}
	{
		NstunSession session;
		session.mutable_user_net()->set_ip6("");
		CHECK(session.start());
		session.stop();
	}
	{
		NstunSession session;
		session.mutable_user_net()->set_ip4("");
		CHECK(session.start());
		session.stop();
	}
	{
		NstunSession session;
		auto* un = session.mutable_user_net();
		un->set_ip4("");
		un->set_ip6("");
		CHECK(session.start());
		session.stop();
	}
	return true;
}

static bool test_invalid_iface_name_rejected() {
	std::vector<std::string> bad_names = {
	    "",
	    std::string(IFNAMSIZ, 'a'), /* 16 bytes: silent truncation */
	    "sandbox_interface_too_long",
	    "tun%d", /* kernel dev_alloc_name format expansion */
	    "eth%s",
	    "eth/0",
	    "eth:0",
	    "eth 0",
	    "eth\t0",
	    "eth\n0",
	    ".",
	    "..",
	    std::string("eth0\0evil", 9), /* embedded NUL */
	};

	for (const auto& name : bad_names) {
		/* Parent-side rejection via nstun_init_parent(). */
		NstunSession session;
		session.mutable_user_net()->set_ns_iface(name);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!session.start(),
		    "nstun_init_parent() accepted invalid ns_iface (len=%zu)", name.size());
		CHECK(list_open_fds() == before);

		/* Child-side rejection via nstun::configIface() before issuing ioctls. */
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ns_iface(name);
		const std::set<int> before_child = list_open_fds();
		CHECK_MSG(!nstun::configIface(&nsj),
		    "nstun::configIface() accepted invalid ns_iface (len=%zu)", name.size());
		CHECK(list_open_fds() == before_child);
	}

	/* Valid max-length (IFNAMSIZ - 1 == 15 chars) and standard names succeed in parent. */
	for (const std::string& good :
	    {std::string("eth0"), std::string("ns-tun_0.1"), std::string(IFNAMSIZ - 1, 'a')}) {
		NstunSession session;
		session.mutable_user_net()->set_ns_iface(good);
		CHECK_MSG(session.start(), "Valid ns_iface '%s' was rejected", good.c_str());
		session.stop();
	}
	return true;
}

static bool test_policy_fail_closed_rules() {
	/* 1. HOST_TO_GUEST + ENCAP_SOCKS5 / ENCAP_CONNECT must ABORT (not silently allow). */
	for (auto action : {NstunRule::ENCAP_SOCKS5, NstunRule::ENCAP_CONNECT}) {
		NstunRule r;
		r.set_direction(NstunRule::HOST_TO_GUEST);
		r.set_action(action);
		r.set_proto(NstunRule::TCP);
		r.set_redirect_ip("127.0.0.1");
		r.set_redirect_port(1080);
		nstun_rule_t nr = {};
		CHECK_MSG(nstun::fill_rule_common(r, &nr) == nstun::RuleParseStatus::ABORT,
		    "HOST_TO_GUEST with proxy action=%d was not aborted", static_cast<int>(action));
	}

	/* 2. ENCAP_CONNECT + UDP must ABORT (HTTP CONNECT does not support UDP). */
	{
		NstunRule r;
		r.set_direction(NstunRule::GUEST_TO_HOST);
		r.set_action(NstunRule::ENCAP_CONNECT);
		r.set_proto(NstunRule::UDP);
		r.set_redirect_ip("127.0.0.1");
		r.set_redirect_port(3128);
		nstun_rule_t nr = {};
		CHECK_MSG(nstun::fill_rule_common(r, &nr) == nstun::RuleParseStatus::ABORT,
		    "ENCAP_CONNECT with proto=UDP was not aborted");
	}

	/* 3. Valid GUEST_TO_HOST proxy rules remain OK. */
	{
		NstunRule r;
		r.set_direction(NstunRule::GUEST_TO_HOST);
		r.set_action(NstunRule::ENCAP_CONNECT);
		r.set_proto(NstunRule::TCP);
		r.set_redirect_ip("127.0.0.1");
		r.set_redirect_port(3128);
		nstun_rule_t nr = {};
		CHECK(nstun::fill_rule_common(r, &nr) == nstun::RuleParseStatus::OK);
	}
	{
		NstunRule r;
		r.set_direction(NstunRule::GUEST_TO_HOST);
		r.set_action(NstunRule::ENCAP_CONNECT);
		r.set_proto(NstunRule::ANY);
		r.set_redirect_ip("127.0.0.1");
		r.set_redirect_port(3128);
		nstun_rule_t nr = {};
		CHECK(nstun::fill_rule_common(r, &nr) == nstun::RuleParseStatus::OK);
	}
	{
		NstunRule r;
		r.set_direction(NstunRule::GUEST_TO_HOST);
		r.set_action(NstunRule::ENCAP_SOCKS5);
		r.set_proto(NstunRule::UDP);
		r.set_redirect_ip("127.0.0.1");
		r.set_redirect_port(1080);
		nstun_rule_t nr = {};
		CHECK(nstun::fill_rule_common(r, &nr) == nstun::RuleParseStatus::OK);
	}
	return true;
}

static bool test_child_init_and_iface_helpers() {
	/* 1. nstun_init_child() must reject invalid ns_iface before touching /dev/net/tun
	 * and without leaking any file descriptors. */
	for (const std::string& bad : {std::string(""), std::string(IFNAMSIZ, 'x'),
		 std::string("tun%d"), std::string("eth/0"), std::string("..")}) {
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ns_iface(bad);
		const std::set<int> before = list_open_fds();
		CHECK_MSG(!nstun_init_child(-1, &nsj),
		    "nstun_init_child() accepted invalid ns_iface '%s'", bad.c_str());
		CHECK(list_open_fds() == before);
	}

	/* 2. nstun::configIface() must reject invalid TUN IPs and ip == gw collisions
	 * before creating sockets or issuing ioctls. */
	{
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ip4("0.0.0.0");
		const std::set<int> before = list_open_fds();
		CHECK(!nstun::configIface(&nsj));
		CHECK(list_open_fds() == before);
	}
	{
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ip4("10.255.255.1");
		nsj.njc.mutable_user_net()->set_gw4("10.255.255.1");
		const std::set<int> before = list_open_fds();
		CHECK(!nstun::configIface(&nsj));
		CHECK(list_open_fds() == before);
	}
	{
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ip4("");
		nsj.njc.mutable_user_net()->set_ip6("::");
		const std::set<int> before = list_open_fds();
		CHECK(!nstun::configIface(&nsj));
		CHECK(list_open_fds() == before);
	}
	{
		nsj_t nsj{};
		nsj.njc.mutable_user_net()->set_ip4("");
		nsj.njc.mutable_user_net()->set_ip6("fc00::1");
		nsj.njc.mutable_user_net()->set_gw6("fc00::1");
		const std::set<int> before = list_open_fds();
		CHECK(!nstun::configIface(&nsj));
		CHECK(list_open_fds() == before);
	}

	/* 3. Direct unit tests for resolveHostBindAddr4/6 and validation helpers. */
	CHECK(!nstun::validateIfaceName(""));
	CHECK(!nstun::validateIfaceName(std::string(IFNAMSIZ, 'a')));
	CHECK(nstun::validateIfaceName(std::string(IFNAMSIZ - 1, 'a')));
	CHECK(!nstun::validateIfaceName("tun%d"));
	CHECK(!nstun::validateIfaceName("a\x01"
					"b"));
	CHECK(!nstun::validateIfaceName("a\x7f"
					"b"));

	uint32_t ip4 = 0;
	CHECK(::inet_pton(AF_INET, "0.1.2.3", &ip4) == 1);
	CHECK(!nstun::validateTunIp4(ip4));
	CHECK(::inet_pton(AF_INET, "10.255.255.2", &ip4) == 1);
	CHECK(nstun::validateTunIp4(ip4));

	std::array<uint8_t, nstun::IPV6_ADDR_LEN> ip6 = {};
	CHECK(::inet_pton(AF_INET6, "fc00::2", ip6.data()) == 1);
	CHECK(nstun::validateTunIp6(ip6.data()));
	CHECK(::inet_pton(AF_INET6, "::1", ip6.data()) == 1);
	CHECK(!nstun::validateTunIp6(ip6.data()));

	nstun_rule_t r4 = {};
	CHECK(nstun::parse_ip4_cidr("192.0.2.55/32", &r4.src_ip4, &r4.src_mask4));
	/* Unset dst_ip -> wildcard even when src_ip is /32. */
	CHECK(nstun::resolveHostBindAddr4(r4) == htonl(INADDR_ANY));
	/* Exact /32 dst_ip -> binds dst_ip, ignoring src_ip. */
	CHECK(nstun::parse_ip4_cidr("127.0.0.1", &r4.dst_ip4, &r4.dst_mask4));
	CHECK(nstun::resolveHostBindAddr4(r4) == htonl(INADDR_LOOPBACK));
	/* Non-/32 dst_ip CIDR -> wildcard. */
	CHECK(nstun::parse_ip4_cidr("127.0.0.0/8", &r4.dst_ip4, &r4.dst_mask4));
	CHECK(nstun::resolveHostBindAddr4(r4) == htonl(INADDR_ANY));

	nstun_rule_t r6 = {};
	r6.is_ipv6 = true;
	CHECK(nstun::parse_ip6_cidr("2001:db8::55/128", r6.src_ip6, r6.src_mask6));
	struct in6_addr b6 = nstun::resolveHostBindAddr6(r6);
	CHECK(IN6_IS_ADDR_UNSPECIFIED(&b6));
	CHECK(nstun::parse_ip6_cidr("::1", r6.dst_ip6, r6.dst_mask6));
	b6 = nstun::resolveHostBindAddr6(r6);
	CHECK(IN6_IS_ADDR_LOOPBACK(&b6));
	CHECK(nstun::parse_ip6_cidr("2001:db8::/32", r6.dst_ip6, r6.dst_mask6));
	b6 = nstun::resolveHostBindAddr6(r6);
	CHECK(IN6_IS_ADDR_UNSPECIFIED(&b6));

	return true;
}

}  // namespace

int main() {
	logs::setLogLevel(logs::FATAL);

	struct TestCase {
		const char* name;
		bool (*fn)();
	};
	const TestCase cases[] = {
	    {"host_to_guest_ipv4_dst_ip_binds_specifically",
		test_host_to_guest_ipv4_dst_ip_binds_specifically},
	    {"host_to_guest_ipv4_src_ip_allowlist_and_dst_cidr",
		test_host_to_guest_ipv4_src_ip_allowlist_and_dst_cidr},
	    {"host_to_guest_ipv6_dst_ip_and_src_allowlist",
		test_host_to_guest_ipv6_dst_ip_and_src_allowlist},
	    {"host_to_guest_unconfigured_family_and_missing_gw_rejected",
		test_host_to_guest_unconfigured_family_and_missing_gw_rejected},
	    {"invalid_tun_addresses_rejected", test_invalid_tun_addresses_rejected},
	    {"invalid_iface_name_rejected", test_invalid_iface_name_rejected},
	    {"policy_fail_closed_rules", test_policy_fail_closed_rules},
	    {"child_init_and_iface_helpers", test_child_init_and_iface_helpers},
	};

	int failed = 0;
	for (const auto& tc : cases) {
		if (tc.fn()) {
			printf("PASS: %s\n", tc.name);
		} else {
			printf("FAIL: %s\n", tc.name);
			++failed;
		}
	}
	if (failed != 0) {
		fprintf(stderr, "nstun_listener_hardening_test: %d/%zu test(s) failed\n", failed,
		    sizeof(cases) / sizeof(cases[0]));
		return 1;
	}
	printf("nstun_listener_hardening_test: all %zu tests passed\n",
	    sizeof(cases) / sizeof(cases[0]));
	return 0;
}
