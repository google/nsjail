/* Standalone integration test suite exercising nstun's networkLoop() thread
 * (via nstun_init_parent / nstun_destroy_parent) and IPv4 + IPv6 TCP handling
 * against real AF_INET (127.0.0.1) and AF_INET6 (::1) loopback TCP sockets. */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "config.pb.h"
#include "logs.h"
#include "nsjail.h"
#include "nstun/net_defs.h"
#include "nstun/nstun.h"
#include "util.h"

#define CHECK(cond)                                                                                \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

#define CHECK_MSG(cond, fmt, ...)                                                                  \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "CHECK failed at %s:%d: %s: " fmt "\n", __FILE__,          \
			    __LINE__, #cond __VA_OPT__(, ) __VA_ARGS__);                           \
			abort();                                                                   \
		}                                                                                  \
	} while (0)

namespace {

using NstunRule = nsjail::NsJailConfig::UserNet::NstunRule;
using Ipv6Addr = std::array<uint8_t, nstun::IPV6_ADDR_LEN>;

constexpr int kIoTimeoutMs = 5000;
constexpr int kQuietTimeoutMs = 50;

constexpr char kGuestIp4Str[] = "10.255.255.2";
constexpr char kGatewayIp4Str[] = "10.255.255.1";
constexpr char kRemoteIp4Str[] = "203.0.113.10"; /* RFC 5737 TEST-NET-3 */

constexpr char kGuestIp6Str[] = "fc00::2";
constexpr char kGatewayIp6Str[] = "fc00::1";
constexpr char kRemoteIp6Str[] = "2001:db8::10"; /* RFC 3849 documentation */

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

static int remaining_ms(std::chrono::steady_clock::time_point deadline) {
	auto now = std::chrono::steady_clock::now();
	if (now >= deadline) {
		return 0;
	}
	auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
	return ms > 0 ? static_cast<int>(ms) : 1;
}

static int poll_single_fd(int fd, int16_t events, int timeout_ms, int16_t* revents_out = nullptr) {
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	for (;;) {
		struct pollfd pfd = {};
		pfd.fd = fd;
		pfd.events = events;
		int ret = ::poll(&pfd, 1, remaining_ms(deadline));
		if (ret < 0 && errno == EINTR) {
			continue;
		}
		if (revents_out != nullptr) {
			*revents_out = (ret > 0) ? pfd.revents : 0;
		}
		return ret;
	}
}

static uint32_t must_parse_ip4(const char* str) {
	uint32_t addr = 0;
	CHECK_MSG(::inet_pton(AF_INET, str, &addr) == 1, "Invalid IPv4: %s", str);
	return addr;
}

static Ipv6Addr must_parse_ip6(const char* str) {
	Ipv6Addr addr = {};
	CHECK_MSG(::inet_pton(AF_INET6, str, addr.data()) == 1, "Invalid IPv6: %s", str);
	return addr;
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

static bool probe_free_ipv4_udp_port(uint16_t* out_port) {
	ScopedFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	if (!fd.valid()) {
		return false;
	}
	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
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

static bool probe_free_ipv6_udp_port(uint16_t* out_port) {
	ScopedFd fd(::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0));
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
	if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
		return false;
	}
	socklen_t len = sizeof(addr);
	if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
		return false;
	}
	*out_port = ntohs(addr.sin6_port);
	return *out_port != 0;
}

static bool probe_free_ipv6_loopback_port(uint16_t* out_port) {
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
	if (::bind(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
		return false;
	}
	socklen_t len = sizeof(addr);
	if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
		return false;
	}
	*out_port = ntohs(addr.sin6_port);
	return *out_port != 0;
}

static std::string make_pattern_payload(size_t len, uint8_t seed) {
	std::string out(len, '\0');
	for (size_t i = 0; i < len; ++i) {
		out[i] = static_cast<char>((seed + i * 31U) & 0xFFU);
	}
	return out;
}

static bool send_tap_frame(
    int tap_fd, const std::vector<uint8_t>& frame, int timeout_ms = kIoTimeoutMs) {
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	for (;;) {
		ssize_t n = ::send(tap_fd, frame.data(), frame.size(), MSG_NOSIGNAL);
		if (n == static_cast<ssize_t>(frame.size())) {
			return true;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			int rem = remaining_ms(deadline);
			if (rem <= 0) {
				return false;
			}
			int pr = poll_single_fd(tap_fd, POLLOUT, rem);
			if (pr <= 0) {
				return false;
			}
			continue;
		}
		return false;
	}
}

static bool recv_tap_frame(int tap_fd, std::vector<uint8_t>* out, int timeout_ms = kIoTimeoutMs) {
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	std::vector<uint8_t> buf(nstun::NSTUN_MTU + 64);
	for (;;) {
		int rem = remaining_ms(deadline);
		if (rem <= 0) {
			return false;
		}
		int pr = poll_single_fd(tap_fd, POLLIN, rem);
		if (pr <= 0) {
			return false;
		}
		ssize_t n = ::recv(tap_fd, buf.data(), buf.size(), MSG_TRUNC);
		if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
			continue;
		}
		if (n <= 0 || static_cast<size_t>(n) > buf.size()) {
			return false;
		}
		buf.resize(static_cast<size_t>(n));
		*out = std::move(buf);
		return true;
	}
}

static void expect_no_tap_frame(int tap_fd, int quiet_ms = kQuietTimeoutMs) {
	int16_t revents = 0;
	int pr = poll_single_fd(tap_fd, POLLIN, quiet_ms, &revents);
	CHECK_MSG(pr == 0, "Unexpected frame/event on guest tap fd (revents=0x%x)",
	    static_cast<unsigned>(static_cast<uint16_t>(revents)));
}

static std::vector<uint8_t> build_ipv4_tcp_packet(uint32_t src_ip, uint32_t dst_ip,
    uint16_t src_port, uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags,
    std::string_view payload = {}, uint16_t window = 65535) {
	const size_t tcp_len = sizeof(nstun::tcp_hdr) + payload.size();
	const size_t total_len = sizeof(nstun::ip4_hdr) + tcp_len;
	std::vector<uint8_t> pkt(total_len, 0);

	nstun::ip4_hdr ip = {};
	nstun::ip4_set_ihl_version(&ip, 4, static_cast<uint8_t>(sizeof(nstun::ip4_hdr) / 4));
	ip.tot_len = htons(static_cast<uint16_t>(total_len));
	ip.ttl = 64;
	ip.protocol = IPPROTO_TCP;
	ip.saddr = src_ip;
	ip.daddr = dst_ip;
	ip.check = 0;
	ip.check = nstun::compute_checksum(&ip, sizeof(ip));

	nstun::tcp_hdr tcp = {};
	tcp.source = htons(src_port);
	tcp.dest = htons(dst_port);
	tcp.seq = htonl(seq);
	tcp.ack_seq = htonl(ack);
	nstun::tcp_set_doff(&tcp, static_cast<uint8_t>(sizeof(nstun::tcp_hdr) / 4));
	tcp.flags = flags;
	tcp.window = htons(window);
	tcp.check = 0;
	tcp.urg_ptr = 0;

	nstun::pseudo_hdr4 phdr = {};
	phdr.saddr = src_ip;
	phdr.daddr = dst_ip;
	phdr.zero = 0;
	phdr.protocol = IPPROTO_TCP;
	phdr.len = htons(static_cast<uint16_t>(tcp_len));

	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(&tcp, sizeof(tcp), sum);
	if (!payload.empty()) {
		sum = nstun::compute_checksum_part(payload.data(), payload.size(), sum);
	}
	tcp.check = nstun::finalize_checksum(sum);

	std::memcpy(pkt.data(), &ip, sizeof(ip));
	std::memcpy(pkt.data() + sizeof(ip), &tcp, sizeof(tcp));
	if (!payload.empty()) {
		std::memcpy(pkt.data() + sizeof(ip) + sizeof(tcp), payload.data(), payload.size());
	}
	return pkt;
}

static std::vector<uint8_t> build_ipv6_tcp_packet(const Ipv6Addr& src_ip, const Ipv6Addr& dst_ip,
    uint16_t src_port, uint16_t dst_port, uint32_t seq, uint32_t ack, uint8_t flags,
    std::string_view payload = {}, uint16_t window = 65535) {
	const size_t tcp_len = sizeof(nstun::tcp_hdr) + payload.size();
	const size_t total_len = sizeof(nstun::ip6_hdr) + tcp_len;
	std::vector<uint8_t> pkt(total_len, 0);

	nstun::ip6_hdr ip = {};
	ip.vtf = htonl(0x60000000U);
	ip.payload_len = htons(static_cast<uint16_t>(tcp_len));
	ip.next_header = IPPROTO_TCP;
	ip.hop_limit = 64;
	std::memcpy(ip.saddr, src_ip.data(), nstun::IPV6_ADDR_LEN);
	std::memcpy(ip.daddr, dst_ip.data(), nstun::IPV6_ADDR_LEN);

	nstun::tcp_hdr tcp = {};
	tcp.source = htons(src_port);
	tcp.dest = htons(dst_port);
	tcp.seq = htonl(seq);
	tcp.ack_seq = htonl(ack);
	nstun::tcp_set_doff(&tcp, static_cast<uint8_t>(sizeof(nstun::tcp_hdr) / 4));
	tcp.flags = flags;
	tcp.window = htons(window);
	tcp.check = 0;
	tcp.urg_ptr = 0;

	nstun::pseudo_hdr6 phdr = {};
	std::memcpy(phdr.saddr, src_ip.data(), nstun::IPV6_ADDR_LEN);
	std::memcpy(phdr.daddr, dst_ip.data(), nstun::IPV6_ADDR_LEN);
	phdr.len = htonl(static_cast<uint32_t>(tcp_len));
	phdr.next_header = IPPROTO_TCP;

	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(&tcp, sizeof(tcp), sum);
	if (!payload.empty()) {
		sum = nstun::compute_checksum_part(payload.data(), payload.size(), sum);
	}
	tcp.check = nstun::finalize_checksum(sum);

	std::memcpy(pkt.data(), &ip, sizeof(ip));
	std::memcpy(pkt.data() + sizeof(ip), &tcp, sizeof(tcp));
	if (!payload.empty()) {
		std::memcpy(pkt.data() + sizeof(ip) + sizeof(tcp), payload.data(), payload.size());
	}
	return pkt;
}

struct ParsedIpv4Tcp {
	uint32_t src_ip = 0;
	uint32_t dst_ip = 0;
	uint16_t src_port = 0;
	uint16_t dst_port = 0;
	uint32_t seq = 0;
	uint32_t ack = 0;
	uint8_t flags = 0;
	std::string payload;
};

static bool parse_and_verify_ipv4_tcp(
    const std::vector<uint8_t>& frame, ParsedIpv4Tcp* out, std::string* err) {
	if (frame.size() < sizeof(nstun::ip4_hdr)) {
		*err = "Frame shorter than IPv4 header";
		return false;
	}
	nstun::ip4_hdr ip = {};
	std::memcpy(&ip, frame.data(), sizeof(ip));
	if (nstun::ip4_version(&ip) != 4) {
		*err = "Unexpected IP version (expected 4)";
		return false;
	}
	const size_t ihl = static_cast<size_t>(nstun::ip4_ihl(&ip)) * 4;
	if (ihl < sizeof(nstun::ip4_hdr) || ihl > frame.size()) {
		*err = "Invalid IPv4 IHL";
		return false;
	}
	const size_t tot_len = ntohs(ip.tot_len);
	if (tot_len < ihl || tot_len > frame.size()) {
		*err = "Invalid IPv4 tot_len";
		return false;
	}
	if (ip.protocol != IPPROTO_TCP) {
		*err = "Unexpected IPv4 protocol (expected TCP)";
		return false;
	}
	if (nstun::compute_checksum(frame.data(), ihl) != 0) {
		*err = "Invalid IPv4 header checksum";
		return false;
	}

	const size_t tcp_len = tot_len - ihl;
	if (tcp_len < sizeof(nstun::tcp_hdr)) {
		*err = "IPv4 TCP segment shorter than TCP header";
		return false;
	}
	nstun::tcp_hdr tcp = {};
	std::memcpy(&tcp, frame.data() + ihl, sizeof(tcp));
	const size_t doff = static_cast<size_t>(nstun::tcp_doff(&tcp)) * 4;
	if (doff < sizeof(nstun::tcp_hdr) || doff > tcp_len) {
		*err = "Invalid IPv4 TCP data offset";
		return false;
	}

	nstun::pseudo_hdr4 phdr = {};
	phdr.saddr = ip.saddr;
	phdr.daddr = ip.daddr;
	phdr.zero = 0;
	phdr.protocol = IPPROTO_TCP;
	phdr.len = htons(static_cast<uint16_t>(tcp_len));
	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(frame.data() + ihl, tcp_len, sum);
	if (nstun::finalize_checksum(sum) != 0) {
		*err = "Invalid IPv4 TCP checksum";
		return false;
	}

	out->src_ip = ip.saddr;
	out->dst_ip = ip.daddr;
	out->src_port = ntohs(tcp.source);
	out->dst_port = ntohs(tcp.dest);
	out->seq = ntohl(tcp.seq);
	out->ack = ntohl(tcp.ack_seq);
	out->flags = tcp.flags;
	out->payload.assign(
	    reinterpret_cast<const char*>(frame.data() + ihl + doff), tcp_len - doff);
	return true;
}

struct ParsedIpv6Tcp {
	Ipv6Addr src_ip = {};
	Ipv6Addr dst_ip = {};
	uint16_t src_port = 0;
	uint16_t dst_port = 0;
	uint32_t seq = 0;
	uint32_t ack = 0;
	uint8_t flags = 0;
	std::string payload;
};

static bool parse_and_verify_ipv6_tcp(
    const std::vector<uint8_t>& frame, ParsedIpv6Tcp* out, std::string* err) {
	if (frame.size() < sizeof(nstun::ip6_hdr)) {
		*err = "Frame shorter than IPv6 header";
		return false;
	}
	nstun::ip6_hdr ip = {};
	std::memcpy(&ip, frame.data(), sizeof(ip));
	if ((ntohl(ip.vtf) >> 28) != 6) {
		*err = "Unexpected IP version (expected 6)";
		return false;
	}
	const size_t payload_len = ntohs(ip.payload_len);
	if (sizeof(nstun::ip6_hdr) + payload_len > frame.size()) {
		*err = "Invalid IPv6 payload_len";
		return false;
	}
	if (ip.next_header != IPPROTO_TCP) {
		*err = "Unexpected IPv6 next_header (expected TCP)";
		return false;
	}
	if (payload_len < sizeof(nstun::tcp_hdr)) {
		*err = "IPv6 TCP segment shorter than TCP header";
		return false;
	}

	nstun::tcp_hdr tcp = {};
	std::memcpy(&tcp, frame.data() + sizeof(nstun::ip6_hdr), sizeof(tcp));
	const size_t doff = static_cast<size_t>(nstun::tcp_doff(&tcp)) * 4;
	if (doff < sizeof(nstun::tcp_hdr) || doff > payload_len) {
		*err = "Invalid IPv6 TCP data offset";
		return false;
	}

	nstun::pseudo_hdr6 phdr = {};
	std::memcpy(phdr.saddr, ip.saddr, nstun::IPV6_ADDR_LEN);
	std::memcpy(phdr.daddr, ip.daddr, nstun::IPV6_ADDR_LEN);
	phdr.len = htonl(static_cast<uint32_t>(payload_len));
	phdr.next_header = IPPROTO_TCP;
	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(frame.data() + sizeof(nstun::ip6_hdr), payload_len, sum);
	if (nstun::finalize_checksum(sum) != 0) {
		*err = "Invalid IPv6 TCP checksum";
		return false;
	}

	std::memcpy(out->src_ip.data(), ip.saddr, nstun::IPV6_ADDR_LEN);
	std::memcpy(out->dst_ip.data(), ip.daddr, nstun::IPV6_ADDR_LEN);
	out->src_port = ntohs(tcp.source);
	out->dst_port = ntohs(tcp.dest);
	out->seq = ntohl(tcp.seq);
	out->ack = ntohl(tcp.ack_seq);
	out->flags = tcp.flags;
	out->payload.assign(
	    reinterpret_cast<const char*>(frame.data() + sizeof(nstun::ip6_hdr) + doff),
	    payload_len - doff);
	return true;
}

static std::vector<uint8_t> build_ipv4_udp_packet(uint32_t src_ip, uint32_t dst_ip,
    uint16_t src_port, uint16_t dst_port, std::string_view payload) {
	const size_t udp_len = sizeof(nstun::udp_hdr) + payload.size();
	const size_t total_len = sizeof(nstun::ip4_hdr) + udp_len;
	std::vector<uint8_t> pkt(total_len, 0);

	nstun::ip4_hdr ip = {};
	nstun::ip4_set_ihl_version(&ip, 4, static_cast<uint8_t>(sizeof(nstun::ip4_hdr) / 4));
	ip.tot_len = htons(static_cast<uint16_t>(total_len));
	ip.ttl = 64;
	ip.protocol = IPPROTO_UDP;
	ip.saddr = src_ip;
	ip.daddr = dst_ip;
	ip.check = 0;
	ip.check = nstun::compute_checksum(&ip, sizeof(ip));

	nstun::udp_hdr udp = {};
	udp.source = htons(src_port);
	udp.dest = htons(dst_port);
	udp.len = htons(static_cast<uint16_t>(udp_len));
	udp.check = 0;

	nstun::pseudo_hdr4 phdr = {};
	phdr.saddr = src_ip;
	phdr.daddr = dst_ip;
	phdr.zero = 0;
	phdr.protocol = IPPROTO_UDP;
	phdr.len = htons(static_cast<uint16_t>(udp_len));

	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(&udp, sizeof(udp), sum);
	if (!payload.empty()) {
		sum = nstun::compute_checksum_part(payload.data(), payload.size(), sum);
	}
	udp.check = nstun::finalize_checksum(sum);
	if (udp.check == 0) {
		udp.check = 0xFFFF;
	}

	std::memcpy(pkt.data(), &ip, sizeof(ip));
	std::memcpy(pkt.data() + sizeof(ip), &udp, sizeof(udp));
	if (!payload.empty()) {
		std::memcpy(pkt.data() + sizeof(ip) + sizeof(udp), payload.data(), payload.size());
	}
	return pkt;
}

static std::vector<uint8_t> build_ipv6_udp_packet(const Ipv6Addr& src_ip, const Ipv6Addr& dst_ip,
    uint16_t src_port, uint16_t dst_port, std::string_view payload) {
	const size_t udp_len = sizeof(nstun::udp_hdr) + payload.size();
	const size_t total_len = sizeof(nstun::ip6_hdr) + udp_len;
	std::vector<uint8_t> pkt(total_len, 0);

	nstun::ip6_hdr ip = {};
	ip.vtf = htonl(0x60000000U);
	ip.payload_len = htons(static_cast<uint16_t>(udp_len));
	ip.next_header = IPPROTO_UDP;
	ip.hop_limit = 64;
	std::memcpy(ip.saddr, src_ip.data(), nstun::IPV6_ADDR_LEN);
	std::memcpy(ip.daddr, dst_ip.data(), nstun::IPV6_ADDR_LEN);

	nstun::udp_hdr udp = {};
	udp.source = htons(src_port);
	udp.dest = htons(dst_port);
	udp.len = htons(static_cast<uint16_t>(udp_len));
	udp.check = 0;

	nstun::pseudo_hdr6 phdr = {};
	std::memcpy(phdr.saddr, src_ip.data(), nstun::IPV6_ADDR_LEN);
	std::memcpy(phdr.daddr, dst_ip.data(), nstun::IPV6_ADDR_LEN);
	phdr.len = htonl(static_cast<uint32_t>(udp_len));
	phdr.next_header = IPPROTO_UDP;

	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(&udp, sizeof(udp), sum);
	if (!payload.empty()) {
		sum = nstun::compute_checksum_part(payload.data(), payload.size(), sum);
	}
	udp.check = nstun::finalize_checksum(sum);
	if (udp.check == 0) {
		udp.check = 0xFFFF;
	}

	std::memcpy(pkt.data(), &ip, sizeof(ip));
	std::memcpy(pkt.data() + sizeof(ip), &udp, sizeof(udp));
	if (!payload.empty()) {
		std::memcpy(pkt.data() + sizeof(ip) + sizeof(udp), payload.data(), payload.size());
	}
	return pkt;
}

struct ParsedIpv4Udp {
	uint32_t src_ip = 0;
	uint32_t dst_ip = 0;
	uint16_t src_port = 0;
	uint16_t dst_port = 0;
	std::string payload;
};

static bool parse_and_verify_ipv4_udp(
    const std::vector<uint8_t>& frame, ParsedIpv4Udp* out, std::string* err) {
	if (frame.size() < sizeof(nstun::ip4_hdr)) {
		*err = "Frame shorter than IPv4 header";
		return false;
	}
	nstun::ip4_hdr ip = {};
	std::memcpy(&ip, frame.data(), sizeof(ip));
	if (nstun::ip4_version(&ip) != 4) {
		*err = "Unexpected IP version (expected 4)";
		return false;
	}
	const size_t ihl = static_cast<size_t>(nstun::ip4_ihl(&ip)) * 4;
	if (ihl < sizeof(nstun::ip4_hdr) || ihl > frame.size()) {
		*err = "Invalid IPv4 IHL";
		return false;
	}
	const size_t tot_len = ntohs(ip.tot_len);
	if (tot_len < ihl || tot_len > frame.size()) {
		*err = "Invalid IPv4 tot_len";
		return false;
	}
	if (ip.protocol != IPPROTO_UDP) {
		*err = "Unexpected IPv4 protocol (expected UDP)";
		return false;
	}
	if (nstun::compute_checksum(frame.data(), ihl) != 0) {
		*err = "Invalid IPv4 header checksum";
		return false;
	}

	const size_t udp_len = tot_len - ihl;
	if (udp_len < sizeof(nstun::udp_hdr)) {
		*err = "IPv4 UDP datagram shorter than UDP header";
		return false;
	}
	nstun::udp_hdr udp = {};
	std::memcpy(&udp, frame.data() + ihl, sizeof(udp));
	if (ntohs(udp.len) != udp_len) {
		*err = "Invalid IPv4 UDP length";
		return false;
	}

	nstun::pseudo_hdr4 phdr = {};
	phdr.saddr = ip.saddr;
	phdr.daddr = ip.daddr;
	phdr.zero = 0;
	phdr.protocol = IPPROTO_UDP;
	phdr.len = htons(static_cast<uint16_t>(udp_len));
	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(frame.data() + ihl, udp_len, sum);
	if (nstun::finalize_checksum(sum) != 0) {
		*err = "Invalid IPv4 UDP checksum";
		return false;
	}

	out->src_ip = ip.saddr;
	out->dst_ip = ip.daddr;
	out->src_port = ntohs(udp.source);
	out->dst_port = ntohs(udp.dest);
	out->payload.assign(
	    reinterpret_cast<const char*>(frame.data() + ihl + sizeof(udp)), udp_len - sizeof(udp));
	return true;
}

struct ParsedIpv6Udp {
	Ipv6Addr src_ip = {};
	Ipv6Addr dst_ip = {};
	uint16_t src_port = 0;
	uint16_t dst_port = 0;
	std::string payload;
};

static bool parse_and_verify_ipv6_udp(
    const std::vector<uint8_t>& frame, ParsedIpv6Udp* out, std::string* err) {
	if (frame.size() < sizeof(nstun::ip6_hdr)) {
		*err = "Frame shorter than IPv6 header";
		return false;
	}
	nstun::ip6_hdr ip = {};
	std::memcpy(&ip, frame.data(), sizeof(ip));
	if ((ntohl(ip.vtf) >> 28) != 6) {
		*err = "Unexpected IP version (expected 6)";
		return false;
	}
	const size_t payload_len = ntohs(ip.payload_len);
	if (sizeof(nstun::ip6_hdr) + payload_len > frame.size()) {
		*err = "Invalid IPv6 payload_len";
		return false;
	}
	if (ip.next_header != IPPROTO_UDP) {
		*err = "Unexpected IPv6 next_header (expected UDP)";
		return false;
	}
	if (payload_len < sizeof(nstun::udp_hdr)) {
		*err = "IPv6 UDP datagram shorter than UDP header";
		return false;
	}

	nstun::udp_hdr udp = {};
	std::memcpy(&udp, frame.data() + sizeof(nstun::ip6_hdr), sizeof(udp));
	if (ntohs(udp.len) != payload_len) {
		*err = "Invalid IPv6 UDP length";
		return false;
	}

	nstun::pseudo_hdr6 phdr = {};
	std::memcpy(phdr.saddr, ip.saddr, nstun::IPV6_ADDR_LEN);
	std::memcpy(phdr.daddr, ip.daddr, nstun::IPV6_ADDR_LEN);
	phdr.len = htonl(static_cast<uint32_t>(payload_len));
	phdr.next_header = IPPROTO_UDP;
	uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
	sum = nstun::compute_checksum_part(frame.data() + sizeof(nstun::ip6_hdr), payload_len, sum);
	if (nstun::finalize_checksum(sum) != 0) {
		*err = "Invalid IPv6 UDP checksum";
		return false;
	}

	std::memcpy(out->src_ip.data(), ip.saddr, nstun::IPV6_ADDR_LEN);
	std::memcpy(out->dst_ip.data(), ip.daddr, nstun::IPV6_ADDR_LEN);
	out->src_port = ntohs(udp.source);
	out->dst_port = ntohs(udp.dest);
	out->payload.assign(
	    reinterpret_cast<const char*>(frame.data() + sizeof(nstun::ip6_hdr) + sizeof(udp)),
	    payload_len - sizeof(udp));
	return true;
}

/* Drives nstun_init_parent / nstun_destroy_parent over a SOCK_SEQPACKET
 * socketpair so networkLoop() runs without requiring /dev/net/tun. */
class NstunSession {
       public:
	NstunSession() = default;
	~NstunSession() {
		stop();
	}

	NstunSession(const NstunSession&) = delete;
	NstunSession& operator=(const NstunSession&) = delete;

	nsjail::NsJailConfig::UserNet* mutable_user_net() {
		auto* un = nsj_.njc.mutable_user_net();
		if (!un->has_ip4()) {
			un->set_ip4(kGuestIp4Str);
		}
		if (!un->has_gw4()) {
			un->set_gw4(kGatewayIp4Str);
		}
		if (!un->has_ip6()) {
			un->set_ip6(kGuestIp6Str);
		}
		if (!un->has_gw6()) {
			un->set_gw6(kGatewayIp6Str);
		}
		return un;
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
	/* nsj_ must outlive handle_ because networkLoop() holds a pointer to &nsj_. */
	nsj_t nsj_{};
	ScopedFd guest_tap_fd_;
	nstun_context_handle* handle_ = nullptr;
};

/* Real AF_INET (127.0.0.1) or AF_INET6 (::1) loopback TCP echo server with
 * ephemeral OS-assigned port and bounded, interruptible poll loops. */
class LoopbackEchoServer {
       public:
	LoopbackEchoServer() = default;
	~LoopbackEchoServer() {
		stop();
	}

	LoopbackEchoServer(const LoopbackEchoServer&) = delete;
	LoopbackEchoServer& operator=(const LoopbackEchoServer&) = delete;

	bool start(int family) {
		stop();
		ScopedFd listen_fd(::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
		if (!listen_fd.valid()) {
			return false;
		}
		int opt = 1;
		(void)::setsockopt(listen_fd.get(), SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

		if (family == AF_INET) {
			struct sockaddr_in addr = {};
			addr.sin_family = AF_INET;
			addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			addr.sin_port = 0;
			if (::bind(listen_fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
				sizeof(addr)) != 0) {
				return false;
			}
			if (::listen(listen_fd.get(), 8) != 0) {
				return false;
			}
			socklen_t len = sizeof(addr);
			if (::getsockname(listen_fd.get(),
				reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
				return false;
			}
			port_ = ntohs(addr.sin_port);
		} else if (family == AF_INET6) {
			if (::setsockopt(listen_fd.get(), IPPROTO_IPV6, IPV6_V6ONLY, &opt,
				sizeof(opt)) != 0) {
				return false;
			}
			struct sockaddr_in6 addr = {};
			addr.sin6_family = AF_INET6;
			addr.sin6_addr = in6addr_loopback;
			addr.sin6_port = 0;
			if (::bind(listen_fd.get(), reinterpret_cast<struct sockaddr*>(&addr),
				sizeof(addr)) != 0) {
				return false;
			}
			if (::listen(listen_fd.get(), 8) != 0) {
				return false;
			}
			socklen_t len = sizeof(addr);
			if (::getsockname(listen_fd.get(),
				reinterpret_cast<struct sockaddr*>(&addr), &len) != 0) {
				return false;
			}
			port_ = ntohs(addr.sin6_port);
		} else {
			return false;
		}

		ScopedFd stop_fd(::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
		if (!stop_fd.valid()) {
			return false;
		}

		listen_fd_ = std::move(listen_fd);
		stop_fd_ = std::move(stop_fd);
		{
			std::lock_guard<std::mutex> lock(mu_);
			completed_connections_ = 0;
		}
		worker_ = std::thread(&LoopbackEchoServer::run, this);
		return true;
	}

	void stop() {
		if (stop_fd_.valid()) {
			const uint64_t one = 1;
			ssize_t ignored = ::write(stop_fd_.get(), &one, sizeof(one));
			(void)ignored;
		}
		if (worker_.joinable()) {
			worker_.join();
		}
		listen_fd_.reset();
		stop_fd_.reset();
		port_ = 0;
	}

	bool wait_for_completed_connections(size_t target, int timeout_ms = kIoTimeoutMs) {
		std::unique_lock<std::mutex> lock(mu_);
		return cv_.wait_for(lock, std::chrono::milliseconds(timeout_ms),
		    [&]() { return completed_connections_ >= target; });
	}

	uint16_t port() const {
		return port_;
	}

       private:
	bool send_all(int conn_fd, const uint8_t* data, size_t len) {
		size_t offset = 0;
		auto deadline =
		    std::chrono::steady_clock::now() + std::chrono::milliseconds(kIoTimeoutMs);
		while (offset < len) {
			ssize_t n = ::send(conn_fd, data + offset, len - offset, MSG_NOSIGNAL);
			if (n > 0) {
				offset += static_cast<size_t>(n);
				continue;
			}
			if (n < 0 && errno == EINTR) {
				continue;
			}
			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
				int rem = remaining_ms(deadline);
				if (rem <= 0) {
					return false;
				}
				struct pollfd pfds[2] = {};
				pfds[0].fd = conn_fd;
				pfds[0].events = POLLOUT;
				pfds[1].fd = stop_fd_.get();
				pfds[1].events = POLLIN;
				int pr = ::poll(pfds, 2, rem);
				if (pr <= 0) {
					if (pr < 0 && errno == EINTR) {
						continue;
					}
					return false;
				}
				if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
					return false;
				}
				if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
					return false;
				}
				continue;
			}
			return false;
		}
		return true;
	}

	void serve_connection(ScopedFd conn) {
		std::array<uint8_t, 4096> buf = {};
		for (;;) {
			struct pollfd pfds[2] = {};
			pfds[0].fd = conn.get();
			pfds[0].events = POLLIN;
			pfds[1].fd = stop_fd_.get();
			pfds[1].events = POLLIN;
			int pr = ::poll(pfds, 2, kIoTimeoutMs);
			if (pr < 0) {
				if (errno == EINTR) {
					continue;
				}
				break;
			}
			if (pr == 0) {
				continue;
			}
			if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
				break;
			}
			if (pfds[0].revents & POLLNVAL) {
				break;
			}
			if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
				ssize_t n = ::recv(conn.get(), buf.data(), buf.size(), 0);
				if (n < 0 &&
				    (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
					continue;
				}
				if (n <= 0) {
					break;
				}
				if (!send_all(conn.get(), buf.data(), static_cast<size_t>(n))) {
					break;
				}
			}
		}
		conn.reset();
		{
			std::lock_guard<std::mutex> lock(mu_);
			++completed_connections_;
		}
		cv_.notify_all();
	}

	void run() {
		for (;;) {
			struct pollfd pfds[2] = {};
			pfds[0].fd = listen_fd_.get();
			pfds[0].events = POLLIN;
			pfds[1].fd = stop_fd_.get();
			pfds[1].events = POLLIN;
			int pr = ::poll(pfds, 2, kIoTimeoutMs);
			if (pr < 0) {
				if (errno == EINTR) {
					continue;
				}
				break;
			}
			if (pr == 0) {
				continue;
			}
			if (pfds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
				break;
			}
			if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
				break;
			}
			if (pfds[0].revents & POLLIN) {
				ScopedFd conn(::accept4(listen_fd_.get(), nullptr, nullptr,
				    SOCK_NONBLOCK | SOCK_CLOEXEC));
				if (!conn.valid()) {
					if (errno == EAGAIN || errno == EWOULDBLOCK ||
					    errno == EINTR) {
						continue;
					}
					break;
				}
				serve_connection(std::move(conn));
			}
		}
	}

	ScopedFd listen_fd_;
	ScopedFd stop_fd_;
	uint16_t port_ = 0;
	std::thread worker_;
	std::mutex mu_;
	std::condition_variable cv_;
	size_t completed_connections_ = 0;
};

static bool connect_ipv6_loopback(uint16_t port, ScopedFd* out_fd, uint16_t* out_local_port) {
	ScopedFd fd(::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	if (!fd.valid()) {
		return false;
	}
	struct sockaddr_in6 dst = {};
	dst.sin6_family = AF_INET6;
	dst.sin6_addr = in6addr_loopback;
	dst.sin6_port = htons(port);

	int rc = ::connect(fd.get(), reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
	if (rc != 0) {
		if (errno != EINPROGRESS) {
			const int saved_errno = errno;
			fd.reset();
			errno = saved_errno;
			return false;
		}
		int pr = poll_single_fd(fd.get(), POLLOUT, kIoTimeoutMs);
		if (pr <= 0) {
			const int err = (pr == 0) ? ETIMEDOUT : errno;
			fd.reset();
			errno = err;
			return false;
		}
		int so_err = 0;
		socklen_t err_len = sizeof(so_err);
		if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0) {
			const int saved_errno = errno;
			fd.reset();
			errno = saved_errno;
			return false;
		}
		if (so_err != 0) {
			fd.reset();
			errno = so_err;
			return false;
		}
	}

	struct sockaddr_in6 local = {};
	socklen_t local_len = sizeof(local);
	if (::getsockname(fd.get(), reinterpret_cast<struct sockaddr*>(&local), &local_len) != 0) {
		const int saved_errno = errno;
		fd.reset();
		errno = saved_errno;
		return false;
	}
	*out_local_port = ntohs(local.sin6_port);
	*out_fd = std::move(fd);
	return true;
}

static bool send_all_socket(int fd, std::string_view data, int timeout_ms = kIoTimeoutMs) {
	size_t offset = 0;
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	while (offset < data.size()) {
		ssize_t n = ::send(fd, data.data() + offset, data.size() - offset, MSG_NOSIGNAL);
		if (n > 0) {
			offset += static_cast<size_t>(n);
			continue;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			int rem = remaining_ms(deadline);
			if (rem <= 0) {
				return false;
			}
			if (poll_single_fd(fd, POLLOUT, rem) <= 0) {
				return false;
			}
			continue;
		}
		return false;
	}
	return true;
}

static bool recv_exact_socket(
    int fd, size_t expected_len, std::string* out, int timeout_ms = kIoTimeoutMs) {
	out->clear();
	out->reserve(expected_len);
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	std::array<char, 4096> buf = {};
	while (out->size() < expected_len) {
		int rem = remaining_ms(deadline);
		if (rem <= 0) {
			return false;
		}
		if (poll_single_fd(fd, POLLIN, rem) <= 0) {
			return false;
		}
		const size_t want = std::min(buf.size(), expected_len - out->size());
		ssize_t n = ::recv(fd, buf.data(), want, 0);
		if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
			continue;
		}
		if (n <= 0) {
			return false;
		}
		out->append(buf.data(), static_cast<size_t>(n));
	}
	return true;
}

static bool wait_for_peer_close(int fd, int timeout_ms = kIoTimeoutMs) {
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
	char buf[16];
	for (;;) {
		int rem = remaining_ms(deadline);
		if (rem <= 0) {
			return false;
		}
		if (poll_single_fd(fd, POLLIN | POLLHUP | POLLERR, rem) <= 0) {
			return false;
		}
		ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
		if (n == 0) {
			return true;
		}
		if (n < 0 && errno == ECONNRESET) {
			return true;
		}
		if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
			continue;
		}
		return false;
	}
}

static void test_ipv4_policy_drop_and_reject_through_network_loop() {
	constexpr uint16_t kDropPort = 9001;
	constexpr uint16_t kRejectPort = 9002;
	constexpr uint16_t kDropGuestPort = 41001;
	constexpr uint16_t kRejectGuestPort = 41002;
	constexpr uint32_t kDropSynSeq = 0x10101010U;
	constexpr uint32_t kRejectSynSeq = 0x20202020U;

	NstunSession session;
	auto* un = session.mutable_user_net();
	{
		auto* drop_rule = un->add_rule4();
		drop_rule->set_direction(NstunRule::GUEST_TO_HOST);
		drop_rule->set_action(NstunRule::DROP);
		drop_rule->set_proto(NstunRule::TCP);
		drop_rule->set_dst_ip(kRemoteIp4Str);
		drop_rule->set_dport(kDropPort);
	}
	{
		auto* reject_rule = un->add_rule4();
		reject_rule->set_direction(NstunRule::GUEST_TO_HOST);
		reject_rule->set_action(NstunRule::REJECT);
		reject_rule->set_proto(NstunRule::TCP);
		reject_rule->set_dst_ip(kRemoteIp4Str);
		reject_rule->set_dport(kRejectPort);
	}
	CHECK(session.start());

	const uint32_t guest_ip = must_parse_ip4(kGuestIp4Str);
	const uint32_t remote_ip = must_parse_ip4(kRemoteIp4Str);

	/* Send DROP SYN before REJECT SYN on the FIFO tap socket: networkLoop()
	 * processes them in order, so the first reply must belong to the REJECT SYN. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_tcp_packet(guest_ip, remote_ip, kDropGuestPort, kDropPort, kDropSynSeq,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_tcp_packet(guest_ip, remote_ip, kRejectGuestPort, kRejectPort, kRejectSynSeq,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));

	std::vector<uint8_t> reply;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &reply));

	ParsedIpv4Tcp parsed;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv4_tcp(reply, &parsed, &err), "%s", err.c_str());
	CHECK(parsed.src_ip == remote_ip);
	CHECK(parsed.dst_ip == guest_ip);
	CHECK(parsed.src_port == kRejectPort);
	CHECK(parsed.dst_port == kRejectGuestPort);
	CHECK(parsed.flags ==
	      static_cast<uint8_t>(nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK));
	CHECK(parsed.seq == 0U);
	CHECK(parsed.ack == kRejectSynSeq + 1U);
	CHECK(parsed.payload.empty());

	expect_no_tap_frame(session.guest_tap_fd());
	session.stop();
}

static void test_ipv4_outbound_redirect_round_trip_through_network_loop() {
	LoopbackEchoServer echo_server;
	CHECK(echo_server.start(AF_INET));

	constexpr uint16_t kRemotePort = 8080;
	constexpr uint16_t kGuestPort = 41100;
	constexpr uint32_t kGuestIsn = 0x31415926U;

	NstunSession session;
	auto* un = session.mutable_user_net();
	{
		auto* rule = un->add_rule4();
		rule->set_direction(NstunRule::GUEST_TO_HOST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip(kRemoteIp4Str);
		rule->set_dport(kRemotePort);
		rule->set_redirect_ip("127.0.0.1");
		rule->set_redirect_port(echo_server.port());
	}
	CHECK(session.start());

	const uint32_t guest_ip = must_parse_ip4(kGuestIp4Str);
	const uint32_t remote_ip = must_parse_ip4(kRemoteIp4Str);

	/* 1. 3-way handshake: SYN -> SYN|ACK -> ACK. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, kGuestIsn,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));

	std::vector<uint8_t> syn_ack_frame;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &syn_ack_frame));
	ParsedIpv4Tcp syn_ack;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv4_tcp(syn_ack_frame, &syn_ack, &err), "%s", err.c_str());
	CHECK(syn_ack.src_ip == remote_ip);
	CHECK(syn_ack.dst_ip == guest_ip);
	CHECK(syn_ack.src_port == kRemotePort);
	CHECK(syn_ack.dst_port == kGuestPort);
	CHECK(syn_ack.flags ==
	      static_cast<uint8_t>(nstun::NSTUN_TCP_FLAG_SYN | nstun::NSTUN_TCP_FLAG_ACK));
	CHECK(syn_ack.ack == kGuestIsn + 1U);
	CHECK(syn_ack.payload.empty());

	uint32_t guest_seq = kGuestIsn + 1U;
	uint32_t host_seq = syn_ack.seq + 1U;

	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq, host_seq,
		nstun::NSTUN_TCP_FLAG_ACK)));

	/* 2. Send multi-chunk payload (including odd-length tail for checksum path). */
	const std::vector<std::string> chunks = {
	    make_pattern_payload(1200, 0x11),
	    make_pattern_payload(1500, 0x42),
	    make_pattern_payload(1301, 0x73),
	};
	std::string expected;
	for (const auto& chunk : chunks) {
		expected.append(chunk);
		CHECK(send_tap_frame(session.guest_tap_fd(),
		    build_ipv4_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq,
			host_seq, nstun::NSTUN_TCP_FLAG_PSH | nstun::NSTUN_TCP_FLAG_ACK, chunk)));
		guest_seq += static_cast<uint32_t>(chunk.size());
	}

	/* 3. Receive echoed stream back through networkLoop(). */
	std::string echoed;
	echoed.reserve(expected.size());
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kIoTimeoutMs);
	while (echoed.size() < expected.size()) {
		std::vector<uint8_t> frame;
		CHECK_MSG(recv_tap_frame(session.guest_tap_fd(), &frame, remaining_ms(deadline)),
		    "Timed out waiting for IPv4 echoed payload (%zu/%zu bytes)", echoed.size(),
		    expected.size());
		ParsedIpv4Tcp seg;
		CHECK_MSG(parse_and_verify_ipv4_tcp(frame, &seg, &err), "%s", err.c_str());
		CHECK(seg.src_ip == remote_ip);
		CHECK(seg.dst_ip == guest_ip);
		CHECK(seg.src_port == kRemotePort);
		CHECK(seg.dst_port == kGuestPort);
		CHECK((seg.flags & (nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_SYN)) == 0);
		if (seg.payload.empty()) {
			continue; /* Pure ACK for guest->host flush. */
		}
		const int32_t start_diff = static_cast<int32_t>(seg.seq - host_seq);
		CHECK_MSG(start_diff <= 0, "Unexpected out-of-order IPv4 TCP gap");
		const int32_t end_diff = static_cast<int32_t>(
		    (seg.seq + static_cast<uint32_t>(seg.payload.size())) - host_seq);
		if (end_diff > 0) {
			const size_t overlap = static_cast<size_t>(host_seq - seg.seq);
			echoed.append(seg.payload.data() + overlap, seg.payload.size() - overlap);
			host_seq += static_cast<uint32_t>(seg.payload.size() - overlap);
		}
		CHECK(echoed.size() <= expected.size());
		CHECK(send_tap_frame(session.guest_tap_fd(),
		    build_ipv4_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq,
			host_seq, nstun::NSTUN_TCP_FLAG_ACK)));
	}
	CHECK(echoed == expected);

	/* 4. Send RST and verify clean host socket & parent teardown. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq, host_seq,
		nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK)));
	CHECK(echo_server.wait_for_completed_connections(1));

	session.stop();
	echo_server.stop();
}

static void test_ipv6_policy_drop_and_reject_through_network_loop() {
	constexpr uint16_t kDropPort = 9101;
	constexpr uint16_t kRejectPort = 9102;
	constexpr uint16_t kDropGuestPort = 42001;
	constexpr uint16_t kRejectGuestPort = 42002;
	constexpr uint32_t kDropSynSeq = 0x50505050U;
	constexpr uint32_t kRejectSynSeq = 0x60606060U;

	NstunSession session;
	auto* un = session.mutable_user_net();
	{
		auto* drop_rule = un->add_rule6();
		drop_rule->set_direction(NstunRule::GUEST_TO_HOST);
		drop_rule->set_action(NstunRule::DROP);
		drop_rule->set_proto(NstunRule::TCP);
		drop_rule->set_dst_ip(kRemoteIp6Str);
		drop_rule->set_dport(kDropPort);
	}
	{
		auto* reject_rule = un->add_rule6();
		reject_rule->set_direction(NstunRule::GUEST_TO_HOST);
		reject_rule->set_action(NstunRule::REJECT);
		reject_rule->set_proto(NstunRule::TCP);
		reject_rule->set_dst_ip(kRemoteIp6Str);
		reject_rule->set_dport(kRejectPort);
	}
	CHECK(session.start());

	const Ipv6Addr guest_ip = must_parse_ip6(kGuestIp6Str);
	const Ipv6Addr remote_ip = must_parse_ip6(kRemoteIp6Str);

	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kDropGuestPort, kDropPort, kDropSynSeq,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kRejectGuestPort, kRejectPort, kRejectSynSeq,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));

	std::vector<uint8_t> reply;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &reply));

	ParsedIpv6Tcp parsed;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv6_tcp(reply, &parsed, &err), "%s", err.c_str());
	CHECK(parsed.src_ip == remote_ip);
	CHECK(parsed.dst_ip == guest_ip);
	CHECK(parsed.src_port == kRejectPort);
	CHECK(parsed.dst_port == kRejectGuestPort);
	CHECK(parsed.flags ==
	      static_cast<uint8_t>(nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK));
	CHECK(parsed.seq == 0U);
	CHECK(parsed.ack == kRejectSynSeq + 1U);
	CHECK(parsed.payload.empty());

	expect_no_tap_frame(session.guest_tap_fd());
	session.stop();
}

static void test_ipv6_outbound_redirect_round_trip_through_network_loop() {
	if (!has_ipv6_loopback()) {
		fprintf(stderr, "SKIP: %s (host kernel lacks AF_INET6 ::1 loopback support)\n",
		    __func__);
		return;
	}

	LoopbackEchoServer echo_server;
	CHECK(echo_server.start(AF_INET6));

	constexpr uint16_t kRemotePort = 8443;
	constexpr uint16_t kGuestPort = 42100;
	constexpr uint32_t kGuestIsn = 0x27182818U;

	NstunSession session;
	auto* un = session.mutable_user_net();
	{
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::GUEST_TO_HOST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_dst_ip(kRemoteIp6Str);
		rule->set_dport(kRemotePort);
		rule->set_redirect_ip("::1");
		rule->set_redirect_port(echo_server.port());
	}
	CHECK(session.start());

	const Ipv6Addr guest_ip = must_parse_ip6(kGuestIp6Str);
	const Ipv6Addr remote_ip = must_parse_ip6(kRemoteIp6Str);

	/* 1. 3-way handshake: SYN -> SYN|ACK -> ACK. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, kGuestIsn,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));

	std::vector<uint8_t> syn_ack_frame;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &syn_ack_frame));
	ParsedIpv6Tcp syn_ack;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv6_tcp(syn_ack_frame, &syn_ack, &err), "%s", err.c_str());
	CHECK(syn_ack.src_ip == remote_ip);
	CHECK(syn_ack.dst_ip == guest_ip);
	CHECK(syn_ack.src_port == kRemotePort);
	CHECK(syn_ack.dst_port == kGuestPort);
	CHECK(syn_ack.flags ==
	      static_cast<uint8_t>(nstun::NSTUN_TCP_FLAG_SYN | nstun::NSTUN_TCP_FLAG_ACK));
	CHECK(syn_ack.ack == kGuestIsn + 1U);
	CHECK(syn_ack.payload.empty());

	uint32_t guest_seq = kGuestIsn + 1U;
	uint32_t host_seq = syn_ack.seq + 1U;

	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq, host_seq,
		nstun::NSTUN_TCP_FLAG_ACK)));

	/* 2. Send multi-chunk payload (including odd-length tail for checksum path). */
	const std::vector<std::string> chunks = {
	    make_pattern_payload(1100, 0x25),
	    make_pattern_payload(1400, 0x5A),
	    make_pattern_payload(1203, 0x9E),
	};
	std::string expected;
	for (const auto& chunk : chunks) {
		expected.append(chunk);
		CHECK(send_tap_frame(session.guest_tap_fd(),
		    build_ipv6_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq,
			host_seq, nstun::NSTUN_TCP_FLAG_PSH | nstun::NSTUN_TCP_FLAG_ACK, chunk)));
		guest_seq += static_cast<uint32_t>(chunk.size());
	}

	/* 3. Receive echoed stream back through networkLoop(). */
	std::string echoed;
	echoed.reserve(expected.size());
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kIoTimeoutMs);
	while (echoed.size() < expected.size()) {
		std::vector<uint8_t> frame;
		CHECK_MSG(recv_tap_frame(session.guest_tap_fd(), &frame, remaining_ms(deadline)),
		    "Timed out waiting for IPv6 echoed payload (%zu/%zu bytes)", echoed.size(),
		    expected.size());
		ParsedIpv6Tcp seg;
		CHECK_MSG(parse_and_verify_ipv6_tcp(frame, &seg, &err), "%s", err.c_str());
		CHECK(seg.src_ip == remote_ip);
		CHECK(seg.dst_ip == guest_ip);
		CHECK(seg.src_port == kRemotePort);
		CHECK(seg.dst_port == kGuestPort);
		CHECK((seg.flags & (nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_SYN)) == 0);
		if (seg.payload.empty()) {
			continue; /* Pure ACK for guest->host flush. */
		}
		const int32_t start_diff = static_cast<int32_t>(seg.seq - host_seq);
		CHECK_MSG(start_diff <= 0, "Unexpected out-of-order IPv6 TCP gap");
		const int32_t end_diff = static_cast<int32_t>(
		    (seg.seq + static_cast<uint32_t>(seg.payload.size())) - host_seq);
		if (end_diff > 0) {
			const size_t overlap = static_cast<size_t>(host_seq - seg.seq);
			echoed.append(seg.payload.data() + overlap, seg.payload.size() - overlap);
			host_seq += static_cast<uint32_t>(seg.payload.size() - overlap);
		}
		CHECK(echoed.size() <= expected.size());
		CHECK(send_tap_frame(session.guest_tap_fd(),
		    build_ipv6_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq,
			host_seq, nstun::NSTUN_TCP_FLAG_ACK)));
	}
	CHECK(echoed == expected);

	/* 4. Send RST and verify clean teardown. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kGuestPort, kRemotePort, guest_seq, host_seq,
		nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK)));
	CHECK(echo_server.wait_for_completed_connections(1));

	session.stop();
	echo_server.stop();
}

static void test_ipv6_inbound_host_to_guest_through_network_loop() {
	if (!has_ipv6_loopback()) {
		fprintf(stderr, "SKIP: %s (host kernel lacks AF_INET6 ::1 loopback support)\n",
		    __func__);
		return;
	}

	constexpr uint16_t kGuestServicePort = 8888;
	constexpr uint32_t kGuestIsn = 0x42424242U;
	constexpr int kMaxBindAttempts = 16;

	/* nstun_init_parent() requires a non-zero dport for HOST_TO_GUEST listeners.
	 * Probe an OS-assigned ephemeral port on ::1 and retry if another process
	 * grabs it in the small window before nstun_init_parent() binds it. */
	NstunSession session;
	uint16_t listen_port = 0;
	bool started = false;
	for (int attempt = 0; attempt < kMaxBindAttempts; ++attempt) {
		if (!probe_free_ipv6_loopback_port(&listen_port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		auto* rule = un->add_rule6();
		rule->set_direction(NstunRule::HOST_TO_GUEST);
		rule->set_action(NstunRule::REDIRECT);
		rule->set_proto(NstunRule::TCP);
		rule->set_src_ip("::1");
		rule->set_dport(listen_port);
		rule->set_redirect_port(kGuestServicePort);
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started, "Failed to bind IPv6 HOST_TO_GUEST listener on ::1");

	const Ipv6Addr guest_ip = must_parse_ip6(kGuestIp6Str);
	const Ipv6Addr gw_ip = must_parse_ip6(kGatewayIp6Str);

	/* 1. Real AF_INET6 host client connects to [::1]:listen_port. */
	ScopedFd host_client;
	uint16_t host_client_port = 0;
	CHECK_MSG(connect_ipv6_loopback(listen_port, &host_client, &host_client_port),
	    "connect([::1]:%u) failed: %s", listen_port, std::strerror(errno));

	/* 2. networkLoop() accepts and emits an IPv6 SYN (with ::1 rewritten to gw6). */
	std::vector<uint8_t> syn_frame;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &syn_frame));
	ParsedIpv6Tcp syn;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv6_tcp(syn_frame, &syn, &err), "%s", err.c_str());
	CHECK(syn.src_ip == gw_ip);
	CHECK(syn.dst_ip == guest_ip);
	CHECK(syn.src_port == host_client_port);
	CHECK(syn.dst_port == kGuestServicePort);
	CHECK(syn.flags == nstun::NSTUN_TCP_FLAG_SYN);
	CHECK(syn.payload.empty());

	uint32_t host_seq = syn.seq + 1U;
	uint32_t guest_seq = kGuestIsn;

	/* 3. Guest replies SYN|ACK and waits for nstun's 3rd-handshake ACK before
	 *    the host client transmits any payload. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, gw_ip, kGuestServicePort, host_client_port, guest_seq,
		host_seq, nstun::NSTUN_TCP_FLAG_SYN | nstun::NSTUN_TCP_FLAG_ACK)));
	guest_seq += 1U;

	std::vector<uint8_t> ack_frame;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &ack_frame));
	ParsedIpv6Tcp ack;
	CHECK_MSG(parse_and_verify_ipv6_tcp(ack_frame, &ack, &err), "%s", err.c_str());
	CHECK(ack.src_ip == gw_ip);
	CHECK(ack.dst_ip == guest_ip);
	CHECK(ack.src_port == host_client_port);
	CHECK(ack.dst_port == kGuestServicePort);
	CHECK(ack.flags == nstun::NSTUN_TCP_FLAG_ACK);
	CHECK(ack.seq == host_seq);
	CHECK(ack.ack == guest_seq);
	CHECK(ack.payload.empty());

	/* 4. Bidirectional data exchange: host -> guest first, then guest -> host. */
	const std::string host_to_guest_msg = make_pattern_payload(777, 0x3C);
	CHECK(send_all_socket(host_client.get(), host_to_guest_msg));

	std::string guest_received;
	guest_received.reserve(host_to_guest_msg.size());
	auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kIoTimeoutMs);
	while (guest_received.size() < host_to_guest_msg.size()) {
		std::vector<uint8_t> frame;
		CHECK_MSG(recv_tap_frame(session.guest_tap_fd(), &frame, remaining_ms(deadline)),
		    "Timed out waiting for inbound IPv6 payload (%zu/%zu bytes)",
		    guest_received.size(), host_to_guest_msg.size());
		ParsedIpv6Tcp seg;
		CHECK_MSG(parse_and_verify_ipv6_tcp(frame, &seg, &err), "%s", err.c_str());
		CHECK(seg.src_ip == gw_ip);
		CHECK(seg.dst_ip == guest_ip);
		CHECK(seg.src_port == host_client_port);
		CHECK(seg.dst_port == kGuestServicePort);
		CHECK((seg.flags & (nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_SYN)) == 0);
		if (seg.payload.empty()) {
			continue;
		}
		const int32_t start_diff = static_cast<int32_t>(seg.seq - host_seq);
		CHECK(start_diff <= 0);
		const int32_t end_diff = static_cast<int32_t>(
		    (seg.seq + static_cast<uint32_t>(seg.payload.size())) - host_seq);
		if (end_diff > 0) {
			const size_t overlap = static_cast<size_t>(host_seq - seg.seq);
			guest_received.append(
			    seg.payload.data() + overlap, seg.payload.size() - overlap);
			host_seq += static_cast<uint32_t>(seg.payload.size() - overlap);
		}
		CHECK(guest_received.size() <= host_to_guest_msg.size());
		CHECK(send_tap_frame(session.guest_tap_fd(),
		    build_ipv6_tcp_packet(guest_ip, gw_ip, kGuestServicePort, host_client_port,
			guest_seq, host_seq, nstun::NSTUN_TCP_FLAG_ACK)));
	}
	CHECK(guest_received == host_to_guest_msg);

	const std::string reply_part1 = make_pattern_payload(400, 0x61);
	const std::string reply_part2 = make_pattern_payload(333, 0xB4);
	const std::string expected_reply = reply_part1 + reply_part2;

	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, gw_ip, kGuestServicePort, host_client_port, guest_seq,
		host_seq, nstun::NSTUN_TCP_FLAG_PSH | nstun::NSTUN_TCP_FLAG_ACK, reply_part1)));
	guest_seq += static_cast<uint32_t>(reply_part1.size());

	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, gw_ip, kGuestServicePort, host_client_port, guest_seq,
		host_seq, nstun::NSTUN_TCP_FLAG_PSH | nstun::NSTUN_TCP_FLAG_ACK, reply_part2)));
	guest_seq += static_cast<uint32_t>(reply_part2.size());

	std::string host_received;
	CHECK(recv_exact_socket(host_client.get(), expected_reply.size(), &host_received));
	CHECK(host_received == expected_reply);

	/* 5. Guest sends RST -> host client observes peer close/reset. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, gw_ip, kGuestServicePort, host_client_port, guest_seq,
		host_seq, nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK)));

	CHECK_MSG(wait_for_peer_close(host_client.get()),
	    "Expected host socket close/reset after guest RST");

	host_client.reset();
	session.stop();
}

static void test_malformed_ipv6_tcp_frames_ignored() {
	constexpr uint16_t kRejectPort = 9200;
	constexpr uint16_t kProbeGuestPort = 42099;
	constexpr uint32_t kProbeSynSeq = 0x778899AAU;

	NstunSession session;
	auto* un = session.mutable_user_net();
	{
		auto* reject_rule = un->add_rule6();
		reject_rule->set_direction(NstunRule::GUEST_TO_HOST);
		reject_rule->set_action(NstunRule::REJECT);
		reject_rule->set_proto(NstunRule::TCP);
		reject_rule->set_dst_ip(kRemoteIp6Str);
		reject_rule->set_dport(kRejectPort);
	}
	CHECK(session.start());

	const Ipv6Addr guest_ip = must_parse_ip6(kGuestIp6Str);
	const Ipv6Addr remote_ip = must_parse_ip6(kRemoteIp6Str);

	/* 1. Truncated IPv6 TCP header (10 bytes < sizeof(tcp_hdr)). */
	{
		std::vector<uint8_t> truncated(sizeof(nstun::ip6_hdr) + 10, 0);
		nstun::ip6_hdr ip6 = {};
		ip6.vtf = htonl(0x60000000U);
		ip6.payload_len = htons(10);
		ip6.next_header = IPPROTO_TCP;
		ip6.hop_limit = 64;
		std::memcpy(ip6.saddr, guest_ip.data(), nstun::IPV6_ADDR_LEN);
		std::memcpy(ip6.daddr, remote_ip.data(), nstun::IPV6_ADDR_LEN);
		std::memcpy(truncated.data(), &ip6, sizeof(ip6));
		CHECK(send_tap_frame(session.guest_tap_fd(), truncated));
	}

	/* 2. IPv6 TCP header with data offset exceeding payload length. */
	{
		std::vector<uint8_t> bad_doff = build_ipv6_tcp_packet(guest_ip, remote_ip,
		    /*src_port=*/42010, kRejectPort, /*seq=*/0x11111111U, /*ack=*/0,
		    nstun::NSTUN_TCP_FLAG_SYN);
		nstun::tcp_hdr tcp = {};
		std::memcpy(&tcp, bad_doff.data() + sizeof(nstun::ip6_hdr), sizeof(tcp));
		nstun::tcp_set_doff(&tcp, 15); /* 60 bytes > 20-byte TCP segment */
		tcp.check = 0;
		nstun::pseudo_hdr6 phdr = {};
		std::memcpy(phdr.saddr, guest_ip.data(), nstun::IPV6_ADDR_LEN);
		std::memcpy(phdr.daddr, remote_ip.data(), nstun::IPV6_ADDR_LEN);
		phdr.len = htonl(static_cast<uint32_t>(sizeof(tcp)));
		phdr.next_header = IPPROTO_TCP;
		uint32_t sum = nstun::compute_checksum_part(&phdr, sizeof(phdr), 0);
		sum = nstun::compute_checksum_part(&tcp, sizeof(tcp), sum);
		tcp.check = nstun::finalize_checksum(sum);
		std::memcpy(bad_doff.data() + sizeof(nstun::ip6_hdr), &tcp, sizeof(tcp));
		CHECK(send_tap_frame(session.guest_tap_fd(), bad_doff));
	}

	/* 3. Bad IPv6 TCP checksum (targeting REJECT port to prove checksum gate). */
	{
		std::vector<uint8_t> bad_csum = build_ipv6_tcp_packet(guest_ip, remote_ip,
		    /*src_port=*/42011, kRejectPort, /*seq=*/0x22222222U, /*ack=*/0,
		    nstun::NSTUN_TCP_FLAG_SYN);
		const size_t csum_offset = sizeof(nstun::ip6_hdr) + offsetof(nstun::tcp_hdr, check);
		bad_csum[csum_offset] ^= 0x01;
		CHECK(send_tap_frame(session.guest_tap_fd(), bad_csum));
	}

	/* 4. Non-SYN packets for unknown flow (valid checksum, targeting REJECT port). */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, /*src_port=*/42012, kRejectPort,
		/*seq=*/0x33333333U, /*ack=*/0x44444444U, nstun::NSTUN_TCP_FLAG_ACK)));
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, /*src_port=*/42013, kRejectPort,
		/*seq=*/0x55555555U, /*ack=*/0x66666666U,
		nstun::NSTUN_TCP_FLAG_PSH | nstun::NSTUN_TCP_FLAG_ACK, "orphan-payload")));

	/* 5. Valid REJECT probe sent last on FIFO tap: receiving its RST|ACK as the
	 *    very first reply proves networkLoop() ignored all malformed frames and
	 *    remained healthy. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_tcp_packet(guest_ip, remote_ip, kProbeGuestPort, kRejectPort, kProbeSynSeq,
		/*ack=*/0, nstun::NSTUN_TCP_FLAG_SYN)));

	std::vector<uint8_t> reply;
	CHECK(recv_tap_frame(session.guest_tap_fd(), &reply));
	ParsedIpv6Tcp parsed;
	std::string err;
	CHECK_MSG(parse_and_verify_ipv6_tcp(reply, &parsed, &err), "%s", err.c_str());
	CHECK(parsed.src_ip == remote_ip);
	CHECK(parsed.dst_ip == guest_ip);
	CHECK(parsed.src_port == kRejectPort);
	CHECK(parsed.dst_port == kProbeGuestPort);
	CHECK(parsed.flags ==
	      static_cast<uint8_t>(nstun::NSTUN_TCP_FLAG_RST | nstun::NSTUN_TCP_FLAG_ACK));
	CHECK(parsed.seq == 0U);
	CHECK(parsed.ack == kProbeSynSeq + 1U);
	CHECK(parsed.payload.empty());

	expect_no_tap_frame(session.guest_tap_fd());
	session.stop();
}

static void test_ipv4_inbound_host_to_guest_udp_through_network_loop() {
	constexpr uint16_t kGuestServicePort = 5353;
	constexpr int kMaxBindAttempts = 16;

	NstunSession session;
	uint16_t listen_port = 0;
	bool started = false;
	for (int attempt = 0; attempt < kMaxBindAttempts; ++attempt) {
		if (!probe_free_ipv4_udp_port(&listen_port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		{
			auto* rule = un->add_rule4();
			rule->set_direction(NstunRule::HOST_TO_GUEST);
			rule->set_action(NstunRule::REDIRECT);
			rule->set_proto(NstunRule::UDP);
			rule->set_src_ip("127.0.0.1");
			rule->set_dport(listen_port);
			rule->set_redirect_port(kGuestServicePort);
		}
		{
			/* Egress-drop policy must still allow replies on accepted
			 * HOST_TO_GUEST UDP flows while dropping unsolicited traffic. */
			auto* drop = un->add_rule4();
			drop->set_direction(NstunRule::GUEST_TO_HOST);
			drop->set_action(NstunRule::DROP);
			drop->set_proto(NstunRule::UDP);
		}
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started, "Failed to bind IPv4 HOST_TO_GUEST UDP listener on 127.0.0.1");

	const uint32_t guest_ip = must_parse_ip4(kGuestIp4Str);
	const uint32_t gw_ip = must_parse_ip4(kGatewayIp4Str);

	ScopedFd host_client(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	CHECK(host_client.valid());
	struct sockaddr_in bind_addr = {};
	bind_addr.sin_family = AF_INET;
	bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	bind_addr.sin_port = 0;
	CHECK(::bind(host_client.get(), reinterpret_cast<struct sockaddr*>(&bind_addr),
		  sizeof(bind_addr)) == 0);
	socklen_t bind_len = sizeof(bind_addr);
	CHECK(::getsockname(host_client.get(), reinterpret_cast<struct sockaddr*>(&bind_addr),
		  &bind_len) == 0);
	const uint16_t host_client_port = ntohs(bind_addr.sin_port);

	struct sockaddr_in dst_addr = {};
	dst_addr.sin_family = AF_INET;
	dst_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	dst_addr.sin_port = htons(listen_port);

	/* Also create a second local UDP socket that must never receive unsolicited
	 * guest packets while GUEST_TO_HOST DROP is active. */
	ScopedFd blocked_sink(::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	CHECK(blocked_sink.valid());
	struct sockaddr_in sink_addr = {};
	sink_addr.sin_family = AF_INET;
	sink_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sink_addr.sin_port = 0;
	CHECK(::bind(blocked_sink.get(), reinterpret_cast<struct sockaddr*>(&sink_addr),
		  sizeof(sink_addr)) == 0);
	socklen_t sink_len = sizeof(sink_addr);
	CHECK(::getsockname(blocked_sink.get(), reinterpret_cast<struct sockaddr*>(&sink_addr),
		  &sink_len) == 0);
	const uint16_t sink_port = ntohs(sink_addr.sin_port);

	for (const std::string& req : {std::string("udp4-req-1"), std::string("udp4-req-2")}) {
		CHECK(::sendto(host_client.get(), req.data(), req.size(), MSG_NOSIGNAL,
			  reinterpret_cast<struct sockaddr*>(&dst_addr),
			  sizeof(dst_addr)) == static_cast<ssize_t>(req.size()));

		std::vector<uint8_t> in_frame;
		CHECK(recv_tap_frame(session.guest_tap_fd(), &in_frame));
		ParsedIpv4Udp in_pkt;
		std::string err;
		CHECK_MSG(parse_and_verify_ipv4_udp(in_frame, &in_pkt, &err), "%s", err.c_str());
		CHECK(in_pkt.src_ip == gw_ip);
		CHECK(in_pkt.dst_ip == guest_ip);
		CHECK(in_pkt.src_port == host_client_port);
		CHECK(in_pkt.dst_port == kGuestServicePort);
		CHECK(in_pkt.payload == req);

		const std::string reply = "reply:" + req;
		CHECK(send_tap_frame(
		    session.guest_tap_fd(), build_ipv4_udp_packet(guest_ip, gw_ip,
						kGuestServicePort, host_client_port, reply)));

		CHECK_MSG(poll_single_fd(host_client.get(), POLLIN, kIoTimeoutMs) > 0,
		    "Timed out waiting for IPv4 HOST_TO_GUEST UDP reply");
		char buf[256] = {};
		struct sockaddr_in peer = {};
		socklen_t peer_len = sizeof(peer);
		ssize_t n = ::recvfrom(host_client.get(), buf, sizeof(buf), 0,
		    reinterpret_cast<struct sockaddr*>(&peer), &peer_len);
		CHECK(n == static_cast<ssize_t>(reply.size()));
		CHECK(std::string(buf, static_cast<size_t>(n)) == reply);
		CHECK(peer.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
		CHECK(ntohs(peer.sin_port) == listen_port);
	}

	/* Unsolicited guest UDP datagram to an unrelated destination port must be dropped. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv4_udp_packet(guest_ip, gw_ip, kGuestServicePort, sink_port, "unsolicited")));
	CHECK(poll_single_fd(blocked_sink.get(), POLLIN, kQuietTimeoutMs) == 0);
	CHECK(poll_single_fd(host_client.get(), POLLIN, kQuietTimeoutMs) == 0);

	session.stop();
}

static void test_ipv6_inbound_host_to_guest_udp_through_network_loop() {
	if (!has_ipv6_loopback()) {
		fprintf(stderr, "SKIP: %s (host kernel lacks AF_INET6 ::1 loopback support)\n",
		    __func__);
		return;
	}

	constexpr uint16_t kGuestServicePort = 5353;
	constexpr int kMaxBindAttempts = 16;

	NstunSession session;
	uint16_t listen_port = 0;
	bool started = false;
	for (int attempt = 0; attempt < kMaxBindAttempts; ++attempt) {
		if (!probe_free_ipv6_udp_port(&listen_port)) {
			continue;
		}
		session.clear_config();
		auto* un = session.mutable_user_net();
		{
			auto* rule = un->add_rule6();
			rule->set_direction(NstunRule::HOST_TO_GUEST);
			rule->set_action(NstunRule::REDIRECT);
			rule->set_proto(NstunRule::UDP);
			rule->set_src_ip("::1");
			rule->set_dport(listen_port);
			rule->set_redirect_port(kGuestServicePort);
		}
		{
			auto* drop = un->add_rule6();
			drop->set_direction(NstunRule::GUEST_TO_HOST);
			drop->set_action(NstunRule::DROP);
			drop->set_proto(NstunRule::UDP);
		}
		if (session.start()) {
			started = true;
			break;
		}
	}
	CHECK_MSG(started, "Failed to bind IPv6 HOST_TO_GUEST UDP listener on ::1");

	const Ipv6Addr guest_ip = must_parse_ip6(kGuestIp6Str);
	const Ipv6Addr gw_ip = must_parse_ip6(kGatewayIp6Str);

	ScopedFd host_client(::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
	CHECK(host_client.valid());
	int opt = 1;
	CHECK(::setsockopt(host_client.get(), IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) == 0);
	struct sockaddr_in6 bind_addr = {};
	bind_addr.sin6_family = AF_INET6;
	bind_addr.sin6_addr = in6addr_loopback;
	bind_addr.sin6_port = 0;
	CHECK(::bind(host_client.get(), reinterpret_cast<struct sockaddr*>(&bind_addr),
		  sizeof(bind_addr)) == 0);
	socklen_t bind_len = sizeof(bind_addr);
	CHECK(::getsockname(host_client.get(), reinterpret_cast<struct sockaddr*>(&bind_addr),
		  &bind_len) == 0);
	const uint16_t host_client_port = ntohs(bind_addr.sin6_port);

	struct sockaddr_in6 dst_addr = {};
	dst_addr.sin6_family = AF_INET6;
	dst_addr.sin6_addr = in6addr_loopback;
	dst_addr.sin6_port = htons(listen_port);

	for (const std::string& req : {std::string("udp6-req-1"), std::string("udp6-req-2")}) {
		CHECK(::sendto(host_client.get(), req.data(), req.size(), MSG_NOSIGNAL,
			  reinterpret_cast<struct sockaddr*>(&dst_addr),
			  sizeof(dst_addr)) == static_cast<ssize_t>(req.size()));

		std::vector<uint8_t> in_frame;
		CHECK(recv_tap_frame(session.guest_tap_fd(), &in_frame));
		ParsedIpv6Udp in_pkt;
		std::string err;
		CHECK_MSG(parse_and_verify_ipv6_udp(in_frame, &in_pkt, &err), "%s", err.c_str());
		CHECK(in_pkt.src_ip == gw_ip);
		CHECK(in_pkt.dst_ip == guest_ip);
		CHECK(in_pkt.src_port == host_client_port);
		CHECK(in_pkt.dst_port == kGuestServicePort);
		CHECK(in_pkt.payload == req);

		const std::string reply = "reply:" + req;
		CHECK(send_tap_frame(
		    session.guest_tap_fd(), build_ipv6_udp_packet(guest_ip, gw_ip,
						kGuestServicePort, host_client_port, reply)));

		CHECK_MSG(poll_single_fd(host_client.get(), POLLIN, kIoTimeoutMs) > 0,
		    "Timed out waiting for IPv6 HOST_TO_GUEST UDP reply");
		char buf[256] = {};
		struct sockaddr_in6 peer = {};
		socklen_t peer_len = sizeof(peer);
		ssize_t n = ::recvfrom(host_client.get(), buf, sizeof(buf), 0,
		    reinterpret_cast<struct sockaddr*>(&peer), &peer_len);
		CHECK(n == static_cast<ssize_t>(reply.size()));
		CHECK(std::string(buf, static_cast<size_t>(n)) == reply);
		CHECK(IN6_IS_ADDR_LOOPBACK(&peer.sin6_addr));
		CHECK(ntohs(peer.sin6_port) == listen_port);
	}

	/* Unsolicited guest UDP6 datagram to an unrelated port must be dropped. */
	CHECK(send_tap_frame(session.guest_tap_fd(),
	    build_ipv6_udp_packet(guest_ip, gw_ip, kGuestServicePort,
		static_cast<uint16_t>(host_client_port == 65535 ? 1 : host_client_port + 1),
		"unsolicited")));
	CHECK(poll_single_fd(host_client.get(), POLLIN, kQuietTimeoutMs) == 0);

	session.stop();
}

}  // namespace

int main() {
	logs::setLogLevel(logs::ERROR);
	test_ipv4_policy_drop_and_reject_through_network_loop();
	test_ipv4_outbound_redirect_round_trip_through_network_loop();
	test_ipv6_policy_drop_and_reject_through_network_loop();
	test_ipv6_outbound_redirect_round_trip_through_network_loop();
	test_ipv6_inbound_host_to_guest_through_network_loop();
	test_ipv4_inbound_host_to_guest_udp_through_network_loop();
	test_ipv6_inbound_host_to_guest_udp_through_network_loop();
	test_malformed_ipv6_tcp_frames_ignored();
	return 0;
}
