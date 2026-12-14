#include "encap.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

#include "byte_reader.h"
#include "logs.h"
#include "net_defs.h"

namespace nstun {

int send_socks5_greeting(int fd) {
	socks5_greeting greeting = {
	    .ver = SOCKS5_VERSION,
	    .num_auth = 1,
	    .auth = {SOCKS5_AUTH_NONE},
	};
	if (send(fd, &greeting, sizeof(greeting), MSG_NOSIGNAL) != (ssize_t)sizeof(greeting)) {
		return -1;
	}
	return 0;
}

bool parse_socks5_auth_reply(std::span<const uint8_t> data) {
	ByteReader reader(data);
	socks5_auth_reply reply = {};
	if (!reader.read_struct(&reply)) return false;
	return reply.ver == SOCKS5_VERSION && reply.method == SOCKS5_AUTH_NONE;
}

int send_socks5_connect(int fd, const uint8_t* addr, uint16_t port_nbo, bool is_ipv6) {
	if (is_ipv6) {
		socks5_req6 req = {
		    .ver = SOCKS5_VERSION,
		    .cmd = SOCKS5_CMD_CONNECT,
		    .rsv = 0x00,
		    .atyp = SOCKS5_ATYP_IPV6,
		    .dst_ip6 = {},
		    .dst_port = port_nbo, /* Already in network byte order */
		};
		memcpy(req.dst_ip6, addr, sizeof(req.dst_ip6));
		if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
			return -1;
		}
		return 0;
	} else {
		socks5_req req = {
		    .ver = SOCKS5_VERSION,
		    .cmd = SOCKS5_CMD_CONNECT,
		    .rsv = 0x00,
		    .atyp = SOCKS5_ATYP_IPV4,
		    .dst_ip4 = 0,
		    .dst_port = port_nbo,
		};
		memcpy(&req.dst_ip4, addr, 4);
		if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
			return -1;
		}
		return 0;
	}
}

int send_socks5_udp_associate(int fd) {
	socks5_req req = {
	    .ver = SOCKS5_VERSION,
	    .cmd = SOCKS5_CMD_UDP_ASSOCIATE,
	    .rsv = 0x00,
	    .atyp = SOCKS5_ATYP_IPV4,
	    .dst_ip4 = 0,
	    .dst_port = 0,
	};
	if (send(fd, &req, sizeof(req), MSG_NOSIGNAL) != (ssize_t)sizeof(req)) {
		return -1;
	}
	return 0;
}

bool parse_socks5_connect_reply(std::span<const uint8_t> data, Socks5Reply* out) {
	if (out == nullptr) return false;

	ByteReader reader(data);
	uint8_t ver = 0, rep = 0, rsv = 0, atyp = 0;
	if (!reader.read_u8(&ver) || !reader.read_u8(&rep) || !reader.read_u8(&rsv) ||
	    !reader.read_u8(&atyp)) {
		return false;
	}

	if (ver != SOCKS5_VERSION) return false;
	if (rep != SOCKS5_REP_SUCCESS) return false;
	if (rsv != 0x00) return false;

	Socks5Reply parsed = {};
	parsed.atyp = atyp;

	if (parsed.atyp == SOCKS5_ATYP_IPV4) {
		/* Remaining: 4-byte IPv4 + 2-byte port */
		if (!reader.read_struct(&parsed.bind_ip4) ||
		    !reader.read_struct(&parsed.bind_port)) {
			return false;
		}
	} else if (parsed.atyp == SOCKS5_ATYP_IPV6) {
		/* Remaining: 16-byte IPv6 + 2-byte port */
		if (!reader.skip(IPV6_ADDR_LEN) || !reader.read_struct(&parsed.bind_port)) {
			return false;
		}
	} else if (parsed.atyp == SOCKS5_ATYP_DOMAIN) {
		/* Remaining: 1-byte domain_len + domain + 2-byte port */
		uint8_t domain_len = 0;
		if (!reader.read_u8(&domain_len) || !reader.skip(domain_len) ||
		    !reader.read_struct(&parsed.bind_port)) {
			return false;
		}
	} else {
		return false;
	}

	*out = parsed;
	return true;
}

int send_http_connect(int fd, const uint8_t* addr, uint16_t port_nbo, bool is_ipv6) {
	if (addr == nullptr) return -1;
	std::string addr_str =
	    is_ipv6 ? ip6_to_string(addr) : ip4_to_string(ip4_from_bytes(addr));
	uint16_t port = ntohs(port_nbo);

	/* Max: "CONNECT [" + 39-char IPv6 + "]:65535 HTTP/1.1\r\nHost: [" + 39 + "]:65535\r\n\r\n"
	 */
	char buf[256];
	int n;
	if (is_ipv6) {
		n = snprintf(buf, sizeof(buf), "CONNECT [%s]:%u HTTP/1.1\r\nHost: [%s]:%u\r\n\r\n",
		    addr_str.c_str(), port, addr_str.c_str(), port);
	} else {
		n = snprintf(buf, sizeof(buf), "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n\r\n",
		    addr_str.c_str(), port, addr_str.c_str(), port);
	}

	if (n <= 0 || n >= (int)sizeof(buf)) return -1;
	if (send(fd, buf, n, MSG_NOSIGNAL) != (ssize_t)n) return -1;
	return 0;
}

size_t find_end_of_headers(const std::vector<uint8_t>& buf) {
	for (size_t i = 0; i + 3 < buf.size(); ++i) {
		if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
		    buf[i + 3] == '\n') {
			return i + 4;
		}
	}
	return 0;
}

bool parse_http_connect_reply(const std::vector<uint8_t>& buf) {
	/* Minimum valid response: "HTTP/1.x 2xx" = 12 chars.
	 * Validate HTTP/1.0 or HTTP/1.1 version, single space, 3-digit 2xx status
	 * code, and a valid delimiter if trailing bytes follow. */
	static constexpr std::string_view HTTP_VERSION_PREFIX = "HTTP/1.";
	ByteReader reader(buf);

	std::span<const uint8_t> prefix;
	if (!reader.read_bytes(HTTP_VERSION_PREFIX.size(), &prefix)) return false;
	if (memcmp(prefix.data(), HTTP_VERSION_PREFIX.data(), HTTP_VERSION_PREFIX.size()) != 0)
		return false;

	uint8_t minor = 0, space = 0, d0 = 0, d1 = 0, d2 = 0;
	if (!reader.read_u8(&minor) || !reader.read_u8(&space) || !reader.read_u8(&d0) ||
	    !reader.read_u8(&d1) || !reader.read_u8(&d2)) {
		return false;
	}
	if (minor != '0' && minor != '1') return false;
	if (space != ' ') return false;
	/* Accept any 3-digit 2xx status code */
	if (d0 != '2') return false;
	if (d1 < '0' || d1 > '9') return false;
	if (d2 < '0' || d2 > '9') return false;

	uint8_t delim = 0;
	if (reader.peek_u8(&delim)) {
		if (delim != ' ' && delim != '\r' && delim != '\n') return false;
	}
	return true;
}

} /* namespace nstun */
