/*
 * Tests for net::connToText().
 *
 * getpeername()/getsockname() fill only the bytes the address family needs,
 * so for a non IPv6 socket (an unnamed AF_UNIX socketpair in standalone mode,
 * for example) the rest of struct sockaddr_in6 used to stay uninitialized and
 * was printed as a bogus IPv6 address and port in the log.
 */

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "net.h"

static int failures = 0;

#define EXPECT(cond)                                                                               \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			fprintf(stderr, "%s:%d: EXPECT(%s) failed\n", __FILE__, __LINE__, #cond);  \
			failures++;                                                                \
		}                                                                                  \
	} while (0)

static void testNonSocketFd(void) {
	int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
	EXPECT(fd >= 0);
	if (fd < 0) {
		return;
	}
	EXPECT(net::connToText(fd, /*remote=*/true, nullptr) == "[STANDALONE MODE]");
	close(fd);
}

static void testUnixSocketPair(void) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == -1) {
		perror("socketpair");
		_exit(1);
	}

	/* Neither end carries an inet address; no uninitialized bytes may leak. */
	EXPECT(net::connToText(sv[0], /*remote=*/true, nullptr) == "[unknown]");
	EXPECT(net::connToText(sv[0], /*remote=*/false, nullptr) == "[unknown]");

	/*
	 * The optional address output carries the family and zeros elsewhere
	 * instead of the uninitialized canary bytes.
	 */
	struct sockaddr_in6 addr;
	memset(&addr, 0xAA, sizeof(addr));
	EXPECT(net::connToText(sv[0], /*remote=*/true, &addr) == "[unknown]");
	EXPECT(addr.sin6_family == AF_UNIX);
	EXPECT(addr.sin6_port == 0);
	EXPECT(addr.sin6_flowinfo == 0);
	EXPECT(memcmp(&addr.sin6_addr, &in6addr_any, sizeof(in6addr_any)) == 0);
	EXPECT(addr.sin6_scope_id == 0);

	close(sv[0]);
	close(sv[1]);
}

static void testInet6Loopback(void) {
	int lfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd == -1) {
		perror("socket(AF_INET6)");
		_exit(1);
	}
	struct sockaddr_in6 la = {};
	la.sin6_family = AF_INET6;
	la.sin6_addr = in6addr_loopback;
	if (bind(lfd, (struct sockaddr*)&la, sizeof(la)) == -1 || listen(lfd, 4) == -1) {
		perror("bind/listen(::1)");
		_exit(1);
	}
	socklen_t len = sizeof(la);
	if (getsockname(lfd, (struct sockaddr*)&la, &len) == -1) {
		perror("getsockname");
		_exit(1);
	}

	int cfd = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (cfd == -1 || connect(cfd, (struct sockaddr*)&la, sizeof(la)) == -1) {
		perror("connect(::1)");
		_exit(1);
	}
	int afd = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
	if (afd == -1) {
		perror("accept4");
		_exit(1);
	}

	const std::string remote = net::connToText(cfd, /*remote=*/true, nullptr);
	const std::string local = net::connToText(cfd, /*remote=*/false, nullptr);
	EXPECT(remote.rfind("[::1]:", 0) == 0);
	EXPECT(local.rfind("[::1]:", 0) == 0);

	/* The remote port is the listener port. */
	const std::string expected = std::string("[::1]:") + std::to_string(ntohs(la.sin6_port));
	EXPECT(remote == expected);

	/* The address output carries the real peer. */
	struct sockaddr_in6 peer;
	memset(&peer, 0, sizeof(peer));
	EXPECT(net::connToText(cfd, /*remote=*/true, &peer) == expected);
	EXPECT(peer.sin6_family == AF_INET6);
	EXPECT(memcmp(&peer.sin6_addr, &in6addr_loopback, sizeof(in6addr_loopback)) == 0);
	EXPECT(ntohs(peer.sin6_port) == ntohs(la.sin6_port));

	close(afd);
	close(cfd);
	close(lfd);
}

int main() {
	testNonSocketFd();
	testUnixSocketPair();
	testInet6Loopback();

	if (failures != 0) {
		fprintf(stderr, "%d check(s) failed\n", failures);
		return 1;
	}
	printf("PASS: connToText output is deterministic\n");
	return 0;
}
