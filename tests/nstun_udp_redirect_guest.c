/* Guest UDP server used by nstun_udp_redirect_conflict_test.sh: binds the
 * given port, prints LISTENING, then prints one line per datagram received.
 * Must be built statically: it runs inside the jail without a chroot, so
 * there is no dynamic loader available. */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char** argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s <port> <name>\n", argv[0]);
		return 1;
	}
	int port = atoi(argv[1]);
	const char* name = argv[2];

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd == -1) {
		perror("socket");
		return 1;
	}
	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons(port);
	if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) == -1) {
		perror("bind");
		return 1;
	}
	printf("GUEST %s LISTENING port=%d\n", name, port);
	fflush(stdout);
	for (;;) {
		char buf[2048];
		struct sockaddr_in src = {};
		socklen_t src_len = sizeof(src);
		ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0,
				     (struct sockaddr*)&src, &src_len);
		if (n == -1) {
			perror("recvfrom");
			return 1;
		}
		buf[n] = '\0';
		printf("GUEST %s GOT [%s] from %s:%d\n", name, buf,
		       inet_ntoa(src.sin_addr), ntohs(src.sin_port));
		fflush(stdout);
	}
	return 0;
}
