/* Verify that LISTEN requests cannot share the supervisor's session keyring. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/keyctl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SESSION_CANARY_DESCRIPTION "nsjail-session-canary"

static int add_session_canary(void) {
	static const char canary[] = "NSJAIL_SESSION_KEYRING_CANARY";
	if (syscall(SYS_add_key, "user", SESSION_CANARY_DESCRIPTION, canary,
	    sizeof(canary) - 1, KEY_SPEC_SESSION_KEYRING) == -1) {
		return -1;
	}
	return 0;
}

static int start_server_with_session_canary(char** argv) {
	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0) == -1) {
		if (errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM || errno == EACCES) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("KEYCTL_JOIN_SESSION_KEYRING");
		return 1;
	}
	if (add_session_canary() == -1) {
		if (errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM || errno == EACCES) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("add_key");
		return 1;
	}

	execvp(argv[2], &argv[2]);
	perror("execvp nsjail");
	return 1;
}

static int seed_session_keyring(void) {
	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0) == -1) {
		fprintf(stderr, "KEYCTL_JOIN_SESSION_KEYRING failed: %s\n", strerror(errno));
		return 1;
	}
	if (add_session_canary() == -1) {
		fprintf(stderr, "add_key failed: %s\n", strerror(errno));
		return 1;
	}

	errno = 0;
	if (syscall(SYS_keyctl, KEYCTL_SESSION_TO_PARENT, 0, 0, 0, 0) == 0) {
		puts("PASS: seed request transferred its canary keyring to the listener");
		return 0;
	}
	if (errno == EPERM || errno == ENOSYS || errno == EACCES) {
		puts("SKIP: kernel denied KEYCTL_SESSION_TO_PARENT in this test setup");
		return 0;
	}
	fprintf(stderr, "KEYCTL_SESSION_TO_PARENT failed unexpectedly: %s\n", strerror(errno));
	return 1;
}

static int probe_listener_session_keyring(void) {
	errno = 0;
	long key_id = syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING,
	    (unsigned long)"user", (unsigned long)SESSION_CANARY_DESCRIPTION, 0);
	if (key_id >= 0) {
		puts("VULNERABLE: canary from the listener's session keyring is visible");
		return 1;
	}
	if (errno != ENOKEY) {
		fprintf(stderr, "KEYCTL_SEARCH failed unexpectedly: %s\n", strerror(errno));
		return 1;
	}
	puts("PASS: canary from the listener's session keyring is not visible");
	return 0;
}

int main(int argc, char** argv) {
	if (argc >= 3 && strcmp(argv[1], "--server") == 0) {
		return start_server_with_session_canary(argv);
	}

	char request[16] = {};
	if (!fgets(request, sizeof(request), stdin)) {
		fprintf(stderr, "expected seed or probe request\n");
		return 1;
	}
	if (strncmp(request, "probe", 5) == 0) {
		return probe_listener_session_keyring();
	}
	if (strncmp(request, "seed", 4) == 0) {
		return seed_session_keyring();
	}
	fprintf(stderr, "unknown request\n");
	return 1;
}
