/* Verify worker session-keyring isolation in all execution modes. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <linux/filter.h>
#include <linux/keyctl.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SESSION_CANARY_DESCRIPTION "nsjail-session-canary"

static int keyring_operation_unavailable(int error) {
	return error == ENOSYS || error == EOPNOTSUPP || error == EPERM || error == EACCES;
}

static int add_session_canary(void) {
	static const char canary[] = "NSJAIL_SESSION_KEYRING_CANARY";
	if (syscall(SYS_add_key, "user", SESSION_CANARY_DESCRIPTION, canary,
			sizeof(canary) - 1, KEY_SPEC_SESSION_KEYRING) == -1) {
		return -1;
	}
	return 0;
}

static int install_join_enosys_filter(void) {
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_keyctl, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, KEYCTL_JOIN_SESSION_KEYRING, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = {
		.len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == -1 ||
		prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) == -1) {
		return -1;
	}
	return 0;
}

static int start_server_with_session_canary(char **argv) {
	int target_arg = 2;
	int mask_join = 0;
	if (argv[2] && strcmp(argv[2], "--seccomp-enosys") == 0) {
		target_arg = 3;
		mask_join = 1;
	}
	if (!argv[target_arg]) {
		fputs("missing nsjail command\n", stderr);
		return 1;
	}

	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0) == -1) {
		if (keyring_operation_unavailable(errno)) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("KEYCTL_JOIN_SESSION_KEYRING");
		return 1;
	}
	if (add_session_canary() == -1) {
		if (keyring_operation_unavailable(errno)) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("add_key");
		return 1;
	}
	if (mask_join && install_join_enosys_filter() == -1) {
		if (keyring_operation_unavailable(errno)) {
			puts("SKIP: selective seccomp filter is unavailable");
			return 77;
		}
		perror("install selective seccomp filter");
		return 1;
	}

	execvp(argv[target_arg], &argv[target_arg]);
	perror("execvp nsjail");
	return 1;
}

static int seed_session_canary(void) {
	if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0) == -1) {
		if (keyring_operation_unavailable(errno)) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("KEYCTL_JOIN_SESSION_KEYRING");
		return 1;
	}
	if (add_session_canary() == -1) {
		if (keyring_operation_unavailable(errno)) {
			puts("SKIP: session keyrings are unavailable");
			return 77;
		}
		perror("add_key");
		return 1;
	}

	if (syscall(SYS_keyctl, KEYCTL_SESSION_TO_PARENT, 0, 0, 0, 0) == 0) {
		puts("PASS: seed request transferred its canary keyring to the supervisor");
		return 0;
	}
	if (keyring_operation_unavailable(errno)) {
		puts("SKIP: kernel denied KEYCTL_SESSION_TO_PARENT in this test setup");
		return 77;
	}
	perror("KEYCTL_SESSION_TO_PARENT");
	return 1;
}

static int probe_session_keyring(void) {
	long key_id = syscall(SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_SESSION_KEYRING,
		(unsigned long)"user", (unsigned long)SESSION_CANARY_DESCRIPTION, 0);
	if (key_id >= 0) {
		puts("VULNERABLE: inherited session-keyring canary is visible");
		return 1;
	}
	if (errno != ENOKEY) {
		perror("KEYCTL_SEARCH");
		return 2;
	}
	puts("PASS: inherited session-keyring canary is not visible");
	return 0;
}

static int read_request(char *request, size_t request_size) {
	size_t used = 0;
	while (used + 1 < request_size) {
		ssize_t n = read(STDIN_FILENO, &request[used], 1);
		if (n != 1) {
			return -1;
		}
		if (request[used++] == '\n') {
			break;
		}
	}
	request[used] = '\0';
	return used == 0 ? -1 : 0;
}

int main(int argc, char **argv) {
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc >= 3 && strcmp(argv[1], "--server") == 0) {
		return start_server_with_session_canary(argv);
	}
	if (argc == 2 && strcmp(argv[1], "--probe") == 0) {
		return probe_session_keyring();
	}

	char request[16] = {};
	if (read_request(request, sizeof(request)) == -1) {
		fputs("expected seed or probe request\n", stderr);
		return 1;
	}
	if (strncmp(request, "probe", 5) == 0) {
		return probe_session_keyring();
	}
	if (strncmp(request, "seed", 4) == 0) {
		return seed_session_canary();
	}
	fputs("unknown request\n", stderr);
	return 1;
}
