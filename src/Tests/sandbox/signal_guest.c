/*
 * Copyright (c) 2026 The PureDarwin Project
 * Run in the ARM64 guest as /signal-guest /path/to/sandbox-exec.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int
check(pid_t pid, bool allowed)
{
	/* Signal zero checks permission without delivering a signal. */
	errno = 0;
	int rc = kill(pid, 0);
	if (allowed ? rc == 0 : rc == -1 && errno == EPERM) {
		return 0;
	}
	fprintf(stderr, "signal to %s expected %s, got %d errno %d\n",
	    pid == getpid() ? "self" : "parent", allowed ? "success" : "EPERM", rc, errno);
	return 1;
}

static int
reap(pid_t pid)
{
	int status;

	return pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int
trial(const char *launcher, const char *program, const char *profile, const char *expect)
{
	pid_t child = fork();

	if (child == 0) {
		execl(launcher, "sandbox-exec", "-p", profile, "--", program, "child", expect, (char *)NULL);
		perror("sandbox-exec");
		_exit(1);
	}
	if (reap(child)) {
		fprintf(stderr, "signal trial failed for %s\n", profile);
		return 1;
	}
	return 0;
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny signal (target others))"

int
main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "child") == 0 && strlen(argv[2]) == 3) {
		/* The launching parent is outside. A fork inherits this profile. */
		if (check(getpid(), argv[2][0] == 'y') || check(getppid(), argv[2][1] == 'y')) {
			return 1;
		}
		pid_t child = fork();
		if (child == 0) {
			_exit(check(getppid(), argv[2][2] == 'y'));
		}
		return reap(child);
	}
	if (argc != 2 || argv[0][0] != '/') {
		fprintf(stderr, "usage: /path/to/signal-guest /path/to/sandbox-exec\n");
		return 2;
	}
	/* Expected access for self, the outside parent and an inherited profile, respectively. */
	if (trial(argv[1], argv[0], BASE, "yyy") ||
	    trial(argv[1], argv[0], BASE DENY, "ynn") ||
	    trial(argv[1], argv[0], BASE "(deny signal (target self))" DENY, "nnn") ||
	    trial(argv[1], argv[0], BASE "(deny signal)(allow signal (target self))" DENY, "ynn")) {
		return 1;
	}
	puts("SIGNAL guest checks passed");
	return 0;
}
