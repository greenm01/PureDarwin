/*
 * Copyright (c) 2026 The PureDarwin Project
 * Check task port denials against a disposable child in the same profile.
 * No port is used. Successful control requests release their rights immediately.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int
reap(pid_t child)
{
	int status;
	return child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int
check(const char *expected)
{
	int fds[2];
	if (strlen(expected) != 4 || pipe(fds)) {
		return 2;
	}
	pid_t child = fork();
	if (child == 0) {
		char byte;
		close(fds[1]);
		_exit(read(fds[0], &byte, 1) == 0 ? 0 : 1);
	}
	if (child < 0) {
		return 1;
	}
	close(fds[0]);

	int failed = 0;
	for (int i = 0; i < 4; i++) {
		mach_port_t port = MACH_PORT_NULL;
		kern_return_t rc;
		errno = 0;
		switch (i) {
		case 0: rc = task_for_pid(mach_task_self(), child, &port); break;
		case 1: rc = task_name_for_pid(mach_task_self(), child, &port); break;
		/* The minimal guest has the BSD calls but lacks the inspect wrapper. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
		case 2: rc = syscall(SYS_task_inspect_for_pid, mach_task_self(), child, &port); break;
		default: rc = syscall(SYS_task_read_for_pid, mach_task_self(), child, &port); break;
#pragma clang diagnostic pop
		}
		int saved = errno;
		int denied = i < 2 ? rc == KERN_FAILURE : (rc == -1 && saved == EPERM);
		if (expected[i] == 'y' ? (rc != KERN_SUCCESS || !MACH_PORT_VALID(port)) :
		    (!denied || port != MACH_PORT_NULL)) {
			fprintf(stderr, "port check %d expected %c, got status %d errno %d valid %d\n",
			    i, expected[i], rc, saved, MACH_PORT_VALID(port));
			failed = 1;
		}
		if (MACH_PORT_VALID(port) && mach_port_deallocate(mach_task_self(), port) != KERN_SUCCESS) {
			failed = 1;
		}
	}
	close(fds[1]);
	return reap(child) || failed;
}

static int
trial(const char *launcher, const char *program, const char *profile, const char *expected)
{
	pid_t child = fork();

	if (child == 0) {
		execl(launcher, "sandbox-exec", "-p", profile, "--", program, "child", expected, (char *)NULL);
		perror("sandbox-exec");
		_exit(1);
	}
	if (reap(child)) {
		fprintf(stderr, "port trial failed for %s\n", profile);
		return 1;
	}
	return 0;
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny mach-priv-task-port mach-task-name mach-task-inspect mach-task-read)"

int
main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child")) {
		return check(argv[2]);
	}
	if (argc != 2 || argv[0][0] != '/') {
		fprintf(stderr, "usage: /path/to/ports-guest /path/to/sandbox-exec\n");
		return 2;
	}
	if (trial(argv[1], argv[0], BASE, "yyyy") ||
	    trial(argv[1], argv[0], BASE DENY, "nnnn") ||
	    trial(argv[1], argv[0], BASE "(deny mach-priv-task-port)", "nyyy") ||
	    trial(argv[1], argv[0], BASE "(deny mach-task-name)", "ynyy") ||
	    trial(argv[1], argv[0], BASE "(deny mach-task-inspect)", "yyny") ||
	    trial(argv[1], argv[0], BASE "(deny mach-task-read)", "yyyn")) {
		return 1;
	}
	puts("PORTS guest checks passed");
	return 0;
}
