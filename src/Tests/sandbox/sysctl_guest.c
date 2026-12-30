/*
 * Copyright (c) 2026 The PureDarwin Project
 * Run under PureDarwin to test both user interfaces to the sysctl MAC hook.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int
check(const char *key, int id, bool allowed)
{
	int mib[] = { CTL_KERN, id };
	char data[1024];

	for (int numeric = 0; numeric < 2; numeric++) {
		for (int size_only = 0; size_only < 2; size_only++) {
			void *out = size_only ? NULL : data;
			size_t length = size_only ? 0 : sizeof(data);
			errno = 0;
			int rc = numeric ? sysctl(mib, 2, out, &length, NULL, 0) :
			    sysctlbyname(key, out, &length, NULL, 0);
			if (allowed ? (rc != 0 || length == 0) : (rc != -1 || errno != EPERM)) {
				fprintf(stderr, "%s %s %s expected %s, got %d (errno %d)\n", key,
				    numeric ? "numeric" : "named", size_only ? "size" : "value",
				    allowed ? "success" : "EPERM", rc, errno);
				return 1;
			}
		}
	}
	return 0;
}

static int
trial(const char *launcher, const char *program, const char *profile, const char *expect)
{
	pid_t child = fork();
	int status;

	if (child == 0) {
		execl(launcher, "sandbox-exec", "-p", profile, "--", program, "child", expect, (char *)NULL);
		perror("sandbox-exec");
		_exit(1);
	}
	if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "sysctl trial failed for %s\n", profile);
		return 1;
	}
	return 0;
}

#define BASE "(version 1)(allow default)"
#define EXACT "(deny sysctl-read (sysctl-name \"kern.ostype\") (with no-report))"
#define PREFIX "(deny sysctl-read (sysctl-name-prefix \"kern.os\"))"
#define GROUP "(allow sysctl-read (require-any (sysctl-name-prefix \"kern.os\") (sysctl-name \"kern.version\")))"

int
main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child") && strlen(argv[2]) == 3) {
		return check("kern.ostype", KERN_OSTYPE, argv[2][0] == 'y') ||
		    check("kern.osrelease", KERN_OSRELEASE, argv[2][1] == 'y') ||
		    check("kern.version", KERN_VERSION, argv[2][2] == 'y');
	}
	if (argc != 2 || argv[0][0] != '/') {
		fprintf(stderr, "usage: /path/to/sysctl-guest /path/to/sandbox-exec\n");
		return 2;
	}
	if (trial(argv[1], argv[0], BASE, "yyy") ||
	    trial(argv[1], argv[0], BASE EXACT, "nyy") ||
	    trial(argv[1], argv[0], BASE PREFIX, "nny") ||
	    trial(argv[1], argv[0], BASE "(deny sysctl-read)" GROUP EXACT, "nyy") ||
	    trial(argv[1], argv[0], BASE "(deny process-info-pidinfo)" PREFIX, "nny")) {
		return 1;
	}
	puts("SYSCTL guest checks passed");
	return 0;
}
