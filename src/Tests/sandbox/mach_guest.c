/*
 * Copyright (c) 2026 The PureDarwin Project
 * Query the guest's own sandbox for decisions on fictional Mach names.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int __mac_syscall(const char *, int, void *);

#define BASE "(version 1)(allow default)"
#define PREFIX "(global-name-prefix \"org.pd.test.\")"
#define BLOCK "(deny mach-lookup " PREFIX ")"
#define EXACT "(global-name \"org.pd.test.one\")"

enum { GLOBAL = 2, LOCAL = 3, XPC = 12 };

static const struct {
	const char *op;
	int type;
	const char *service;
} queries[] = {
	{ "mach-lookup", GLOBAL, "org.pd.test." },
	{ "mach-lookup", GLOBAL, "org.pd.test.one" },
	{ "mach-lookup", GLOBAL, "org.pd.test.two" },
	{ "mach-lookup", GLOBAL, "org.pd.test" },
	{ "mach-lookup", GLOBAL, "org.pd.testXone" },
	{ "mach-lookup", GLOBAL, "org.pd.Test.one" },
	{ "mach-lookup", GLOBAL, "org.pd.other" },
	{ "mach-lookup", LOCAL, "org.pd.test.one" },
	{ "mach-lookup", XPC, "org.pd.test.one" },
	{ "mach-register", GLOBAL, "org.pd.test.one" },
	{ "mach-register", LOCAL, "org.pd.test.one" },
};

static int
check(const char *expected)
{
	if (strlen(expected) != sizeof(queries) / sizeof(queries[0])) {
		return 2;
	}
	for (size_t i = 0; i < strlen(expected); i++) {
		int64_t answer = -1;
		uint64_t args[] = { (uintptr_t)&answer, (uint64_t)getpid(), (uintptr_t)queries[i].op,
		    (uint64_t)queries[i].type, (uintptr_t)queries[i].service, 0 };
		if (__mac_syscall("Sandbox", 2, args) != 0) {
			perror("sandbox_check");
			return 1;
		}
		if (answer != (expected[i] == 'n')) {
			fprintf(stderr, "%s type %d %s expected %c, got %lld\n", queries[i].op,
			    queries[i].type, queries[i].service, expected[i], (long long)answer);
			return 1;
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
		fprintf(stderr, "Mach trial failed for %s\n", profile);
		return 1;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child")) {
		return check(argv[2]);
	}
	if (argc != 2 || argv[0][0] != '/') {
		fprintf(stderr, "usage: /path/to/mach-guest /path/to/sandbox-exec\n");
		return 2;
	}
	if (trial(argv[1], argv[0], BASE, "yyyyyyyyyyy") ||
	    trial(argv[1], argv[0], BASE BLOCK, "nnnyyyyyyyy") ||
	    trial(argv[1], argv[0], BASE BLOCK "(allow mach-lookup " EXACT ")", "nynyyyyyyyy") ||
	    trial(argv[1], argv[0], BASE "(deny mach-lookup)(allow mach-lookup " PREFIX ")", "yyynnnnnnyy") ||
	    trial(argv[1], argv[0], BASE "(deny mach-register " PREFIX ")", "yyyyyyyyyny") ||
	    trial(argv[1], argv[0], BASE "(deny mach-lookup (require-any " PREFIX " (global-name \"org.pd.other\")))"
	    "(deny mach-lookup (xpc-service-name-prefix \"\"))", "nnnyyynynyy")) {
		return 1;
	}
	puts("MACH guest checks passed");
	return 0;
}
