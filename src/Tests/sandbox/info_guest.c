/*
 * Copyright (c) 2026 The PureDarwin Project
 * Check the process-info boundary using only this test's own processes.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <libproc.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BASE "(version 1)(allow default)"
#define DENY "(deny process-info* (require-not (target same-sandbox)))"
#define PID "(deny process-info-pidinfo (with no-report))"
#define SAME "(allow process-info-pidinfo (target same-sandbox))"

static int
result(const char *name, int rc, bool ok, bool allow)
{
	if (allow ? ok : (!ok && rc <= 0 && errno == EPERM)) {
		return 0;
	}
	fprintf(stderr, "%s expected %s, got %d errno %d\n", name, allow ? "success" : "EPERM", rc, errno);
	return 1;
}

static int
query(pid_t pid, bool allow, bool pidinfo)
{
	struct proc_bsdshortinfo info;
	struct pipe_fdinfo pipe_info;
	struct rusage_info_v0 usage;
	uint32_t status;
	errno = 0;
	int n = proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info));
	if (result("pidinfo", n, n == sizeof(info) && info.pbsi_pid == (uint32_t)pid, pidinfo)) {
		return 1;
	}
	errno = 0;
	n = proc_pidfdinfo(pid, STDIN_FILENO, PROC_PIDFDPIPEINFO, &pipe_info, sizeof(pipe_info));
	if (result("pidfdinfo", n, n == sizeof(pipe_info), allow)) {
		return 1;
	}
	errno = 0;
	n = proc_pid_rusage(pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage);
	if (result("rusage", n, n == 0, allow)) {
		return 1;
	}
	errno = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	n = syscall(SYS_csops, pid, 0 /* CS_OPS_STATUS */, &status, sizeof(status));
#pragma clang diagnostic pop
	return result("code signature", n, n == 0, allow);
}

static int
reap(pid_t child)
{
	int status;
	return child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0;
}

static int
check(const char *expected)
{
	bool unrestricted = expected[0] == 'y';
	bool pidinfo = expected[1] == 'y';
	bool local = expected[0] != 'd';
	/* Request only a size. No list of PIDs is copied to the test. */
	errno = 0;
	int n = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
	if (result("listpids", n, n > 0, unrestricted)) {
		return 1;
	}
	/* SETCONTROL only accepts the calling process. Name this test thread. */
	const char name[] = "info-guest";
	errno = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	n = syscall(SYS_proc_info, 5 /* PROC_INFO_CALL_SETCONTROL */, getpid(),
	    PROC_SELFSET_THREADNAME, (uint64_t)0, name, (int)strlen(name));
#pragma clang diagnostic pop
	if (result("setcontrol", n, n == 0, local) || query(getpid(), local, pidinfo) ||
	    query(getppid(), unrestricted, unrestricted && pidinfo)) {
		return 1;
	}
	pid_t child = fork();
	if (child == 0) {
		_exit(query(getppid(), local, pidinfo));
	}
	return reap(child);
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
		fprintf(stderr, "process information trial failed for %s\n", profile);
		return 1;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "child")) {
		return !strcmp(argv[2], "control") ? 0 : strlen(argv[2]) != 2 || check(argv[2]);
	}
	if (argc != 2 || argv[0][0] != '/') {
		fprintf(stderr, "usage: /path/to/info-guest /path/to/sandbox-exec\n");
		return 2;
	}
	/* Every target has the same private pipe on descriptor 0. */
	int fds[2];
	if (pipe(fds) || dup2(fds[0], STDIN_FILENO) < 0) {
		return 1;
	}
	if (fds[0] != STDIN_FILENO) {
		close(fds[0]);
	}
	close(fds[1]);
	if (trial(argv[1], argv[0], BASE, "yy") ||
	    trial(argv[1], argv[0], BASE PID, "yn") ||
	    trial(argv[1], argv[0], BASE DENY, "ny") ||
	    trial(argv[1], argv[0], BASE PID SAME DENY, "ny") ||
	    trial(argv[1], argv[0], BASE PID DENY, "nn") ||
	    trial(argv[1], argv[0], "(version 1)(deny default)(allow file-read* process-exec*)" SAME DENY, "dy")) {
		return 1;
	}
	puts("INFO guest checks passed");
	return 0;
}
