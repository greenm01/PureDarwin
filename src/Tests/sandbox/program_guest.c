/*
 * Copyright (c) 2026 The PureDarwin Project
 * Exercise a program grant and its retirement in a disposable guest.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sandbox_profile.h"

extern int __mac_syscall(const char *policy, int call, void *arg);
/* The only executable grant comes from the descriptor passed at installation. */
static const char profile[] =
    "(version 1)(deny default)"
    "(allow file-read* file-map-executable (subpath \"/usr/lib\"))"
    "(allow file-read* process-exec* file-map-executable (program-file))";

static const char *program;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "program check failed: %s (errno %d)\n", #x, errno); return 1; } } while (0)

static int
reap(pid_t child, int expected)
{
	int status;
	CHECK(child > 0 && waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == expected);
	return 0;
}

static int
execute(const char *file, int allowed)
{
	pid_t child = fork();
	if (child == 0) {
		execl(file, file, "child", "control", (char *)NULL);
		_exit(!allowed && errno == EPERM ? 42 : 1);
	}
	return reap(child, allowed ? 0 : 42);
}

static int
retire(void)
{
	uint32_t ack = 0;
	CHECK(__mac_syscall(SB_POLICY_NAME, SB_CALL_RETIRE_PROGRAM, &ack) == 0);
	CHECK(ack == SB_PROGRAM_ACK);
	CHECK(execute(program, 0) == 0);
	return 0;
}

static int
live(int ready, int resume, const char *moved, const char *upper, const char *decomposed)
{
	int fd = open(program, O_RDONLY);
	CHECK(fd >= 0 && close(fd) == 0);
	CHECK(execute(program, 1) == 0);
	CHECK(execute("/signal-guest", 0) == 0);
	CHECK(execute(upper, 0) == 0 && open(upper, O_RDONLY) == -1 && errno == EPERM);
	CHECK(execute(decomposed, 0) == 0 && open(decomposed, O_RDONLY) == -1 && errno == EPERM);
	CHECK(write(ready, "R", 1) == 1);
	char go;
	CHECK(read(resume, &go, 1) == 1 && go == 'G');
	CHECK(execute(program, 1) == 0);
	CHECK(write(ready, "M", 1) == 1);
	CHECK(read(resume, &go, 1) == 1 && go == 'M');
	CHECK(execute(program, 0) == 0);
	CHECK(execute(moved, 0) == 0);
	CHECK(write(ready, "B", 1) == 1);
	CHECK(read(resume, &go, 1) == 1 && go == 'B');
	CHECK(execute(program, 1) == 0);
	pid_t child = fork();
	if (child == 0) {
		_exit(retire());
	}
	CHECK(reap(child, 0) == 0);
	CHECK(execute(program, 0) == 0);
	CHECK(open(program, O_RDONLY) == -1 && errno == EPERM);
	uint32_t ack = 0;
	CHECK(__mac_syscall(SB_POLICY_NAME, SB_CALL_RETIRE_PROGRAM, &ack) == -1 && errno == ENOENT);
	CHECK(ack == 0);
	return 0;
}

static int
trial(const char *launcher, int grant)
{
	pid_t child = fork();
	if (child == 0) {
		if (grant) {
			execl(launcher, launcher, "-G", "-p", profile, "--", program, "retire", (char *)NULL);
		} else {
			execl(launcher, launcher, "-p", profile, "--", program, "child", "control", (char *)NULL);
		}
		_exit(1);
	}
	return reap(child, grant ? 0 : 126);
}

static int
copy_program(const char *source, const char *dest)
{
	char data[8192];
	int in = open(source, O_RDONLY);
	int out = open(dest, O_WRONLY | O_CREAT | O_EXCL, 0700);
	CHECK(in >= 0 && out >= 0);
	ssize_t n;
	while ((n = read(in, data, sizeof(data))) > 0) {
		CHECK(write(out, data, n) == n);
	}
	CHECK(n == 0 && close(in) == 0 && close(out) == 0);
	return 0;
}

int
main(int argc, char **argv)
{
	program = argv[0];
	if (argc == 3 && !strcmp(argv[1], "child") && !strcmp(argv[2], "control")) {
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "retire")) {
		return retire();
	}
	if (argc == 7 && !strcmp(argv[1], "live")) {
		return live(atoi(argv[2]), atoi(argv[3]), argv[4], argv[5], argv[6]);
	}
	if (argc != 2 || argv[1][0] != '/') {
		return 2;
	}
	char dir[] = "/private/tmp/program.XXXXXX";
	char path[128], moved[128], upper[128], decomposed[128];
	CHECK(mkdtemp(dir) != NULL);
	/* Same bytes in all three files. Vary only the case or the encoding of é. */
	snprintf(path, sizeof(path), "%s/chosen-\xc3\xa9", dir);
	snprintf(upper, sizeof(upper), "%s/Chosen-\xc3\xa9", dir);
	snprintf(decomposed, sizeof(decomposed), "%s/chosen-e\xcc\x81", dir);
	snprintf(moved, sizeof(moved), "%s/moved", dir);
	CHECK(copy_program(argv[0], path) == 0);
	CHECK(copy_program(argv[0], upper) == 0 && copy_program(argv[0], decomposed) == 0);
	program = path;
	int ready[2], resume[2];
	CHECK(pipe(ready) == 0 && pipe(resume) == 0);
	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		char out[16], in[16];
		close(ready[0]);
		close(resume[1]);
		snprintf(out, sizeof(out), "%d", ready[1]);
		snprintf(in, sizeof(in), "%d", resume[0]);
		execl(argv[1], argv[1], "-G", "-p", profile, "--", program, "live", out, in, moved,
		    upper, decomposed, (char *)NULL);
		_exit(1);
	}
	close(ready[1]);
	close(resume[0]);
	char byte;
	CHECK(read(ready[0], &byte, 1) == 1 && byte == 'R');
	CHECK(trial(argv[1], 0) == 0);
	CHECK(trial(argv[1], 1) == 0);
	CHECK(write(resume[1], "G", 1) == 1);
	CHECK(read(ready[0], &byte, 1) == 1 && byte == 'M');
	CHECK(rename(path, moved) == 0);
	CHECK(copy_program(argv[0], path) == 0);
	CHECK(write(resume[1], "M", 1) == 1);
	CHECK(read(ready[0], &byte, 1) == 1 && byte == 'B');
	CHECK(unlink(path) == 0 && rename(moved, path) == 0);
	CHECK(write(resume[1], "B", 1) == 1);
	CHECK(reap(child, 0) == 0);
	CHECK(unlink(upper) == 0 && unlink(decomposed) == 0);
	CHECK(unlink(path) == 0 && rmdir(dir) == 0);
	puts("PROGRAM guest checks passed");
	return 0;
}
