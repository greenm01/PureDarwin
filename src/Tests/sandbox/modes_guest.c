/*
 * Copyright (c) 2026 The PureDarwin Project
 * Exercise exec mode denials in a disposable guest. The interpreter only exits.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define BASE "(version 1)(allow default)"
#define USER "(deny process-exec* (file-mode #o4000))"
#define GROUP "(deny process-exec* (file-mode #o2000))"
#define FILE_NAME "./fixture"

static int
trial(const char *launcher, const char *profile, int deny)
{
	int status;
	pid_t child = fork();
	if (child == 0) {
		execl(launcher, "sandbox-exec", "-p", profile, "--", "/modes-guest", "child",
		    deny ? "deny" : "allow", (char *)NULL);
		perror("sandbox-exec");
		_exit(1);
	}
	if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "mode trial failed for %s (expected %s)\n", profile, deny ? "EPERM" : "exec");
		return 1;
	}
	return 0;
}

static int
check(const char *launcher)
{
	struct statfs fs;
	struct stat st;
	const char script[] = "#!/modes-guest exit\n";
	int fd = open(FILE_NAME, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd < 0 || write(fd, script, sizeof(script) - 1) != sizeof(script) - 1 ||
	    close(fd) != 0 || statfs(FILE_NAME, &fs) < 0) {
		perror("create fixture");
		return 1;
	}
	int mandatory = !(fs.f_flags & MNT_NOSUID);
	printf("MODES guest nosuid=%d\n", !mandatory);
	const mode_t modes[] = { 0, S_ISUID, S_ISGID, S_ISUID | S_ISGID };
	for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); i++) {
		mode_t mode = modes[i];
		if (chmod(FILE_NAME, 0700 | mode) || stat(FILE_NAME, &st) ||
		    st.st_uid != geteuid() || st.st_gid != getegid() || (st.st_mode & 07777) != (0700 | mode)) {
			fprintf(stderr, "fixture mode or ownership check failed for %o\n", mode);
			return 1;
		}
		int guard = mandatory && mode;
		if (trial(launcher, BASE, guard) ||
		    trial(launcher, BASE USER, guard || (mode & S_ISUID)) ||
		    trial(launcher, BASE GROUP, guard || (mode & S_ISGID)) ||
		    trial(launcher, BASE GROUP USER, mode != 0)) {
			fprintf(stderr, "fixture mode %o\n", mode);
			return 1;
		}
	}
	return 0;
}

int
main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "exit")) {
		return strcmp(argv[3], "expected") != 0;
	}
	if (argc == 3 && !strcmp(argv[1], "child")) {
		if (!strcmp(argv[2], "y")) {
			return 0;
		}
		int deny = !strcmp(argv[2], "deny");
		execl(FILE_NAME, FILE_NAME, deny ? "unexpected" : "expected", (char *)NULL);
		if (deny && errno == EPERM) {
			return 0;
		}
		perror("fixture exec");
		return 1;
	}
	if (argc != 2 || argv[1][0] != '/') {
		fprintf(stderr, "usage: /modes-guest /path/to/sandbox-exec\n");
		return 2;
	}
	char dir[] = "/private/tmp/modes.XXXXXX";
	if (mkdtemp(dir) == NULL || chdir(dir) != 0) {
		perror("fixture directory");
		return 1;
	}
	int failed = check(argv[1]);
	if (unlink(FILE_NAME) || chdir("/") || rmdir(dir) || failed) {
		return 1;
	}
	puts("MODES guest checks passed");
	return 0;
}
