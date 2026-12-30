/*
 * Copyright (c) 2026 The PureDarwin Project
 * Check the exact set-id masks and reject unsupported rules.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifdef NDEBUG
#error This test requires assertions
#endif
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "sandbox_profile.h"
#include "sbpl.h"
#include "exec_mode.h"

static void
check(const char *source, uint32_t version, uint32_t expected)
{
	void *blob;
	size_t size;
	char *error;
	int rc = sbpl_compile_flags(source, NULL, NULL, SBPL_STRICT, &blob, &size, &error);

	if (version == 0) {
		if (rc == 0) {
			fprintf(stderr, "unexpected acceptance of %s\n", source);
		}
		assert(rc != 0 && blob == NULL && error != NULL);
		free(error);
		return;
	}
	assert(rc == 0 && error == NULL && size >= sizeof(struct sb_profile_header));
	const struct sb_profile_header *h = blob;
	const struct sb_rule *rules = (const struct sb_rule *)(h + 1);
	assert(h->version == version);
	assert(size == sizeof(*h) + h->rule_count * sizeof(*rules) + h->strings_size);
	uint32_t denied = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		const struct sb_rule *r = &rules[i];
		if (r->ops & SB_OP_EXEC_MODES) {
			assert(sb_exec_mode_rule_valid(h->version, r));
			denied |= r->ops;
		}
	}
	assert(denied == expected);
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define USER "(deny process-exec* (file-mode #o4000))"
#define GROUP "(deny process-exec* (file-mode #o2000))"

int
main(void)
{
	check(BASE, 6, 0);
	check(BASE "(deny mach-task-name)", 10, 0);
	check(BASE USER, 11, SB_OP_EXEC_SETUID);
	check(BASE GROUP, 11, SB_OP_EXEC_SETGID);
	check(BASE GROUP USER, 11, SB_OP_EXEC_MODES);
	check(BASE "(deny mach-task-name)" USER, 11, SB_OP_EXEC_SETUID);
	check(BASE "(allow process-exec* (file-mode #o4000))", 0, 0);
	check(BASE "(deny process-exec* (file-mode #o6000))", 0, 0);
	check(BASE "(deny process-exec* (file-mode #o2000x))", 0, 0);
	check(BASE "(deny process-exec* (file-mode \"#o2000\"))", 0, 0);
	check(BASE "(deny process-exec* (file-mode))", 0, 0);
	check(BASE "(deny process-exec* (file-mode #o2000 #o4000))", 0, 0);
	check(BASE "(deny process-exec* file-read* (file-mode #o2000))", 0, 0);
	check(BASE "(deny process-exec* (file-mode #o4000) (literal \"/tmp/a\"))", 0, 0);
	check(BASE "(deny process-exec* (require-not (file-mode #o2000)))", 0, 0);
	check(BASE "(deny process-exec* (require-all (file-mode #o2000) (literal \"/tmp/a\")))", 0, 0);
	check(BASE "(allow process-exec* (require-any (file-mode #o4000)))", 0, 0);

	struct sb_rule r = { .ops = SB_OP_EXEC_MODES, .action = SB_ACTION_DENY, .filter = SB_FILTER_ANY };
	assert(sb_exec_mode_rule_valid(11, &r));
	assert(!sb_exec_mode_rule_valid(10, &r));
	r.action = SB_ACTION_ALLOW;
	assert(!sb_exec_mode_rule_valid(11, &r));
	r.action = SB_ACTION_DENY;
	r.ops |= SB_OP_PROCESS_EXEC;
	assert(!sb_exec_mode_rule_valid(11, &r));
	r.ops = SB_OP_EXEC_SETUID;
	r.flags = 1;
	assert(!sb_exec_mode_rule_valid(11, &r));
	r.flags = 0;
	r.str_offset = 1;
	assert(!sb_exec_mode_rule_valid(11, &r));

	assert(sb_exec_mode_mask(0, false) == 0);
	assert(sb_exec_mode_mask(SB_OP_EXEC_SETUID, false) == S_ISUID);
	assert(sb_exec_mode_mask(SB_OP_EXEC_SETGID, false) == S_ISGID);
	assert(sb_exec_mode_mask(SB_OP_EXEC_MODES, false) == (S_ISUID | S_ISGID));
	assert(sb_exec_mode_mask(0, true) == (S_ISUID | S_ISGID));
	assert(sb_exec_mode_mask(SB_OP_EXEC_SETUID, true) == (S_ISUID | S_ISGID));
	assert(sb_exec_mode_mask(SB_OP_EXEC_SETGID, true) == (S_ISUID | S_ISGID));
	puts("MODES policy checks passed");
	return 0;
}
