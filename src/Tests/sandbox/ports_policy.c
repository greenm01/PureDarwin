/*
 * Copyright (c) 2026 The PureDarwin Project
 * Check the exact task port mask and reject unsupported rules.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifdef NDEBUG
#error This test requires assertions
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "sandbox_profile.h"
#include "sbpl.h"

static void
check(const char *source, uint32_t version, uint32_t expected)
{
	void *blob;
	size_t size;
	char *error;
	int rc = sbpl_compile_flags(source, NULL, NULL, SBPL_STRICT, &blob, &size, &error);

	if (version == 0) {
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
		if (r->ops & SB_OP_TASK_PORTS) {
			assert((r->ops & ~SB_OP_TASK_PORTS) == 0 && r->action == SB_ACTION_DENY);
			assert(r->filter == SB_FILTER_ANY && r->flags == 0);
			denied |= r->ops;
		}
	}
	assert(denied == expected);
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny mach-priv-task-port mach-task-name mach-task-inspect mach-task-read)"

int
main(void)
{
	check(BASE, 6, 0);
	check(BASE DENY, 10, SB_OP_TASK_PORTS);
	check(BASE "(deny mach-priv-task-port)", 10, SB_OP_TASK_CONTROL);
	check(BASE "(deny mach-task-read)", 10, SB_OP_TASK_READ);
	check(BASE "(deny mach-task-inspect)", 10, SB_OP_TASK_INSPECT);
	check(BASE "(deny mach-task-name)", 10, SB_OP_TASK_NAME);
	check(BASE "(deny mach-task-read)(deny mach-task-name)", 10, SB_OP_TASK_READ | SB_OP_TASK_NAME);
	check(BASE "(deny mach-lookup (global-name-prefix \"org.pd.\"))" DENY, 10, SB_OP_TASK_PORTS);
	check(BASE "(deny mach-priv-task-port (target self))", 0, 0);
	check(BASE "(deny mach-task-read file-read*)", 0, 0);
	check(BASE DENY "(allow mach-task-inspect)", 0, 0);
	puts("PORTS policy checks passed");
	return 0;
}
