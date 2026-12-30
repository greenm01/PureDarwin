/*
 * Copyright (c) 2026 The PureDarwin Project
 * Test strict compilation and the kernel's PIDINFO rule selection in user space.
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
#include "sbpl.h"
#include "pidinfo.h"

static void
check(const char *source, uint32_t version, bool pidinfo)
{
	void *blob = NULL;
	size_t size;
	char *error = NULL;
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
	unsigned confined = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		if (rules[i].ops & SB_OP_PROC_INFO_OUTSIDE) {
			assert(sb_proc_info_rule_valid(version, &rules[i]));
			assert(!sb_proc_info_rule_valid(11, &rules[i]));
			confined++;
		}
		if ((rules[i].ops & SB_OP_PIDINFO) != 0) {
			assert(sb_pidinfo_rule_valid(version, &rules[i]));
			assert(!sb_pidinfo_rule_valid(SB_PROFILE_VERSION_STRICT, &rules[i]));
		}
	}
	assert(confined == (version == 12));
	assert(sb_pidinfo_allowed(rules, h->rule_count, h->default_action, true, true) == pidinfo);
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny process-info* (require-not (target same-sandbox)))"
#define PID "(deny process-info-pidinfo (with no-report))"
#define SAME "(allow process-info-pidinfo (target same-sandbox))"

int
main(void)
{
	check(BASE, 6, true);
	check(BASE PID, 7, false);
	check(BASE "(deny process-exec* (file-mode #o2000))", 11, true);
	check(BASE DENY, 12, true);
	check(BASE PID SAME DENY, 12, true);
	check(BASE PID DENY, 12, false);
	check("(version 1)(deny default)" DENY, 12, false);
	check("(version 1)(deny default)" SAME DENY, 12, true);
	check(BASE "(allow process-info* (require-not (target same-sandbox)))", 0, false);
	check(BASE "(deny process-info*)", 0, false);
	check(BASE "(deny process-info* (target same-sandbox))", 0, false);
	check(BASE "(deny process-info* (require-not (target self)))", 0, false);
	check(BASE "(deny process-info* (require-not (target same-sandbox self)))", 0, false);
	check(BASE "(deny process-info* (require-not (target same-sandbox)) (with no-report))", 0, false);
	check(BASE "(deny process-info* signal (require-not (target same-sandbox)))", 0, false);
	struct sb_rule r = { .ops = SB_OP_PROC_INFO_OUTSIDE, .action = SB_ACTION_DENY, .filter = SB_FILTER_ANY };
	assert(sb_proc_info_rule_valid(12, &r));
	r.flags = SB_RULE_NOT;
	assert(!sb_proc_info_rule_valid(12, &r));
	r.flags = 0;
	r.action = SB_ACTION_ALLOW;
	assert(!sb_proc_info_rule_valid(12, &r));
	r.action = SB_ACTION_DENY;
	r.ops |= SB_OP_PIDINFO;
	assert(!sb_proc_info_rule_valid(12, &r));
	puts("INFO policy checks passed");
	return 0;
}
