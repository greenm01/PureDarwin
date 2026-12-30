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
check(const char *source, uint32_t version, bool self, bool sibling, bool outside)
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
	for (uint32_t i = 0; i < h->rule_count; i++) {
		if ((rules[i].ops & SB_OP_PIDINFO) != 0) {
			assert(sb_pidinfo_rule_valid(version, &rules[i]));
			assert(!sb_pidinfo_rule_valid(SB_PROFILE_VERSION_STRICT, &rules[i]));
		}
	}
	assert(sb_pidinfo_allowed(rules, h->rule_count, h->default_action, true, true) == self);
	assert(sb_pidinfo_allowed(rules, h->rule_count, h->default_action, false, true) == sibling);
	assert(sb_pidinfo_allowed(rules, h->rule_count, h->default_action, false, false) == outside);
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny process-info-pidinfo (with no-report))"
#define SAME "(allow process-info-pidinfo (target same-sandbox))"
#define SELF "(allow process-info-pidinfo (target self))"

int
main(void)
{
	check(BASE, 6, true, true, true);
	check(BASE "(deny signal (target self))", 6, true, true, true);
	check(BASE DENY, 7, false, false, false);
	check(BASE DENY SELF, 7, true, false, false);
	check(BASE DENY SAME, 7, true, true, false);
	check(BASE SAME DENY, 7, true, true, false);
	check("(version 1)(deny default)" SAME, 7, true, true, false);
	check(BASE DENY SAME "(deny process-info-pidinfo (target self))", 7, false, true, false);
	check(BASE "(deny process-info-pidinfo (target other))", 0, false, false, false);
	check(BASE "(deny process-info-pidinfo (literal \"/tmp\"))", 0, false, false, false);
	check(BASE "(deny process-info-pidinfo signal)", 0, false, false, false);
	check(BASE "(deny process-info*)", 0, false, false, false);
	check(BASE DENY "(deny sysctl-write)", 0, false, false, false);
	puts("PIDINFO policy checks passed");
	return 0;
}
