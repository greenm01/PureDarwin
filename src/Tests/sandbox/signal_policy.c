/*
 * Copyright (c) 2026 The PureDarwin Project
 * Test strict compilation and signal target encoding.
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
#include "sandbox_profile.h"

static void
check(const char *source, uint32_t version)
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
		unsigned others = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		if (rules[i].filter == SB_FILTER_SIGNAL_OTHERS) {
			assert(rules[i].ops == SB_OP_SIGNAL && rules[i].action == SB_ACTION_DENY);
			assert(!rules[i].flags && !rules[i].str_length && !rules[i].str_offset);
			others++;
		}
	}
	assert(others == (version == 13));
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define DENY "(deny signal (target others))"
#define INFO "(deny process-info* (require-not (target same-sandbox)))"

int
main(void)
{
	check(BASE, 6);
	check(BASE "(deny signal (target self))", 6);
	check(BASE INFO, 12);
	check(BASE DENY, 13);
	check(BASE INFO DENY, 13);
	check("(version 1)(deny default)" DENY, 13);
	check(BASE "(allow signal (target others))", 0);
	check(BASE "(deny signal (target other))", 0);
	check(BASE "(deny signal (target others self))", 0);
	check(BASE "(deny process-info-pidinfo (target others))", 0);
	puts("SIGNAL policy checks passed");
	return 0;
}
