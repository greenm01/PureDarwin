/*
 * Copyright (c) 2026 The PureDarwin Project
 * Strict SBPL compiler and sysctl-read matcher, run in user space.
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
#include <string.h>
#include "sbpl.h"
#include "sysctl_read.h"

static void
check(const char *source, uint32_t version, const char *expected)
{
	static const char *const names[] = {
		"kern.bootargs", "kern.bootargs.extra", "kern.osrelease", "kern.procargs2", "hw.machine"
	};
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
	const char *strings = (const char *)(rules + h->rule_count);
	assert(h->version == version);
	assert(size == sizeof(*h) + h->rule_count * sizeof(*rules) + h->strings_size);
	for (uint32_t i = 0; i < h->rule_count; i++) {
		assert(sb_sysctl_rule_valid(version, &rules[i]));
		if (rules[i].ops & SB_OP_SYSCTL_READ) {
			assert(!sb_sysctl_rule_valid(7, &rules[i]));
		}
	}
	assert(strlen(expected) == sizeof(names) / sizeof(*names));
	for (size_t i = 0; i < strlen(expected); i++) {
		assert(sb_sysctl_read_allowed(rules, h->rule_count, strings, h->default_action, names[i])
		    == (expected[i] == 'y'));
	}
	free(blob);
}

#define BASE "(version 1)(allow default)"
#define EXACT "(deny sysctl-read (sysctl-name \"kern.bootargs\") (with no-report))"
#define PREFIX "(deny sysctl-read (sysctl-name-prefix \"kern.procargs\"))"
#define GROUP "(allow sysctl-read (require-any (sysctl-name-prefix \"hw.\") (sysctl-name-prefix \"kern.os\")))"

int
main(void)
{
	check(BASE, 6, "yyyyy");
	check(BASE "(deny process-info-pidinfo)", 7, "yyyyy");
	check(BASE EXACT, 8, "nyyyy");
	check(BASE PREFIX, 8, "yyyny");
	check(BASE EXACT PREFIX, 8, "nyyny");
	check(BASE "(deny sysctl-read)", 8, "nnnnn");
	check("(version 1)(deny default)" EXACT GROUP PREFIX, 8, "nnyny");
	check(BASE GROUP "(deny sysctl-read)", 8, "nnyny");
	check(BASE "(deny sysctl-read (sysctl-name-prefix \"kern.\"))" GROUP, 8, "nnyny");
	check(BASE "(deny sysctl-read (sysctl-name \"\"))", 0, NULL);
	check(BASE "(deny sysctl-read (sysctl-name-prefix 1))", 0, NULL);
	check(BASE "(deny sysctl-read (require-any))", 0, NULL);
	check(BASE "(deny sysctl-read (literal \"kern.bootargs\"))", 0, NULL);
	check(BASE "(deny sysctl-read process-info-pidinfo)", 0, NULL);
	check(BASE "(deny sysctl-write)", 0, NULL);
	puts("SYSCTL policy checks passed");
	return 0;
}
