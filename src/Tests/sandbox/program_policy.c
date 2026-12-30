/*
 * Copyright (c) 2026 The PureDarwin Project
 * Test strict compilation and program grant encoding.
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
	unsigned grants = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		if (rules[i].filter == SB_FILTER_PROGRAM) {
			assert(rules[i].ops == SB_PROGRAM_OPS && rules[i].action == SB_ACTION_ALLOW);
			assert(!rules[i].flags && !rules[i].str_length && !rules[i].str_offset);
			grants++;
		}
	}
	assert(grants == (version == 14));
	free(blob);
}

#define BASE "(version 1)(deny default)"
#define PROGRAM_FILE "(program-file)"
#define OPS "file-read* process-exec* file-map-executable "
#define PROGRAM "(allow " OPS PROGRAM_FILE ")"

int
main(void)
{
	check(BASE, 6);
	check(BASE "(deny signal (target others))", 13);
	check(BASE PROGRAM, 14);
	check(BASE PROGRAM "(deny process-exec* (literal \"/private/tmp/other\"))", 14);
	check(BASE "(allow " OPS "(extension \"unrelated\"))", 6);
	check(BASE "(deny " OPS PROGRAM_FILE ")", 0);
	check(BASE "(allow file-read* " PROGRAM_FILE ")", 0);
	check(BASE "(allow " OPS "file-write* " PROGRAM_FILE ")", 0);
	check(BASE "(allow " OPS PROGRAM_FILE " (literal \"/tmp/a\"))", 0);
	check(BASE "(allow " OPS "(require-any " PROGRAM_FILE "))", 0);
	check(BASE "(allow " OPS "(require-all " PROGRAM_FILE " (literal \"/tmp/a\")))", 0);
	check(BASE "(allow " OPS "(program-file \"/tmp/a\"))", 0);
	check(BASE "(allow " OPS "(program-file 3))", 0);
	check(BASE PROGRAM PROGRAM, 0);
	puts("PROGRAM policy checks passed");
	return 0;
}
