/*
 * Copyright (c) 2026 The PureDarwin Project
 * Inspect strict Mach service filters before any kernel sees the profile.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifdef NDEBUG
#error This test requires assertions
#endif
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sandbox_profile.h"
#include "sbpl.h"

#define BASE "(version 1)(allow default)"
#define PREFIX "(global-name-prefix \"org.pd.test.\")"

static void
check(const char *source, uint32_t version, uint32_t ops)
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
	const char *strings = (const char *)(rules + h->rule_count);
	unsigned found = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		const struct sb_rule *r = &rules[i];
		if (r->filter == SB_FILTER_MACH_GLOBAL_PREFIX) {
			assert(r->ops == ops && r->action == SB_ACTION_DENY && r->flags == 0);
			assert((uint64_t)r->str_offset + r->str_length < h->strings_size);
			assert(r->str_length == strlen("org.pd.test."));
			assert(!memcmp(strings + r->str_offset, "org.pd.test.", sizeof("org.pd.test.")));
			found++;
		}
	}
	assert(found == (ops != 0));
	free(blob);
}

int
main(void)
{
	check(BASE "(deny mach-lookup (global-name \"org.pd.test.\"))", 6, 0);
	check(BASE "(deny mach-lookup " PREFIX ")", 9, SB_OP_MACH_LOOKUP);
	check(BASE "(deny mach-register " PREFIX ")", 9, SB_OP_MACH_REGISTER);
	check(BASE "(deny mach* " PREFIX ")", 9, SB_OP_MACH_REGISTER | SB_OP_MACH_LOOKUP);
	check(BASE "(deny mach-lookup (require-any (global-name \"org.pd.other\") " PREFIX "))"
	    "(deny sysctl-read)(deny process-info-pidinfo)", 9, SB_OP_MACH_LOOKUP);
	check(BASE "(deny mach-lookup (global-name-prefix))", 0, 0);
	check(BASE "(deny mach-lookup (global-name-prefix \"\"))", 0, 0);
	check(BASE "(deny mach-lookup (global-name-prefix 3))", 0, 0);
	check(BASE "(deny mach-lookup (local-name-prefix \"org.pd.test.\"))", 0, 0);
	check(BASE "(deny mach-lookup file-read* " PREFIX ")", 0, 0);
	puts("MACH policy checks passed");
	return 0;
}
