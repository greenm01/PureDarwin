/*
 * Copyright (c) 2026 The PureDarwin Project
 * Compile-only check for unsigned ioctl commands in strict profiles.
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

#define PROFILE(n) "(version 1)(allow default)(deny file-ioctl (ioctl-command " n "))"

static void *
compile(const char *source, size_t *size, int valid)
{
	void *blob;
	char *error;
	int rc = sbpl_compile_flags(source, NULL, NULL, SBPL_STRICT, &blob, size, &error);

	if (valid) {
		assert(rc == 0 && blob != NULL && error == NULL);
	} else {
		assert(rc != 0 && blob == NULL && error != NULL);
		free(error);
	}
	return blob;
}

int
main(void)
{
	size_t a, b;
	void *hex = compile(PROFILE("#x80017472"), &a, 1);
	void *decimal = compile(PROFILE("2147578994"), &b, 1);
	assert(a == b && memcmp(hex, decimal, a) == 0);
	const struct sb_profile_header *h = hex;
	const struct sb_rule *rules = (const struct sb_rule *)(h + 1);
	unsigned found = 0;
	for (uint32_t i = 0; i < h->rule_count; i++) {
		if (rules[i].filter == SB_FILTER_IOCTL_COMMAND) {
			assert(rules[i].ops == SB_OP_FILE_IOCTL && rules[i].action == SB_ACTION_DENY);
			assert(rules[i].str_offset == 0x80017472u);
			found++;
		}
	}
	assert(found == 1);
	free(hex);
	free(decimal);
	free(compile(PROFILE("#xFFFFFFFF"), &a, 1));
	compile(PROFILE("#x"), &a, 0);
	compile(PROFILE("#x-1"), &a, 0);
	compile(PROFILE("#x1G"), &a, 0);
	compile(PROFILE("#x100000000"), &a, 0);
	compile(PROFILE("#xFFFFFFFFFFFFFFFFF"), &a, 0);
	puts("Hexadecimal ioctl command checks passed");
	return 0;
}
