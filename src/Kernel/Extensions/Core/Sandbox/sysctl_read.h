/*
 * Copyright (c) 2026 The PureDarwin Project
 * Strict sysctl-read rules, shared with the compiler test.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifndef PUREDARWIN_SANDBOX_SYSCTL_READ_H
#define PUREDARWIN_SANDBOX_SYSCTL_READ_H

#include "sandbox_profile.h"

static inline bool
sb_sysctl_filter(uint8_t filter)
{
	return filter == SB_FILTER_SYSCTL_NAME || filter == SB_FILTER_SYSCTL_PREFIX;
}

static inline bool
sb_sysctl_rule_valid(uint32_t version, const struct sb_rule *r)
{
	if (!(r->ops & SB_OP_SYSCTL_READ)) {
		return !sb_sysctl_filter(r->filter);
	}
	if (version < SB_PROFILE_VERSION_SYSCTL || r->flags != 0) {
		return false;
	}
	if (r->filter == SB_FILTER_ANY) {
		return r->ops == SB_OP_SYSCTL_READ || (r->ops & SB_OP_ALL) == SB_OP_ALL;
	}
	return r->ops == SB_OP_SYSCTL_READ && sb_sysctl_filter(r->filter) && r->str_length != 0;
}

static inline bool
sb_sysctl_read_allowed(const struct sb_rule *rules, uint32_t count, const char *strings,
    uint32_t action, const char *name)
{
	if (name == NULL || *name == '\0') {
		return false;
	}
	size_t length = strlen(name);
	for (uint32_t i = 0; i < count; i++) {
		const struct sb_rule *r = &rules[i];

		if (!(r->ops & SB_OP_SYSCTL_READ)) {
			continue;
		}
		if (r->filter == SB_FILTER_ANY) {
			action = r->action;
			continue;
		}
		if (r->str_length <= length && (r->filter == SB_FILTER_SYSCTL_PREFIX || r->str_length == length) &&
		    memcmp(name, strings + r->str_offset, r->str_length) == 0) {
			action = r->action;
		}
	}
	return action == SB_ACTION_ALLOW;
}
#endif
