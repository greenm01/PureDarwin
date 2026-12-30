/*
 * Copyright (c) 2026 The PureDarwin Project
 * Strict process information rules. Shared with the compiler test.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifndef PUREDARWIN_SANDBOX_PIDINFO_H
#define PUREDARWIN_SANDBOX_PIDINFO_H

#include "sandbox_profile.h"

static inline bool
sb_proc_info_rule_valid(uint32_t version, const struct sb_rule *r)
{
	return version >= SB_PROFILE_VERSION_PROC_INFO && r->ops == SB_OP_PROC_INFO_OUTSIDE &&
	    r->action == SB_ACTION_DENY && r->filter == SB_FILTER_ANY && r->flags == 0 &&
	    r->str_offset == 0 && r->str_length == 0;
}

static inline bool
sb_pidinfo_rule_valid(uint32_t version, const struct sb_rule *r)
{
	if (version < SB_PROFILE_VERSION_PIDINFO || r->flags != 0) {
		return false;
	}
	if (r->filter == SB_FILTER_ANY) {
		return r->ops == SB_OP_PIDINFO || (r->ops & SB_OP_ALL) == SB_OP_ALL;
	}
	return r->ops == SB_OP_PIDINFO &&
	    (r->filter == SB_FILTER_SIGNAL_SELF || r->filter == SB_FILTER_SIGNAL_SAME_SANDBOX);
}

static inline bool
sb_pidinfo_allowed(const struct sb_rule *rules, uint32_t count, uint32_t action, bool self, bool same_sandbox)
{
	for (uint32_t i = 0; i < count; i++) {
		const struct sb_rule *r = &rules[i];

		if ((r->ops & SB_OP_PIDINFO) != 0 &&
		    (r->filter == SB_FILTER_ANY ||
		    (self && r->filter == SB_FILTER_SIGNAL_SELF) ||
		    (same_sandbox && r->filter == SB_FILTER_SIGNAL_SAME_SANDBOX))) {
			action = r->action;
		}
	}
	return action == SB_ACTION_ALLOW;
}

#endif
