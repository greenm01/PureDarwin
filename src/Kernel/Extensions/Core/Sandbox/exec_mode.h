/*
 * Copyright (c) 2026 The PureDarwin Project
 * Strict exec denials, shared with the compiler test.
 * SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause
 */
#ifndef PUREDARWIN_SANDBOX_EXEC_MODE_H
#define PUREDARWIN_SANDBOX_EXEC_MODE_H

#include <sys/stat.h>
#include "sandbox_profile.h"

static inline bool
sb_exec_mode_rule_valid(uint32_t version, const struct sb_rule *r)
{
	return version >= SB_PROFILE_VERSION_EXEC_MODE && r->ops != 0 && !(r->ops & ~SB_OP_EXEC_MODES) &&
	    r->action == SB_ACTION_DENY && r->filter == SB_FILTER_ANY && r->flags == 0 &&
	    r->str_offset == 0 && r->str_length == 0;
}

static inline uint32_t
sb_exec_mode_mask(uint32_t denied, bool honor_setid)
{
	/* Keep the mandatory set-id guard even for profiles without explicit denials. */
	if (honor_setid) {
		return S_ISUID | S_ISGID;
	}
	return ((denied & SB_OP_EXEC_SETUID) ? S_ISUID : 0) |
	    ((denied & SB_OP_EXEC_SETGID) ? S_ISGID : 0);
}

#endif
