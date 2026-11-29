/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _MICROVISOR_POLICY_H
#define _MICROVISOR_POLICY_H

#include <linux/types.h>

int microvisor_decode(const u8 *value, size_t len);
int microvisor_exec(u32 old, int label, bool trusted, bool safe_transition);
int microvisor_access(u32 subject, int label, u32 target);
int microvisor_insert(int directory, int incoming);

#endif /* _MICROVISOR_POLICY_H */
