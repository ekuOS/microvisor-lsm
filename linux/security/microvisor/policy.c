// SPDX-License-Identifier: GPL-2.0-only
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>

#include "policy.h"

int microvisor_decode(const u8 *value, size_t len)
{
	bool exec;
	unsigned long id = 0;
	size_t i;

	if (len >= 5 && !memcmp(value, "exec:", 5))
		exec = true;
	else if (len >= 5 && !memcmp(value, "data:", 5))
		exec = false;
	else
		return INT_MIN;

	if (len == 5 || value[5] == '0')
		return INT_MIN;
	for (i = 5; i < len; i++) {
		unsigned int digit;

		if (value[i] < '0' || value[i] > '9')
			return INT_MIN;
		digit = value[i] - '0';
		if (id > (INT_MAX - digit) / 10)
			return INT_MIN;
		id = id * 10 + digit;
	}
	if (!id)
		return INT_MIN;
	return exec ? -(int)id : (int)id;
}

int microvisor_exec(u32 old, int label, bool trusted, bool safe_transition)
{
	int next;

	if (label == INT_MIN)
		return -EACCES;
	/* Unmarked programs inherit the caller's profile, including descendants
	 * launched after intermediate execs.
	 */
	if (label == 0)
		return (int)old;
	if (label > 0)
		return 0;
	next = -label;
	if (!trusted || (old != (u32)next && !safe_transition))
		return -EACCES;
	return next;
}

int microvisor_access(u32 subject, int label, u32 target)
{
	if (label == INT_MIN ||
	    (label > 0 && subject != (u32)label) ||
	    (target != 0 && subject != target))
		return -EACCES;
	return 0;
}

int microvisor_insert(int directory, int incoming)
{
	if (directory == INT_MIN ||
	    (directory > 0 && directory != incoming))
		return -EACCES;
	return 0;
}
