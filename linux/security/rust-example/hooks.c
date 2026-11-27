// SPDX-License-Identifier: GPL-2.0-only
#include <linux/init.h>
#include <linux/lsm_hooks.h>

extern int rust_example_syslog(int type);

static struct security_hook_list hooks[] __ro_after_init = {
	LSM_HOOK_INIT(syslog, rust_example_syslog),
};

static const struct lsm_id rust_example_id = {
	.name = "rust-example",
	/* Private to this overlay; not an upstream LSM ID. */
	.id = 0x52555354,
};

static int __init rust_example_init(void)
{
	security_add_hooks(hooks, ARRAY_SIZE(hooks), &rust_example_id);
	return 0;
}

DEFINE_LSM(rust_example) = {
	.id = &rust_example_id,
	.init = rust_example_init,
};
