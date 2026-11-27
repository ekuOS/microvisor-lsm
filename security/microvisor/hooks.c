// SPDX-License-Identifier: GPL-2.0-only
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/mount.h>
#include <linux/personality.h>

extern int microvisor_exec(u32 old, u32 group, bool trusted, bool safe_transition);
extern int microvisor_access(u32 subject, u32 inode_group, u32 target);
extern int microvisor_insert(u32 directory, u32 incoming, bool inherits);

static struct lsm_blob_sizes blobs __ro_after_init = {
	.lbs_cred = sizeof(u32),
};

static u32 *profile(const struct cred *cred)
{
	return cred->security + blobs.lbs_cred;
}

static void copy_profile(struct cred *new, const struct cred *old)
{
	*profile(new) = *profile(old);
}

static int prepare_profile(struct cred *new, const struct cred *old, gfp_t gfp)
{
	copy_profile(new, old);
	return 0;
}

static int exec_profile(struct linux_binprm *bprm, const struct file *file)
{
	struct inode *inode = file_inode(file);
	u32 old = *profile(current_cred());
	bool trusted = file == bprm->file && uid_eq(inode->i_uid, GLOBAL_ROOT_UID) &&
		!(inode->i_mode & (S_IWGRP | S_IWOTH)) &&
		inode->i_sb->s_user_ns == &init_user_ns &&
		file_mnt_idmap(file) == &nop_mnt_idmap && mnt_may_suid(file->f_path.mnt);
	int next = microvisor_exec(old, __kgid_val(inode->i_gid), trusted,
				   !bprm->unsafe && current_user_ns() == &init_user_ns);

	if (next < 0)
		return next;
	if (next && next != old) {
		bprm->secureexec = 1;
		bprm->interp_flags |= BINPRM_FLAGS_ENFORCE_NONDUMP;
		bprm->per_clear |= PER_CLEAR_ON_SETID;
	}
	*profile(bprm->cred) = next;
	return 0;
}

static int check_inode(struct inode *inode)
{
	return microvisor_access(*profile(current_cred()),
				 __kgid_val(READ_ONCE(inode->i_gid)), 0);
}

static int check_permission(struct inode *inode, int mask)
{
	if ((mask & MAY_WRITE) && S_ISDIR(inode->i_mode)) {
		u32 group = __kgid_val(READ_ONCE(inode->i_gid));
		int ret = microvisor_insert(group, group, inode->i_mode & S_ISGID);

		if (ret)
			return ret;
	}
	return check_inode(inode);
}

static int check_dentry(struct dentry *dentry)
{
	return check_inode(d_backing_inode(dentry));
}

static int check_getattr(const struct path *path)
{
	return check_dentry(path->dentry);
}

static int check_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			 struct iattr *attr)
{
	return check_dentry(dentry);
}

static int check_follow(struct dentry *dentry, struct inode *inode, bool rcu)
{
	return check_inode(inode);
}

static int check_entry(struct inode *dir, struct dentry *entry)
{
	return check_dentry(entry);
}

static int check_getxattr(struct dentry *entry, const char *name)
{
	return check_dentry(entry);
}

static int check_removexattr(struct mnt_idmap *idmap, struct dentry *entry,
			     const char *name)
{
	return check_dentry(entry);
}

static int check_setxattr(struct mnt_idmap *idmap, struct dentry *entry,
			  const char *name, const void *value, size_t size, int flags)
{
	return check_dentry(entry);
}

static int check_setacl(struct mnt_idmap *idmap, struct dentry *entry,
			const char *name, struct posix_acl *acl)
{
	return check_dentry(entry);
}

static int check_link(struct dentry *src, struct inode *dir, struct dentry *dst)
{
	int ret = check_dentry(src);

	if (ret)
		return ret;
	return microvisor_insert(__kgid_val(dir->i_gid),
				 __kgid_val(d_backing_inode(src)->i_gid), dir->i_mode & S_ISGID);
}

static int check_rename(struct inode *old_dir, struct dentry *src,
			struct inode *new_dir, struct dentry *dst)
{
	int ret = check_link(src, new_dir, dst);

	if (ret || d_is_negative(dst))
		return ret;
	/* inode_rename does not expose RENAME_EXCHANGE: check both directions. */
	return check_link(dst, old_dir, src);
}

static int check_file(struct file *file)
{
	u32 opener = IS_ENABLED(CONFIG_MICROVISOR_FD) ?
		*profile(file->f_cred) : 0;

	return microvisor_access(*profile(current_cred()),
				 __kgid_val(READ_ONCE(file_inode(file)->i_gid)), opener);
}

static int check_io(struct file *file, int mask)
{
	return check_file(file);
}

static int check_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	return check_file(file);
}

static int check_mmap(struct file *file, unsigned long reqprot,
		      unsigned long prot, unsigned long flags)
{
	return file ? check_file(file) : 0;
}

#ifdef CONFIG_MICROVISOR_PTRACE
static u32 task_profile(struct task_struct *task)
{
	u32 label;

	rcu_read_lock();
	label = *profile(__task_cred(task));
	rcu_read_unlock();
	return label;
}

static int check_ptrace(struct task_struct *child, unsigned int mode)
{
	return microvisor_access(*profile(current_cred()), 0, task_profile(child));
}

static int check_traceme(struct task_struct *parent)
{
	return microvisor_access(task_profile(parent), 0, *profile(current_cred()));
}
#endif

static struct security_hook_list hooks[] __ro_after_init = {
	LSM_HOOK_INIT(cred_prepare, prepare_profile),
	LSM_HOOK_INIT(cred_transfer, copy_profile),
	LSM_HOOK_INIT(bprm_creds_from_file, exec_profile),
	LSM_HOOK_INIT(inode_permission, check_permission),
	LSM_HOOK_INIT(inode_getattr, check_getattr),
	LSM_HOOK_INIT(inode_setattr, check_setattr),
	LSM_HOOK_INIT(inode_readlink, check_dentry),
	LSM_HOOK_INIT(inode_follow_link, check_follow),
	LSM_HOOK_INIT(inode_link, check_link),
	LSM_HOOK_INIT(inode_unlink, check_entry),
	LSM_HOOK_INIT(inode_rmdir, check_entry),
	LSM_HOOK_INIT(inode_rename, check_rename),
	LSM_HOOK_INIT(inode_getxattr, check_getxattr),
	LSM_HOOK_INIT(inode_listxattr, check_dentry),
	LSM_HOOK_INIT(inode_setxattr, check_setxattr),
	LSM_HOOK_INIT(inode_removexattr, check_removexattr),
	LSM_HOOK_INIT(inode_get_acl, check_removexattr),
	LSM_HOOK_INIT(inode_remove_acl, check_removexattr),
	LSM_HOOK_INIT(inode_set_acl, check_setacl),
	LSM_HOOK_INIT(file_open, check_file),
	LSM_HOOK_INIT(file_receive, check_file),
	LSM_HOOK_INIT(file_permission, check_io),
	LSM_HOOK_INIT(file_ioctl, check_ioctl),
	LSM_HOOK_INIT(file_ioctl_compat, check_ioctl),
	LSM_HOOK_INIT(file_truncate, check_file),
	LSM_HOOK_INIT(mmap_file, check_mmap),
#ifdef CONFIG_MICROVISOR_PTRACE
	LSM_HOOK_INIT(ptrace_access_check, check_ptrace),
	LSM_HOOK_INIT(ptrace_traceme, check_traceme),
#endif
};

static const struct lsm_id microvisor_id = {
	.name = "microvisor",
	.id = 0x4d565352, /* Private to this overlay. */
};

static int __init microvisor_init(void)
{
	security_add_hooks(hooks, ARRAY_SIZE(hooks), &microvisor_id);
	return 0;
}

DEFINE_LSM(microvisor) = {
	.blobs = &blobs,
	.id = &microvisor_id,
	.init = microvisor_init,
};
