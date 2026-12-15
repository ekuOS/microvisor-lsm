// SPDX-License-Identifier: GPL-2.0-only
#include <linux/binfmts.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/lsm_hooks.h>
#include <linux/mount.h>
#include <linux/personality.h>
#include <linux/printk.h>
#include <linux/xattr.h>
#include <linux/magic.h>

#include "policy.h"

#define MV_XATTR XATTR_SECURITY_PREFIX "microvisor"

static struct lsm_blob_sizes blobs __ro_after_init = {
	.lbs_cred = sizeof(u32),
	.lbs_inode = sizeof(int),
	.lbs_xattr_count = 1,
};

static int *inode_label(const struct inode *inode)
{
	return inode->i_security + blobs.lbs_inode;
}

static void log_denial(const char *operation, const struct inode *inode,
		       u32 subject, int label, u32 target, int error)
{
	pr_warn_ratelimited("microvisor: denied %s (error %d): comm=%s pid=%d subject=%u target=%u label=%d inode=%llu\n",
			    operation, error, current->comm, current->pid, subject,
			    target, label,
			    inode ? (unsigned long long)inode->i_ino : 0ULL);
}

/* These local filesystems persist security_inode_init_security() xattrs. */
static bool label_fs(const struct inode *inode)
{
	switch (inode->i_sb->s_magic) {
	case EXT4_SUPER_MAGIC:
	case BTRFS_SUPER_MAGIC:
	case XFS_SUPER_MAGIC:
		return true;
	default:
		return false;
	}
}

static int alloc_label(struct inode *inode)
{
	/* No access on a labeling filesystem until the label has been read. */
	*inode_label(inode) = label_fs(inode) ? INT_MIN : 0;
	return 0;
}

static void load_label(struct dentry *dentry, struct inode *inode)
{
	u8 value[15]; /* "data:" followed by at most ten decimal digits */
	int len, label;

	if (!inode || !label_fs(inode) || READ_ONCE(*inode_label(inode)) != INT_MIN)
		return;
	len = __vfs_getxattr(dentry, inode, MV_XATTR, value, sizeof(value));
	if (len == -ENODATA)
		label = 0;
	else if (len < 0)
		label = INT_MIN;
	else
		label = microvisor_decode(value, len);
	WRITE_ONCE(*inode_label(inode), label);
}

static u32 *profile(const struct cred *cred)
{
	return cred->security + blobs.lbs_cred;
}

/*
 * Keep only the on-disk label in the inode blob. Inherited protection
 * depends on the actual link used and must reflect live directory changes,
 * even for an already open file. Directories have a unique dentry, so
 * inode-only directory hooks can resolve the same chain.
 */
static int effective_label(struct inode *inode, struct dentry *entry)
{
	struct dentry *cursor, *parent;
	struct inode *ancestor;
	unsigned int seq;
	int label, inherited;

	if (!label_fs(inode) || (!entry && !S_ISDIR(inode->i_mode)))
		return READ_ONCE(*inode_label(inode));

	rcu_read_lock();
	do {
		seq = read_seqbegin(&rename_lock);
		label = READ_ONCE(*inode_label(inode));
		cursor = entry ?: d_find_alias_rcu(inode);
		if (!cursor) {
			label = INT_MIN;
			break;
		}
		while (label != INT_MIN) {
			parent = READ_ONCE(cursor->d_parent);
			if (parent == cursor)
				break;
			ancestor = d_inode_rcu(parent);
			if (!ancestor) {
				label = INT_MIN;
				break;
			}
			inherited = READ_ONCE(*inode_label(ancestor));
			/* Only data labels propagate. Never mask a conflicting
			 * or malformed label with the enclosing profile.
			 */
			if (inherited == INT_MIN ||
			    (inherited > 0 && label && label != inherited))
				label = INT_MIN;
			else if (inherited > 0)
				label = inherited;
			cursor = parent;
		}
	} while (read_seqretry(&rename_lock, seq));
	rcu_read_unlock();
	return label;
}

static int inherit_label(struct inode *inode, struct inode *dir, const struct qstr *name,
			 struct xattr *xattrs, int *count)
{
	int parent = effective_label(dir, NULL);
	struct xattr *xattr;

	if (parent == INT_MIN) {
		log_denial("inherit", inode, *profile(current_cred()), parent, 0,
			   -EACCES);
		return -EACCES;
	}
	if (parent <= 0) {
		WRITE_ONCE(*inode_label(inode), 0);
		return -EOPNOTSUPP;
	}
	xattr = lsm_get_xattr_slot(xattrs, count);
	if (!xattr) {
		log_denial("inherit", inode, *profile(current_cred()), parent, 0,
			   -EACCES);
		return -EACCES;
	}
	xattr->name = "microvisor";
	xattr->value = kasprintf(GFP_NOFS, "data:%d", parent);
	if (!xattr->value)
		return -ENOMEM;
	xattr->value_len = strlen(xattr->value);
	WRITE_ONCE(*inode_label(inode), parent);
	return 0;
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
	int label = READ_ONCE(*inode_label(inode));
	bool trusted = file == bprm->file && uid_eq(inode->i_uid, GLOBAL_ROOT_UID) &&
		!(inode->i_mode & (S_IWGRP | S_IWOTH)) &&
		inode->i_sb->s_user_ns == &init_user_ns &&
		file_mnt_idmap(file) == &nop_mnt_idmap && mnt_may_suid(file->f_path.mnt);
	int next = microvisor_exec(old, label, trusted,
				   !bprm->unsafe && current_user_ns() == &init_user_ns);

	if (next < 0) {
		log_denial("exec", inode, old, label, 0, next);
		return next;
	}
	if (next && next != old) {
		bprm->secureexec = 1;
		bprm->interp_flags |= BINPRM_FLAGS_ENFORCE_NONDUMP;
		bprm->per_clear |= PER_CLEAR_ON_SETID;
	}
	*profile(bprm->cred) = next;
	return 0;
}

static int check_inode(struct inode *inode, struct dentry *entry)
{
	u32 subject = *profile(current_cred());
	int label = effective_label(inode, entry);
	int ret = microvisor_access(subject, label, 0);

	if (ret)
		log_denial("inode access", inode, subject, label, 0, ret);
	return ret;
}

static int check_permission(struct inode *inode, int mask)
{
	return check_inode(inode, NULL);
}

static int check_dentry(struct dentry *dentry)
{
	return check_inode(d_backing_inode(dentry), dentry);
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
	return check_inode(inode, dentry);
}

static int check_entry(struct inode *dir, struct dentry *entry)
{
	return check_dentry(entry);
}

static int check_getxattr(struct dentry *entry, const char *name)
{
	return check_dentry(entry);
}

static int check_label_change(struct dentry *entry, const char *operation)
{
	struct inode *inode;

	if (capable(CAP_SYS_ADMIN))
		return 0;
	inode = d_backing_inode(entry);
	log_denial(operation, inode, *profile(current_cred()),
		   inode ? READ_ONCE(*inode_label(inode)) : INT_MIN, 0, -EPERM);
	return -EPERM;
}

static int check_removexattr(struct mnt_idmap *idmap, struct dentry *entry,
			     const char *name)
{
	if (!strcmp(name, MV_XATTR))
		return check_label_change(entry, "label removal");
	return check_dentry(entry);
}

static int check_setxattr(struct mnt_idmap *idmap, struct dentry *entry,
			  const char *name, const void *value, size_t size, int flags)
{
	if (!strcmp(name, MV_XATTR))
		return check_label_change(entry, "label set");
	return check_dentry(entry);
}

static void store_label(struct dentry *entry, const char *name,
			const void *value, size_t size, int flags)
{
	if (!strcmp(name, MV_XATTR))
		WRITE_ONCE(*inode_label(d_backing_inode(entry)),
			   value ? microvisor_decode(value, size) : INT_MIN);
	(void)flags;
}

static void clear_label(struct dentry *entry, const char *name)
{
	if (!strcmp(name, MV_XATTR))
		WRITE_ONCE(*inode_label(d_backing_inode(entry)), 0);
}

static int check_setacl(struct mnt_idmap *idmap, struct dentry *entry,
			const char *name, struct posix_acl *acl)
{
	return check_dentry(entry);
}

static int check_link(struct dentry *src, struct inode *dir, struct dentry *dst)
{
	struct inode *inode = d_backing_inode(src);
	int directory = effective_label(dir, NULL);
	int incoming = effective_label(inode, src);
	int ret = check_dentry(src);

	if (ret)
		return ret;
	/* An inherited-only label would be lost outside the protected tree. */
	if (incoming > 0 && incoming != directory && !READ_ONCE(*inode_label(inode)))
		ret = -EACCES;
	else
		ret = microvisor_insert(directory, incoming);
	if (ret)
		log_denial("link", inode, *profile(current_cred()), incoming,
			   directory, ret);
	return ret;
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
	struct inode *inode = file_inode(file);
	u32 opener = 0;
	u32 subject = *profile(current_cred());
	int label = effective_label(inode, file->f_path.dentry);
	int ret;

	/* ELF loading can continue after exec_profile's new creds take effect.
	 * As in apparmor_file_open(), __FMODE_EXEC identifies the kernel's
	 * executable file, not a descriptor passed to the new program.
	 */
	if (IS_ENABLED(CONFIG_MICROVISOR_FD) &&
	    !(current->in_execve && (file->f_flags & __FMODE_EXEC)))
		opener = *profile(file->f_cred);

	/* Unlabeled descriptors, such as Wayland shared memory and sockets,
	 * do not carry protected data and must cross profile boundaries.
	 */
	if (label == 0)
		return 0;

	ret = microvisor_access(subject, label, opener);
	if (ret)
		log_denial("file access", inode, subject, label, opener, ret);
	return ret;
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
	u32 subject = *profile(current_cred());
	u32 target = task_profile(child);
	int ret = microvisor_access(subject, 0, target);

	if (ret)
		log_denial("ptrace", NULL, subject, 0, target, ret);
	return ret;
}

static int check_traceme(struct task_struct *parent)
{
	u32 subject = task_profile(parent);
	u32 target = *profile(current_cred());
	int ret = microvisor_access(subject, 0, target);

	if (ret)
		log_denial("traceme", NULL, subject, 0, target, ret);
	return ret;
}
#endif

static struct security_hook_list hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_alloc_security, alloc_label),
	LSM_HOOK_INIT(d_instantiate, load_label),
	LSM_HOOK_INIT(inode_init_security, inherit_label),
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
	LSM_HOOK_INIT(inode_post_setxattr, store_label),
	LSM_HOOK_INIT(inode_removexattr, check_removexattr),
	LSM_HOOK_INIT(inode_post_removexattr, clear_label),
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
