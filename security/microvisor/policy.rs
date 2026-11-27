// SPDX-License-Identifier: GPL-2.0-only

//! Profile labels use inode GIDs; a process's Unix groups never grant access.

use kernel::error::code::EACCES;

const DATA: core::ops::Range<u32> = 60000..61000;
const APPLICATION: core::ops::Range<u32> = 61000..62000;

/// Return the new credential label (zero for an ordinary executable) or an errno.
// SAFETY: Unique symbol; hooks.c supplies inode metadata and exec context.
#[unsafe(no_mangle)]
extern "C" fn microvisor_exec(old: u32, group: u32, trusted: bool, safe_transition: bool) -> i32 {
    if !APPLICATION.contains(&group) {
        return 0;
    }
    if !trusted || (old != group && !safe_transition) {
        return EACCES.to_errno();
    }
    group as i32
}

/// A zero opener/target denotes an ordinary, unprotected credential.
// SAFETY: Unique symbol called by hooks.c with three native unsigned GIDs.
#[unsafe(no_mangle)]
extern "C" fn microvisor_access(subject: u32, inode_group: u32, target: u32) -> i32 {
    if DATA.contains(&inode_group) && subject != APPLICATION.start + (inode_group - DATA.start) {
        return EACCES.to_errno();
    }
    if APPLICATION.contains(&target) && subject != target {
        return EACCES.to_errno();
    }
    0
}

/// Protected directories must propagate their label to new inodes. Linking
/// or renaming an existing inode does not change its label.
// SAFETY: Unique symbol; hooks.c supplies the directory and incoming labels.
#[unsafe(no_mangle)]
extern "C" fn microvisor_insert(directory: u32, incoming: u32, inherits: bool) -> i32 {
    if DATA.contains(&directory) && (!inherits || directory != incoming) {
        return EACCES.to_errno();
    }
    0
}
