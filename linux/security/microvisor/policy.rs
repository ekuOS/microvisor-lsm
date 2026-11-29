// SPDX-License-Identifier: GPL-2.0-only

//! Credential labels are profile IDs. Inode labels are positive for data,
//! negative for executables, zero for ordinary files, and MIN for unreadable labels.

use kernel::error::code::EACCES;

// SAFETY: hooks.c passes an initialized buffer of exactly `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn microvisor_decode(value: *const u8, len: usize) -> i32 {
    // SAFETY: The buffer remains live for this call.
    let value = unsafe { core::slice::from_raw_parts(value, len) };
    let (exec, digits) = if let Some(id) = value.strip_prefix(b"exec:") {
        (true, id)
    } else if let Some(id) = value.strip_prefix(b"data:") {
        (false, id)
    } else {
        return i32::MIN;
    };
    if digits.starts_with(b"0") || !digits.iter().all(u8::is_ascii_digit) {
        return i32::MIN;
    }
    match core::str::from_utf8(digits)
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
    {
        Some(id) if exec => -id,
        Some(id) => id,
        None => i32::MIN,
    }
}

// SAFETY: Unique symbol called with credential and inode labels from hooks.c.
#[unsafe(no_mangle)]
extern "C" fn microvisor_exec(old: u32, label: i32, trusted: bool, safe_transition: bool) -> i32 {
    if label == i32::MIN {
        return EACCES.to_errno();
    }
    // Unmarked programs inherit the caller's profile, including descendants
    // launched after intermediate execs.
    if label == 0 {
        return old as i32;
    }
    if label > 0 {
        return 0;
    }
    let next = -label;
    if !trusted || (old != next as u32 && !safe_transition) {
        return EACCES.to_errno();
    }
    next
}

// SAFETY: Unique symbol called by hooks.c; zero target denotes an ordinary credential.
#[unsafe(no_mangle)]
extern "C" fn microvisor_access(subject: u32, label: i32, target: u32) -> i32 {
    if label == i32::MIN
        || (label > 0 && subject != label as u32)
        || (target != 0 && subject != target)
    {
        return EACCES.to_errno();
    }
    0
}

// SAFETY: Unique symbol; hooks.c supplies the parent and incoming inode labels.
#[unsafe(no_mangle)]
extern "C" fn microvisor_insert(directory: i32, incoming: i32) -> i32 {
    if directory == i32::MIN || (directory > 0 && directory != incoming) {
        return EACCES.to_errno();
    }
    0
}
