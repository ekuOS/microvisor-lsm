// SPDX-License-Identifier: GPL-2.0-only

//! Policy callbacks for built-in Linux Security Modules.

use crate::error::Result;

/// Operation passed to the `syslog` LSM hook (the `klogctl` action number).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyslogAction(pub i32);

impl SyslogAction {
    /// Read the log and advance the clear marker (`SYSLOG_ACTION_READ_CLEAR`).
    pub const READ_CLEAR: Self = Self(4);
    /// Advance the clear marker (`SYSLOG_ACTION_CLEAR`).
    pub const CLEAR: Self = Self(5);
}

/// Policy for access to the kernel log.
pub trait SyslogPolicy {
    /// Return `Ok(())` to continue the LSM chain, or an errno to deny the action.
    fn syslog(action: SyslogAction) -> Result;
}

/// Define a C-callable `syslog` hook for a policy. Use a unique symbol name
/// matching the callback declared in the LSM's C registration unit.
#[macro_export]
macro_rules! lsm_syslog_hook {
    ($symbol:ident, $policy:ty) => {
        // SAFETY: The caller supplies a kernel-wide unique symbol for this ABI.
        #[unsafe(no_mangle)]
        extern "C" fn $symbol(action: core::ffi::c_int) -> core::ffi::c_int {
            match <$policy as $crate::lsm::SyslogPolicy>::syslog($crate::lsm::SyslogAction(action)) {
                Ok(()) => 0,
                Err(err) => err.to_errno(),
            }
        }
    };
}
