// SPDX-License-Identifier: GPL-2.0-only

//! Keep syslog callers from clearing the kernel log.

use kernel::lsm::{SyslogAction, SyslogPolicy};
use kernel::prelude::*;

struct PreserveLog;

impl SyslogPolicy for PreserveLog {
    fn syslog(action: SyslogAction) -> Result {
        match action {
            SyslogAction::READ_CLEAR | SyslogAction::CLEAR => Err(EPERM),
            _ => Ok(()),
        }
    }
}

kernel::lsm_syslog_hook!(rust_example_syslog, PreserveLog);
