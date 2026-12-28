// SPDX-License-Identifier: MIT

use std::process;

use netlink_packet_audit::{AuditState, AuditStatus, StatusMessage};

use super::{StatusGetRequest, StatusSetRequest};
use crate::Handle;

#[derive(Debug, Clone)]
pub struct StatusHandle(Handle);

impl StatusHandle {
    pub fn new(handle: Handle) -> Self {
        StatusHandle(handle)
    }

    /// Retrieve the current audit status (equivalent to `auditctl -s`).
    pub fn get(&self) -> StatusGetRequest {
        StatusGetRequest::new(self.0.clone())
    }

    /// Set the audit status.
    ///
    /// The `mask` field of `status` determines which fields are updated.
    pub fn set(&self, status: StatusMessage) -> StatusSetRequest {
        StatusSetRequest::new(self.0.clone(), status)
    }

    /// Enable receiving events in this process.
    ///
    /// This function enables events and sets the PID in a single message.
    ///
    /// This works well if done once in the process life. If however you need
    /// to disable and enable events, you will want to call
    /// [`StatusHandle::set_enabled`] and [`StatusHandle::set_pid`] directly,
    /// so as to handle the errors in a more granular manner.
    pub fn enable_events(&self) -> StatusSetRequest {
        let mut status = StatusMessage::new();
        status.enabled = AuditState::On;
        status.pid = process::id();
        status.mask = AuditStatus::Enabled | AuditStatus::Pid;
        self.set(status)
    }

    /// Set whether to enable the audit daemon or not.
    ///
    /// When enabling the audit daemon with this function, you should ensure
    /// that you set the PID of the current process already with a call to
    /// [`StatusHandle::set_pid`].
    ///
    /// See [`StatusHandle::enable_events`] for a more convenient helper to
    /// enable events in a single call.
    pub fn set_enabled(&self, value: bool) -> StatusSetRequest {
        let mut status = StatusMessage::new();
        status.enabled = if value {
            AuditState::On
        } else {
            AuditState::Off
        };
        status.mask = AuditStatus::Enabled;
        self.set(status)
    }

    /// Set the PID to which audit messages should be addressed.
    ///
    /// You probably want to use either:
    /// - Your own pid, to receive audit events
    /// - 0, to unset the PID restriction, for example when disabling the audit
    ///   connection.
    pub fn set_pid(&self, pid: u32) -> StatusSetRequest {
        let mut status = StatusMessage::new();
        status.pid = pid;
        status.mask = AuditStatus::Pid;
        self.set(status)
    }
}
