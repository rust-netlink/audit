// SPDX-License-Identifier: MIT

use futures_util::stream::StreamExt;
use netlink_packet_audit::{AuditMessage, StatusMessage};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};

use crate::{try_nl, Error, Handle};

/// A request to set the audit status. This is equivalent to the `auditctl -e`,
/// `auditctl -b`, `auditctl -r` and `auditctl --backlog_wait_time` commands.
#[derive(Debug, Clone)]
#[must_use]
pub struct StatusSetRequest {
    handle: Handle,
    message: StatusMessage,
}

impl StatusSetRequest {
    pub(crate) fn new(handle: Handle, message: StatusMessage) -> Self {
        StatusSetRequest { handle, message }
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let StatusSetRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(AuditMessage::SetStatus(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;
        while let Some(message) = response.next().await {
            try_nl!(message);
        }
        Ok(())
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut StatusMessage {
        &mut self.message
    }
}
