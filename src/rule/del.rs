// SPDX-License-Identifier: MIT

use futures_util::stream::StreamExt;
use netlink_packet_audit::{AuditMessage, RuleMessage};
use netlink_packet_core::{
    NetlinkMessage, NLM_F_ACK, NLM_F_NONREC, NLM_F_REQUEST,
};

use crate::{try_nl, Error, Handle};

/// A request to delete an audit rule. This is equivalent to the `auditctl -d`
/// command.
#[derive(Debug, Clone)]
#[must_use]
pub struct RuleDelRequest {
    handle: Handle,
    message: RuleMessage,
}

impl RuleDelRequest {
    pub(crate) fn new(handle: Handle, message: RuleMessage) -> Self {
        RuleDelRequest { handle, message }
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let RuleDelRequest { handle, message } = self;

        let mut req = NetlinkMessage::from(AuditMessage::DelRule(message));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_NONREC;

        let mut response = handle.request(req)?;
        while let Some(message) = response.next().await {
            try_nl!(message);
        }
        Ok(())
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut RuleMessage {
        &mut self.message
    }
}
