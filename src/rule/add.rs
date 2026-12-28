// SPDX-License-Identifier: MIT

use futures_util::stream::StreamExt;
use netlink_packet_audit::{AuditMessage, RuleMessage};
use netlink_packet_core::{
    NetlinkMessage, NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST,
};

use crate::{try_nl, Error, Handle};

const DEFAULT_ADD_FLAGS: u16 =
    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

/// A request to add an audit rule. This is equivalent to the `auditctl -a`,
/// `auditctl -w` and `auditctl -A` commands.
#[derive(Debug, Clone)]
#[must_use]
pub struct RuleAddRequest {
    handle: Handle,
    message: RuleMessage,
    flags: u16,
}

impl RuleAddRequest {
    pub(crate) fn new(handle: Handle, message: RuleMessage) -> Self {
        RuleAddRequest {
            handle,
            message,
            flags: DEFAULT_ADD_FLAGS,
        }
    }

    /// Override the netlink header flags for this request.
    ///
    /// This replaces the default flags.
    pub fn set_flags(self, flags: u16) -> Self {
        let mut ret = self;
        ret.flags = flags;
        ret
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let RuleAddRequest {
            handle,
            message,
            flags,
        } = self;

        let mut req = NetlinkMessage::from(AuditMessage::AddRule(message));
        req.header.flags = flags;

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

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST,
    };

    use super::DEFAULT_ADD_FLAGS;

    #[test]
    fn default_add_flags_request_create_and_exclusive() {
        assert_eq!(
            DEFAULT_ADD_FLAGS,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
    }
}
