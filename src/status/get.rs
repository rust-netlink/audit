// SPDX-License-Identifier: MIT

use futures_util::stream::StreamExt;
use netlink_packet_audit::{AuditMessage, StatusMessage};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};

use crate::{try_audit, Error, Handle};

/// A request to retrieve the audit status. This is equivalent to the
/// `auditctl -s` command.
#[derive(Debug, Clone)]
#[must_use]
pub struct StatusGetRequest {
    handle: Handle,
}

impl StatusGetRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        StatusGetRequest { handle }
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<StatusMessage, Error> {
        let StatusGetRequest { handle } = self;

        let mut req = NetlinkMessage::from(AuditMessage::GetStatus(None));
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

        let mut response = handle.request(req)?;
        let message = response.next().await.ok_or(Error::RequestFailed)?;
        Ok(try_audit!(message, AuditMessage::GetStatus(Some(status)) => status))
    }
}
