// SPDX-License-Identifier: MIT

use futures_util::{
    future::{self, Either},
    stream::{Stream, StreamExt},
    FutureExt,
};
use netlink_packet_audit::{AuditMessage, RuleMessage};
use netlink_packet_core::{NetlinkMessage, NLM_F_DUMP, NLM_F_REQUEST};

use crate::{try_audit, Error, Handle};

/// A request to dump the audit rules. This is equivalent to the `auditctl -l`
/// command.
#[derive(Debug, Clone)]
#[must_use]
pub struct RuleDumpRequest {
    handle: Handle,
}

impl RuleDumpRequest {
    pub(crate) fn new(handle: Handle) -> Self {
        RuleDumpRequest { handle }
    }

    /// Execute the request.
    pub fn execute(
        self,
    ) -> impl Stream<Item = Result<RuleMessage, Error>> + Send + use<> {
        let RuleDumpRequest { handle } = self;

        let mut req = NetlinkMessage::from(AuditMessage::ListRules(None));
        req.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

        match handle.request(req) {
            Ok(response) => Either::Left(response.map(move |msg| {
                Ok(try_audit!(
                    msg,
                    AuditMessage::ListRules(Some(rule)) => rule
                ))
            })),
            Err(e) => Either::Right(
                future::err::<RuleMessage, Error>(e).into_stream(),
            ),
        }
    }
}
