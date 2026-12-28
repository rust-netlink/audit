// SPDX-License-Identifier: MIT

use netlink_packet_audit::RuleMessage;

use super::{RuleAddRequest, RuleDelRequest, RuleDumpRequest};
use crate::Handle;

#[derive(Debug, Clone)]
pub struct RuleHandle(Handle);

impl RuleHandle {
    pub fn new(handle: Handle) -> Self {
        RuleHandle(handle)
    }

    /// Add an audit rule (equivalent to `auditctl -a`, `auditctl -w` or
    /// `auditctl -A`).
    pub fn add(&self, rule: RuleMessage) -> RuleAddRequest {
        RuleAddRequest::new(self.0.clone(), rule)
    }

    /// Delete the given audit rule (equivalent to `auditctl -d`).
    pub fn del(&self, rule: RuleMessage) -> RuleDelRequest {
        RuleDelRequest::new(self.0.clone(), rule)
    }

    /// Dump the current audit rules (equivalent to `auditctl -l`).
    pub fn dump(&self) -> RuleDumpRequest {
        RuleDumpRequest::new(self.0.clone())
    }
}
