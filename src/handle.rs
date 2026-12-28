// SPDX-License-Identifier: MIT

use std::{future::Future, sync::Arc};

use futures_util::stream::{Stream, StreamExt};
use netlink_packet_core::NetlinkMessage;
use netlink_proto::{sys::SocketAddr, ConnectionHandle, NetlinkProtoError};

use crate::packet::AuditMessage;
use crate::{Error, RuleHandle, StatusHandle};

/// A handle to the netlink connection, used to send and receive netlink
/// messages.
#[derive(Clone, Debug)]
pub struct Handle(ConnectionHandle<AuditMessage>);

impl Handle {
    pub(crate) fn new(conn: ConnectionHandle<AuditMessage>) -> Self {
        Handle(conn)
    }

    /// Send a netlink message, and get the response as a stream of messages.
    pub fn request(
        &self,
        message: NetlinkMessage<AuditMessage>,
    ) -> Result<
        impl Stream<Item = Result<NetlinkMessage<AuditMessage>, Error>>
            + Send
            // `use<>` captures no generic parameters or lifetimes, so the
            // returned stream does not borrow `self`.
            + use<>,
        Error,
    > {
        let stream = self
            .0
            .request(message, SocketAddr::new(0, 0))
            .map_err(Error::NetlinkProtoError)?;
        Ok(stream.map(|result| result.map_err(Error::NetlinkProtoError)))
    }

    /// Resolves once the underlying connection has terminated.
    ///
    /// Yields `Ok(())` after a clean shutdown, or the terminal error that
    /// stopped the connection.
    pub fn closed(
        &self,
    ) -> impl Future<Output = Result<(), Arc<NetlinkProtoError>>>
           + Send
           // `use<>` captures no generic parameters or lifetimes, so the
           // returned future does not borrow `self`.
           + use<> {
        self.0.closed()
    }

    /// Send a message without waiting for a response.
    ///
    /// This is fire-and-forget: the call reports only local encoding and
    /// send failures. Any kernel reply, including `NLMSG_ERROR`, is
    /// forwarded to the connection's unsolicited message stream instead
    /// of being returned here. Use [`Handle::request`] when the caller needs
    /// to observe kernel errors.
    pub fn notify(
        &self,
        msg: NetlinkMessage<AuditMessage>,
    ) -> Result<(), Error> {
        self.0
            .notify(msg, SocketAddr::new(0, 0))
            .map_err(Error::NetlinkProtoError)?;
        Ok(())
    }

    /// Create a new handle, specifically for audit rule requests (equivalent
    /// to `auditctl` rule commands).
    pub fn rule(&self) -> RuleHandle {
        RuleHandle::new(self.clone())
    }

    /// Create a new handle, specifically for audit status requests
    /// (equivalent to `auditctl -s` and `auditctl -e`).
    pub fn status(&self) -> StatusHandle {
        StatusHandle::new(self.clone())
    }
}
