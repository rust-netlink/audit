// SPDX-License-Identifier: MIT

mod codec;
pub use crate::codec::NetlinkAuditCodec;

mod handle;
pub use crate::handle::*;

mod errors;
pub use crate::errors::*;

pub use netlink_packet_audit as packet;
pub mod proto {
    pub use netlink_proto::{
        Connection, ConnectionHandle, NetlinkProtoError as Error,
        NetlinkUnsolicitedStream,
    };
}
pub use netlink_proto::sys;

#[allow(clippy::type_complexity)]
#[cfg(feature = "tokio_socket")]
pub fn new_connection() -> Result<
    (
        proto::Connection<
            packet::AuditMessage,
            sys::TokioSocket,
            NetlinkAuditCodec,
        >,
        Handle,
        proto::NetlinkUnsolicitedStream<packet::AuditMessage>,
    ),
    proto::Error,
> {
    new_connection_with_socket()
}

#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> Result<
    (
        proto::Connection<packet::AuditMessage, S, NetlinkAuditCodec>,
        Handle,
        proto::NetlinkUnsolicitedStream<packet::AuditMessage>,
    ),
    proto::Error,
>
where
    S: sys::AsyncSocket,
{
    let (conn, handle, messages) =
        netlink_proto::new_connection_with_socket_and_codec::<
            packet::AuditMessage,
            S,
            NetlinkAuditCodec,
        >(libc::NETLINK_AUDIT)?;
    Ok((conn, Handle::new(handle), messages))
}
