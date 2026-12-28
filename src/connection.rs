// SPDX-License-Identifier: MIT

use std::io;

use netlink_packet_audit::AuditMessage;
use netlink_proto::{sys::AsyncSocket, Connection, NetlinkUnsolicitedStream};

use crate::{Handle, NetlinkAuditCodec};

const NETLINK_AUDIT: i32 = 9;

/// Create a new audit netlink connection using the default socket.
///
/// With the default `tokio_socket` feature this uses Tokio; with
/// `async_io_socket` enabled and `tokio_socket` disabled it uses async-io.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on a best-effort
/// basis. On kernels that support it, errors returned by the handle include
/// the kernel's human-readable error message. Connection creation still
/// succeeds on kernels without extended ACK support.
#[cfg(feature = "tokio_socket")]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<AuditMessage, crate::sys::TokioSocket, NetlinkAuditCodec>,
    Handle,
    NetlinkUnsolicitedStream<AuditMessage>,
)> {
    new_connection_with_socket()
}

/// Create a new audit netlink connection using the default socket.
///
/// With `async_io_socket` enabled and `tokio_socket` disabled this uses
/// async-io.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on a best-effort
/// basis. On kernels that support it, errors returned by the handle include
/// the kernel's human-readable error message. Connection creation still
/// succeeds on kernels without extended ACK support.
#[cfg(all(not(feature = "tokio_socket"), feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<AuditMessage, crate::sys::AsyncIoSocket, NetlinkAuditCodec>,
    Handle,
    NetlinkUnsolicitedStream<AuditMessage>,
)> {
    new_connection_with_socket()
}

/// Create a new audit netlink connection using the specified async socket
/// type.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on the socket on a
/// best-effort basis.
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<AuditMessage, S, NetlinkAuditCodec>,
    Handle,
    NetlinkUnsolicitedStream<AuditMessage>,
)>
where
    S: AsyncSocket,
{
    let (conn, handle, messages) =
        netlink_proto::new_connection_with_socket_and_codec::<
            AuditMessage,
            S,
            NetlinkAuditCodec,
        >(NETLINK_AUDIT)
        .map_err(io::Error::other)?;
    try_enable_ext_ack(&conn);
    Ok((conn, Handle::new(handle), messages))
}

/// Create a new audit netlink connection from an existing socket.
///
/// Extended ACK reporting (`NETLINK_EXT_ACK`) is enabled on the supplied
/// socket on a best-effort basis.
#[allow(clippy::type_complexity)]
pub fn from_socket<S>(
    socket: S,
) -> (
    Connection<AuditMessage, S, NetlinkAuditCodec>,
    Handle,
    NetlinkUnsolicitedStream<AuditMessage>,
)
where
    S: AsyncSocket,
{
    let (conn, handle, messages) = netlink_proto::from_socket_with_codec::<
        AuditMessage,
        S,
        NetlinkAuditCodec,
    >(socket);
    try_enable_ext_ack(&conn);
    (conn, Handle::new(handle), messages)
}

fn try_enable_ext_ack<S>(conn: &Connection<AuditMessage, S, NetlinkAuditCodec>)
where
    S: AsyncSocket,
{
    // Extended ACK reporting makes the kernel append a human-readable error
    // message and details about the offending attribute to NLMSG_ERROR
    // replies. It is a diagnostic aid only: older kernels or other netlink
    // implementations may reject the socket option, so connection setup must
    // still succeed without it.
    if let Err(err) = conn.set_ext_ack(true) {
        log::debug!("failed to enable NETLINK_EXT_ACK: {err}");
    }
}

#[cfg(all(test, feature = "tokio_socket", target_os = "linux"))]
mod tests {
    use netlink_proto::sys::{AsyncSocket, TokioSocket};

    use super::{from_socket, new_connection, NETLINK_AUDIT};

    #[tokio::test]
    async fn connection_constructors_enable_extended_ack() {
        // Extended ACK is best effort. Skip when the running kernel does not
        // expose NETLINK_AUDIT or support the socket option.
        let socket = match <TokioSocket as AsyncSocket>::new(NETLINK_AUDIT) {
            Ok(socket) => socket,
            Err(_) => return,
        };
        if socket.socket_ref().set_ext_ack(true).is_err() {
            return;
        }

        let (connection, _handle, _) = new_connection().unwrap();
        assert!(connection.get_ext_ack().unwrap());

        let socket = <TokioSocket as AsyncSocket>::new(NETLINK_AUDIT).unwrap();
        let (connection, _handle, _) = from_socket(socket);
        assert!(connection.get_ext_ack().unwrap());
    }

    #[tokio::test]
    async fn dropping_connection_closes_handle() {
        // Skip when the running kernel does not expose NETLINK_AUDIT (for
        // example when booted with audit=0).
        if <TokioSocket as AsyncSocket>::new(NETLINK_AUDIT).is_err() {
            return;
        }

        let (connection, handle, _messages) = new_connection().unwrap();
        drop(connection);
        let error = handle.closed().await.unwrap_err();
        assert!(matches!(
            error.as_ref(),
            netlink_proto::NetlinkProtoError::ConnectionClosed
        ));
    }
}
