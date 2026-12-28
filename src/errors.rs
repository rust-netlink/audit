// SPDX-License-Identifier: MIT

use std::fmt;

use crate::packet::AuditMessage;
use netlink_packet_core::{ErrorMessage, NetlinkMessage};
use netlink_proto::NetlinkProtoError;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    UnexpectedMessage(NetlinkMessage<AuditMessage>),

    NetlinkError(ErrorMessage),

    RequestFailed,

    NetlinkProtoError(NetlinkProtoError),

    NetlinkDumpError(i32),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMessage(msg) => {
                write!(f, "Received an unexpected message {msg:?}")
            }
            Self::NetlinkError(err) => {
                write!(f, "Received a netlink error message {err}")
            }
            Self::RequestFailed => write!(f, "A netlink request failed"),
            Self::NetlinkProtoError(err) => {
                write!(f, "A netlink protocol error occurred: {err}")
            }
            Self::NetlinkDumpError(code) => {
                write!(f, "A netlink dump failed with code {code}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NetlinkError(err) => Some(err),
            Self::NetlinkProtoError(err) => Some(err),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{ErrorMessage, ExtendedAckAttribute};
    use netlink_proto::NetlinkProtoError;

    use super::Error;

    #[test]
    fn source_exposes_netlink_error() {
        let error =
            Error::NetlinkError(ErrorMessage::new(-22, Vec::new(), Vec::new()));

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn source_exposes_protocol_error() {
        let error =
            Error::NetlinkProtoError(NetlinkProtoError::ConnectionClosed);

        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn display_includes_extended_ack_message() {
        let error = Error::NetlinkError(ErrorMessage::new(
            -22,
            Vec::new(),
            vec![ExtendedAckAttribute::Msg(
                "Invalid prefix length".to_string(),
            )],
        ));

        assert!(error.to_string().ends_with(": Invalid prefix length"));
    }

    #[test]
    fn display_names_dump_error_code() {
        assert_eq!(
            Error::NetlinkDumpError(-19).to_string(),
            "A netlink dump failed with code -19"
        );
    }
}
