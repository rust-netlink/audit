// SPDX-License-Identifier: MIT

//! This crate provides higher level abstractions for the netlink audit
//! protocol.
//!
//! # Upstream crate re-exports
//!
//! The [`packet`], [`packet_core`], [`proto`] and [`sys`] modules re-export
//! the upstream crates whose types are part of this crate's public API.

mod codec;
pub use crate::codec::NetlinkAuditCodec;

mod connection;
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
pub use crate::connection::new_connection;
pub use crate::connection::{from_socket, new_connection_with_socket};

mod errors;
mod handle;
mod macros;
mod rule;
mod status;

pub use crate::{
    errors::Error,
    handle::Handle,
    rule::{RuleAddRequest, RuleDelRequest, RuleDumpRequest, RuleHandle},
    status::{StatusGetRequest, StatusHandle, StatusSetRequest},
};

pub use netlink_packet_audit as packet;
pub use netlink_packet_audit as packet_audit;
pub use netlink_packet_core as packet_core;
pub use netlink_proto as proto;
pub use netlink_proto::sys;
