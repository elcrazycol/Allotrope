#![allow(clippy::result_unit_err)]
//! Allotrope client library: shared by the `atp` CLI, the desktop helper
//! daemon and the mobile (Android) native bridge.

pub mod client;
pub mod helper;
pub mod node;
pub mod profile;
pub mod proxy_proto;
pub mod server;
pub mod status;
pub mod tun;
