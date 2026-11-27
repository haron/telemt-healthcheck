//! telemt's crypto and protocol modules, compiled from the `telemt` submodule unchanged,
//! so the checker speaks the protocol exactly as the proxy implements it.
#![allow(dead_code, unused_imports, unused_macros, clippy::all)]

#[rustfmt::skip] // telemt's files, not ours to format
#[path = "../../telemt/src/crypto/mod.rs"]
pub mod crypto;
#[rustfmt::skip]
#[path = "../../telemt/src/error.rs"]
pub mod error;
#[rustfmt::skip]
#[path = "../../telemt/src/protocol/mod.rs"]
pub mod protocol;

/// telemt items the checker needs that telemt keeps `pub(crate)`.
pub mod internal {
    use crate::protocol::{framing, tls};

    /// Key share group telemt would answer a ClientHello with; `None` sends the client to masking.
    pub fn key_share_group(client_hello: &[u8]) -> Option<u16> {
        tls::select_server_hello_key_share_group(client_hello)
    }

    /// Payload length from an (Secure) Intermediate frame header, QuickACK bit dropped.
    pub fn intermediate_wire_len(header: [u8; 4]) -> usize {
        framing::parse_intermediate_header(header).wire_len
    }
}
