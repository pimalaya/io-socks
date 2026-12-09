//! # SOCKS5
//!
//! SOCKS version 5 ([RFC 1928]): the [`connect`] handshake, its target
//! [`address`] and its [`reply`] codes.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928

pub mod address;
pub mod connect;
pub mod reply;
