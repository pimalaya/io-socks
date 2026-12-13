#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]

//! # io-socks
//!
//! The SOCKS5 client handshake ([RFC 1928], [RFC 1929]) as an I/O-free
//! coroutine on [io-free](io_free) and [io-net](io_net): it asks its host to
//! read and write a stream already open to the proxy, and never touches a
//! socket.
//!
//! ## Layout
//!
//! One module per RFC. [`rfc1928`] holds the handshake,
//! [`socks5_connect`](rfc1928::connect::socks5_connect), with its target
//! address and its reply codes; [`rfc1929`] the username and password it
//! offers when given some. Everything sits behind the `client` feature.
//!
//! ## Contract
//!
//! The handshake is bounded by io-net's `NetRead` and `NetWrite` only: the
//! connect to the proxy, the decision to use one, and what runs on the
//! tunnel (TLS, a plaintext protocol) belong to the caller. It consumes its
//! messages by their exact length and stops at the tunnel's first byte,
//! left unread in the host's buffer.
//!
//! ## Secrets
//!
//! The password lives in a `SecretString`, wiped on drop and redacted from
//! `Debug`. Its sub-negotiation is encoded in a buffer sized exactly and
//! handed to the host, the only copy, the host's to wipe.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929

#[cfg(feature = "client")]
extern crate alloc;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc1928;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc1929;
