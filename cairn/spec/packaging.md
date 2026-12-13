---
cairn: spec
capability: packaging
status: current
---

# Packaging

io-socks is an I/O-free library following the Pimalaya crate conventions: a `no_std` handshake with no std side, dual-licensed MIT OR Apache-2.0.

### Requirement: no_std
The crate SHALL be `#![no_std]` unconditionally, pulling in `alloc` for its owned buffers. It SHALL never pull std: no std client, no pump, no feature reaching std.

### Requirement: Features
The crate SHALL have one feature, `client`, on by default, gating the handshake and pulling io-free, io-net, log and secrecy, each without its default features (GUIDELINES cargo-006 and crate-003: the client side is the one exception a feature may gate without changing the crate set). The crate has no server side, no `std` feature, no TLS features and no `vendored` feature. Until io-free and io-net v1.0.0 are published, the crate SHALL take them by `[patch.crates-io]` git pins.

### Requirement: No connection, no decision
The crate SHALL NOT open a connection, negotiate TLS, parse a proxy URL or decide whether a proxy is used. It tunnels a stream the caller already holds; the decision and the URL parsing live in the application's net host (io-net-std), and TLS is negotiated on top of the established tunnel by the caller.

### Requirement: Source layout
The source tree SHALL be organised one module per RFC (GUIDELINES naming-003): `rfc1928` for the protocol (`address`, `connect`, `reply`), `rfc1929` for the username/password credentials. Wire constants SHALL live with the module owning them, `pub(crate)` when another module reads them.

### Requirement: Layout guard
Every file under src/, tests/ and examples/ SHALL open with a `//! # Title` header (GUIDELINES inline-001), order its imports core, alloc, std, third-party, crate (crate-004) and its items consts first, the file's own error next, each type followed by its inherent then its trait impls (crate-010), as the family guard .github/scripts/check-rust-layout.sh checks it.

### Requirement: Feature sets in CI
CI SHALL run the family's shared test workflow, and clippy with `-D warnings` over the default set and `--no-default-features`. The live proxy tests SHALL run in their own job, after tests/proxy.sh brings the proxy up.
