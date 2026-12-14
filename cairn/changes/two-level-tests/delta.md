---
cairn: delta
change: two-level-tests
---

Awaits the owner's confirmation (Q2 of the proposal) before it is folded into spec/testing.md.

## MODIFIED Requirements

### Requirement: Test layout
Unit tests SHALL live in src/, in the `#[cfg(test)] mod tests` closing the file they test, and need no network: the encodings and constructors of a SOCKS5 address (src/rfc1928/address.rs), the RFC 1929 credentials, their checks and their redacted `Debug` (src/rfc1929.rs), the reply codes (src/rfc1928/reply.rs), and the request sum and the handshake future implementing no `Debug` (src/rfc1928/connect.rs). tests/socks5.rs SHALL hold the handshake driven by hand through the public API, sharing the one hand driver of tests/scripted/mod.rs. tests/proxy.rs SHALL hold the integration tests on a real proxy, ignored by default. No item SHALL be made public for a test, and production code SHALL hold no test code.

### Requirement: The scripted host
Renamed "The hand driver". tests/scripted/mod.rs SHALL resume the handshake's pump and answer each request in process, with no socket, peer or host behind it: it SHALL declare its own vocabulary of `NetRead` and `NetWrite`, take the steps `Write`, `Read` and `Fail`, compare writes as bytes (SOCKS5 is binary), and offer `script` returning the output of a coroutine and `run` returning it with the bytes left unread. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A run SHALL fail when a step was never asked.

### Requirement: The live proxy
tests/proxy.sh SHALL spawn, on a private Docker network of subnet 172.30.57.0/24, a 3proxy serving SOCKS5 without authentication on port 1080 and with user `test` and password `secret` on port 1081, and a target sending a fixed banner, reachable by the proxy only, by the name `echo` and at the fixed address 172.30.57.7. tests/proxy.rs SHALL pump the handshake over a blocking `TcpStream`, one byte per read, then read the banner through the tunnel: without authentication, with authentication, with credentials offered to the port without authentication (no sub-negotiation sent), to the IPv4 literal target, with a wrong password, which fails as `AuthRejected` or `Reply(_)`, and to a port the target does not listen on, which fails as `Reply(_)`. The CI job proxy-tests SHALL run them.
