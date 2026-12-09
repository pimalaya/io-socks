---
cairn: spec
capability: testing
status: current
---

# Testing

### Requirement: Test layout
src/ SHALL hold only the unit tests of private items (the encoding of a SOCKS5 address and of the RFC 1929 credentials); every test going through the public API SHALL live in tests/: tests/socks5.rs (the handshake on the scripted host, the public wire types, the request sum and the handshake future implementing no `Debug`), tests/proxy.rs (a live proxy, ignored by default). No item SHALL be made public for a test.

### Requirement: The scripted host
The scripted host of tests/scripted/mod.rs SHALL declare its own vocabulary of `NetRead` and `NetWrite`, take the steps `Write`, `Read` and `Fail`, compare writes as bytes (SOCKS5 is binary), and offer `script` returning the output of a coroutine and `run` returning it with the bytes left unread. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A run SHALL fail when a step was never asked.

### Requirement: The live proxy
tests/proxy.sh SHALL spawn, on a private Docker network, a 3proxy serving SOCKS5 without authentication on port 1080 and with user `test` and password `secret` on port 1081, and a target sending a fixed banner, reachable by the proxy only, by name. tests/proxy.rs SHALL pump the handshake over a blocking `TcpStream`, one byte per read, then read the banner through the tunnel: without authentication, with authentication, and with a wrong password, which fails as `AuthRejected` or `Reply(_)`.
