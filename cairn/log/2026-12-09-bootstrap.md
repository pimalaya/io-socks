---
cairn: log
change: bootstrap
landed: 2026-12-09
---

# Bootstrap

Carved out of io-proxy at f10aff8 (branch `coroutine-v2`, never pushed as an io-proxy release), whose history holds this code's past: the SOCKS5 handshake since io-proxy 0.1.0, its move onto io-free, and the reviews of 2026-12-06 to 2026-12-08. io-free's change the-app-catalogue (rulings of 2026-12-09) moves the proxy decision into io-free-hosts' net module and the handshakes to the protocol level: SOCKS5 here, HTTP `CONNECT` into io-http; io-proxy is retired (its change retired-for-io-socks).

The handshake, its address, reply and credential types, and their tests came over unchanged in behaviour. What changed is the shape around them: `socks::v5` became one module per RFC, `rfc1928::{address, connect, reply}` and `rfc1929` for the credentials (GUIDELINES naming-003, as every sibling crate); the `coroutine` module (`ProxyIo`, the `Proxy` vocabulary) gave way to the bound `Yields<NetRead> + Yields<NetWrite>` written on `socks5_connect`, the tests and the example declaring their own vocabulary; the `client` std pump and its error, the `std`, `socks5` and `http` features are gone, leaving `client` alone.

Two scripted tests were added: credentials offered with the proxy selecting no authentication, and a reply head with a wrong version. The client tests of io-proxy (its std pump over a fake stream) did not come over with the pump.

Capabilities recorded: socks5, coroutines, packaging, testing.
