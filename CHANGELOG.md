# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial release, carved out of the `socks::v5` module of [io-proxy](https://github.com/pimalaya/io-proxy), which is retired: `rfc1928::connect::socks5_connect`, the SOCKS5 `CONNECT` handshake as an io-free coroutine bounded by io-net's `NetRead` and `NetWrite`, on an `io_free::buffer::Handle`, with `Socks5ConnectError`; `rfc1928::address::Socks5Address` and `Socks5Domain`; `rfc1928::reply::Socks5Reply`; `rfc1929::Socks5Credentials`, the optional username and password.

  Coming from io-proxy, `io_proxy::socks::v5::{address, connect, reply}` become `io_socks::rfc1928::{address, connect, reply}` and `io_proxy::socks::v5::auth` becomes `io_socks::rfc1929`. The handshake is bounded by `Yields<NetRead> + Yields<NetWrite>` in place of `coroutine::ProxyIo`, and there is no `client::run`: a host pumps it, as io-net-std does. The `client` feature pulls io-free and io-net, which holds the network requests since io-free's split of 2026-12-13.

[unreleased]: https://github.com/pimalaya/io-socks/compare/root..HEAD
