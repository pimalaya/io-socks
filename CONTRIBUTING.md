# Contributing guide

Thank you for investing your time in contributing to I/O SOCKS.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs: it is the architecture document of this crate;
4. the cairn/ folder for the development history and living plans (the Cairn convention: spec/, changes/, log/).

Everything below documents only what differs from the Pimalaya standards.

## Feature matrix

The crate has one feature, `client`, on by default: it gates the handshake and pulls io-free, io-net, log and secrecy. It has no std side, no TLS layer and opens no connection.

```sh
cargo build                          # default: client
cargo build --no-default-features    # empty crate
```

CI runs clippy with `-D warnings` over both sets.

## Integration tests

src/ keeps only the unit tests of private encoders. tests/socks5.rs runs the handshake on the scripted host (tests/scripted/mod.rs). tests/proxy.rs goes through a real proxy: it is `#[ignore]`d and needs Docker.

```sh
./tests/proxy.sh
cargo test --test proxy -- --ignored
```

tests/proxy.sh spawns 3proxy (with and without auth) and a target sending a banner, then prints the ports.
