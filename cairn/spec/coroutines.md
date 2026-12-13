---
cairn: spec
capability: coroutines
status: current
---

# Coroutines

The handshake is an I/O-free coroutine: an `async fn` on io-free that asks its host, through io-net's requests, to read and write on a stream instead of performing I/O itself. The host owns the socket and answers the requests, whatever the runtime (blocking, async, in-memory tests). The crate ships no vocabulary and no pump: the caller's vocabulary and host run it.

### Requirement: Coroutine contract
`socks5_connect` SHALL be an `async fn` coroutine on io-free taking a vocabulary token (`Io<V>`) and the `Handle` of a stream the host opened to the proxy, bounded by `V: Yields<NetRead> + Yields<NetWrite>` (io-net's requests) and nothing else. It SHALL ask no connect, no TLS upgrade and no close: the connect to the proxy, the decision to use one, and what runs on the tunnel are the caller's. It SHALL return `Result<(), Socks5ConnectError>`.

### Requirement: End of stream
A stream ending before the handshake is complete SHALL fail it with `Socks5ConnectError::Eof`. A read bringing fewer bytes than a message's framing needs SHALL neither fail nor complete the handshake: the coroutine reads again until it holds them, and never reports the tunnel open before it consumed the whole reply.

#### Scenario: The proxy closes after the reply head
- **WHEN** `socks5_connect` read a reply head announcing an IPv4 bound address and the stream ends
- **THEN** it returns `Socks5ConnectError::Eof`

#### Scenario: A short bound address
- **WHEN** `socks5_connect` reads 2 of the 6 bytes of an IPv4 bound address, then the stream ends
- **THEN** it returns `Socks5ConnectError::Eof`, never success

### Requirement: Yield redaction
The request sum of a vocabulary running the handshake and the future of `socks5_connect` SHALL implement no `Debug`, so no request or handshake in flight prints the bytes it writes, credentials included: they leave the coroutine only in the write the host performs. A test SHALL guard it, failing if io-free's request sums (its `vocab!` macro) ever gain a `Debug`.

### Requirement: No over-read
The coroutine SHALL consume exactly the bytes of its handshake, each message by its exact length, whatever the reads brought. The bytes past the handshake SHALL stay unread in the host's buffer, the target's first byte first, for whatever runs next on the stream. A host whose buffer dies with the handshake SHALL read one byte per read, so the socket itself is left at the target's first byte.

#### Scenario: Tunnel bytes in the read of the reply
- **WHEN** one read brings the success reply and the target's first bytes
- **THEN** `socks5_connect` completes and those bytes are unread in the host's buffer

### Requirement: Network failures
A host failing a read or a write SHALL fail the handshake at once with `Socks5ConnectError::Net`, the host's `NetError` kept whole as its source. An interruption (`NetError::Interrupted`) SHALL be returned the same way, never absorbed: the stream is then mid-handshake, for its host to close. A write failing SHALL end the handshake before any read.

#### Scenario: A read interrupted
- **WHEN** the host answers the read of the method selection `NetError::Interrupted`
- **THEN** `socks5_connect` returns `Socks5ConnectError::Net(NetError::Interrupted)` at once
