---
cairn: spec
capability: socks5
status: current
---

# SOCKS5

Client-side SOCKS5 `CONNECT` tunnelling (RFC 1928) with username/password authentication (RFC 1929). `BIND`, `UDP ASSOCIATE` and the server side are out of scope.

### Requirement: Method negotiation
`socks5_connect` SHALL open the handshake by offering the no-authentication method, plus the username/password method when credentials are present. It SHALL fail if the proxy returns a version other than `0x05`, selects the no-acceptable-methods sentinel, or selects a method that was not offered.

#### Scenario: Credentials offered, no authentication selected
- **WHEN** `socks5_connect` offers both methods and the proxy selects no authentication
- **THEN** it sends the `CONNECT` request without any sub-negotiation

### Requirement: Username/password authentication
When the proxy selects username/password, `socks5_connect` SHALL run the RFC 1929 sub-negotiation with the caller's `Socks5Credentials` and fail on a rejected status or an auth version other than `0x01`. When the proxy requires authentication but no credentials were provided, it SHALL fail with an authentication-required error rather than proceeding.

### Requirement: Credential redaction
`Socks5Credentials` SHALL hold the password in a `SecretString`, wiped on drop, and redact it from its `Debug` output. The sub-negotiation SHALL be encoded in a buffer sized exactly, so no reallocation leaves a copy of the password behind, and handed to the host, whose it is to wipe.

### Requirement: Credential bounds
`Socks5Credentials::new` SHALL refuse a username or a password outside the 1 to 255 bytes RFC 1929 carries: `UsernameEmpty` or `PasswordEmpty` for an empty one, `UsernameTooLong` or `PasswordTooLong` past 255 bytes.

#### Scenario: A username without a password
- **WHEN** `Socks5Credentials::new` is given the username `user` and an empty password
- **THEN** it fails with `Socks5CredentialsError::PasswordEmpty`

### Requirement: Target addressing
The `CONNECT` request SHALL carry a `Socks5Address`: an IPv4 or IPv6 literal, or a domain name of 1 to 255 bytes that the proxy resolves (socks5h semantics). `Socks5Address::new` SHALL classify a host string, parsing IP literals and otherwise treating it as a domain, and SHALL be the only way to build the domain form: the name is held in a `Socks5Domain` whose content cannot be set from outside the crate.

### Requirement: Reply handling
`socks5_connect` SHALL parse the reply head, fail on a version other than `0x05`, surface a non-zero reply code as a `Socks5Reply`, the failures of RFC 1928 with no variant for success, built by `TryFrom<u8>` (or an unknown-reply error carrying the code outside the RFC 1928 range), and consume the bound address (IPv4, IPv6, or length-prefixed domain) so the bytes past it are the tunnel's. It SHALL report the tunnel open only once it consumed the whole bound address.
