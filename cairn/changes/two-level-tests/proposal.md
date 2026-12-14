---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Tests on two levels (GUIDELINES tests-002)

## Why

GUIDELINES tests-002 (ruled 2026-12-14, uncommitted in .github) and the owner's rulings 1 to 9 of io-free cairn/changes/family-two-level-tests leave a crate two levels of tests: unit tests in src/ with no network, a coroutine driven by hand (the peer's bytes in, the bytes it writes out, a failure as an answer), and integration tests in tests/ running production code through the public interface against real implementations (here a 3proxy container). spec/testing.md says every public-API test lives in tests/ beside a "scripted host", so it moves with this change. This proposal is the inventory; it changes no code.

Revised on 2026-12-14 after the correction of the family change: tests/scripted/mod.rs, read again, is a hand driver, not a fake. It resumes a `Pump` over a local `Socks` vocabulary (`NetRead`, `NetWrite`) and answers each yield in process from a list of steps (a write compared byte for byte, canned bytes for a read, an error); no `app!` catalogue, module, host loop or socket stands behind it. The 21 handshake tests through it are H rows: they are unit tests already, and their place (src/rfc1928/connect.rs or tests/) is the family's open question Q6.

## Counts

Pure unit tests in src/, counted only: 6 (src/rfc1928/address.rs 4, src/rfc1929.rs 2).

Classified: 34 tests, all in tests/.

| Category | Count | Where |
| --- | --- | --- |
| D, duplicate | 0 | |
| U, unit | 10 | socks5.rs: address 3, auth 3, reply 2, no_debug 2 |
| H, hand driver in tests/ | 21 | socks5.rs mod connect, through tests/scripted/mod.rs (109 lines) |
| F, fake module | 0 | |
| C, coroutine by hand needed | 0 | |
| P, policy | 0 | |
| G, global instrument | 0 | |
| I, integration (3proxy container) | 3 | proxy.rs 3 |
| K, keep otherwise | 0 | |

Per test binary today (test attributes counted, no build): lib 6, socks5 31, proxy 3 (`#[ignore]`, run by the CI job `proxy-tests` after tests/proxy.sh). After the change, if Q6 moves hand-driver tests to src/: lib 37, proxy 3, the socks5 binary gone. If Q6 keeps them in tests/: lib 16, socks5 21, proxy 3. No test disappears either way.

## Test-only code

Production code: none. Both `#[cfg(test)]` sites (src/rfc1929.rs 103, src/rfc1928/address.rs 109) open the test module closing their file; no item is public for a test.

Fakes in tests/: none.

Test helpers in tests/ (not fakes):

| File | Lines | Count | What | Fate |
| --- | --- | --- | --- | --- |
| tests/scripted/mod.rs | 1-109 | 109 | hand driver: the `Socks` vocabulary, the steps `Write`, `Read`, `Fail`, and `script`/`run`, a `Pump` loop answering each yield in process | per Q6: into the test module of src/rfc1928/connect.rs (its one user), or stays |
| tests/socks5.rs | 496-558 | 63 | `no_debug`: an autoref probe telling whether a type implements `Debug` | moves with its two U tests into the test module of src/rfc1928/connect.rs |
| tests/proxy.rs | 43-106 | 64 | its own `Socks` vocabulary and a blocking pump over a real `TcpStream` to 3proxy | the integration test's host glue, driving real I/O: kept |

## Tables

### tests/socks5.rs, mod connect (H, through tests/scripted/mod.rs, 109 lines)

Every test drives `socks5_connect` of src/rfc1928/connect.rs by hand through `script` or `run`. Their place is Q6.

| Test | Cat. | What it pins |
| --- | --- | --- |
| no_auth_domain_reply_happy_path | H | Handshake without credentials, domain bound address: greeting, `[5,0]`, request, reply. |
| user_pass_ipv4_reply_happy_path | H | RFC 1929 sub-negotiation then IPv4 reply: the credentials written, `[1,0]` read. |
| user_pass_offered_no_auth_selected | H | Credentials offered, no-auth picked: no credentials write. |
| server_requires_auth_without_credentials | H | Failure path: method `0x02` without credentials. |
| no_acceptable_method | H | Failure path: `0xFF`. |
| rejected_auth | H | Failure path: sub-negotiation status non-zero, `AuthRejected`. |
| reply_failure_maps_to_reply_error | H | Failure path: reply code to `Reply(_)`. |
| unexpected_version | H | Failure path: method selection version. |
| unexpected_reply_version | H | Failure path: reply head version. |
| eof_in_method_selection_returns_eof | H | Failure path: EOF answered to the first read. |
| eof_in_reply_tail_returns_eof | H | Failure path: EOF mid reply. |
| short_reply_tail_then_eof_returns_eof | H | A short bound address waits, EOF fails it. |
| messages_split_across_reads_complete | H | Framing by lengths, not reads: reads split byte by byte. |
| bytes_past_the_reply_stay_unread | H | Target bytes left in the buffer (`run` gives them back). |
| ipv6_reply_consumes_its_bound_address | H | IPv6 bound address consumed whole, 16 bytes plus port. |
| unknown_address_type | H | Failure path: address type. |
| unsupported_auth_method | H | Failure path: GSSAPI picked, never offered. |
| unexpected_auth_version | H | Failure path: sub-negotiation version. |
| unknown_reply | H | Failure path: reply code past `0x08`. |
| failed_read_returns_net_error | H | Failure path: a read failing (a reset) ends the handshake (`Step::Fail` on a read). |
| failed_write_returns_before_reading | H | Failure path: a write failing asks no read. |

### tests/socks5.rs, pure tests of public types

None of them duplicates a src/ test: the src/ tests cover the encodings, these the constructors, `Debug` and the reply conversion.

| Test | Cat. | Reason | Target |
| --- | --- | --- | --- |
| address::new_classifies_host | U | Pure constructor. | `Socks5Address::new`, src/rfc1928/address.rs |
| address::new_rejects_overlong_domain | U | Same. | `Socks5Address::new` |
| address::new_rejects_empty_domain | U | Same. | `Socks5Address::new` |
| auth::rejects_overlong_fields | U | Pure constructor. | `Socks5Credentials::new`, src/rfc1929.rs |
| auth::rejects_empty_fields | U | Same. | `Socks5Credentials::new` |
| auth::debug_redacts_password | U | The `Debug` impl. | `Socks5Credentials`'s `Debug`, src/rfc1929.rs |
| reply::try_from_covers_rfc_failures | U | Pure conversion. | `Socks5Reply::try_from`, src/rfc1928/reply.rs |
| reply::try_from_gives_back_success_and_unknown_codes | U | Same. | `Socks5Reply::try_from` |
| no_debug::yield_implements_no_debug | U | A type property: the request sum would print a password. | src/rfc1928/connect.rs test module |
| no_debug::socks5_connect_implements_no_debug | U | A type property of the handshake future. | src/rfc1928/connect.rs test module |

### tests/proxy.rs (I, 3proxy in Docker via tests/proxy.sh, CI job proxy-tests)

| Test | Cat. | Real thing |
| --- | --- | --- |
| no_auth | I | 3proxy without authentication, banner through the tunnel. |
| auth | I | 3proxy with RFC 1929 credentials. |
| wrong_credentials | I | 3proxy refusing a wrong password, `AuthRejected` or `Reply(_)`. |

## Integration gaps (ruling 8)

All on the existing 3proxy container of tests/proxy.sh, run by the CI job proxy-tests:

- A proxy refusing the target: a name 3proxy cannot resolve (or a closed port on the private network) so the real proxy answers a failure code, pinning `Reply(_)` from a real server (today only the hand driver feeds one).
- An IPv4 literal target: the request's address type `0x01` through a real proxy (the integration tests only send a domain, `0x03`); the target container's address read by proxy.sh.
- A proxy offered credentials while serving without authentication (port 1080 with credentials): the real server picking no-auth, pinning that no sub-negotiation is sent (user_pass_offered_no_auth_selected against a real peer).

## Questions for the owner

- Q6 (family): the 21 H tests and tests/scripted/mod.rs move into the test module of src/rfc1928/connect.rs (the helper's one user, so one copy), or stay in tests/. The tasks hold both branches.
- Q2: spec/testing.md is rewritten either way: "Test layout" (public-API tests all in tests/) and "The scripted host" (named a host) replaced by the two levels and, per Q6, the hand driver's place; "The live proxy" kept and extended with the gaps above. Confirm the delta before it is folded.
- Q3: the three gaps are proposed as integration tests on 3proxy; the target refusal depends on 3proxy's reply code for an unresolvable name (`0x04` host unreachable, or `0x01`), so the test would assert `Reply(_)` without a fixed code. Accept, or pin the code 3proxy sends?
