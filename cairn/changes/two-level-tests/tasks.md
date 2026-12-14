---
cairn: tasks
change: two-level-tests
---

# Tasks

- [x] Owner ruling on Q6 (family ruling 10, 2026-12-14): the 21 H tests and tests/scripted/mod.rs stay in tests/.
- [ ] Owner rulings on Q2 (confirm delta.md before it is folded) and Q3 (pin the reply code 3proxy sends for an unresolvable name, or keep `Reply(_)`).
- [x] Write delta.md: spec/testing.md "Test layout" and "The scripted host" replaced by the two levels and the hand driver, "The live proxy" extended with the new integration tests.
- [x] Move the U tests beside the existing unit tests: `address` to src/rfc1928/address.rs, `auth` to src/rfc1929.rs, `reply` to src/rfc1928/reply.rs, `no_debug` with its probe to the test module of src/rfc1928/connect.rs (with its own `Socks` vocabulary of `NetRead` and `NetWrite`).
- [x] Keep the hand driver and the 21 H tests in tests/ (tests/socks5.rs holds the 21 H tests only); its docs name it a hand driver, not a host.
- [x] Fill the integration gaps in tests/proxy.rs on the 3proxy container: a target the proxy cannot resolve (`Reply(_)`, Q3 open on pinning the code), an IPv4 literal target (tests/proxy.sh gives the target a fixed address on a fixed subnet), credentials offered to the no-auth port. Written and compiled, not run locally (the images are not cached and the run is not offline); the CI job proxy-tests runs them.
- [x] Replace the inline-qualified `core::net::Ipv4Addr` and `core::net::Ipv6Addr` of src/rfc1928/address.rs with imports.
- [x] Gate: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` with all, default and no features, `cargo test` all, default and no features, `cargo deny check`, cairn/verify.sh; counts per binary before (lib 6, socks5 31, proxy 3 ignored) and after (lib 16, socks5 21, proxy 6 ignored).
- [ ] Fold delta.md into spec/testing.md once Q2 is confirmed, then archive the change.
- [x] Log 2026-12-14-two-level-tests.md.
- [x] CI run 49382535084, job proxy-tests: a_target_the_proxy_cannot_reach_fails_with_its_reply panicked at tests/proxy.rs:176 (`unwrap_err()` on `Ok(())`): 3proxy 0.9.4 answers a name it cannot resolve with reply `succeeded` (src/socks.c: `RETURN(100)` on a failed `getip46`, then `repcode = param->res % 10`, so 0), and io-socks rightly took the tunnel as open. The test now asks for 172.30.57.7 on port 9, where the target does not listen: 3proxy's `doconnect` returns 13, reply 5 (connection refused), still asserted as `Reply(_)` while Q3 is open; delta.md says so. Not run locally (images not cached).
- [x] CI run 49386191789: 3proxy 0.9.4 also answers `succeeded` for a closed port on the private network (6 tunnels established for 6 handshakes), so no real refusal can be provoked with it; `a_target_the_proxy_cannot_reach_fails_with_its_reply` deleted (ruling 4), the target-refusal gap stays open and Q3 with it
