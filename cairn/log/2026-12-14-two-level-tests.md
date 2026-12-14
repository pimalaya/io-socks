---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Tests on two levels

io-socks follows GUIDELINES tests-002 and the family rulings of 2026-12-14 (io-free cairn/changes/family-two-level-tests). The ten pure tests of public types left tests/socks5.rs for the test modules closing the files they test: the address constructors in src/rfc1928/address.rs, the credentials checks and their redacted `Debug` in src/rfc1929.rs, the reply codes in src/rfc1928/reply.rs, and the two `Debug` probes, with their own vocabulary, in src/rfc1928/connect.rs. The 21 handshake tests stay in tests/socks5.rs over tests/scripted/mod.rs, a hand driver (ruling 10); its docs no longer call it a host. No test was deleted.

Three integration tests join tests/proxy.rs on the 3proxy container: an IPv4 literal target (tests/proxy.sh now gives the target the fixed address 172.30.57.7 on subnet 172.30.57.0/24), a name the proxy cannot resolve failing as `Reply(_)`, and credentials offered to the port without authentication. They are ignored by default and run in the CI job proxy-tests.

The spec delta (spec/testing.md) waits for the owner's confirmation (Q2), and the reply code of the unresolvable name is not pinned (Q3): the change stays active.
