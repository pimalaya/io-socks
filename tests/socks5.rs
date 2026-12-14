//! # SOCKS5
//!
//! The SOCKS5 handshake ([RFC 1928], [RFC 1929]) driven by hand: each read
//! and write it asks answered in process by tests/scripted/mod.rs.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929

#![cfg(feature = "client")]

mod scripted;

mod connect {
    use io_free::io::Io;
    use io_net::NetError;
    use io_socks::{
        rfc1928::{address::Socks5Address, connect::*, reply::Socks5Reply},
        rfc1929::Socks5Credentials,
    };
    use secrecy::SecretString;

    use crate::scripted::{HANDLE, Socks, Step::*, run, script};

    const IO: Io<Socks> = Io::new();

    const GREETING: &[u8] = &[0x05, 0x01, 0x00];

    const GREETING_USER_PASS: &[u8] = &[0x05, 0x02, 0x00, 0x02];

    const AUTH: &[u8] = &[
        0x01, 0x04, b'u', b's', b'e', b'r', 0x04, b'p', b'a', b's', b's',
    ];

    /// The `CONNECT` request to `example.com:993`.
    fn request() -> Vec<u8> {
        let mut request = vec![0x05, 0x01, 0x00, 0x03, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&993u16.to_be_bytes());
        request
    }

    fn target() -> Socks5Address {
        Socks5Address::new("example.com", 993).unwrap()
    }

    fn credentials() -> Socks5Credentials {
        Socks5Credentials::new("user", SecretString::from("pass")).unwrap()
    }

    #[test]
    fn no_auth_domain_reply_happy_path() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x03]),
            Read(&[0x03]),
            Read(&[b'a', b'b', b'c', 0x00, 0x50]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert!(run.unread.is_empty(), "unread: {:?}", run.unread);
    }

    #[test]
    fn user_pass_ipv4_reply_happy_path() {
        let target = Socks5Address::Ipv4([1, 2, 3, 4].into(), 25);
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x01, 0x00]),
            Write(&[0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 25]),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(&[0, 0, 0, 0, 0, 0]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        script(connect, &steps).unwrap();
    }

    /// Credentials offered, the proxy picking no-auth: no sub-negotiation.
    #[test]
    fn user_pass_offered_no_auth_selected() {
        let request = request();
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
        ];

        let target = target();
        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        script(connect, &steps).unwrap();
    }

    #[test]
    fn server_requires_auth_without_credentials() {
        let steps = [Write(GREETING), Read(&[0x05, 0x02])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::AuthRequired),
            "got {err:?}"
        );
    }

    #[test]
    fn no_acceptable_method() {
        let steps = [Write(GREETING), Read(&[0x05, 0xFF])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::NoAcceptableAuthMethod),
            "got {err:?}"
        );
    }

    #[test]
    fn rejected_auth() {
        let target = target();
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x01, 0x01]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        let err = script(connect, &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::AuthRejected),
            "got {err:?}"
        );
    }

    #[test]
    fn reply_failure_maps_to_reply_error() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x04, 0x00, 0x01]),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Reply(Socks5Reply::HostUnreachable)),
            "got {err:?}"
        );
    }

    #[test]
    fn unexpected_version() {
        let steps = [Write(GREETING), Read(&[0x04, 0x00])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnexpectedVersion(0x04)),
            "got {err:?}"
        );
    }

    /// The reply head is checked for its version too, not only the method
    /// selection.
    #[test]
    fn unexpected_reply_version() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x04, 0x00, 0x00, 0x01]),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnexpectedVersion(0x04)),
            "got {err:?}"
        );
    }

    #[test]
    fn eof_in_method_selection_returns_eof() {
        let steps = [Write(GREETING), Read(b"")];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    #[test]
    fn eof_in_reply_tail_returns_eof() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(b""),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    /// A short bound address waits for the rest; the stream ending first
    /// fails it.
    #[test]
    fn short_reply_tail_then_eof_returns_eof() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x01]),
            Read(&[0, 0]),
            Read(b""),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(matches!(err, Socks5ConnectError::Eof), "got {err:?}");
    }

    /// Messages are framed by their lengths, not by the reads.
    #[test]
    fn messages_split_across_reads_complete() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05]),
            Read(&[0x00]),
            Write(&request),
            Read(&[0x05, 0x00]),
            Read(&[0x00, 0x03, 0x03, b'a']),
            Read(&[b'b', b'c', 0x00]),
            Read(&[0x50]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert!(run.unread.is_empty(), "unread: {:?}", run.unread);
    }

    /// The target's bytes after the reply stay unread.
    #[test]
    fn bytes_past_the_reply_stay_unread() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[
                0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, b'*', b' ', b'O', b'K',
            ]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert_eq!(run.unread, b"* OK");
    }

    /// An IPv6 bound address is 16 bytes and a port, consumed whole.
    #[test]
    fn ipv6_reply_consumes_its_bound_address() {
        let request = request();
        let mut reply = vec![0x05, 0x00, 0x00, 0x04];
        reply.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        reply.extend_from_slice(&[0; 12]);
        reply.extend_from_slice(&[0x01, 0xbb, b'*']);
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&reply),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        run.output.unwrap();
        assert_eq!(run.unread, b"*");
    }

    #[test]
    fn unknown_address_type() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0]),
        ];

        let run = run(socks5_connect(IO, HANDLE, &target(), None), &steps);

        let err = run.output.unwrap_err();
        assert!(
            matches!(err, Socks5ConnectError::UnknownAddressType(0x02)),
            "got {err:?}"
        );
        assert_eq!(run.unread, [0, 0, 0, 0, 0, 0]);
    }

    /// GSSAPI (`0x01`) was never offered.
    #[test]
    fn unsupported_auth_method() {
        let steps = [Write(GREETING), Read(&[0x05, 0x01])];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnsupportedAuthMethod(0x01)),
            "got {err:?}"
        );
    }

    #[test]
    fn unexpected_auth_version() {
        let target = target();
        let credentials = credentials();
        let steps = [
            Write(GREETING_USER_PASS),
            Read(&[0x05, 0x02]),
            Write(AUTH),
            Read(&[0x05, 0x00]),
        ];

        let connect = socks5_connect(IO, HANDLE, &target, Some(&credentials));
        let err = script(connect, &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnexpectedAuthVersion(0x05)),
            "got {err:?}"
        );
    }

    /// A reply code past `0x08`, the last RFC 1928 defines.
    #[test]
    fn unknown_reply() {
        let request = request();
        let steps = [
            Write(GREETING),
            Read(&[0x05, 0x00]),
            Write(&request),
            Read(&[0x05, 0x09, 0x00, 0x01]),
        ];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::UnknownReply(0x09)),
            "got {err:?}"
        );
    }

    /// A host failing a read ends the handshake at once with its error.
    #[test]
    fn failed_read_returns_net_error() {
        let steps = [Write(GREETING), Fail(NetError::Interrupted)];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Net(NetError::Interrupted)),
            "got {err:?}"
        );
    }

    /// A failed write never waits for a reply.
    #[test]
    fn failed_write_returns_before_reading() {
        let steps = [Fail(NetError::TimedOut)];

        let err = script(socks5_connect(IO, HANDLE, &target(), None), &steps).unwrap_err();

        assert!(
            matches!(err, Socks5ConnectError::Net(NetError::TimedOut)),
            "got {err:?}"
        );
    }
}
