//! # Live proxy
//!
//! A real SOCKS5 proxy, spawned by tests/proxy.sh. Each test tunnels to a
//! target and reads its banner, left unread by the handshake.
//!
//! ```sh
//! ./tests/proxy.sh
//! cargo test --test proxy -- --ignored
//! ```

#![cfg(feature = "client")]

use core::pin::pin;

use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use io_net::{NetAnswer, NetError, NetRead, NetWrite};
use io_socks::{
    rfc1928::{
        address::Socks5Address,
        connect::{Socks5ConnectError, socks5_connect},
    },
    rfc1929::Socks5Credentials,
};
use secrecy::SecretString;

const PROXY_HOST: &str = "127.0.0.1";
const TARGET_HOST: &str = "echo";
const TARGET_PORT: u16 = 7;
/// The target's fixed address on the private network of tests/proxy.sh.
const TARGET_IP: &str = "172.30.57.7";
/// A port the target does not listen on.
const CLOSED_PORT: u16 = 9;
const BANNER: &str = "io-socks-tunnel-ok";
const HANDLE: Handle = Handle(0);

vocab! {
    Socks, SocksYield, SocksOutput {
        Read(NetRead),
        Write(NetWrite),
    }
}

/// Connects to a proxy, with a read timeout so a broken tunnel fails.
fn proxy(port: u16) -> TcpStream {
    let tcp = TcpStream::connect((PROXY_HOST, port)).expect("connect to proxy");
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp
}

/// Runs the handshake to the banner target, named, over `tcp`.
fn connect(
    tcp: &mut TcpStream,
    credentials: Option<&Socks5Credentials>,
) -> Result<(), Socks5ConnectError> {
    connect_to(tcp, TARGET_HOST, TARGET_PORT, credentials)
}

/// Runs the handshake to `host` and `port` over `tcp`, one byte per read so
/// the socket stops at the tunnel's first byte.
fn connect_to(
    tcp: &mut TcpStream,
    host: &str,
    port: u16,
    credentials: Option<&Socks5Credentials>,
) -> Result<(), Socks5ConnectError> {
    let target = Socks5Address::new(host, port).unwrap();
    let coroutine = pin!(socks5_connect(
        Io::<Socks>::new(),
        HANDLE,
        &target,
        credentials
    ));

    let mut buffer = ReadBuffer::new(512, 512);
    let mut pump = Pump::<Socks, _, _>::new(coroutine, &mut buffer);

    loop {
        match pump.resume() {
            PumpState::Yielded {
                request: SocksYield::Read(params),
                mut answer,
            } => {
                let spare = answer.spare(params.handle).expect("read buffer full");

                match tcp.read(&mut spare[..1]) {
                    Ok(n) => answer.filled(params.handle, n),
                    Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                }
            }
            PumpState::Yielded {
                request: SocksYield::Write(params),
                answer,
            } => match tcp.write_all(&params.bytes) {
                Ok(()) => answer.reply(SocksOutput::Write(Ok(()))),
                Err(err) => answer.fail::<NetWrite>(NetError::failed(err)),
            },
            PumpState::Complete(output) => break output,
        }
    }
}

/// Asserts the target's banner comes through the tunnel.
fn assert_banner(mut tcp: TcpStream) {
    let mut buf = Vec::new();
    tcp.read_to_end(&mut buf)
        .expect("read banner through tunnel");
    let got = String::from_utf8_lossy(&buf);
    assert_eq!(got.trim(), BANNER, "unexpected banner through tunnel");
}

#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn no_auth() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1080);
    connect(&mut tcp, None).expect("socks5 handshake");
    assert_banner(tcp);
}

#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn auth() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1081);
    let creds = Socks5Credentials::new("test", SecretString::from("secret")).unwrap();
    connect(&mut tcp, Some(&creds)).expect("socks5 auth handshake");
    assert_banner(tcp);
}

/// Some proxies reject the sub-negotiation (`AuthRejected`), others, such
/// as 3proxy, deny the request (`Reply(_)`): both pass.
#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn wrong_credentials() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1081);
    let creds = Socks5Credentials::new("test", SecretString::from("wrong")).unwrap();
    let err = connect(&mut tcp, Some(&creds)).unwrap_err();
    assert!(
        matches!(
            err,
            Socks5ConnectError::AuthRejected | Socks5ConnectError::Reply(_)
        ),
        "expected an auth/authorization failure, got {err:?}"
    );
}

/// An IPv4 literal goes as address type `0x01`, which the proxy connects to
/// as is.
#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn an_ipv4_target_tunnels_through_the_proxy() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1080);
    connect_to(&mut tcp, TARGET_IP, TARGET_PORT, None).expect("socks5 handshake");
    assert_banner(tcp);
}

/// A target refusing the proxy's connection fails the handshake with the
/// proxy's reply code, whichever 3proxy picks.
///
/// Not a name the proxy cannot resolve: 3proxy 0.9.4 answers that one
/// `succeeded` (its internal code 100 maps to reply 0), then closes.
#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn a_target_the_proxy_cannot_reach_fails_with_its_reply() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1080);
    let err = connect_to(&mut tcp, TARGET_IP, CLOSED_PORT, None).unwrap_err();
    assert!(
        matches!(err, Socks5ConnectError::Reply(_)),
        "expected a reply failure, got {err:?}"
    );
}

/// Credentials offered to a proxy serving without authentication: the
/// proxy picks no authentication, no sub-negotiation is sent and the
/// tunnel opens.
#[test]
#[ignore = "requires the proxy via tests/proxy.sh and --ignored"]
fn credentials_offered_to_a_proxy_without_auth_go_unsent() {
    let _ = env_logger::try_init();
    let mut tcp = proxy(1080);
    let creds = Socks5Credentials::new("test", SecretString::from("secret")).unwrap();
    connect(&mut tcp, Some(&creds)).expect("socks5 handshake");
    assert_banner(tcp);
}
