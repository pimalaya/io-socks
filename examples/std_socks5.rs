//! # SOCKS5 tunnel
//!
//! Tunnels to a target through a SOCKS5 proxy over a blocking `TcpStream`,
//! sends a request and prints the start of the reply. With a proxy on
//! 127.0.0.1:1080 (tests/proxy.sh):
//!
//! ```sh
//! cargo run --example std_socks5 -- 127.0.0.1:1080 example.com 80
//! ```

use core::pin::pin;

use std::{
    env,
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
use io_socks::rfc1928::{address::Socks5Address, connect::socks5_connect};

vocab! {
    Socks, SocksYield, SocksOutput {
        Read(NetRead),
        Write(NetWrite),
    }
}

fn main() {
    env_logger::init();

    let mut args = env::args().skip(1);
    let proxy = args.next().unwrap_or_else(|| "127.0.0.1:1080".into());
    let host = args.next().unwrap_or_else(|| "example.com".into());
    let port: u16 = args
        .next()
        .unwrap_or_else(|| "80".into())
        .parse()
        .expect("target port");

    let mut stream = TcpStream::connect(&proxy).expect("connect to proxy");
    let timeout = Some(Duration::from_secs(60));
    stream.set_read_timeout(timeout).expect("set read timeout");
    stream
        .set_write_timeout(timeout)
        .expect("set write timeout");

    let target = Socks5Address::new(&host, port).expect("build target address");
    let handshake = pin!(socks5_connect(Io::<Socks>::new(), Handle(0), &target, None));

    let mut buffer = ReadBuffer::new(512, 512);
    let mut pump = Pump::<Socks, _, _>::new(handshake, &mut buffer);

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: SocksYield::Read(params),
                mut answer,
            } => {
                let spare = answer.spare(params.handle).expect("read buffer full");

                match stream.read(&mut spare[..1]) {
                    Ok(n) => answer.filled(params.handle, n),
                    Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                }
            }
            PumpState::Yielded {
                request: SocksYield::Write(params),
                answer,
            } => match stream.write_all(&params.bytes) {
                Ok(()) => answer.reply(SocksOutput::Write(Ok(()))),
                Err(err) => answer.fail::<NetWrite>(NetError::failed(err)),
            },
            PumpState::Complete(output) => break output,
        }
    };

    output.expect("socks5 handshake");

    let request = format!("GET / HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream.write_all(request.as_bytes()).expect("write request");

    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).expect("read response");
    print!("{}", String::from_utf8_lossy(&buf[..n]));
}
