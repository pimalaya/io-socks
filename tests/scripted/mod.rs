//! # Hand driver
//!
//! Resumes the handshake's pump and answers each request in process: each
//! request must be the next step of the script. Writes are checked byte for
//! byte, reads get canned bytes, split across reads when the buffer is
//! short. No socket, peer or host stands behind it.

#![allow(dead_code)]

use core::{future::Future, pin::pin};

use std::collections::VecDeque;

use io_free::{
    buffer::{Handle, HostBuffers, ReadBuffer},
    pump::{Pump, PumpState},
    vocab,
};
use io_net::{NetAnswer, NetError, NetRead, NetWrite};

/// The handle every scripted stream has.
pub const HANDLE: Handle = Handle(0);

vocab! {
    Socks, SocksYield, SocksOutput {
        Read(NetRead),
        Write(NetWrite),
    }
}

/// The next request expected, and its answer.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// A write of exactly these bytes.
    Write(&'a [u8]),
    /// A read given these bytes, none meaning EOF.
    Read(&'a [u8]),
    /// A read or a write failing with this error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The coroutine's output.
    pub output: T,
    /// The bytes left unread.
    pub unread: Vec<u8>,
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// As [`script`], also telling the bytes left unread.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut buffer = ReadBuffer::new(4 * 1024, 1024 * 1024);
    let mut steps: VecDeque<_> = steps.iter().cloned().collect();
    let mut carry: Option<&[u8]> = None;

    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Socks, _, _>::new(coroutine, &mut buffer);

    let output = loop {
        let (ask, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => break output,
        };

        let step = carry.take().map(Step::Read).or_else(|| steps.pop_front());

        match (ask, step) {
            (SocksYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
            (SocksYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
            (SocksYield::Write(params), Some(Step::Write(expected))) => {
                assert_eq!(params.bytes, expected, "unexpected write");
                answer.reply(SocksOutput::Write(Ok(())));
            }
            (SocksYield::Read(params), Some(Step::Read(bytes))) => {
                let spare = answer.spare(params.handle).expect("read buffer full");
                let n = bytes.len().min(spare.len());
                spare[..n].copy_from_slice(&bytes[..n]);

                if n < bytes.len() {
                    carry = Some(&bytes[n..]);
                }

                answer.filled(params.handle, n);
            }
            (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
        }
    };

    drop(pump);

    assert!(carry.is_none(), "canned bytes never read");
    let left: Vec<_> = steps.into_iter().collect();
    assert!(left.is_empty(), "steps never asked: {left:?}");

    let unread = buffer.view(HANDLE).data().to_vec();
    Run { output, unread }
}

fn describe(ask: SocksYield) -> String {
    match ask {
        SocksYield::Write(params) => format!("Write({:?})", params.bytes),
        SocksYield::Read(_) => String::from("Read"),
    }
}
