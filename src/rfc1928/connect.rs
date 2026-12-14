//! # SOCKS5 CONNECT
//!
//! The SOCKS5 `CONNECT` handshake ([RFC 1928], [RFC 1929] auth). Each
//! message is consumed by its exact length, the reply's bound address
//! included.
//!
//! [RFC 1928]: https://www.rfc-editor.org/rfc/rfc1928
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929

use core::{error::Error, fmt};

use alloc::{vec, vec::Vec};

use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::{NetAsk, NetError, NetRead, NetWrite};
use log::{debug, trace};

use crate::{
    rfc1928::{
        address::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, Socks5Address},
        reply::Socks5Reply,
    },
    rfc1929::{AUTH_VERSION, Socks5Credentials},
};

/// Protocol version byte.
const VERSION: u8 = 0x05;
/// Reserved byte.
const RSV: u8 = 0x00;
/// `CONNECT` command.
const CMD_CONNECT: u8 = 0x01;
/// No-authentication method.
const METHOD_NO_AUTH: u8 = 0x00;
/// Username/password authentication method (RFC 1929).
const METHOD_USER_PASS: u8 = 0x02;
/// The proxy accepts none of the offered methods.
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

/// SOCKS5 `CONNECT` handshake failures.
#[derive(Clone, Debug)]
pub enum Socks5ConnectError {
    /// The proxy replied a version other than `0x05`.
    UnexpectedVersion(u8),
    /// The proxy accepted none of the offered methods.
    NoAcceptableAuthMethod,
    /// The proxy selected a method that was not offered.
    UnsupportedAuthMethod(u8),
    /// The proxy asked for credentials and none were given.
    AuthRequired,
    /// The sub-negotiation replied a version other than `0x01`.
    UnexpectedAuthVersion(u8),
    /// The proxy rejected the credentials.
    AuthRejected,
    /// The proxy refused the `CONNECT`.
    Reply(Socks5Reply),
    /// The proxy replied a code outside RFC 1928.
    UnknownReply(u8),
    /// The reply holds an unknown address type.
    UnknownAddressType(u8),
    /// The stream ended mid-handshake.
    Eof,
    /// The host failed a read or a write.
    Net(NetError),
}

impl fmt::Display for Socks5ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SOCKS5 connect failed: ")?;

        match self {
            Self::UnexpectedVersion(v) => {
                write!(f, "proxy returned version {v:#04x}, expected 0x05")
            }
            Self::NoAcceptableAuthMethod => {
                f.write_str("proxy rejected all offered authentication methods")
            }
            Self::UnsupportedAuthMethod(m) => {
                write!(
                    f,
                    "proxy selected unsupported authentication method {m:#04x}"
                )
            }
            Self::AuthRequired => {
                f.write_str("proxy requires authentication but no credentials were provided")
            }
            Self::UnexpectedAuthVersion(v) => {
                write!(
                    f,
                    "invalid auth sub-negotiation version {v:#04x}, expected 0x01"
                )
            }
            Self::AuthRejected => f.write_str("proxy rejected the username/password credentials"),
            Self::Reply(reply) => write!(f, "{reply}"),
            Self::UnknownReply(code) => write!(f, "proxy returned unknown reply code {code:#04x}"),
            Self::UnknownAddressType(atyp) => {
                write!(f, "proxy returned unknown address type {atyp:#04x}")
            }
            Self::Eof => f.write_str("reached unexpected EOF"),
            Self::Net(_) => f.write_str("network request failed"),
        }
    }
}

impl Error for Socks5ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for Socks5ConnectError {
    /// The end of the stream is [`Self::Eof`], any other failure
    /// [`Self::Net`].
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// Opens a tunnel to `target` through the proxy behind `handle`.
///
/// Offers no authentication, plus username/password when `credentials` are
/// given. The sub-negotiation holding the password is the only copy, the
/// host's to wipe. After an error, close the stream.
pub async fn socks5_connect<V>(
    io: Io<V>,
    handle: Handle,
    target: &Socks5Address,
    credentials: Option<&Socks5Credentials>,
) -> Result<(), Socks5ConnectError>
where
    V: Yields<NetRead> + Yields<NetWrite>,
{
    debug!("run socks5 connect handshake");

    trace!("offering method negotiation");
    io.write_owned(handle, socks5_greeting(credentials.is_some()))
        .await?;

    let [version, method] = socks5_read::<V, 2>(io, handle).await?;

    if version != VERSION {
        return Err(Socks5ConnectError::UnexpectedVersion(version));
    }

    match method {
        METHOD_NO_AUTH => {
            trace!("proxy selected no-auth");
        }
        METHOD_USER_PASS => {
            let Some(credentials) = credentials else {
                return Err(Socks5ConnectError::AuthRequired);
            };

            trace!("proxy selected username/password auth");
            io.write_owned(handle, credentials.encode()).await?;

            let [version, status] = socks5_read::<V, 2>(io, handle).await?;

            if version != AUTH_VERSION {
                return Err(Socks5ConnectError::UnexpectedAuthVersion(version));
            }

            if status != 0 {
                return Err(Socks5ConnectError::AuthRejected);
            }

            trace!("username/password auth accepted");
        }
        METHOD_NO_ACCEPTABLE => {
            return Err(Socks5ConnectError::NoAcceptableAuthMethod);
        }
        other => {
            return Err(Socks5ConnectError::UnsupportedAuthMethod(other));
        }
    }

    trace!("requesting connect to target");
    io.write_owned(handle, socks5_request(target)).await?;

    let [version, rep, _rsv, atyp] = socks5_read::<V, 4>(io, handle).await?;

    if version != VERSION {
        return Err(Socks5ConnectError::UnexpectedVersion(version));
    }

    if rep != 0 {
        return Err(match Socks5Reply::try_from(rep) {
            Ok(reply) => Socks5ConnectError::Reply(reply),
            Err(code) => Socks5ConnectError::UnknownReply(code),
        });
    }

    let tail = match atyp {
        ATYP_IPV4 => 4 + 2,
        ATYP_IPV6 => 16 + 2,
        ATYP_DOMAIN => {
            let [len] = socks5_read::<V, 1>(io, handle).await?;
            len as usize + 2
        }
        other => {
            return Err(Socks5ConnectError::UnknownAddressType(other));
        }
    };

    socks5_skip(io, handle, tail).await?;

    debug!("socks5 tunnel established");
    Ok(())
}

/// `VER | NMETHODS | METHODS`: no-auth, plus username/password if asked.
fn socks5_greeting(user_pass: bool) -> Vec<u8> {
    if user_pass {
        vec![VERSION, 2, METHOD_NO_AUTH, METHOD_USER_PASS]
    } else {
        vec![VERSION, 1, METHOD_NO_AUTH]
    }
}

/// `VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT`.
fn socks5_request(target: &Socks5Address) -> Vec<u8> {
    let mut out = vec![VERSION, CMD_CONNECT, RSV];
    target.encode_into(&mut out);
    out
}

/// Consumes exactly the next `N` bytes.
async fn socks5_read<V, const N: usize>(
    io: Io<V>,
    handle: Handle,
) -> Result<[u8; N], Socks5ConnectError>
where
    V: Yields<NetRead>,
{
    let bytes = io
        .read_until(handle, |mut view| {
            let bytes = <[u8; N]>::try_from(view.data().get(..N)?).ok()?;
            view.consume(N);
            Some(bytes)
        })
        .await?;

    Ok(bytes)
}

/// Skips exactly the next `n` bytes.
async fn socks5_skip<V>(io: Io<V>, handle: Handle, n: usize) -> Result<(), Socks5ConnectError>
where
    V: Yields<NetRead>,
{
    io.read_until(handle, |mut view| {
        let whole = view.data().len() >= n;
        whole.then(|| view.consume(n))
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use core::{fmt::Debug, marker::PhantomData};

    use io_free::{buffer::Handle, io::Io, vocab};
    use io_net::{NetError, NetRead, NetWrite};
    use secrecy::SecretString;

    use crate::{
        rfc1928::{address::Socks5Address, connect::socks5_connect},
        rfc1929::Socks5Credentials,
    };

    vocab! {
        Socks, SocksYield, SocksOutput {
            Read(NetRead),
            Write(NetWrite),
        }
    }

    /// Tells whether `T` implements [`Debug`] by autoref specialization:
    /// `probe.debug()` picks [`ProbeDebug`] when it applies, else
    /// [`ProbeOther`].
    struct Probe<T: ?Sized>(PhantomData<T>);

    impl<T> Probe<T> {
        /// The probe of an unnamed type, from a value.
        fn of(_: &T) -> Self {
            Self(PhantomData)
        }
    }

    trait ProbeDebug {
        fn debug(&self) -> bool {
            true
        }
    }

    impl<T: ?Sized + Debug> ProbeDebug for Probe<T> {}

    trait ProbeOther {
        fn debug(&self) -> bool {
            false
        }
    }

    impl<T: ?Sized> ProbeOther for &Probe<T> {}

    /// The request sum would print the bytes of a write, the password's
    /// included.
    #[test]
    fn yield_implements_no_debug() {
        let probe = &Probe::<NetError>(PhantomData);
        assert!(probe.debug());

        let probe = &Probe::<SocksYield>(PhantomData);
        assert!(!probe.debug());
    }

    #[test]
    fn socks5_connect_implements_no_debug() {
        let io: Io<Socks> = Io::new();
        let target = Socks5Address::new("example.com", 993).unwrap();
        let credentials = Socks5Credentials::new("user", SecretString::from("pass")).unwrap();
        let connect = socks5_connect(io, Handle(0), &target, Some(&credentials));

        let probe = &Probe::of(&connect);
        assert!(!probe.debug());
    }
}
