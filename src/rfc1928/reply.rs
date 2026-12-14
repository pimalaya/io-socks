//! # SOCKS5 replies
//!
//! SOCKS5 reply codes ([RFC 1928 §6]).
//!
//! [RFC 1928 §6]: https://www.rfc-editor.org/rfc/rfc1928#section-6

use core::fmt;

/// A failure code of the `REP` field. Success (`0x00`) has no variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socks5Reply {
    /// `0x01` general SOCKS server failure.
    GeneralFailure,
    /// `0x02` connection not allowed by ruleset.
    ConnectionNotAllowed,
    /// `0x03` network unreachable.
    NetworkUnreachable,
    /// `0x04` host unreachable.
    HostUnreachable,
    /// `0x05` connection refused.
    ConnectionRefused,
    /// `0x06` TTL expired.
    TtlExpired,
    /// `0x07` command not supported.
    CommandNotSupported,
    /// `0x08` address type not supported.
    AddressTypeNotSupported,
}

impl fmt::Display for Socks5Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Socks5Reply::GeneralFailure => "general SOCKS server failure",
            Socks5Reply::ConnectionNotAllowed => "connection not allowed by ruleset",
            Socks5Reply::NetworkUnreachable => "network unreachable",
            Socks5Reply::HostUnreachable => "host unreachable",
            Socks5Reply::ConnectionRefused => "connection refused",
            Socks5Reply::TtlExpired => "TTL expired",
            Socks5Reply::CommandNotSupported => "command not supported",
            Socks5Reply::AddressTypeNotSupported => "address type not supported",
        };

        f.write_str(msg)
    }
}

impl TryFrom<u8> for Socks5Reply {
    /// The byte, for success or a code outside RFC 1928.
    type Error = u8;

    /// Gives the byte back for success or an unknown code.
    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            0x01 => Ok(Socks5Reply::GeneralFailure),
            0x02 => Ok(Socks5Reply::ConnectionNotAllowed),
            0x03 => Ok(Socks5Reply::NetworkUnreachable),
            0x04 => Ok(Socks5Reply::HostUnreachable),
            0x05 => Ok(Socks5Reply::ConnectionRefused),
            0x06 => Ok(Socks5Reply::TtlExpired),
            0x07 => Ok(Socks5Reply::CommandNotSupported),
            0x08 => Ok(Socks5Reply::AddressTypeNotSupported),
            byte => Err(byte),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::rfc1928::reply::Socks5Reply;

    #[test]
    fn try_from_covers_rfc_failures() {
        assert_eq!(Socks5Reply::try_from(0x01), Ok(Socks5Reply::GeneralFailure));
        assert_eq!(
            Socks5Reply::try_from(0x08),
            Ok(Socks5Reply::AddressTypeNotSupported)
        );
    }

    #[test]
    fn try_from_gives_back_success_and_unknown_codes() {
        assert_eq!(Socks5Reply::try_from(0x00), Err(0x00));
        assert_eq!(Socks5Reply::try_from(0x09), Err(0x09));
        assert_eq!(Socks5Reply::try_from(0xFF), Err(0xFF));
    }
}
