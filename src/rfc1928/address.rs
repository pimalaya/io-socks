//! # SOCKS5 address
//!
//! The target address of a SOCKS5 request ([RFC 1928 §5]).
//!
//! [RFC 1928 §5]: https://www.rfc-editor.org/rfc/rfc1928#section-5

use core::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

/// IPv4 address type.
pub(crate) const ATYP_IPV4: u8 = 0x01;
/// Domain-name address type.
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
/// IPv6 address type.
pub(crate) const ATYP_IPV6: u8 = 0x04;

/// Failure building a [`Socks5Address`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5AddressError {
    /// The domain name is empty.
    DomainEmpty,
    /// The domain name exceeds 255 bytes.
    DomainTooLong(usize),
}

impl fmt::Display for Socks5AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DomainEmpty => f.write_str("SOCKS5 domain name is empty"),
            Self::DomainTooLong(n) => write!(f, "SOCKS5 domain name too long: {n} bytes (max 255)"),
        }
    }
}

impl Error for Socks5AddressError {}

/// A SOCKS5 target address. A hostname is resolved by the proxy (socks5h).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5Address {
    /// IPv4 address and port.
    Ipv4(Ipv4Addr, u16),
    /// IPv6 address and port.
    Ipv6(Ipv6Addr, u16),
    /// Domain name and port, resolved by the proxy.
    Domain(Socks5Domain, u16),
}

impl Socks5Address {
    /// An IP literal becomes [`Self::Ipv4`] or [`Self::Ipv6`], anything else
    /// a [`Self::Domain`] of 1 to 255 bytes.
    pub fn new(host: &str, port: u16) -> Result<Socks5Address, Socks5AddressError> {
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => Ok(Socks5Address::Ipv4(ip, port)),
            Ok(IpAddr::V6(ip)) => Ok(Socks5Address::Ipv6(ip, port)),
            Err(_) => {
                if host.is_empty() {
                    return Err(Socks5AddressError::DomainEmpty);
                }

                if host.len() > 255 {
                    return Err(Socks5AddressError::DomainTooLong(host.len()));
                }

                let domain = Socks5Domain(host.to_string());
                Ok(Socks5Address::Domain(domain, port))
            }
        }
    }

    /// Appends `ATYP | DST.ADDR | DST.PORT` to `out`.
    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Socks5Address::Ipv4(ip, port) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Socks5Address::Ipv6(ip, port) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.to_be_bytes());
            }
            Socks5Address::Domain(domain, port) => {
                let name = domain.as_str().as_bytes();
                out.push(ATYP_DOMAIN);
                out.push(name.len() as u8);
                out.extend_from_slice(name);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
}

/// A domain name of 1 to 255 bytes, built by [`Socks5Address::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Domain(String);

impl Socks5Domain {
    /// Returns the domain name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use core::net::Ipv6Addr;

    use alloc::{vec, vec::Vec};

    use crate::rfc1928::address::{Socks5Address, Socks5AddressError};

    fn encode(addr: &Socks5Address) -> Vec<u8> {
        let mut out = Vec::new();
        addr.encode_into(&mut out);
        out
    }

    #[test]
    fn encode_ipv4() {
        assert_eq!(
            encode(&Socks5Address::Ipv4([1, 2, 3, 4].into(), 993)),
            [0x01, 1, 2, 3, 4, 0x03, 0xE1]
        );
    }

    #[test]
    fn encode_domain() {
        assert_eq!(
            encode(&Socks5Address::new("abc", 80).unwrap()),
            [0x03, 0x03, b'a', b'b', b'c', 0x00, 0x50]
        );
    }

    #[test]
    fn encode_ipv6() {
        let addr = Socks5Address::Ipv6(Ipv6Addr::LOCALHOST, 443);
        let mut expected = vec![0x04u8];
        expected.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(encode(&addr), expected);
    }

    #[test]
    fn encode_longest_domain() {
        let host = "a".repeat(255);
        let out = encode(&Socks5Address::new(&host, 80).unwrap());
        assert_eq!(out[1], 255);
        assert_eq!(out.len(), 1 + 1 + 255 + 2);
    }

    #[test]
    fn new_classifies_host() {
        assert!(matches!(
            Socks5Address::new("1.2.3.4", 993),
            Ok(Socks5Address::Ipv4(_, 993))
        ));
        assert!(matches!(
            Socks5Address::new("::1", 25),
            Ok(Socks5Address::Ipv6(_, 25))
        ));
        assert!(matches!(
            Socks5Address::new("imap.example.com", 993),
            Ok(Socks5Address::Domain(_, 993))
        ));
    }

    #[test]
    fn new_rejects_overlong_domain() {
        let host = "a".repeat(256);
        assert_eq!(
            Socks5Address::new(&host, 1),
            Err(Socks5AddressError::DomainTooLong(256))
        );
    }

    #[test]
    fn new_rejects_empty_domain() {
        assert_eq!(
            Socks5Address::new("", 1),
            Err(Socks5AddressError::DomainEmpty)
        );
    }
}
