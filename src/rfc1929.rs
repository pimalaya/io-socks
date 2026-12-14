//! # SOCKS5 authentication
//!
//! Username/password authentication for SOCKS5 ([RFC 1929]): the
//! credentials [`socks5_connect`] offers and its sub-negotiation.
//!
//! [RFC 1929]: https://www.rfc-editor.org/rfc/rfc1929
//! [`socks5_connect`]: crate::rfc1928::connect::socks5_connect

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use secrecy::{ExposeSecret, SecretString};

/// Version byte of the sub-negotiation, not SOCKS5's own.
pub(crate) const AUTH_VERSION: u8 = 0x01;

/// Failure building [`Socks5Credentials`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Socks5CredentialsError {
    /// The username is empty.
    UsernameEmpty,
    /// The username exceeds 255 bytes.
    UsernameTooLong(usize),
    /// The password is empty.
    PasswordEmpty,
    /// The password exceeds 255 bytes.
    PasswordTooLong(usize),
}

impl fmt::Display for Socks5CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UsernameEmpty => f.write_str("SOCKS5 username empty (min 1 byte)"),
            Self::UsernameTooLong(n) => write!(f, "SOCKS5 username too long: {n} bytes (max 255)"),
            Self::PasswordEmpty => f.write_str("SOCKS5 password empty (min 1 byte)"),
            Self::PasswordTooLong(n) => write!(f, "SOCKS5 password too long: {n} bytes (max 255)"),
        }
    }
}

impl Error for Socks5CredentialsError {}

/// RFC 1929 credentials, the password redacted from [`Debug`].
#[derive(Clone)]
pub struct Socks5Credentials {
    username: String,
    password: SecretString,
}

impl Socks5Credentials {
    /// Each field holds 1 to 255 bytes.
    pub fn new(
        username: &str,
        password: SecretString,
    ) -> Result<Socks5Credentials, Socks5CredentialsError> {
        match username.len() {
            0 => return Err(Socks5CredentialsError::UsernameEmpty),
            len if len > 255 => return Err(Socks5CredentialsError::UsernameTooLong(len)),
            _ => {}
        }

        match password.expose_secret().len() {
            0 => return Err(Socks5CredentialsError::PasswordEmpty),
            len if len > 255 => return Err(Socks5CredentialsError::PasswordTooLong(len)),
            _ => {}
        }

        Ok(Socks5Credentials {
            username: username.to_string(),
            password,
        })
    }

    /// `VER | ULEN | UNAME | PLEN | PASSWD`, sized exactly so no
    /// reallocation leaves a copy of the password behind.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let user = self.username.as_bytes();
        let pass = self.password.expose_secret().as_bytes();

        let mut out = Vec::with_capacity(3 + user.len() + pass.len());
        out.push(AUTH_VERSION);
        out.push(user.len() as u8);
        out.extend_from_slice(user);
        out.push(pass.len() as u8);
        out.extend_from_slice(pass);
        out
    }
}

impl fmt::Debug for Socks5Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Credentials")
            .field("username", &self.username)
            .field("password", &"***")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use secrecy::SecretString;

    use crate::rfc1929::{Socks5Credentials, Socks5CredentialsError};

    #[test]
    fn encode_matches_rfc1929() {
        let creds = Socks5Credentials::new("user", SecretString::from("pass")).unwrap();
        assert_eq!(
            creds.encode(),
            [
                0x01, 0x04, b'u', b's', b'e', b'r', 0x04, b'p', b'a', b's', b's'
            ]
        );
    }

    /// No reallocation leaves a copy of the password behind.
    #[test]
    fn encode_is_sized_exactly() {
        let creds = Socks5Credentials::new("user", SecretString::from("pass")).unwrap();
        let encoded = creds.encode();
        assert_eq!(encoded.capacity(), encoded.len());
    }

    #[test]
    fn rejects_overlong_fields() {
        let long = "x".repeat(256);
        assert!(matches!(
            Socks5Credentials::new(&long, SecretString::from("p")),
            Err(Socks5CredentialsError::UsernameTooLong(256))
        ));
        assert!(matches!(
            Socks5Credentials::new("u", SecretString::from(long)),
            Err(Socks5CredentialsError::PasswordTooLong(256))
        ));
    }

    #[test]
    fn rejects_empty_fields() {
        assert!(matches!(
            Socks5Credentials::new("", SecretString::from("p")),
            Err(Socks5CredentialsError::UsernameEmpty)
        ));
        assert!(matches!(
            Socks5Credentials::new("u", SecretString::from("")),
            Err(Socks5CredentialsError::PasswordEmpty)
        ));
    }

    #[test]
    fn debug_redacts_password() {
        let creds = Socks5Credentials::new("alice", SecretString::from("secret")).unwrap();
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("alice"));
        assert!(!rendered.contains("secret"));
    }
}
