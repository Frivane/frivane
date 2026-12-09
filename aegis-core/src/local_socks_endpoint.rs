//! Select an OS-assigned free endpoint before publishing private settings.
use crate::SocksSettings;
use std::{io, net::TcpListener};

/// A nonzero port is an explicit choice and is never replaced. Keep the
/// returned reservation while preparing the private output. Activation must still
/// fail visibly if another process takes the port after the guard is dropped.
pub fn reserve(settings: &SocksSettings) -> io::Result<Option<TcpListener>> {
    if settings.listen.port() != 0 {
        return Ok(None);
    }
    if !settings.listen.ip().is_loopback() || !settings.require_loopback {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "automatic SOCKS port requires a loopback listener",
        ));
    }
    TcpListener::bind(settings.listen).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_endpoints_are_free_distinct_and_reserved_until_publication() {
        let settings = crate::Settings::default().socks;
        let first = reserve(&settings).unwrap().unwrap();
        let second = reserve(&settings).unwrap().unwrap();
        let address = first.local_addr().unwrap();
        assert_eq!(address.ip().to_string(), "127.0.0.1");
        assert_ne!(address.port(), 0);
        assert_ne!(address, second.local_addr().unwrap());
        assert!(TcpListener::bind(address).is_err());
        drop(first);
        assert!(TcpListener::bind(address).is_ok());
    }

    #[test]
    fn explicit_port_is_not_replaced_even_when_busy() {
        let mut settings = crate::Settings::default().socks;
        let held = reserve(&settings).unwrap().unwrap();
        settings.listen = held.local_addr().unwrap();
        assert!(reserve(&settings).unwrap().is_none());
        settings.listen = "0.0.0.0:0".parse().unwrap();
        assert!(reserve(&settings).is_err());
    }
}
