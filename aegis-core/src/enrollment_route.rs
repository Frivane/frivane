//! A digest-bound enrollment carrier has its own mount, never the traffic mount.
use std::io;

pub const LEGACY_PATH: &str = "/enrollment.v1.Authority/Exchange";

/// `RelaySettings` here is the separately constructed enrollment carrier.
pub fn carrier_path(path: Option<&str>) -> io::Result<&str> {
    match path {
        None => Ok(LEGACY_PATH),
        Some(path) if crate::wire_route::valid(path) && path != LEGACY_PATH => Ok(path),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "enrollment mount rejected",
        )),
    }
}

#[cfg(test)]
#[path = "enrollment_route_tests.rs"]
mod tests;
