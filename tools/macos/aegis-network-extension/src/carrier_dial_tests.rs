use super::*;

#[test]
fn protection_and_configuration_errors_never_allow_another_server() {
    for kind in [
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput,
        io::ErrorKind::Unsupported,
        io::ErrorKind::Other,
    ] {
        assert_eq!(dial_error_signal(&io::Error::from(kind)), None);
    }
}

#[test]
fn unreachable_or_refused_dials_have_only_pre_authentication_network_signals() {
    for kind in [
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::NotConnected,
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::TimedOut,
    ] {
        assert!(dial_error_signal(&io::Error::from(kind))
            .unwrap()
            .pre_auth());
    }
}
