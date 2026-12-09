//! Opt-in Network.framework TLS and QUIC. The OS writes all handshake bytes.
//! No Safari qualification, catalog selection, DNS, system proxy or trust store.
#[cfg(test)]
mod client_tests;
mod configuration;
mod ffi;
mod path;
#[cfg(test)]
mod quic_tests;
#[cfg(test)]
mod security_tests;
mod stream;
#[cfg(test)]
mod tests;
mod verify;
#[cfg(test)]
mod wire_tests;

use block2::RcBlock;
use dispatch2::DispatchQueue;
use ffi::{Object, Raw};
use std::{
    ffi::{CStr, CString},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
pub use stream::NativeStream;
use tokio_rustls::rustls::{self, client::danger::ServerCertVerifier, pki_types::ServerName};

/// The native QUIC mode is deliberately separate from the enrolled H3 stack:
/// Apple does not expose Safari's private 0xff080808 transport parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Tls,
    Quic,
}

/// Prepared explicit roots and a physical interface, immutable across dials.
/// Construction does not open a socket. Callers must explicitly inject this
/// connector into the client endpoint transport API; no installed profile opts in.
#[derive(Clone)]
pub struct NativeConnector {
    verifier: Arc<dyn ServerCertVerifier>,
    binding: path::Binding,
}
impl NativeConnector {
    pub fn new(roots: rustls::RootCertStore, interface: &str, index: u32) -> io::Result<Self> {
        let binding = path::Binding::physical(interface, index)?;
        Ok(Self {
            verifier: verify::verifier(roots)?,
            binding,
        })
    }

    #[cfg(test)]
    fn loopback(roots: rustls::RootCertStore) -> io::Result<Self> {
        let interface = CString::new("lo0").unwrap();
        // SAFETY: NUL terminated static interface name; lookup has no mutation.
        let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
        Ok(Self {
            verifier: verify::verifier(roots)?,
            binding: path::Binding {
                name: "lo0".into(),
                index,
                loopback: true,
            },
        })
    }

    /// One bounded dial; dropping the future cancels both the path monitor and
    /// connection. The endpoint must be a numeric IP, and SNI is independent.
    pub async fn open(
        &self,
        endpoint: SocketAddr,
        name: ServerName<'static>,
        protocol: Protocol,
    ) -> io::Result<NativeStream> {
        if endpoint.port() == 0
            || endpoint.ip().is_unspecified()
            || endpoint.ip().is_multicast()
            || matches!(endpoint.ip(), std::net::IpAddr::V4(v4) if v4.is_broadcast())
            || (endpoint.ip().is_loopback() != self.binding.loopback)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "apple_native_endpoint_refused",
            ));
        }
        tokio::time::timeout(Duration::from_secs(15), async {
            let queue = DispatchQueue::new("aegis-native-outer", None);
            let interface = self.binding.resolve(&queue).await?;
            let connection = self.start(endpoint, name, protocol, queue, interface)?;
            let alpn = connection.ready().await?;
            Ok(NativeStream { connection, alpn })
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "apple_native_connect_timeout"))?
    }

    fn start(
        &self,
        endpoint: SocketAddr,
        name: ServerName<'static>,
        protocol: Protocol,
        queue: dispatch2::DispatchRetained<DispatchQueue>,
        interface: Object,
    ) -> io::Result<Arc<stream::Connection>> {
        let shared = Arc::new(Mutex::new(stream::Shared::default()));
        let parameters = configuration::parameters(
            self.verifier.clone(),
            shared.clone(),
            &name,
            protocol,
            &queue,
        )?;
        let host = CString::new(endpoint.ip().to_string()).expect("numeric IP");
        let port = CString::new(endpoint.port().to_string()).expect("numeric port");
        // SAFETY: parameter mutations precede creation; endpoint strings are copied.
        let connection = unsafe {
            ffi::nw_parameters_require_interface(parameters.raw(), interface.raw());
            if !self.binding.loopback {
                ffi::nw_parameters_prohibit_interface_type(parameters.raw(), 0);
                ffi::nw_parameters_prohibit_interface_type(parameters.raw(), 4);
            }
            ffi::nw_parameters_set_include_peer_to_peer(parameters.raw(), false);
            ffi::nw_parameters_set_prefer_no_proxy(parameters.raw(), true);
            ffi::nw_parameters_set_fast_open_enabled(parameters.raw(), false);
            let endpoint =
                Object::owned(ffi::nw_endpoint_create_host(host.as_ptr(), port.as_ptr()))?;
            Object::owned(ffi::nw_connection_create(endpoint.raw(), parameters.raw()))?
        };
        let connection = Arc::new(stream::Connection {
            raw: connection,
            shared,
            binding: self.binding.clone(),
            _queue: queue,
        });
        install_handlers(&connection, protocol);
        Ok(connection)
    }
}

pub(super) fn offered(protocol: Protocol) -> &'static [&'static str] {
    match protocol {
        Protocol::Tls => &["h2", "http/1.1"],
        Protocol::Quic => &["h3"],
    }
}

fn install_handlers(connection: &Arc<stream::Connection>, protocol: Protocol) {
    let weak = Arc::downgrade(connection);
    let state = RcBlock::new(move |state: i32, error: Raw| {
        let Some(c) = weak.upgrade() else {
            return;
        };
        match state {
            1 => {
                // NW can report a refused dial as waiting. These are terminal
                // attempt errors; only a temporarily missing path may wait.
                let kind = unsafe { ffi::error_kind(error) };
                if matches!(
                    kind,
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::InvalidData
                        | io::ErrorKind::PermissionDenied
                        | io::ErrorKind::InvalidInput
                        | io::ErrorKind::NotFound
                ) {
                    c.fail(kind);
                }
            }
            3 => {
                // SAFETY: +1 live connection and copied path/metadata references.
                let result = unsafe { ready_checks(&c, protocol) };
                match result {
                    Some(alpn) => c.became_ready(alpn),
                    None => c.fail(io::ErrorKind::InvalidData),
                }
            }
            // SAFETY: the error is borrowed from this state callback.
            4 => c.fail(unsafe { ffi::error_kind(error) }),
            // waiting/preparing remain bounded by the original deadline.
            _ => {}
        }
    });
    let weak = Arc::downgrade(connection);
    let path = RcBlock::new(move |path: Raw| {
        let Some(c) = weak.upgrade() else {
            return;
        };
        let ready = c.lock().ready;
        // SAFETY: path is borrowed for this callback.
        if ready && !unsafe { path::matches(path, &c.binding) } {
            c.fail(io::ErrorKind::NotConnected);
        }
    });
    // SAFETY: NW copies handlers; both capture Weak, preventing reference cycles.
    unsafe {
        ffi::nw_connection_set_queue(connection.raw.raw(), &connection._queue);
        ffi::nw_connection_set_state_changed_handler(connection.raw.raw(), &state);
        ffi::nw_connection_set_path_changed_handler(connection.raw.raw(), &path);
        ffi::nw_connection_start(connection.raw.raw());
    }
}

unsafe fn ready_checks(connection: &stream::Connection, protocol: Protocol) -> Option<Vec<u8>> {
    if !connection.lock().verified {
        return None;
    }
    let path = Object::owned(ffi::nw_connection_copy_current_path(connection.raw.raw())).ok()?;
    if !path::matches(path.raw(), &connection.binding) {
        return None;
    }
    let definition = Object::owned(match protocol {
        Protocol::Tls => ffi::nw_protocol_copy_tls_definition(),
        Protocol::Quic => ffi::nw_protocol_copy_quic_definition(),
    })
    .ok()?;
    let metadata = Object::owned(ffi::nw_connection_copy_protocol_metadata(
        connection.raw.raw(),
        definition.raw(),
    ))
    .ok()?;
    let sec = Object::security_owned(match protocol {
        Protocol::Tls => ffi::nw_tls_copy_sec_protocol_metadata(metadata.raw()),
        Protocol::Quic => ffi::nw_quic_copy_sec_protocol_metadata(metadata.raw()),
    })
    .ok()?;
    let alpn = ffi::sec_protocol_metadata_copy_negotiated_protocol(sec.raw());
    if alpn.is_null() {
        return None;
    }
    let bytes = CStr::from_ptr(alpn).to_bytes().to_vec();
    libc::free(alpn.cast());
    offered(protocol)
        .iter()
        .any(|p| p.as_bytes() == bytes)
        .then_some(bytes)
}

impl aegis_web_carrier::OuterTls for NativeConnector {
    fn connect(
        &self,
        _: ServerName<'static>,
        _: tokio::net::TcpStream,
    ) -> aegis_web_carrier::OuterConnect<'_> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "apple_native_requires_endpoint_dial",
            ))
        })
    }
    fn connect_endpoint(
        &self,
        endpoint: SocketAddr,
        name: ServerName<'static>,
    ) -> aegis_web_carrier::OuterConnect<'_> {
        Box::pin(async move {
            let stream = self.open(endpoint, name, Protocol::Tls).await?;
            let alpn = Some(stream.alpn_protocol().to_vec());
            Ok((Box::new(stream) as aegis_web_carrier::OuterStream, alpn))
        })
    }
}
