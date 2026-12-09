//! Minimal C declarations from the public Network/Security macOS SDK headers.
use block2::Block;
use dispatch2::{DispatchData, DispatchQueue};
use objc2::runtime::Bool;
use std::ffi::{c_char, c_int, c_void};

pub type Raw = *mut c_void;
pub type CfRaw = *const c_void;
pub type Configure<'a> = Block<dyn Fn(Raw) + 'a>;
pub type VerifyFn = dyn Fn(Raw, Raw, *mut Block<dyn Fn(Bool)>);
pub type Verify = Block<VerifyFn>;
pub type Receive = Block<dyn Fn(*mut DispatchData, Raw, Bool, Raw)>;

#[link(name = "Network", kind = "framework")]
extern "C" {
    pub fn nw_retain(object: Raw) -> Raw;
    pub fn nw_release(object: Raw);
    pub fn nw_endpoint_create_host(host: *const c_char, port: *const c_char) -> Raw;
    pub fn nw_parameters_create_secure_tcp(tls: &Configure<'_>, tcp: &Configure<'_>) -> Raw;
    pub fn nw_parameters_create_quic(quic: &Configure<'_>) -> Raw;
    pub fn nw_parameters_require_interface(parameters: Raw, interface: Raw);
    pub fn nw_parameters_prohibit_interface_type(parameters: Raw, kind: c_int);
    pub fn nw_parameters_set_include_peer_to_peer(parameters: Raw, include: bool);
    pub fn nw_parameters_set_prefer_no_proxy(parameters: Raw, prefer: bool);
    pub fn nw_parameters_set_fast_open_enabled(parameters: Raw, enabled: bool);
    pub fn nw_error_get_error_domain(error: Raw) -> c_int;
    pub fn nw_error_get_error_code(error: Raw) -> c_int;
    pub fn nw_connection_create(endpoint: Raw, parameters: Raw) -> Raw;
    pub fn nw_connection_set_queue(connection: Raw, queue: &DispatchQueue);
    pub fn nw_connection_set_state_changed_handler(
        connection: Raw,
        handler: &Block<dyn Fn(c_int, Raw)>,
    );
    pub fn nw_connection_set_path_changed_handler(connection: Raw, handler: &Block<dyn Fn(Raw)>);
    pub fn nw_connection_start(connection: Raw);
    pub fn nw_connection_cancel(connection: Raw);
    pub fn nw_connection_copy_current_path(connection: Raw) -> Raw;
    pub fn nw_connection_copy_protocol_metadata(connection: Raw, definition: Raw) -> Raw;
    pub fn nw_connection_receive(connection: Raw, minimum: u32, maximum: u32, completion: &Receive);
    pub fn nw_connection_send(
        connection: Raw,
        data: Option<&DispatchData>,
        context: Raw,
        complete: bool,
        completion: &Block<dyn Fn(Raw)>,
    );
    pub static _nw_content_context_default_message: Raw;
    pub static _nw_content_context_final_send: Raw;
    pub fn nw_tls_copy_sec_protocol_options(options: Raw) -> Raw;
    pub fn nw_tls_copy_sec_protocol_metadata(metadata: Raw) -> Raw;
    pub fn nw_protocol_copy_tls_definition() -> Raw;
    pub fn nw_quic_copy_sec_protocol_options(options: Raw) -> Raw;
    pub fn nw_quic_copy_sec_protocol_metadata(metadata: Raw) -> Raw;
    pub fn nw_protocol_copy_quic_definition() -> Raw;
    pub fn nw_quic_set_idle_timeout(options: Raw, timeout: u32);
    pub fn nw_quic_set_initial_max_data(options: Raw, value: u64);
    pub fn nw_quic_set_initial_max_streams_bidirectional(options: Raw, value: u64);
    pub fn nw_quic_set_initial_max_streams_unidirectional(options: Raw, value: u64);
    pub fn nw_quic_set_initial_max_stream_data_bidirectional_local(options: Raw, value: u64);
    pub fn nw_quic_set_initial_max_stream_data_bidirectional_remote(options: Raw, value: u64);
    pub fn nw_quic_set_initial_max_stream_data_unidirectional(options: Raw, value: u64);
    pub fn nw_path_monitor_create() -> Raw;
    pub fn nw_path_monitor_create_with_type(kind: c_int) -> Raw;
    pub fn nw_path_monitor_set_queue(monitor: Raw, queue: &DispatchQueue);
    pub fn nw_path_monitor_set_update_handler(monitor: Raw, handler: &Block<dyn Fn(Raw)>);
    pub fn nw_path_monitor_prohibit_interface_type(monitor: Raw, kind: c_int);
    pub fn nw_path_monitor_start(monitor: Raw);
    pub fn nw_path_monitor_cancel(monitor: Raw);
    pub fn nw_path_get_status(path: Raw) -> c_int;
    pub fn nw_path_enumerate_interfaces(
        path: Raw,
        handler: &Block<dyn Fn(Raw) -> objc2::runtime::Bool>,
    );
    pub fn nw_interface_get_name(interface: Raw) -> *const c_char;
    pub fn nw_interface_get_index(interface: Raw) -> u32;
    pub fn nw_interface_get_type(interface: Raw) -> c_int;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    pub fn sec_release(object: Raw);
    pub fn sec_protocol_options_set_tls_server_name(options: Raw, name: *const c_char);
    pub fn sec_protocol_options_add_tls_application_protocol(options: Raw, alpn: *const c_char);
    pub fn sec_protocol_options_set_verify_block(
        options: Raw,
        verify: &Verify,
        queue: &DispatchQueue,
    );
    pub fn sec_protocol_metadata_copy_negotiated_protocol(metadata: Raw) -> *mut c_char;
    pub fn sec_trust_copy_ref(trust: Raw) -> CfRaw;
    pub fn SecTrustCopyCertificateChain(trust: CfRaw) -> CfRaw;
    pub fn SecCertificateCopyData(certificate: CfRaw) -> CfRaw;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    pub fn CFRelease(object: CfRaw);
    pub fn CFArrayGetCount(array: CfRaw) -> isize;
    pub fn CFArrayGetValueAtIndex(array: CfRaw, index: isize) -> CfRaw;
    pub fn CFDataGetLength(data: CfRaw) -> isize;
    pub fn CFDataGetBytePtr(data: CfRaw) -> *const u8;
}

/// One +1 Network.framework reference. No borrowed pointers escape callbacks.
#[derive(Debug)]
pub struct Object {
    raw: std::ptr::NonNull<c_void>,
    release: unsafe extern "C" fn(Raw),
}
// Network objects are reference counted, thread safe C objects. This wrapper
// never mutates their memory; operations go through the public nw_* API.
unsafe impl Send for Object {}
unsafe impl Sync for Object {}
impl Object {
    /// `raw` must be a +1 Network/Security protocol object, or null.
    pub unsafe fn owned(raw: Raw) -> std::io::Result<Self> {
        Self::with_release(raw, nw_release)
    }
    /// `raw` must be a +1 Security protocol reference, or null.
    pub unsafe fn security_owned(raw: Raw) -> std::io::Result<Self> {
        Self::with_release(raw, sec_release)
    }
    fn with_release(raw: Raw, release: unsafe extern "C" fn(Raw)) -> std::io::Result<Self> {
        std::ptr::NonNull::new(raw)
            .map(|raw| Self { raw, release })
            .ok_or_else(|| std::io::Error::other("apple_native_object_unavailable"))
    }
    pub fn raw(&self) -> Raw {
        self.raw.as_ptr()
    }
}
impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: exactly one release for the +1 reference above.
        unsafe { (self.release)(self.raw()) }
    }
}

/// Preserve POSIX transport errors; Security's TLS domain is an authentication
/// refusal. A borrowed nw_error_t is valid only for the current callback.
pub unsafe fn error_kind(error: Raw) -> std::io::ErrorKind {
    if error.is_null() {
        return std::io::ErrorKind::Other;
    }
    match nw_error_get_error_domain(error) {
        1 => std::io::Error::from_raw_os_error(nw_error_get_error_code(error)).kind(),
        2 => std::io::ErrorKind::NotFound,
        3 => std::io::ErrorKind::InvalidData,
        _ => std::io::ErrorKind::Other,
    }
}
