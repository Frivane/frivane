#![allow(unsafe_code)]

#[path = "lifecycle_ffi.rs"]
mod lifecycle;

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::Arc;

use base64::Engine;
use serde::Deserialize;

use crate::error::{ErrorCode, ProvisionError};
use crate::install::{self, InstallRequest, OfferedPackages};
use crate::preflight::{Choice, ExistingIntent, ExistingKind};
use crate::profile::{Carriers, ProductMode};
use crate::secret::SecretString;
use crate::text::{Lang, Stage};

struct Callbacks {
    confirm: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    progress: Option<extern "C" fn(i32, *const c_char, *const c_char, *mut c_void)>,
    choose: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
}

unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}

#[derive(Deserialize)]
struct RequestJson {
    #[serde(default)]
    adopt_legacy_package_state: bool,
    #[serde(default)]
    device_name: Option<String>,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    user: String,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default)]
    device_id: String,
    #[serde(default = "default_mode")]
    product_mode: String,
    #[serde(default = "default_relay")]
    relay_port: u16,
    #[serde(default = "default_enroll")]
    enroll_port: u16,
    #[serde(default)]
    advertise: Option<String>,
    #[serde(default = "default_lang")]
    lang: String,
    #[serde(default = "default_existing")]
    existing: String,
    #[serde(default)]
    lab_fault: Option<String>,
    #[serde(default)]
    invite_only: bool,
    #[serde(default)]
    confirm_remove: bool,
    /// `tcp-only` or `quic`. Absent: a new server offers enrolled QUIC and
    /// an update keeps what the installed profile offers.
    #[serde(default)]
    carriers: Option<String>,
}

fn default_port() -> u16 {
    22
}
fn default_relay() -> u16 {
    443
}
fn default_enroll() -> u16 {
    9445
}
fn default_mode() -> String {
    "full-wide-tun".into()
}
fn default_lang() -> String {
    "en".into()
}
fn default_existing() -> String {
    "ask".into()
}

/// Install on a VPS. Do not call this from a thread already running a Tokio runtime.
/// Password, key, and passphrase are wiped before this function returns.
/// `out_result` contains the invitation; release it with `aegis_provision_string_free`.
///
/// # Safety
///
/// String pointers are null or NUL-terminated. `package` points at `package_len`
/// bytes. `verify_key` points at 32 bytes. `out_result` and `out_error` are
/// writable. Callbacks are null or stay valid for this call and do not re-enter it.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn aegis_provision_install(
    request_json: *const c_char,
    package: *const u8,
    package_len: usize,
    verify_key: *const u8,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    on_progress: Option<extern "C" fn(i32, *const c_char, *const c_char, *mut c_void)>,
    choose_existing: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
    out_result: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_result.is_null() {
        unsafe { *out_result = ptr::null_mut() };
    }
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let lang = Lang::En;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let packages = OfferedPackages::One(package_bytes(package, package_len)?);
        install_ffi(
            request_json,
            packages,
            verify_key,
            password,
            identity_pem,
            passphrase,
            confirm_host_key,
            on_progress,
            choose_existing,
            user,
        )
    }));
    match outcome {
        Ok(Ok(value)) => {
            write_out(out_result, &value);
            0
        }
        Ok(Err(error)) => {
            write_out(out_error, &error_json(&error));
            1
        }
        Err(_) => {
            let error = ProvisionError::new(ErrorCode::Internal, "panic", lang);
            write_out(out_error, &error_json(&error));
            1
        }
    }
}

/// One package in a set of at most two. An architecture that the app does not
/// carry is omitted, not sent as an empty row.
#[repr(C)]
pub struct AegisProvisionPackage {
    pub bytes: *const u8,
    pub len: usize,
}

/// Install from a set of packages. The library reads `uname -m` on the server
/// (`amd64` is x86_64, `arm64` is aarch64) and keeps the matching package.
/// Either architecture may be absent. A missing match is `arch_unsupported`
/// and nothing is written. Signature and sha256 are checked on the chosen
/// package only. Do not call this from a thread already running a Tokio runtime.
///
/// # Safety
///
/// `packages` may be null when `package_count` is 0. An empty set is
/// `package_invalid` and does not connect. Otherwise `packages` points at
/// `package_count` rows, and each `bytes` pointer addresses `len` bytes.
/// The other pointers follow `aegis_provision_install`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn aegis_provision_install_set(
    request_json: *const c_char,
    packages: *const AegisProvisionPackage,
    package_count: usize,
    verify_key: *const u8,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    on_progress: Option<extern "C" fn(i32, *const c_char, *const c_char, *mut c_void)>,
    choose_existing: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
    out_result: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_result.is_null() {
        unsafe { *out_result = ptr::null_mut() };
    }
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let lang = Lang::En;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let packages = OfferedPackages::Set(package_rows(packages, package_count)?);
        install_ffi(
            request_json,
            packages,
            verify_key,
            password,
            identity_pem,
            passphrase,
            confirm_host_key,
            on_progress,
            choose_existing,
            user,
        )
    }));
    match outcome {
        Ok(Ok(value)) => {
            write_out(out_result, &value);
            0
        }
        Ok(Err(error)) => {
            write_out(out_error, &error_json(&error));
            1
        }
        Err(_) => {
            let error = ProvisionError::new(ErrorCode::Internal, "panic", lang);
            write_out(out_error, &error_json(&error));
            1
        }
    }
}

/// # Safety
///
/// `ptr` is null or a writable buffer of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn aegis_provision_secret_wipe(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    bytes.zeroize();
}

/// # Safety
///
/// `value` is null or a string returned in `out_result` or `out_error`.
#[no_mangle]
pub unsafe extern "C" fn aegis_provision_string_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    let owned = unsafe { CString::from_raw(value) };
    let mut bytes = owned.into_bytes();
    bytes.zeroize();
}

/// Remove an own-server install. `request_json` must contain `confirm_remove: true`.
/// Password, key and passphrase are wiped before return. Do not call this from
/// a thread that is already inside a Tokio runtime.
///
/// # Safety
///
/// String pointers are null or NUL-terminated. `out_error` is writable.
/// `confirm_host_key` is null or stays valid for this call and does not re-enter it.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn aegis_provision_remove(
    request_json: *const c_char,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
    out_error: *mut *mut c_char,
) -> i32 {
    unsafe {
        aegis_provision_remove_with_result(
            request_json,
            password,
            identity_pem,
            passphrase,
            confirm_host_key,
            user,
            ptr::null_mut(),
            out_error,
        )
    }
}

/// Remove and return `{"removed":true,"warnings":[...]}` in `out_result`.
/// Release both output strings with `aegis_provision_string_free`.
/// The legacy `aegis_provision_remove` ABI is unchanged and omits warnings.
///
/// # Safety
///
/// Pointers and callbacks follow `aegis_provision_remove`; `out_result` is null
/// or writable. Do not call from a thread already running a Tokio runtime.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn aegis_provision_remove_with_result(
    request_json: *const c_char,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
    out_result: *mut *mut c_char,
    out_error: *mut *mut c_char,
) -> i32 {
    if !out_result.is_null() {
        unsafe { *out_result = ptr::null_mut() };
    }
    if !out_error.is_null() {
        unsafe { *out_error = ptr::null_mut() };
    }
    let lang = Lang::En;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        remove_ffi(
            request_json,
            password,
            identity_pem,
            passphrase,
            confirm_host_key,
            user,
        )
    }));
    match outcome {
        Ok(Ok(warnings)) => {
            write_out(out_result, &removal_result_json(&warnings));
            0
        }
        Ok(Err(error)) => {
            write_out(out_error, &error_json(&error));
            1
        }
        Err(_) => {
            let error = ProvisionError::new(ErrorCode::Internal, "panic", lang);
            write_out(out_error, &error_json(&error));
            1
        }
    }
}

fn remove_ffi(
    request_json: *const c_char,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
) -> Result<Vec<String>, ProvisionError> {
    let request_text = c_text(request_json)?.unwrap_or_default();
    let parsed: RequestJson = serde_json::from_str(&request_text)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "request", Lang::En))?;
    let lang = Lang::parse(&parsed.lang).unwrap_or(Lang::En);
    if !parsed.confirm_remove {
        return Err(ProvisionError::new(
            ErrorCode::ConfirmationRequired,
            "remove",
            lang,
        ));
    }
    let callbacks = Arc::new(Callbacks {
        confirm: confirm_host_key,
        progress: None,
        choose: None,
        user,
    });
    let confirm = {
        let callbacks = Arc::clone(&callbacks);
        Arc::new(move |fingerprint: &str| -> bool {
            let Some(function) = callbacks.confirm else {
                return false;
            };
            let Ok(text) = CString::new(fingerprint) else {
                return false;
            };
            function(text.as_ptr(), callbacks.user) != 0
        })
    };
    let relay_port = if parsed.port == 443 { 444 } else { 443 };
    let enroll_port = if parsed.port == 9445 { 9446 } else { 9445 };
    let mut request = InstallRequest {
        adopt_legacy_package_state: false,
        device_name: None,
        host: parsed.host,
        port: parsed.port,
        user: parsed.user,
        password: optional_secret(password)?,
        identity_pem: optional_secret(identity_pem)?,
        passphrase: optional_secret(passphrase)?,
        fingerprint: parsed.fingerprint,
        confirm_host_key: Some(confirm),
        packages: OfferedPackages::One(Vec::new()),
        verify_key: [0; 32],
        device_id: String::new(),
        product_mode: ProductMode::parse(&parsed.product_mode).unwrap_or(ProductMode::SocksOnly),
        relay_port,
        enroll_port,
        advertise: None,
        lang,
        existing: ExistingIntent::Ask,
        choose_existing: None,
        on_progress: None,
        lab_fault: None,
        invite_only: false,
        carriers: None,
        cancel: None,
    };
    #[cfg(test)]
    if let Some(stub) = REMOVE_STUB.with(|slot| slot.take()) {
        return stub(&request);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "runtime", lang))?;
    runtime.block_on(install::remove_remote_with_warnings(&mut request))
}

// Stands in for the SSH removal so the exported entry points can be tested
// on their success path without a server. One call consumes it.
#[cfg(test)]
type RemoveStub = fn(&InstallRequest) -> Result<Vec<String>, ProvisionError>;

#[cfg(test)]
thread_local! {
    static REMOVE_STUB: std::cell::Cell<Option<RemoveStub>> = const { std::cell::Cell::new(None) };
}

fn removal_result_json(warnings: &[String]) -> String {
    serde_json::json!({"removed": true, "warnings": warnings}).to_string()
}

fn package_bytes(package: *const u8, package_len: usize) -> Result<Vec<u8>, ProvisionError> {
    if package.is_null() || package_len == 0 {
        return Ok(Vec::new());
    }
    Ok(unsafe { std::slice::from_raw_parts(package, package_len) }.to_vec())
}

fn package_rows(
    packages: *const AegisProvisionPackage,
    package_count: usize,
) -> Result<Vec<Vec<u8>>, ProvisionError> {
    if package_count == 0 || package_count > 2 {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "count",
            Lang::En,
        ));
    }
    if packages.is_null() {
        return Err(ProvisionError::new(
            ErrorCode::PackageInvalid,
            "packages",
            Lang::En,
        ));
    }
    let rows = unsafe { std::slice::from_raw_parts(packages, package_count) };
    let mut out = Vec::with_capacity(package_count);
    for row in rows {
        if row.bytes.is_null() || row.len == 0 {
            return Err(ProvisionError::new(
                ErrorCode::PackageInvalid,
                "package",
                Lang::En,
            ));
        }
        // The package format itself stops at 128 MiB of server plus 1 MiB of
        // installer. Refuse a length that cannot be a package before copying.
        const MAX_BLOB: usize = 130 * 1024 * 1024;
        if row.len > MAX_BLOB {
            return Err(ProvisionError::new(
                ErrorCode::PackageInvalid,
                "length",
                Lang::En,
            ));
        }
        out.push(unsafe { std::slice::from_raw_parts(row.bytes, row.len) }.to_vec());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn install_ffi(
    request_json: *const c_char,
    packages: OfferedPackages,
    verify_key: *const u8,
    password: *const c_char,
    identity_pem: *const c_char,
    passphrase: *const c_char,
    confirm_host_key: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    on_progress: Option<extern "C" fn(i32, *const c_char, *const c_char, *mut c_void)>,
    choose_existing: Option<extern "C" fn(*const c_char, *mut c_void) -> i32>,
    user: *mut c_void,
) -> Result<String, ProvisionError> {
    let request_text = c_text(request_json)?.unwrap_or_default();
    let parsed: RequestJson = serde_json::from_str(&request_text)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "request", Lang::En))?;
    let lang = Lang::parse(&parsed.lang).unwrap_or(Lang::En);
    let mode = ProductMode::parse(&parsed.product_mode)
        .ok_or_else(|| ProvisionError::new(ErrorCode::Internal, "product-mode", lang))?;
    let carriers = match parsed.carriers.as_deref() {
        None => None,
        Some(value) => Some(
            Carriers::parse(value)
                .ok_or_else(|| ProvisionError::new(ErrorCode::Internal, "carriers", lang))?,
        ),
    };
    let existing = match parsed.existing.as_str() {
        "ask" => ExistingIntent::Ask,
        "update" => ExistingIntent::Update,
        "reuse" => ExistingIntent::Reuse,
        _ => return Err(ProvisionError::new(ErrorCode::Internal, "existing", lang)),
    };
    let advertise = match parsed.advertise.as_deref() {
        Some(value) => Some(
            value
                .parse::<Ipv4Addr>()
                .map_err(|_| ProvisionError::new(ErrorCode::BadPort, "advertise", lang))?,
        ),
        None => None,
    };
    let mut key = [0u8; 32];
    if verify_key.is_null() {
        return Err(ProvisionError::new(
            ErrorCode::PackageSignature,
            "key",
            lang,
        ));
    }
    if parsed.host.is_empty() {
        return Err(ProvisionError::new(ErrorCode::EmptyHost, "", lang));
    }
    key.copy_from_slice(unsafe { std::slice::from_raw_parts(verify_key, 32) });
    let callbacks = Arc::new(Callbacks {
        confirm: confirm_host_key,
        progress: on_progress,
        choose: choose_existing,
        user,
    });
    let confirm = {
        let callbacks = Arc::clone(&callbacks);
        Arc::new(move |fingerprint: &str| -> bool {
            let Some(function) = callbacks.confirm else {
                return false;
            };
            let Ok(text) = CString::new(fingerprint) else {
                return false;
            };
            function(text.as_ptr(), callbacks.user) != 0
        })
    };
    let progress = {
        let callbacks = Arc::clone(&callbacks);
        Arc::new(move |stage: Stage, title: &str| {
            let Some(function) = callbacks.progress else {
                return;
            };
            let Ok(code) = CString::new(stage.code()) else {
                return;
            };
            let Ok(title) = CString::new(title) else {
                return;
            };
            function(stage as i32, code.as_ptr(), title.as_ptr(), callbacks.user);
        })
    };
    let choose = {
        let callbacks = Arc::clone(&callbacks);
        Arc::new(move |kind: &ExistingKind| -> Choice {
            let Some(function) = callbacks.choose else {
                return Choice::Cancel;
            };
            let Ok(json) = serde_json::to_string(kind) else {
                return Choice::Cancel;
            };
            let Ok(text) = CString::new(json) else {
                return Choice::Cancel;
            };
            match function(text.as_ptr(), callbacks.user) {
                1 => Choice::Update,
                2 => Choice::Reuse,
                _ => Choice::Cancel,
            }
        })
    };
    let mut request = InstallRequest {
        adopt_legacy_package_state: parsed.adopt_legacy_package_state,
        device_name: None,
        host: parsed.host,
        port: parsed.port,
        user: parsed.user,
        password: optional_secret(password)?,
        identity_pem: optional_secret(identity_pem)?,
        passphrase: optional_secret(passphrase)?,
        fingerprint: parsed.fingerprint,
        confirm_host_key: Some(confirm),
        packages,
        verify_key: key,
        device_id: parsed.device_id,
        product_mode: mode,
        relay_port: parsed.relay_port,
        enroll_port: parsed.enroll_port,
        advertise,
        lang,
        existing,
        choose_existing: Some(choose),
        on_progress: Some(progress),
        lab_fault: parsed.lab_fault,
        invite_only: parsed.invite_only,
        carriers,
        cancel: None,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "runtime", lang))?;
    let outcome = runtime.block_on(install::install_named(
        &mut request,
        parsed.device_name.as_deref(),
    ))?;
    let mut body = serde_json::json!({
        "advertise": outcome.advertise,
        "ca_pem_b64": base64::engine::general_purpose::STANDARD.encode(&outcome.ca_pem),
        "carriers": outcome.carriers,
        "decision": outcome.decision,
        "device_id": outcome.device_id,
        "digest": outcome.digest,
        "enroll_port": outcome.enroll_port,
        "fingerprint": outcome.fingerprint,
        "invitation": outcome.invitation.expose(),
        "macos_packet": outcome.macos_packet,
        "product_mode": outcome.product_mode,
        "profile_b64": base64::engine::general_purpose::STANDARD.encode(&outcome.profile),
        "relay_port": outcome.relay_port
    });
    if let Some(warning) = &outcome.completion_warning {
        body["completion_warning"] = serde_json::Value::String(warning.clone());
    }
    serde_json::to_string(&body)
        .map_err(|_| ProvisionError::new(ErrorCode::Internal, "result", lang))
}

fn optional_secret(ptr: *const c_char) -> Result<Option<SecretString>, ProvisionError> {
    // Move the single allocation into the secret. Cloning here would free the
    // first copy without wiping it.
    match c_text(ptr)? {
        Some(value) => Ok(Some(SecretString::new(value))),
        None => Ok(None),
    }
}

fn c_text(ptr: *const c_char) -> Result<Option<String>, ProvisionError> {
    if ptr.is_null() {
        return Ok(None);
    }
    let text = unsafe { CStr::from_ptr(ptr) };
    text.to_str()
        .map(|value| Some(value.to_owned()))
        .map_err(|_| ProvisionError::new(ErrorCode::PasswordInvalid, "", Lang::En))
}

pub(crate) fn error_json(error: &ProvisionError) -> String {
    serde_json::json!({
        "code": error.code.as_str(),
        "detail": error.detail,
        "text": error.to_string()
    })
    .to_string()
}

fn write_out(slot: *mut *mut c_char, value: &str) {
    if slot.is_null() {
        return;
    }
    let cleaned: String = value.chars().filter(|ch| *ch != '\0').collect();
    if let Ok(text) = CString::new(cleaned) {
        unsafe { *slot = text.into_raw() };
    }
}

trait ZeroizeBytes {
    fn zeroize(&mut self);
}

impl ZeroizeBytes for [u8] {
    fn zeroize(&mut self) {
        for byte in self.iter_mut() {
            unsafe { ptr::write_volatile(byte, 0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_host_returns_a_typed_error_and_wipe_clears_memory() {
        let request = c"{\"host\":\"\"}";
        let mut error = ptr::null_mut();
        let mut result = ptr::null_mut();
        let key = [0u8; 32];
        let code = unsafe {
            aegis_provision_install(
                request.as_ptr(),
                ptr::null(),
                0,
                key.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                None,
                None,
                None,
                ptr::null_mut(),
                &mut result,
                &mut error,
            )
        };
        assert_eq!(code, 1);
        assert!(result.is_null());
        let text = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains("empty_host"));
        unsafe { aegis_provision_string_free(error) };
        let blob = b"not-a-package";
        let rows = [AegisProvisionPackage {
            bytes: blob.as_ptr(),
            len: blob.len(),
        }];
        let mut error = ptr::null_mut();
        let mut result = ptr::null_mut();
        let code = unsafe {
            aegis_provision_install_set(
                request.as_ptr(),
                rows.as_ptr(),
                rows.len(),
                key.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                None,
                None,
                None,
                ptr::null_mut(),
                &mut result,
                &mut error,
            )
        };
        assert_eq!(code, 1);
        assert!(result.is_null());
        let text = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains("empty_host"));
        assert!(!text.contains("not-a-package"));
        unsafe { aegis_provision_string_free(error) };
        let mut secret = *b"s3cret-value";
        unsafe { aegis_provision_secret_wipe(secret.as_mut_ptr(), secret.len()) };
        assert!(secret.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn an_empty_package_set_is_invalid_before_connect() {
        let request = c"{\"host\":\"203.0.113.10\",\"user\":\"root\",\"port\":22}";
        let mut error = ptr::null_mut();
        let mut result = ptr::null_mut();
        let key = [9u8; 32];
        let code = unsafe {
            aegis_provision_install_set(
                request.as_ptr(),
                ptr::null(),
                0,
                key.as_ptr(),
                c"secret-password".as_ptr(),
                ptr::null(),
                ptr::null(),
                None,
                None,
                None,
                ptr::null_mut(),
                &mut result,
                &mut error,
            )
        };
        assert_eq!(code, 1);
        assert!(result.is_null());
        let text = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains("package_invalid"), "{text}");
        assert!(!text.contains("secret-password"), "{text}");
        assert!(!text.contains("connect_failed"), "{text}");
        assert!(!text.contains("auth_failed"), "{text}");
        unsafe { aegis_provision_string_free(error) };
    }

    #[test]
    fn remove_without_confirmation_does_not_connect() {
        let request = c"{\"host\":\"203.0.113.10\",\"user\":\"root\"}";
        let mut error = ptr::null_mut();
        let code = unsafe {
            aegis_provision_remove(
                request.as_ptr(),
                c"secret-password".as_ptr(),
                ptr::null(),
                ptr::null(),
                None,
                ptr::null_mut(),
                &mut error,
            )
        };
        assert_eq!(code, 1);
        let text = unsafe { CStr::from_ptr(error) }
            .to_string_lossy()
            .into_owned();
        assert!(text.contains("confirmation_required"));
        assert!(!text.contains("secret-password"));
        unsafe { aegis_provision_string_free(error) };
    }

    #[test]
    fn removal_result_retains_warnings_in_the_ffi_output_buffer() {
        for warnings in [vec![], vec!["no admin allow 443/tcp".to_owned()]] {
            let mut result = ptr::null_mut();
            write_out(&mut result, &removal_result_json(&warnings));
            let payload: serde_json::Value =
                serde_json::from_str(unsafe { CStr::from_ptr(result) }.to_str().unwrap()).unwrap();
            assert_eq!(
                payload,
                serde_json::json!({"removed": true, "warnings": warnings})
            );
            unsafe { aegis_provision_string_free(result) };
        }
    }

    #[test]
    fn removal_with_result_success_returns_warnings_and_no_error() {
        fn removed(request: &InstallRequest) -> Result<Vec<String>, ProvisionError> {
            assert_eq!(request.host, "203.0.113.10");
            assert_eq!(request.port, 2222);
            assert_eq!(request.user, "root");
            assert_eq!(request.lang, Lang::Ru);
            assert_eq!(
                request.password.as_ref().map(|secret| secret.expose()),
                Some("secret-password")
            );
            Ok(vec!["no admin allow 443/tcp".to_owned()])
        }
        let request =
            c"{\"host\":\"203.0.113.10\",\"port\":2222,\"user\":\"root\",\"lang\":\"ru\",\"confirm_remove\":true}";
        REMOVE_STUB.with(|slot| slot.set(Some(removed)));
        let mut result = std::ptr::dangling_mut();
        let mut error = std::ptr::dangling_mut();
        let code = unsafe {
            aegis_provision_remove_with_result(
                request.as_ptr(),
                c"secret-password".as_ptr(),
                ptr::null(),
                ptr::null(),
                None,
                ptr::null_mut(),
                &mut result,
                &mut error,
            )
        };
        assert_eq!(code, 0);
        assert!(error.is_null());
        assert!(!result.is_null());
        let payload: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(result) }.to_str().unwrap()).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({"removed": true, "warnings": ["no admin allow 443/tcp"]})
        );
        unsafe { aegis_provision_string_free(result) };
        // The legacy entry point succeeds through the same path with no result slot.
        REMOVE_STUB.with(|slot| slot.set(Some(removed)));
        let mut error = std::ptr::dangling_mut();
        let code = unsafe {
            aegis_provision_remove(
                request.as_ptr(),
                c"secret-password".as_ptr(),
                ptr::null(),
                ptr::null(),
                None,
                ptr::null_mut(),
                &mut error,
            )
        };
        assert_eq!(code, 0);
        assert!(error.is_null());
        assert!(REMOVE_STUB.with(|slot| slot.get()).is_none());
    }

    #[test]
    fn removal_with_result_clears_outputs_and_requires_confirmation() {
        let mut result = std::ptr::dangling_mut();
        let mut error = ptr::null_mut();
        let code = unsafe {
            aegis_provision_remove_with_result(
                c"{\"host\":\"203.0.113.10\"}".as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                None,
                ptr::null_mut(),
                &mut result,
                &mut error,
            )
        };
        assert_eq!(code, 1);
        assert!(result.is_null());
        assert!(unsafe { CStr::from_ptr(error) }
            .to_str()
            .unwrap()
            .contains("confirmation_required"));
        unsafe { aegis_provision_string_free(error) };
    }
}
