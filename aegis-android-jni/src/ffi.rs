//! JNI entry points for the Android shell. Indices match NDK 29 `jni.h`.
//! The shell passes bytes and a directory; admission stays in `aegis-client`.

mod connection;
mod fleet;
mod invite;
mod split_tunnel;

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};

type JNIEnv = *mut *const std::ffi::c_void;
type JObject = *mut std::ffi::c_void;

const JNI_VERSION_1_6: c_int = 0x0001_0006;
const JNI_OK: c_int = 0;
const JNI_EDETACHED: c_int = -2;

static JAVA_VM: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(ptr::null_mut());
static SERVICE: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(ptr::null_mut());

#[allow(dead_code)]
#[repr(C)]
union JValue {
    i: i32,
    j: i64,
}

unsafe fn slot<T>(env: JNIEnv, index: usize) -> T {
    let table = *env as *const *const std::ffi::c_void;
    let ptr = *table.add(index);
    std::mem::transmute_copy(&ptr)
}

fn threw(env: JNIEnv) -> bool {
    type Check = unsafe extern "C" fn(JNIEnv) -> u8;
    type Clear = unsafe extern "C" fn(JNIEnv);
    let check: Check = unsafe { slot(env, 228) };
    if unsafe { check(env) } == 0 {
        return false;
    }
    let clear: Clear = unsafe { slot(env, 17) };
    unsafe { clear(env) };
    true
}

fn delete_local(env: JNIEnv, object: JObject) {
    if object.is_null() {
        return;
    }
    type Delete = unsafe extern "C" fn(JNIEnv, JObject);
    let delete: Delete = unsafe { slot(env, 23) };
    unsafe { delete(env, object) };
}

fn remember_vm(env: JNIEnv) {
    if JAVA_VM.load(Ordering::Acquire).is_null() {
        type Get = unsafe extern "C" fn(JNIEnv, *mut *mut std::ffi::c_void) -> c_int;
        let get: Get = unsafe { slot(env, 219) };
        let mut vm = ptr::null_mut();
        if unsafe { get(env, &mut vm) } == JNI_OK {
            JAVA_VM.store(vm, Ordering::Release);
        }
    }
    // A failed class bind must be retried. The VM pointer is remembered first,
    // so returning here would leave enrollment without a keystore signer.
    aegis_client::android_keystore::ensure_bound(env);
}

fn java_string(env: JNIEnv, text: &str) -> JObject {
    let c = CString::new(text).unwrap_or_else(|_| CString::new("").expect("empty"));
    type New = unsafe extern "C" fn(JNIEnv, *const c_char) -> JObject;
    let new: New = unsafe { slot(env, 167) };
    unsafe { new(env, c.as_ptr()) }
}

fn rust_string(env: JNIEnv, value: JObject) -> Option<String> {
    if value.is_null() {
        return None;
    }
    type Len = unsafe extern "C" fn(JNIEnv, JObject) -> c_int;
    type Chars = unsafe extern "C" fn(JNIEnv, JObject, *mut u8) -> *const c_char;
    type Release = unsafe extern "C" fn(JNIEnv, JObject, *const c_char);
    let len: Len = unsafe { slot(env, 168) };
    let chars: Chars = unsafe { slot(env, 169) };
    let release: Release = unsafe { slot(env, 170) };
    let size = unsafe { len(env, value) };
    if !(0..=4096).contains(&size) {
        return None;
    }
    let ptr = unsafe { chars(env, value, ptr::null_mut()) };
    if ptr.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { release(env, value, ptr) };
    Some(text)
}

fn rust_bytes(env: JNIEnv, array: JObject) -> Option<Vec<u8>> {
    if array.is_null() {
        return None;
    }
    type Len = unsafe extern "C" fn(JNIEnv, JObject) -> c_int;
    type Region = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *mut i8);
    let len: Len = unsafe { slot(env, 171) };
    let region: Region = unsafe { slot(env, 200) };
    let size = unsafe { len(env, array) };
    if size < 0 || size as usize > aegis_client::device_invite::MAX_PACKAGE_BYTES {
        return None;
    }
    let mut bytes = vec![0u8; size as usize];
    unsafe { region(env, array, 0, size, bytes.as_mut_ptr().cast()) };
    if threw(env) {
        return None;
    }
    Some(bytes)
}

fn protect_fd(fd: i32) -> bool {
    let vm = JAVA_VM.load(Ordering::Acquire);
    if vm.is_null() {
        return false;
    }
    let table = unsafe { *(vm as *mut *const std::ffi::c_void) };
    if table.is_null() {
        return false;
    }
    type GetEnv =
        unsafe extern "C" fn(*mut std::ffi::c_void, *mut *mut std::ffi::c_void, c_int) -> c_int;
    type Attach =
        unsafe extern "C" fn(*mut std::ffi::c_void, *mut JNIEnv, *mut std::ffi::c_void) -> c_int;
    type Detach = unsafe extern "C" fn(*mut std::ffi::c_void) -> c_int;
    let get_env: GetEnv =
        unsafe { std::mem::transmute(*(table as *const *const std::ffi::c_void).add(6)) };
    let attach: Attach =
        unsafe { std::mem::transmute(*(table as *const *const std::ffi::c_void).add(4)) };
    let detach: Detach =
        unsafe { std::mem::transmute(*(table as *const *const std::ffi::c_void).add(5)) };
    let mut raw = ptr::null_mut();
    let mut attached = false;
    let env = match unsafe { get_env(vm, &mut raw, JNI_VERSION_1_6) } {
        JNI_OK => raw as JNIEnv,
        JNI_EDETACHED => {
            let mut env = ptr::null_mut();
            if unsafe { attach(vm, &mut env, ptr::null_mut()) } != JNI_OK || env.is_null() {
                return false;
            }
            attached = true;
            env
        }
        _ => return false,
    };
    let ok = call_protect(env, fd);
    if attached {
        unsafe { detach(vm) };
    }
    ok
}

fn cache_service(env: JNIEnv) {
    if !SERVICE.load(Ordering::Acquire).is_null() {
        return;
    }
    let class_name = CString::new("org/aegis/android/AegisVpnService").expect("class");
    type Find = unsafe extern "C" fn(JNIEnv, *const c_char) -> JObject;
    type Global = unsafe extern "C" fn(JNIEnv, JObject) -> JObject;
    let find: Find = unsafe { slot(env, 6) };
    let class = unsafe { find(env, class_name.as_ptr()) };
    if class.is_null() {
        let _ = threw(env);
        return;
    }
    let global: Global = unsafe { slot(env, 21) };
    let kept = unsafe { global(env, class) };
    delete_local(env, class);
    if !kept.is_null() {
        SERVICE.store(kept, Ordering::Release);
    }
}

fn call_protect(env: JNIEnv, fd: i32) -> bool {
    let class = SERVICE.load(Ordering::Acquire) as JObject;
    if class.is_null() {
        return false;
    }
    let name = CString::new("protectFd").expect("name");
    let signature = CString::new("(I)Z").expect("signature");
    type Get = unsafe extern "C" fn(
        JNIEnv,
        JObject,
        *const c_char,
        *const c_char,
    ) -> *mut std::ffi::c_void;
    let get: Get = unsafe { slot(env, 113) };
    let method = unsafe { get(env, class, name.as_ptr(), signature.as_ptr()) };
    if method.is_null() || threw(env) {
        return false;
    }
    // aarch64 is little-endian; the jint lives in the low four bytes of jvalue.
    let arg = JValue { j: i64::from(fd) };
    type Call = unsafe extern "C" fn(JNIEnv, JObject, *mut std::ffi::c_void, *const JValue) -> u8;
    let call: Call = unsafe { slot(env, 119) };
    let result = unsafe { call(env, class, method, &arg) };
    !threw(env) && result == 1
}

/// Only when the app directory path itself did not arrive: there is nothing
/// to store a code against, and the status poll cannot read it either.
fn refused() -> String {
    aegis_client::android_screen::render(&aegis_client::android_screen::Snapshot {
        code: "invite_not_canonical",
        enrolled: false,
        lan: true,
        running: false,
        refused: false,
        renew: "idle",
        relay: "",
        transport: "auto",
        actual: "",
        language: "system",
        autostart: false,
        up_ms: 0,
        down_bps: 0,
        up_bps: 0,
        rtt_ms: None,
    })
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeTunnelSpec(
    env: JNIEnv,
    _class: JObject,
    lan: u8,
) -> JObject {
    remember_vm(env);
    java_string(env, &aegis_client::android_session::tunnel_spec(lan != 0))
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeImportInvite(
    env: JNIEnv,
    _class: JObject,
    bytes: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    let Some(bytes) = rust_bytes(env, bytes) else {
        // Stored like any refusal, so the reason stays after the next poll.
        return java_string(
            env,
            &aegis_client::android_session::import_refused(Path::new(&root)),
        );
    };
    java_string(
        env,
        &aegis_client::android_session::import_invite(&bytes, Path::new(&root)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeImportLink(
    env: JNIEnv,
    _class: JObject,
    bytes: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    let Some(bytes) = rust_bytes(env, bytes) else {
        // Stored like any refusal, so the reason stays after the next poll.
        return java_string(
            env,
            &aegis_client::android_session::import_refused(Path::new(&root)),
        );
    };
    java_string(
        env,
        &aegis_client::android_session::import_link(&bytes, Path::new(&root)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativePrepare(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
) -> u8 {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return 0;
    };
    u8::from(aegis_client::android_session::prepare_tunnel(Path::new(
        &root,
    )))
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeStart(
    env: JNIEnv,
    _class: JObject,
    fd: i32,
    root: JObject,
    lan: u8,
) -> c_int {
    remember_vm(env);
    cache_service(env);
    let Some(root) = rust_string(env, root) else {
        return 1;
    };
    aegis_client::android_protect::install(protect_fd);
    let status = aegis_client::android_session::start(fd, Path::new(&root), lan != 0);
    if status.contains("\"running\":true") {
        0
    } else {
        aegis_client::android_protect::clear();
        1
    }
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeStop(
    env: JNIEnv,
    _class: JObject,
) -> c_int {
    remember_vm(env);
    let _ = aegis_client::android_session::stop();
    0
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeReconnect(
    env: JNIEnv,
    _class: JObject,
) -> c_int {
    remember_vm(env);
    if aegis_client::android_session::reconnect() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeStatus(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    java_string(
        env,
        &aegis_client::android_session::status(Path::new(&root)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSetLan(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lan: u8,
) -> c_int {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return 0;
    };
    if aegis_client::android_session::set_lan(Path::new(&root), lan != 0) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSetTransport(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    mode: JObject,
) -> c_int {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return 0;
    };
    let Some(mode) = rust_string(env, mode) else {
        return 0;
    };
    if aegis_client::android_session::set_transport(Path::new(&root), &mode) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSetAutostart(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    enabled: u8,
) {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return;
    };
    let _ = aegis_client::android_session::set_autostart(Path::new(&root), enabled != 0);
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSetLanguage(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    language: JObject,
) {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return;
    };
    let Some(language) = rust_string(env, language) else {
        return;
    };
    let _ = aegis_client::android_session::set_language(Path::new(&root), &language);
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeDeleteDevice(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    java_string(
        env,
        &aegis_client::android_session::delete_device(Path::new(&root)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeDiagnostics(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    java_string(
        env,
        &aegis_client::android_session::diagnostics(Path::new(&root)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeImportQr(
    env: JNIEnv,
    _class: JObject,
    pixels: JObject,
    width: i32,
    height: i32,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    if width <= 0 || height <= 0 || width > 512 || height > 512 {
        return java_string(
            env,
            &aegis_client::android_session::import_qr(&[], 0, 0, Path::new(&root)),
        );
    }
    let Some(pixels) = rust_bytes_capped(env, pixels, (width as usize) * (height as usize)) else {
        return java_string(
            env,
            &aegis_client::android_session::import_qr(&[], 0, 0, Path::new(&root)),
        );
    };
    java_string(
        env,
        &aegis_client::android_session::import_qr(
            &pixels,
            width as usize,
            height as usize,
            Path::new(&root),
        ),
    )
}

fn rust_bytes_capped(env: JNIEnv, array: JObject, exact: usize) -> Option<Vec<u8>> {
    if array.is_null() || exact > 512 * 512 {
        return None;
    }
    type Len = unsafe extern "C" fn(JNIEnv, JObject) -> c_int;
    type Region = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *mut i8);
    let len: Len = unsafe { slot(env, 171) };
    let region: Region = unsafe { slot(env, 200) };
    let size = unsafe { len(env, array) };
    if size < 0 || size as usize != exact {
        return None;
    }
    let mut bytes = vec![0u8; exact];
    unsafe { region(env, array, 0, size, bytes.as_mut_ptr().cast()) };
    if threw(env) {
        return None;
    }
    Some(bytes)
}

fn read_limited(env: JNIEnv, array: JObject, max: usize) -> Vec<u8> {
    if array.is_null() {
        return Vec::new();
    }
    type Len = unsafe extern "C" fn(JNIEnv, JObject) -> c_int;
    type Region = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *mut i8);
    let len: Len = unsafe { slot(env, 171) };
    let region: Region = unsafe { slot(env, 200) };
    let size = unsafe { len(env, array) };
    if size < 0 {
        return Vec::new();
    }
    if size as usize > max {
        wipe_java(env, array, size);
        return Vec::new();
    }
    let mut bytes = vec![0u8; size as usize];
    if size > 0 {
        unsafe { region(env, array, 0, size, bytes.as_mut_ptr().cast()) };
        if threw(env) {
            crate::own::wipe(&mut bytes);
            return Vec::new();
        }
        wipe_java(env, array, size);
    }
    bytes
}

fn wipe_java(env: JNIEnv, array: JObject, size: c_int) {
    type Set = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *const i8);
    let set: Set = unsafe { slot(env, 208) };
    let zeros = vec![0i8; 65536.min(size as usize)];
    let mut offset = 0;
    while offset < size {
        let count = (size - offset).min(zeros.len() as c_int);
        unsafe { set(env, array, offset, count, zeros.as_ptr()) };
        offset += count;
    }
}

fn text_from(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            let mut bytes = error.into_bytes();
            crate::own::wipe(&mut bytes);
            String::new()
        }
    }
}

fn own_lang(value: &str) -> aegis_provision::Lang {
    aegis_provision::Lang::parse(value).unwrap_or(aegis_provision::Lang::Ru)
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnView(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, "{}");
    };
    let lang = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    java_string(
        env,
        &crate::own::view_json(Path::new(&root), own_lang(&lang)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnSubmit(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
    intent: JObject,
    host: JObject,
    port: JObject,
    user: JObject,
    auth: JObject,
    password: JObject,
    key: JObject,
    passphrase: JObject,
    package_x86: JObject,
    package_arm: JObject,
    verify_key: JObject,
) -> JObject {
    remember_vm(env);
    let root = rust_string(env, root).unwrap_or_default();
    let lang_text = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    let intent = rust_string(env, intent).unwrap_or_else(|| "install".into());
    let auth = rust_string(env, auth).unwrap_or_else(|| "password".into());
    let host = text_from(read_limited(env, host, 512));
    let port = text_from(read_limited(env, port, 16));
    let user = text_from(read_limited(env, user, 64));
    let password = text_from(read_limited(env, password, 2048));
    let key = text_from(read_limited(env, key, 256 * 1024));
    let passphrase = text_from(read_limited(env, passphrase, 2048));
    let package_x86 = read_limited(env, package_x86, 80 * 1024 * 1024);
    let package_arm = read_limited(env, package_arm, 80 * 1024 * 1024);
    let verify_key = read_limited(env, verify_key, 32);
    let form = crate::own::Form {
        host,
        port_text: port,
        user,
        auth: crate::own::Auth::parse(&auth),
        password: aegis_provision::SecretString::new(password),
        key_pem: aegis_provision::SecretString::new(key),
        passphrase: aegis_provision::SecretString::new(passphrase),
    };
    let view = crate::own::submit(
        Path::new(&root),
        own_lang(&lang_text),
        crate::own::Intent::parse(&intent),
        form,
        package_x86,
        package_arm,
        verify_key,
    );
    java_string(env, &view)
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnAccept(
    env: JNIEnv,
    _class: JObject,
    accept: u8,
) -> JObject {
    remember_vm(env);
    java_string(env, &crate::own::accept_host(accept != 0))
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnChoose(
    env: JNIEnv,
    _class: JObject,
    choice: i32,
) -> JObject {
    remember_vm(env);
    java_string(env, &crate::own::choose_existing(choice))
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnCancel(
    env: JNIEnv,
    _class: JObject,
) -> JObject {
    remember_vm(env);
    java_string(env, &crate::own::cancel())
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnArm(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
) -> JObject {
    remember_vm(env);
    let root = rust_string(env, root).unwrap_or_default();
    let lang = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    java_string(
        env,
        &crate::own::arm_remove(Path::new(&root), own_lang(&lang)),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnDisarm(
    env: JNIEnv,
    _class: JObject,
) -> JObject {
    remember_vm(env);
    java_string(env, &crate::own::disarm_remove())
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnPrepare(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
    intent: JObject,
) -> JObject {
    remember_vm(env);
    let root = rust_string(env, root).unwrap_or_default();
    let lang = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    let intent = rust_string(env, intent).unwrap_or_else(|| "install".into());
    java_string(
        env,
        &crate::own::prepare(
            Path::new(&root),
            own_lang(&lang),
            crate::own::Intent::parse(&intent),
        ),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnPreview(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
    mode: JObject,
) -> JObject {
    remember_vm(env);
    let root = rust_string(env, root).unwrap_or_default();
    let lang = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    let mode = rust_string(env, mode).unwrap_or_default();
    let view = if cfg!(debug_assertions) {
        crate::own::preview(Path::new(&root), own_lang(&lang), &mode)
    } else {
        crate::own::view_json(Path::new(&root), own_lang(&lang))
    };
    java_string(env, &view)
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeOwnText(
    env: JNIEnv,
    _class: JObject,
    lang: JObject,
    code: JObject,
) -> JObject {
    remember_vm(env);
    let lang = rust_string(env, lang).unwrap_or_else(|| "ru".into());
    let code = rust_string(env, code).unwrap_or_default();
    java_string(env, &crate::own::sentence(&code, own_lang(&lang)))
}
