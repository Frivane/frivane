//! Android Keystore bridge. The private key is created with purpose SIGN and
//! is never exported. StrongBox is requested when the device says it has it;
//! a failure falls back inside the Java helper. This module only moves the
//! public point and the signature bytes.

use crate::device_key_ops::{self, DeviceKey};
use std::ffi::{c_char, c_int, c_void, CString};
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Arc;

type JNIEnv = *mut *const c_void;
type JObject = *mut c_void;
type JMethod = *mut c_void;

const JNI_VERSION_1_6: c_int = 0x0001_0006;
const JNI_OK: c_int = 0;
const JNI_EDETACHED: c_int = -2;

static VM: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static CLASS: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ENSURE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static SIGN: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static DELETE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

#[repr(C)]
union JValue {
    _z: u8,
    _b: i8,
    _c: u16,
    _s: i16,
    _i: i32,
    _j: i64,
    _f: f32,
    _d: f64,
    l: JObject,
}

struct KeystoreKey;

impl DeviceKey for KeystoreKey {
    fn public_point(&self) -> io::Result<[u8; 65]> {
        let bytes = call_bytes(ENSURE.load(Ordering::Acquire), &[])?;
        let point: [u8; 65] = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "keystore point invalid"))?;
        if point[0] != 0x04 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "keystore point invalid",
            ));
        }
        Ok(point)
    }

    fn sign(&self, message: &[u8]) -> io::Result<Vec<u8>> {
        let signature = call_bytes(SIGN.load(Ordering::Acquire), message)?;
        if !(8..=72).contains(&signature.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "keystore signature invalid",
            ));
        }
        Ok(signature)
    }

    fn delete(&self) -> io::Result<()> {
        with_env(|env| {
            let method = DELETE.load(Ordering::Acquire);
            let class = CLASS.load(Ordering::Acquire);
            if method.is_null() || class.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "keystore class unavailable",
                ));
            }
            type Call = unsafe extern "C" fn(JNIEnv, JObject, JMethod, *const JValue) -> u8;
            let call: Call = unsafe { slot(env, 119) };
            let value = unsafe { call(env, class, method, ptr::null()) };
            if threw(env) || value == 0 {
                return Err(io::Error::other("keystore delete failed"));
            }
            Ok(())
        })
    }
}

pub fn ensure_bound(env: JNIEnv) {
    if env.is_null() || device_key_ops::installed() {
        return;
    }
    remember_vm(env);
    if bind_class(env).is_ok() {
        device_key_ops::install(Arc::new(KeystoreKey));
    }
}

fn remember_vm(env: JNIEnv) {
    if !VM.load(Ordering::Acquire).is_null() {
        return;
    }
    type Get = unsafe extern "C" fn(JNIEnv, *mut *mut c_void) -> c_int;
    let get: Get = unsafe { slot(env, 219) };
    let mut vm = ptr::null_mut();
    if unsafe { get(env, &mut vm) } == JNI_OK && !vm.is_null() {
        VM.store(vm, Ordering::Release);
    }
}

fn bind_class(env: JNIEnv) -> io::Result<()> {
    let name = CString::new("org/aegis/android/DeviceKeystore").expect("class name");
    type Find = unsafe extern "C" fn(JNIEnv, *const c_char) -> JObject;
    type Global = unsafe extern "C" fn(JNIEnv, JObject) -> JObject;
    type Method = unsafe extern "C" fn(JNIEnv, JObject, *const c_char, *const c_char) -> JMethod;
    let find: Find = unsafe { slot(env, 6) };
    let global: Global = unsafe { slot(env, 21) };
    let method: Method = unsafe { slot(env, 113) };
    let local = unsafe { find(env, name.as_ptr()) };
    if local.is_null() || threw(env) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "keystore class unavailable",
        ));
    }
    let class = unsafe { global(env, local) };
    delete_local(env, local);
    if class.is_null() || threw(env) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "keystore class unavailable",
        ));
    }
    let ensure = lookup(env, method, class, "ensure", "()[B")?;
    let sign = lookup(env, method, class, "sign", "([B)[B")?;
    let delete = lookup(env, method, class, "delete", "()Z")?;
    CLASS.store(class, Ordering::Release);
    ENSURE.store(ensure, Ordering::Release);
    SIGN.store(sign, Ordering::Release);
    DELETE.store(delete, Ordering::Release);
    Ok(())
}

fn lookup(
    env: JNIEnv,
    method: unsafe extern "C" fn(JNIEnv, JObject, *const c_char, *const c_char) -> JMethod,
    class: JObject,
    name: &str,
    signature: &str,
) -> io::Result<JMethod> {
    let name = CString::new(name).expect("method");
    let signature = CString::new(signature).expect("signature");
    let id = unsafe { method(env, class, name.as_ptr(), signature.as_ptr()) };
    if id.is_null() || threw(env) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "keystore method unavailable",
        ));
    }
    Ok(id)
}

fn call_bytes(method: JMethod, message: &[u8]) -> io::Result<Vec<u8>> {
    if method.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "keystore class unavailable",
        ));
    }
    with_env(|env| {
        let class = CLASS.load(Ordering::Acquire);
        let mut local = ptr::null_mut();
        let mut argument = JValue { l: ptr::null_mut() };
        let args = if message.is_empty() && method == ENSURE.load(Ordering::Acquire) {
            ptr::null()
        } else {
            local = new_byte_array(env, message)?;
            argument.l = local;
            &argument as *const JValue
        };
        type Call = unsafe extern "C" fn(JNIEnv, JObject, JMethod, *const JValue) -> JObject;
        let call: Call = unsafe { slot(env, 116) };
        let result = unsafe { call(env, class, method, args) };
        if !local.is_null() {
            delete_local(env, local);
        }
        if result.is_null() || threw(env) {
            return Err(io::Error::other("keystore operation failed"));
        }
        let bytes = byte_array(env, result);
        delete_local(env, result);
        bytes.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "keystore result invalid"))
    })
}

fn new_byte_array(env: JNIEnv, bytes: &[u8]) -> io::Result<JObject> {
    if bytes.len() > 16 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "keystore input exceeds limit",
        ));
    }
    type New = unsafe extern "C" fn(JNIEnv, c_int) -> JObject;
    type Set = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *const i8);
    let new: New = unsafe { slot(env, 176) };
    let set: Set = unsafe { slot(env, 208) };
    let array = unsafe { new(env, bytes.len() as c_int) };
    if array.is_null() || threw(env) {
        return Err(io::Error::other("keystore operation failed"));
    }
    unsafe { set(env, array, 0, bytes.len() as c_int, bytes.as_ptr().cast()) };
    if threw(env) {
        delete_local(env, array);
        return Err(io::Error::other("keystore operation failed"));
    }
    Ok(array)
}

fn byte_array(env: JNIEnv, array: JObject) -> Option<Vec<u8>> {
    type Len = unsafe extern "C" fn(JNIEnv, JObject) -> c_int;
    type Region = unsafe extern "C" fn(JNIEnv, JObject, c_int, c_int, *mut i8);
    let len: Len = unsafe { slot(env, 171) };
    let region: Region = unsafe { slot(env, 200) };
    let size = unsafe { len(env, array) };
    if size <= 0 || size > 16 * 1024 {
        return None;
    }
    let mut bytes = vec![0u8; size as usize];
    unsafe { region(env, array, 0, size, bytes.as_mut_ptr().cast()) };
    if threw(env) {
        None
    } else {
        Some(bytes)
    }
}

fn with_env<T>(body: impl FnOnce(JNIEnv) -> io::Result<T>) -> io::Result<T> {
    let vm = VM.load(Ordering::Acquire);
    if vm.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "keystore class unavailable",
        ));
    }
    type GetEnv = unsafe extern "C" fn(*mut c_void, *mut *mut c_void, c_int) -> c_int;
    type Attach = unsafe extern "C" fn(*mut c_void, *mut *mut c_void, *mut c_void) -> c_int;
    type Detach = unsafe extern "C" fn(*mut c_void) -> c_int;
    let get_env: GetEnv = unsafe { vm_slot(vm, 6) };
    let mut raw = ptr::null_mut();
    let status = unsafe { get_env(vm, &mut raw, JNI_VERSION_1_6) };
    let mut detach = false;
    if status == JNI_EDETACHED {
        let attach: Attach = unsafe { vm_slot(vm, 4) };
        if unsafe { attach(vm, &mut raw, ptr::null_mut()) } != JNI_OK || raw.is_null() {
            return Err(io::Error::other("keystore operation failed"));
        }
        detach = true;
    } else if status != JNI_OK || raw.is_null() {
        return Err(io::Error::other("keystore operation failed"));
    }
    let result = body(raw as JNIEnv);
    if detach {
        let detach_fn: Detach = unsafe { vm_slot(vm, 5) };
        unsafe { detach_fn(vm) };
    }
    result
}

unsafe fn slot<T>(env: JNIEnv, index: usize) -> T {
    let table = unsafe { *env as *const *const c_void };
    let function = unsafe { *table.add(index) };
    unsafe { std::mem::transmute_copy(&function) }
}

unsafe fn vm_slot<T>(vm: *mut c_void, index: usize) -> T {
    let table = unsafe { *(vm as *mut *const c_void) };
    let function = unsafe { *(table as *const *const c_void).add(index) };
    unsafe { std::mem::transmute_copy(&function) }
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
