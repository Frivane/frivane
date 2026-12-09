//! Only bytes cross JNI; trust and durable publication remain in Rust.
use super::{java_string, rust_bytes, rust_string, JNIEnv, JObject};
use std::path::Path;

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeImportFleetEnvelope(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    input: JObject,
) -> JObject {
    let result = match (rust_string(env, root), rust_bytes(env, input)) {
        (Some(root), Some(bytes)) => crate::fleet::import(Path::new(&root), &bytes),
        _ => String::from("{\"code\":\"fleet_rejected\"}"),
    };
    java_string(env, &result)
}
