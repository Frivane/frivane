//! An invitation link from another app, shown before it is used.
use super::{java_string, refused, remember_vm, rust_bytes, rust_string, JNIEnv, JObject};
use std::path::Path;

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativePreviewLink(
    env: JNIEnv,
    _class: JObject,
    bytes: JObject,
    root: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    let root = Path::new(&root);
    let answer = match rust_bytes(env, bytes) {
        Some(bytes) => aegis_client::android_session::preview_link(&bytes, root),
        None => aegis_client::android_session::import_refused(root),
    };
    java_string(env, &answer)
}
