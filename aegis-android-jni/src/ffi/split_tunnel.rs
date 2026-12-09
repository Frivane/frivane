//! The shell transports PackageManager facts and a draft; Rust admits both.
use super::{java_string, rust_bytes, rust_string, JNIEnv, JObject};
use aegis_client::android_split_tunnel;
use serde_json::{json, Value};
use std::path::Path;

fn input(env: JNIEnv, root: JObject, inventory: JObject) -> Option<(String, String)> {
    Some((
        rust_string(env, root)?,
        String::from_utf8(rust_bytes(env, inventory)?).ok()?,
    ))
}

fn response(env: JNIEnv, result: Result<Value, &'static str>) -> JObject {
    let value = match result {
        Ok(value) => json!({"ok": true, "value": value}),
        Err(code) => json!({"ok": false, "code": code}),
    };
    java_string(env, &value.to_string())
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSplitView(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    inventory: JObject,
) -> JObject {
    let result = input(env, root, inventory)
        .ok_or("split_inventory")
        .and_then(|(root, inventory)| android_split_tunnel::entries(Path::new(&root), &inventory));
    response(env, result)
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeSetExcludedApps(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    inventory: JObject,
    selected: JObject,
) -> JObject {
    let result = (|| {
        let (root, inventory) = input(env, root, inventory).ok_or("split_inventory")?;
        let selected = String::from_utf8(rust_bytes(env, selected).ok_or("split_invalid")?)
            .map_err(|_| "split_invalid")?;
        android_split_tunnel::save(Path::new(&root), &inventory, &selected)?;
        Ok(Value::Null)
    })();
    response(env, result)
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeExcludedApps(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    inventory: JObject,
) -> JObject {
    let result = input(env, root, inventory)
        .ok_or("split_inventory")
        .and_then(|(root, inventory)| {
            android_split_tunnel::tunnel_packages(Path::new(&root), &inventory)
                .map(|names| json!(names))
        });
    response(env, result)
}
