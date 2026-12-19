use super::*;

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeRunChecks(
    env: JNIEnv,
    _class: JObject,
    root: JObject,
    lang: JObject,
    link: JObject,
) -> JObject {
    remember_vm(env);
    let Some(root) = rust_string(env, root) else {
        return java_string(env, &refused());
    };
    let link = read_limited(env, link, 32768);
    let lang = rust_string(env, lang).unwrap_or_default();
    java_string(
        env,
        &aegis_client::android_session::run_checks(Path::new(&root), &lang, &link),
    )
}

#[no_mangle]
pub extern "C" fn Java_org_aegis_android_AegisNative_nativeNetwork(
    _env: JNIEnv,
    _class: JObject,
    wifi: u8,
    mobile: u8,
    ethernet: u8,
) {
    use aegis_client::connection::{network_changed, wire::Network};
    network_changed(match (wifi, mobile, ethernet) {
        (1, 0, 0) => Some(Network::Wifi),
        (0, 1, 0) => Some(Network::Mobile),
        (0, 0, 1) => Some(Network::Ethernet),
        _ => None,
    });
}
