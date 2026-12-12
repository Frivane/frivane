//! The provider's Mach service name, one per build.
//!
//! macOS submits the launchd job of a replacing system extension without
//! waiting until the job it replaces is gone. While both jobs ask for one
//! name, launchd leaves the new one without it ("The endpoint ... already
//! exists and is owned by ..."), and that provider cannot be reached until
//! the Mac restarts. A name that carries the build never meets its
//! predecessor's.
//!
//! The name is a way to find the provider, never a proof of who answers:
//! every connection still pins the peer's signing requirement.
use crate::{configuration::PROVIDER_ID, host_lifecycle::parse_bundle_version};
use std::{
    ffi::{c_char, c_int, c_uint, CStr, CString},
    path::Path,
};

/// The App Group plus the suffix `assemble-unsigned.py` writes, before the
/// build. Builds up to 70 registered exactly this name.
pub(crate) const UNVERSIONED: &str = "group.ABCDE12345.dev.aegis.macos.packet-tunnel";
/// Where macOS keeps the system extensions it has installed: one directory
/// per copy, readable by everyone and writable by the system alone.
const INSTALLED: &str = "/Library/SystemExtensions";
/// More copies than this are never read (a restart removes replaced ones).
const MAX_INSTALLED: usize = 64;

/// `UNVERSIONED` plus the build, or `None` for a build outside the packaging
/// grammar.
pub(crate) fn of_build(build: &str) -> Option<CString> {
    parse_bundle_version(build)?;
    CString::new(format!("{UNVERSIONED}.{build}")).ok()
}

/// The running bundle's own `CFBundleVersion`.
pub(crate) fn own_build() -> Result<String, &'static str> {
    build_of(&objc2_foundation::NSBundle::mainBundle()).ok_or("host_bundle_version_invalid")
}

/// The name this build registers (provider) and waits for (activation).
pub(crate) fn own() -> Result<CString, &'static str> {
    of_build(&own_build()?).ok_or("host_bundle_version_invalid")
}

/// The name to dial now. An app copied over an older one talks to the older
/// extension until its update is finished, and a gateway helper started
/// before the update talks to the newer one after it. This build's own name
/// is the answer when none is registered.
pub(crate) fn to_dial() -> Result<CString, &'static str> {
    let own = own_build()?;
    choose(&own, installed_builds(Path::new(INSTALLED)), registered)
        .ok_or("host_bundle_version_invalid")
}

fn choose(
    own: &str,
    installed: Vec<String>,
    registered: impl Fn(&CStr) -> bool,
) -> Option<CString> {
    let first = of_build(own)?;
    let mut others: Vec<_> = installed
        .into_iter()
        .filter_map(|build| Some((parse_bundle_version(&build)?, of_build(&build)?)))
        .collect();
    others.sort_by_key(|(build, _)| std::cmp::Reverse(*build));
    let found = std::iter::once(first.clone())
        .chain(others.into_iter().map(|(_, name)| name))
        .chain(CString::new(UNVERSIONED))
        .find(|name| registered(name));
    Some(found.unwrap_or(first))
}

fn installed_builds(root: &Path) -> Vec<String> {
    let Ok(copies) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    copies
        .take(MAX_INSTALLED)
        .filter_map(|copy| {
            let bundle = copy
                .ok()?
                .path()
                .join(format!("{PROVIDER_ID}.systemextension"));
            let path = objc2_foundation::NSString::from_str(bundle.to_str()?);
            build_of(&*objc2_foundation::NSBundle::bundleWithPath(&path)?)
        })
        .collect()
}

fn build_of(bundle: &objc2_foundation::NSBundle) -> Option<String> {
    use objc2_foundation::NSString;
    bundle
        .objectForInfoDictionaryKey(&NSString::from_str("CFBundleVersion"))
        .and_then(|value| value.downcast::<NSString>().ok())
        .map(|value| value.to_string())
}

extern "C" {
    static bootstrap_port: c_uint;
    static mach_task_self_: c_uint;
    fn bootstrap_look_up(port: c_uint, name: *const c_char, service: *mut c_uint) -> c_int;
    fn mach_port_deallocate(task: c_uint, name: c_uint) -> c_int;
}

/// Whether launchd knows `name`. Looking a name up starts nothing.
fn registered(name: &CStr) -> bool {
    let mut service = 0;
    // SAFETY: both ports are the process's own, set before `main`; `name` is
    // NUL-terminated and `service` outlives the call.
    let found = unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr(), &mut service) } == 0;
    if found && service != 0 {
        // SAFETY: the successful look-up gave this process one send right.
        unsafe { mach_port_deallocate(mach_task_self_, service) };
    }
    found
}

#[cfg(test)]
#[path = "provider_service_name_tests.rs"]
mod tests;
