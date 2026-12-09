//! Where the Own Server window may load the provision library and the
//! server package. Both have to live inside the signed app bundle. An
//! environment variable, the current directory, a symlink that leaves the
//! bundle, or a signature that is not the host's team is a substitution:
//! the library would receive the SSH password and private key, and a
//! replacement public key would make the package signature meaningless.

use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum LoadRefusal {
    OutsideBundle,
    NotAbsolute,
    SymlinkEscape,
    Signature,
    Missing,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SecretSurface {
    /// AppKit class. A plain text field shows the private key and allows copy.
    pub widget: &'static str,
    /// Password AutoFill and Keychain suggestions.
    pub autofill: bool,
    pub copy_allowed: bool,
    /// `NSWindow.restorable` writes field values into Saved Application State.
    pub restorable: bool,
    /// The undo stack keeps a secret after the field is cleared.
    pub undo: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FingerprintSurface {
    pub wraps: bool,
    pub selectable: bool,
    pub editable: bool,
    pub max_lines: isize,
}

pub fn secret_surface() -> SecretSurface {
    SecretSurface {
        widget: "NSSecureTextField",
        autofill: false,
        copy_allowed: false,
        restorable: false,
        undo: false,
    }
}

pub fn fingerprint_surface() -> FingerprintSurface {
    FingerprintSurface {
        wraps: true,
        selectable: true,
        editable: false,
        max_lines: 3,
    }
}

/// The operator may confirm only the full key the host presented.
///
/// `presented` is that key. `displayed` is the field the operator will read.
/// A prefix, a different key, or any string that is not an OpenSSH SHA-256
/// fingerprint (the `SHA256:` prefix and 43 characters) is a refusal, even
/// when both sides are the same text.
pub fn confirmation_shows_full_fingerprint(presented: &str, displayed: &str) -> bool {
    match (
        full_host_fingerprint(presented),
        full_host_fingerprint(displayed),
    ) {
        (Some(host), Some(shown)) => host == shown,
        _ => false,
    }
}

fn full_host_fingerprint(value: &str) -> Option<&str> {
    let value = value.trim();
    let body = value.strip_prefix("SHA256:")?;
    let alphabet = body
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
    if body.len() == 43 && alphabet {
        Some(value)
    } else {
        None
    }
}

pub fn teams_match(host: Option<&str>, library: Option<&str>) -> bool {
    matches!(
        (host, library),
        (Some(host_team), Some(library_team))
            if !host_team.is_empty() && host_team == library_team
    )
}

pub fn app_bundle_root(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    if macos.file_name()? != "MacOS" {
        return None;
    }
    let contents = macos.parent()?;
    if contents.file_name()? != "Contents" {
        return None;
    }
    let bundle = contents.parent()?;
    if bundle.extension()? != "app" {
        return None;
    }
    Some(bundle.to_path_buf())
}

fn contained(root: &Path, candidate: &Path) -> Result<PathBuf, LoadRefusal> {
    if !candidate.is_absolute() {
        return Err(LoadRefusal::NotAbsolute);
    }
    let root = std::fs::canonicalize(root).map_err(|_| LoadRefusal::Missing)?;
    if std::fs::symlink_metadata(candidate).is_err() {
        return Err(LoadRefusal::Missing);
    }
    let file = std::fs::canonicalize(candidate).map_err(|_| LoadRefusal::SymlinkEscape)?;
    if file.starts_with(&root) {
        Ok(file)
    } else {
        Err(LoadRefusal::SymlinkEscape)
    }
}

/// `environment` is accepted as an argument so a caller can pass
/// `AEGIS_PROVISION_LIB` and tests can prove it is never opened.
pub fn select_provision_library(
    exe: &Path,
    environment: Option<&Path>,
    same_team: impl Fn(&Path) -> bool,
) -> Result<PathBuf, LoadRefusal> {
    let _ = environment;
    if !exe.is_absolute() {
        return Err(LoadRefusal::NotAbsolute);
    }
    let bundle = app_bundle_root(exe).ok_or(LoadRefusal::OutsideBundle)?;
    let names = [
        "Contents/MacOS/libaegis_provision.dylib",
        "Contents/Frameworks/libaegis_provision.dylib",
    ];
    let mut saw_candidate = false;
    for name in names {
        let candidate = bundle.join(name);
        if std::fs::symlink_metadata(&candidate).is_err() {
            continue;
        }
        saw_candidate = true;
        match contained(&bundle, &candidate) {
            Ok(path) if same_team(&path) => return Ok(path),
            Ok(_) => return Err(LoadRefusal::Signature),
            Err(LoadRefusal::Missing) => continue,
            Err(error) => return Err(error),
        }
    }
    if saw_candidate {
        Err(LoadRefusal::Signature)
    } else {
        Err(LoadRefusal::Missing)
    }
}

/// `environment` is `AEGIS_OWN_SERVER_PACKAGE` or `AEGIS_OWN_SERVER_PUBKEY`.
/// Neither may replace the file sealed in `Contents/Resources`.
pub fn select_bundle_resource(
    exe: &Path,
    environment: Option<&Path>,
    name: &str,
    host_valid: bool,
) -> Result<PathBuf, LoadRefusal> {
    let _ = environment;
    if !host_valid {
        return Err(LoadRefusal::Signature);
    }
    if name.is_empty()
        || name.contains('/')
        || name.contains('\0')
        || name.contains("..")
        || name.starts_with('.')
    {
        return Err(LoadRefusal::OutsideBundle);
    }
    if !exe.is_absolute() {
        return Err(LoadRefusal::NotAbsolute);
    }
    let bundle = app_bundle_root(exe).ok_or(LoadRefusal::OutsideBundle)?;
    contained(&bundle, &bundle.join("Contents/Resources").join(name))
}

/// Standard base64 with padding, as `aegis_provision` encodes the profile
/// and the CA in its install result. Anything else is `None`.
pub fn base64_standard_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.len() / 4;
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let padding = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && index + 1 != chunks) {
            return None;
        }
        let mut word = 0u32;
        for byte in &chunk[..4 - padding] {
            word = (word << 6) | value(*byte)?;
        }
        word <<= 6 * padding as u32;
        let decoded = [(word >> 16) as u8, (word >> 8) as u8, word as u8];
        // Canonical only: the bits under the padding are zero.
        if padding > 0 && decoded[3 - padding..].iter().any(|byte| *byte != 0) {
            return None;
        }
        out.extend_from_slice(&decoded[..3 - padding]);
    }
    Some(out)
}

/// The Own Server window's phases (`own_server_window.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnServerPhase {
    Form,
    Fingerprint,
    Progress,
    Settings,
    Error,
}

/// Which groups of controls the window shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnServerView {
    /// Address, port, login, password or key, and the form's button.
    pub form: bool,
    /// "Server": update, invite a device, remove.
    pub settings: bool,
    pub fingerprint: bool,
    pub progress: bool,
}

pub fn own_server_view(phase: OwnServerPhase, installed: bool) -> OwnServerView {
    OwnServerView {
        form: matches!(phase, OwnServerPhase::Form | OwnServerPhase::Error),
        // The Server buttons and the SSH form share the top of the window.
        settings: installed && phase == OwnServerPhase::Settings,
        fingerprint: phase == OwnServerPhase::Fingerprint,
        progress: phase == OwnServerPhase::Progress,
    }
}

pub const SERVER_PACKAGE_NAMES: [&str; 2] = ["own-server-x86_64.aegis", "own-server-aarch64.aegis"];

/// Both server packages sealed in the app, x86_64 then aarch64. The Mac's
/// own processor is not consulted. A missing file is omitted. If neither
/// file is in the bundle, the result is `Missing`. `environment`
/// (`AEGIS_OWN_SERVER_PACKAGE`) cannot replace either file.
pub fn select_server_packages(
    exe: &Path,
    environment: Option<&Path>,
    host_valid: bool,
) -> Result<Vec<PathBuf>, LoadRefusal> {
    let _ = environment;
    if !host_valid {
        return Err(LoadRefusal::Signature);
    }
    let mut found = Vec::new();
    for name in SERVER_PACKAGE_NAMES {
        match select_bundle_resource(exe, None, name, true) {
            Ok(path) => found.push(path),
            Err(LoadRefusal::Missing) => {}
            Err(error) => return Err(error),
        }
    }
    if found.is_empty() {
        Err(LoadRefusal::Missing)
    } else {
        Ok(found)
    }
}

#[cfg(target_os = "macos")]
pub fn signed_by_same_team(host: &Path, library: &Path) -> bool {
    teams_match(
        team_identifier(host).as_deref(),
        team_identifier(library).as_deref(),
    )
}

#[cfg(target_os = "macos")]
pub fn host_signature_valid(host: &Path) -> bool {
    team_identifier(host).is_some()
}

#[cfg(target_os = "macos")]
fn team_identifier(path: &Path) -> Option<String> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    type CFTypeRef = *const std::ffi::c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: *const std::ffi::c_void,
            buffer: *const u8,
            buf_len: isize,
            is_directory: u8,
        ) -> CFTypeRef;
        fn CFRelease(value: CFTypeRef);
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFStringGetCString(
            string: CFTypeRef,
            buffer: *mut std::os::raw::c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFGetTypeID(value: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecCodeInfoTeamIdentifier: CFTypeRef;
        fn SecStaticCodeCreateWithPath(
            path: CFTypeRef,
            flags: u32,
            static_code: *mut CFTypeRef,
        ) -> i32;
        fn SecStaticCodeCheckValidity(
            static_code: CFTypeRef,
            flags: u32,
            requirement: CFTypeRef,
        ) -> i32;
        fn SecCodeCopySigningInformation(
            code: CFTypeRef,
            flags: u32,
            information: *mut CFTypeRef,
        ) -> i32;
    }

    struct Owned(CFTypeRef);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) }
            }
        }
    }

    let bytes = path.as_os_str().as_bytes();
    let url = Owned(unsafe {
        CFURLCreateFromFileSystemRepresentation(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as isize,
            0,
        )
    });
    if url.0.is_null() {
        return None;
    }
    let mut code_ptr: CFTypeRef = std::ptr::null();
    let created = unsafe { SecStaticCodeCreateWithPath(url.0, 0, &mut code_ptr) };
    if created != 0 || code_ptr.is_null() {
        return None;
    }
    let code = Owned(code_ptr);
    let valid = unsafe { SecStaticCodeCheckValidity(code.0, 0, std::ptr::null()) };
    if valid != 0 {
        return None;
    }
    // kSecCSSigningInformation. Without it the dictionary omits the team.
    let mut info_ptr: CFTypeRef = std::ptr::null();
    let copied = unsafe { SecCodeCopySigningInformation(code.0, 1 << 1, &mut info_ptr) };
    if copied != 0 || info_ptr.is_null() {
        return None;
    }
    let info = Owned(info_ptr);
    let team = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoTeamIdentifier) };
    if team.is_null() || unsafe { CFGetTypeID(team) } != unsafe { CFStringGetTypeID() } {
        return None;
    }
    let mut buffer = [0i8; 128];
    let ok = unsafe {
        CFStringGetCString(
            team,
            buffer.as_mut_ptr(),
            buffer.len() as isize,
            0x0800_0100,
        )
    };
    if ok == 0 {
        return None;
    }
    let text = unsafe { CStr::from_ptr(buffer.as_ptr()) }
        .to_str()
        .ok()?
        .to_owned();
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn scratch(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aegis-own-load-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fake_app(root: &Path, with_library: bool) -> PathBuf {
        let macos = root.join("Aegis.app/Contents/MacOS");
        let resources = root.join("Aegis.app/Contents/Resources");
        fs::create_dir_all(&macos).unwrap();
        fs::create_dir_all(root.join("Aegis.app/Contents/Frameworks")).unwrap();
        fs::create_dir_all(&resources).unwrap();
        let exe = macos.join("Aegis");
        fs::write(&exe, b"host").unwrap();
        if with_library {
            fs::write(macos.join("libaegis_provision.dylib"), b"dylib").unwrap();
        }
        fs::write(resources.join("own-server.pub"), b"pub").unwrap();
        exe
    }

    #[test]
    fn an_environment_path_cannot_replace_the_bundle_library() {
        let root = scratch("env");
        let exe = fake_app(&root, true);
        let evil = root.join("evil.dylib");
        fs::write(&evil, b"evil").unwrap();
        let picked = select_provision_library(&exe, Some(&evil), |_| true).unwrap();
        // canonicalize rewrites /var to /private/var, so compare the real bundle.
        let bundle = fs::canonicalize(root.join("Aegis.app")).unwrap();
        assert!(
            picked.starts_with(&bundle),
            "picked {picked:?} bundle {bundle:?}"
        );
        assert_eq!(fs::read(&picked).unwrap(), b"dylib");
        assert_ne!(picked, evil.canonicalize().unwrap());
        let relative = Path::new("libaegis_provision.dylib");
        assert!(select_provision_library(&exe, Some(relative), |_| true).is_ok());
        let bare = fake_app(&root.join("empty"), false);
        assert!(select_provision_library(&bare, Some(&evil), |_| true).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_library_outside_the_bundle_or_with_the_wrong_team_is_refused() {
        let root = scratch("team");
        let exe = fake_app(&root, true);
        assert_eq!(
            select_provision_library(&exe, None, |_| false).unwrap_err(),
            LoadRefusal::Signature
        );
        assert_eq!(
            select_provision_library(Path::new("Aegis.app/Contents/MacOS/Aegis"), None, |_| true)
                .unwrap_err(),
            LoadRefusal::NotAbsolute
        );
        assert_eq!(
            select_provision_library(Path::new("/tmp/aegis-host"), None, |_| true).unwrap_err(),
            LoadRefusal::OutsideBundle
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_symlink_that_leaves_the_bundle_is_not_loaded() {
        let root = scratch("link");
        let macos = root.join("Aegis.app/Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        let exe = macos.join("Aegis");
        fs::write(&exe, b"host").unwrap();
        let evil = root.join("evil.dylib");
        fs::write(&evil, b"evil").unwrap();
        std::os::unix::fs::symlink(&evil, macos.join("libaegis_provision.dylib")).unwrap();
        assert_eq!(
            select_provision_library(&exe, None, |_| true).unwrap_err(),
            LoadRefusal::SymlinkEscape
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn the_package_and_its_verify_key_stay_inside_the_sealed_bundle() {
        let root = scratch("res");
        let exe = fake_app(&root, true);
        let evil = root.join("own-server.pub");
        fs::write(&evil, b"attacker-key").unwrap();
        let picked = select_bundle_resource(&exe, Some(&evil), "own-server.pub", true).unwrap();
        let resources = fs::canonicalize(root.join("Aegis.app/Contents/Resources")).unwrap();
        assert!(
            picked.starts_with(&resources),
            "picked {picked:?} resources {resources:?}"
        );
        assert_eq!(fs::read(&picked).unwrap(), b"pub");
        assert_eq!(
            select_bundle_resource(&exe, None, "own-server.pub", false).unwrap_err(),
            LoadRefusal::Signature
        );
        assert_eq!(
            select_bundle_resource(&exe, None, "../MacOS/Aegis", true).unwrap_err(),
            LoadRefusal::OutsideBundle
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn both_server_packages_come_from_the_bundle_and_not_from_the_host_cpu() {
        let root = scratch("both");
        let exe = fake_app(&root, true);
        let resources = root.join("Aegis.app/Contents/Resources");
        fs::write(resources.join("own-server-x86_64.aegis"), b"x86").unwrap();
        fs::write(resources.join("own-server-aarch64.aegis"), b"arm").unwrap();
        let evil = root.join("own-server-x86_64.aegis");
        fs::write(&evil, b"evil").unwrap();
        let picked = select_server_packages(&exe, Some(&evil), true).unwrap();
        assert_eq!(picked.len(), 2);
        assert!(picked[0].ends_with("own-server-x86_64.aegis"));
        assert!(picked[1].ends_with("own-server-aarch64.aegis"));
        assert_eq!(fs::read(&picked[0]).unwrap(), b"x86");
        assert_eq!(fs::read(&picked[1]).unwrap(), b"arm");
        assert_ne!(picked[0], evil.canonicalize().unwrap());
        let only = resources.join("own-server-aarch64.aegis");
        fs::remove_file(resources.join("own-server-x86_64.aegis")).unwrap();
        let one = select_server_packages(&exe, Some(&evil), true).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(fs::read(&one[0]).unwrap(), b"arm");
        assert_eq!(one[0], fs::canonicalize(&only).unwrap());
        fs::remove_file(&only).unwrap();
        assert_eq!(
            select_server_packages(&exe, Some(&evil), true).unwrap_err(),
            LoadRefusal::Missing
        );
        assert_eq!(
            select_server_packages(&exe, Some(&evil), false).unwrap_err(),
            LoadRefusal::Signature
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_package_symlink_that_leaves_the_bundle_is_not_offered() {
        let root = scratch("pkg-link");
        let exe = fake_app(&root, true);
        let resources = root.join("Aegis.app/Contents/Resources");
        let evil = root.join("evil.aegis");
        fs::write(&evil, b"evil").unwrap();
        fs::write(resources.join("own-server-aarch64.aegis"), b"arm").unwrap();
        std::os::unix::fs::symlink(&evil, resources.join("own-server-x86_64.aegis")).unwrap();
        assert_eq!(
            select_server_packages(&exe, None, true).unwrap_err(),
            LoadRefusal::SymlinkEscape
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn secrets_are_secure_fields_and_the_fingerprint_is_not_truncated() {
        let surface = secret_surface();
        assert_eq!(surface.widget, "NSSecureTextField");
        assert!(!surface.autofill);
        assert!(!surface.copy_allowed);
        assert!(!surface.restorable);
        assert!(!surface.undo);
        let fingerprint = fingerprint_surface();
        assert!(fingerprint.wraps);
        assert!(fingerprint.selectable);
        assert!(!fingerprint.editable);
        assert!(fingerprint.max_lines >= 2);
        let full = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(confirmation_shows_full_fingerprint(full, full));
        assert!(!confirmation_shows_full_fingerprint(full, &full[..16]));
        assert!(!confirmation_shows_full_fingerprint(full, ""));
        assert!(!confirmation_shows_full_fingerprint(
            "not-the-host-key",
            "not-the-host-key"
        ));
        let window = include_str!("bin/host/own_server_window.rs");
        assert!(
            !window.contains("confirmation_shows_full_fingerprint(&text, &text)"),
            "the window compares the fingerprint with itself"
        );
        assert!(
            window.contains("confirmation_shows_full_fingerprint(&host_fingerprint, &displayed)")
        );
        assert!(teams_match(Some("TEAMID"), Some("TEAMID")));
        assert!(!teams_match(Some("TEAMID"), Some("OTHER")));
        assert!(!teams_match(None, None));
        assert!(!teams_match(Some(""), Some("")));
    }

    #[test]
    fn the_ssh_form_and_the_server_buttons_never_share_the_window() {
        // Both groups sit at the top of the window: shown together, the
        // update, invite and remove buttons cover the address, port and
        // login fields of an installed server.
        let phases = [
            OwnServerPhase::Form,
            OwnServerPhase::Fingerprint,
            OwnServerPhase::Progress,
            OwnServerPhase::Settings,
            OwnServerPhase::Error,
        ];
        for installed in [false, true] {
            for phase in phases {
                let view = own_server_view(phase, installed);
                assert!(
                    !(view.form && view.settings),
                    "{phase:?} installed={installed}"
                );
                let shown = [view.form, view.settings, view.fingerprint, view.progress];
                // Settings without an installed server is never entered.
                let expected = usize::from(installed || phase != OwnServerPhase::Settings);
                assert_eq!(
                    shown.iter().filter(|on| **on).count(),
                    expected,
                    "{phase:?}"
                );
            }
        }
        assert!(own_server_view(OwnServerPhase::Settings, true).settings);
        assert!(own_server_view(OwnServerPhase::Form, true).form);
        assert!(own_server_view(OwnServerPhase::Error, true).form);
        let window = include_str!("bin/host/own_server_window.rs");
        assert!(window.contains("own_server_view(state.phase, state.installed)"));
    }

    #[test]
    fn removing_a_server_asks_for_ssh_access_on_the_form() {
        // The password was wiped after the install, and the Server phase
        // hides the form, so a second press there sent no credentials
        // (auth_missing). The first press opens the form; its button then
        // removes with the access typed again (docs/clients/own-server-flow.md).
        let window = include_str!("bin/host/own_server_window.rs");
        let remove = window
            .split("fn remove_server(")
            .nth(1)
            .and_then(|tail| tail.split("#[unsafe(method(").next())
            .expect("remove_server action");
        assert!(remove.contains("Intent::Remove"));
        assert!(remove.contains("Phase::Form"));
        assert!(!remove.contains("start_remove"));
        let install = window
            .split("fn install(&self")
            .nth(1)
            .and_then(|tail| tail.split("#[unsafe(method(").next())
            .expect("install action");
        assert!(install.contains("Intent::Remove"));
        assert!(install.contains("start_remove"));
    }

    #[test]
    fn the_install_result_decodes_like_the_provision_library_encodes_it() {
        assert_eq!(base64_standard_decode("").as_deref(), Some(&b""[..]));
        assert_eq!(base64_standard_decode("Zg==").as_deref(), Some(&b"f"[..]));
        assert_eq!(base64_standard_decode("Zm8=").as_deref(), Some(&b"fo"[..]));
        assert_eq!(base64_standard_decode("Zm9v").as_deref(), Some(&b"foo"[..]));
        assert_eq!(
            base64_standard_decode("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==").as_deref(),
            Some(&b"-----BEGIN CERTIFICATE-----\n"[..])
        );
        let every: Vec<u8> = (0..=255).collect();
        let encoded = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w==";
        assert_eq!(base64_standard_decode(encoded), Some(every));
        for bad in [
            "Zg", "Zg=", "Z===", "Zg==Zg==", "Zm9v\n", "Zm9-", "Zm9_", "=Zm9", "Zh==",
        ] {
            assert_eq!(base64_standard_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_install_result_reaches_the_join_flow_instead_of_being_wiped() {
        // The window used to zero the whole install result, invitation
        // included, so a Mac that installed its own server could not join it.
        let window = include_str!("bin/host/own_server_window.rs");
        let run = window
            .split("fn run_install(")
            .nth(1)
            .and_then(|tail| tail.split("\nfn ").next())
            .expect("run_install");
        let handover = run
            .find("invite_from_result(")
            .expect("invitation handed over");
        let wipe = run.rfind("wipe_json(&mut parsed)").expect("result wiped");
        assert!(handover < wipe);
        let notice = run
            .find("install_completion::notice(")
            .expect("completion warning read");
        assert!(notice < wipe);
        let convert = include_str!("bin/host/install_completion.rs");
        assert!(convert.contains("fn invite_from_result("));
        assert!(convert.contains("InvitePackage::new("));
        assert!(convert.contains("base64_standard_decode("));
        assert!(window.contains("show_completion_warning("));
        assert!(window.contains("The server is installed."));
        assert!(window.contains("menu_app::join_own_server("));
        let menu = include_str!("bin/host/menu_app.rs");
        assert!(menu.contains("pub(super) fn join_own_server("));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_unsigned_file_does_not_match_the_host_team() {
        let root = scratch("sign");
        let host = root.join("host");
        let library = root.join("lib.dylib");
        fs::write(&host, b"host").unwrap();
        fs::write(&library, b"lib").unwrap();
        assert!(!signed_by_same_team(&host, &library));
        assert!(!host_signature_valid(&host));
        let _ = fs::remove_dir_all(root);
    }
}
