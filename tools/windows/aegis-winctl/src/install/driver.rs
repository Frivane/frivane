//! Tunnel driver package of an installed version, and the Windows calls
//! behind `install_payload::driver_package`.
use super::*;
use crate::install_payload::driver_package::{self, Change, Files, Published, Source, Store};
use aegis_core::windows_tunnel::lifecycle;
use std::{
    os::windows::{ffi::OsStrExt, process::CommandExt},
    process::Stdio,
    ptr,
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{
        CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, SetupGetInfDriverStoreLocationW,
        SetupVerifyInfFileW, CM_GETIDLIST_FILTER_ENUMERATOR, CR_NO_SUCH_VALUE, CR_SUCCESS,
        SP_INF_SIGNER_INFO_V2_W,
    },
    Foundation::ERROR_AUTHENTICODE_TRUSTED_PUBLISHER,
    System::{
        SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64},
        Threading::{GetCurrentProcess, IsWow64Process2, CREATE_NO_WINDOW},
    },
};

const DIRECTORY: &str = "driver";
const ENUMERATOR: &str = "SWD\\AEGIS";
const PART: u64 = 16 * 1024 * 1024;
const TOOL_WAIT: Duration = Duration::from_secs(180);
const REBOOT_REQUIRED: i32 = 3010;

/// The processor of this Windows. An emulated x64 program asks about ARM64.
fn processor() -> Result<&'static str, WinctlError> {
    let (mut process, mut native) = (0, 0);
    if unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    match native {
        IMAGE_FILE_MACHINE_ARM64 => Ok("arm64"),
        IMAGE_FILE_MACHINE_AMD64 => Ok("x64"),
        _ => Err(invalid("this kit has no tunnel driver for this processor")),
    }
}

/// The package to stage: none for a SOCKS profile or a kit without a driver.
pub(super) fn plan(
    system_tunnel: bool,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>, WinctlError> {
    if !system_tunnel || !files.contains_key(package::driver::LEAVES[0]) {
        return Ok(BTreeMap::new());
    }
    package::driver::select(files, processor()?)
}

pub(super) fn digests(files: &BTreeMap<String, Vec<u8>>) -> Files {
    files
        .iter()
        .map(|(name, bytes)| (name.clone(), package::hash(bytes)))
        .collect()
}

pub(super) fn stage(
    root: &Path,
    access: InstallAccess,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), WinctlError> {
    if files.is_empty() {
        return Ok(());
    }
    access.create_directory(&root.join(DIRECTORY), false)?;
    for (name, bytes) in files {
        access.write_new(&root.join(DIRECTORY).join(name), bytes)?;
    }
    Ok(())
}

/// Existing package files of this version, each still equal to its receipt.
pub(super) fn verified_files(root: &Path, receipt: &Receipt) -> Result<Vec<PathBuf>, WinctlError> {
    let mut present = Vec::new();
    for (name, digest) in &receipt.driver {
        let path = root.join(DIRECTORY).join(name);
        if !path.try_exists()? {
            continue;
        }
        receipt.access()?.validate_file(&path)?;
        if package::hash(&package::read_regular(&path, PART)?) != *digest {
            return Err(invalid("installed tunnel driver package changed"));
        }
        present.push(path);
    }
    Ok(present)
}

pub(super) fn verify(root: &Path, receipt: &Receipt) -> Result<(), WinctlError> {
    if verified_files(root, receipt)?.len() != receipt.driver.len() {
        return Err(invalid("installed tunnel driver package is incomplete"));
    }
    Ok(())
}

pub(super) fn validate_receipt(receipt: &Receipt) -> Result<(), WinctlError> {
    let names: Vec<_> = receipt.driver.keys().map(String::as_str).collect();
    let digest = |value: &String| value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit());
    if receipt.driver.is_empty()
        || (receipt.system_tunnel
            && names == driver_package::NAMES
            && receipt.driver.values().all(digest))
    {
        return Ok(());
    }
    Err(invalid("install receipt rejected"))
}

/// What one installed version wants in the Windows driver store.
fn source(root: &Path, receipt: &Receipt) -> Option<Source> {
    (!receipt.driver.is_empty()).then(|| Source {
        inf: root.join(DIRECTORY).join(driver_package::INF),
        files: receipt.driver.clone(),
    })
}

/// One exchange that a later failed step can take back.
pub(super) struct Exchange {
    from: Option<Source>,
    to: Option<Source>,
    pub change: Change,
}

/// Returns the error of the step that failed, with this outcome beside it.
pub(super) fn undo(done: Option<&Exchange>, error: WinctlError) -> WinctlError {
    let Some(done) = done.filter(|done| done.change.changed) else {
        return error;
    };
    match exchange(done.to.as_ref(), done.from.as_ref()) {
        Ok(_) => invalid(&format!("{error}; previous tunnel driver state restored")),
        Err(second) => invalid(&format!("{error}; tunnel driver not restored: {second}")),
    }
}

impl Exchange {
    pub(super) fn report(&self) -> Value {
        json!({"included":self.to.is_some(),"changed":self.change.changed,
            "reboot_required":self.change.reboot_required})
    }
}

fn exchange(from: Option<&Source>, to: Option<&Source>) -> Result<Change, WinctlError> {
    // No foreground client may hold the adapter while its package changes.
    let _exclusive = lifecycle::Exclusive::acquire()?;
    driver_package::replace(&mut DriverStore, from, to)
}

pub(super) fn install(root: &Path, receipt: &Receipt) -> Result<Exchange, WinctlError> {
    let to = source(root, receipt);
    // A kit without a driver leaves whatever adapter this Windows has.
    let change = match &to {
        Some(to) => exchange(None, Some(to))?,
        None => Change::default(),
    };
    Ok(Exchange {
        from: None,
        to,
        change,
    })
}

/// Ask before the running service is stopped.
pub(super) fn can_switch(
    (from, old): (&Path, &Receipt),
    (to, new): (&Path, &Receipt),
) -> Result<(), WinctlError> {
    let (from, to) = (source(from, old), source(to, new));
    if from.is_some() || to.is_some() {
        driver_package::preflight(&mut DriverStore, from.as_ref(), to.as_ref())?;
    }
    Ok(())
}

pub(super) fn switch(
    (from, old): (&Path, &Receipt),
    (to, new): (&Path, &Receipt),
) -> Result<Exchange, WinctlError> {
    let (from, to) = (source(from, old), source(to, new));
    let change = if from.is_none() && to.is_none() {
        Change::default()
    } else {
        exchange(from.as_ref(), to.as_ref())?
    };
    Ok(Exchange { from, to, change })
}

/// A tunnel that has its driver must not be updated to a kit without one.
pub(super) fn refuse_loss(
    previous: &Receipt,
    next: &BTreeMap<String, Vec<u8>>,
) -> Result<(), WinctlError> {
    if !previous.driver.is_empty() && next.is_empty() {
        return Err(invalid(
            "the installed version brought its tunnel driver, but this kit has none",
        ));
    }
    Ok(())
}

pub(super) fn remove(root: &Path, receipt: &Receipt) -> Result<Change, WinctlError> {
    let Some(own) = source(root, receipt) else {
        return Ok(Change::default());
    };
    let _exclusive = lifecycle::Exclusive::acquire()?;
    driver_package::remove(&mut DriverStore, &own)
}

pub(super) fn doctor(receipt: &Receipt) -> Result<Value, WinctlError> {
    let published = DriverStore.published()?;
    let names: Vec<_> = published.iter().map(|package| &package.name).collect();
    Ok(
        json!({"included":!receipt.driver.is_empty(),"published":names,
        "matches_installation":!receipt.driver.is_empty()
            && published.len() == 1 && published[0].files == receipt.driver}),
    )
}

struct DriverStore;

fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

fn windows_directory() -> Result<PathBuf, WinctlError> {
    let path = std::env::var_os("SystemRoot").map(PathBuf::from);
    path.filter(|path| path.is_absolute())
        .ok_or_else(|| invalid("Windows directory is unknown"))
}

/// The protected copy Windows keeps and installs from.
fn store_location(published: &Path) -> Option<PathBuf> {
    let name = wide(published.as_os_str());
    let mut buffer = vec![0u16; 1024];
    let mut needed = 0;
    let found = unsafe {
        SetupGetInfDriverStoreLocationW(
            name.as_ptr(),
            ptr::null(),
            ptr::null(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut needed,
        )
    };
    let length = buffer.iter().position(|unit| *unit == 0)?;
    (found != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buffer[..length])))
}

/// `pnputil` prints in the language of the system, so only its exit code is
/// used; every result is read back from Windows afterwards.
fn pnputil(arguments: &[&std::ffi::OsStr]) -> Result<bool, WinctlError> {
    let mut child = Command::new(windows_directory()?.join("System32/pnputil.exe"))
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let deadline = Instant::now() + TOOL_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(invalid("pnputil did not finish"));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let step = arguments[0].to_string_lossy();
    match status.code() {
        Some(0) => Ok(false),
        Some(REBOOT_REQUIRED) => Ok(true),
        Some(code) => Err(invalid(&format!(
            "pnputil {step} failed with code {code} (0x{:08X})",
            code as u32
        ))),
        None => Err(invalid(&format!("pnputil {step} was interrupted"))),
    }
}

impl Store for DriverStore {
    fn verify(&mut self, source: &Source) -> Result<(), WinctlError> {
        let inf = wide(source.inf.as_os_str());
        let mut signer = SP_INF_SIGNER_INFO_V2_W {
            cbSize: std::mem::size_of::<SP_INF_SIGNER_INFO_V2_W>() as u32,
            ..Default::default()
        };
        if unsafe { SetupVerifyInfFileW(inf.as_ptr(), ptr::null(), &mut signer) } != 0 {
            return Ok(());
        }
        // A publisher this administrator already trusts arrives as an error.
        let error = std::io::Error::last_os_error();
        match error.raw_os_error().map(|code| code as u32) {
            Some(ERROR_AUTHENTICODE_TRUSTED_PUBLISHER) => Ok(()),
            code => Err(invalid(&format!(
                "Windows does not trust the signature of the tunnel driver package (0x{:08X})",
                code.unwrap_or(0)
            ))),
        }
    }

    fn published(&mut self) -> Result<Vec<Published>, WinctlError> {
        let mut packages = Vec::new();
        for entry in fs::read_dir(windows_directory()?.join("INF"))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if !name.starts_with("oem") || !name.ends_with(".inf") {
                continue;
            }
            let Some(location) = store_location(&entry.path()) else {
                continue;
            };
            let ours = location
                .file_name()
                .is_some_and(|file| file.eq_ignore_ascii_case(driver_package::INF));
            let Some(directory) = location.parent().filter(|_| ours) else {
                continue;
            };
            let mut files = Files::new();
            for part in driver_package::NAMES {
                files.insert(
                    part.into(),
                    package::hash(&package::read_regular(&directory.join(part), PART)?),
                );
            }
            packages.push(Published { name, files });
        }
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(packages)
    }

    fn nodes(&mut self) -> Result<Vec<String>, WinctlError> {
        let filter = wide(ENUMERATOR.as_ref());
        let flags = CM_GETIDLIST_FILTER_ENUMERATOR;
        for _ in 0..8 {
            let mut length = 0;
            let sized = unsafe { CM_Get_Device_ID_List_SizeW(&mut length, filter.as_ptr(), flags) };
            // Windows does not know the enumerator before the first adapter.
            if sized == CR_NO_SUCH_VALUE {
                return Ok(Vec::new());
            }
            if sized != CR_SUCCESS {
                return Err(invalid("adapter nodes were not listed"));
            }
            let mut buffer = vec![0u16; length as usize + 1];
            let listed = unsafe {
                CM_Get_Device_ID_ListW(
                    filter.as_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    flags,
                )
            };
            if listed == CR_SUCCESS {
                return Ok(buffer
                    .split(|unit| *unit == 0)
                    .filter(|id| !id.is_empty())
                    .map(String::from_utf16_lossy)
                    .collect());
            }
        }
        Err(invalid("adapter nodes kept changing"))
    }

    fn remove_node(&mut self, id: &str) -> Result<bool, WinctlError> {
        pnputil(&["/remove-device".as_ref(), id.as_ref()])
    }

    fn add(&mut self, source: &Source) -> Result<bool, WinctlError> {
        // Without /install: the adapter itself appears with the tunnel.
        pnputil(&["/add-driver".as_ref(), source.inf.as_os_str()])
    }

    fn delete(&mut self, name: &str) -> Result<bool, WinctlError> {
        pnputil(&[
            "/delete-driver".as_ref(),
            name.as_ref(),
            "/uninstall".as_ref(),
        ])
    }
}
