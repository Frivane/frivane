use super::*;
use aegis_core::{tunnel_policy::WindowsTunnelSettings, TunnelTransportFamily};
use std::net::IpAddr;
use windows_sys::Win32::{Foundation::*, System::Threading::*};

#[test]
fn uninstall_waits_for_external_delete_lock() {
    use std::os::windows::fs::OpenOptionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("locked.exe");
    fs::write(&path, b"synthetic locked file").unwrap();
    let holder = fs::OpenOptions::new()
        .read(true)
        .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ)
        .open(&path)
        .unwrap();
    assert_eq!(fs::remove_file(&path).unwrap_err().raw_os_error(), Some(32));
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(holder);
    });
    let result = remove_verified_binary(&path, Instant::now() + Duration::from_secs(5));
    release.join().unwrap();
    result.unwrap();
    assert!(!path.exists());
}

// SEC_IMAGE reproduces the access-denied deletion caused by a mapped EXE.
// A readonly attribute is not sufficient: Rust's Windows removal can clear it.
struct MappedImage {
    _section: std::os::windows::io::OwnedHandle,
    view: usize,
}
impl Drop for MappedImage {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::*;
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as *mut _,
            });
        }
    }
}
fn mapped_image(path: &Path) -> MappedImage {
    use std::os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::{Storage::FileSystem::*, System::Memory::*};
    fs::copy(std::env::current_exe().unwrap(), path).unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
        .unwrap();
    let section = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            std::ptr::null(),
            PAGE_READONLY | SEC_IMAGE,
            0,
            0,
            std::ptr::null(),
        )
    };
    assert!(!section.is_null(), "{}", std::io::Error::last_os_error());
    let section = unsafe { OwnedHandle::from_raw_handle(section) };
    let view = unsafe { MapViewOfFile(section.as_raw_handle(), FILE_MAP_READ, 0, 0, 0) };
    assert!(!view.Value.is_null(), "{}", std::io::Error::last_os_error());
    MappedImage {
        _section: section,
        view: view.Value as usize,
    }
}

#[test]
fn uninstall_waits_for_external_image_mapping_to_clear() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("mapped.exe");
    let image = mapped_image(&path);
    assert_eq!(fs::remove_file(&path).unwrap_err().raw_os_error(), Some(5));
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        drop(image);
    });
    let result = remove_verified_binary(&path, Instant::now() + Duration::from_secs(5));
    release.join().unwrap();
    result.unwrap();
    assert!(!path.exists());
}

#[test]
fn uninstall_timeout_retains_mapped_image() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("retained.exe");
    let image = mapped_image(&path);
    let original = fs::read(&path).unwrap();
    let readonly = fs::metadata(&path).unwrap().permissions().readonly();
    let error = remove_verified_binary(&path, Instant::now()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(error.to_string().contains("file retained"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().readonly(),
        readonly
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    drop(image);
}

#[test]
#[ignore = "administrator, AEGIS_TEST_CLIENT/WINCTL and a loaded aegis-tun driver; isolated service and split routes with system DNS and kill switch disabled"]
fn full_package_service_crash_upgrade_and_rollback() {
    let result_path = std::env::var_os("AEGIS_LIFECYCLE_RESULT").map(PathBuf::from);
    if let Some(output) = &result_path {
        assert!(!output.exists(), "lifecycle result must be a new file");
    }
    let fixture = MachineFixture::new("service-lifecycle");
    let path = fixture.path().to_path_buf();
    let service_name = format!("AegisTunnelTest{}", std::process::id());
    assert_eq!(service::query(&service_name).unwrap()["exists"], false);
    struct Cleanup {
        name: String,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = service::run(ServiceCommand::Uninstall(ServiceNameArg {
                service_name: self.name.clone(),
            }));
        }
    }
    let _cleanup = Cleanup {
        name: service_name.clone(),
    };
    let kit = path.join("kit");
    // With AEGIS_TEST_DRIVER the installer adds and removes the package itself.
    let driver = std::env::var_os("AEGIS_TEST_DRIVER").map(PathBuf::from);
    let built = package::build_with_driver(
        &PathBuf::from(std::env::var_os("AEGIS_TEST_CLIENT").unwrap()),
        &PathBuf::from(std::env::var_os("AEGIS_TEST_WINCTL").unwrap()),
        &kit,
        "1".repeat(40),
        driver.as_deref(),
    )
    .unwrap();
    let mut cfg = Settings {
        mode: Mode::Relay,
        windows_tunnel: Some(WindowsTunnelSettings {
            adapter_name: format!("AEGIS-Service-Test-{}", std::process::id()),
            include_routes: vec!["192.0.2.123/32".into(), "2001:db8::123/128".into()],
            configure_dns: false,
            kill_switch: false,
            ..Default::default()
        }),
        ..Default::default()
    };
    cfg.ingress.allow_fallback = false;
    cfg.relay.server = "127.0.0.1:9".into();
    cfg.relay.server_name = "fixture.test".into();
    cfg.relay.auth_token = "0123456789abcdef".repeat(4);
    cfg.relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    cfg.relay.udp_transport_priority = Some(vec![TunnelTransportFamily::GrpcDatagram]);
    let source = path.join("input.toml");
    InstallAccess::Machine
        .write_new(&source, toml::to_string(&cfg).unwrap().as_bytes())
        .unwrap();
    let v1 = path.join("v1");
    let pin = built["manifest_sha256"].as_str().unwrap().to_owned();
    install(InstallArgs {
        device_online_bundle: None,
        authenticode: Default::default(),
        package: kit.clone(),
        trust: package::trust::TrustArgs::pinned(pin.clone()),
        config: source,
        root: v1.clone(),
        service: true,
        start: true,
        service_name: service_name.clone(),
    })
    .unwrap();
    let first = service::query(&service_name).unwrap();
    assert_eq!(first["state"], "RUNNING");
    let tested_binaries = verify_installed(&v1).unwrap().binaries;
    let diagnostic = operator::doctor(&v1).unwrap();
    assert_eq!(diagnostic["integrity"], "verified");
    if diagnostic["tunnel"]["adapter_present"] != true {
        let failure = json!({
            "schema": "aegis_windows_native_lifecycle_v1",
            "status": "FAIL",
            "phase": "post_install_adapter_lookup",
            "binaries_sha256": tested_binaries,
            "diagnostic": diagnostic,
            "service_after_diagnostic": service::query(&service_name).ok(),
        });
        if let Some(output) = &result_path {
            fs::write(output, serde_json::to_vec_pretty(&failure).unwrap()).unwrap();
        }
        panic!("post-install adapter lookup failed: {failure}");
    }
    assert_eq!(diagnostic["relay_health"], "not_probed");
    assert_eq!(
        operator::doctor(&v1.canonicalize().unwrap()).unwrap()["integrity"],
        "verified"
    );
    let checkpoint = path.join("reboot-checkpoint");
    assert_eq!(
        reboot::prepare(&v1, &checkpoint).unwrap()["status"],
        "awaiting_manual_reboot"
    );
    assert!(reboot::verify(&v1, &checkpoint)
        .unwrap_err()
        .to_string()
        .contains("later Windows boot"));
    // Idempotent connect, explicit disconnect, then restart through the same
    // verified operator surface used by the shipped kit.
    assert_eq!(
        operator::connect(&v1).unwrap()["service"]["process_id"],
        first["process_id"]
    );
    let stopped_process = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE,
            0,
            first["process_id"].as_u64().unwrap() as u32,
        )
    };
    assert!(!stopped_process.is_null());
    assert_eq!(operator::disconnect(&v1).unwrap()["disconnected"], true);
    let exited = unsafe { WaitForSingleObject(stopped_process, 0) };
    unsafe { CloseHandle(stopped_process) };
    assert_eq!(
        exited, WAIT_OBJECT_0,
        "disconnect must wait for the service process, not only SCM STOPPED"
    );
    assert_eq!(service::query(&service_name).unwrap()["state"], "STOPPED");
    assert_eq!(
        operator::connect(&v1).unwrap()["service"]["state"],
        "RUNNING"
    );
    let first = service::query(&service_name).unwrap();
    let pid = first["process_id"].as_u64().unwrap() as u32;
    // Hold and validate a process handle before terminating this test service.
    let handle = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        )
    };
    assert!(!handle.is_null());
    let mut buffer = vec![0u16; 32768];
    let mut length = buffer.len() as u32;
    assert_ne!(
        unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut length) },
        0
    );
    let executable = PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize]));
    assert_eq!(
        executable.canonicalize().unwrap(),
        v1.join("bin/aegis-client.exe").canonicalize().unwrap()
    );
    assert_ne!(unsafe { TerminateProcess(handle, 77) }, 0);
    unsafe {
        CloseHandle(handle);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    loop {
        let current = service::query(&service_name).unwrap();
        if current["state"] == "RUNNING" && current["process_id"] != first["process_id"] {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "SCM crash restart did not become ready: {current}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let recovered_pid = service::query(&service_name).unwrap()["process_id"].clone();
    let state = v1.join("state/retained.txt");
    // Change only a deliberately losing default route on another disposable
    // adapter. Verify the real physical route still wins before waiting for
    // the service to rebuild its own adapter without a process restart.
    {
        use aegis_core::windows_tunnel::{aegis_tun::AegisTun, network};
        let name = cfg.windows_tunnel.as_ref().unwrap().adapter_name.clone();
        // Neither adapter identifier is a generation: the adapter GUID is
        // derived from the adapter name (RFC 4122 v5) and NET_LUID indices
        // are reused, so a rebuilt adapter can carry the identity of the one
        // it replaced. Watch the native events a rebuild must cause instead,
        // registered before the gateway change so none can be missed.
        let original = network::adapter_luid(&name).unwrap();
        let capture = "192.0.2.123".parse().unwrap();
        assert_eq!(
            network::native_route(capture).unwrap().luid,
            original,
            "the running tunnel must own its capture route"
        );
        let destination = "192.0.2.222".parse().unwrap();
        let physical = network::native_route(destination).unwrap();
        let adapter =
            AegisTun::open(&format!("AEGIS-Gateway-Test-{}", std::process::id()), 1280).unwrap();
        // This adapter only holds a route-table event. Do not configure the
        // service's fixed IP addresses on a second simultaneous adapter.
        let mut network = network::NetworkGuard::route_only(adapter.luid).unwrap();
        // Count only what follows the gateway change itself.
        let changes = TunnelChanges::watch();
        network
            .add(network::Route {
                luid: adapter.luid,
                index: network.index,
                prefix: aegis_core::tunnel_policy::Prefix::parse("0.0.0.0/0").unwrap(),
                next_hop: "0.0.0.0".parse().unwrap(),
                scope_id: 0,
                metric: 100000,
                owner_generation: 0x00A1_6E15,
            })
            .unwrap();
        assert_eq!(
            network::native_route(destination).unwrap().luid,
            physical.luid,
            "test route must never replace real connectivity"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let rebuilt = loop {
            if let Ok(current) = network::adapter_luid(&name) {
                if changes.rebuilt(original, current, (capture, 32)) {
                    break current;
                }
            }
            if std::time::Instant::now() >= deadline {
                let failure = json!({
                    "schema": "aegis_windows_native_lifecycle_v1",
                    "status": "FAIL",
                    "phase": "gateway_change_rebuild",
                    "binaries_sha256": tested_binaries,
                    "original_luid": original,
                    "current_luid": network::adapter_luid(&name).ok(),
                    "tunnel_changes": changes.describe(original, (capture, 32)),
                    "service": service::query(&service_name).ok(),
                });
                if let Some(output) = &result_path {
                    fs::write(output, serde_json::to_vec_pretty(&failure).unwrap()).unwrap();
                }
                panic!("gateway change did not rebuild the tunnel: {failure}");
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        drop(changes);
        assert_eq!(
            network::native_route(capture).unwrap().luid,
            rebuilt,
            "the rebuilt tunnel must own its capture route again"
        );
        network.cleanup().unwrap();
        drop(network);
        drop(adapter);
        assert_eq!(
            service::query(&service_name).unwrap()["process_id"],
            recovered_pid,
            "gateway recovery must not restart the process"
        );
    }
    windows_file::write_private_new(&state, b"retained learned state", true).unwrap();
    let v2 = path.join("v2");
    run(ClientArgs {
        command: ClientCommand::Upgrade {
            root: v1.clone(),
            package: kit,
            trust: package::trust::TrustArgs::pinned(pin),
            authenticode: Default::default(),
            new_root: v2.clone(),
        },
    })
    .unwrap();
    service::require_binary_in(&service_name, &v2.join("bin/aegis-client.exe")).unwrap();
    assert_eq!(service::query(&service_name).unwrap()["state"], "RUNNING");
    run(ClientArgs {
        command: ClientCommand::Rollback { root: v2.clone() },
    })
    .unwrap();
    service::require_binary_in(&service_name, &v1.join("bin/aegis-client.exe")).unwrap();
    assert_eq!(service::query(&service_name).unwrap()["state"], "RUNNING");
    assert_eq!(
        aegis_core::secret_file::read_config(&state, 1024)
            .unwrap()
            .as_slice(),
        b"retained learned state"
    );
    run(ClientArgs {
        command: ClientCommand::Uninstall {
            root: v1.clone(),
            remove_driver_certificate: false,
        },
    })
    .unwrap();
    assert_eq!(service::query(&service_name).unwrap()["exists"], false);
    assert!(state.exists());
    assert!(!v2.join("bin/wintun.dll").exists());
    assert!(!v1.join("bin/aegis-client.exe").exists());
    assert!(!v1.join("config/aegis.tunnel-state.json").exists());
    assert!(v1.join("config/aegis.toml").exists());
    assert!(aegis_core::windows_tunnel::network::adapter_luid(
        &cfg.windows_tunnel.as_ref().unwrap().adapter_name
    )
    .is_err());
    if let Some(output) = result_path {
        let result = json!({
            "schema": "aegis_windows_native_lifecycle_v1",
            "status": "PASS",
            "binaries_sha256": tested_binaries,
            "install": true,
            "connect_scm_ready": true,
            "disconnect_reconnect": true,
            "process_crash_scm_recovery": true,
            "route_change_recovery": true,
            "upgrade_and_rollback": true,
            "uninstall_service_binary_adapter_routes": true,
            "configuration_and_state_preserved": true,
            "scope": "isolated service and documentation-only split routes",
            "same_package_upgrade_transaction": true,
            "relay_payload_verified": false,
            "global_kill_switch_verified": false,
            "reboot_performed": false
        });
        windows_file::write_private_new(
            &output,
            &serde_json::to_vec_pretty(&result).unwrap(),
            false,
        )
        .unwrap();
    }
}

/// One add or delete that IP Helper reported for an IP interface or a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunnelChange {
    Interface {
        added: bool,
        luid: u64,
    },
    Route {
        added: bool,
        luid: u64,
        prefix: (IpAddr, u8),
    },
}

/// IP interface and route add/delete notifications in native delivery order,
/// recorded from registration until drop.
struct TunnelChanges {
    events: &'static std::sync::Mutex<Vec<TunnelChange>>,
    handles: Vec<HANDLE>,
}

impl TunnelChanges {
    fn watch() -> Self {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{NotifyIpInterfaceChange, NotifyRouteChange2},
            Networking::WinSock::AF_UNSPEC,
        };
        // Leaked so that no callback can outlive its context.
        let events: &'static std::sync::Mutex<Vec<TunnelChange>> =
            Box::leak(Box::new(std::sync::Mutex::new(Vec::new())));
        let context = std::ptr::from_ref(events).cast::<std::ffi::c_void>();
        let mut changes = Self {
            events,
            handles: Vec::new(),
        };
        let mut handle = std::ptr::null_mut();
        let code = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                context,
                false,
                &mut handle,
            )
        };
        assert_eq!(code, 0, "register IP interface notifications");
        changes.handles.push(handle);
        let mut handle = std::ptr::null_mut();
        let code = unsafe {
            NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, &mut handle)
        };
        assert_eq!(code, 0, "register route notifications");
        changes.handles.push(handle);
        changes
    }

    /// The service deleted its capture route from the `original` adapter,
    /// and after that an IP interface of `current` came up and the capture
    /// route was installed on `current`: a teardown and rebuild of the
    /// adapter and its routes, whatever identity the new adapter has. A
    /// route refresh alone never brings an IP interface up.
    /// - Windows does not always report the old IP interface's deletion when
    ///   a tunnel adapter is recreated with the same name-derived LUID (CI
    ///   run 42336352215), so that event is not required.
    /// - Interface and route notifications arrive on separate registrations
    ///   whose relative order Windows does not guarantee: run 42336352215
    ///   delivered the interface adds first, run 42352441715 the capture
    ///   route first. Both must follow the delete; their order is free.
    fn rebuilt(&self, original: u64, current: u64, capture: (IpAddr, u8)) -> bool {
        let events = self.events.lock().unwrap();
        let Some(deleted) = events.iter().position(|event| {
            *event
                == TunnelChange::Route {
                    added: false,
                    luid: original,
                    prefix: capture,
                }
        }) else {
            return false;
        };
        let later = &events[deleted + 1..];
        later.contains(&TunnelChange::Interface {
            added: true,
            luid: current,
        }) && later.contains(&TunnelChange::Route {
            added: true,
            luid: current,
            prefix: capture,
        })
    }

    fn describe(&self, original: u64, capture: (IpAddr, u8)) -> Vec<String> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| match event {
                TunnelChange::Interface { .. } => true,
                TunnelChange::Route { luid, prefix, .. } => *luid == original || *prefix == capture,
            })
            .take(256)
            .map(|event| format!("{event:?}"))
            .collect()
    }
}

impl Drop for TunnelChanges {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            unsafe {
                windows_sys::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2(handle);
            }
        }
    }
}

/// # Safety
/// `context` must be the event log registered by `TunnelChanges::watch`.
unsafe fn record_change(
    context: *const std::ffi::c_void,
    kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
    change: impl FnOnce(bool) -> TunnelChange,
) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{MibAddInstance, MibDeleteInstance};
    let added = if kind == MibAddInstance {
        true
    } else if kind == MibDeleteInstance {
        false
    } else {
        return;
    };
    let events = unsafe { &*context.cast::<std::sync::Mutex<Vec<TunnelChange>>>() };
    // Never unwind across the native callback boundary.
    if let Ok(mut events) = events.lock() {
        events.push(change(added));
    }
}

unsafe extern "system" fn interface_changed(
    context: *const std::ffi::c_void,
    row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPINTERFACE_ROW,
    kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    // A change notification carries the row's key, including its NET_LUID.
    let Some(row) = (unsafe { row.as_ref() }) else {
        return;
    };
    let luid = unsafe { row.InterfaceLuid.Value };
    unsafe {
        record_change(context, kind, |added| TunnelChange::Interface {
            added,
            luid,
        })
    };
}

unsafe extern "system" fn route_changed(
    context: *const std::ffi::c_void,
    row: *const windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2,
    kind: windows_sys::Win32::NetworkManagement::IpHelper::MIB_NOTIFICATION_TYPE,
) {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    // A change notification carries the row's key: NET_LUID and prefix.
    let Some(row) = (unsafe { row.as_ref() }) else {
        return;
    };
    let prefix = &row.DestinationPrefix;
    let family = unsafe { prefix.Prefix.si_family };
    let address = if family == AF_INET {
        IpAddr::from(unsafe { prefix.Prefix.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
    } else if family == AF_INET6 {
        IpAddr::from(unsafe { prefix.Prefix.Ipv6.sin6_addr.u.Byte })
    } else {
        return;
    };
    let luid = unsafe { row.InterfaceLuid.Value };
    let length = prefix.PrefixLength;
    unsafe {
        record_change(context, kind, |added| TunnelChange::Route {
            added,
            luid,
            prefix: (address, length),
        })
    };
}

#[test]
fn rebuild_signal_needs_route_and_interface_replacement_after_the_delete() {
    use TunnelChange::{Interface, Route};
    let capture = ("192.0.2.123".parse().unwrap(), 32);
    let log = |events: &[TunnelChange]| TunnelChanges {
        events: Box::leak(Box::new(std::sync::Mutex::new(events.to_vec()))),
        handles: Vec::new(),
    };
    // The order Windows delivered on a hosted runner: no interface delete.
    let rebuild = |before, after| {
        [
            Route {
                added: false,
                luid: before,
                prefix: capture,
            },
            Interface {
                added: true,
                luid: after,
            },
            Route {
                added: true,
                luid: after,
                prefix: capture,
            },
        ]
    };
    // A rebuilt adapter may keep its name-derived identity or get another.
    assert!(log(&rebuild(7, 7)).rebuilt(7, 7, capture));
    assert!(log(&rebuild(7, 9)).rebuilt(7, 9, capture));
    // A reported delete of the old interface is accepted, never required.
    let with_delete = [
        Route {
            added: false,
            luid: 7,
            prefix: capture,
        },
        Interface {
            added: false,
            luid: 7,
        },
        Interface {
            added: true,
            luid: 7,
        },
        Route {
            added: true,
            luid: 7,
            prefix: capture,
        },
    ];
    assert!(log(&with_delete).rebuilt(7, 7, capture));
    let complete = rebuild(7, 7);
    for missing in 0..complete.len() {
        let mut partial = complete.to_vec();
        partial.remove(missing);
        assert!(!log(&partial).rebuilt(7, 7, capture), "{partial:?}");
    }
    let mut reversed = complete;
    reversed.reverse();
    assert!(!log(&reversed).rebuilt(7, 7, capture));
    // A route refresh with no interface coming up is not a rebuild, and an
    // interface that came up before the capture route was removed is not
    // part of this rebuild.
    assert!(!log(&[complete[0], complete[2]]).rebuilt(7, 7, capture));
    assert!(!log(&[complete[1], complete[0], complete[2]]).rebuilt(7, 7, capture));
    // Run 42352441715: the capture route came back before the interface
    // notifications were delivered; both after the delete is a rebuild.
    assert!(log(&[complete[0], complete[2], complete[1]]).rebuilt(7, 7, capture));
    // An interface that came up before the delete does not count even when
    // the route comes back afterwards.
    assert!(!log(&[complete[1], complete[0], complete[2]]).rebuilt(7, 7, capture));
    assert!(!log(&rebuild(5, 7)).rebuilt(7, 7, capture));
    let other = ("192.0.2.124".parse().unwrap(), 32);
    assert!(!log(&rebuild(7, 7)).rebuilt(7, 7, other));
    assert_eq!(log(&rebuild(7, 7)).describe(7, capture).len(), 3);
}

#[test]
fn managed_render_keeps_identity_outside_version_directories() {
    let fixture = MachineFixture::new("managed-render");
    let root = fixture.path().to_path_buf();
    let identity = root.as_path().join("identity");
    windows_file::create_machine_private_directory(&identity).unwrap();
    let certificate = rcgen::generate_simple_self_signed(vec!["fixture.test".into()]).unwrap();
    let cert = certificate.cert.pem();
    let key = certificate.key_pair.serialize_pem();
    for (name, contents) in [
        ("device.pem", cert.as_bytes()),
        ("device.key", key.as_bytes()),
        ("ca.pem", cert.as_bytes()),
    ] {
        InstallAccess::Machine
            .write_new(&identity.join(name), contents)
            .unwrap();
    }
    let mut cfg = Settings {
        mode: Mode::Relay,
        windows_tunnel: Some(Default::default()),
        ..Default::default()
    };
    cfg.ingress.allow_fallback = false;
    cfg.relay.server = "192.0.2.10:443".into();
    cfg.relay.server_name = "fixture.test".into();
    cfg.relay.ca_cert = Some(identity.join("ca.pem"));
    cfg.relay.transport_priority = vec![TunnelTransportFamily::GrpcStream];
    cfg.relay.udp_transport_priority = Some(vec![TunnelTransportFamily::GrpcDatagram]);
    cfg.relay.tls_backend = aegis_core::RelayTlsBackend::Rustls;
    cfg.relay.inner_tls = Some(aegis_core::secure_channel::ClientSettings {
        kx_floor: None,
        server_name: "fixture.test".into(),
        server_ca: identity.join("ca.pem"),
        cert: identity.join("device.pem"),
        key: identity.join("device.key"),
    });
    for version in ["first", "upgrade"] {
        let (rendered, copies) = render_settings_online(
            &mut cfg.clone(),
            root.as_path(),
            &root.as_path().join(version),
            true,
        )
        .unwrap();
        let parsed: Settings = toml::from_str(std::str::from_utf8(&rendered).unwrap()).unwrap();
        let inner = parsed.relay.inner_tls.unwrap();
        assert_eq!(inner.key, identity.join("device.key"));
        assert_eq!(inner.cert, identity.join("device.pem"));
        assert!(!copies.contains_key("device.pem"));
        assert!(!copies.contains_key("device-key.pem"));
    }
    assert!(render_settings_online(&mut cfg, root.as_path(), root.as_path(), true).is_err());
    assert_eq!(
        fs::read(identity.join("device.key")).unwrap(),
        key.as_bytes()
    );
}
