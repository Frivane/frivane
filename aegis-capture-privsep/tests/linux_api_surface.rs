//! Compile-time contract for the Linux client glue (`aegis-client` main.rs,
//! `tun_smoltcp_engine.rs`, `udp_redirect_proxy.rs`). It mirrors the exact
//! calls and types the glue uses so a Linux-like target check catches API
//! drift; it performs no kernel operation.
#![cfg(any(target_os = "linux", target_os = "android"))]

use aegis_capture_privsep::helper::{run_cli, Hooks, OriginLookup};
use aegis_capture_privsep::worker::{
    grant_socket_from_env, query_origin_v4, request_tun_grant, HelperLiveness, WorkerGrant,
};
use aegis_capture_privsep::GRANT_SOCKET;
use std::ffi::OsString;
use std::net::{Ipv6Addr, SocketAddrV4};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

fn origin(_: SocketAddrV4) -> Option<SocketAddrV4> {
    None
}

fn assert_send_sync<T: Send + Sync + 'static>() {}

#[test]
fn client_glue_types_are_stable() {
    assert_send_sync::<HelperLiveness>();
    let _: Hooks = Hooks {
        origin_v4: Some(origin as OriginLookup),
        pin_journal: None,
    };
    let _: fn(Vec<OsString>, Hooks) -> ExitCode = run_cli;
    let _: fn() -> Result<Option<PathBuf>, String> = grant_socket_from_env;
    let _ = |excludes: &Vec<Ipv6Addr>| -> Result<(OwnedFd, Arc<HelperLiveness>), String> {
        let WorkerGrant { tun, helper, .. } =
            request_tun_grant(Path::new(GRANT_SOCKET), "aegis-tun0", excludes)?;
        Ok((tun, Arc::new(helper)))
    };
    let _ = |peer: SocketAddrV4| -> Option<SocketAddrV4> {
        query_origin_v4(Path::new(GRANT_SOCKET), peer)
            .ok()
            .flatten()
    };
}

#[test]
fn unset_setting_keeps_the_legacy_in_process_engine() {
    if std::env::var_os(aegis_capture_privsep::GRANT_SOCKET_ENV).is_none() {
        assert_eq!(grant_socket_from_env(), Ok(None));
    }
}
