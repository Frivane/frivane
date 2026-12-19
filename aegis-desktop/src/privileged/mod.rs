mod connect;
mod connection;
mod diagnostics;
mod disconnect;
mod enroll;
mod install;
mod policy;
mod preflight;
mod process;
mod recovery;
mod refusal;
mod release;
mod store;
mod tunnel;
mod uninstall;

use crate::{
    action::Action,
    model::{State, Step},
    Result,
};
use std::io::Read;

pub fn run(action: Action) -> Result<()> {
    // SAFETY: getuid/geteuid have no preconditions.
    if unsafe { libc::geteuid() } != 0 || unsafe { libc::getuid() } != 0 {
        return Err("root required".into());
    }
    let uid = std::env::var("PKEXEC_UID").map_or(Ok(0), |s| s.parse::<u32>())?;
    let store = store::Store::open()?;
    let _lock = store.directory.lock()?;
    let mut state = store.load()?;
    if state.step != Step::Welcome && uid != 0 && uid != state.owner {
        return Err("setup belongs to another user".into());
    }
    match action {
        Action::Import => {
            let mut raw = zeroize::Zeroizing::new(Vec::new());
            std::io::stdin()
                .take(crate::invitation::MAX_BYTES as u64 + 1)
                .read_to_end(&mut raw)?;
            enroll::import(&store, &mut state, uid, &raw)?;
        }
        Action::Advance => advance(&store, &mut state)?,
        Action::Status => (),
        Action::Watch => {
            tunnel::installed(&state)?;
            drop(_lock);
            return connection::watch();
        }
        Action::Connect => connect::run(&state)?,
        Action::Disconnect => disconnect::run(&state)?,
        Action::Reboot => {
            if state.step != Step::AwaitReboot {
                return Err("no setup reboot pending".into());
            }
            process::run("/usr/bin/systemctl", &["reboot"])?;
        }
        Action::Diagnostics => {
            print!("{}", diagnostics::collect(&state)?);
            return Ok(());
        }
        Action::Uninstall => {
            let consumed = state.redeemed;
            uninstall::run(&store, &mut state)?;
            println!(
                "{}",
                serde_json::to_string(&crate::model::Status {
                    step: Step::Removed,
                    connection_status_v1: None,
                    service: crate::model::Service::Disconnected,
                    invitation_consumed: consumed,
                })?
            );
            return Ok(());
        }
    }
    let status = tunnel::status(&state)?;
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

fn advance(store: &store::Store, state: &mut State) -> Result<()> {
    release::prepare()?;
    match state.step {
        Step::PrepareDistro
        | Step::PrepareCloud
        | Step::Detect
        | Step::PrepareClassic
        | Step::Apply
        | Step::AwaitReboot
        | Step::Verify => policy::advance(store, state),
        Step::Assess
        | Step::PrepareIdentity
        | Step::Inspect
        | Step::Redeem
        | Step::RedeemPending => enroll::advance(store, state),
        Step::Install | Step::Installing => install::advance(store, state),
        _ => Err("no setup step pending".into()),
    }
}
