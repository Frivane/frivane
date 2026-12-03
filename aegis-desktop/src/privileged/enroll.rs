use super::{process, store::Store};
use crate::{
    invitation,
    model::{State, Step},
    secure::Directory,
    Result, BUNDLE, IDENTITY,
};
use std::path::Path;

pub fn import(store: &Store, state: &mut State, uid: u32, raw: &[u8]) -> Result<()> {
    if state.step != Step::Welcome {
        return Err("existing setup must be resumed; identity replacement refused".into());
    }
    let distro = crate::distro::current()?;
    let plan = crate::distro::plan(distro, crate::RELEASE, std::env::consts::ARCH)?;
    let invite = invitation::parse(raw)?;
    match std::fs::symlink_metadata(IDENTITY) {
        Ok(_) => return Err("existing device identity requires operator recovery".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let bundle = Directory::open(Path::new(BUNDLE), 0, true)?;
    for (name, bytes) in invitation::MEMBERS.iter().zip(&invite.members) {
        bundle.write(name, bytes)?;
    }
    store.directory.write("invitation", raw)?;
    *state = State {
        step: Step::PrepareDistro,
        distro: distro.id().into(),
        plan_hash: crate::distro::plan_hash(&plan),
        cursor: 0,
        device_id: invite.device_id,
        boot_id: String::new(),
        owner: uid,
        redeemed: false,
    };
    store.save(state)
}

pub fn advance(store: &Store, state: &mut State) -> Result<()> {
    let next = match state.step {
        Step::Assess => {
            process::installer(&[
                "client",
                "--assess-only",
                "--bundle",
                BUNDLE,
                "--profile",
                "full-wide-tun",
            ])?;
            Step::PrepareIdentity
        }
        Step::PrepareIdentity => {
            process::device(&[
                "prepare",
                "--device-id",
                &state.device_id,
                "--identity-dir",
                IDENTITY,
                "--device-ca",
                &format!("{BUNDLE}/device-ca.pem"),
            ])?;
            Step::Inspect
        }
        Step::Inspect => {
            process::device(&[
                "bundle-inspect",
                "--bundle-dir",
                BUNDLE,
                "--identity-dir",
                IDENTITY,
                "--json",
            ])?;
            Step::Redeem
        }
        Step::Redeem => {
            // Persist before the network request. A lost reply can only resume
            // the client's saved request; never read the invitation a second time.
            state.step = Step::RedeemPending;
            store.save(state)?;
            redeem(true)?;
            store.directory.remove("invitation")?;
            Step::Install
        }
        Step::RedeemPending => {
            redeem(false)?;
            store.directory.remove("invitation")?;
            Step::Install
        }
        _ => return Err("invalid enrollment step".into()),
    };
    state.step = next;
    if next == Step::Install {
        state.redeemed = true;
    }
    store.save(state)
}

fn redeem(first: bool) -> Result<()> {
    let file = format!("{}/invitation", crate::STATE);
    let mut args = vec!["redeem", "--identity-dir", IDENTITY, "--bundle-dir", BUNDLE];
    if first {
        args.extend(["--invitation-file", &file]);
    }
    // Never forward successful enrollment JSON to logs, diagnostics or UI.
    process::device(&args)?;
    Ok(())
}
