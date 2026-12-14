use super::{preflight, process, store::Store};
use crate::{
    distro,
    model::{State, Step},
    Result, RELEASE,
};

pub fn advance(store: &Store, state: &mut State) -> Result<()> {
    let distro = distro::current()?;
    let plan = distro::plan(distro, RELEASE, std::env::consts::ARCH)?;
    if state.distro != distro.id() {
        return Err("saved distribution differs; operator recovery required".into());
    }
    if state.step == Step::PrepareDistro && state.cursor == 0 {
        preflight::run(distro.id())?;
    }
    let boot = boot_id()?;
    distro::progress::advance(state, &plan, &boot, |command| {
        let args: Vec<&str> = command.argv.iter().skip(1).map(String::as_str).collect();
        process::run_bounded(&command.argv[0], &args, command.timeout_s)?;
        Ok(())
    })
    .map_err(|error| super::refusal::explain(distro, &error.to_string()))?;
    store.save(state)
}

fn boot_id() -> Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
