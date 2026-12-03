//! The IPv6 capture operations the legacy root engine performed in-process,
//! as an explicit ordered plan the privileged owner applies with `ip`.
//!
//! Order and tolerance match `tun_smoltcp_engine::run_tun_engine`: bring the
//! owned TUN up, own the anchor address, pin the IPv4-mapped range and every
//! literal IPv6 relay exclude back onto the native default path, then install
//! the `::/1` + `8000::/1` capture halves (the real `::/0` is never touched).
//! Applying records only what succeeded; failure or stop removes exactly that,
//! in reverse, and finally the owned device.

use crate::wire::{valid_pinned, IfName};
use crate::MAX_PINNED;
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// Failure aborts and rolls back.
    Required,
    /// Failure is tolerated (legacy behavior) and records no undo.
    Optional,
    /// Idempotent removal of a stale copy left by a SIGKILLed predecessor.
    Cleanup,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub kind: StepKind,
    pub argv: Vec<String>,
    pub undo: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePlan {
    pub ifname: IfName,
    pub steps: Vec<Step>,
    pub pinned: Vec<Ipv6Addr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// An IPv6 relay exclude exists but no IPv6 default path can pin it.
    RelayLoop,
    /// A gateway or device token is not a plain address/interface name.
    Token,
    PinnedCount,
    PinnedAddress,
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::RelayLoop => {
                "BLOCKED_BY_RELAY_LOOP: IPv6 relay exclude without an IPv6 default route"
            }
            Self::Token => "BLOCKED_BY_TUN_ROUTE: default route token refused",
            Self::PinnedCount => "BLOCKED_BY_TUN_ROUTE: too many IPv6 relay excludes",
            Self::PinnedAddress => "BLOCKED_BY_TUN_ROUTE: IPv6 relay exclude refused",
        })
    }
}

impl std::error::Error for PlanError {}

/// Everything an applied plan installed, for the owner's stop path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub ifname: IfName,
    pub undo: Vec<Vec<String>>,
}

impl Applied {
    /// Reverse of what was applied, then the owned device itself.
    pub fn teardown_commands(&self) -> Vec<Vec<String>> {
        teardown(&self.undo, &self.ifname)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyFailure {
    /// Index of the required step that failed.
    pub step: usize,
    pub teardown: Vec<Vec<String>>,
}

/// Parse `ip -6 route show default`: the first `default via <ipv6> dev <if>`.
pub fn parse_default_gw_dev(text: &str) -> Option<(String, String)> {
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first() != Some(&"default") {
            continue;
        }
        let mut gateway = None;
        let mut device = None;
        for pair in tokens.windows(2) {
            match pair[0] {
                "via" if gateway.is_none() => gateway = Some(pair[1]),
                "dev" if device.is_none() => device = Some(pair[1]),
                _ => {}
            }
        }
        if let (Some(gateway), Some(device)) = (gateway, device) {
            return (gateway.parse::<Ipv6Addr>().is_ok() && IfName::new(device).is_ok())
                .then(|| (gateway.to_owned(), device.to_owned()));
        }
    }
    None
}

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// A WAN pin add or delete, always with the pin protocol (F43 T7): the
/// stale-copy delete never removes another owner's route of the same
/// prefix, gateway and device; such a route fails the add instead.
fn route(verb: &str, destination: &str, gateway: &str, device: &str) -> Vec<String> {
    let proto = crate::WAN_PIN_PROTO.to_string();
    words(&[
        "-6",
        "route",
        verb,
        destination,
        "via",
        gateway,
        "dev",
        device,
        "proto",
        &proto,
    ])
}

/// Production plan: set the locally assessed MTU before bringing the TUN up.
/// The existing rollback removes the owned TUN if even this first step fails.
pub fn plan_with_mtu(
    ifname: &IfName,
    anchor: Ipv6Addr,
    gateway: Option<(&str, &str)>,
    excludes: &[Ipv6Addr],
    mtu: usize,
) -> Result<RoutePlan, PlanError> {
    if !(aegis_vm_detect::VM_MTU..=aegis_vm_detect::DEFAULT_MTU).contains(&mtu) {
        return Err(PlanError::Token);
    }
    let mut plan = plan(ifname, anchor, gateway, excludes)?;
    plan.steps.insert(
        0,
        Step {
            kind: StepKind::Required,
            argv: words(&["link", "set", ifname.as_str(), "mtu", &mtu.to_string()]),
            undo: None,
        },
    );
    Ok(plan)
}

/// Build the capture plan. `gateway` is `(via, dev)` from the IPv6 default.
pub fn plan(
    ifname: &IfName,
    anchor: Ipv6Addr,
    gateway: Option<(&str, &str)>,
    excludes: &[Ipv6Addr],
) -> Result<RoutePlan, PlanError> {
    let mut pinned: Vec<Ipv6Addr> = Vec::new();
    for address in excludes {
        if !valid_pinned(address) {
            return Err(PlanError::PinnedAddress);
        }
        if !pinned.contains(address) {
            pinned.push(*address);
        }
    }
    if pinned.len() > MAX_PINNED {
        return Err(PlanError::PinnedCount);
    }
    if let Some((via, dev)) = gateway {
        if via.parse::<Ipv6Addr>().is_err() || IfName::new(dev).is_err() {
            return Err(PlanError::Token);
        }
    } else if !pinned.is_empty() {
        return Err(PlanError::RelayLoop);
    }
    let name = ifname.as_str();
    let mut steps = vec![
        Step {
            kind: StepKind::Required,
            argv: words(&["link", "set", name, "up"]),
            undo: None,
        },
        Step {
            kind: StepKind::Required,
            argv: words(&["-6", "addr", "add", &format!("{anchor}/128"), "dev", name]),
            undo: None,
        },
    ];
    if let Some((via, dev)) = gateway {
        let mapped = "::ffff:0:0/96";
        steps.push(Step {
            kind: StepKind::Cleanup,
            argv: route("del", mapped, via, dev),
            undo: None,
        });
        steps.push(Step {
            kind: StepKind::Optional,
            argv: route("add", mapped, via, dev),
            undo: Some(route("del", mapped, via, dev)),
        });
        for address in &pinned {
            let destination = format!("{address}/128");
            steps.push(Step {
                kind: StepKind::Cleanup,
                argv: route("del", &destination, via, dev),
                undo: None,
            });
            steps.push(Step {
                kind: StepKind::Required,
                argv: route("add", &destination, via, dev),
                undo: Some(route("del", &destination, via, dev)),
            });
        }
    }
    for half in ["::/1", "8000::/1"] {
        steps.push(Step {
            kind: StepKind::Required,
            argv: words(&["-6", "route", "add", half, "dev", name]),
            undo: Some(words(&["-6", "route", "del", half, "dev", name])),
        });
    }
    Ok(RoutePlan {
        ifname: ifname.clone(),
        steps,
        pinned,
    })
}

fn teardown(undo: &[Vec<String>], ifname: &IfName) -> Vec<Vec<String>> {
    let mut commands: Vec<Vec<String>> = undo.iter().rev().cloned().collect();
    commands.push(words(&["link", "del", ifname.as_str()]));
    commands
}

/// The owner's durable record of its WAN pins (F43), supplied by the client
/// binary: the client's ledger format, owner identity (pid, boot, start
/// time) and pin protocol, in the owner's own directory.
pub trait PinJournal {
    /// Delete the recorded pins of owners that are gone. Runs first in a
    /// privileged owner start, before anything that can fail.
    fn reap(&mut self);
    /// Refuse while the pin protocol is not the owner's alone.
    fn preflight(&mut self) -> Result<(), String>;
    /// Record every pin durably before any of them is added.
    fn record(&mut self, pins: &[String]) -> Result<(), String>;
    /// Delete the recorded pins still present; a record goes only once its
    /// pin is deleted or confirmed absent.
    fn settle(&mut self);
}

/// No journal: a plan with pins is refused.
pub struct NoPinJournal;

impl PinJournal for NoPinJournal {
    fn reap(&mut self) {}

    fn preflight(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn record(&mut self, _pins: &[String]) -> Result<(), String> {
        Err("BLOCKED_BY_EXCLUDE_LEDGER: no WAN pin journal in this binary".to_owned())
    }

    fn settle(&mut self) {}
}

impl RoutePlan {
    /// The WAN pins (`"<prefix> via <gw> dev <dev>"`) this plan adds.
    pub fn pin_routes(&self) -> Vec<String> {
        self.steps
            .iter()
            .filter(|step| {
                step.undo.is_some()
                    && step.argv.len() >= 8
                    && step.argv[..3] == ["-6", "route", "add"]
                    && step.argv[4] == "via"
                    && step.argv[6] == "dev"
            })
            .map(|step| step.argv[3..8].join(" "))
            .collect()
    }
}

/// Install the plan for a privileged owner. Its WAN pins are checked and
/// recorded in the journal before any route changes; a refusal changes
/// nothing. A failure rolls back exactly what was applied, then settles the
/// journal: a record goes only once its pin is gone.
pub fn start(
    plan: &RoutePlan,
    journal: &mut dyn PinJournal,
    mut run: impl FnMut(&[String]) -> bool,
) -> Result<Applied, String> {
    let pins = plan.pin_routes();
    if !pins.is_empty() {
        journal.preflight()?;
        journal.record(&pins)?;
    }
    apply(plan, &mut run).map_err(|failure| {
        for command in &failure.teardown {
            run(command);
        }
        journal.settle();
        format!(
            "BLOCKED_BY_TUN_ROUTE: required capture step {} failed",
            failure.step
        )
    })
}

/// Remove what `start` installed, then the owned device, then settle the
/// journal.
pub fn stop(
    applied: &Applied,
    journal: &mut dyn PinJournal,
    mut run: impl FnMut(&[String]) -> bool,
) {
    for command in applied.teardown_commands() {
        run(&command);
    }
    journal.settle();
}

/// Apply with `run` (true = success). Never stops on a cleanup or optional
/// failure; a required failure returns the exact rollback to execute.
pub fn apply(
    plan: &RoutePlan,
    mut run: impl FnMut(&[String]) -> bool,
) -> Result<Applied, ApplyFailure> {
    let mut undo = Vec::new();
    for (index, step) in plan.steps.iter().enumerate() {
        let ok = run(&step.argv);
        match (step.kind, ok) {
            (StepKind::Required, false) => {
                return Err(ApplyFailure {
                    step: index,
                    teardown: teardown(&undo, &plan.ifname),
                });
            }
            (StepKind::Required | StepKind::Optional, true) => {
                if let Some(command) = &step.undo {
                    undo.push(command.clone());
                }
            }
            _ => {}
        }
    }
    Ok(Applied {
        ifname: plan.ifname.clone(),
        undo,
    })
}
