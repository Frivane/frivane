//! B-06 macOS LAN gateway, step G5: the host's gateway verbs.
//!
//! - `--gateway-status`: the helper's registration (`SMAppService`) and,
//!   when it runs, its state. Read-only.
//! - `--gateway-enable IFACE CIDR[,CIDR...]`: register the helper daemon
//!   when needed (macOS then asks the user to allow it in Login Items),
//!   ask an administrator at the password-only prompt
//!   (`dev.aegis.macos.gateway-change`), then send the schema-1 scope and
//!   the authorization form to the helper, which admits it (or refuses
//!   before any change) and holds the gateway CLOSED until the provider's
//!   gate opens.
//! - `--gateway-disable`: the administrator prompt, the helper's opt-out
//!   back to the baseline, then the helper daemon is unregistered. With no
//!   helper journal (the gateway is off) the daemon is only unregistered,
//!   without a prompt: nothing on the network changes.
//!
//! MAC and port scope (schema 2) are not offered: they are enforceable
//! only on physical bridge members the leak guard sees (design §5.5,
//! P1-7 unmeasured), and the helper refuses them until then.
//!
//! Every line printed is a fixed token line; no address is logged by the
//! host (the scope is the administrator's own input, echoed only in the
//! status line on their terminal).
use crate::gateway_scope::{GatewayScope, Ipv4Net, CAPTURE};
use crate::gateway_wire::{HelperReply, HelperStatus};

/// `--gateway-*` refused by the helper (code printed).
pub const EXIT_GATEWAY_REFUSED: i32 = 50;
/// The helper is not registered, not running or unreachable.
pub const EXIT_GATEWAY_HELPER_UNAVAILABLE: i32 = 51;
/// macOS asks the user to allow the helper in System Settings first.
pub const EXIT_GATEWAY_APPROVAL_REQUIRED: i32 = 52;
/// `SMAppService` register or unregister failed.
pub const EXIT_GATEWAY_REGISTRATION_FAILED: i32 = 53;
/// The helper answered, but its state is LOCKED (an administrator must opt
/// in again or out).
pub const EXIT_GATEWAY_LOCKED: i32 = 54;

/// The plist the app bundle carries in `Contents/Library/LaunchDaemons`.
pub const HELPER_PLIST: &str = "dev.aegis.macos.Gateway.plist";
pub const HELPER_LABEL: &str = "dev.aegis.macos.Gateway";

/// The gateway verbs (host flags).
pub const GATEWAY_FLAGS: [&str; 3] = ["--gateway-status", "--gateway-enable", "--gateway-disable"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayCommand {
    Status,
    /// The schema-1 scope file the helper is sent.
    Enable {
        scope: Vec<u8>,
        interface: String,
    },
    Disable,
}

/// Parse the gateway verb operands (`args` after the program name). The
/// scope is validated here exactly as the helper will (schema 1), so a
/// usage error never reaches the prompt.
pub fn parse_gateway_args(args: &[&str]) -> Option<Result<GatewayCommand, &'static str>> {
    match args {
        ["--gateway-status"] => Some(Ok(GatewayCommand::Status)),
        ["--gateway-disable"] => Some(Ok(GatewayCommand::Disable)),
        ["--gateway-status" | "--gateway-disable", _, ..] => Some(Err("gateway_operand_refused")),
        ["--gateway-enable", interface, cidrs] => Some(enable(interface, cidrs)),
        ["--gateway-enable", ..] => Some(Err("gateway_enable_operands")),
        _ => None,
    }
}

fn enable(interface: &str, cidrs: &str) -> Result<GatewayCommand, &'static str> {
    if interface.starts_with('-') || cidrs.starts_with('-') {
        return Err("gateway_enable_operands");
    }
    let mut list = Vec::new();
    for cidr in cidrs.split(',') {
        list.push(Ipv4Net::parse(cidr)?.to_string());
    }
    let quoted: Vec<String> = list.iter().map(|c| format!("\"{c}\"")).collect();
    if !crate::gateway_scope::sharing_bridge(interface) {
        return Err("lan_interface_not_sharing_bridge");
    }
    let text = format!(
        "{{\"capture\":\"{CAPTURE}\",\"ip_families\":[\"ipv4\"],\"lan\":[{{\"client_cidrs\":[{}],\"interface\":\"{interface}\"}}],\"opt_in\":true,\"schema\":1}}",
        quoted.join(",")
    );
    let scope = GatewayScope::parse(text.as_bytes())?;
    Ok(GatewayCommand::Enable {
        scope: scope.to_file_json().into_bytes(),
        interface: interface.to_owned(),
    })
}

/// `SMAppServiceStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
    Unknown(isize),
}

impl Registration {
    pub fn from_raw(raw: isize) -> Self {
        match raw {
            0 => Self::NotRegistered,
            1 => Self::Enabled,
            2 => Self::RequiresApproval,
            3 => Self::NotFound,
            other => Self::Unknown(other),
        }
    }
    pub fn token(self) -> &'static str {
        match self {
            Self::NotRegistered => "not_registered",
            Self::Enabled => "enabled",
            Self::RequiresApproval => "requires_approval",
            Self::NotFound => "not_found",
            Self::Unknown(_) => "unknown",
        }
    }
}

/// What `--gateway-enable` does about the helper's registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationStep {
    /// Registered and allowed: go on to the prompt.
    Proceed,
    /// Register first (macOS posts "Background Items Added").
    Register,
    /// Stop: the user must allow AEGIS in Login Items first.
    AwaitApproval,
    /// Stop: the app bundle does not carry the helper plist.
    Missing,
}

pub fn registration_step(registration: Registration) -> RegistrationStep {
    match registration {
        Registration::Enabled => RegistrationStep::Proceed,
        Registration::NotRegistered => RegistrationStep::Register,
        Registration::RequiresApproval => RegistrationStep::AwaitApproval,
        Registration::NotFound | Registration::Unknown(_) => RegistrationStep::Missing,
    }
}

/// The status line: registration then the helper's state.
pub fn status_line(registration: Registration, status: Option<&HelperStatus>) -> String {
    let mut line = format!("gateway registration:{}", registration.token());
    if let Some(status) = status {
        let dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".into());
        line.push_str(&format!(
            " state:{} reason:{} lan:{} tunnel:{} clients:{} authority:{} build:{}/{} forwarding:{}/{} pf:{} tamper:{} mac_scope:{}",
            status.state,
            status.reason,
            dash(&status.lan),
            dash(&status.tunnel),
            if status.clients.is_empty() {
                "-".into()
            } else {
                status.clients.join(",")
            },
            status.authority.map_or("-", |a| a.token()),
            status.kernel_build,
            status.build_status,
            status.forwarding_v4,
            status.forwarding_v6,
            if status.pf_enabled { "on" } else { "off" },
            status.tamper,
            if status.mac_scope_enforceable { "enforced" } else { "not_enforceable" },
        ));
    }
    line
}

/// The exit code of a helper reply: 0 for a status (LOCKED is 54), the
/// refusal's own code family otherwise.
pub fn reply_exit(reply: &Result<HelperReply, &'static str>) -> i32 {
    match reply {
        Ok(HelperReply::Status(status)) if status.state == "locked" => EXIT_GATEWAY_LOCKED,
        Ok(HelperReply::Status(_)) => 0,
        Ok(HelperReply::Refused(code)) if code.starts_with("gateway_authorization") => {
            crate::host_lifecycle::EXIT_AUTHORIZATION_REFUSED
        }
        Ok(HelperReply::Refused(_)) => EXIT_GATEWAY_REFUSED,
        Err("xpc_unavailable" | "xpc_connection_create_failed" | "xpc_interrupted") => {
            EXIT_GATEWAY_HELPER_UNAVAILABLE
        }
        Err(code) if code.starts_with("peer_") => EXIT_GATEWAY_HELPER_UNAVAILABLE,
        Err(_) => crate::host_lifecycle::EXIT_XPC_REFUSED,
    }
}

/// What the user is told to do (English; the menu shows its own words).
pub fn approval_hint() -> &'static str {
    "Allow Frivane in System Settings > General > Login Items & Extensions > Allow in the Background, then run --gateway-enable again."
}

// ---------------------------------------------------------------------------
// Native: SMAppService and the verbs.

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::gateway_wire::HelperVerb;
    use crate::identity_import::authorization::{
        approve_gateway_change, refusal_report, GatewayChange,
    };
    use crate::provider_xpc::query_gateway_helper;
    use objc2::msg_send;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2_foundation::{NSError, NSString};

    #[link(name = "ServiceManagement", kind = "framework")]
    unsafe extern "C" {
        /// Referenced so the linker keeps ServiceManagement, whose
        /// `SMAppService` class is looked up by name.
        static kSMDomainSystemLaunchd: *const std::ffi::c_void;
    }

    fn service() -> Option<Retained<AnyObject>> {
        let _ = unsafe { std::ptr::read_volatile(&raw const kSMDomainSystemLaunchd) };
        let class = AnyClass::get(c"SMAppService")?;
        let name = NSString::from_str(HELPER_PLIST);
        unsafe { msg_send![class, daemonServiceWithPlistName: &*name] }
    }

    pub fn registration() -> Registration {
        match service() {
            Some(service) => Registration::from_raw(unsafe { msg_send![&service, status] }),
            None => Registration::NotFound,
        }
    }

    fn register() -> Result<(), &'static str> {
        let service = service().ok_or("gateway_service_missing")?;
        let result: Result<(), Retained<NSError>> =
            unsafe { msg_send![&service, registerAndReturnError: _] };
        result.map_err(|_| "gateway_register_failed")
    }

    fn unregister() -> Result<(), &'static str> {
        let service = service().ok_or("gateway_service_missing")?;
        let result: Result<(), Retained<NSError>> =
            unsafe { msg_send![&service, unregisterAndReturnError: _] };
        result.map_err(|_| "gateway_unregister_failed")
    }

    /// The helper's journal exists from the first opt-in change until a
    /// verified opt-out (`gateway_journal`).
    fn journal_exists() -> bool {
        let path = std::path::Path::new(crate::gateway_sys::STATE_DIR)
            .join(crate::gateway_sys::JOURNAL_FILE);
        std::fs::symlink_metadata(path).is_ok()
    }

    fn print_reply(registration: Registration, reply: &Result<HelperReply, &'static str>) -> i32 {
        match reply {
            Ok(HelperReply::Status(status)) => {
                println!("{}", status_line(registration, Some(status)))
            }
            Ok(HelperReply::Refused(code)) => {
                println!("{}", status_line(registration, None));
                eprintln!("gateway refused code:{code}");
            }
            Err(code) => {
                println!("{}", status_line(registration, None));
                eprintln!("gateway helper unavailable code:{code}");
            }
        }
        reply_exit(reply)
    }

    pub fn run(command: GatewayCommand) -> i32 {
        let russian = crate::menu_l10n::system() == crate::menu_l10n::Lang::Ru;
        match command {
            GatewayCommand::Status => {
                let registration = registration();
                if registration != Registration::Enabled {
                    println!("{}", status_line(registration, None));
                    return 0;
                }
                let reply = query_gateway_helper(HelperVerb::Status, None, None, None);
                print_reply(registration, &reply)
            }
            GatewayCommand::Enable { scope, interface } => {
                match registration_step(registration()) {
                    RegistrationStep::Proceed => {}
                    RegistrationStep::Register => {
                        if let Err(code) = register() {
                            eprintln!("gateway registration failed code:{code}");
                            return EXIT_GATEWAY_REGISTRATION_FAILED;
                        }
                        if registration_step(registration()) != RegistrationStep::Proceed {
                            println!("{}", status_line(registration(), None));
                            eprintln!("{}", approval_hint());
                            return EXIT_GATEWAY_APPROVAL_REQUIRED;
                        }
                    }
                    RegistrationStep::AwaitApproval => {
                        println!("{}", status_line(registration(), None));
                        eprintln!("{}", approval_hint());
                        return EXIT_GATEWAY_APPROVAL_REQUIRED;
                    }
                    RegistrationStep::Missing => {
                        println!("{}", status_line(registration(), None));
                        return EXIT_GATEWAY_HELPER_UNAVAILABLE;
                    }
                }
                let approval =
                    match approve_gateway_change(&GatewayChange::Enable { interface, russian }) {
                        Ok(approval) => approval,
                        Err(code) => {
                            if let Some(report) = refusal_report(code) {
                                eprintln!("{report}");
                            }
                            eprintln!("gateway authorization refused code:{code}");
                            return crate::host_lifecycle::EXIT_AUTHORIZATION_REFUSED;
                        }
                    };
                let reply = query_gateway_helper(
                    HelperVerb::Enable,
                    Some(&scope),
                    None,
                    Some(approval.external_form()),
                );
                approval.spend();
                print_reply(registration(), &reply)
            }
            GatewayCommand::Disable => {
                let registration = registration();
                if registration == Registration::NotRegistered
                    || registration == Registration::NotFound
                {
                    println!("{}", status_line(registration, None));
                    return 0;
                }
                // No journal: the helper holds nothing (OFF, or it never
                // ran), so there is nothing to opt out of and no prompt; the
                // daemon is only unregistered.
                if !journal_exists() {
                    if let Err(code) = unregister() {
                        eprintln!("gateway unregister failed code:{code}");
                        return EXIT_GATEWAY_REGISTRATION_FAILED;
                    }
                    println!("{}", status_line(self::registration(), None));
                    return 0;
                }
                let approval = match approve_gateway_change(&GatewayChange::Disable { russian }) {
                    Ok(approval) => approval,
                    Err(code) => {
                        if let Some(report) = refusal_report(code) {
                            eprintln!("{report}");
                        }
                        eprintln!("gateway authorization refused code:{code}");
                        return crate::host_lifecycle::EXIT_AUTHORIZATION_REFUSED;
                    }
                };
                let reply = query_gateway_helper(
                    HelperVerb::Disable,
                    None,
                    None,
                    Some(approval.external_form()),
                );
                approval.spend();
                let off = matches!(&reply, Ok(HelperReply::Status(s)) if s.state == "off");
                let code = print_reply(registration, &reply);
                // Only a verified OFF unregisters the daemon: a helper that
                // still holds state keeps running so it can finish.
                if off {
                    if let Err(code) = unregister() {
                        eprintln!("gateway unregister failed code:{code}");
                        return EXIT_GATEWAY_REGISTRATION_FAILED;
                    }
                    println!("{}", status_line(self::registration(), None));
                }
                code
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use native::{registration, run};

#[cfg(test)]
#[path = "gateway_host_tests.rs"]
mod tests;
