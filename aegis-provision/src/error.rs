use crate::text::{self, Lang};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    EmptyHost,
    BadPort,
    EmptyUser,
    AuthMissing,
    AuthAmbiguous,
    KeyInvalid,
    KeyEncrypted,
    KeyPassphrase,
    KeyUnsupported,
    HostKeyRejected,
    HostKeyMismatch,
    HostKeyUnconfirmed,
    HostKeyCertificate,
    ConnectFailed,
    AuthFailed,
    SudoRequired,
    SudoPasswordRequired,
    SudoFailed,
    OsUnsupported,
    ArchUnsupported,
    SystemdRequired,
    DiskFull,
    PortBusy,
    UdpPortBusy,
    ToolMissing,
    PackagesUnavailable,
    ExistingChoiceRequired,
    ExistingCancelled,
    UnmanagedInstall,
    PackageInvalid,
    PackageSignature,
    PackageArch,
    RemoteFailed,
    RollbackFailed,
    UpdateRollbackFailed,
    ForeignJournal,
    UfwSshNotAllowed,
    UpdateRegistryIncompatible,
    RegistryMaintenanceUnavailable,
    UpdateProfileChanged,
    LegacyJournal,
    CommitApplied,
    StateRecoveryFailed,
    Busy,
    RunSuperseded,
    CommitTimeout,
    EnrollFailed,
    AuthorityNotReady,
    ConfirmationRequired,
    PasswordInvalid,
    Internal,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmptyHost => "empty_host",
            Self::BadPort => "bad_port",
            Self::EmptyUser => "empty_user",
            Self::AuthMissing => "auth_missing",
            Self::AuthAmbiguous => "auth_ambiguous",
            Self::KeyInvalid => "key_invalid",
            Self::KeyEncrypted => "key_encrypted",
            Self::KeyPassphrase => "key_passphrase",
            Self::KeyUnsupported => "key_unsupported",
            Self::HostKeyRejected => "host_key_rejected",
            Self::HostKeyMismatch => "host_key_mismatch",
            Self::HostKeyUnconfirmed => "host_key_unconfirmed",
            Self::HostKeyCertificate => "host_key_certificate",
            Self::ConnectFailed => "connect_failed",
            Self::AuthFailed => "auth_failed",
            Self::SudoRequired => "sudo_required",
            Self::SudoPasswordRequired => "sudo_password_required",
            Self::SudoFailed => "sudo_failed",
            Self::OsUnsupported => "os_unsupported",
            Self::ArchUnsupported => "arch_unsupported",
            Self::SystemdRequired => "systemd_required",
            Self::DiskFull => "disk_full",
            Self::PortBusy => "port_busy",
            Self::UdpPortBusy => "udp_port_busy",
            Self::ToolMissing => "tool_missing",
            Self::PackagesUnavailable => "packages_unavailable",
            Self::ExistingChoiceRequired => "existing_choice_required",
            Self::ExistingCancelled => "existing_cancelled",
            Self::UnmanagedInstall => "unmanaged_install",
            Self::PackageInvalid => "package_invalid",
            Self::PackageSignature => "package_signature",
            Self::PackageArch => "package_arch",
            Self::RemoteFailed => "remote_failed",
            Self::RollbackFailed => "rollback_failed",
            Self::UpdateRollbackFailed => "update_rollback_failed",
            Self::ForeignJournal => "foreign_journal",
            Self::UfwSshNotAllowed => "ufw_ssh_not_allowed",
            Self::UpdateRegistryIncompatible => "update_registry_incompatible",
            Self::RegistryMaintenanceUnavailable => "registry_maintenance_unavailable",
            Self::UpdateProfileChanged => "update_profile_changed",
            Self::LegacyJournal => "legacy_journal",
            Self::CommitApplied => "commit_applied",
            Self::StateRecoveryFailed => "state_recovery_failed",
            Self::Busy => "busy",
            Self::RunSuperseded => "run_superseded",
            Self::CommitTimeout => "commit_timeout",
            Self::EnrollFailed => "enroll_failed",
            Self::AuthorityNotReady => "authority_not_ready",
            Self::ConfirmationRequired => "confirmation_required",
            Self::PasswordInvalid => "password_invalid",
            Self::Internal => "internal",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "empty_host" => Self::EmptyHost,
            "bad_port" => Self::BadPort,
            "empty_user" => Self::EmptyUser,
            "auth_missing" => Self::AuthMissing,
            "auth_ambiguous" => Self::AuthAmbiguous,
            "key_invalid" => Self::KeyInvalid,
            "key_encrypted" => Self::KeyEncrypted,
            "key_passphrase" => Self::KeyPassphrase,
            "key_unsupported" => Self::KeyUnsupported,
            "host_key_rejected" => Self::HostKeyRejected,
            "host_key_mismatch" => Self::HostKeyMismatch,
            "host_key_unconfirmed" => Self::HostKeyUnconfirmed,
            "host_key_certificate" => Self::HostKeyCertificate,
            "connect_failed" => Self::ConnectFailed,
            "auth_failed" => Self::AuthFailed,
            "sudo_required" => Self::SudoRequired,
            "sudo_password_required" => Self::SudoPasswordRequired,
            "sudo_failed" => Self::SudoFailed,
            "os_unsupported" => Self::OsUnsupported,
            "arch_unsupported" => Self::ArchUnsupported,
            "systemd_required" => Self::SystemdRequired,
            "disk_full" => Self::DiskFull,
            "port_busy" => Self::PortBusy,
            "udp_port_busy" => Self::UdpPortBusy,
            "tool_missing" => Self::ToolMissing,
            "packages_unavailable" => Self::PackagesUnavailable,
            "existing_choice_required" => Self::ExistingChoiceRequired,
            "existing_cancelled" => Self::ExistingCancelled,
            "unmanaged_install" => Self::UnmanagedInstall,
            "package_invalid" => Self::PackageInvalid,
            "package_signature" => Self::PackageSignature,
            "package_arch" => Self::PackageArch,
            "remote_failed" => Self::RemoteFailed,
            "rollback_failed" => Self::RollbackFailed,
            "update_rollback_failed" => Self::UpdateRollbackFailed,
            "foreign_journal" => Self::ForeignJournal,
            "ufw_ssh_not_allowed" => Self::UfwSshNotAllowed,
            "update_registry_incompatible" => Self::UpdateRegistryIncompatible,
            "registry_maintenance_unavailable" => Self::RegistryMaintenanceUnavailable,
            "update_profile_changed" => Self::UpdateProfileChanged,
            "legacy_journal" => Self::LegacyJournal,
            "commit_applied" => Self::CommitApplied,
            "state_recovery_failed" => Self::StateRecoveryFailed,
            "busy" => Self::Busy,
            "run_superseded" => Self::RunSuperseded,
            "commit_timeout" => Self::CommitTimeout,
            "enroll_failed" => Self::EnrollFailed,
            "authority_not_ready" => Self::AuthorityNotReady,
            "confirmation_required" => Self::ConfirmationRequired,
            "password_invalid" => Self::PasswordInvalid,
            "internal" => Self::Internal,
            "not_root" | "command_failed" | "digest_mismatch" | "invite" | "lab_fault"
            | "service_not_active" | "profile" | "request" | "usage" | "decision"
            | "not_installed" | "certs_missing" | "ca_algorithm" | "package_hash" => {
                Self::RemoteFailed
            }
            _ => return None,
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ProvisionError {
    pub code: ErrorCode,
    pub detail: String,
    pub lang: Lang,
    message: String,
}

impl ProvisionError {
    pub fn new(code: ErrorCode, detail: impl Into<String>, lang: Lang) -> Self {
        let detail = text::bound_detail(&detail.into());
        let message = text::sentence(code, lang, &detail);
        Self {
            code,
            detail,
            lang,
            message,
        }
    }
}

pub fn sanitize_detail(text: &str, secrets: &[impl AsRef<str>]) -> String {
    let mut cleaned = text.to_owned();
    let mut secrets = secrets
        .iter()
        .map(|secret| secret.as_ref())
        .filter(|secret| !secret.is_empty())
        .collect::<Vec<_>>();
    // Longer values first, so a short password does not punch holes in a
    // longer secret that contains it before that secret is removed.
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    for secret in secrets {
        cleaned = cleaned.replace(secret, "[redacted]");
    }
    text::bound_detail(&cleaned)
}
