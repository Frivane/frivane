#![deny(unsafe_code)]

mod certificate_names;
pub mod durable_file;
mod enroll;
mod error;
pub mod ffi;
pub mod fleet;
#[cfg(unix)]
pub mod group_install;
#[cfg(unix)]
pub mod group_issued;
#[cfg(unix)]
pub mod group_lifecycle;
mod hostkey;
mod identity;
pub mod inline_secret_args;
mod install;
mod invitation_file;
mod lifecycle;
mod lifecycle_devices;
mod lifecycle_time;
mod lifecycle_updates;
mod os_support;
mod package;
mod package_gate;
mod preflight;
mod profile;
mod screen;
mod secret;
mod ssh;
mod sudo_reply;
mod text;
mod verified_server;

pub use enroll::{enroll_local, EnrollRequest};
pub use error::{ErrorCode, ProvisionError};
pub use hostkey::{decide, normalize_fingerprint, Decision};
pub use identity::accept_identity;
pub use install::{
    install, install_blocking, install_named, install_set, install_set_blocking, remove_blocking,
    remove_remote, remove_remote_with_warnings, write_outcome, ChooseExisting, InstallRequest,
    OfferedPackages, Outcome, ProgressReport, INSTALLER_SOURCE,
};
pub use lifecycle::{owner_lifecycle, CertificateNotice, OwnerAction, OwnerReply, OwnerRequest};
pub use lifecycle_devices::{owner_reply_text, DeviceSummary};
pub use lifecycle_updates::owner_update_text;
pub use package::release::sign_release_package;
pub use package::{generate_keypair, public_key, sha256_hex, sign_package, verify_package};
pub use package_gate::{
    laboratory_package_keys_enabled, release_verification_key, verify_release_package,
};
pub use preflight::{
    admit, required_free, AuthKind, Choice, ExistingIntent, ExistingKind, Facts, Plan, Want,
};
pub use profile::{profile_bytes, Carriers, ProductMode, ProfileOffer};
pub use screen::{
    key_from_bytes, parse_draft, AuthMode, Draft, HostKeyAction, Model, Parsed, Phase,
    SettingsAction, SettingsFollowup,
};
pub use secret::{password_allowed, SecretString};
pub use ssh::ConfirmHostKey;
pub use text::{sentence, stage_title, Lang, Stage};

#[cfg(unix)]
pub mod fleet_store;
