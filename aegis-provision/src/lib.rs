#![deny(unsafe_code)]

mod certificate_names;
mod enroll;
mod error;
pub mod ffi;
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

pub use enroll::{enroll_local, EnrollRequest};
pub use error::{ErrorCode, ProvisionError};
pub use install::{
    install, install_named, remove_remote, remove_remote_with_warnings, write_outcome,
    InstallRequest, OfferedPackages, Outcome, INSTALLER_SOURCE,
};
pub use lifecycle::{owner_lifecycle, CertificateNotice, OwnerAction, OwnerReply, OwnerRequest};
pub use lifecycle_devices::{owner_reply_text, DeviceSummary};
pub use lifecycle_updates::owner_update_text;
pub use package::release::sign_release_package;
pub use package::{generate_keypair, public_key, sign_package, verify_package};
pub use package_gate::{
    laboratory_package_keys_enabled, release_verification_key, verify_release_package,
};
pub use preflight::{
    admit, required_free, AuthKind, Choice, ExistingIntent, ExistingKind, Facts, Plan, Want,
};
pub use profile::{Carriers, ProductMode, ProfileOffer};
pub use screen::{
    key_from_bytes, parse_draft, AuthMode, Draft, HostKeyAction, Model, Parsed, Phase,
    SettingsAction, SettingsFollowup,
};
pub use secret::SecretString;
pub use text::{stage_title, Lang, Stage};
