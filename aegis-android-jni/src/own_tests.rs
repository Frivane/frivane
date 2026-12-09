#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const KNOWN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const OTHER: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    fn password_form(password: &str) -> Form {
        Form {
            host: "203.0.113.10".into(),
            port_text: "22".into(),
            user: "root".into(),
            auth: Auth::Password,
            password: SecretString::new(password.to_owned()),
            key_pem: SecretString::new(String::new()),
            passphrase: SecretString::new(String::new()),
        }
    }

    #[test]
    fn spanish_own_view_translates_steps_and_errors() {
        let lang = Lang::parse("es").unwrap();
        let mut screen = Screen::new(lang);
        screen.set_stage(Stage::Checking);
        let view: Value = serde_json::from_str(&screen.view_json()).unwrap();
        assert_eq!(view["text"], "Comprobando el servidor");
        assert_eq!(view["steps"][4]["text"], "Conectando este dispositivo");
        screen.fail(ErrorCode::AuthMissing);
        let view: Value = serde_json::from_str(&screen.view_json()).unwrap();
        assert_eq!(view["code"], "auth_missing");
        assert_eq!(
            view["text"],
            provision_sentence(ErrorCode::AuthMissing, lang, "")
        );
        assert_ne!(
            view["text"],
            provision_sentence(ErrorCode::AuthMissing, Lang::En, "")
        );
    }

    fn codes() -> [ErrorCode; 38] {
        [
            ErrorCode::EmptyHost,
            ErrorCode::BadPort,
            ErrorCode::EmptyUser,
            ErrorCode::AuthMissing,
            ErrorCode::AuthAmbiguous,
            ErrorCode::KeyInvalid,
            ErrorCode::KeyEncrypted,
            ErrorCode::KeyPassphrase,
            ErrorCode::KeyUnsupported,
            ErrorCode::HostKeyRejected,
            ErrorCode::HostKeyMismatch,
            ErrorCode::HostKeyUnconfirmed,
            ErrorCode::HostKeyCertificate,
            ErrorCode::ConnectFailed,
            ErrorCode::AuthFailed,
            ErrorCode::SudoRequired,
            ErrorCode::SudoPasswordRequired,
            ErrorCode::SudoFailed,
            ErrorCode::OsUnsupported,
            ErrorCode::ArchUnsupported,
            ErrorCode::SystemdRequired,
            ErrorCode::DiskFull,
            ErrorCode::PortBusy,
            ErrorCode::ToolMissing,
            ErrorCode::ExistingChoiceRequired,
            ErrorCode::ExistingCancelled,
            ErrorCode::UnmanagedInstall,
            ErrorCode::PackageInvalid,
            ErrorCode::PackageSignature,
            ErrorCode::PackageArch,
            ErrorCode::RemoteFailed,
            ErrorCode::RollbackFailed,
            ErrorCode::UpdateRollbackFailed,
            ErrorCode::ForeignJournal,
            ErrorCode::EnrollFailed,
            ErrorCode::AuthorityNotReady,
            ErrorCode::ConfirmationRequired,
            ErrorCode::PasswordInvalid,
        ]
    }

    #[test]
    fn form_rejects_empty_fields_bad_ports_and_ambiguous_auth() {
        let missing = parse_form(
            Form {
                host: String::new(),
                port_text: "22".into(),
                user: String::new(),
                auth: Auth::Password,
                password: SecretString::new(String::new()),
                key_pem: SecretString::new(String::new()),
                passphrase: SecretString::new(String::new()),
            },
            Lang::Ru,
        )
        .unwrap_err();
        assert_eq!(missing.code, ErrorCode::EmptyHost);
        assert_eq!(missing.to_string(), "Укажите адрес сервера.");
        let mut bad_host = password_form("pw");
        bad_host.host = "2001:db8::1".into();
        assert_eq!(
            parse_form(bad_host, Lang::En).unwrap_err().code,
            ErrorCode::EmptyHost
        );
        let mut bad_port = password_form("pw");
        bad_port.port_text = "0".into();
        assert_eq!(
            parse_form(bad_port, Lang::En).unwrap_err().code,
            ErrorCode::BadPort
        );
        let mut huge = password_form("pw");
        huge.port_text = "65536".into();
        assert_eq!(
            parse_form(huge, Lang::En).unwrap_err().code,
            ErrorCode::BadPort
        );
        let mut blank_port = password_form("pw");
        blank_port.port_text.clear();
        assert_eq!(parse_form(blank_port, Lang::En).unwrap().port, 22);
        let mut no_user = password_form("pw");
        no_user.user.clear();
        assert_eq!(
            parse_form(no_user, Lang::En).unwrap_err().code,
            ErrorCode::EmptyUser
        );
        assert_eq!(
            parse_form(password_form(""), Lang::En).unwrap_err().code,
            ErrorCode::AuthMissing
        );
        let error = parse_form(password_form("bad\nsecret"), Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::PasswordInvalid);
        assert!(!error.to_string().contains("bad"));
        let mut both = password_form("pw");
        both.key_pem = SecretString::new("-----BEGIN OPENSSH PRIVATE KEY-----\n".into());
        assert_eq!(
            parse_form(both, Lang::En).unwrap_err().code,
            ErrorCode::AuthAmbiguous
        );
    }

    #[test]
    fn every_error_code_has_a_russian_and_english_sentence() {
        let planted = "s3cret-value";
        for code in codes() {
            let russian = provision_sentence(code, Lang::Ru, "");
            let english = provision_sentence(code, Lang::En, "");
            assert!(!russian.is_empty(), "{}", code.as_str());
            assert!(!english.is_empty(), "{}", code.as_str());
            assert_ne!(russian, english, "{}", code.as_str());
            assert!(!russian.contains(planted));
            assert_eq!(sentence(code.as_str(), Lang::Ru), russian);
            let mut screen = Screen::new(Lang::Ru);
            screen.fail(code);
            let view = screen.view_json();
            assert!(view.contains(&russian), "{view}");
            assert!(view.contains(code.as_str()));
            assert!(!view.contains(planted));
            assert!(!screen.holds_secret());
        }
        assert_eq!(codes().len(), 38);
        assert_eq!(
            provision_sentence(ErrorCode::UpdateRollbackFailed, Lang::En, ""),
            "The update did not apply. The previous server is still installed, but it could not be started."
        );
        assert_eq!(
            provision_sentence(ErrorCode::UpdateRollbackFailed, Lang::Ru, ""),
            "Обновление не применилось. Прежний сервер остался установленным, но запустить его снова не удалось."
        );
        assert_ne!(
            provision_sentence(ErrorCode::UpdateRollbackFailed, Lang::En, ""),
            provision_sentence(ErrorCode::RollbackFailed, Lang::En, "")
        );
        assert_eq!(
            provision_sentence(ErrorCode::Internal, Lang::En, ""),
            "Internal installer error."
        );
    }

    #[test]
    fn secrets_leave_the_screen_and_stay_out_of_the_view() {
        let planted = "s3cret-value";
        let parsed = parse_form(password_form(planted), Lang::En).unwrap();
        assert!(!format!("{parsed:?}").contains(planted));
        let mut screen = Screen::new(Lang::En);
        let held = screen.accept(password_form(planted)).unwrap();
        assert!(screen.holds_secret());
        assert!(!screen.view_json().contains(planted));
        assert!(!format!("{held:?}").contains(planted));
        drop(held);
        screen.cancel();
        assert!(!screen.holds_secret());
        screen.accept(password_form(planted)).unwrap();
        screen.fail(ErrorCode::AuthFailed);
        assert!(!screen.holds_secret());
        assert!(screen.view_json().contains("rejected the password or key"));
        assert!(!screen.view_json().contains(planted));
        screen.accept(password_form(planted)).unwrap();
        screen.succeed("own-device", KNOWN);
        assert!(!screen.holds_secret());
        assert!(screen.installed());
        assert!(!screen.view_json().contains(planted));
    }

    #[test]
    fn host_key_mismatch_does_not_ask_or_replace_the_saved_one() {
        let mut screen = Screen::new(Lang::Ru);
        assert_eq!(screen.classify(KNOWN, false), HostAction::Ask);
        screen.show_fingerprint(KNOWN);
        assert!(screen.view_json().contains(KNOWN));
        screen.accept_fingerprint(KNOWN);
        assert_eq!(screen.classify(KNOWN, false), HostAction::Trusted);
        assert_eq!(screen.classify(OTHER, false), HostAction::Mismatch);
        assert_eq!(screen.classify(OTHER, true), HostAction::Certificate);
        screen.show_fingerprint(OTHER);
        screen.accept_fingerprint(KNOWN);
        assert_eq!(screen.classify(OTHER, false), HostAction::Mismatch);
        let view = screen.view_json();
        assert!(!view.contains("\"fingerprint\":\"\"") || view.contains(KNOWN));
    }

    #[test]
    fn progress_is_five_stages_and_removal_needs_a_second_confirmation() {
        assert_eq!(Stage::all().len(), 5);
        assert_eq!(Stage::all()[0], Stage::Connecting);
        assert_eq!(Stage::all()[4], Stage::Enrolling);
        assert_eq!(stage_title(Stage::Installing, Lang::Ru), "Устанавливаем");
        assert_eq!(
            stage_title(Stage::Enrolling, Lang::En),
            "Connecting this device"
        );
        let mut screen = Screen::new(Lang::En);
        screen.set_stage(Stage::Installing);
        let view: Value = serde_json::from_str(&screen.view_json()).unwrap();
        assert_eq!(view["phase"], "progress");
        assert_eq!(view["steps"].as_array().unwrap().len(), 5);
        assert_eq!(view["steps"][2]["mark"], "active");
        assert_eq!(view["steps"][1]["mark"], "done");
        assert_eq!(view["steps"][3]["mark"], "wait");
        assert_eq!(view["steps"][2]["text"], "Installing");
        screen.ask_existing(true);
        let asking = screen.view_json();
        assert!(asking.contains("\"ask_existing\":true"));
        assert!(asking.contains("Frivane is already installed"));
        assert!(!asking.contains("s3cret-value"));
        screen.ask_existing(false);
        assert!(!screen.installed());
        assert!(!screen.confirm_remove());
        screen.succeed("device-1", KNOWN);
        screen.arm_remove();
        assert!(screen.view_json().contains("\"remove_armed\":true"));
        assert!(screen.confirm_remove());
        assert!(!screen.installed());
        assert_eq!(screen.classify(KNOWN, false), HostAction::Ask);
    }

    #[test]
    fn a_missing_package_fails_closed_in_the_user_language() {
        let error = package_gate(b"", b"", &[], Lang::Ru).unwrap_err();
        assert_eq!(error.code, ErrorCode::PackageSignature);
        assert_eq!(error.to_string(), "Подпись пакета не подтвердилась.");
        let error =
            package_gate(b"not-a-package", b"not-a-package", &[7; 32], Lang::En).unwrap_err();
        assert_eq!(error.code, ErrorCode::PackageSignature);
        assert_eq!(
            error.to_string(),
            "The package signature could not be confirmed."
        );
    }

    #[test]
    fn the_phone_rejects_a_lab_key_and_keeps_both_architectures() {
        let (owner, owner_pub) = aegis_provision::generate_keypair().unwrap();
        let (lab, lab_pub) = aegis_provision::generate_keypair().unwrap();
        let installer = b"installer";
        let x86 =
            aegis_provision::sign_package(b"x86-server", installer, "x86_64", "0.3.50", &owner)
                .unwrap();
        let arm =
            aegis_provision::sign_package(b"arm-server", installer, "aarch64", "0.3.50", &owner)
                .unwrap();
        assert!(aegis_provision::verify_package(&x86, &owner_pub).is_ok());
        assert!(aegis_provision::verify_package(&arm, &owner_pub).is_ok());
        // An adjacent legacy or laboratory key never grants release authority.
        assert_eq!(
            package_gate(&x86, &arm, &owner_pub, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::PackageSignature
        );
        assert_eq!(
            package_gate(&x86, &arm, &lab_pub, Lang::Ru)
                .unwrap_err()
                .code,
            ErrorCode::PackageSignature
        );
        let lab_arm =
            aegis_provision::sign_package(b"arm-server", installer, "aarch64", "0.3.50", &lab)
                .unwrap();
        let lab_x86 =
            aegis_provision::sign_package(b"x86-server", installer, "x86_64", "0.3.50", &lab)
                .unwrap();
        assert!(aegis_provision::verify_package(&lab_arm, &lab_pub).is_ok());
        assert!(package_gate(&lab_x86, &lab_arm, &lab_pub, Lang::En).is_err());
        assert_eq!(
            package_gate(&x86, &lab_arm, &owner_pub, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::PackageSignature
        );
        assert_eq!(
            package_gate(&x86, b"", &owner_pub, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::PackageInvalid
        );
        let other = aegis_provision::sign_package(
            b"arm-server",
            b"other-installer",
            "aarch64",
            "0.3.50",
            &owner,
        )
        .unwrap();
        assert_eq!(
            package_gate(&x86, &other, &owner_pub, Lang::En)
                .unwrap_err()
                .code,
            ErrorCode::PackageSignature
        );
    }

    #[test]
    fn the_marker_file_is_private_and_holds_no_password() {
        let root = tempfile::tempdir().unwrap();
        let planted = "s3cret-value";
        assert!(write_marker(root.path(), true, KNOWN, "own-device"));
        let text = fs::read_to_string(root.path().join("own-server.json")).unwrap();
        assert!(text.contains(KNOWN));
        assert!(!text.contains(planted));
        let mode = fs::metadata(root.path().join("own-server.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let (installed, fingerprint, device) = read_marker(root.path()).unwrap();
        assert!(installed);
        assert_eq!(fingerprint, KNOWN);
        assert_eq!(device, "own-device");
    }

    #[test]
    fn key_bytes_reject_a_hole_and_a_real_openssh_key_is_accepted() {
        assert_eq!(
            key_text(b"", Lang::En).unwrap_err().code,
            ErrorCode::KeyInvalid
        );
        assert_eq!(
            key_text(b"a\0b", Lang::En).unwrap_err().code,
            ErrorCode::KeyInvalid
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ed");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .status();
        let Ok(status) = status else {
            return;
        };
        if !status.success() {
            return;
        }
        let bytes = fs::read(&path).unwrap();
        let secret = key_text(&bytes, Lang::En).unwrap();
        assert!(!format!("{secret:?}").contains("OPENSSH"));
        let form = Form {
            host: "vps.example".into(),
            port_text: "2222".into(),
            user: "admin".into(),
            auth: Auth::Key,
            password: SecretString::new(String::new()),
            key_pem: secret,
            passphrase: SecretString::new(String::new()),
        };
        let parsed = parse_form(form, Lang::Ru).unwrap();
        assert_eq!(parsed.port, 2222);
        assert!(parsed.key_pem.is_some());
        assert!(parsed.password.is_none());
    }
}
