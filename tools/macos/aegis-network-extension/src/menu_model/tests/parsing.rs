use super::*;

#[test]
fn only_a_launchservices_start_without_a_verb_is_the_menu_app() {
    assert!(launched_as_app(&args(&[]), false));
    assert!(launched_as_app(&args(&["-psn_0_123456"]), false));
    // A terminal start without arguments keeps the CLI's usage error.
    assert!(!launched_as_app(&args(&[]), true));
    assert!(!launched_as_app(&args(&["--status"]), false));
    assert!(!launched_as_app(&args(&["--status", "x"]), false));
    assert!(!launched_as_app(&args(&["-psn_0_1", "--list"]), false));
}

#[test]
fn only_the_installed_executable_is_in_applications() {
    assert!(in_applications(INSTALLED_EXECUTABLE));
    assert!(!in_applications(
        "/Users/someone/Downloads/Frivane.app/Contents/MacOS/aegis-ne-host"
    ));
    assert!(!in_applications(
        "/private/var/folders/ab/cd/T/AppTranslocation/X/d/Frivane.app/Contents/MacOS/aegis-ne-host"
    ));
}

#[test]
fn the_extension_list_is_read_for_this_provider_and_team_only() {
    assert_eq!(
        parse_extension_list(LISTING),
        ExtensionState::Enabled {
            build: Some("38".into())
        }
    );
    let id = "dev.aegis.macos.PacketTunnel (0.1.0/39)";
    let wrong_team = format!(
        "{}{}",
        &APPROVED_TEAM_ID[..9],
        if APPROVED_TEAM_ID.ends_with('Z') {
            'Y'
        } else {
            'Z'
        }
    );
    for (state, expected) in [
        (
            "activated waiting for user",
            ExtensionState::AwaitingApproval,
        ),
        ("activated disabled", ExtensionState::Disabled),
        ("validating by category", ExtensionState::Validating),
        (
            "terminated waiting to uninstall on reboot",
            ExtensionState::Inactive,
        ),
    ] {
        assert_eq!(
            parse_extension_list(&listing(&[(APPROVED_TEAM_ID, id, state)])),
            expected,
            "{state}"
        );
    }
    // Another team's or a look-alike identifier never counts.
    assert_eq!(
        parse_extension_list(&listing(&[(&wrong_team, id, "activated enabled")])),
        ExtensionState::NotFound
    );
    assert_eq!(
        parse_extension_list(&listing(&[(
            APPROVED_TEAM_ID,
            "dev.aegis.macos.PacketTunnelX (0.1.0/39)",
            "activated enabled"
        )])),
        ExtensionState::NotFound
    );
    assert_eq!(parse_extension_list(""), ExtensionState::NotFound);
}

#[test]
fn the_newest_enabled_build_wins_over_approval_and_older_builds() {
    let text = listing(&[
        (
            APPROVED_TEAM_ID,
            "dev.aegis.macos.PacketTunnel (0.1.0/38)",
            "activated enabled",
        ),
        (
            APPROVED_TEAM_ID,
            "dev.aegis.macos.PacketTunnel (0.1.0/40)",
            "activated enabled",
        ),
        (
            APPROVED_TEAM_ID,
            "dev.aegis.macos.PacketTunnel (0.1.0/39)",
            "activated waiting for user",
        ),
    ]);
    assert_eq!(
        parse_extension_list(&text),
        ExtensionState::Enabled {
            build: Some("40".into())
        }
    );
}

#[test]
fn an_update_is_pending_only_for_a_numerically_newer_app() {
    assert!(update_pending(Some("39"), Some("38")));
    assert!(!update_pending(Some("39"), Some("39")));
    assert!(!update_pending(Some("38"), Some("39")));
    assert!(!update_pending(Some("39"), None));
    assert!(!update_pending(Some("039"), Some("38")));
}

#[test]
fn list_output_is_parsed_with_the_hosts_own_line_parser() {
    let line = profile(3).format();
    let out = format!("{line}\nprofiles=1 native_acceptance=false\n");
    assert_eq!(parse_list(&out), Ok(vec![profile(3)]));
    assert_eq!(
        parse_list("profiles=0 native_acceptance=false\n"),
        Ok(Vec::new())
    );
    assert_eq!(
        parse_list(&format!("{line}\nprofiles=2 native_acceptance=false\n")),
        Err("list_count_mismatch")
    );
    assert_eq!(parse_list(&line), Err("list_total_missing"));
    assert_eq!(
        parse_list("profile index=0 garbage\nprofiles=1\n"),
        Err("profile_line_shape")
    );
}

#[test]
fn the_stderr_code_is_the_last_code_word() {
    assert_eq!(
        stderr_code(&format!(
            "owner_generation={GENERATION} existing_profile_not_idle\n"
        )),
        Some("existing_profile_not_idle".into())
    );
    assert_eq!(
        stderr_code("provider_refused session_live\n"),
        Some("session_live".into())
    );
    assert_eq!(
        stderr_code(
            "administrator approval required for this identity change; answer the system prompt (at most 120s)\nimport_source_not_private\n"
        ),
        Some("import_source_not_private".into())
    );
    assert_eq!(
        stderr_code("administrator approval required for this identity change; answer the system prompt (at most 120s)\n"),
        None
    );
    assert_eq!(stderr_code("filter_result=failed exit_code=34\n"), None);
    assert_eq!(stderr_code(""), None);
}

#[test]
fn fields_and_result_lines_are_read_by_key() {
    let out = "filter_result=ok exit_code=0 configured=true enabled=true attached=true pid_match=true mode=guarding armed_token=4\n{\"schema\":\"x\"}\n";
    let line = result_line(out, "filter_result=").unwrap();
    assert_eq!(field(line, "mode"), Some("guarding"));
    assert_eq!(field(line, "exit_code"), Some("0"));
    assert_eq!(field(line, "absent"), None);
    assert_eq!(
        parse_filter_status(out),
        Some(FilterView {
            outcome: "ok".into(),
            mode: Some("guarding".into())
        })
    );
    assert_eq!(parse_filter_status("nothing\n"), None);
}
