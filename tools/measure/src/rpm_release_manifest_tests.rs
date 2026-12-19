#[cfg(test)]
mod rpm_release_manifest_tests {
    use super::*;

    // B-02 set 10 F6: every rebuild was Release 1, so dnf saw one NEVRA for
    // different bytes. The marker now names the pair of the given build revision.
    fn output(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temporary output");
        for name in names {
            fs::write(dir.path().join(name), name.as_bytes()).expect("fixture rpm");
        }
        dir
    }

    fn named(dir: &Path, package: &str) -> String {
        let marker: Value = read_json(&dir.join("rpm-packages.manifest.json")).expect("marker");
        marker["packages"][package]["rpm_file"]
            .as_str()
            .expect("rpm_file")
            .to_string()
    }

    #[test]
    fn the_marker_names_the_pair_of_the_build_revision() {
        let dir = output(&[
            "frivane-server-0.3.50-1.el9.x86_64.rpm",
            "frivane-client-0.3.50-1.el9.x86_64.rpm",
            "frivane-server-0.3.50-16400.el9.x86_64.rpm",
            "frivane-client-0.3.50-16400.el9.x86_64.rpm",
        ]);
        build_rpm_packages_manifest(dir.path(), "0.3.50", "16400", "x86_64").expect("16400");
        assert_eq!(
            named(dir.path(), "frivane-client"),
            "frivane-client-0.3.50-16400.el9.x86_64.rpm"
        );
        build_rpm_packages_manifest(dir.path(), "0.3.50", "1", "x86_64").expect("1");
        assert_eq!(
            named(dir.path(), "frivane-server"),
            "frivane-server-0.3.50-1.el9.x86_64.rpm"
        );
    }

    #[test]
    fn release_one_does_not_take_a_later_revision() {
        let dir = output(&[
            "frivane-server-0.3.50-16400.el9.x86_64.rpm",
            "frivane-client-0.3.50-16400.el9.x86_64.rpm",
        ]);
        assert!(build_rpm_packages_manifest(dir.path(), "0.3.50", "1", "x86_64").is_err());
        assert!(build_rpm_packages_manifest(dir.path(), "0.3.50", "16", "x86_64").is_err());
    }

    #[test]
    fn a_noncanonical_release_is_refused() {
        let dir = output(&["frivane-server-0.3.50-016400.el9.x86_64.rpm"]);
        for release in ["", "016400", "1a", "1234567890123456789"] {
            assert!(
                build_rpm_packages_manifest(dir.path(), "0.3.50", release, "x86_64").is_err(),
                "{release}"
            );
        }
    }
}
