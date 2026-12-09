#[cfg(test)]
mod browser_transition_tests {
    use super::planned_browser_id;

    #[test]
    fn synthetic_cross_id_pair_advances_and_replays_without_shipping_second_id() {
        let old = "chrome-157-test-old";
        let new = "chrome-999-test-only";
        let accepted = |id: &str| id == old || id == new;
        assert_eq!(
            planned_browser_id(
                Some("old"),
                Some(old),
                "old",
                "new",
                Some("new"),
                Some(new),
                accepted
            )
            .unwrap(),
            Some(new.to_owned())
        );
        assert_eq!(
            planned_browser_id(
                Some("new"),
                Some(new),
                "old",
                "new",
                Some("new"),
                Some(new),
                accepted
            )
            .unwrap(),
            Some(new.to_owned())
        );
        for (digest, id, declared_digest, declared_id) in [
            ("new", old, Some("new"), Some(new)),
            ("old", old, Some("foreign"), Some(new)),
            ("foreign", old, Some("new"), Some(new)),
            ("old", old, Some("new"), Some("chrome-foreign")),
        ] {
            assert!(planned_browser_id(
                Some(digest),
                Some(id),
                "old",
                "new",
                declared_digest,
                declared_id,
                accepted,
            )
            .is_err());
        }
        assert!(
            planned_browser_id(None, None, "old", "new", Some("new"), Some(new), accepted).is_err()
        );
        assert_eq!(
            planned_browser_id(Some("old"), Some(old), "old", "new", None, None, accepted).unwrap(),
            Some(old.to_owned())
        );
    }
}

#[cfg(all(test, windows))]
mod windows_storage_tests {
    use super::*;

    #[test]
    fn online_state_preserves_acl_bounds_and_rejects_hard_links() {
        let parent = PathBuf::from(std::env::var_os("ProgramData").unwrap());
        let root = tempfile::Builder::new()
            .prefix("AEGIS-online-state-test-")
            .tempdir_in(parent)
            .unwrap();
        let store = Store::open(&root.path().join("identity"), true).unwrap();
        let first = serde_json::json!({"fixture": "first"});
        let next = serde_json::json!({"fixture": "replacement"});
        save_large(&store, REQUEST, &first, false).unwrap();
        assert!(save_large(&store, REQUEST, &next, false).is_err());
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(first)
        );
        save_large(&store, REQUEST, &next, true).unwrap();
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(next.clone())
        );
        let alias = store.path("hard-link.json");
        fs::hard_link(store.path(REQUEST), &alias).unwrap();
        assert!(read_large(&store, REQUEST).is_err());
        assert!(save_large(&store, REQUEST, &next, true).is_err());
        assert!(remove(&store, REQUEST).is_err());
        fs::remove_file(alias).unwrap();
        let oversized = "x".repeat(MAX_ONLINE as usize);
        assert!(save_large(&store, REQUEST, &oversized, true).is_err());
        assert_eq!(
            optional::<serde_json::Value>(&store, REQUEST).unwrap(),
            Some(next)
        );
        remove(&store, REQUEST).unwrap();
        assert!(optional::<serde_json::Value>(&store, REQUEST)
            .unwrap()
            .is_none());
    }
}

#[cfg(test)]
mod renewal_due_tests {
    use super::renewal_due_unix;

    #[test]
    fn thirty_day_certificate_is_due_after_twenty_days() {
        let start = 1_700_000_000;
        let life = aegis_core::secure_channel::enrollment::DEFAULT_DEVICE_CERTIFICATE_LIFETIME_SECS;
        assert_eq!(life, 2_592_000);
        assert_eq!(renewal_due_unix(start, start + life), start + 1_728_000);
    }
}
