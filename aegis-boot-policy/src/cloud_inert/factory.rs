//! Native classic extension factory. Its projection is one input to the existing
//! closed whole-image verifier, never an independent image admission result.
use super::{boot, digest, frozen, need, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const LATE: &str = "usr/lib/aegis/initrd-cloud-classic.sh";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
// The complete existing classic factory output with the zero nonce. This pins
// control flow, not a cloud unit or a configuration file admission exception.
const CLASSIC_LATE: &str = "ff91b7eb8c10101e51f8aa8b2d26827c6618acb9f04e442a3011234b82f69f11";
const START: &str = "BASE=/proc/self/fd/9\ninventory\n";
const END: &str = "# AEGIS classic initrd identity: image input is checked before publication.\n";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Leaf {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub late_script: String,
    pub entries: BTreeMap<String, Leaf>,
}

#[derive(Serialize)]
pub(super) struct Prepared {
    pub schema: &'static str,
    pub late_script: String,
    pub hook: String,
    pub closure_sha256: String,
    pub files: BTreeMap<String, Leaf>,
    pub sources: BTreeMap<String, String>,
    pub whole_image_verified: bool,
    pub host_admission: bool,
}

fn replace_late(script: &str, nonce: &str, pin: &str) -> Result<String> {
    need(boot::hex(nonce) && script.len() <= 65536, "factory_input")?;
    let normalized = script
        .replace(
            &digest(format!("{nonce}\n").as_bytes()),
            &digest(format!("{ZERO}\n").as_bytes()),
        )
        .replace(nonce, ZERO);
    need(
        digest(normalized.as_bytes()) == pin,
        "factory_classic_source",
    )?;
    need(
        script.matches(START).count() == 1 && script.matches(END).count() == 1,
        "factory_classic_boundary",
    )?;
    let start = script.find(START).ok_or("factory_classic_boundary")?;
    let end = script.find(END).ok_or("factory_classic_boundary")?;
    need(start < end, "factory_classic_boundary")?;
    // Keep the existing root/namespace prelude, initrd cloud refusal, identity,
    // overlay checks and final root recheck. Only the mounted cloud proof is
    // replaced. The verified /init still holds on any failed helper status.
    let command = frozen::parent_invocation(true, nonce)?;
    Ok(format!(
        "{}BASE=/proc/self/fd/9\n{command} || refuse\n{}",
        &script[..start],
        &script[end..]
    ))
}

fn regular(mode: u32, raw: &[u8]) -> Leaf {
    Leaf {
        mode: 0o100000 | mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        size: raw.len() as u64,
        sha256: digest(raw),
    }
}

fn shell_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.split('/').any(|p| matches!(p, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.+-".contains(&b))
}

pub(super) fn prepare(nonce: &str, script: &str) -> Result<Prepared> {
    let original_sha = digest(script.as_bytes());
    let script = replace_late(script, nonce, CLASSIC_LATE)?;
    let plan = frozen::plan()?;
    let manifest = serde_json::to_vec(&plan.closure).map_err(|_| "factory_manifest")?;
    let mut files: BTreeMap<_, _> = plan
        .closure
        .files
        .iter()
        .map(|(path, hash)| {
            (
                path.trim_start_matches('/').to_owned(),
                Leaf {
                    mode: 0o100755,
                    uid: 0,
                    gid: 0,
                    nlink: 1,
                    size: plan.sizes[path],
                    sha256: hash.clone(),
                },
            )
        })
        .collect();
    files.insert(
        frozen::MANIFEST.trim_start_matches('/').into(),
        regular(0o644, &manifest),
    );
    files.insert(LATE.into(), regular(0o644, script.as_bytes()));
    let hook = build_hook(&plan, &manifest, &script, &original_sha)?;
    Ok(Prepared {
        schema: "aegis_cloud_inert_classic_factory_v1",
        late_script: script,
        hook,
        closure_sha256: digest(&manifest),
        files,
        sources: plan.sources,
        whole_image_verified: false,
        host_admission: false,
    })
}

fn build_hook(
    plan: &frozen::Plan,
    manifest: &[u8],
    script: &str,
    original_sha: &str,
) -> Result<String> {
    let mut hook = String::from("#!/bin/sh\nset -eu\numask 022\n[ -n \"${DESTDIR:-}\" ]\ncase \"$DESTDIR\" in /*) ;; *) exit 78;; esac\n");
    for directory in [
        "usr",
        "usr/lib",
        "usr/lib/aegis",
        "usr/lib/aegis/cloud-inert",
        "usr/lib/aegis/cloud-inert/lib",
        "etc",
    ] {
        hook.push_str(&format!("[ ! -L \"$DESTDIR/{directory}\" ]\nif [ ! -e \"$DESTDIR/{directory}\" ]; then mkdir -m 0755 \"$DESTDIR/{directory}\"; fi\n[ -d \"$DESTDIR/{directory}\" ]\n"));
    }
    for (destination, source) in &plan.sources {
        need(
            shell_path(source) && shell_path(destination),
            "factory_source_path",
        )?;
        let hash = &plan.closure.files[destination];
        if destination != frozen::PROGRAM {
            need(
                source.starts_with("/usr/lib/x86_64-linux-gnu/")
                    && source
                        .rsplit('/')
                        .next()
                        .is_some_and(|leaf| !leaf.is_empty()),
                "factory_public_source",
            )?;
            let directory = "usr/lib/x86_64-linux-gnu";
            hook.push_str(&format!("[ ! -L \"$DESTDIR/{directory}\" ]\nif [ ! -e \"$DESTDIR/{directory}\" ]; then mkdir -m 0755 \"$DESTDIR/{directory}\"; fi\n[ -d \"$DESTDIR/{directory}\" ]\n"));
            let public = format!("\"$DESTDIR{source}\"");
            hook.push_str(&format!("[ ! -L {public} ]\nif [ ! -e {public} ]; then (set -C; cat -- '{source}' > {public}); chmod 0755 {public}; fi\n[ -f {public} ]\n[ \"$(sha256sum -- {public} | cut -d ' ' -f 1)\" = '{hash}' ]\n"));
        }
        let target = format!("\"$DESTDIR{destination}\"");
        hook.push_str(&format!("[ \"$(sha256sum -- '{source}' | cut -d ' ' -f 1)\" = '{hash}' ]\n[ ! -e {target} ] && [ ! -L {target} ]\n(set -C; cat -- '{source}' > {target})\nchmod 0755 {target}\n[ \"$(sha256sum -- {target} | cut -d ' ' -f 1)\" = '{hash}' ]\n"));
    }
    let manifest = std::str::from_utf8(manifest).map_err(|_| "factory_manifest")?;
    let target = format!("\"$DESTDIR{}\"", frozen::MANIFEST);
    hook.push_str(&format!("[ ! -e {target} ] && [ ! -L {target} ]\n(set -C; printf '%s' '{manifest}' > {target})\nchmod 0644 {target}\n"));
    let target = format!("\"$DESTDIR/{LATE}\"");
    need(
        !script.contains("AEGIS_NATIVE_CLASSIC_LATE_EOF"),
        "factory_delimiter",
    )?;
    hook.push_str(&format!("[ ! -L {target} ] && [ -f {target} ]\n[ \"$(sha256sum -- {target} | cut -d ' ' -f 1)\" = '{original_sha}' ]\ncat > {target} <<'AEGIS_NATIVE_CLASSIC_LATE_EOF'\n{script}AEGIS_NATIVE_CLASSIC_LATE_EOF\nchmod 0644 {target}\n"));
    Ok(hook)
}

impl Prepared {
    pub(super) fn verify(&self, entries: &BTreeMap<String, Leaf>) -> Result<()> {
        need(entries.len() <= 32768, "factory_archive_bound")?;
        let selected: BTreeSet<_> = entries
            .iter()
            .filter(|(path, leaf)| {
                !matches!(leaf.mode & 0o170000, 0o040000)
                    && (path.starts_with("usr/lib/aegis/cloud-inert/")
                        || path.as_str() == "usr/lib/aegis/cloud-inert"
                        || path.as_str() == frozen::MANIFEST.trim_start_matches('/')
                        || path.as_str() == LATE)
            })
            .map(|(path, _)| path)
            .collect();
        need(
            selected == self.files.keys().collect(),
            "factory_archive_roles",
        )?;
        for (path, expected) in &self.files {
            let item = entries.get(path).ok_or("factory_archive_roles")?;
            need(
                item.mode == expected.mode
                    && item.uid == 0
                    && item.gid == 0
                    && item.nlink == 1
                    && item.size == expected.size
                    && item.sha256 == expected.sha256,
                "factory_archive_bytes",
            )?;
        }
        // Every private loader/library must also have an identical stock-image
        // counterpart. The closed whole-image verifier independently proves that
        // counterpart's public provenance and loader cache. The running program
        // has its separate source/ELF custody and is never granted as a library.
        for (destination, source) in &self.sources {
            if destination == frozen::PROGRAM {
                continue;
            }
            let private = self
                .files
                .get(destination.trim_start_matches('/'))
                .ok_or("factory_public_counterpart")?;
            let public = entries
                .get(source.trim_start_matches('/'))
                .ok_or("factory_public_counterpart")?;
            need(
                public.mode & 0o170000 == 0o100000
                    && public.uid == 0
                    && public.gid == 0
                    && public.nlink == 1
                    && public.size == private.size
                    && public.sha256 == private.sha256,
                "factory_public_counterpart",
            )?;
        }
        // Empty hwcaps/alternate library directories affect loader lookup too.
        for (path, leaf) in entries {
            if (path == "usr/lib/aegis/cloud-inert"
                || path.starts_with("usr/lib/aegis/cloud-inert/"))
                && leaf.mode & 0o170000 == 0o040000
            {
                need(
                    matches!(
                        path.as_str(),
                        "usr/lib/aegis/cloud-inert" | "usr/lib/aegis/cloud-inert/lib"
                    ) && leaf.mode == 0o040755
                        && leaf.uid == 0
                        && leaf.gid == 0,
                    "factory_archive_directory",
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn projection_rejects_duplicate_paths_and_unknown_fields() {
        let leaf = r#"{"mode":33188,"uid":0,"gid":0,"nlink":1,"size":1,"sha256":"a"}"#;
        let valid = format!(r#"{{"late_script":"x","entries":{{"path":{leaf}}}}}"#);
        assert!(super::super::decode::<Request>(valid.as_bytes()).is_ok());
        for raw in [
            format!(r#"{{"late_script":"x","entries":{{"path":{leaf},"path":{leaf}}}}}"#),
            valid.replace("33188", "33188,\"uid\":0"),
            valid.replace("\"late_script\":", "\"extra\":0,\"late_script\":"),
        ] {
            assert!(super::super::decode::<Request>(raw.as_bytes()).is_err());
        }
    }
    #[test]
    fn replacement_preserves_final_checks_and_rejects_source_changes() {
        let script =
            format!("root checks\n{START}old cloud proof\n{END}identity\noverlay\nroot recheck\n");
        let pin = digest(script.as_bytes());
        let output = replace_late(&script, ZERO, &pin).unwrap();
        assert!(output.starts_with("root checks\n"));
        assert!(output.ends_with("identity\noverlay\nroot recheck\n"));
        assert!(output.contains("cloud-inert gate-classic"));
        assert!(output.contains(" || refuse\n"));
        assert!(!output.contains("old cloud proof"));
        for changed in [
            script.replace("overlay", "true"),
            script.replace(START, ""),
            format!("{script}{START}"),
            script.replace(END, ""),
        ] {
            assert!(replace_late(&changed, ZERO, &pin).is_err());
        }
    }
    #[test]
    fn extension_projection_requires_exact_bytes_metadata_and_roles() {
        let path = "usr/lib/aegis/cloud-inert/aegis-debian13".to_owned();
        let files = BTreeMap::from([(path.clone(), regular(0o755, b"native"))]);
        let prepared = Prepared {
            schema: "aegis_cloud_inert_classic_factory_v1",
            late_script: String::new(),
            hook: String::new(),
            closure_sha256: "a".repeat(64),
            files: files.clone(),
            sources: BTreeMap::new(),
            whole_image_verified: false,
            host_admission: false,
        };
        assert!(prepared.verify(&files).is_ok());
        for field in 0..6 {
            let mut changed = files.clone();
            let leaf = changed.get_mut(&path).unwrap();
            match field {
                0 => leaf.mode = 0o120777,
                1 => leaf.uid = 1,
                2 => leaf.gid = 1,
                3 => leaf.nlink = 2,
                4 => leaf.size += 1,
                _ => leaf.sha256 = "b".repeat(64),
            }
            assert!(prepared.verify(&changed).is_err());
        }
        for extra in [
            "usr/lib/aegis/cloud-inert/lib/extra.so",
            "usr/lib/aegis/cloud-inert/lib/glibc-hwcaps",
        ] {
            let mut changed = files.clone();
            changed.insert(
                extra.into(),
                Leaf {
                    mode: if extra.ends_with("hwcaps") {
                        0o040755
                    } else {
                        0o100755
                    },
                    ..regular(0o755, b"extra")
                },
            );
            assert!(prepared.verify(&changed).is_err());
        }
        assert!(prepared.verify(&BTreeMap::new()).is_err());
    }
    #[test]
    fn private_libraries_need_identical_public_counterparts_in_the_same_archive() {
        let private = "usr/lib/aegis/cloud-inert/lib/libfixture.so".to_owned();
        let public = "usr/lib/x86_64-linux-gnu/libfixture.so".to_owned();
        let files = BTreeMap::from([(private.clone(), regular(0o755, b"library"))]);
        let prepared = Prepared {
            schema: "aegis_cloud_inert_classic_factory_v1",
            late_script: String::new(),
            hook: String::new(),
            closure_sha256: "a".repeat(64),
            files: files.clone(),
            sources: BTreeMap::from([(format!("/{private}"), format!("/{public}"))]),
            whole_image_verified: false,
            host_admission: false,
        };
        assert_eq!(
            prepared.verify(&files).unwrap_err(),
            "factory_public_counterpart"
        );
        let mut archive = files.clone();
        archive.insert(public.clone(), regular(0o644, b"library"));
        assert!(prepared.verify(&archive).is_ok());
        for change in 0..6 {
            let mut changed = archive.clone();
            let leaf = changed.get_mut(&public).unwrap();
            match change {
                0 => leaf.mode = 0o120777,
                1 => leaf.sha256 = "b".repeat(64),
                2 => leaf.size += 1,
                3 => leaf.uid = 1,
                4 => leaf.gid = 1,
                _ => leaf.nlink = 2,
            }
            assert_eq!(
                prepared.verify(&changed).unwrap_err(),
                "factory_public_counterpart"
            );
        }
        // A public witness never hides an extra private loader role.
        archive.insert(
            "usr/lib/aegis/cloud-inert/lib/extra.so".into(),
            regular(0o755, b"extra"),
        );
        assert!(prepared.verify(&archive).is_err());
    }
    #[test]
    fn hook_is_no_clobber_and_refuses_symlink_ancestors_and_changed_parent() {
        use std::fs;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command, Stdio};
        let source = tempfile::tempdir().unwrap();
        let program = source.path().join("program");
        fs::write(&program, b"native test bytes").unwrap();
        let source_path = program.to_str().unwrap().to_owned();
        let plan = frozen::Plan {
            closure: frozen::Closure {
                schema: "aegis_cloud_inert_closure_v1".into(),
                source_sha256: super::super::source_digest(),
                files: BTreeMap::from([(frozen::PROGRAM.into(), digest(b"native test bytes"))]),
            },
            sources: BTreeMap::from([(frozen::PROGRAM.into(), source_path)]),
            sizes: BTreeMap::from([(frozen::PROGRAM.into(), 17)]),
        };
        let hook = build_hook(&plan, b"{}", "new parent\n", &digest(b"old parent\n")).unwrap();
        let run = |root: &std::path::Path| {
            let mut child = Command::new("/bin/sh")
                .arg("-e")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("DESTDIR", root)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(hook.as_bytes())
                .unwrap();
            child.wait().unwrap().success()
        };
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("usr/lib/aegis")).unwrap();
        fs::write(root.path().join(LATE), b"old parent\n").unwrap();
        assert!(run(root.path()));
        let private = root.path().join(frozen::PROGRAM.trim_start_matches('/'));
        assert_eq!(fs::read(&private).unwrap(), b"native test bytes");
        assert_eq!(
            fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(fs::read(root.path().join(LATE)).unwrap(), b"new parent\n");
        assert!(!run(root.path()));
        for ancestor in [
            "usr",
            "usr/lib",
            "usr/lib/aegis",
            "usr/lib/aegis/cloud-inert",
            "usr/lib/aegis/cloud-inert/lib",
            "etc",
        ] {
            let root = tempfile::tempdir().unwrap();
            let target = root.path().join(ancestor);
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(source.path(), &target).unwrap();
            assert!(!run(root.path()), "symlink ancestor: {ancestor}");
            assert!(!source.path().join("aegis-debian13").exists());
        }
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("usr/lib/aegis")).unwrap();
        fs::write(root.path().join(LATE), b"foreign parent\n").unwrap();
        assert!(!run(root.path()));
        assert_eq!(
            fs::read(root.path().join(LATE)).unwrap(),
            b"foreign parent\n"
        );
    }
}
