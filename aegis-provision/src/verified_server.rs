//! The SSH user can replace an upload at any time. Only the private copy
//! authenticated against the owner's verified manifest may be executed.
use crate::{ssh, ErrorCode, Lang, ProvisionError};

// Static shell source, single-quoted below. All data travels in positional
// arguments. Keep the shell alive to remove the directory after the child.
const RUN: &str = r#"set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
source=$1
expected=$2
shift 2
dir=$(mktemp -d /root/aegis-verify.XXXXXXXXXX)
trap 'rm -rf -- "$dir"' EXIT
trap 'exit 1' HUP INT TERM
test "$(stat -c %u:%a -- "$dir")" = 0:700
copy=$dir/aegis-server
(
    stage=${source%/*}
    cd -P "$stage"
    test "$(pwd -P)" = "$stage"
    file=./${source##*/}
    test ! -L "$file"
    test -f "$file"
    dd if="$file" of="$copy" iflag=nofollow,nonblock bs=1M count=129 status=none
)
actual=$(sha256sum < "$copy")
if test "${actual%% *}" != "$expected"; then
    echo aegis-server-sha256-mismatch
    exit 65
fi
chmod 0700 "$copy"
"$copy" "$@"
"#;

pub(crate) fn command(
    binary: &str,
    expected: &str,
    args: &[&str],
) -> Result<String, ProvisionError> {
    let values = [binary, expected]
        .into_iter()
        .chain(args.iter().copied())
        .map(ssh::shell_quote)
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let script = RUN.replace('\'', "'\\''");
    Ok(format!("/bin/sh -c '{script}' verify-server {values}"))
}

pub(crate) fn check(output: &ssh::ExecOut, lang: Lang) -> Result<(), ProvisionError> {
    if output.status == 65 && output.stdout.as_slice() == b"aegis-server-sha256-mismatch\n" {
        return Err(ProvisionError::new(
            ErrorCode::PackageSignature,
            "server_sha256_mismatch",
            lang,
        ));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::MetadataExt, path::Path, process::Command};

    // Substitute only the private parent and its uid. Run the actual shell
    // command under the test account, with a non-executable staged file.
    struct FakeSession<'a> {
        private: &'a Path,
    }

    impl FakeSession<'_> {
        fn exec(&self, command: &str) -> ssh::ExecOut {
            let uid = self.private.metadata().unwrap().uid();
            let command = command
                .replace("/root/", &format!("{}/", self.private.display()))
                .replace("0:700", &format!("{uid}:700"));
            let output = Command::new("/bin/sh")
                .arg("-c")
                .arg(command)
                .output()
                .unwrap();
            assert!(fs::read_dir(self.private).unwrap().next().is_none());
            ssh::ExecOut {
                status: output.status.code().unwrap() as u32,
                stdout: output.stdout.into(),
                stderr: output.stderr.into(),
            }
        }
    }

    #[test]
    fn mismatch_never_launches_the_upload_and_cleans_up() {
        let stage = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        let session = FakeSession {
            private: private.path(),
        };
        let file = stage.path().join("server");
        let marker = stage.path().join("ran");
        let data = format!("#!/bin/sh\necho \"$0\" > '{}'\nexit 7\n", marker.display());
        let digest = crate::sha256_hex(data.as_bytes());
        let command = command(
            file.to_str().unwrap(),
            &digest,
            &["own-server", "host-firewall"],
        )
        .unwrap();
        fs::write(&file, format!("{data}# changed\n")).unwrap();
        let output = session.exec(&command);
        assert!(!marker.exists());
        for (lang, message) in [
            (Lang::Ru, "не совпадает"),
            (Lang::En, "differs"),
            (Lang::Es, "no coincide"),
        ] {
            let err = check(&output, lang).unwrap_err();
            assert_eq!(err.code, ErrorCode::PackageSignature);
            assert!(err.to_string().contains(message));
        }
        let target = stage.path().join("target");
        fs::write(&target, &data).unwrap();
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        assert_ne!(session.exec(&command).status, 0);
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert_ne!(session.exec(&command).status, 0);
        assert!(!marker.exists());
        fs::remove_dir(&file).unwrap();
        fs::write(&file, data).unwrap();
        assert_eq!(session.exec(&command).status, 7);
        let ran = fs::read_to_string(marker).unwrap();
        assert!(Path::new(ran.trim()).starts_with(private.path()));
    }
}
