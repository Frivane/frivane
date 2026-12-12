# Official AlmaLinux 9.8 snapshot

Retrieved: 23.11.2026. Source: the official BaseOS x86_64 and the ISO 9.8 catalogue.
The script `scripts/qa/almalinux/prepare-fixtures.py` reproduces the chain:
pinned key SHA256 → full fingerprint → repomd signature → compressed/open
checksum of primary → exact NEVRA and SHA256 of the chosen RPM. Then Rust separately
checks the OpenPGP of the header, the payload and the file table of each real RPM.

Primary fingerprint: `BF18AC2876178908D6E71267D36CB86CB86B3716`.
SHA256 of the ASCII key: `387a8be6b70ecff4949d28778bf8abd06231654283b6e9515afc9305a1391458`.
SHA256 of the binary keyring: `6c88866a2bb070efc1fa0c6a289c20f7d2080f61c43c34ed10942a496dd8875b`.
The key is taken only from `https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9`.
The key material itself is not stored in Git.

The `.header` files hold the immutable signed RPM header, `.signature` holds
its OpenPGP signature, and `.status` holds only the full VALIDSIG line from the
executed check. The status does not replace cryptography; a separate test repeats the check
on a real archive. The JSON holds published metadata, not trusted
boolean results. The three headers belong to dracut, dracut-network and firewalld.
The official systemd and targeted policy are also used for the positive rules.
The program bodies of the RPMs are not committed. Large XML files and extracted bodies live
only in a temporary QA cache on Linux and are removed with the job directory.

```sh
export AEGIS_ALMA_FIXTURES=/absolute/private-test-cache
python3 -I -B scripts/qa/almalinux/prepare-fixtures.py
$HOME/.cargo/bin/cargo test --locked -p aegis-rpm-policy -- --include-ignored --test-threads=1
```

The commands are meant for an approved Linux test host. GnuPG,
libzstd and network access to the official repository are required. This is not a command for the owner's Mac.
The keyring snapshot deliberately expires on 15.12.2026: after that a reviewed
new snapshot is needed, not a disabled expiry check. The negative tests corrupt data
only in memory. The newc fixture in the Rust test is synthetic; its checked ELF
and dracut-lib come from official signed RPMs and are never executed.
