# Distribution plans

Four std-only `Distro` implementations share the invitation flow in
`privileged/enroll.rs`. `select` matches literal os-release identity; `plan`
concatenates preparation, post-reboot verification and local client-package
steps. The privileged runner verifies a persisted plan digest and resumes a
cursor only after a changed, valid boot ID at every reboot boundary. It stops
on every failed/timed-out command; it does not reinterpret assess-only refusal.

`package.rs` owns native DEB metadata; Debian's nftables prerequisites remain
specific to Debian. ARM package naming never overrides the original installer
architecture/boot-profile admission. All module and progress regressions run
under `cargo test -p aegis-desktop --all-targets --all-features`.
