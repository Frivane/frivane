# Portable Linux DEB: glibc 2.35 sysroot

`scripts/fetch-portable-glibc-sysroot.py` prepares the Ubuntu 22.04 sysroot
used by `scripts/build-portable-split-deb.sh`. The reviewed composition is
`scripts/lib/portable-glibc-2.35.lock.json`, for both amd64 and arm64.
The ABI ceiling remains `GLIBC_2.35`; the host's newer libc is not a substitute.

The fetcher verifies the pinned Ubuntu keyring and signing primary, signed
InRelease identity and freshness, the signed Packages index, and every locked
DEB's version, filename, size and SHA-256. It fetches **only suites referenced
by the selected architecture's lock** (currently `jammy-updates`). The base
`jammy` release can retain its 2022 InRelease Date and is not fetched merely
because it is an allowed suite.

After extraction and linker-script rewriting, `manifest.json` records every
sysroot entry: file SHA-256 and size, permissions, directory type, and symlink
target. Before linking, the build driver rechecks the lock, cached DEBs and
this complete tree inventory. Changed, added or missing entries are refused.
Generated compiler wrappers live alongside the sysroot in `portable-bin/`,
not inside the inventoried tree. Old prepared sysroots without a tree inventory
must be prepared again; do not hand-edit their manifests to bypass admission.

## Absolute links and the libm import gate

Ubuntu's `libc6-dev` ships its development links absolute, for example
`usr/lib/aarch64-linux-gnu/libm.so -> /lib/aarch64-linux-gnu/libm.so.6`
(eight on arm64, nine with `lib64/ld-linux-x86-64.so.2` and `libmvec.so` on
amd64). Inside a sysroot the kernel resolves such a link against the build
host's root. On the x86_64 builder the arm64 target does not exist, so `ld`
skipped the dangling `libm.so` and linked the static `libm.a` instead: the
arm64 r1178 binaries carried `pow`/`log`/`log1p`/`expm1` and imported
`errno@GLIBC_PRIVATE`, while their GLIBC ceiling (2.34) still passed. On amd64
the same links reach the host's newer glibc.

The fetcher therefore rewrites every absolute link to a relative one inside
the sysroot (`RELINK` lines; `relativized_symlinks` in `manifest.json`), and
admission refuses any absolute, dangling or sysroot-escaping link even when
the tree inventory matches. Sysroots prepared before this change are refused
and must be prepared again. Before the cargo build, the driver links a small
`-lm` probe with the build's own compiler wrapper and requires
`DT_NEEDED libm.so.6`.

`scripts/check-linux-elf-imports.py` (policy in
`scripts/lib/linux_elf_imports.py`) refuses an ELF that needs `GLIBC_PRIVATE`,
uses libm without `DT_NEEDED libm.so.6`, has the wrong `e_machine`, or lacks a
required `DT_NEEDED` entry. `scripts/lib/release-abi.sh` runs it on the built
server and client (both must need `libm.so.6`) and on the helper binaries;
`scripts/build-split-deb-packages.sh` runs it on the ELFs inside both DEBs
before they are published.

Without network access, `--from-cache <earlier-dest>` takes `indexes/` and
`debs/` from an earlier destination. Signature, freshness, index and lock
checks are unchanged, so a cache older than 30 days is refused like a stale
download.

## arm64 on an x86_64 build host

On an arm64 host the driver is a native build against the arm64 sysroot. On
x86_64 Linux it is a cross build (`scripts/lib/portable-cross-arm64.sh`); no
`cargo` wrapper and no `uname` substitute is involved:

- only variables scoped to `aarch64-unknown-linux-gnu` name the cross compiler,
  so build scripts and the packaging tools stay native;
- the cross compiler runs with `-nostdinc` and takes headers from the sysroot
  and from its own directories. Without this Ubuntu 24.04 headers bind
  `__isoc23_strtol` and `__isoc23_sscanf`; a probe object refuses that host;
- `AEGIS_RELEASE_CROSS_TARGET` makes `host_arch` name the target and makes every
  published program, the server included, build below
  `target/aarch64-unknown-linux-gnu`. The server keylog verifier therefore
  checks the executable that Cargo reported;
- `scripts/lib/portable-cross-arm64.lock.json` pins by SHA-256 the compiler,
  assembler, linker, start files, libgcc, compiler and C++ headers, `rustc`,
  `cargo` and the arm64 Rust standard library. A different byte refuses the
  build. After a reviewed package update run
  `python3 -I -B scripts/lib/portable_cross_toolchain.py --write` on the build
  host, check the packages with `dpkg -V` against the signed archive and commit
  the lock with the review.

The release bundle and the RPM are not cross-built: both refuse this mode.

## Build-host paths

Every release cargo build runs under `release_remapped`
(`scripts/lib/release-path-remap.sh`): rustc and the C compilers replace the
home, cargo, rustup, source and target directories with fixed prefixes. Before a
file is published `scripts/check-release-host-paths.py` reads it through its
containers and refuses a build host's home path or account name. Run it again
on the collected release set, with `--home` and `--user` of every other host
that took part.

## Updating the lock after a security update

`jammy-updates` is a moving index, not an immutable snapshot. After the next
glibc security update, the pinned package rows will disappear from its index.
Preparation must then fail closed with `locked ... is not the signed ... index
row`, even if the old DEBs are still downloadable from the pool. A new row must
not silently replace a reviewed pin.

To renew the composition in a separately authorized, network-enabled review:

1. Verify fresh InRelease metadata and Packages indexes for both Ubuntu
   archives using the reviewed keyring and signing primary. Retain the signature
   and index verification evidence. Do not relax freshness to reuse old indexes.
2. Review the replacement Ubuntu 22.04 package rows for **both architectures**.
   Update each affected lock entry's `suite`, `version`, `filename`, `bytes` and
   `sha256` from those authenticated rows. Keep `libc6` and `libc6-dev` at exactly
   the same version; review `linux-libc-dev` too. Do not change the 2.35 baseline.
3. Prepare into a fresh destination with the fetcher (`--arch`, `--dest`,
   `--keyring`), preserving its verification log and new manifest. Do not reuse a
   modified tree or manually patch its inventory.
4. Run the portable sysroot Python tests, build both portable release DEBs and
   rerun their GLIBC_2.35 ABI gates and target-distribution startup checks.
   Review the lock diff and evidence together before accepting the new pins.
5. Check R10 custody with
   `python3 -I -B scripts/qa/auto-native/renew-pins-r10.py --check`; if stale,
   renew with `--write` and rerun `--check` before the coordinator commits.
