# Linux Wide Rollout Runbook

This document records the **operational contract** for the Linux wide ingress in AEGIS: which combinations are considered supported, which are intentionally unsafe, which env/config invariants are mandatory, and which rollout order is recommended.

Important:
- the addresses of lab nodes in the examples are replaced with documentation placeholders; the original dated receipts keep the history and do not allow reuse of the fleet;
- this is a **runbook for the current open-source runtime**, not a promise of a full production firewall manager
- the source of truth for machine-readable enforcement remains the `aegis-client` preflight/startup JSON and the smoke helper contracts
- if the prose in this document disagrees with `selection_error_code`, `runtime_checks[].code`, `backend_notes[].code` or the smoke exit codes, the machine-readable contract is the truth
- the readiness vocabulary is also normative: `selection.wide_platform_family_supported`, `selection.wide_supported`, `selection.wide_runtime_readiness`
- the current UDP preview policy surface is also normative: `selection.wide_udp_capture_contract_requested`, `selection.wide_udp_capture_support_tier_requested`, `selection.wide_udp_capture_contract`, `selection.wide_udp_capture_support_tier`, `selection.wide_udp_capture_policy`, `selection.wide_udp_capture_runtime_scope`, `selection.wide_dns_port`, `selection.wide_udp_preview_ports`, `startup.wide_udp_capture_contract`, `startup.wide_udp_capture_support_tier`, `startup.wide_udp_capture_policy`, `startup.wide_udp_capture_runtime_scope`, `startup.wide_udp_preview_policy`, `startup.wide_udp_preview_ports` and the runtime `ingress_backend_started.fields.wide_udp_*`; the requested/active/runtime-scope trio is now pinned in the CI preflight/startup assertions both for Linux/IPv4 and for the first Linux/IPv6 happy-path cases
- in this trio, requested and active are read literally: `selection.wide_udp_capture_*_requested` describe the wide config intent, while `selection.wide_udp_capture_contract` / `support_tier` / `policy` / `runtime_scope` are considered active only when `selection.selected_backend = "wide_primary"`; on a pure `socks5_fallback` path these active fields must be `null`, even if the requested wide config itself is filled in
- this runbook applies only to the Linux-first baseline and must not be read as a claim of cross-platform readiness of the `wide-first` ingress

## 1. Purpose of the runbook

The runbook exists so that operator-side decisions are expressed not only through "which helper to run", but through a consistent set of:
- `platform_backend`
- `rollout_profile`
- `prerouting_interface`
- helper env (`AEGIS_WIDE_INTERFACE`, `AEGIS_EXEMPT_UID`, `AEGIS_WIDE_FWMARK`, `AEGIS_WIDE_ROUTE_TABLE`)

Otherwise the Linux wide path too easily falls apart into several different sources of truth:
- the config says one thing
- the helper applies another
- the preflight hints suggest a third

## 1.1 Product entry layer

The product entry for the currently supported path is now fixed separately:
- the top-level user entry = `README.md`;
- the external entry: an authenticated exact-pinned client launcher, or a pre-verified bootstrap with an explicit `--source` and `--bundle-url-file /absolute/private/client-access-url.txt`; the server facade uses a separate private operator release base;
- the role-aware install core = `./install.sh server` and `./install.sh client`;
- the release packaging entry = `./scripts/build-release-bundle.sh` and `./scripts/build-release-delivery.sh`, after which the same `install.sh` works outside a git checkout as well;
- the server-side setup must materialize `client-bundle/`, not only print relay parameters;
- the server-side setup must now also materialize `client-bundle.tar.gz`, so that the remote handoff goes not only by directory but also by a URL/archive contract;
- the systemd layer is rendered by the same installer for the specific binary/config/state paths and does not live as a separate manual checklist;
- this runbook remains the **low-level operator contract** for the Linux wide path and must not replace the product entry layer.

The practical meaning of the separation:
- `bootstrap-install.sh` is responsible for the external delivery/bootstrap layer: in an ordinary online installation on `Ubuntu` / `debian-apt` it checks the prerequisites and, if needed, gets packages through `apt-get`, and on a recognized RHEL/Fedora/CentOS/Rocky/Alma family through `dnf`; offline/download-only require the packages in advance. Then the signed release manifest/freshness policy and the archive checksum are verified, and control passes to the bundle installer. This is a source contract, not a new native distro acceptance;
- a local manifest is given through `file://...`; a local access bundle through `--bundle /absolute/private/client-bundle`, where the path points to an already verified and unpacked directory, not a `.tar.gz`. The private URL download is done by the verified Rust client; the HTTP(S) urllib fallback has been removed, curl or wget is needed, and the private inputs must be respected;
- `install.sh server` is responsible for the server config, relay certs and the client bundle handoff, but does not turn into a package-manager bootstrap;
- `install.sh client --bundle ...` / `install.sh client --bundle-url-file /absolute/private/client-access-url.txt` are responsible for installing the client binary/config/`ca.pem`, keeping the same role-centric boundary both outside the repo and inside the release bundle;
- `scripts/build-release-bundle.sh` is responsible for the self-contained bundle artifact that carries the same install flow to another Linux host without a repo checkout;
- `scripts/build-release-delivery.sh` is responsible for the external `release.manifest.json` and the full delivery surface (`bundle`, `package-root`, `deb`, optional `rpm`);
- `.github/workflows/release.yml` publishes only nine client files: the bootstrap, two `client-release.manifest*.json` with signatures, and two Linux client archives with checksums. `release.manifest.json`, the server/operator archives and credentials stay in private delivery. Choosing the exact tag and independent pins is mandatory; `latest` does not select a prerelease. Signing/publication require a manual dispatch from the protected main and separate governance/environment gates; the hold of 10 October is not lifted by this runbook;
- the release bundle must remain self-describing: `bundle.manifest.json`, `SHA256SUMS` inside the bundle and the archive-side `.sha256` file are part of the packaging handoff;
- the repo-side contract for this delivery layer is now checked through `scripts/test-release-bundle-contract.sh`, and if `systemd-analyze` is present it additionally validates the rendered units;
- the external delivery layer is now also held by `scripts/test-release-delivery-contract.sh` and `scripts/test-bootstrap-install-contract.sh`;
- `scripts/build-package-root.sh` is responsible no longer for install-from-bundle but for the canonical `rootfs` staging layout for the next `deb/rpm` wave; this contract is held by `scripts/test-package-root-contract.sh`;
- `scripts/build-deb-package.sh` and `scripts/test-deb-package-contract.sh` already give the first `deb` baseline on top of `package-root`; this is a package-manager layer, but not yet the final split-package/distro-parity story;
- `scripts/build-split-deb-packages.sh` and `scripts/test-split-deb-packages-contract.sh` already add the next Debian ergonomics layer: role-specific `aegis-server` / `aegis-client` packages on top of the same package-root contract;
- `scripts/build-rpm-packages.sh` and `scripts/test-rpm-packages-contract.sh` now add rpmbuild-based parity on top of the same `package-root`, but the current environment may honestly leave this test as `SKIP` if `rpmbuild`/`rpm` are unavailable;
- `scripts/test-dpkg-lifecycle-smoke.sh` already gives a rootless lifecycle smoke for split packages through a temp-root `dpkg --install/--remove`; this is a useful repo-side contract, but it does not replace the future live host install/remove proof on a real Debian environment;
- `scripts/validate-debian-package-host.sh` is now considered the canonical Ubuntu/Debian host gate: `--run` covers not only `dpkg --install/--remove/--purge`, but also `systemctl start/restart/status`, `journalctl`, green client preflight/startup artifacts, the runtime-events summary, reinstall and the same-version `upgrade_reapply`, while the reboot path is honestly expressed as a reproducible `daemon-reload + restart` contract; the artifacts are returned to the ownership of the invoking user, so that the canary evidence does not remain root-only residue after `sudo`;
- `scripts/validate-rpm-package-host.sh` now symmetrically prepares the RHEL/SUSE-family package lifecycle proof (`--check`, then `--run`) on top of the split `.rpm` packages and the same package-root contract;
- `scripts/test-validate-debian-package-host-contract.sh` now holds the helper contract itself network-free: besides `--check`, it already runs a fake-root `--run` harness with shimmed `dpkg`/`dpkg-query`/`systemctl`/`journalctl` and runtime artifacts, so the live Debian-host step is not the only place where the lifecycle/service order is checked for the first time;
- `scripts/test-validate-rpm-package-host-contract.sh` does the same for the RPM helper through stubbed `rpm` / `rpmbuild`, so that the RHEL/SUSE-family entrypoint is not checked for the first time only on a live host;
- `scripts/build-linux-package-acceptance-matrix.sh` collects JSON evidence from the Debian/RPM host helpers into `matrix.targets.json`, `matrix.results.json`, `matrix-summary.md` and `bundle.manifest.json`, and `scripts/test-linux-package-acceptance-matrix-contract.sh` keeps this collector machine-readable;
- `scripts/build-linux-next-expansion-playbook.sh` reads the `bundle.manifest.json` of the acceptance matrix and materializes a concrete next-family runbook (`next-expansion-playbook.json` / `.md`) for the nearest non-Ubuntu host evidence step, without manual glue between the helper check/run and the matrix refresh;
- `scripts/build-linux-next-expansion-review-bundle.sh` takes the same `bundle.manifest.json` plus a new family-specific `host-validation.json`, rebuilds the refreshed matrix and materializes a top-level review bundle (`next-expansion-review.json` / `.md` / manifest), so that the next-family wave ends not with console glue but with a separate machine-readable verdict surface;
- `scripts/linux-next-expansion-status.sh` materializes a separate status/handoff artifact on top of the current matrix manifest and the optional latest review, so that automation sees whether the wave stays in `pending_next_family`, has moved to `target_validated_next_candidate_pending`, has hit `latest_review_blocked` or has already reached `all_documented_families_validated`;
- `scripts/build-linux-next-expansion-wave-bundle.sh` merges these entrypoints into one top-level helper: without new evidence it builds `playbook + status`, and after a live rerun it can immediately build `review bundle + refreshed status`, so that the next-family wave has one short orchestration entry;
- `scripts/build-linux-release-program-bundle.sh` already gives a program-level status on top of `ubuntu-release-wave.manifest.json`, the optional `linux-next-expansion-status.json` and the optional `stealth-wave-summary.json`, so that the top Linux release/growth contour reads as one machine-readable artifact, not as a set of scattered helpers;
- the packaging layer now also carries service integration metadata: `sysusers.d` for the server-side service user and `tmpfiles.d` for the state/log/config directories; the combined/split `deb` maintainer scripts call `systemd-sysusers`, `systemd-tmpfiles` and `systemctl daemon-reload` where possible;
- the maintainer lifecycle contract now also expresses the Debian service-policy shape: `postinst` applies `systemctl preset`, `prerm` does `disable --now`, and `postrm purge` cleans the `tmpfiles` state through `systemd-tmpfiles --remove` when the utilities are available;
- the split packages no longer conflict on policy/doc assets either: the server and the client use different `system-preset` / Debian note files, so the role-specific `dpkg` lifecycle does not rely on shared-file overlap;
- the helper/product boundary is now cleaner after installation too: `setup-wide-linux-tproxy.sh` prefers the installed `aegis-client` binary and only then falls back to the repo/dev `cargo run`;
- the release bundle and `package-root` now carry the installed-client helper layer (`bootstrap-wide-linux-validation-host.sh`, `setup-wide-linux-redirect.sh`, `setup-wide-linux-tproxy.sh`), so the separate-host runtime proof must not depend on a separate repo checkout just for the helper scripts; the split packages no longer duplicate the shared helper paths between `aegis-server` and `aegis-client`, so that the same-host `dpkg` lifecycle stays installable;
- after this it makes sense to move on to `preflight`, `probe`, `doctor`, `launch`, `events` and the privileged helper flows from this runbook.

For the first question of "how to install and connect the roles", the source of truth = `README.md` + `install.sh`.
For the Linux interception/runtime contract, the source of truth = this runbook + the machine-readable preflight/startup/runtime surfaces.

## 1.1.1 Ubuntu-first product claim

For the current product/release layer this runbook must be read strictly:
- primary supported path = `Ubuntu` / `debian-apt`
- role model = separate `server` / separate `client`
- supported entry path = the installed-product flow through `bootstrap-install.sh` and `install.sh`
- `compose`, same-host helpers and repo/dev flows remain diagnostics/lab layers, not the canonical production entry
- the current green claim does not include universal Linux, `macOS`, `Windows` and mature wire-level mimicry
- the current apt-based matrix result must also be read strictly: both `Ubuntu server -> Debian client` and the repeated `Debian server -> Ubuntu client` are already green on real VPS machines; Debian is now baseline-compatible on the current `debian-apt` contour, but the broader multi-family claim still does not extend beyond Ubuntu/Debian without new live family proofs

## 1.1.2 Ubuntu release gate

For the current Ubuntu-first contour the `ship / no-ship` rule is:
- repo-side CI, packaging contracts and helper self-tests are mandatory, but on their own do not make a release ship-ready
- the mandatory host gate = `scripts/validate-debian-package-host.sh --run`
- a release candidate without green Ubuntu host evidence is not considered a valid release

The canonical install-to-healthy orchestration is now built directly into the host gate:
- `scripts/validate-debian-package-host.sh --check`
- `sudo env HOME="$HOME" PATH="$HOME/.cargo/bin:$PATH" bash scripts/validate-debian-package-host.sh --run --artifact-dir ./dist/ubuntu-release`
- for release-bound evidence the same helper now also supports a prebuilt mode: `--server-deb <published aegis-server_*.deb> --client-deb <published aegis-client_*.deb>`, so the published split packages can be validated without a local cargo rebuild
- this run itself writes `ubuntu-release-gate-handoff.json`, `ubuntu-product-release-summary.json` and `ubuntu-controlled-pilot-inputs.json`, so that the install-to-healthy contour reads as one release artifact surface
- `scripts/validate-ubuntu-product-release.sh` remains only a compatible shim entrypoint on top of the same validation layer

The minimum required Ubuntu evidence:
- `validation-summary.json`
- `systemctl status` for `aegis-server.service` and `aegis-client.service`
- `journalctl` artifacts for both services
- `client-preflight.json`
- `client-startup-probe.json`
- `client-runtime-events-summary.json`
- `client-operator-evidence.json`
- `client-operator-evidence.txt`

Repo-side CI must also leave a machine-readable handoff artifact separately:
- `ubuntu-release-gate-handoff.json` = `repo_green_only` until a green Ubuntu host evidence bundle is attached

Required lifecycle phases:
- `install`
- `preset_policy`
- `service_start`
- `service_restart`
- `reboot_contract`
- `remove`
- `reinstall`
- `upgrade_reapply`
- `purge`

## 1.1.3 Operator evidence and product verdict

The operator-side shortest path for the installed Ubuntu contour:
- `systemctl status`
- `journalctl`
- `aegis-client --ingress-preflight`
- `aegis-client --ingress-startup-probe --json`
- `scripts/setup-wide-linux-tproxy.sh doctor`
- `scripts/setup-wide-linux-tproxy.sh probe`
- `scripts/setup-wide-linux-tproxy.sh run` or `launch`
- `scripts/setup-wide-linux-tproxy.sh events`
- the generated `operator-evidence.json`
- the generated `runtime/client-operator-loop-summary.json` inside `validate-debian-package-host.sh --run`

In practice it is now recommended to read this as follows:
- the short release/operator source of truth = the artifacts of `validate-debian-package-host.sh --run`
- the low-level diagnostic path = `setup-wide-linux-tproxy.sh doctor|probe|run|events`
- treat `runtime/client-operator-loop-summary.json` and `client-operator-evidence.json` as the main operator verdict surface, not a separate console fragment

The normative product verdict for this layer:
- `green` = `startup_health=healthy`, `runtime_status=healthy`, `failover_count=0`, `terminal_failure_count=0`
- `degraded` = the service/process is alive, but the runtime summary or the probe/events show a fallback/degraded-runtime surface
- `red` = the startup path is not healthy, the probe does not give a supported-ready result, or the runtime/events contain a terminal failure

## 1.1.4 Upgrade and config discipline

The upgrade/reapply policy for the supported Ubuntu path:
- a repeated installer run does not replace the Ubuntu release gate and the post-upgrade validation
- overwriting the existing `/etc/aegis/server/*` and `/etc/aegis/client/*` is allowed only with `--force`
- before a forced reapply/operator upgrade, save the config diff and only then regenerate the server materials or the client bundle
- the post-upgrade shortest path = `systemctl daemon-reload` -> `systemctl status` -> `journalctl` -> `runtime-events`

## 1.1.5 Mimicry boundary

For the current Ubuntu release contour a separate decision has been made:
- full mimicry does not block the release of the Ubuntu-first product contour
- the current Ubuntu gate is closed by packaging/install/service/runtime evidence
- wire-level mimicry, raw packet shaping and a separate packet-level acceptance go as the next separate technical program after the Ubuntu contour is stabilized

## 1.2 Readiness vocabulary

So that operator-side automation does not confuse different classes of problems, the current contract distinguishes:
- `selection.wide_platform_family_supported`
- `selection.wide_supported`
- `selection.wide_runtime_readiness`

Practical meaning:
- `ready` — the rollout/config shape looks acceptable for the current runtime; one can go on to the bind/start checks
- `needs_privilege` — the backend/rollout is supported, but the transparent path requires an elevated capability contract
- `unsupported_adapter` — the platform family may match, but there is no working adapter in the open-source runtime
- `config_error` — the rollout/backend/prerequisite contract is broken even before the runtime starts
- `disabled` — the wide path is off, and the selection/fallback already describe an intentional non-wide state

## 2. Supported combinations

### Baseline: local OUTPUT-first redirect

Use when:
- the safest baseline is needed
- a lab/debug path is needed
- a first rollout without transparent interception is needed

Config:

```toml
[ingress.wide]
platform_backend = "auto" # or "linux_redirect"
rollout_profile = "output_only_safe"
# prerouting_interface is not needed
default_mark = 0
```

Operational invariants:
- helper: `scripts/setup-wide-linux-redirect.sh`
- only `OUTPUT` by default
- it is mandatory to set `AEGIS_EXEMPT_UID=<the client's uid>`
- `wide.listen` and `socks.listen` must be separated by port
- DNS in this baseline is not considered a full product-grade contour: the redirect path is good for a safe TCP/runtime baseline, while full DNS must be moved to the privileged `linux_tproxy`

This is considered the recommended baseline.

### Scoped PREROUTING redirect

Use when:
- a `REDIRECT` path is needed, but no longer only for the local `OUTPUT`
- the interception must be limited to a specific ingress interface

Config:

```toml
[ingress.wide]
platform_backend = "linux_redirect"
rollout_profile = "prerouting_scoped"
prerouting_interface = "eth0"
default_mark = 0
```

Operational invariants:
- helper: `scripts/setup-wide-linux-redirect.sh`
- `AEGIS_ENABLE_PREROUTING=1` is mandatory
- `AEGIS_WIDE_INTERFACE=<the same iface as prerouting_interface>` is mandatory
- without an interface scope such a rollout is considered invalid already at preflight

This is supported only as an **interface-scoped** PREROUTING rollout.

### Transparent privileged TPROXY

Use when:
- a real transparent interception path is needed
- there is root or `CAP_NET_ADMIN`
- there is readiness to maintain policy routing

Config:

```toml
[ingress.wide]
platform_backend = "linux_tproxy"
rollout_profile = "transparent_privileged"
prerouting_interface = "eth0"
default_mark = 1
```

Operational invariants:
- helper: `scripts/setup-wide-linux-tproxy.sh`
- `AEGIS_WIDE_INTERFACE=<the same iface as prerouting_interface>` is mandatory
- a non-zero `AEGIS_WIDE_FWMARK` is mandatory
- a consistent `AEGIS_WIDE_ROUTE_TABLE` is mandatory
- `aegis-client` itself must successfully set `IP_TRANSPARENT`
- for the client-machine DNS contour the helper contract must take the loopback/systemd-resolved path into account: existing-socket traffic must not be TPROXY'd again, and local DNS packets after policy routing must still get back into the `PREROUTING` interception path

This is supported only as a privileged transparent rollout.

This very rollout is now considered the honest supported path for the full DNS contour on Ubuntu.

## 3. Intentionally Unsafe Combinations

These combinations are not considered supported even if they can be partly "made to work":

### `output_only_safe` + `linux_tproxy`

Why unsafe:
- transparent interception is semantically wider than the safe OUTPUT-first baseline
- such a config is now rejected fail-fast by the client

Expected behavior:
- `selection_error_code = "rollout_profile_backend_mismatch"`

### `prerouting_scoped` without `prerouting_interface`

Why unsafe:
- PREROUTING without an interface scope too easily expands to all-interfaces capture

Expected behavior:
- `selection_error_code = "rollout_profile_prerequisites"`
- the redirect smoke helper must also finish with preflight exit `25`

### `transparent_privileged` without `linux_tproxy`

Why unsafe:
- the rollout intent requires transparent delivery semantics, not NAT/original-dst redirect

Expected behavior:
- `selection_error_code = "rollout_profile_backend_mismatch"`

### `transparent_privileged` with `default_mark = 0`

Why unsafe:
- policy routing will not be able to distinguish the intercepted traffic properly

Expected behavior:
- `selection_error_code = "rollout_profile_prerequisites"`

### PREROUTING helper scope != config scope

Examples:
- `prerouting_interface = "eth0"`, but the helper is run with `AEGIS_WIDE_INTERFACE=ens3`
- the helper enables `PREROUTING`, while the config stayed on `output_only_safe`

Why unsafe:
- the client-side contract and the firewall-side contract start to describe different traffic domains

Expected behavior:
- preflight/smoke must fail even before the runtime traffic check

## 4. Required Invariants

### Redirect baseline

Always keep:
- `AEGIS_EXEMPT_UID` is set
- `wide.listen != socks.listen`
- if `PREROUTING` is enabled, `AEGIS_WIDE_INTERFACE` is set
- if the config uses `prerouting_scoped`, then `prerouting_interface == AEGIS_WIDE_INTERFACE`

### TPROXY baseline

Always keep:
- `platform_backend = "linux_tproxy"`
- `rollout_profile = "transparent_privileged"`
- `default_mark != 0`
- `prerouting_interface == AEGIS_WIDE_INTERFACE`
- the client is started with the ability to set `IP_TRANSPARENT`
- the policy routing helper and the config look at the same `fwmark`

## 5. Recommended Rollout Order

The practical rollout order:

1. Start with `output_only_safe` + `auto` or `linux_redirect`
2. Confirm that the owner exemption and the listener separation work stably
3. If ingress is needed not only from the local `OUTPUT`, move to `prerouting_scoped`
4. Only after that move to `transparent_privileged` + `linux_tproxy`

It is not recommended to jump straight to `linux_tproxy` if the following are not yet confirmed:
- loop-avoidance
- port separation
- interface scoping discipline
- the remediation path for capability failures

## 6. Helper Mapping

### `scripts/setup-wide-linux-redirect.sh`

Use for:
- `output_only_safe`
- `prerouting_scoped`

Env contract:
- `AEGIS_WIDE_PORT`
- `AEGIS_EXEMPT_UID`
- `AEGIS_ENABLE_PREROUTING`
- `AEGIS_WIDE_INTERFACE` with `PREROUTING`
- `AEGIS_ENABLE_DNS_PREVIEW=1` for a narrow UDP preview into the preview socket
- `AEGIS_DNS_PORT` for the primary helper-side UDP rule; the current client preview success path must also match `ingress.wide.dns_port` (`53` by default)
- `AEGIS_UDP_PREVIEW_PORTS=5353,853,...` for additional helper-side UDP preview rules on top of the primary `AEGIS_DNS_PORT`

### `scripts/setup-wide-linux-tproxy.sh`

Use only for:
- `transparent_privileged`

Important:
- a live audit on a `Debian 13` public VPS has now confirmed a hard safety contract: a blind `apply` with `AEGIS_WIDE_INTERFACE=<public-nic>` without an SSH-safe bypass no longer passes and stops fail-fast before any firewall changes
- the installed-product path now lays the helper out directly on the host: after a release install use `/usr/local/lib/aegis/helpers/setup-wide-linux-tproxy.sh`, not a separate `scp` of a repo-side script
- the supported public-host path is now this: first `doctor`, then an explicit `AEGIS_WIDE_SSH_SAFE_PORTS=<ports>` and only then `apply`; `AEGIS_WIDE_DANGEROUS_PUBLIC_APPLY=1` remains only a conscious risk opt-in

Env contract:
- `AEGIS_WIDE_PORT`
- `AEGIS_WIDE_INTERFACE`
- `AEGIS_WIDE_IP_FAMILY=auto|ipv4|ipv6` for an explicit helper-side firewall/routing family; `auto` follows the family of `ingress.wide.listen`
- `AEGIS_WIDE_FIREWALL_BACKEND=auto|xtables|nft` for an explicit choice of the helper-side firewall backend; `auto` still prefers `iptables`/`ip6tables`, but if they are absent it may switch to `nft`
- `AEGIS_WIDE_FWMARK`
- `AEGIS_WIDE_ROUTE_TABLE`
- `AEGIS_ENABLE_DNS_PREVIEW=1` for a narrow UDP preview into the preview socket
- `AEGIS_DNS_PORT` for the primary helper-side UDP rule; the current client preview success path must also match `ingress.wide.dns_port` (`53` by default)
- `AEGIS_UDP_PREVIEW_PORTS=5353,853,...` for additional helper-side UDP preview rules on top of the primary `AEGIS_DNS_PORT`
- `AEGIS_WIDE_STARTUP_WAIT_SECS` and `AEGIS_WIDE_REQUEST_TIMEOUT_SECS` for a slow first-run smoke on a Linux VM/host where a clean build or the local namespace/relay datapath starts noticeably slower than the happy path
- `AEGIS_CLIENT_CONFIG` (optional, for a config-aware `doctor`/`status`)
- `AEGIS_RUNTIME_EVENTS_JSONL` and `AEGIS_ENABLE_RUNTIME_EVENTS_JSONL=0|1` for a helper-managed long-running launch
- `AEGIS_RUNTIME_EVENTS_LIMIT` for the post-launch `events` summary window
- `AEGIS_WIDE_ALLOW_ALL_INTERFACES=1` only if an unsafe lab-only all-interface `PREROUTING` is intentionally needed; the supported rollout path must not rely on it
- `AEGIS_WIDE_SSH_SAFE_PORTS=22,2222,...` for explicit public-host SSH bypass `RETURN` rules before `TPROXY`
- `AEGIS_WIDE_DANGEROUS_PUBLIC_APPLY=1` only for an explicit override of the public-host refusal; the normal supported rollout path must not treat this as the norm

Practical happy path:
- the helper now prints the effective contract (`ip_family`, `firewall_backend`, `listen_port`, `fwmark`, `route_table`, `prerouting_interface`, `dns_preview`, `dns_port`, `udp_preview_ports`) and ready `status` / `doctor` / `run` / `probe` / `launch` / `events` / `teardown` commands; when helper-side UDP capture is active, the summary immediately adds the family-aware `wide_udp_capture_policy` + `wide_udp_capture_runtime_scope`, and for `generic_capture_unstable` marks the preview allowlist knobs as `ignored_by_generic_capture_contract`
- with `AEGIS_WIDE_IP_FAMILY=ipv6` the helper is no longer limited to runtime observability only: firewall/apply/status/doctor/teardown now go either through `ip6tables` + `ip -6 rule/route`, or through an `nft` `ip6` table with the same top-level operator contract
- `AEGIS_WIDE_FIREWALL_BACKEND=nft` is no longer considered a separate lab-only side path: the helper keeps the same `doctor` / `status` / `run` / `probe` / `events` surfaces, CI validates this backend at the network-free contract self-test layer, and hosted CI already holds live guarded smokes for `dns` and `generic_udp`
- `apply` without `AEGIS_WIDE_INTERFACE` now stops fail-fast even before firewall changes; the helper may suggest a candidate interface by the Linux default route, but the supported operator path remains only explicit/interface-scoped
- all-interface `PREROUTING` no longer looks like an almost-normal fallback: it can be enabled only with an explicit `AEGIS_WIDE_ALLOW_ALL_INTERFACES=1`, and even then the helper marks this mode as an unsafe opt-in, not as a supported rollout state
- on a public/default-route interface the helper now inserts SSH-safe bypass rules before `TPROXY`, and the absence of `AEGIS_WIDE_SSH_SAFE_PORTS` turns `apply` into an explicit refusal instead of a best-effort risk of losing access
- the helper is now also strict about the policy-routing post-condition: `apply` is no longer considered green until the host really shows `fwmark ${AEGIS_WIDE_FWMARK}` -> `lookup ${AEGIS_WIDE_ROUTE_TABLE}` and a local-delivery route in the same table; a partial failure now collapses into a rollback of the helper state instead of silent residue
- for DNS on a separate client machine the helper must now also account for the loopback return path: in practice the live Ubuntu contour required socket-matching protection for existing sockets, local `OUTPUT` marking only for DNS UDP and an additional `PREROUTING -i lo` hook, so that the systemd-resolved/upstream DNS path does not fall into a blackhole after policy routing
- `doctor` gives an operator-oriented pass/fail summary: it checks the presence of the chain/hooks/policy route, the existence of the interface on the host and, if `AEGIS_CLIENT_CONFIG` is set, the match of the helper contract with `ingress.wide` (`platform_backend`, `rollout_profile`, `listen`, `default_mark`, `prerouting_interface`, `capture_dns`, `dns_port`, `udp_preview_ports`, `udp_capture_contract`)
- on the public-host path `doctor` now separately shows `ssh_safe_ports` and warns when the default-route interface looks public-sensitive and a blind apply will require bypass ports or an explicit dangerous opt-in
- for `linux_tproxy` this drift check is now stricter: the helper considers supported only a config with `rollout_profile = "transparent_privileged"`; `prerouting_scoped` no longer passes as an "almost compatible" shape just because it also uses an interface scope, and a missing `fwmark` rule / route-table local delivery is now accompanied by a short remediation hint about repeating `apply`/`doctor`
- the config-aware `doctor` now compares not only the raw inputs but also the derived operator surface: `wide_udp_capture_support_tier`, `wide_udp_capture_policy` and `wide_udp_capture_runtime_scope` must match between the helper env and the client config, otherwise it is considered a fail-fast contract drift before runtime traffic interception
- with `generic_capture_unstable` this drift check intentionally no longer makes `dns_port` / `udp_preview_ports` an active fail gate: the helper now explicitly considers them ignored allowlist knobs for the generic contract, so that the operator path does not pretend to have preview-only semantics
- this gives a machine-friendly "host ready / contract drift" surface without running a real traffic smoke
- after a successful `doctor` the next recommended step is no longer an immediate long-running client, but `AEGIS_CLIENT_CONFIG=<cfg> ./scripts/setup-wide-linux-tproxy.sh probe`; this action internally runs `--ingress-startup-probe --json`, but prints a short operator summary and remediation by `failure_code` / `hint_code`, including `startup.wide_udp_capture_runtime_scope` when the startup path actually publishes this field
- the client-side `--ingress-preflight --json` and `--ingress-startup-probe --json` themselves, for a Linux wide rollout path with `selection.requested_primary = "wide"`, now additionally publish `selection.linux_validation_bootstrap_check_command` and `selection.linux_validation_bootstrap_install_command`, so that the operator/automation can move to the same host-prep helper contract without a separate search through the README/runbook; a pure `socks5` path must not receive this Linux-wide bootstrap handoff
- for the same reason a pure `socks5` path must not carry wide-rollout hints or `selection.backend_notes`: if `selection.requested_primary = "socks5"`, the machine-readable preflight/startup contract must not look like a hidden `linux_redirect`/`linux_tproxy` rollout
- `probe` returns `0` only when the startup path looks ready for a supported `linux_tproxy`; degraded/error outcomes are considered an operator-facing failure and require remediation before a long-running start
- the `probe` itself must be run in the same privilege mode as the future `linux_tproxy` client process
- after a successful `probe` the helper action `launch` becomes the shortest-path entry point for a long-running client start; by default it adds `--runtime-events-jsonl`, so that the runtime event stream is on right away, but this can be disabled through `AEGIS_ENABLE_RUNTIME_EVENTS_JSONL=0`
- after `launch` the helper action `events` reads the runtime JSONL and prints an operator-facing summary not only of the latest problem but also of a short product-status layer: `startup_health`, `runtime_status`, `product_verdict`, `runtime_degradation_count`, `failover_count`, `terminal_failure_count`; the backend/problem summary still surfaces `wide_udp_capture_runtime_scope` when the runtime event fields publish it. In this, an isolated `relay_transport_failed` is now considered a degraded-runtime signal until a terminal session failure appears next to it
- the same `events` action now also writes a canonical machine-readable evidence bundle (`AEGIS_OPERATOR_EVIDENCE_JSON`, by default next to `runtime-events.jsonl`), so that operator review and release/canary artifacts read the same short verdict
- `events` returns `0` only if the startup/runtime status stayed `healthy`; the mere absence of a warn/error record is no longer enough, because the release gate must now also see info-level degraded paths such as `direct_relay_failover_triggered`
- on `ingress_udp_datagram_dropped` the helper `events` now separately prints `drop_reason_code`, `expected_dns_port` and `expected_udp_preview_ports`, so that an allowlist mismatch is visible without manually parsing the JSONL
- if the runtime drop happened already under `generic_capture_unstable`, the helper `events` no longer advises "just opt into generic": the remediation now leads to inspecting the runtime drop stage/reason and the reply path, not back to the preview allowlist knobs
- the new shortest-path wrapper is now `run`: the action first runs `probe`, then starts the long-running client with the helper-managed `launch` contract and, after it exits, automatically runs `events`
- on success the `probe` itself now also leads to the helper-managed `run` / `launch`, and does not advise bypassing the rollout flow with a direct `cargo run`
- `run` returns `0` only if the probe passed, the client ended with `0` and the post-exit `events` confirmed `startup_health=healthy`, `runtime_status=healthy`, `failover_count=0`, `terminal_failure_count=0`; a retry/recovery path with `relay_transport_failed` without a terminal outcome is still considered degraded and does not pass as a clean green
- the separate `probe` / `launch` / `events` remain a supported manual path for step-by-step debugging
- this `run` contract is now separately covered by the automation self-test script `scripts/test-wide-linux-tproxy-helper-run-contract.sh`, which validates the healthy path, the runtime-warning path and the probe-failure path without a real-network smoke
- the firewall backend surface is now separately covered by the automation self-test script `scripts/test-wide-linux-tproxy-firewall-contract.sh`, which without root/network smoke checks both the `xtables` and the `nft` helper contract for `apply` / `doctor` / `status` / `teardown` along both family axes (`ipv4`/`ipv6`)
- a live smoke must now interpret the concrete runtime-check codes before the broad `wide_runtime_readiness`: for example, `listener_busy` must lead to a change of `AEGIS_WIDE_PORT`, not to a false remediation about `CAP_NET_ADMIN`

### `scripts/run-pair.sh`

Use for:
- a local relay bootstrap without Docker Compose
- quickly getting a known-good client lab config for `linux_tproxy` or `linux_redirect`
- a lab/debug bootstrap, when an explicit low-level helper path is needed on top of an already understood role/install story

Do not use as the main product entrypoint:
- for the product install path there are now `./install.sh server` and `./install.sh client --bundle ...`
- `run-pair.sh` remains a lab-oriented helper for the manual first-run/debug flow, not the main answer to the question "how does a user install the server and the client"

Env contract:
- `AEGIS_WIDE_PROFILE=linux_tproxy_relay|linux_redirect_relay`
- `AEGIS_CLIENT_CONFIG` for the path of the generated client config
- `AEGIS_WIDE_PREROUTING_INTERFACE` or `AEGIS_WIDE_INTERFACE` for an interface-scoped wide config
- `AEGIS_WIDE_LISTEN`
- `AEGIS_WIDE_DEFAULT_MARK`
- `AEGIS_SKIP_BUILD=1`, if only a quick config/bootstrap without a release build is needed
- `AEGIS_SKIP_SERVER_START=1`, if only a config/bootstrap hint without starting the long-lived `aegis-server` is needed

Recommended TPROXY happy path:
- `AEGIS_WIDE_PROFILE=linux_tproxy_relay` now intentionally fails fast and requires `AEGIS_WIDE_PREROUTING_INTERFACE` or `AEGIS_WIDE_INTERFACE`
- the printed happy path now explicitly fixes the equality contract `ingress.wide.prerouting_interface == AEGIS_WIDE_INTERFACE`, so that the generated config and the helper scope do not diverge silently
- the helper command that `run-pair.sh` prints is already synchronized with the generated config by `AEGIS_WIDE_PORT`, `AEGIS_WIDE_FWMARK` and `AEGIS_WIDE_ROUTE_TABLE`, and the printed shortest path now explicitly reminds that `run` relies on an already confirmed helper-side `fwmark/table` contract
- the printed happy path now includes `doctor` between `apply` and the client start, so that the operator sees a mismatch before runtime traffic interception
- the printed happy path now also includes the helper `probe` between `doctor` and the full client run, so that capability/listener failures are visible even before the long-running startup, without parsing raw JSON
- the printed happy path now also moves the long-running start itself to the helper `launch`, so that startup/probe/run stay in one shell-guided flow and the structured runtime JSONL is on by default
- the printed happy path now also includes the post-launch `events`, so that the runtime JSONL turns into a short operator summary and does not remain only an automation artifact
- the printed happy path is now collapsed into `run` as the main recommended flow, while `probe` / `launch` / `events` remain as a manual drill-down sequence
- this makes `run-pair.sh` the main shortest-path entry point for the first manual `linux_tproxy` lab run, not only a relay bootstrap helper

## 7. Smoke Mapping

### `scripts/smoke-wide-linux-redirect.sh`

Baseline mode:
- without `AEGIS_ENABLE_PREROUTING`
- the temporary config uses `rollout_profile = "output_only_safe"`

Scoped mode:
- with `AEGIS_ENABLE_PREROUTING=1`
- requires `AEGIS_WIDE_INTERFACE`
- the temporary config uses `rollout_profile = "prerouting_scoped"`

Optional DNS harness groundwork:
- with `AEGIS_ENABLE_DNS_PREVIEW=1` the helper additionally attaches a narrow UDP interception for `AEGIS_DNS_PORT` (`53` by default) and the optional `AEGIS_UDP_PREVIEW_PORTS`
- the temporary client config on this path now also writes `ingress.wide.dns_port = <AEGIS_DNS_PORT>` and the optional `ingress.wide.udp_preview_ports = [...]`, so that the helper rule and the runtime preview do not diverge on the expected destination ports
- the smoke itself still checks the HTTP/TCP path; the UDP rule set is added as a controlled lab surface for the next DNS success-side pass, not as a claim of a ready DNS e2e

Relay-backed DNS success mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=dns ./scripts/smoke-wide-linux-redirect.sh`
- the helper starts a local `aegis-server`, switches the client to `relay` mode with `transport_priority = ["masque_derived"]` and sends a UDP probe through an interface-scoped `PREROUTING` lab path from a temporary namespace
- the current runtime success path here intentionally remains diagnostic: the kernel returns the UDP original-dst already as the local redirect address (`*:15080`), so the preview path records `ingress_udp_datagram_dropped` instead of a relay success

### `scripts/smoke-wide-linux-tproxy.sh`

Always uses:
- `platform_backend = "linux_tproxy"`
- `rollout_profile = "transparent_privileged"`
- `prerouting_interface = <host-veth>`

Optional DNS harness groundwork:
- with `AEGIS_ENABLE_DNS_PREVIEW=1` the helper additionally installs a narrow UDP TPROXY rule for `AEGIS_DNS_PORT` (`53` by default) and the optional `AEGIS_UDP_PREVIEW_PORTS`
- the temporary client config on this path now also writes `ingress.wide.dns_port = <AEGIS_DNS_PORT>` and the optional `ingress.wide.udp_preview_ports = [...]`, so that the helper rule and the runtime preview do not diverge on the expected destination ports
- this prepares the same interface-scoped lab path for a future intercepted DNS success smoke, but the current scenario still validates only the HTTP/TCP transport

Relay-backed DNS success mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=dns ./scripts/smoke-wide-linux-tproxy.sh`
- the helper starts a local `aegis-server`, runs the client in `relay` mode with `transport_priority = ["masque_derived"]`, adds a lab target IP on the host loopback and sends a UDP probe from a temporary namespace
- after the lab interface is prepared, the smoke now goes through the helper `apply -> doctor -> probe`, and the client inside the smoke starts through the helper-managed `launch`; this keeps the smoke on the same rollout sub-flow as the manual operator path up to the real traffic smoke
- on a runtime failure the smoke additionally prints the helper `events` summary, not only the raw client log
- the current runtime success path here stays narrow: the original destination must fall into the explicit preview allowlist (`dns_port` or `udp_preview_ports`); this is not a generic UDP interception smoke
- when needed the smoke also writes a separate contract artifact (`AEGIS_WIDE_SMOKE_CONTRACT_ARTIFACT`) with `smoke_class`, `host_shape`, `firewall_backend_effective`, `wide_udp_capture_policy` and `wide_udp_capture_runtime_scope`, so that CI/operator automation can assert the real helper backend and the concrete smoke mode separately from the client's runtime JSONL
- this artifact now also surfaces a machine-readable delivery/health surface (`runtime_delivery_stage`, `runtime_response_action`, `runtime_response_stage`, `runtime_health_status`, `runtime_transport_status`, `runtime_target_host`, `runtime_target_port`) when the runtime has already reached `ingress_udp_datagram_observed` / `completed` / `dropped` or a terminal transport/session failure; this makes the return-delivery tail and the transport degradation a separate contract surface, not just a stderr hint
- a recovered relay warning must also be read honestly: if a `relay_transport_failed` occurred before the success, but the terminal outcome reached `completed`, the smoke artifact keeps the completed/healthy delivery surface and does not disguise the recovered path as a `terminal_transport_failure`
- next to the repo-side runtime contour this now also means more honest relay semantics for UDP: a terminal `generic_udp` relay failure must raise the same `relay_transport_failed` / `RelayTerminalFailure` layer as the tunnel relay path, and not remain a special-case error without a transport summary
- the current known-good status was confirmed by a privileged Linux container run and may additionally be checked by a guarded CI step if the runner supports `xt_TPROXY`; for the IPv4 DNS path there is now also a separate hosted-CI `nft`-backed smoke
- the runtime contract self-test of this smoke can now be validated on a macOS shell too, because the temporary files are no longer tied to the GNU-only `mktemp ...XXXXXX.suffix` pattern
- on top of this there is now also a separate network-free smoke-contract mirror (`scripts/test-wide-linux-tproxy-smoke-contract.sh`): without a real `TPROXY`/namespace startup it reproduces the must-pass hosted smoke shapes and validates the same artifact/runtime vocabulary, so that the guarded Linux runner is no longer the only source of truth for the smoke contract layer
- on a startup/runtime failure the smoke must now also point to the helper-side policy routing: besides the interface/firewall/timing, the failure hints must also lead to checking `AEGIS_WIDE_FWMARK` / `AEGIS_WIDE_ROUTE_TABLE`

Relay-backed DNS IPv6 success mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=dns_ipv6 AEGIS_WIDE_SMOKE_IP_FAMILY=ipv6 ./scripts/smoke-wide-linux-tproxy.sh`
- the helper switches to `ip6tables` + `ip -6 rule/route`, the temporary client config listens on `[::]:<port>`, and the UDP probe goes from the namespace to an IPv6 lab target
- this scenario pins the first firewall-backed IPv6 `linux_tproxy` path specifically for the narrow DNS preview baseline; it does not pretend to be a generic IPv6 UDP smoke and for now intentionally does not extend to arbitrary target ports
- the guarded GitHub CI can now run this mode separately from the IPv4 DNS smoke, if the runner really supports IPv6 loopback and IPv6 `TPROXY`

Relay-backed extra UDP preview success mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=udp_preview AEGIS_WIDE_UDP_PREVIEW_PORT=5353 ./scripts/smoke-wide-linux-tproxy.sh`
- the helper starts a local `aegis-server`, runs the client in `relay` mode with `transport_priority = ["masque_derived"]` and sends a UDP probe from a temporary namespace to the already allowlisted extra preview port
- the temporary client config writes `ingress.wide.udp_preview_ports = [<AEGIS_WIDE_UDP_PREVIEW_PORT>]`, and the helper gets the matching `AEGIS_UDP_PREVIEW_PORTS`, so the smoke validates not only the runtime accept path but also the full config/helper contract
- the guarded CI can run this mode as the first real e2e smoke for `udp_preview_ports`, without pretending to be a generic UDP validation

Relay-backed extra UDP preview drop mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=udp_preview_drop AEGIS_WIDE_UDP_PREVIEW_PORT=5353 AEGIS_WIDE_UDP_PREVIEW_DROP_TARGET_PORT=5300 ./scripts/smoke-wide-linux-tproxy.sh`
- the helper leaves the preview allowlist on `dns_port` + `AEGIS_WIDE_UDP_PREVIEW_PORT`, but the UDP probe itself goes to a non-allowlisted port and, as expected, gets no reply
- the scenario is considered successful only as a negative case: the shell returns `EXIT_RUNTIME_SMOKE_REQUEST_FAILED`, and the guarded CI separately reads the saved `runtime-events-jsonl` and asserts the top-level drop vocabulary (`wide_udp_capture_drop_stage`, `wide_udp_capture_drop_reason_code`) together with the existing preview-specific `drop_reason_code`
- this gives the first real workflow-level contract for the dropped UDP datagram path, not only for happy-path success events

Relay-backed generic UDP success mode:
- `AEGIS_WIDE_SMOKE_PROTOCOL=generic_udp AEGIS_WIDE_GENERIC_UDP_TARGET_PORT=54321 ./scripts/smoke-wide-linux-tproxy.sh`
- the temporary client config writes `ingress.wide.udp_capture_contract = "generic_capture_unstable"`, and the helper-side contract is also explicitly switched to `AEGIS_UDP_CAPTURE_CONTRACT=generic_capture_unstable`
- in this mode the helper/runtime must no longer read `AEGIS_DNS_PORT` / `AEGIS_UDP_PREVIEW_PORTS` as an active allowlist contract: this is already a broader guarded generic surface for the chosen family, not a preview-port flow under other names
- the same smoke now also inherits `AEGIS_WIDE_FIREWALL_BACKEND=auto|xtables|nft`, so the operator/CI can run the same privileged scenario on both helper backends without changing the top-level smoke contract
- the helper in this mode extends UDP `TPROXY` interception to an arbitrary target port, otherwise the broader Linux IPv4 runtime path would remain unreachable even in a privileged lab smoke
- after the UDP echo smoke the scenario additionally reads `runtime-events-jsonl` and requires `wide_udp_capture_contract = "generic_capture_unstable"` + `wide_udp_capture_support_tier = "guarded_unstable"` + a family-aware `wide_udp_capture_policy` (`any_target_port_linux_ipv4_unstable` or `any_target_port_linux_ipv6_unstable`), and the top-level success vocabulary must switch to `wide_udp_capture_match_kind = "generic_capture_contract"` and `wide_udp_capture_accept_reason_code = "matched_generic_udp_capture_contract"`; the preview-only fields stay `null`
- the shell success for this mode must also be read in a limited way: it is a confirmation of the `guarded_unstable` Linux-only contract, not a production-ready generic UDP claim
- if the smoke fails already in `generic_capture_unstable`, the remediation must lead to the runtime drop/reply path and the helper/policy-routing state, not back to tuning the preview allowlist
- if the runtime has already reached `ingress_udp_datagram_completed`, the new artifact/hint surface must classify this precisely as `completed_return_delivery_tail`: the ingress/runtime path has already finished processing the datagram, and the remaining risk sits between the host-local send and the namespace peer
- the guarded CI now not only runs this mode, but also separately asserts the saved smoke `runtime-events-jsonl` together with the contract artifact, so that the generic contract/policy/success vocabulary and the real firewall backend are not checked only inside the shell helper
- for the first IPv6 generic path the same smoke is run as `AEGIS_WIDE_SMOKE_PROTOCOL=generic_udp AEGIS_WIDE_SMOKE_IP_FAMILY=ipv6 ...`; the helper switches to `ip6tables` + `ip -6 rule/route`, and the CI requires `linux_ipv6_only` together with the IPv6 generic policy and now also saves an explicit contract artifact instead of status-only evidence
- hosted CI now also holds the first `nft`-backed `generic_udp` smoke for IPv4, but this is still not a claim of a full dual-stack rollout baseline: the richer-host matrix and non-Linux adapters remain the next layers

Richer-host validation lane:
- the canonical privileged entrypoint on the host:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
bash ./scripts/bootstrap-wide-linux-validation-host.sh --check
sudo env HOME="$HOME" PATH="$PATH" bash ./scripts/validate-wide-linux-tproxy-rich-host.sh
```

- `bash ./scripts/bootstrap-wide-linux-validation-host.sh --check` before the first run on a new Linux shape; if the host is still raw, the same helper can be run as `bash ./scripts/bootstrap-wide-linux-validation-host.sh --install` for a package-manager/rustup bootstrap
- the same commands are now duplicated in the client-side preflight/startup `selection` block as `linux_validation_bootstrap_*_command`, when the binary really goes along the Linux wide rollout path with `requested_primary = "wide"`
- for automation the same helper now also supports `--json`: the readiness/remediation path can be read as a machine-readable report, not only as a human-readable table; it now also includes `helper_exit_code`, so that orchestration sees not only the semantic `error_code` but also the exact shell exit. If `--json` is present among the arguments at all and the helper gets an unknown argument, the parser-level fail path must also remain machine-readable and return as `error_code = "unknown_argument"` regardless of the argument order, not as a human-only usage dump
- the `sudo` semantics in this JSON contract are also fixed: an interactive `sudo` on `--check` gives `sudo.status = "warn"` and does not make the host not-ready, while a complete absence of `sudo` gives `sudo.status = "missing"`, lands in `missing_commands` and makes `ready = false`
- the helper now additionally looks for `cargo` in `~/.cargo/bin` too, so a host with an already installed `rustup` does not require a false reinstall just because of a narrow login `PATH`
- the privileged matrix itself must be run with the `HOME`/`PATH` preserved under `sudo`, otherwise the root shell may not see the user-level `cargo`
- the direct contract additionally holds an anti-drift check on these statuses: the set of `sudo.status` values actually used by the helper must match the set of statuses pinned in the self-test assertions
- on the same principle the direct contract also holds the top-level JSON schema set: the set of top-level keys actually published by the helper must match the set of keys pinned by the assertions in the self-test
- one more such anti-drift layer now holds the `commands[].status` vocabulary: the set of statuses inside the command entries actually published by the helper must match the set of statuses pinned by the assertions
- the nested keys are now also pinned through a drift gate: the set of keys inside `sudo` and inside `commands[]` actually published by the helper must match the set of keys pinned by the assertions
- the install happy path is also now considered part of the direct JSON contract: `--install --json` must stably publish the detected `package_manager`, `ready = true`, `helper_exit_code = 0` and must not diverge from the install-step commands actually called
- this install happy path is now pinned not only for `apt-get`, but also for the other declared package-manager branches (`dnf`, `yum`, `zypper`), so that the cross-distro bootstrap surface is checked directly
- the set of supported package-manager branches is also now held by an anti-drift gate: the helper-side package-manager list must match what is actually covered by the direct contract
- `--skip-rustup` is pinned not only as a fail path without `cargo`, but also as a success mode: with `cargo` already available, the helper must stay successful and publish `install_rustup = false`
- the live richer-host matrix can now also save this bootstrap report next to the other artifacts as `host.bootstrap.json`, so that the prerequisite snapshot and the final host evidence do not have to be collected from different places
- this bootstrap-artifact layer is now held not only by a live rerun: the network-free `scripts/test-wide-linux-tproxy-rich-host-contract.sh` can substitute an override bootstrap helper and validates that the bundle really carries `host.bootstrap.json` into the results/summary surface
- this script does not replace the hosted GitHub CI, but gives a reproducible Linux host/container matrix on top of the already existing smoke scenarios
- it runs the xtables/nft and IPv4/IPv6 validation shapes where the host really supports the corresponding `TPROXY` path, and puts the status/artifacts into a local validation directory
- this path is now laid out not only as a set of `passed/skipped` status files, but as a documented matrix: `matrix.targets.json` fixes the operator target shapes, `matrix.results.json` collects the actual host evidence, and `matrix-summary.md` holds a short handoff between the documented baseline and the host coverage actually passed
- on top of this the bundle now also writes `bundle.manifest.json`, `rerun-rich-host.env` and `rerun-rich-host-validation.sh`: the manifest gives a machine-readable index of the current proof bundle, and the rerun helper fixes the same bootstrap/validation contract as a short repeatable entrypoint for the next host
- the matrix summary now also explicitly marks which target is already mirrored in the hosted must-pass subset and which stays richer-host-only coverage; for the must-pass cases the summary also shows the direct Hosted CI mirror, so the operator does not confuse "not in hosted CI" with "is not a documented Linux target shape"
- on top of the case-level artifacts the richer-host lane now also writes a separate `host.metadata.json` with a machine-readable fingerprint (`os_id`, `os_version_id`, `kernel_release`, `machine`, `iproute2_version`, toolchain versions), and `matrix.results.json` / `matrix-summary.md` duplicate this host fingerprint next to the case evidence; this makes the broader host coverage comparable by the recorded host shape, not only by a directory name or manual notes
- a live failure of one case must no longer break the whole matrix: the validation path writes `failed:<exit>` for the specific shape, continues the other documented cases and returns non-zero only at the very end, so that the handoff contains the full host evidence, not only the first timeout
- a separate network-free self-test additionally fails on workflow drift if the real guarded step IDs diverge from the documented hosted subset; this keeps the must-pass contract independent of live runner capability probing
- the first such richer-host-only layer now includes the IPv6 `nft` shapes (`dns-ipv6-nft`, `generic-udp-ipv6-nft`): the helper/backend contract for them is already documented and self-tested, but the hosted CI does not yet declare them as the must-pass subset
- for the real Linux host matrix it now warms up the shared cargo target in advance and passes more conservative `AEGIS_WIDE_STARTUP_WAIT_SECS` / `AEGIS_WIDE_REQUEST_TIMEOUT_SECS`, so that the first-run evidence is not lost because of compile latency or a slow namespace/relay roundtrip
- the richer-host matrix now also reserves separate `AEGIS_WIDE_PORT` / `AEGIS_SOCKS_PORT` / `AEGIS_RELAY_PORT` for each case itself, firmly anchors itself in the repo root for the internal `cargo` calls and limits each smoke case by its own timeout budget, so that a default-host `listener_busy`, launch-cwd drift or one hung IPv6/generic path do not keep the whole handoff suspended
- `scripts/janitor-wide-linux-tproxy.sh` is now safe/idempotent and works without passwordless `sudo`: it can no longer hang in a cleanup loop on `ip rule del`, and quickly exits with a warning if a root shell is needed for a full cleanup
- the final live rerun on a Linux host now passes all 8 documented shapes; of the confirmed host-side remediations for the IPv6 richer-host tails two concrete layers were needed: an explicit `ip6tables TPROXY --on-ip ::` in the helper `xtables` branch and `nodad` on the temporary IPv6 smoke addresses, so that the matrix does not catch a DAD/tentative race right after `ip -6 addr add`
- the expected happy-path summary must now end with the full `8/8 passed` list (`dns-xtables`, `dns-nft`, `generic-udp-xtables`, `generic-udp-nft`, `dns-ipv6`, `dns-ipv6-nft`, `generic-udp-ipv6`, `generic-udp-ipv6-nft`); after a separate `sudo bash ./scripts/janitor-wide-linux-tproxy.sh` there must be no `aegis-smoke-*` netns, `lookup 100` policy rules and `AEGIS_WIDE_TPROXY` firewall artifacts left on the host
- the confirmed distinct-host rerun is now no longer just "one more Linux host", but a concrete fingerprinted shape: `Ubuntu 24.04.3 LTS`, `kernel 6.8.0-107-generic`, `iproute2-6.1.0`; these fields lie directly in `host.metadata.json` and the summary artifacts
- a successful privileged rerun must now leave the bundle in an inspectable operator shape, not as root-only residue: the validation script normalizes the permissions on the artifacts and, if the run went through `sudo`, where possible returns the bundle to the ownership of the invoking user together with a ready rerun helper
- the next rerun on a second host first showed one more important boundary of broader coverage: even with the same userspace fingerprint (`Ubuntu 24.04.3 LTS`, `6.8.0-107-generic`, `iproute2-6.1.0`), the helper-level capability evidence may diverge because of host tooling defaults. On the host `${AEGIS_STAND_HOME}/work/aegis-second-validation-7a29dac/.artifacts-second-validation-rerun2` both IPv6 probes falsely went to `unavailable` not because of a kernel/module gap, but because `probe_ipv6_loopback()` depended on an installed `rg`
- after the loopback probe was switched to a dependency-free shell check, the second host was rerun in `${AEGIS_STAND_HOME}/work/aegis-second-validation-7a29dac/.artifacts-second-validation-rerun3` and gave a full `8/8 passed`; `host.metadata.json` kept the same fingerprint, but the capability profile now honestly shows `available` for all four probes
- the broader-host story at the moment therefore honestly rests on two distinct Ubuntu 24.04 host reruns, but goes no further: the next meaningful validation step must be non-Ubuntu / non-6.8-family, not another rerun of the same family
- the same principle has now been extended to the hosted smoke surface: the guarded GitHub CI is no longer required to install `ripgrep` just for the startup-log wait path, because the smoke scripts can already fall back to `python3`; this reduces the divergence between the "clean host" and the hosted runner dependency contours
- so that the next broader-host pass does not return to ad hoc host prep, the richer-host lane now also fail-fast checks the `python3`/`ip`/`openssl`/`cargo`/`sudo` prerequisites and explicitly sends to `scripts/bootstrap-wide-linux-validation-host.sh`, instead of a late failure in the middle of `cargo build` or the first smoke case
- the bootstrap flow is also pinned separately: `scripts/test-bootstrap-wide-linux-validation-host-contract.sh` network-free checks both the happy-path `--check` and the remediation/install surface, and now also explicitly compares the full set of helper `error_code` values with the set of direct assertions and checks `payload.helper_exit_code` against the actual shell exit status, so that the next-host prep does not drift from the actual richer-host needs and does not get a silent new fail path or a broken exit contract without an update of the contract
- this full pass is still evidence of one richer Linux host shape; the broader host coverage must either be confirmed separately on one more distinct Linux shape, or honestly left as an open tail without strengthening the product claim
- if the UDP smoke fails by timeout, but the runtime summary has already reached `ingress_udp_datagram_completed`, this must be read as a return-delivery problem between the host local send and the namespace peer; the smoke helper now prints this hint separately, so as not to mix it with the absence of the ingress/runtime path itself

## 8. Machine-Readable Remediation Surface

Operator automation must rely not on prose but on the following surfaces:

Client-side:
- `selection.selection_error_code`
- `selection.wide_platform_family_supported`
- `selection.wide_supported`
- `selection.wide_runtime_readiness`
- `selection.wide_rollout_profile`
- `selection.wide_prerouting_interface`
- `selection.wide_prerouting_interface_candidate`
- `selection.wide_dns_port`
- `selection.wide_udp_preview_ports`
- `selection.wide_udp_capture_contract_requested`
- `selection.wide_udp_capture_policy`
- `hints[].code = "linux_redirect_dns_preview_nat_limited"` with `capture_dns + linux_redirect`
- `hints[].code = "udp_preview_allowlist_only"` with `capture_dns`, when automation must remember that the current UDP preview accepts only `dns_port` + `udp_preview_ports`, not arbitrary UDP
- `hints[].code = "generic_udp_capture_contract_requested"` with `ingress.wide.udp_capture_contract = "generic_capture_unstable"`, when the operator/automation must remember that the broader UDP path is already enabled, but is still Linux-only/unstable and without a production-ready rollout contract
- `hints[].code = "prerouting_interface_candidate_detected"` when the Linux default route gives an assisted-detect candidate for an explicit PREROUTING scope
- `runtime_checks[].code`
- `runtime_checks[target="wide.dns_preview"]`
- `selection.backend_notes[].code`

Runtime-side:
- `--runtime-events-jsonl`
- `direct_relay_preferred_from_probe_history.fields.observation_capture_confidence`
- `direct_active_probe_branch_selected.fields.observation_capture_confidence`
- `direct_active_stall_probe_retry_selected.fields.observation_capture_confidence`
- `direct_active_stall_probe_retry_skipped.fields.observation_capture_confidence`
- `direct_active_stall_probe_retry_budget_exhausted.fields.observation_capture_confidence`
- `direct_relay_failover_triggered.fields.observation_capture_confidence`
- `direct_session_succeeded.fields.observation_capture_confidence`
- `direct_active_stall_probe_finished.fields.observation_capture_confidence`
- `ingress_startup_selection_failed`
- `ingress_startup_fallback_selected`
- if `requested_primary = "socks5"`, the runtime stream must not publish `ingress_preflight_hint`, and `ingress_startup_plan_evaluated` must not carry top-level wide rollout metadata (`wide_enabled`, `wide_supported`, `wide_platform_family_supported`, `wide_runtime_readiness`, `wide_platform`, `wide_rollout_profile`, `wide_prerouting_interface`, `wide_listen`): a pure `socks5` path must not look like a hidden wide rollout even at the level of the JSONL startup story
- for the same reason the pure `socks5` per-session runtime events (`ingress_accept_failed`, `ingress_session_broker_failed`, `ingress_tcp_connect_rejected`, `ingress_udp_associate_rejected`) must not carry hidden-wide background metadata (`wide_supported`, `wide_platform_family_supported`, `wide_runtime_readiness`, `rollout_profile`, `rollout_profile_code`): these fields stay `null` as long as a wide rollout is not requested at all
- `ingress_backend_started.fields.wide_dns_port`
- `ingress_backend_started.fields.wide_udp_capture_contract`
- `ingress_backend_started.fields.wide_udp_capture_policy`
- `ingress_backend_started.fields.wide_udp_capture_runtime_scope`
- `ingress_backend_started.fields.wide_udp_preview_policy`
- `ingress_backend_started.fields.wide_udp_preview_ports`
- for `ingress_backend_started` and live UDP events these fields are considered active only: if the runtime backend is not `wide_primary`, `wide_udp_capture_*` / `wide_udp_preview_*` / `wide_dns_port` must be `null`, and `wide_udp_preview_ports` an empty list, even when the requested wide config stays filled in
- `ingress_wide_bind_fallback`
- `ingress_backend_started`
- `ingress_backend_started.fields.wide_dns_capture_preview_status`
- `ingress_session_broker_failed.fields.startup_path_code`
- `ingress_session_broker_failed.fields.startup_fallback_reason_code`
- `ingress_session_broker_failed.fields.startup_fallback_reason`
- `ingress_session_broker_failed.fields.startup_bind_error_code`
- hosted CI now holds this late-fallback contract not only on startup events: for `wide_disabled -> socks5_fallback` and the Linux-only `wide_bind_failed_fallback_started -> socks5_fallback` the workflow separately checks that `ingress_session_broker_failed` and `ingress_tcp_connect_rejected` keep a useful wide-requested context (`requested_primary`, `wide_supported`, `wide_platform_family_supported`, `wide_runtime_readiness`, `rollout_profile`, `startup_path_code`, `startup_fallback_reason_code` / `startup_bind_error_code`), and do not degrade into a hidden-socks-only story
- `ingress_udp_datagram_observed.fields.wide_udp_capture_contract`
- `ingress_udp_datagram_observed.fields.wide_udp_capture_policy`
- `ingress_udp_datagram_observed.fields.wide_udp_capture_runtime_scope`
- `ingress_udp_datagram_observed.fields.wide_udp_capture_match_kind`
- `ingress_udp_datagram_observed.fields.wide_udp_capture_accept_reason_code`
- `ingress_udp_datagram_observed.fields.wide_udp_preview_policy`
- `ingress_udp_datagram_observed.fields.wide_udp_preview_match_kind`
- `ingress_udp_datagram_observed.fields.wide_udp_preview_accept_reason_code`
- `ingress_udp_datagram_observed.fields.wide_udp_preview_ports`
- `ingress_udp_datagram_dropped.fields.wide_udp_capture_contract`
- `ingress_udp_datagram_dropped.fields.wide_udp_capture_policy`
- `ingress_udp_datagram_dropped.fields.wide_udp_capture_runtime_scope`
- `ingress_udp_datagram_dropped.fields.wide_udp_capture_drop_stage`
- `ingress_udp_datagram_dropped.fields.wide_udp_capture_drop_reason_code`
- `ingress_udp_datagram_dropped.fields.wide_udp_preview_policy`
- `ingress_udp_datagram_dropped.fields.expected_udp_preview_ports`
- `ingress_udp_datagram_response_stage`
- `ingress_udp_datagram_completed.fields.wide_udp_capture_contract`
- `ingress_udp_datagram_completed.fields.wide_udp_capture_policy`
- `ingress_udp_datagram_completed.fields.wide_udp_capture_runtime_scope`
- `ingress_udp_datagram_completed.fields.wide_udp_capture_match_kind`
- `ingress_udp_datagram_completed.fields.wide_udp_capture_accept_reason_code`
- `ingress_udp_datagram_completed.fields.wide_udp_preview_policy`
- `ingress_udp_datagram_completed.fields.wide_udp_preview_match_kind`
- `ingress_udp_datagram_completed.fields.wide_udp_preview_accept_reason_code`
- `ingress_udp_datagram_completed.fields.wide_udp_preview_ports`
- `relay_udp_datagram_stage`
- `--ingress-startup-probe --json` -> `startup.wide_dns_capture_preview_status`

Shell-side:
- preflight exits `20`..`25`
- runtime exits `30`..`32`
- helper logs must print the readiness summary (`family_supported=... readiness=...`) before the mapping to stable exit codes

## 9. Current Linux-First Release Gate

Repo-side must-pass:
- the `aegis-client/src/main.rs` runtime tests must now hold not only one `wide_primary` happy path, but also a small product contour: stable-preview success, generic-capture success, local-response degradation, a runtime-unready relay transport rejection, a terminal generic-UDP relay transport failure, and recovered-after-initial-transport-failure semantics on both the relay TCP contour and the generic UDP path
- `scripts/test-wide-linux-tproxy-smoke-contract.sh` must separately confirm `runtime_health_status = healthy` for a completed generic path, `degraded_capture_drop` for a preview drop and `transport_unhealthy` for the terminal transport failure mirror

Operator-side must-pass:
- the Ubuntu package/service shortest path now starts with `validate-debian-package-host.sh --run` as the release gate for install/remove/reinstall/reapply/service/logs/events
- the helper-side shortest path for the client runtime remains `apply -> doctor -> probe -> launch/events` or a supervised `run`
- for a wire-level proof on top of the runtime JSONL there is now a separate honest path: an external `tcpdump`/`pcapng` capture -> `scripts/build-mimicry-wire-witness-summary.sh` -> `scripts/validate-mimicry-wire-host.sh --witness-summary`; this layer does not replace the package/runtime gate, but only strengthens the privileged mimicry evidence
- the smoke artifact must be sufficient for a quick classification: `healthy`, `degraded_response_pending`, `degraded_capture_drop`, `transport_unhealthy`
- the helper `events`/`run` must now also confirm a short status layer: `startup_health=healthy`, `runtime_status=healthy`, `product_verdict=green`, `failover_count=0`, `terminal_failure_count=0`; an isolated `relay_transport_failed` without a terminal session outcome is already considered degraded-runtime evidence here, not a hidden terminal failure
- the recovered transport-warning path must now be read the same way on all layers: the repo-side generic UDP runtime proof, the smoke artifact and the helper status must not turn a completed outcome into a terminal failure only because of an early `relay_transport_failed`
- a release/readiness claim must not rely only on a helper green state without repo-side runtime proofs and a smoke health artifact

A short operator path for the really supported scope:
- first `validate-debian-package-host.sh --check`, then the repo-side runtime/self-test proofs, then `validate-debian-package-host.sh --run` as the Ubuntu package/service gate
- the `validate-debian-package-host.sh --run` itself now already includes the canonical install-to-healthy release summary on top of the host gate/handoff
- after the package/service gate comes the installed-product flow: `bootstrap-install.sh server|client`, `systemctl enable --now`, `systemctl status`, `journalctl`, `runtime-events`
- for a new two-VPS reinstall the exact private server distribution and the exact public client-only package are selected separately. The server facade requires an independent bootstrap SHA-256 and a private exact `--release-base`; the public repository does not contain the server manifest/archive. After the server install, pass the bundle/access record with verified UID custody and run the root client bootstrap with an explicit approved profile; the commands and boundaries are given in [INSTALL](../../../INSTALL.md), [fronted delivery](../../cloudflare-fronted-operator-guide.md#legacy-fronted-bundle-delivery) and private inputs.
- `scripts/redeploy-two-vps-release.sh` remains a historical purge/redeploy contour with the default `releases/latest` and the earlier shared public release path. It is not the current way to install a private server and must not be run for a new candidate without a separate check of its delivery, pins, teardown and rollback. The related `scripts/run-linux-wide-mimicry-live-audit.sh` keeps the collection of `systemctl`/`journalctl`, the wire witness and `stealth-live-acceptance/`, but its call of the old redeploy helper also does not certify the current exact/private install or a new product gate.
- the `scripts/purge-installed-aegis.sh` itself works as a dry run by default and only with `--force` removes binaries, systemd units/env, `/etc/aegis`, `/var/lib/aegis-*`, `/var/log/aegis-client` and the best-effort wide helper networking residue; this keeps the reinstall flow explicit and repeatable, not an ad-hoc manual cleanup
- for daily operator remediation `setup-wide-linux-tproxy.sh doctor|probe|events` is still useful, but the release-facing truth must now be read from the validation-generated artifacts, not from a separate wrapper summary
- `bootstrap --json` is now considered the machine-readable handoff layer for this path: it is what publishes `supported_product_contour`, `supported_operator_scope`, `host_family_id`, `host_family_validation_tier`, and the `bootstrap_*` / `validation` / `upgrade_reapply` commands
- `bundle.manifest.json` is now considered the machine-readable operator index: `supported_operator_flow` describes `bootstrap -> repo proofs -> richer-host validation -> doctor -> probe -> launch -> events`, and `release_gate.product_required_cases` separates the product-green baseline from `guarded_evidence_only` and `rich_host_candidate`
- treat `bundle.manifest.json`, `matrix.results.json`, `matrix-summary.md` and the helper/smoke status surface as the source of truth on host coverage, not a single console line
- degraded/failed matrix cases remain useful diagnostics evidence and must not be disguised as a universal Linux success claim; separately, even passed `generic_capture_unstable` shapes do not extend the supported product claim without the `product_required` subset and a healthy helper/runtime status
- the upgrade/reapply path must stay the same, not ad-hoc: a repeated installer/bundle run, then `validate-debian-package-host.sh --run` on a canary Ubuntu host, then `systemctl daemon-reload -> status -> journalctl -> runtime-events`
- the next honest non-Ubuntu expansion contour is now fixed directly in the bundle as the `documented_host_family_matrix`: the nearest target = `debian-apt`, while `rhel-dnf` / `suse-zypper` remain planned families until live richer-host evidence
- the machine-readable matrix now additionally fixes `canonical_release_family = debian-apt`, `release_claim_boundary = ubuntu_first_only` and `next_expansion_candidate`, so that next-family work is not read as an already closed ship-ready claim
- the current deploy story remains Linux-first and server-centric: `compose.yaml` covers `aegis-server`, and the supported client path = the installed Ubuntu binary/runtime-events flow (`aegis-client --ingress-preflight` / `--ingress-startup-probe` / `aegis-client.service` + `runtime-events.jsonl`)
- the canonical Ubuntu wire-proof run must now be read like this: `runtime-events.jsonl` fixes the active wire plan, the external host/bridge capture is saved to `pcapng`, then `scripts/build-mimicry-wire-witness-summary.sh --pcap capture.pcapng --runtime-events runtime-events.jsonl --output wire-witness-summary.json`, and only after that `scripts/validate-mimicry-wire-host.sh --run --runtime-events runtime-events.jsonl --artifact-dir <dir> --witness-summary wire-witness-summary.json`; if the witness is mismatched/uncorrelated, the verdict must stay degraded
- the controlled pilot evidence is now also recommended to be gathered into one bundle through the validation-generated manifest: `scripts/build-ubuntu-controlled-pilot-bundle.sh <output-dir> --pilot-inputs <ubuntu-controlled-pilot-inputs.json> [--blocked-shape ...] [--wire-witness-summary ...] [--wire-acceptance-summary ...]`
- the restart/reapply/rollback operator canary is now also materialized separately and without manual reading of the phase table: `scripts/build-ubuntu-operator-reapply-canary.sh <output-dir> --pilot-inputs <ubuntu-controlled-pilot-inputs.json>`; the helper reads the validation-generated `phase_results` and separately classifies `service_restart`, `reboot_contract`, `remove/reinstall` and `upgrade_reapply`
- the Ubuntu-only remote pilot bundle is now also materialized by one entrypoint: `scripts/build-ubuntu-field-pilot-remote-bundle.sh <output-dir> --pilot-inputs <ubuntu-controlled-pilot-inputs.json> [--relay-host ...] [--client-host ...] [--blocked-shape ...]`; the helper collects the `operator canary`, the `pilot review` and the `release wave` into one handoff on top of the same inputs
- the release bundle/package-root/server package must now carry this evidence layer inside the artifacts: `validate-debian-package-host.sh`, the pilot/review/wave helpers and the post-release stealth/mimicry handoff scripts are no longer considered repo-only tooling
- the pilot bundle/review/wave artifacts must now be read in three layers: `service_health_verdict` separately answers for install/service/runtime health, `baseline_bypass_ready` shows that the Ubuntu bypass contour is alive at the basic runtime level, and `hostile_path_verdict` / `fully_proven` separately answer for the hostile-path proof with an independent witness; `ship_ready` can no longer be interpreted as a simple synonym of service health or of a full hostile-path proof
- the controlled pilot review bundle now additionally carries `operator_reapply_canary_json`, so that the must-pass/advisory rollout contract does not exist separately from the restart/reapply/rollback canary evidence
- the canonical pilot playbook can now also be materialized separately: `scripts/build-ubuntu-controlled-pilot-playbook.sh <output-dir> [--relay-host ...] [--client-host ...] [--blocked-shape ...]`
- the shortest one-shot Ubuntu pilot/review path now also exists on top of the same inputs: `scripts/build-ubuntu-controlled-pilot-review-bundle.sh <output-dir> --pilot-inputs <ubuntu-controlled-pilot-inputs.json> [--matrix-manifest ...] [--wire-witness-summary ...] [--wire-acceptance-summary ...]`
- the top-level Ubuntu release wave now also has a short orchestration entrypoint: `scripts/build-ubuntu-release-wave-bundle.sh <output-dir> --pilot-inputs <ubuntu-controlled-pilot-inputs.json> [--matrix-manifest ...] [--wire-witness-summary ...] [--wire-acceptance-summary ...]`; the helper materializes `pilot-review-bundle/`, `ubuntu-release-wave-status.json` and the final wave manifest
- a separate reusable Ubuntu release-wave status helper also exists: `scripts/ubuntu-release-wave-status.sh --pilot-inputs <ubuntu-controlled-pilot-inputs.json> --pilot-review-manifest <pilot-review.manifest.json> --output <status.json>`; it now holds `baseline_ship_ready` separately from `fully_proven_hostile_path`, so that the baseline bypass and the hostile-path proof are not mixed into one verdict
- the release review on top of live Ubuntu evidence must now be assembled separately and explicitly: `scripts/build-ubuntu-release-review.sh <output-dir> --release-summary <ubuntu-product-release-summary.json> --pilot-bundle <pilot-summary.json> [--matrix-manifest ...] [--wire-acceptance-summary ...]`; if blocked-shape evidence, a correlated witness and a green wire proof are present together, the review raises the product contour to `wire_level_supported_hostile_path`, otherwise it honestly leaves only the baseline transport/runtime tier
- a separate post-release technical track is now also materialized as a summary helper: `scripts/build-post-release-stealth-wave-summary.sh <output-dir> [--ubuntu-release-wave-status ...] [--wire-acceptance-summary ...]`; the helper now holds the first milestone `witness_maturity_and_correlation_discipline` as a separate state/next action, and the stealth wave must start only after a `fully_proven` Ubuntu bypass and `wire_level_supported_hostile_path`
- the next Ubuntu-only implementation handoff after this summary is now also materialized separately: `scripts/build-ubuntu-mimicry-next-contour.sh <output-dir> --stealth-summary <stealth-wave-summary.json>`; the helper extracts the `linux_wire_mimicry_execution_contour`, the runtime slice ladder and the main code paths instead of a prose-only backlog
- after the Ubuntu-first release contour is stabilized, all deeper stealth/mimicry claims must be opened by a separate wave and not retroactively change the release bar for the package/service/operator gate

## 10. Current Boundaries

This runbook does **not** promise:
- a full persistent firewall orchestration layer
- automatic rollback of applied rules on a host crash beyond the helper teardown semantics
- non-Linux parity for WinDivert/macOS PF
- a confirmed production e2e for `TPROXY` without a privileged Linux run; the current known-good status is limited to a local privileged Linux smoke
- a production-ready DNS interception path for `ingress.wide.capture_dns`; for now there is only a narrow Linux/IPv4 UDP preview with a configurable `dns_port` and optional `udp_preview_ports`, while the generic UDP/IPv6 capture and the operator rollout contract are not yet finished

But it already fixes the current supported operating envelope strictly enough to:
- not mix the rollout intent with incompatible backend semantics
- not widen the PREROUTING scope silently
- not lose sync between the config and the helper interface scope

Separately important:
- `darwin`/macOS must now be read as an **honest degraded baseline**, not as a hidden `Linux-lite`: the supported story there = compile/test/dev UX, preflight/startup/runtime reporting and machine-readable `unsupported_adapter` / `socks5_fallback`
- if the project later opens a separate `macOS PF` track, it must be a new platform epic with its own scope, not an implicit extension of this Linux runbook
- observation/probe/fingerprint, the broader health layer and the experimental branches (`URLTest`-like health, `TURN/WebRTC`, `Geneva-style`, deeper wire-level mimicry) remain the next phases and must not be disguised as an already closed Linux-first release gate

## 11. Deployment Matrix

The next practical rollout step is no longer in a single-host smoke, but in a reproducible matrix for different environments.

### Separate relay-server

Shape:
- `aegis-server` runs on a separate Linux server
- `aegis-client` runs on another Linux host/VM
- the client config uses `mode = "relay"` and points `relay.server` at the separate host

Success criteria:
- the relay-server listens on the TCP/UDP transport port
- the client preflight/startup does not degrade for capability/listener reasons
- the helper scope and `prerouting_interface` are consistent on the client host

Current status:
- the binary/Docker deploy path for the relay-server is already confirmed
- the multi-host operator flow can now be bootstrapped through `scripts/run-pair.sh` if `AEGIS_RELAY_SERVER`, `AEGIS_RELAY_SERVER_NAME`, `AEGIS_RELAY_CA_CERT`, `AEGIS_RELAY_AUTH_TOKEN` are set explicitly; the generated client config is then no longer tied to the local `127.0.0.1:8443`
- a live remote proof has already been done in a more honest shape `1 relay + 2 clients`: one `aegis-server` on `192.0.2.11` served two different Linux clients (`192.0.2.12`, `192.0.2.13`), and both received `HTTP/1.0 200 OK` through one relay host

### Separate client host

Shape:
- the relay may be local or remote
- all wide helpers (`redirect` / `tproxy`) and policy routing are applied only on the client Linux host

Success criteria:
- `ingress.wide.prerouting_interface == AEGIS_WIDE_INTERFACE`
- `default_mark != 0` for `linux_tproxy`
- the client can successfully set `IP_TRANSPARENT`

Current status:
- this is the main supported target for the Linux-wide rollout
- the current operator ergonomics are already better, but still rely on lab-oriented helpers, not on a persistent firewall manager
- practical happy path: the relay target is set in the generated client config, and `setup-wide-linux-tproxy.sh` / policy routing are applied only on the client host
- the direct safety net on a separate client host has already been confirmed remotely: for both clients (`192.0.2.12`, `192.0.2.13`) a controlled stall target first accepted the direct attempt from the client itself, then a relay-backed retry from `192.0.2.11`, and the client-side JSONL recorded `direct_relay_failover_triggered` without `ingress_session_failed` and without `relay_transport_failed`
- the next open layer for this same deployment shape is now narrow: a multi-host `wide/linux_tproxy` proof on a separate client host, not the basic relay connectivity or the direct-to-relay viability
- this next layer is already closed as a live multi-host proof: on `192.0.2.12` and `192.0.2.13` `linux_tproxy` came up as `wide_primary_started`, the isolated `netns` traffic really went through the interception path, and the remote target on the relay host saw the source `192.0.2.11`, that is, the relay pickup happened on top of the separate-client `wide`
- the terminal success is also confirmed: with a normal full-read HTTP client (`curl --http1.0` from a `netns`) on both clients there is neither `relay_transport_failed` nor `ingress_session_failed` after the reply; the earlier `Connection reset by peer` turned out to be a property of a crude test harness, not of the multi-host `wide/linux_tproxy` path itself
- a separate privileged DNS contour on an Ubuntu separate client host is also now confirmed live: DNS datagrams are really observed as `ingress_udp_datagram_observed`, go to the relay as `relay_udp_datagram_stage` and come back as `ingress_udp_datagram_completed`, that is, the DNS relay proof no longer remains only a smoke/CI blank
- the practical boundary after this is clarified: the safe `linux_redirect` baseline remains an honest TCP/HTTPS baseline, while the full Ubuntu DNS contour is considered proven only on the privileged `linux_tproxy` path

### Linux VM

Shape:
- the same Linux client host path, but inside a hypervisor/bridge/NAT environment

Success criteria:
- precisely the ingress-facing VM interface is chosen, not a bridge-only/management iface
- `wide.listen` does not conflict with an already occupied port
- the helper scope and the config scope match

Current status:
- a VM is considered supported only as a Linux host variant
- interface selection is especially sensitive here, so a silent auto-detect is considered unsafe

### Privileged container

Shape:
- a privileged Linux container is used as a reproducible validation environment for `linux_tproxy`
- the helper/smoke use root, `iptables`, `ip netns`, policy routing and the capability surface inside the container

Success criteria:
- the container has `--privileged` or an equivalent capability set
- `xt_TPROXY`, `iptables`, `iproute2` are present
- the guarded DNS smoke passes end-to-end

Current status:
- this is the current known-good validation shape for the `linux_tproxy` smoke and CI-like checks
- this does not replace the production operator story for a separate host/server deployment

## 11. Interface Selection Strategy

For `PREROUTING` / `TPROXY` there are currently three possible strategies:

### Explicit interface only

Pros:
- minimal risk
- no hidden magic
- works best on a multi-homed host, a VM bridge, a VPN and namespace-heavy setups

Cons:
- more manual input

### Silent auto-detect

Pros:
- the minimal number of steps

Cons:
- too easy to choose the wrong iface
- the helper and the config may diverge unnoticed
- an all-interface fallback remains a dangerous default shape

### Assisted-detect + strict apply gate

This is the current recommended compromise.

Practical contract:
- preflight / launcher / helper may show a candidate interface by the Linux default route
- the final `ingress.wide.prerouting_interface` and `AEGIS_WIDE_INTERFACE` are still set explicitly
- a candidate interface is a hint, not an implicit rollout decision
- `scripts/setup-wide-linux-tproxy.sh apply` without an explicit interface now ends with an error; the all-interface path is available only through an explicit `AEGIS_WIDE_ALLOW_ALL_INTERFACES=1`

Why exactly this path was chosen:
- it improves the UX for a separate host / VM / container
- but does not break the main safety contract: the PREROUTING scope stays operator-owned and machine-readable
