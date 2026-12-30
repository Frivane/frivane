# Install, update and remove the Linux client

[Upgrading the desktop from 0.3.54](#update-and-version-rollback)

> Detailed Linux reference. For the short path start with the
> [client guide](../client-guide.en.md) ([RU](../client-guide.ru.md)) and
> [server guide](../server-guide.en.md) ([RU](../server-guide.ru.md)).

There is no central AEGIS service: the server/authority is on **your VPS**.
Project relays are only a temporary beta test stand. First complete
[own VPS → invitation/bundle → client](../self-hosted.md); “operator” below
means your server administrator, not a required project service.

## Before you begin

Use an exact, approved client release and an independently trusted digest or
signing pin for its bootstrap. The operator supplies a private access bundle or
a root-owned `0600` file containing its one-use URL. The URL, device identity,
certificate and local proxy credential are different secrets. Keep them out of
shell history, tickets and shared logs. A checksum fetched from the same
untrusted server as the installer is not an independent trust pin.

The host needs the privileges and packages selected by its profile. The AUTO
planner checks systemd, TUN, IPv6 and capture prerequisites before changing an
existing installation. On cloud images, the early-boot check (cloud-init, the
running kernel and the default initrd) also runs for explicit full-wide
(`full-wide-tun`, including its online preflight and a relay Geneva preflight
that itself requires full-wide) and for automatic installation when the planner
selects `full-wide-tun` or `wide-redirect-safe`, including a rotation resume of
those two modes and the automatic next-boot assessment. Automatic `socks-only`
skips it. An explicit `wide-redirect-safe` profile that is not the automatic
planner does not run it. See [recovery](recovery.md).

## Ubuntu and other Linux guests in a virtual machine

The installer (including `--assess-only`) and client automatically inspect
local systemd/DMI, default-route adapters, drivers, MTU and guest tools. Run
`aegis-client vm-assess` for JSON facts and an English/Russian explanation.
VirtualBox, VMware, QEMU/KVM, Hyper-V, Parallels and UTM guests are recognized;
missing facts remain unknown. **Full-wide protects traffic inside the VM only.
To protect your main PC, install the client on the host operating system.**

Guest tunnels automatically use MTU 1280 in both the kernel and userspace stack,
including the privilege-separated capture owner. The guest tries admitted H2
and WS carriers before outer UDP, before applying the attempt budget. No new
carrier or trust permission is added. Real QUIC handshakes provide peer-specific
UDP observations; legacy MASQUE timeouts cool down that peer for 30 seconds.
Signed enrolled carriers retain their existing failover rules. PMTU is read
from the kernel route without sending test traffic. TCP carriers segment the
outer stream independently of the inner IPv6 MTU.

DHCP stays restricted to the admitted network manager, uplink and lease-server
pin. Queries to hypervisor resolvers such as `10.0.2.3` use the existing DNS
capture and configured remote upstream; they get no native DNS exception.
Captured TCP DNS to private guest resolvers also targets that upstream, so
large replies can fall back to TCP without asking the remote relay to reach
the hypervisor-local resolver. The IPv6 TUN applies the same rule to TCP/UDP.
After a guest uplink/address/MTU change or detected resume, the client revokes
forwarding, closes capture and returns failure. The installed service restarts
through normal admission and rebuilds sockets, routes and MTU while the separate
kill-switch remains armed. Existing connections may need application retry.

Application UDP needs an admitted TCP datagram carrier to work when outer UDP
is unavailable. A UDP-only signed profile cannot safely acquire a new TCP
carrier locally. Private addresses and e1000/virtio/vmxnet3 drivers alone do
not prove NAT or blocked UDP. Host-only networking needs an external uplink to
reach any relay. Guest additions and shared folders are reported as facts;
file/clipboard sharing with the host is outside guest IP capture. Boot, trust,
enrollment and firewall admission still apply.

## Cloud images with cloud-init (full-wide only)

An active cloud-init can bring networking up and run provider-supplied root
code early in every boot, before AEGIS can guard traffic. The modes named
above refuse that host. With cloud-init present and no disable marker, the
refusal code is `cloud_init_early_network_unverified` and the check exits 78.
The detail `cloud-init present without disable marker: datasource unknown`
means the components are present but no trusted datasource token was found;
it does not prove that cloud-init ran. A generator-disabled cloud-init without
the reviewed marker is still refused. Do not treat `unknown` as an exemption.
If the trusted cloud-init inspector is missing, a present cloud-init still
exits 78 with that same code. Either use a reviewed local-root image without
cloud-init, or disable cloud-init with the procedure below. Completing the
procedure does not by itself admit the mode.

The reviewed disabled profiles are exact byte pins, not version strings.
Ubuntu 22.04 cloud-init 26.1-0ubuntu1~22.04.1 is pinned as 9 files. Ubuntu
24.04 cloud-init 26.1 is pinned as the same 9 unit names, with that edition's
own bytes; the check admits the one edition whose every file matches and
refuses a mix. Ubuntu 26.04 cloud-init 26.2-0ubuntu1~26.04.1 is pinned as 10
files, including `cloud-init-main.service`. The Ubuntu 26.04.1 cloud image
`release-20261016` ships `cloud-init-base 26.1-0ubuntu3~26.04.1` with the same
ten files byte for byte (checked 14 Nov 2026, CHG-2026-11-14-10); the bytes,
not the version string, decide. On 26.04 `cloud-init` is only a metapackage
and the code is in `cloud-init-base`: to remove cloud-init instead of using
the marker, purge both (`sudo apt purge cloud-init cloud-init-base`). Debian
12's cloud-init 22.4.2-1+deb12u4 has no pin. Its units do not contain
`ConditionPathExists=!/etc/cloud/cloud-init.disabled`, so the marker cannot
prove them inert. Any other layout is refused as an unreviewed cloud-init
unit layout: with the marker the code is `cloud_init_disabled_profile_unproved`,
and without it `cloud_init_early_network_unverified`. Both exit 78. On Debian
12, purge cloud-init before a mode that runs this check
(`sudo apt purge cloud-init`) and use an image that does not start it.

After the procedure, by the code, a mode that runs this check is admitted
only where both a pinned cloud-init layout and an owned initrd boot profile
exist: Ubuntu 24.04 (initramfs-tools 0.142ubuntu25.8, arm64 or amd64) and
Ubuntu 26.04 (dracut 110-11ubuntu0.1). Ubuntu 22.04 has a pinned cloud-init
layout but no initrd boot profile, so it stays refused with
`cloud_init_switch_root_unverified`. Debian 12, Debian 13 and AlmaLinux 9.8
have no pinned layout: use an image without cloud-init. On Debian 13 remove it
together with what `apt purge` leaves behind, then reboot:
`sudo apt purge cloud-init && sudo rm -rf /etc/cloud /var/lib/cloud /var/log/cloud-init.log /var/log/cloud-init-output.log && sudo reboot`
(the check refuses with `cloud_init_present` while either directory exists, and
0.3.55 refuses with `cloud_path_present` while either log file exists). On AlmaLinux 9.8
remove it (`sudo dnf remove cloud-init`; the network profile it wrote stays),
and stop the stock portmapper listener that the host assessment refuses
(`sudo systemctl disable --now rpcbind.socket rpcbind.service`), then reboot
before installing full-wide. To remove an installed RPM client run
`sudo bash <release>/scripts/aegis-ubuntu-uninstall.sh purge`; a bare
`dnf remove` refuses while the device guard is armed.

A marker that matches one pin is not enough. If there is no owner manifest, or
its phase is `removed` or `rolled_back`, the same check exits 78 with
`cloud_init_switch_root_unverified`. An owner in another phase is accepted
only when `verify_profile` succeeds. A failed verify exits 78 and changes
nothing: `owned_boot_package_unreviewed` when the installed boot packages are
not the reviewed set, `owned_boot_profile_unproved` when the owned image does
not prove the reviewed profile (including a missing file or a permission
failure), or `owned_boot_read_failed` when the image or profile cannot be
read because of an input/output error. A read failure is not a profile
mismatch. Do not edit the image or packages to pass the check. See
[recovery](recovery.md). Finish the boot-policy steps later on this page.

What you lose: provider metadata no longer updates SSH keys, users, hostname
or network; there is no disk growth on resize, no user-data or per-boot
scripts and no network hotplug; the provider's password or key reset stops
working, and provider boot scripts (for example Lima's) stop. Keep the
provider's own network configuration; AEGIS does not replace it.

Before you start you need independent console access to the host (a provider
or hypervisor console that does not depend on the host's network), because a
mistake can leave the host unreachable. Then run, in this order:

```sh
sudo timeout 900 cloud-init status --wait
```

The command must print `status: done` and exit **0 or 2**. Exit 2 means
cloud-init finished with recoverable diagnostics, which can be harmless
deprecation notices or real warnings, so read the detail and keep its output:

```sh
sudo cloud-init status --long --format json
```

It must exit with the same code as the wait; stop if the two codes differ.
Continue only if the JSON shows all of:

- `"status": "done"`, `"stage": null` and `"errors": []`;
- for each of `init-local`, `init`, `modules-config` and `modules-final`: a
  `finished` time, `"errors": []` and a `recoverable_errors` object with no
  key other than `DEPRECATED`;
- after exit 0: `"extended_status": "done"` and `"recoverable_errors": {}`;
- after exit 2: `"extended_status": "degraded done"` and `DEPRECATED` as the
  **only** key of the top-level `recoverable_errors`.

`DEPRECATED` entries say that the provider's cloud-config uses retired key
spellings that cloud-init still applied; Lima 2.2, for example, writes
`ssh-authorized-keys` and a string `uid`. A `WARNING`, `ERROR` or `CRITICAL`
entry means that something this boot asked for (a network rename, a disk
resize, a module) did not happen as configured. See the
[cloud-init status contract](https://docs.cloud-init.io/en/latest/reference/cli.html#status).
Stop if any condition above fails, if the status is `running`, `error` or
`disabled`, or if either command exits with anything except 0 or 2, including
a timeout.

For the reviewed Ubuntu 24.04 classic profiles, **arm64** and **amd64**
(x86_64), prepare their exact signed distro packages now, before creating the
marker. Both architectures use the same package versions. Retain these update
receipts and the ordinary image backup. Stop on any package-manager failure;
the boot-policy command checks this package base and never upgrades it itself.
The first command keeps Ubuntu's automatic package updates (the `apt-daily`
timers, which start unattended upgrades) off until the verified networkless
boot below: an update of any pinned boot package between this step and
`verify --boot` makes `apply` or `verify` refuse.

```sh
sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
sudo timeout 120 apt-get update
sudo timeout 180 apt-get install --no-install-recommends --yes coreutils=9.4-3ubuntu6.3 libssl3t64=3.0.13-0ubuntu3.16 openssl=3.0.13-0ubuntu3.16
sudo timeout 300 update-initramfs -u -k all
dpkg-query -W -f='${Package}:${Architecture}=${Version}\n' coreutils libssl3t64 openssl
```

The final query must report exactly those three package versions for the
host architecture (`:arm64` or `:amd64`). The ordinary vendor images must
regenerate successfully before the marker reboot.

On Ubuntu 26.04, disable the automatic update timers before those marker
commands. Do not skip ahead to the dracut section: the marker is created by
the commands below, and an unattended update of `dracut-core` or a pinned
cloud-init unit before `verify --boot` makes `apply` or `verify` refuse.
Leave both timers disabled through `verify --boot` and while full-wide is
installed.

```sh
# Ubuntu 26.04, before the cloud-init marker:
sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
```

Then run:

```sh
sudo test ! -e /etc/cloud/cloud-init.disabled
sudo test ! -L /etc/cloud/cloud-init.disabled
sudo install -o root -g root -m 0644 /dev/null /etc/cloud/cloud-init.disabled
sudo systemctl reboot
```

The two `test` commands must succeed: the marker must not exist yet and must not
be a link. `install` creates it as a regular root-owned file even where a link
was planted (`touch` would follow a link). Do not edit, mask or add drop-ins to
cloud-init units, do not use the `cloud-init=disabled` kernel option and do
not create the marker through cloud-config. Only one normal reboot makes the
marker effective: cloud-init must not have run in the boot that installs
AEGIS.

The Linux desktop (`frivane-desktop`) follows the same path on Ubuntu: when
cloud-init is still enabled, `join` stops before any change and prints the
marker commands above; after the reboot, `frivane-desktop --no-gui resume`
continues with `prepare-cloud`.

After the reboot, from the console or a new SSH session:

```sh
cloud-init status --long
sudo bash /trusted/aegis-release/install.sh initrd-policy prepare-cloud --opt-in
sudo bash /trusted/aegis-release/install.sh initrd-policy detect
```

`cloud-init status --long` must show `status: disabled` and
`boot_status_code: disabled-by-marker-file`. On the reviewed Ubuntu image,
`prepare-cloud` detaches only the stock dependency from `cloud-final.service`
to `snapd.seeded.service`: systemd can queue a dependency even when its parent's
marker condition skips its start. Ubuntu 22.04 records that same file as
`/lib/systemd/system/snapd.seeded.service` because `/lib` is `usr/lib`; the
command accepts that spelling only when both paths are the same inode. The command requires an inactive client and
guard, preserves a root-private restoration journal, reloads PID1 and checks the
entire disabled profile. A failure restores the original link. An unknown link,
override or unit is refused; do not remove it by hand. If the reviewed host has
no such dependency, the command checks the strict profile and returns
`not_needed` without writing a journal or changing the host. The detector must print
`"class": "local_provable"`; a typed refusal names what is missing (see
[recovery](recovery.md)). Continue with the networkless boot policy below
before installing full-wide.

## Networkless boot policy after cloud preparation

This proves the current root profile. Before installing
full-wide, explicitly build the recurring networkless boot barrier from the
same trusted administrative bundle:

On the reviewed Noble Cloud Image, first disable its external overlay configuration disk:

```sh
sudo bash /trusted/aegis-release/install.sh initrd-policy prepare-classic --opt-in
```

This accepts only the exact qualified Cloud Image override, retains its original
bytes and a private recovery journal, and replaces it with literal disabled
settings. Other local overlay settings refuse. Active AUTO or an unfinished
boot-policy inverse also refuses. Keep the backup. After a complete boot-policy
rollback or uninstall, the separate `initrd-policy restore-classic --opt-in`
command restores the original configuration; it verifies ordinary images and
refuses while any owned networkless image or hook remains.

```sh
# Reviewed Ubuntu 24.04 arm64 or amd64, initramfs-tools-core 0.142ubuntu25.8:
sudo bash /trusted/aegis-release/install.sh initrd-policy apply --backend classic --opt-in
# On the separately reviewed Ubuntu 26.04 dracut110 profile, use instead:
# sudo bash /trusted/aegis-release/install.sh initrd-policy apply --backend dracut --opt-in
sudo systemctl reboot
```

On Ubuntu 26.04 the stock cloud-image initrd is a generic dracut build: it
carries storage modules for every host (`btrfs`, `crypt`, `dm`, `lvm`,
`mdraid`, `multipath` and others) and starts systemd-networkd with DHCP, which
is why full-wide refuses `debian_dracut_boot_profile_unreviewed` without this
policy. dracut on the host builds hostonly images, so `apply` compares its
candidate with the current image and refuses with `dracut candidate loses
non-network modules; original retained` until the ordinary image is itself a
host build. Regenerate the ordinary images first (on 26.04 `update-initramfs`
is the dracut wrapper), keep its output, then apply:

```sh
# Ubuntu 26.04 only, before the dracut apply above:
sudo timeout 900 update-initramfs -u -k all
sudo bash /trusted/aegis-release/install.sh initrd-policy apply --backend dracut --opt-in
sudo systemctl reboot
```

A refused `apply` keeps the original image; `initrd-policy rollback` removes
the partly written policy (its private backup stays until purge).

`apply --backend dracut` reads four helpers from the trusted release bundle it
is launched from, checks each file, and copies them to
`/usr/lib/aegis/initrd-policy/` before it writes a drop-in, a hook or a backup.
The drop-in and the kernel hooks call that copy. They do not call
`/usr/local/lib/aegis/helpers/`, which exists only after the client package and
is deleted with it. Keep this boot policy before the client package. Installing
the package first would still leave the next rebuild depending on a path
`apt remove` deletes, and the package install is not the admission step. This
dracut procedure is Ubuntu 26.04 only. Debian 13 has no pinned layout and its
default initramfs tool is initramfs-tools; `apply --backend dracut` admits only
`dracut-core` `110-11ubuntu0.1`.

If a bundle helper is missing, is a symlink, or is writable by group or other,
`apply` exits 1 before it writes anything and prints
`initrd_policy_helper_unverified` with the file name. One case differs in this
version: when the missing file is `aegis_auto_foreign_policy.py`, `apply` also
exits 1 before it writes anything, but prints a Python traceback that ends in
`ModuleNotFoundError: No module named 'aegis_auto_foreign_policy'` instead of
that line. Run `apply` again from
the trusted release bundle. Do not install the client package to supply the
helper. If dracut itself fails, the message still starts with `dracut build
failed; retained candidate and original` and then gives a short tail of
dracut's own error. The original image and any candidate stay. Rollback removes
a partial policy, including the copied helpers and that candidate.

The qualified classic factory uses the GNU ELF payloads from signed Ubuntu
`coreutils 9.4-3ubuntu6.3`, `libssl3t64 3.0.13-0ubuntu3.16` and
`initramfs-tools-core 0.142ubuntu25.8`. Each architecture has its own
separately reviewed profile, pinned from that architecture's signed packages:
`initramfs-tools-0.142ubuntu25.8-arm64-local-v1` for the arm64 Cloud Image and
`initramfs-tools-0.142ubuntu25.8-amd64-local-v1` for the amd64 (x86_64) Cloud
Image release 20260926; `apply --backend classic` selects the profile of the
running kernel architecture and never falls back to the other. Each profile
also pins the other boot files of its image's packages (for example `udev`,
`libsystemd0`, `zlib1g`, `kmod` and, on amd64, the exact `libc.so.6`). After a
newer update of one of them, for example from unattended security updates,
`apply`, `verify` and the kernel hook refuse safely until a new profile is
reviewed; do not upgrade other packages between this step and the verified
reboot. Prepare those
reviewed distro packages before the marker procedure, so its normal reboot
uses the corresponding ordinary vendor image. The boot-policy command does not
upgrade packages. An older or changed payload refuses; do not add a digest from
a failed guest to make it pass. Keep the update receipts and the ordinary image
backup.

Choose exactly the backend for the reviewed host. Unknown framework revisions,
architectures, factory files or local boot configurations refuse. Keep console
access and all private backups. `apply` preserves the ordinary images and does
not authorize the current boot. After this second normal reboot, verify:

```sh
sudo bash /trusted/aegis-release/install.sh initrd-policy verify --boot
```

The verifier must prove the exact source-owned image, fresh build nonce and
changed boot. `cloud_init_switch_root_unverified` means that a disabled marker
alone cannot admit installation; finish this boot-policy procedure. Then install
as below. Keep the marker and owned boot policy while full-wide is installed.
The classic implementation is undergoing installed boot qualification; its
filesystem-component results do not approve a release or an unattended rollout.

Keep the `apt-daily` timers disabled while full-wide is installed on a
classic profile. An unattended update of a pinned boot package would make the
next boot policy check refuse, leaving the client stopped behind its block
until a profile for the new versions is reviewed. Apply distro security updates
deliberately, in a maintenance window with console access, after the AEGIS
release that admits the new package versions; re-enable the timers
(`sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer`) only
after uninstalling AEGIS and confirming restoration.

The same timers stay off on the Ubuntu 26.04 dracut profile. They were
disabled before the cloud-init marker, in the block marked
`Ubuntu 26.04, before the cloud-init marker`, and they stay disabled through
`verify --boot` and while full-wide is installed. An unattended update of
`dracut-core` or of a pinned cloud-init unit makes `apply` or `verify` refuse.
Re-enable the timers only after uninstalling AEGIS and confirming restoration,
with the same command as on a classic profile.

The networkless initrd checks the marker, complete pinned cloud-init profile and
dependency graph on the mounted root at every switch-root. A removed marker,
new dependency, mask, drop-in or changed vendor unit refuses the transition;
independent console access remains essential. The full client purge restores
the detached stock dependency after AUTO teardown. If preparation was performed
without installing the client, use the same trusted bundle's
`initrd-policy restore-cloud --opt-in`. Keep its private journal. To re-enable
cloud-init, uninstall AEGIS first, confirm restoration, then remove the marker
from the console and reboot.

## First installation

The operator may supply a verified bootstrap and exact release manifest. Use
the approved tag and private URL record from the release receipt:

```sh
sudo bash /trusted/bootstrap-install.sh client \
  --source https://github.com/Frivane/frivane/releases/download/EXACT_TAG/client-release.manifest.json \
  --bundle-url-file /root/aegis-access/client-access-url.txt \
  --profile auto
```

`EXACT_TAG` is a placeholder, not a channel selector. For a verified offline
administrative bundle already extracted to a private directory, first install
its exact matching client DEB. `EXACT_CLIENT_DEB.deb` below is the one file named
and hashed by that bundle's signed or independently verified manifest; use its
actual version and host architecture. This step installs inactive package files.
The subsequent AUTO command authenticates that pristine package before touching
device enrollment or capture. Running only the administrative script on a host
without its matching package is not the packaged AUTO entry point.

```sh
sudo dpkg --install /trusted/aegis-release/packages/EXACT_CLIENT_DEB.deb
sudo bash /trusted/aegis-release/install.sh client --upgrade \
  --bundle /root/aegis-access/client-bundle --profile auto
```

Here `--upgrade` admits the just-installed, never-active package as a fresh AUTO
installation. A changed package, existing configuration or interrupted owner
requires its authenticated recovery path; do not delete those records to retry.

The `--bundle` path names a directory, not a tar archive. Do not use
`--reinstall` for a first attempt. After installation, check the process and
receipt before sending private traffic:

```sh
sudo systemctl --no-pager status aegis-client.service
sudo test -f /var/lib/aegis-install/client/install-manifest.json
sudo aegis-client --version
```

On AlmaLinux the client RPM installs `/usr/local/bin/aegis-client`, and sudo's
`secure_path` there leaves out `/usr/local/bin`: write `sudo /usr/local/bin/aegis-client`
wherever this guide says `sudo aegis-client`.

Compare the receipt's release identity with the operator's approved manifest.
`install-manifest.json` does not contain the selected mode; inspect the separate
mode record instead:

```sh
sudo cat /var/lib/aegis-install/client/wide-profile.json
sudo aegis-client profile show
```

These are configuration observations, not installed acceptance. For full-wide,
the checks below inspect the TUN, DNS, IPv4/IPv6 reachability and guard:

```sh
ip link show aegis-tun0
getent ahostsv4 example.com
curl --noproxy '*' -4 --fail --max-time 20 https://1.1.1.1/ >/dev/null
curl --noproxy '*' -6 --fail --max-time 20 'https://[2606:4700:4700::1111]/' >/dev/null
sudo nft list table inet aegis_device_guard
```

All must succeed for an enrolled full-wide installation. They do not alone prove
the path of every packet or absence of leaks. Before private use, the operator
must also observe TCP, UDP and DNS through the relay and capture all host egress
interfaces for direct traffic, including while the client is stopped and after
reboot. The direct Ubuntu 24.04 walkthrough observed these properties for its
frozen candidate, not every successor release or host. SOCKS-only deliberately
leaves other applications and the host resolver on native networking.

## Enrolled device (invitation)

A friend's device receives the relay's four public bundle files
(`bundle.json`, `outer-ca.pem`, `inner-ca.pem`, `device-ca.pem`) and a one-time
**Enroll** invitation through a private channel: the `DEVICE_ID.aegis-invite`
file (the same file the macOS app opens), kept `0600`. Its authenticated public
profile selects either `socks-only` or `full-wide-tun`; do not change that choice
to work around a refusal. For SOCKS use the separate subsection below. The next
steps are for an online-enrolled **full-wide** device. AUTO accepts only an offline
administrative v2 profile and refuses online enrollment, so use the explicit profile.
First complete the cloud-init and networkless boot steps above and install the
matching client DEB (inactive). From the authenticated **prebuilt administrative
release**, assess the public profile and current host before creating an identity
or reading the one-time invitation:

```sh
sudo install -d -o root -g root -m 0700 /root/aegis-access /root/aegis-access/public-bundle
sudo install -o root -g root -m 0600 bundle.json outer-ca.pem inner-ca.pem device-ca.pem /root/aegis-access/public-bundle/
sudo bash /trusted/aegis-release/install.sh client --assess-only --bundle /root/aegis-access/public-bundle --profile full-wide-tun
```

Stop here on refusal. `--assess-only` accepts exactly this argument order and no
identity, invitation, recovery or install options. It uses the same boot/cloud-init
and host assessor as installation, without installing files, creating a key,
pinning an identity, starting services, changing networking or writing an AEGIS
refusal journal. It does not build from a source checkout or run from the passive
DEB's copy of `install.sh`. Read-only preview currently requires a Debian-family
initrd for the running kernel: it returns exit2 rather than query a potentially
writable RPM database. Normal installation's RPM boot admission is unchanged.
Both the initial cloud refusal and the later missing switch-root-barrier refusal
omit the AEGIS journal datagram in this mode; ordinary installation retains it.
The kernel-reboot refusal is exit75 and the typed boot/
cloud-init refusal is exit78; other existing profile/host refusals remain errors.
Success is a read-only observation, **not** an installation/guard receipt. The
last command below must perform its own assessment again; changed state can
still refuse, and final service/capture checks require the enrolled identity.

Only after assessment succeeds, continue with the protected invitation:

```sh
sudo install -o root -g root -m 0600 DEVICE_ID.aegis-invite /root/aegis-access/
sudo aegis-client device prepare --device-id DEVICE_ID --identity-dir /var/lib/aegis-identity/client --device-ca /root/aegis-access/public-bundle/device-ca.pem
sudo aegis-client device bundle-inspect --bundle-dir /root/aegis-access/public-bundle --identity-dir /var/lib/aegis-identity/client --json
sudo aegis-client device redeem --identity-dir /var/lib/aegis-identity/client --bundle-dir /root/aegis-access/public-bundle --invitation-file /root/aegis-access/DEVICE_ID.aegis-invite
sudo bash /trusted/aegis-release/install.sh client --upgrade --bundle /root/aegis-access/public-bundle --device-id DEVICE_ID --profile full-wide-tun
```

`--invitation-file` takes the `.aegis-invite` file exactly as received; do not
unpack it. `redeem` uses it only if it names this device ID and carries
exactly the four bundle files you inspected; otherwise it refuses before any
network request. A file holding only the bare invitation token is accepted
too. `bundle-inspect --identity-dir` must run before `redeem`: it pins the
exact four-file profile digest the request is bound to (without it `redeem`
fails with `not_found`). After an ambiguous `redeem` failure run the same
`redeem` again without `--invitation-file`; it resumes the saved request and
never issues a second certificate. Never prepare a new identity for a pending
request. Remove the invitation file once `redeem` succeeded.

**If redemption succeeded but the following installer refused admission:** the
one-time invitation is already consumed; an installation refusal does not undo
that redemption. Keep the same public bundle, device ID and protected identity
directory, including its private key, profile pin and certificate. Fix the host
using the reviewed procedure, rerun `--assess-only`, then rerun **only the last
installer command** above if no configuration was published. If it failed at
activation and now reports `Existing online device configuration requires
--force or --reinstall`, use the exact full-wide recovery command below, not
the first-attempt command. Keep the same identity; do not redeem again and do not
prepare a replacement key. The installer inspects/recovers that existing local
identity and does not issue a second initial certificate when it is ready. No
new invitation is needed merely because host admission failed. If the original
redeem result was ambiguous instead, resume its saved request without
`--invitation-file` as described above. Missing keys, revocation, changed trust or
an expired certificate without a recoverable renewal require separate operator
recovery; they are not permission to reset the identity. See [recovery](recovery.md).

Right after a boot the system clock can run up to a second behind until it is
synchronised (`timedatectl` shows `System clock synchronized: yes`). `redeem`
and the client's certificate renewal wait up to 10 seconds for the local
clock to reach the start of a newly issued certificate. A clock further behind
fails with `clock_behind_authority` and keeps the request: synchronise the
clock, then run the same `redeem` again without `--invitation-file`. The running
client renews the certificate; install before it expires. Its lifetime is set
by the authority on your VPS, not by a permanent project relay. Inspect the
actual issued dates and renewal policy rather than assuming a universal 30 days;
`sudo aegis-client device online-status --identity-dir /var/lib/aegis-identity/client`
shows `not_before_unix_secs`, `not_after_unix_secs`, `renewal_due`, `seconds_left`
and a `warning` with its `message` when the renewal failed or is overdue, or the
certificate expires soon or has expired. The running client renews without
stopping the tunnel; if the relay cannot be reached it keeps the current
certificate, retries and logs `device_renewal_failed` with the days left, and the
tunnel stops only when the certificate actually expires. Each renewal
replaces the previous certificate for good: do not restore a disk or VM
snapshot taken before a renewal. The relay refuses to renew the older
certificate (clone protection), the client then cannot start, and the device
stays blocked until it is enrolled again with a new invitation.

Over SSH, the installer's own session can be cut when the capture becomes
active; the installation itself continues. To keep its result, start the last
command as a transient unit instead and follow its log. Keep the log under
`/var/log` on every system: on AlmaLinux with SELinux enforcing the service
manager may not write a file in `/root`, and the unit then fails with
`209/STDOUT` before the installer starts.

```sh
sudo systemd-run --unit=aegis-install -p StandardOutput=file:/var/log/aegis-install.log -p StandardError=append:/var/log/aegis-install.log \
  /bin/bash /trusted/aegis-release/install.sh client --upgrade --bundle /root/aegis-access/public-bundle --device-id DEVICE_ID --profile full-wide-tun
sudo tail -f /var/log/aegis-install.log
systemctl show aegis-install -p ActiveState -p SubState -p Result -p ExecMainStatus
```

`tail -f` follows the log; it does not wait for completion (Ctrl-C stops only
the viewer). Repeat `systemctl show` until `ActiveState=inactive` or `failed`;
`active`, `activating` or `deactivating` is not completion. `Result=success`
can already appear while the installer is running. Success requires a completed
unit, `Result=success`, `ExecMainStatus=0` and the current run's `Device full-wide
installation completed` log line. Preserve each attempt's log before reusing it.

After an activation failure the device failure handler stops and disables
`aegis-client` while retaining any armed block and the identity. This is not
successful installation; confirm with `systemctl is-active aegis-client` and
`systemctl is-enabled aegis-client`. Earlier admission refusals may leave a
pre-existing installation unchanged. Check the failure reason and fix it first.
Do not clear a guard or sticky policy refusal to force a retry.

For the **same online full-wide identity and public bundle** after a failed
activation, the explicit device `--reinstall` path retains the key/certificate
and guard and repeats admission; unlike generic reinstall it does not purge
them. It is not for the first attempt, AUTO, SOCKS, a different profile or a
changed identity. Clear only the completed failed transient unit before retrying:

```sh
sudo systemctl reset-failed aegis-install.service
sudo systemd-run --unit=aegis-install -p StandardOutput=file:/var/log/aegis-install.log -p StandardError=append:/var/log/aegis-install.log \
  /bin/bash /trusted/aegis-release/install.sh client --reinstall --bundle /root/aegis-access/public-bundle --device-id DEVICE_ID --profile full-wide-tun
```

Watch completion as above. No new invitation, `device prepare`, `redeem` or
`--force` is needed when that retained identity is ready. An ambiguous original
redeem still uses its saved request, as described earlier; an unknown owner or
unrecoverable identity still requires operator recovery, not this retry.

The install arms the persistent block first, starts the client, then applies
the IPv4 capture through `aegis-wide-tun-firewall.service`; IPv6 is carried by
the client's TUN. It succeeds only after real IPv4/IPv6 TCP, UDP and DNS
probes pass through the tunnel. The guard hooks run with exactly
`CAP_NET_ADMIN`, `CAP_SYS_ADMIN` and `CAP_SYS_PTRACE`, without inheritable or
ambient capabilities. A foreign firewall policy monitor watches the whole
netfilter ruleset; it accepts the capture only in its exact installed form.
The source guard is intended to retain its controlled-traffic deny on client
Stop, with explicit relay/control exceptions; Start must reacquire admission.
Use the local console for these commands; Stop can cut your remote session:

```sh
sudo systemctl stop aegis-client.service
sudo systemctl start aegis-client.service
sudo systemctl --no-pager status aegis-client.service
```

While full-wide is stopped, ordinary application probes must fail closed;
after Start, repeat the checks above. Service Stop is not an uninstall or a
request to restore native networking.
Neither service state nor a successful probe establishes every-interface/DNS
coverage or reliable recovery on the current candidate
(B-02,
B-03,
B-14).

### Enrolled SOCKS-only device

Use this only when the operator supplied a public bundle whose product mode is
`socks-only`. This application proxy does not require the full-wide cloud-init
or networkless boot preparation: the direct Ubuntu 24.04 walkthrough installed
it with active cloud-init. Install the matching inactive client DEB as above,
then use the same four public files and protected invitation (on AlmaLinux write
`/usr/local/bin/aegis-client` after `sudo`). This path also serves AlmaLinux 9.9,
where the desktop join still refuses:

```sh
sudo install -d -o root -g root -m 0700 /root/aegis-access /root/aegis-access/public-bundle
sudo install -o root -g root -m 0600 bundle.json outer-ca.pem inner-ca.pem device-ca.pem /root/aegis-access/public-bundle/
sudo install -o root -g root -m 0600 DEVICE_ID.aegis-invite /root/aegis-access/
sudo aegis-client device prepare --device-id DEVICE_ID --identity-dir /var/lib/aegis-identity/client --device-ca /root/aegis-access/public-bundle/device-ca.pem
sudo aegis-client device bundle-inspect --bundle-dir /root/aegis-access/public-bundle --identity-dir /var/lib/aegis-identity/client --json
sudo aegis-client device redeem --identity-dir /var/lib/aegis-identity/client --bundle-dir /root/aegis-access/public-bundle --invitation-file /root/aegis-access/DEVICE_ID.aegis-invite
sudo bash /trusted/aegis-release/install.sh client --upgrade --bundle /root/aegis-access/public-bundle --device-id DEVICE_ID --profile socks-only
```

The same invitation ambiguity and identity-retention rules apply; remove the
invitation after successful redemption. `--assess-only` is the full-wide host
assessment, not a SOCKS installation prerequisite. Configure each application
to use the local SOCKS listener and its private proxy credential, including
proxy-side DNS where supported; do not publish that credential in commands or
logs. Check the selected application's connection through the operator's relay.
The Stop/Start commands above also apply: Stop closes the SOCKS listener and
Start restores it, but unproxied applications keep native networking. Remove
the installed package with the same purge/verify commands below.

### Recover a blocked device locally

If the monitor finds a firewall change it cannot prove safe, it records
`foreign_policy_drift`, stops the client and keeps the block. Traffic stays
closed, and after a reboot the network manager does not start either
(`explicit recovery required`), so the machine has no network until you
recover it. At the local console, as root, with no network needed:

```sh
sudo journalctl -b -1 -u aegis-foreign-policy-monitor.service --no-pager | tail -20
sudo bash /trusted/aegis-release/scripts/aegis-ubuntu-uninstall.sh purge
sudo bash /trusted/aegis-release/scripts/aegis-ubuntu-uninstall.sh verify
```

Keep the first command's output: it names the refused check. `purge` stops the
monitor, removes the capture and the block through the guard's own recovery,
restarts the network manager if the block left it stopped, and removes the
client package. It must end with `result=PASS`, and `verify` with
`verify=PASS leftovers=0`. This destructive purge erases the standard enrolled
identity in `/var/lib/aegis-identity/client` and any retained gateway
enrollment archives; it preserves the separate release-floor state. Native,
unprotected networking is back. The installed copy
`/usr/local/lib/aegis/helpers/aegis-ubuntu-uninstall.sh` works the same way. It
finds the release package through the installation record, so keep the
release directory you installed from; if you moved it, set
`AEGIS_UNINSTALL_RELEASE_DIR` to its new path, otherwise purge refuses and
says so.

A full-mode removal that stops after the guard recovery (a late refusal, a
killed command, a restart) does not open the network while the client package
is still installed. A separate removal barrier takes over before the guard is
disarmed, also after a restart, and opens by itself when the package is gone or
when the guard protects again. Established management connections from outside
keep working. A device whose uplink uses DHCP may still ask for its address; one
with a static address sends no DHCP request. For that, the barrier moves the DHCP
default that the ordinary Ubuntu 26.04 boot image leaves in `/run/systemd/network`
aside for this boot and puts it back when it opens.
Fix the named cause and run the purge again. If you decide to give
up the block without finishing the removal, run as root at the console (this
device is then unprotected):

```sh
sudo /usr/local/sbin/aegis-removal-barrier profile removal-barrier release --restore-native-network
```

Remove or explain the firewall change you found before you reinstall. The
purge also restored the stock cloud-init dependency and the ordinary boot
images, so repeat the cloud-init and networkless boot preparation above first
(`prepare-cloud`, `apply`, reboot, `verify --boot`). Then obtain fresh
operator-approved enrollment material and reinstall with the DEB and
`install.sh client ... --device-id ...`; purge does not retain a key that can
resume the old enrollment. Without the preparation the installer refuses with
`cloud_init_disabled_profile_unproved`.

## Update and version rollback

**Upgrading the Linux desktop from 0.3.54**

Once 0.3.55 is published, run the same installer command again.

```sh
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

An enrolled device prints `Updated to 0.3.55`. You do not need another invitation.
If you downloaded packages, put only the matching 0.3.55 client and desktop
files for your distribution and architecture in a new directory. From there,
run `sudo apt install ./frivane-client*.deb ./frivane-desktop*.deb` on Ubuntu
or Debian, or `sudo dnf install ./frivane-*.rpm` on AlmaLinux.
Leave the old packages installed and keep `/etc/aegis` and `/var/lib/aegis` in place.

The client-only instructions below apply to packages with the same name.

**Enrolled full-wide device (Debian package).** Install the successor's verified
package over the installed one. Configuration, device identity, guard and boot
policy stay; the guard keeps the network closed while the client restarts:

```sh
sudo dpkg -i /trusted/next-release/packages/frivane-client_VERSION_ARCH.deb
systemctl is-active aegis-client aegis-device-egress-guard aegis-foreign-policy-monitor
```

Check the same three units again after the next reboot. Installing the prior
verified package the same way goes back. A client you stopped yourself stays
stopped: start it with `sudo systemctl start aegis-client`.

**Enrolled full-wide device (AlmaLinux 9.8 RPM).** The same with the next signed
package; the package stops the client first and starts it again, and the guard keeps
the network closed in between:

```sh
sudo dnf upgrade /trusted/next-release/packages/frivane-client-VERSION-RELEASE.x86_64.rpm
systemctl is-active aegis-client aegis-device-egress-guard aegis-foreign-policy-monitor
```

`RELEASE` is the build revision the DEBs of the same release carry (for example
`0.3.50-16400.el9` beside `frivane-client_0.3.50-16400`), so `dnf` orders every
rebuild of one version. Packages built before this change all carry Release `1`:
`dnf upgrade` from one of them to a later build works, but between two such
packages of the same version `dnf` reports `Nothing to do`.

Reboot once afterwards: the monitor loads the new files at boot. Go back with the
prior verified package, with the client stopped and the network closed. Stop it when
it has been active for half a minute: a start cut short is a `foreign_policy_drift`,
which only a removal clears. The upgrade itself waits until a starting client has run
for 20 s (up to 150 s, then it refuses before it replaces a file).

```sh
sudo systemctl stop aegis-client
sudo dnf downgrade /trusted/prior-release/packages/frivane-client-VERSION-RELEASE.x86_64.rpm
sudo systemctl start aegis-client
```

If an upgrade was interrupted, run the same `dnf upgrade` with the same package
again; if `rpm -q frivane-client` then names two versions, `dnf reinstall` the same
package; then start the client if it is not active. If a downgrade was interrupted,
stop the client (a restart has started it) and run the same `dnf downgrade` again,
without starting the client yet. If `rpm -q frivane-client` then names one version,
start the client. If it names two, keep the client stopped, erase the newer one by
its full name, reinstall the one that is left and only then start it:

```sh
sudo rpm -e frivane-client-NEWER-VERSION-RELEASE
sudo dnf reinstall /trusted/prior-release/packages/frivane-client-VERSION-RELEASE.x86_64.rpm
sudo systemctl start aegis-client
```

Two versions can also be left by a build before this release, which could not
upgrade. Stop the client and upgrade to this release; it removes both:

```sh
sudo systemctl stop aegis-client
sudo dnf upgrade /trusted/next-release/packages/frivane-client-VERSION-RELEASE.x86_64.rpm
sudo systemctl start aegis-client
```

With two packages of such builds `rpm -e` accepts only the one whose release the file
`/var/lib/aegis-install/alma-carrier/manifest.json` names, and refuses the other. After
it `dnf reinstall` the one that is left, then upgrade. If `purge` refuses on such a
device, make the package one version by either way (`rpm -q frivane-client`; if `purge`
itself left one, `dnf reinstall` that one or upgrade to this release) and run `purge`
again. A client that answers `foreign_policy_drift: explicit
recovery required` does not start after any of these: recover as in "Recover a blocked
device locally".

`install.sh client --upgrade` is the first installation of such a device. On a
configured one it changes nothing and refuses with `Existing online device
configuration requires --force or --reinstall`; with `--force` the newer release
stops at the same checks as `--reinstall`. `--reinstall` repeats the admission for the same identity and bundle,
only with the client stopped (`sudo systemctl stop aegis-client`; the network
stays closed) and only from the release whose helper files match the applied
boot policy. A running client refuses with `active/enabled ufw.service conflicts
with first-arm ownership` where UFW is installed; a newer release with other
helper files refuses with `owned_boot_profile_unproved` (`profile_mismatch`).
After either refusal start the client again; its installation is unchanged.

**Other installations.** Use the successor's exact verified bundle with
`--upgrade`; this preserves the existing installation state and credentials while
the installer checks the selected mode and protected transition:

```sh
sudo bash /trusted/next-release/install.sh client --upgrade \
  --bundle /root/aegis-access/next-client-bundle --profile auto
```

The boot policy copy in `/usr/lib/aegis/initrd-policy` is the source of truth
for dracut and the kernel hooks. The client package later installs the same
helper names under `/usr/local/lib/aegis/helpers/lib/`, and that package path
is not what the initrd runs. When `configure` of `aegis-client` finds that
the two copies differ, it prints `initrd_policy_helper_diverged` on stderr
and leaves the policy copy unchanged. That notice does not rebuild an initrd
and does not fail the package configuration. Boot keeps the policy copy that
was applied: the drop-in and the kernel hooks still call it.

This version cannot move an applied boot policy to a release whose helper
files differ from that copy. Do not answer the notice with `initrd-policy
apply` from the newer bundle. From a bundle with other helper files `apply`,
`uninstall` and `rollback` refuse with `initrd ownership manifest differs
from source` and change no policy file or image, and `verify --boot` refuses
at the same ownership check. Package removal runs the helper generation the
owner manifest records: the published copies at the mode that publisher wrote
(0644 for dracut, 0755 for classic, the same mode on all four files), or a
private copy already saved beside the backups. A byte that is not that record,
or any other mode, is refused before any deletion. Keep the release bundle the
policy was applied from:
`initrd-policy` commands from that bundle still recognise the policy. An
`uninstall` from that bundle does not open the way to the newer one: `apply`
from the newer bundle then refuses with `unrecognized inactive initrd
history`. Do not run `uninstall` from the copy in `/usr/lib/aegis/initrd-policy`
itself: it deletes its own helper files and then stops part-way with
`initrd_policy_helper_unverified`, and only `uninstall` from the bundle that
applied the policy finishes that removal. Do not delete the copy, the owner
manifest or the private backups by hand. Stay on the release whose bundle
applied the policy until the release notes of a newer release describe the
boot-policy transition.

Keep the prior verified bundle and its receipt until the new version has
passed the operator's post-install and reboot checks. If an update refuses,
preserve its failure receipt and inspect the running service and guard before
retrying. An older bundle may be refused by the protected release floor or an
enrolled full-wide policy. Do not bypass those checks or replace binaries by
hand. Request an operator-approved rollback package/transition tied to the
installed identity; a blind `--reinstall` can destroy configuration and still
leave protected identity and release-floor state.

## Interrupted installation and removal

On the refusal `AEGIS_INSTALL_REFUSED phase=unit_template rc=2`, the release tree
contains an already rendered or incomplete client unit template. The installer
stops before writing files. Take a verified release tree with the
original `packaging/systemd/aegis-client.service` and all the
`__AEGIS_CLIENT_*__` labels; do not replace it with the unit from an installed package.

On a removal refusal, the line `AEGIS removal needs attention:` reports the result of
reading the AEGIS tables and the state of the package files. It does not confirm that
the client stopped or that protection is off. Read the reason above and check the service
with `systemctl is-active aegis-client.service`. For socks-only, the `carrier-memory`
check requires the same device as the metadata directory.
The number of the installer's own emergency temporary files does not limit removal.
On a refusal of the name, type, owner, mode or size check, contact the
operator; do not delete owner or protection records to get around the refusal.

An interrupted AUTO installation may leave a guarded passive phase for
authenticated recovery. Check current service and receipt state before
repeating the same command. Use the same exact bundle and the operator's
recovery plan; do not delete a guard, state directory or systemd unit to make
the installer proceed. A never-active first preparation has a dedicated
`--abort-fresh-passive` path, but its preconditions are strict and it is not a
generic rollback switch.

The supplied Ubuntu/Debian uninstaller can inspect scoped residue without
changing it, then purge the client role:

```sh
sudo bash /trusted/aegis-release/scripts/aegis-ubuntu-uninstall.sh verify
sudo bash /trusted/aegis-release/scripts/aegis-ubuntu-uninstall.sh purge
sudo bash /trusted/aegis-release/scripts/aegis-ubuntu-uninstall.sh verify
```

Use the uninstaller from the exact installed/release bundle. Purge removes the
standard device identity and retained gateway enrollment archives as well as
client packages, units, configuration and runtime state; back up data you
intend to retain first. It also erases the completed uninstall copies in
`/var/lib/aegis-auto-*uninstall-completed-*` (copies of the config,
certificates and event log that a plain `apt remove` keeps for a reinstall).
It preserves release-floor state and never removes a shared system directory
such as `/usr/local/bin`. Successful
verification means *the enumerated client installation residue was removed*,
not full erasure of custom paths or per-user state. A co-located server role is
outside this client purge.

The first `verify` lists the installed files as leftovers and fails; that is
expected. The installer's backup copies (`*.bak.<timestamp>` of the client
binary and unit files) count as leftovers too, and purge removes them
(`cleanup=install-backup`). If an installation stopped before its guard ever
started, purge also removes the guard's empty lock file it left behind
(`cleanup=aborted-install-guard-lock`); it refuses any other leftover guard
state. The same three commands remove a package that was installed with
`dpkg --install` but never activated, and an explicit shared-token
`--profile full-wide-tun` client, root or `--client-privsep`: purge first runs
the documented disconnect (`aegis-wide-disable.sh` stops capture and the
separate capture owner and releases the full-wide TUN block last), then hands
the package back to its exact payload; plain `apt remove` and `apt purge` do
the same. Purge must end with `result=PASS` and
the last `verify` with `verify=PASS leftovers=0`. For a package-managed client
purge runs its own verify before its final `result=PASS`. The detected route
may print `method=apt action=purge` (the direct DEB walkthrough), or
`method=auto-v2 action=purge`; do not require the AUTO label for every package.
A route may include `method=auto-v2` on its final result line. Any leftover or
failed purge ends with `result=FAIL` after its diagnostics. A separate verify
after successful purge can end with `result=PASS_VACUOUS`: no client installation
was detected and the scoped checks passed, not proof about arbitrary custom
paths. It must still report `verify=PASS leftovers=0`. Running
`aegis-wide-disable.sh` again on a host it already disconnected prints
`AEGIS wide mode is already disabled` and changes nothing; if a guard table,
capture firewall, TUN or unit is still there, or an inspector such as `nft`
is missing, it runs the full disconnect instead. A refusal prints
`AUTO_V2_HELPER_REFUSED` with the phase and source line of the check that
refused; keep that output and the host state, do not delete files or units to
make it pass, and follow the recovery plan. When the removal check of an
enrolled SOCKS installation refuses, the line before it is a sentence that
starts with `AEGIS removal refused:` and names the check that did not pass, for
example `the client unit drop-in directory`; `apt remove` and `apt purge` print
the same sentence, and nothing was stopped or deleted.

Purge also removes an applied networkless boot policy: it runs
`initrd-policy uninstall` (owned drop-in, initrd gate and kernel hooks out,
ordinary images back and reverse-checked) and then erases the policy's private
image backups and lock under `/var/lib/aegis-install`. `restore-cloud` in that
same purge opens the lock, so purge removes `/var/lib/aegis-install/initrd-policy.lock`
again after that step. The current cloud preparation journal stays, at phase
`restored`; `verify` reports it as `retained_state=cloud-preparation-journal`
with `reinstall=prepare-cloud-required`. Each later `prepare-cloud` keeps the
journal it replaces as `cloud-bootstrap-history-<hex>.json`; purge removes
those copies. An explicit `initrd-policy uninstall` on its own keeps the
private backups.

After the purge, `aegis-ubuntu-uninstall.sh verify` names every AEGIS path the
purge left in `/run/aegis*`, `/var/lib/aegis-install` and an empty `/etc/aegis`,
as `verify=leftover` or as documented `retained_state`. Purge removes the boot
identity `/run/aegis-initrd-id` once the boot policy is gone and the empty
`/run/aegis-guard-recover` when no recovery holds it; the coordination lock
`/run/aegis-auto-install.lock` stays until reboot. On AlmaLinux it also removes
the carrier ledger `/var/lib/aegis-install/alma-carrier` after `rpm` has erased
the package, and the empty `/etc/aegis` and `/var/lib/aegis-install`.

Plain `apt remove frivane-client` already uninstalls the boot policy. The same
removal disarms the device guard, so nothing is left for the policy to protect:
the ordinary initrd images come back, on Ubuntu 26.04 with their early
systemd-networkd DHCP, and apt prints that. The package keeps, beside the backups, the helper generation the owner
manifest records, so no later
kernel update or `dracut --force` runs AEGIS code. The private backups, the
owner manifest and that copy stay until `apt purge frivane-client`. To use
full-wide again after `apt remove` on Ubuntu 26.04, apply the policy anew
first (`initrd-policy apply`, reboot, `initrd-policy verify --boot`), then
reinstall. After a purge through `aegis-ubuntu-uninstall.sh purge` that is
not enough on any profile that used cloud preparation (Ubuntu 24.04 classic
and 26.04 dracut alike): that purge also ran `restore-cloud` and returned the
stock cloud dependency, so `apply` refuses with
`cloud_init_disabled_profile_unproved` (exit 78) until you repeat
`initrd-policy prepare-cloud --opt-in` as in the preparation above. This is
deliberate: the purged host is back in its stock state, and a new installation
proves the cloud profile again instead of trusting the earlier preparation.
Plain `apt remove` and `apt purge` do not run `restore-cloud`. A reinstall without
the policy refuses with
`debian_dracut_boot_profile_unreviewed` before arming anything and leaves the
package unconfigured; finish the policy and run `sudo dpkg --configure -a`.
If removal reports that the boot policy uninstall refused, the policy, its
backups and the helper copy are kept: fix the reason it prints and repeat the
removal.

The installed drop-in and kernel hooks call `/usr/lib/aegis/initrd-policy/`,
not the client package path. `initrd-policy uninstall` and `rollback` remove
those copies with the drop-in and the hooks. The copy kept beside the backups
is only the program that runs that uninstall. After uninstall, a later kernel
or dracut rebuild does not run AEGIS code even when the client package is
already gone.

Removal refuses before it changes anything when AEGIS boot-policy material
exists without its owner manifest `/var/lib/aegis-install/boot-backup/manifest.json`:
an owned drop-in, gate module or hook, an AEGIS candidate or quarantined image
in `/boot`, or a private initrd copy. Nothing can reverse-check such material;
see [recovery](recovery.md#boot-policy-without-its-owner-manifest).

If you ran the cloud preparation above, the purge also restores the detached
cloud dependency and keeps its private journal. If you ran `prepare-classic`,
restore the original overlay configuration afterwards from the same bundle:

```sh
sudo bash /trusted/aegis-release/install.sh initrd-policy restore-classic --opt-in
```

Both restorations print `"phase": "restored"` and are safe to repeat. The
cloud-init marker stays in place until you remove it as described above.


## Cloud-init package changes after installation

Explicit full-wide admission, and the next-boot assessment of an automatic
`full-wide-tun` or `wide-redirect-safe` client, bind the reviewed cloud-init
unit and generator versions. If a package update changes those files, that
assessment refuses with exit 78 and the protected client stays stopped. Read the closed boot reason:

```sh
sudo journalctl -b -t aegis-initrd-policy --no-pager -o cat
```

`cloud_init_disabled_profile_unproved` means the current boot or vendor files
no longer match the reviewed disabled profile. `cloud_init_early_network_unverified`
means cloud-init may have started networking. Use independent console access and
the [recovery procedure](#interrupted-installation-and-removal). A maintainer must
review the new vendor files, update Aegis's source pins and test the disabled
profile through a normal reboot before that vendor version can be admitted.
Keep the current deny while selecting a supported Aegis/vendor combination or
performing the protected rollback/removal procedure. Package holding and local
hash acceptance are never performed automatically. The journal record contains
only the fixed refusal code and recovery action.

### Guests and authenticated TCP fallback

In a Linux VM, full-wide caps its tunnel MTU at 1280 and tries the profile's
admitted TCP carriers before outer UDP. This includes Hyper-V synthetic NICs
and guests whose uplink is an SR-IOV VF; a private subnet does not prove NAT.
DHCP and DNS addresses come from the active guest lease and profile, rather
than a fixed Hyper-V subnet. A changed guest route, address, NIC or MTU causes
forwarding to close and the service to repeat admission.

An enrolled QUIC carrier program must also grant direct H2. The own-server
`quic` profile already issues both routes and binds them in the profile digest.
Changing a UDP-only legacy configuration into such a profile requires the
operator to offer the TCP listener and issue a new authenticated bundle. Editing
installed signed bytes or treating a QUIC certificate as TCP permission does
not grant that permission. No keys are needed to inspect this source contract.

Selected relay Geneva uses the same pre-SYN MSS cap (1160). Its signed recipe
is evaluated unchanged. A whole generated batch that exceeds guest MTU or
advertises a larger outbound SYN MSS is refused before emission; selected
Geneva never falls back to an unprotected socket.

Hyper-V detection does not bypass boot admission. The reviewed Debian 13
cloud kernels bind both SCSI and virtual Fibre Channel in `hv_storvsc` and
require `scsi_transport_fc`. B-02 continues to refuse that initrd closure.
Supporting that root device needs a reviewed local-only storage driver/kernel
or an equally strong early binding restriction and reboot acceptance. Generic
FC admission or removing just the module alias is insufficient.
