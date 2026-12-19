Languages: [Русский](install.md) · English · [Español](install.es.md)

# Frivane on OpenWrt 25.12 and 24.10

This is a preliminary package for OpenWrt, not a release. It has been tested
only on x86_64 virtual routers. It has not been run on a live router, and speed
on a real router processor has not been measured. Do not install it on your main
router.

## What the package contains

The single package `frivane` contains `frivane-client`, `frivane-openwrt-gateway`, the
small Rust utility `frivane-openwrt-control`, the UCI configuration, the procd
service, the interface-change handler, the guard for package operations, and the
licenses. Python and systemd are not needed on the router. Python is used only
on the build machine and in tests.

The second, optional package `luci-app-frivane` adds a
[page in LuCI](#luci-page). It does not depend on the processor.

| Firmware | Format | Kernel | Status |
| --- | --- | --- | --- |
| 25.12 | apk | 6.12 | being tested on an x86_64 virtual router |
| 24.10 | ipk | 6.6 | code and packaging written, not yet run on a router |

The programs inside both formats are the same. Architectures: `x86_64`, ARM64
(`aarch64_cortex-a53` and others) and ARMv7 with hardware floating point. Of
these, only `x86_64` has run on a router, and so far only a virtual one. The
architecture name of your firmware is shown by `apk --print-arch`, and on 24.10
by `opkg print-architecture`. MIPS is not supported.

The package requires firewall4, nftables-json, uci, procd, procd-ujail, ip-full,
kmod-tun, kmod-nft-tproxy and kmod-nft-socket. Their versions must match the
firmware and the kernel. Individual dependency packages keep their own licenses.
Hardware and software forwarding acceleration must be turned off; detailed
restrictions are described in the [gateway contract](gateway.md).

## Which OpenWrt release you need

The package is built with SDK 25.12.6. The static programs do not depend on the
version of the router's libraries, while the package takes the kernel modules
from the firmware's own repository. The differences between the first release of
the branch and the SDK release that affect protection:

| Component | 25.12.0 | 25.12.6 |
| --- | --- | --- |
| Kernel | 6.12.71 | 6.12.112 |
| dnsmasq | 2.91-r2 | 2.93-r1 |
| procd, procd-ujail | 2026.02.20 | 2026.03.13 |
| apk-mbedtls | 3.0.2 | 3.0.5 |
| ubus | 2025.12.02 | 2026.06.28 |
| nftables-json 1.1.6 | r1 | r2 |
| firewall4, netifd | r1 | r2 |

What this means for the router owner:

- the recommended firmware is 25.12.6: the package is built on its SDK and the
  [tests](testing.md) are run on it. The full matrix has not been completed yet,
  see [what has been verified](#what-has-been-verified-and-what-remains);
- 24.10 is the previous branch: OpenWrt releases only limited fixes for it. If
  your router allows it, it is better to move to 25.12;
- the gateway checks the pair "release and kernel". Firmware with a different
  kernel is rejected;
- `kmod-*` modules fit only their own kernel. On 25.12.0 they must be installed
  from the 25.12.0 repository; apk will not accept files from 25.12.6;
- update the firmware before turning protection on: then check its startup
  again.

## Installation and invitation

The commands in this section are intended for the owner of a test router with
root access. Installation, enabling, upgrade and removal are carried out by the
test bench. Entering a real invitation was not verified on the test bench. First
save a backup of the OpenWrt settings and make sure you have console access.

For a signed package with the trusted key installed:

```sh
apk add /tmp/frivane.apk
```

The build script creates an unsigned APK. Only for your own verified test file
is the explicit `apk --allow-untrusted add /tmp/frivane.apk` permitted.
On firmware 24.10 the command is different:

```sh
opkg install /tmp/frivane.ipk
```

opkg verifies the signature only of the package list, and installs a standalone
file without verification. Before installing, compare `sha256sum /tmp/frivane.ipk`
with the published sum.

Install the package only on a running router. It must not be included in the
firmware builder (ImageBuilder): the installation script will refuse.

The package leaves `aegis.main.enabled=0`: installation does not start the
client and does not change network rules. The autostart link is created, but a
disabled service does nothing.

Enter the invitation interactively:

```sh
frivane-openwrt-control invite
```

At the prompt, paste the invitation on a single line and press Enter. Terminal
echo is turned off. The invitation is not a command argument and does not end up
in the shell history. Do not use `echo ПРИГЛАШЕНИЕ`, command-line variables,
`set -x` or terminal session recording. For automation you can pass a
pre-protected file through stdin: `frivane-openwrt-control invite < /защищённый/файл`.

The same Rust invitation parser is used as in the Linux application, followed by
the existing client commands `device prepare`, `bundle-inspect`, `redeem`,
`bundle-ready` and `bundle-render`. The output of the child commands is
suppressed. The invitation is stored temporarily in `/etc/aegis/invitation` with
permissions 0600 inside root:0700, and is deleted after successful setup. After
an interruption, run:

```sh
frivane-openwrt-control resume
```

Setup does not turn protection on by itself. This version requires numeric
server addresses in the invitation: the allowed-egress list is built from the
real TCP/UDP endpoints in `/etc/aegis/gateway-egress.json`. DNS for finding the
server and an invented UDP endpoint are not added. If there is no compatible
profile, setup refuses and keeps the data so you can continue.

## Enabling

Check LAN/WAN in `/etc/config/aegis`; by default these are the logical
interfaces `lan` and `wan`. IPv6 stays blocked. This version does not claim an
IPv6 tunnel profile. After checking the compatibility of the invitation and the
gateway:

```sh
frivane-openwrt-control enable
frivane-openwrt-gateway status --json
```

The `enable` command first only reads the acceleration admission state. If it
refuses, it does not write UCI and does not start the service. Turn off
`flow_offloading` and `flow_offloading_hw`, and any separate accelerators, save
the settings and reboot the router. Connections opened BEFORE protection was
turned on must be dropped; the absence of a flowtable object does not prove that
hardware flows were cleared. Writing `enabled=1` by hand bypasses this admission
check and is not the enable command.

Disabling returns direct egress to home devices, bypassing the tunnel, so it
requires confirmation:

```sh
frivane-openwrt-control disable --allow-direct
```

The command first removes autostart, then stops the service, lifts the block and
checks that it has been lifted. If it is interrupted, the block remains; you can
repeat the command.

While protection is on, `frivane-openwrt-gateway remove`, `apk del frivane` and
`opkg remove frivane` refuse and name this command; the home network stays closed
meanwhile.

The service first calls `close`, checks the configuration, prepares a closed
copy of the data in `/var/run/aegis/client`, hands the client to procd and calls
`apply`. The gateway itself checks the client's readiness marker and its
process. If the client is not ready after 30 attempts, startup refuses and the
direct-egress block remains. Stopping an enabled service also calls `close`, not
`remove`. If the early S19 closed forwarding but netifd is not yet ready, the
ifup/ifupdate handler repeats the startup after a successful `close`. A running
client is not restarted. With equal start numbers `S19aegis` precedes
`S19firewall`, followed by `S20network`. The first block and the nft include are
created without netifd. The regular include script with `fw4_compatible=1` runs
one recovery attempt after fw4 start/reload; its full budget is 120 seconds,
without a nested reload. The command `/etc/init.d/firewall stop` also erases the
gateway table. After it, home internet is closed, not open directly: this is
held by the [routing rules](gateway.md#запасной-запрет-маршрутизации). The tunnel
is restored by `/etc/init.d/firewall start`.
A failure starts an independent `seal`, which is allotted another 60 seconds out of this budget. If nft itself is unavailable, the command reports a re-close error.

Persistent data stays root:0700 in `/etc/aegis`. The client runs as the separate
user `aegis-gateway` with two capabilities. `CAP_NET_RAW` is needed by the
existing TPROXY backend for `IP_TRANSPARENT`. `CAP_NET_BIND_SERVICE` is needed
for UDP replies: the client replies to the home network from the address and
port of the server it contacted, and the kernel otherwise does not allow ports
below 1024, including 53 and 443. The client has no `CAP_NET_ADMIN`. This is not
isolation from a malicious process with raw sockets; the threat model is
described in the gateway contract.

Here ujail drops the UID and capabilities without a PID/mount namespace: the
gateway compares the PID from ready.json with the host's `/proc`. In procd 25.12,
enabling the mount namespace also enables the PID namespace and breaks this
check.
The client cannot reach the original keys; the temporary copy has the client
user's permissions and is deleted on reboot. Changes to the temporary copy are
not written back to persistent storage; automatic renewal of the identity
through this copy is not claimed.

procd allows five fast restarts with a five-second pause and a window of 3600
seconds. The limits set are: 768 MiB of virtual memory, 4096 file descriptors,
core dumps forbidden. Whether the router has enough memory has not been
measured. The client's stdout/stderr are not sent to the system log.

## LuCI page

After `luci-app-frivane` is installed, LuCI shows "Services → Frivane". The page
is available in Russian, English and Spanish; the language is taken from LuCI.
It shows the protection state, and lets you accept an invitation and turn
protection on and off. Upgrade and removal stay on the command line.

- The page shows an unknown state as unconfirmed, not as protection.
- The invitation goes to the router in the request body and is passed to the
  program through stdin. It does not end up in the address, the log or the
  settings. If LuCI is opened over plain HTTP, the page warns: the home network
  will see the invitation.
- Enabling and accepting an invitation take up to two minutes. They continue
  even if you close the page; the second action will not start until the first
  one finishes.
- The "read-only" permission in LuCI gives only viewing of the state.

The page has not yet been opened in a real LuCI: its logic has been checked on a
fake DOM, and the program's responses in tests.

## Upgrade and removal

**From 0.3.54 on x86_64.** The installed updater accepts only a package
named `aegis`. First use the 0.3.55-r0 transition package, then 0.3.55-r1.
Wait until both are available for your firmware. Keep the guard enabled and
`/etc/config/aegis` in place. Use local access because the service stops
during the upgrade. Check free space as described below, verify the published
SHA256 of each file and copy the files to the root-owned paths below.
For APK, use packages signed by a trusted key. If LuCI was not installed,
omit the `luci-app-frivane` line.

**25.12 (APK)**

```sh
aegis-openwrt-control upgrade /tmp/frivane-transition.apk &&
frivane-openwrt-control upgrade /tmp/frivane.apk &&
frivane-openwrt-control upgrade /tmp/luci-app-frivane.apk &&
/etc/init.d/aegis start
```

**24.10 (IPK)**

```sh
aegis-openwrt-control upgrade --allow-untrusted /tmp/frivane-transition.ipk &&
frivane-openwrt-control upgrade --allow-untrusted /tmp/frivane.ipk &&
opkg install /tmp/luci-app-frivane.ipk &&
/etc/init.d/aegis start
```

**Subsequent upgrades**

Copy the new package to a file owned by root, not writable by other users:

```sh
frivane-openwrt-control upgrade /tmp/frivane.apk
/etc/init.d/aegis start
```

apk unpacks the new version next to the old one, so during the upgrade you need
free space for the whole new version: for x86_64 currently 42 MiB, and the APK
takes another 16 MiB in `/tmp`. On compressing ubifs and jffs2 partitions only
the size of the APK itself is checked. If there is less space, the command
refuses in advance and does not stop the client. The standard OpenWrt image for
x86 has a 104 MiB root partition: the package installs on it, but cannot be
upgraded in place until the partition is enlarged. To see free space:
`df -h / /overlay`.

On 24.10 the file has the extension `.ipk`. opkg needs space for the full
unpacked size on any partition and replaces files in place. It cannot verify the
signature of a standalone file, so the command requires an explicit flag: check
the SHA256 and run
`frivane-openwrt-control upgrade --allow-untrusted /tmp/frivane.ipk`.

For your own unsigned test package the command explicitly accepts
`upgrade --allow-untrusted /tmp/frivane.apk`. Without this flag apk verifies the
signature. The utility checks the package name, closes egress before stopping
the client, and starts the upgrade. The common executor limits system commands
to 60 seconds and apk commands to 600 seconds, including pipes and child
processes. On error the network is not opened. `/etc/aegis` is not
deleted; the UCI configuration is declared as preserved. The package does not
replace a modified configuration without apk's own configuration-handling rules.

In apk 3.0.5 a `pre-deinstall` error **does not stop removal**. This was checked
with real transactions in a separate user database. Therefore a global
`/etc/apk/commit_hooks.d/aegis` is installed: while protection is on or its
state is unknown, it refuses all ordinary apk transactions. The hook does not
receive the list of changes and cannot reliably tell the removal of aegis from
another operation. Only an upgrade through the installed Rust utility, with a
check of the parent processes, is allowed. This also means that other packages
cannot be changed with ordinary apk while protection is on.

opkg in 24.10 works differently: a failure of the `prerm` script cancels the
removal and upgrade of the `frivane` package itself, and protection does not touch
other packages. The refusal
was verified on a 24.10.8 test router.

Do not use `opkg remove --force-remove` or `apk del --no-commit-hooks`: they
bypass the refusal and leave the forwarding block with no program to lift it.
The block is saved in a file that fw4 reads on every start, so a reboot alone
does not lift it: the home network has no internet, nothing leaks, and SSH from
the LAN to the router keeps working. If the package was already removed this way, run
on the router:

```sh
rm -f /usr/share/nftables.d/ruleset-pre/90-aegis-gateway.nft
uci -q delete firewall.aegis_gateway; uci commit firewall
reboot
```

After the reboot the block is lifted. These commands were verified on 25.12.6
and 24.10.8 test routers.

To deliberately restore ordinary egress and then remove the package:

```sh
frivane-openwrt-control disable --allow-direct
frivane-openwrt-gateway status --json
apk del luci-app-frivane frivane
```

On 24.10, instead of the last line: `opkg remove luci-app-frivane frivane`.
Name the `luci-app-frivane` package if it is installed.

Before removal, `status=open` is expected. If the state is unknown, removal
refuses and shows the commands. Removal itself does not call `remove`. The
invitation and key data in `/etc/aegis` are not erased automatically.

## Sysupgrade

`/lib/upgrade/keep.d/aegis` lists the persistent data, UCI, the service,
autostart, binaries, the apk hook, capabilities, licenses and the persistent fw4
include that the gateway creates. `/var/run/aegis` is not preserved. Before
upgrading the firmware, check the `sysupgrade -l` list and the backup.

Keep.d preserves files, but does not guarantee that dependencies are installed
in the new firmware. The new image must contain compatible procd-ujail,
firewall4, nftables-json and the modules for the new kernel specifically.
Preservation of the user, the apk records, the early block before the network
comes up, and the behavior of fw4 after sysupgrade require separate verification
on the device. The LuCI page files are not in this list; after a firmware
change its package is installed again. Without such
verification, continuous protection across a firmware change is not confirmed.

## What has been verified and what remains

State as of 11.12.2026. Testing is done on x86_64 virtual routers with
OpenWrt 25.12.6. The full matrix of 26 cases on one final bundle
**has not yet been passed**, so the package is not considered verified.

On intermediate bundles, the following were accepted in separate runs:

- turning protection on and the ban on the unsupported mode `ipv6=tunnel`;
- stopping and starting the firewall, `fw4 reload`, `network restart`,
  recreating the LAN;
- router reboot;
- client crash and hang;
- refusal when software acceleration is on;
- upgrade, including refusal when space is insufficient, package removal, and
  refusal to remove an enabled package;
- speed measurement directly and through the tunnel;
- the state before installation and the closed start after a reboot.

The bundles were different, so all of this is repeated on the final one.

Not run: `server_unreachable`, `wan_down`, `wan_new_address`,
`established_killed`, `established_stopped`, `ipv6_block`, `offload_hardware`,
`remove`.

Outside these tests remain:

- a live router of any model and speed on its processor;
- OpenWrt 24.10 as a whole: installation, protection, upgrade and removal
  through opkg;
- the LuCI page in a real LuCI;
- TLS masking as Chrome from the router. The earlier test bench used ordinary
  TLS, and all its captures show ordinary TLS. After an invitation, the profile
  selects the Chrome form. Outside the router, the aarch64 musl test build of the
  client on this path sends a first TLS request that matches the record of live
  Chrome 157 and the glibc build. The test bench has been fixed and now itself
  checks every such router request, but has not been run since the fix;
- speed after a real invitation. The earlier measurement (4.5–8.3 Mbit/s versus
  109–111 directly) does not apply to it: the test bench logged in with the
  shared `auth_token`, and on this old path the client deliberately pauses
  between send chunks. An invitation always gives login by device key, where
  there are no such pauses. On Linux without a router, sending by device key ran
  at 2.5–3.5 Gbit/s, and by shared token at 3–82 Mbit/s. The test bench has been
  switched to the device key; this measurement has not yet been repeated on the
  router;
- aarch64 network: only installation and running commands are provided for it;
- entering a real invitation;
- OpenWrt 25.12.0 with this bundle.

The router's kernel itself sends service MLDv2 reports to the WAN about its own
IPv6 groups. They contain no home data, the package does not suppress them, and
they are [not counted as a leak](testing.md#исключение-mldv2-ядра-роутера).

The router checks its own clock directly, outside the tunnel: the OpenWrt
`sysntpd` service asks time servers over NTP (UDP 123). This request only asks
"what time is it" and carries no data or addresses of home devices. The time
server and the provider see the router's external address and that it checks
its clock. Time requests from home devices do not leave outside the
tunnel. These router requests are
[not counted as a leak](testing.md#исключение-ntp-роутера). Checking the time
through the tunnel is planned for later.

Building, packaging and signing are described in the [separate guide](build.md).
