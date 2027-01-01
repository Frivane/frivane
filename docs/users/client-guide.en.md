# Connect your device to your AEGIS server

2 December 2026. [Русский](client-guide.ru.md) · [Server setup](server-guide.en.md).
First obtain **your device's** private invitation from that guide. Each device
gets a different ID and invitation; it creates its private key locally.
Invitations expire after 24 hours and work once. There is no central account.

Use the exact administrator-approved package, signature/hash and release
receipt. A running service or “Connected” label alone does not prove traffic
coverage. Before private use, load an HTTPS page and check the observed exit
against your VPS, then have the administrator confirm that request at the VPS.
Check DNS and the applications you actually use. Full-wide also needs UDP,
IPv4/IPv6, disconnect and reboot checks; see the linked platform procedures.

## Linux: Ubuntu Desktop 24.04/26.04, Debian 13 GNOME, AlmaLinux 9.8

**Desktop app, full-wide.** Obtain the matching verified client and desktop
packages for your distribution/architecture as one approved delivery. Install
them using that delivery's installer; open **Frivane → Join with invitation**
and select `device.aegis-invite` from the server guide. Approve the local
administrator prompt. Follow **Continue setup** and the requested reboots,
then **Connect**. Setup resumes after login; do not skip a reboot.
The source desktop UI supports full-wide invitations, not SOCKS-only ones.

The terminal interface to the same installed app is:

```sh
aegis-desktop --help
aegis-desktop --no-gui join
aegis-desktop --no-gui resume
aegis-desktop --no-gui status
```

`join` prompts for the private invitation **path**, not its contents. Run
`resume` after the requested reboot. Check a page and the VPS as described
above; desktop status reports service state only. Use **Disconnect/Connect**
for operation and **Uninstall AEGIS** for removal. Disconnect preserves the
network guard; it can intentionally leave networking closed. To [update from 0.3.54](linux/install.md#update-and-version-rollback),
run the same installer command again or install the new package pair together.
Keep the identity, skip Join and repeat the connection and reboot checks. On an interrupted setup/removal use **Continue setup**
or the retained recovery entry; do not delete the identity to start again.
[Desktop delivery and current limits](../../aegis-desktop/packaging/README.md).

**CLI, SOCKS-only.** Ask the server administrator for a `socks-only` profile
at server creation. Install the verified `aegis-client` and `aegis-provision`
binaries for your Linux architecture. In Bash, create a fresh 0700 private
parent and transfer the bundle and raw invitation from the server guide into
its `first-device/` directory. Keep the token 0600. Then:

```bash
PRIVATE="$HOME/aegis-own-device-1"
aegis-provision enroll-local --client-bin /trusted/aegis-client \
  --bundle-dir "$PRIVATE/first-device/bundle" \
  --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" \
  --invitation "$PRIVATE/first-device/invitation" --device-id laptop-a
/trusted/aegis-client --config "$PRIVATE/client-config/client.toml" --validate-config
/trusted/aegis-client --config "$PRIVATE/client-config/client.toml" \
  --device-online-bundle "$PRIVATE/first-device/bundle"
```

If `enroll-local` says "This device could not be connected. device", the folder
is open to other users of this computer, which is usual on Ubuntu with its
default settings. Close it and repeat the same `enroll-local` command. The
invitation is still valid:

```bash
chmod -R go= "$PRIVATE"
```

Use the actual ID issued by the server. Successful enrollment removes the raw
invitation; remove any spare `.aegis-invite` copies too. Configure each desired
application for the local SOCKS listener and its private proxy credentials,
with proxy-side DNS. Read these locally from the private configuration/credential
store with `aegis-client socks-credentials --config <client.toml>`. See the
[SOCKS-only setup guide](socks-only.en.md) for the saved random port and migration.
Do not print secrets in diagnostics or put passwords in arguments. Test an
HTTPS page through that application and confirm the VPS exit. Other applications
keep their ordinary route. Stop with Ctrl-C. To update, stop, replace the binary
with the next verified compatible one, keep the bundle/identity/configuration,
validate and start again. To remove, stop, clear the application proxy settings,
have the administrator revoke the device, then remove its private local files
and binary. A pending redemption must resume with the saved identity/request;
do not rerun enrollment with new keys. See [enrollment and recovery](linux/install.md#enrolled-device-invitation).

**CLI, full-wide or an installed SOCKS service.** Follow the
[installed-device sequence](linux/install.md#enrolled-device-invitation): install
the exact passive client package, assess the host where required, prepare the
root-owned identity, inspect/redeem the invitation, then run that release's
administrative installer with the authenticated bundle. Use an explicit profile
matching the bundle. This is separate from the foreground command above.
[Start/check/disconnect](linux/install.md#enrolled-device-invitation), [update](linux/install.md#update-and-version-rollback),
[remove](linux/install.md#interrupted-installation-and-removal),
[recover](linux/recovery.md). Removal uses the reviewed purge coordinator;
do not force-remove packages or firewall rules to restore the network.

**VirtualBox and other VMs.** Install inside the guest to protect the guest;
protecting the host requires a host client. NAT needs a working Internet uplink;
host-only networking cannot reach the VPS by itself. The client assesses guest
adapters/MTU and uses only authenticated carriers present in the profile.
Read [VM guidance](linux/install.md#ubuntu-and-other-linux-guests-in-a-virtual-machine).
For **cloud-init** images follow [cloud preparation and boot policy](linux/install.md#cloud-images-with-cloud-init-full-wide-only)
before full-wide. SOCKS-only does not require disabling cloud-init. Keep console
access: cloud preparation changes provider boot/metadata behavior and may be
refused for an unreviewed image. Never bypass that refusal.

## macOS

Install the exact approved **notarized AEGIS app**, using the
[verified install procedure](../platforms/macos/install-and-enable.md#install-a-notarized-build).
Open the AEGIS menu → **Join with Invitation…**, select your `device.aegis-invite`
(full-wide profile), and approve the administrator dialog. Allow the system
extension, VPN configuration and content filter when macOS asks; the
[approval locations](../platforms/macos/install-and-enable.md#what-the-owner-has-to-approve)
depend on the macOS version. Choose **Connect**. Check a page/VPS exit and DNS;
follow [operation](../platforms/macos/operate.md) for status and disconnect.

Update with a newer approved notarized app through the same verified installer;
retain identity and repeat the checks. Remove with the
[packaged uninstall procedure](../platforms/macos/install-and-enable.md), including
the system-extension/filter approvals. Revoke a lost Mac from the server.
For rejected/used invitations, pending enrollment, approval waits or a closed
network use [troubleshooting](../platforms/macos/troubleshooting.md); keep the
existing identity while recovering. [Known limits](../platforms/macos/known-limits.md)
remain relevant to the exact installed build.

## Android

Android **works in real use on phones** and is a first-release platform.
Obtain the approved signed APK and its signing identity from the release
administrator; install it using Android's package installer, enabling that
source's install permission if Android requests it. Open AEGIS, use the
invitation import offered by that build and supply the invitation from your
server. Use its private file import when available; do not paste a token into
a browser, log or support ticket. Accept Android's VPN permission, connect,
and check an HTTPS page, DNS and the VPS exit on both Wi-Fi and mobile data.

Update with the approved newer APK with the **same signing identity**, preserving
app data. Disconnect in AEGIS; remove through Android Settings → Apps → AEGIS →
Uninstall and remove a retained VPN entry if present. Revoke a lost phone at the
server. If enrollment is pending, retain app data and resume; if the invitation
expired before use, request a new device invitation. Check VPN permission and
Android's background/battery restrictions when connections stop.
The app is maintained on a separate branch; this tree contains its
[JNI boundary and scope](../platforms/android/README.md), not the APK/UI source.
Exact screen names, invitation-format compatibility and signed-build acceptance
must be checked with that APK's release notes; they are not established by this
Linux CLI check.

## What is still awaiting release

There is no stable release. Linux Desktop's signed public delivery and installed
cycles on all four editions are still release gates; AlmaLinux's current
read-only RPM assessment can refuse before enrollment. An available package or
an implemented UI does not waive that refusal. macOS and Android each need
acceptance of the exact signed build. See [platform status](../../README.md)
and the acceptance register.
