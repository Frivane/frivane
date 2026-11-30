# AEGIS on Linux

AEGIS is your client plus the server on **your VPS**, not a central service.
Project relays are a temporary beta test stand, not an availability commitment.
Start with [your server → your device invitation → client](../self-hosted.md).
“Operator” below means you or the administrator you authorize for your VPS.

These instructions require an exact beta test artifact approved for the named
host, not a current stable-release support claim. Final lifecycle/native and
release acceptance remain open ([B-02](../../operations/beta-exit-roadmap.md#b-02),
[B-03](../../operations/beta-exit-roadmap.md#b-03),
[B-13](../../operations/beta-exit-roadmap.md#b-13)). AEGIS is
still a controlled beta: a file named `latest`, an unsigned source checkout, or
an old package is not an approved release. Obtain the release identity, trusted
verification pins, private access bundle and chosen profile through the
operator's authenticated channel before installing.

1. [Install, update, remove](install.md) explains the approved-input and
   client lifecycle, and how to disable cloud-init on a cloud image before
   explicit full-wide or an automatic full-wide or Redirect safe installation.
2. [Choose a mode](modes.md) describes application SOCKS, IPv4 redirect and
   full-wide capture.
3. [Diagnose and recover](recovery.md) covers refused installations, kernel
   updates, reboot and a closed foreign-policy guard.

The installer receipt for a standard root client is
`/var/lib/aegis-install/client/install-manifest.json`. Keep it private. It
identifies the installed version and selected profile; a successful command
without a matching receipt is not an accepted installation.

For a relay/server installation, use the separately supplied server facade and
operator procedure. A public client bundle is not a server package.
