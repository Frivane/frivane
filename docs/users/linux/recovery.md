# Diagnose and recover a Linux client

Recovery concerns your client and the server on **your VPS**; there is no
central AEGIS service to restore it for you. Project relays are a temporary
beta test stand. Keep your own [server/authority and device records](../self-hosted.md).

Begin with read-only checks. Save the exact failed command's exit code, release
identity, time and bounded receipt under a new attempt name. Check the current
service and network state before another install, reboot or purge:

```sh
sudo systemctl --no-pager status aegis-client.service aegis-auto-guardian.service
sudo journalctl -b -u aegis-client.service -u aegis-auto-guardian.service --no-pager
sudo test -f /var/lib/aegis-install/client/install-manifest.json
```

Logs and receipts can contain private endpoint or identity details. Keep the
raw files in the operator's protected channel; share only a sanitized refusal
code and exact release identity in a public report.

| What you see | What it means and what to do |
| --- | --- |
| `reboot_required_kernel_changed` (exit 75) | The default boot kernel changed while another kernel is running. Stop the install, schedule a normal reboot through the operator's host procedure, and recheck the running/default kernel and guard before retrying. If it persists, the boot image or initrd needs operator assessment. |
| `cloud_init_early_network_unverified` (exit 78 from the boot assessor) | cloud-init components are present without the reviewed disable marker, their boot state is unproved, or configuration enables ephemeral DHCP. Cloud-init **disabled by the generator** because no datasource was found is deliberately not the reviewed marker profile: presence does not prove activity, and `datasource unknown` is not evidence of activity or safe absence. The detail now names presence without the disable marker instead of asserting `active`. The same check still refuses explicit full-wide and automatic `full-wide-tun`/`wide-redirect-safe`; it does not admit an extra platform or profile. Use the reviewed cloud-init/networkless boot procedure in [install](install.md), with independent console access and a normal reboot, then retry. The marker alone is insufficient: missing/removed/rolled-back boot ownership still refuses with `cloud_init_switch_root_unverified`. Only the exact versioned profiles in the install guide can admit it; Debian 12 cloud-init 22.4 is not a reviewed marker profile. |
| `cloud_init_disabled_profile_unproved` (exit 78) | A cloud-init disable marker exists, but this boot does not prove the reviewed disabled profile: for example the marker is a link, on another filesystem or created after this boot started, or a cloud-init unit is edited, masked, has a drop-in, ran in this boot or is not the stock layout. Do not edit units or the marker to pass the check. Restore the stock units, recreate the marker with the documented `install` command if it is wrong, reboot normally and retry. |
| `owned_boot_package_unreviewed` (exit 78) | Action `use_reviewed_boot_package_versions`. The installed boot packages are not in the reviewed set. Nothing was changed. Restore the reviewed dracut or initramfs-tools versions from the install guide and retry. Do not edit files to pass this check. |
| `owned_boot_profile_unproved` (exit 78) | Action `restore_reviewed_owned_boot_profile`. The owned boot image did not prove the reviewed profile. Nothing was changed. Restore or re-apply the reviewed boot policy, reboot, and retry. Do not edit the image or its ownership to pass this check. A missing file, a file the check cannot open because of permissions, an owner the check does not trust, an assessment timeout, or an unfinished proof is this refusal. A disk or other read error is `owned_boot_read_failed`, not this one. |
| `owned_boot_read_failed` (exit 78) | Action `repair_boot_image_read`. The owned boot image or profile could not be read. Nothing was changed. This is a read failure, not a profile mismatch. Repair the disk or the file that could not be read, then retry. Do not edit the image to pass this check. |
| `foreign_policy_drift` | A firewall, route, unit or boot-policy readback no longer matches the sealed owner. Traffic stays closed; after a reboot the network manager does not start (`explicit recovery required`). Preserve the receipt and the monitor journal. On an enrolled device (explicit full-wide role), recover locally without network with `aegis-ubuntu-uninstall.sh purge` (see [Recover a blocked device locally](install.md#recover-a-blocked-device-locally)); otherwise ask the operator for the authenticated recovery transaction. Do not clear the marker, flush nft/UFW or restart repeatedly. |
| Capture readiness or relay TLS refusal | Check the approved relay identity, current CA, reachability and package/bundle generation. A stale CA or unreachable relay is a failed installation, not permission to bypass the guard. |
| Passive/rotation refusal after an interrupted update | Preserve old and new receipts. The predecessor guardian may be intentionally holding denial. Use the operator's protected abort, resume or purge-and-fresh plan; never manually replace a guardian or its unit. |

After a successful reboot, inspect the installed manifest, guard and service
again. Verify actual application TCP and DNS and the UDP/IPv6 legs declared by
the selected profile. If the service is running but traffic is denied, treat
that as an unresolved guarded failure until the operator confirms the reason.
For remote hosts, keep independent management access and a timed rollback
before any authorized live repair.

## Admission failed before or after invitation redemption

For a new full-wide enrolled device, run the read-only command from the verified
prebuilt administrative release **before** the identity and invitation steps:

```sh
sudo bash /trusted/aegis-release/install.sh client --assess-only --bundle /root/aegis-access/public-bundle --profile full-wide-tun
```

It reads the public bundle and current host/boot state, not an invitation or
identity. It makes no installation/guard changes and gives no reusable approval:
the real installer must repeat admission. Preserve the typed refusal code;
outer installation error handling can also report a generic failed phase.
The read-only command refuses an RPM boot-inspection path with exit2 before its
database query; this does not change normal installation's boot criteria. Both
cloud refusal handlers, including `cloud_init_switch_root_unverified`, suppress
their AEGIS journal datagram only in assessment mode.

If `device redeem` already succeeded and the subsequent installer refused, keep
the exact protected identity, key, certificate and public profile. The spent
invitation is not restored, but no replacement is needed for that admission
failure alone. After repairing the system, repeat the assessment above and only
the original installer command with the same device ID/identity. Do not redeem
again, delete the identity or prepare a new key. If redemption was ambiguous,
resume the saved `device redeem` request without `--invitation-file`, not a new
invitation. Revoked, lost or irrecoverably expired identities need the operator's
separate recovery procedure; a prior preflight success does not override it.

## Boot policy without its owner manifest

`apt remove` or `apt purge` of `aegis-client` refuses with `boot policy material
remains without its owner manifest` when files of the networkless boot policy
exist but `/var/lib/aegis-install/boot-backup/manifest.json` does not. The
package, its helper and the device guard are unchanged. Kernel hooks of that
policy cannot run without the manifest either, so do not update kernels yet.

1. If you have a backup of the manifest, restore it exactly (root, mode
   `0600`), then run `initrd-policy uninstall` from the matching release bundle
   and remove the package again.
2. Otherwise, from the console: move the listed policy files aside to a
   root-only directory outside `/etc`, `/usr/lib/dracut` and `/var/lib/aegis-install`
   (`/etc/dracut.conf.d/99-aegis-no-initrd-network.conf`,
   `/usr/lib/dracut/modules.d/99aegis-initrd-gate`,
   `/etc/kernel/postinst.d/zy-aegis-initrd-assess`,
   `/etc/kernel/postinst.d/00-aegis-initrd-space`,
   `/etc/default/grub.d/99-aegis-initrd-refusal.cfg`,
   `/etc/initramfs-tools/hooks/zz-aegis-classic-network-policy`,
   `/var/lib/aegis-install/initrd-classic-source.json`,
   `/usr/lib/aegis/initrd-policy`, including
   `aegis_initrd_policy.py`, `aegis_initrd_classic.py`,
   `aegis_auto_foreign_policy.py` and `aegis_auto_ufw_pins.json`), regenerate the
   ordinary images with `sudo update-initramfs -u -k all` and `sudo update-grub`,
   and check that no image still contains `etc/aegis-initrd-id`
   (`lsinitrd` on 26.04, `lsinitramfs` on 24.04).
3. Reboot once. Only after that boot succeeds, move the private copies in
   `/var/lib/aegis-install/boot-backup` and any `/boot/*.aegis-*` file to the
   same root-only directory, then remove the package again. Keep those copies
   until you no longer need the original images.
