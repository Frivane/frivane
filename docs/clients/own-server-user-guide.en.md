# Own server

> Superseded as an onboarding path. Use the [server guide](../users/server-guide.en.md)
> and [client guide](../users/client-guide.en.md). This retained reference includes
> earlier app windows. Android works in real use on phones; exact-build acceptance is separate.

**The product is your client plus your server on your VPS, not a central AEGIS
service.** Project relays are a temporary beta test stand without an availability
commitment. Your VPS authority issues invitations for your own devices. This
guide describes source/test behavior, not readiness on every platform.
See [VPS → invitation/bundle → client](../users/self-hosted.md) for the complete
CLI route without the project stand.

The default relay policy denies access to the VPS's own, private and cloud-metadata
addresses. Opting in to full egress is dangerous when you invite other people's
devices. Fresh installs identify the server by its IP address in the certificate
and send no synthetic DNS name; updates keep the existing certificates and profile
identity so enrolled devices keep working. A site with a private certificate
authority does not look the same as a publicly trusted website.

This reference describes source behavior and earlier app windows. Android works
in real use on phones; exact signed-build acceptance remains separate. Laboratory
results with a Mac and a VPS do not establish another build on your server.

The source package format carries an embedded signed server package and checks it
before transfer. The installer limits secret output and wipes the buffers it owns.
That does not prove deletion of every copy held by an SSH library, the interface,
the operating system or process memory.

## What to prepare

Fresh installs put enrollment and renewal on the relay address and port (TCP 443 by
default), on a separate per-install route. The issuer listens only on a private
loopback port (9445 by default). Fresh firewall rules open SSH, the relay TCP port
and, when the profile offers QUIC, the relay UDP port.

A server installed with the earlier layout keeps its public TCP port 9445 until an
explicit authenticated transition. An ordinary Update does not move it, so do not
close that port by hand. "Earlier layout" below means this case.

The VPS needs one of these systems, named this way in `/etc/os-release`:

- Ubuntu 22.04
- Ubuntu 24.04
- Ubuntu 26.04
- Debian 12
- Debian 13

Other versions, including Ubuntu 20.04 and 25.10, Debian 11, testing, and sid, are refused.

Source preflight recognizes x86_64/amd64 and aarch64/arm64 VPS hosts and selects the server package, independently of the UI device's CPU. This is not a tested compatibility matrix: check the architecture and payload of the exact app you use.

You need an SSH login. Root works. A normal user works when that user may sudo. If sudo asks for a password, sign in with a password: the form has no separate sudo password, and the app gives sudo the same password. A key login cannot answer a sudo password prompt. Either allow passwordless sudo for that user, or choose Password in the form.

The server already needs openssl, python3, and systemd. A normal Ubuntu or Debian image has them. The app does not install openssl or python3. The app does not check RAM.

The root disk `/` needs at least 1 GiB free. The threshold is the larger of 1 GiB and “three times the package size plus 256 MiB”. Use the actual package size, which is not fixed by this reference.

Ports. The form only asks for the SSH port, 22 by default. The app chooses the other two:

- 443 — protection, listened to by the program as the user `aegis-own-relay`;
- 9445 — connecting devices, listened to by a service as root on loopback only. In the earlier layout this port is public.

Those three ports must be different. Leave SSH on 22. If SSH is 443 or 9445, the install stops. On a fresh server, ports 443 and 9445 must be free: nothing is already listening there. A server this app already installed is using those ports, and a later run does not fail for that.

If the hosting panel has its own firewall, allow incoming TCP to the SSH port and to 443, and UDP to 443 if you use QUIC. Allow TCP 9445 only for a server with the earlier layout. The app does not change that panel. It only changes the rules on the VPS itself.

The address is a name or an IPv4 address, for example `vps.example.org`. Do not put the port in that field; the port has its own field. IPv6 does not fit in the address. A name must point at an ordinary IPv4 address. `0.0.0.0`, broadcast addresses, multicast addresses, and the network `198.18.0.0`–`198.19.255.255` are refused.

The login is 1 to 32 characters: letters, digits, a dot, an underscore, or a hyphen.

The password is not empty, has no line break and no zero byte, and is at most 1024 characters.

The key is the private key, not the file whose name ends in `.pub`. Ed25519, ECDSA (P-256, P-384, P-521), and RSA work, in the form `ssh-keygen` writes. If the key is encrypted, fill in the passphrase field. The form takes a password or a key.

## How to install

On update, `--carriers` is an equality assertion, not a profile migration:
changing the installed carrier or adding a previously absent macOS packet
section is refused before replacing the binary. Omit the flag or use the same
installed choice. A changed pinned profile requires the separate authenticated
lifecycle transition for all enrolled devices; do not remove a working CA to
bypass this refusal. Fresh installation can select its carrier normally.

1. Open Own server. On a Mac the menu item is Own server….
2. Fill in the address, the SSH port, the login, and a password or a key.
3. Press Install. The fields stay locked while the install runs.
4. Compare the fingerprint, as in the next section, and press This is my server. Cancel stops the attempt and changes nothing on the server.
5. Then five steps, one per screen: Connecting, Checking the server, Installing, Configuring protection, Connecting this device.

Checking the server only reads the system. If the system, the free space, the ports, or the rights do not fit, the install stops before any AEGIS file is written.

The owned UID egress backstop now requires `nft`, even with existing UFW or
iptables. If missing on a host with an existing firewall tool, setup refuses:
the owner must provision nft through controlled OS package maintenance, because
package service scripts may flush an active ruleset. It is not silently installed
over UFW/iptables. On a bare image without those tools, the existing OS-archive
prerequisite path remains available before binary upload. Existing connected-device
traffic, libc DNS exceptions, reload and rollback still need testing on a real
kernel.

If this installer already finished once, the app asks:

- Update — replace the program. The authority and the device list stay.
- Use as is — leave the program and only issue a new invitation.
- Cancel — change nothing.

A different AEGIS, installed by something other than this screen, is left untouched.

If an earlier attempt stopped and there is no finished server, the next install removes that unfinished trace and starts clean. It does not ask first.

## The server key fingerprint

The fingerprint is a short record of the key the SSH server presents. The app shows all of it: `SHA256:` and 43 more characters. That is how you see that you reached your VPS, and not some other machine in the middle.

The app accepts an ordinary server key of these kinds, in this order: Ed25519, ECDSA P-256, ECDSA P-384, ECDSA P-521, then RSA signed with SHA-512 or SHA-256. It does not accept the old RSA signature that uses SHA-1. It does not accept a certificate in place of a key: press Cancel in that case.

Take the real fingerprint from the hosting panel’s console (the server screen in the browser), or from the first SSH session you already opened from a computer you trust. On the server, run:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

If that file is missing, run the next command, and then the third:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub
```

The console line is a number, then `SHA256:…`, then the key’s name and the type in parentheses. Compare the `SHA256:` part with the app. A `=` at the very end of the console record can be ignored: the app does not show it. Every other character must match.

When it matches, press This is my server. The first comparison waits about three minutes. After that the attempt stops, and you can start it again.

When it does not match, press Cancel. The connection ends, and nothing is installed.

If this address was confirmed before and the fingerprint is the same, the app does not ask again. If the fingerprint is different, the app stops, keeps the old fingerprint, and does not ask you to accept the new one. That is intentional: the server may have been replaced, or its keys changed because the system was reinstalled. The new fingerprint cannot be accepted over the saved one.

After you yourself reinstall the VPS, you can forget the saved fingerprint and compare the new one. On a Mac, quit the app and delete `Library/Application Support/AEGIS/own-server.json` in your home folder. Open Own server again and compare the new fingerprint in the host console before you press This is my server. Delete that file only when you reinstalled the system yourself and read the new fingerprint from the console yourself.

## What the app installs

Your login, your login key, and the SSH setup stay. The app does not rewrite them.

It creates a service user `aegis-own-relay`, with no shell login, and a group `aegis-own`.

Directories:

- `/opt/aegis-own` — the program;
- `/etc/aegis-own` — settings, certificates, and firewall rules;
- `/var/lib/aegis-own` — state and the device list.

Services, started again after a reboot:

- `aegis-own-relay.service` — protection on port 443;
- `aegis-own-authority.service` — connecting devices, on loopback port 9445;
- `aegis-own-registry-refresh.service` and `aegis-own-registry-refresh.timer` — refreshing the device list;
- `aegis-own-firewall.service` — the same firewall rules after the machine boots.

The firewall on the VPS itself. When UFW is already on, UFW decides. The app does not install the `inet aegis_own` table and does not install a chain that drops other TCP: in UFW that drop is final and would cancel the administrator's allows, including SSH and a web site. The app does not open SSH either. Before it writes anything, it checks that UFW already allows this session's SSH port from the address that connected. If not, the install stops with no writes and tells you to run `ufw allow <port>/tcp`, where the port is this session's port. The app itself only asks UFW to allow relay port 443 (TCP, and UDP when the profile offers QUIC), and TCP 9445 in the earlier layout. Those allows are marked `aegis-own` in `/etc/ufw/user.rules` and `user6.rules`. Removal deletes only those rules. Every other UFW rule stays. `ufw reload` after removal loads that previous set.

When UFW is off or not installed, the previous behavior stays. If the `nft` command is present, the app adds the table `inet aegis_own` and does not edit `/etc/nftables.conf`. That file flushes every rule when it loads, and a package update can put the stock file back. If `nft` is absent and the kernel holds no packet filter table at all (as in the Debian 13 cloud image), the app installs the `nftables` package and then writes the `aegis_own` table. If `nft` is absent and some table already exists, or UFW or firewalld is installed, the app stops with `packages_unavailable` and does not call apt: install `nftables` yourself.

When UFW is off or absent, the rules allow new TCP only to the SSH port of this session, the SSH port from the form, and port 443; in the earlier layout also 9445. If something in front of the server forwards the connection, the session port can differ from the port in the form: the app keeps both open so you are not locked out. Connections that are already open, and the machine talking to itself, are also allowed. Other new TCP is closed. UDP, including DHCP, is not closed. When UFW is on, that drop is not installed: your UFW decides what else is closed.

The `nftables` package, when the app installed it, belongs to the system. Removing AEGIS does not remove that package. Packages that were already part of the distribution stay as well.

Certificates are created on the server. An ordinary update preserves the CA;
the current common public leaf is renewed by `aegis-own-leaf-renewal.timer`.

## What stays on the device

The saved record does not contain the password, the private key, the passphrase, or the invitation text.

On a Mac, after success, the app writes `Library/Application Support/AEGIS/own-server.json` in your home folder. It has five fields: the address, the SSH port, the login, the fingerprint, and the device id. The id looks like `own-` plus sixteen hex characters. Other users of that Mac cannot read the file.

After success the screen remembers the fingerprint and the device id. The password and the key are already wiped. In this tree the file `own-server.json` is written by the Mac window. There is no phone file of that name here. The phone screen follows the same model: the login secret is not saved.

Update server, Invite a device, and Remove server each need SSH entered again. The app does not keep that access between those actions.

## When the install finishes

The screen says The server is installed and shows the device id. The server on the VPS is running at that point.

If the installer finished with a warning, that success line stays and a warning is shown as well, before this Mac joins. When the registry refresh timer did not start, the warning says the invitation is saved and the device policy expires in one hour, and it asks you to retry the registry update and check the timer. When certificate renewal did not start, it asks you to choose Update and check the timer. The warning does not include the server address, the password, the key, or the invitation.

Connecting this device is the step that issues an invitation for a device. The invitation lasts 24 hours, works once, and the server wipes its copy immediately. The text comes back to the app.

After build 58, the Mac source packages the result as a private `.aegis-invite`
under `~/Library/Application Support/AEGIS/own-server/` (directory 0700,
file 0600), then invokes the same enrollment as **Join with Invitation…**.
Successful enrollment removes that file; failure keeps it for authenticated
resume. `own-server.json` never stores the token. Build 58's lost-invitation
behavior is historical, not the current source path.

## Update the server

The Server section is visible once this device has installed its own server.

Update server opens the form again. Enter SSH again. The app replaces the program, writes the firewall rules again, and restarts the services. The authority and the list of devices that already joined stay. The password and the key are wiped again afterwards.

## Invite another device

Invite a device opens the form again. Enter SSH again. The program, authority
and existing firewall rules are unchanged. Rust generates a new32-byte CSPRNG
invitation locally; management SSH sends only its SHA-256 for24-hour single-use
registration and returns a hash acknowledgement, never the bearer token.
An older installed server without the hash-only command must first be updated
using a compatible package. There is no fallback to plaintext SSH issuance.

The other device accepts an invitation the same way as any other: Paste link, Scan QR, or Open file. Hand over the text or the file in person. The same text does not work a second time. When the 24 hours are over, issue a new one from the same item.

After build 58, the Mac source saves `AEGIS-DEVICE_ID.aegis-invite` in Downloads
(mode 0600, no overwrite) and shows its path. Transfer that file privately to
the other device. Pressing Invite again issues another invitation; it does not
recover a previous token.

There is no separate right to invite without SSH. Every invitation is a freshly entered login. The password therefore does not stay in the app, and another app on the phone cannot issue invitations by itself.

## Remove the server

The first press of Remove server only asks you to confirm. The button changes to Remove server now. Nothing on the server is deleted yet.

The second press connects by SSH and removes AEGIS. The password and the key have already been wiped, so enter them again before that second press. Without them the app stops and asks for a password or a key, and the server stays.

The current Mac source requests SSH credentials for confirmed removal.
The earlier build-58 hidden-login failure is historical; if your installed
build still exhibits it, obtain an approved update or use the pinned CLI path
in the server guide.

When removal finishes, the VPS loses:

- the AEGIS services and their files, including the firewall service;
- the `aegis_own` table or the `AEGIS_OWN_IN` chain, when either was installed;
- UFW rules marked `aegis-own` in `user.rules` and `user6.rules`; every other UFW rule stays;
- the directories `/opt/aegis-own`, `/etc/aegis-own`, and `/var/lib/aegis-own` — the program, the certificates, the device list, and the state;
- the user `aegis-own-relay` and the group `aegis-own`.

What stays:

- your login, your login keys, and SSH itself;
- the `nftables` package, if this app installed it;
- openssl, python3, and the other system packages.

On a Mac, `own-server.json` is deleted after a successful removal. If removal never reached the server, the file stays.

## If the install stops halfway

An unfinished first install removes its services, rules, and directories. The next run sees a clean machine. The `nftables` package stays if it was installed: it belongs to the system.

If a finished server was already there and an update stopped halfway, the previous program is put back, the authority stays, and the services are started again.

If the trace itself cannot be removed, the app says so separately. Try again. While there is no finished state, the next run tries to remove the unfinished trace again.

## Error codes

The error code does not change with the language. The sentence under it follows the app’s language. The app may add a short detail after the sentence: a port number, a system name, or how many bytes are free. That detail does not contain the password, the key, or the invitation.

| Code | Text in the app | What to do |
| --- | --- | --- |
| `empty_host` | Enter the server address. | Enter a name or an IPv4 address. No port in this field, no spaces, and no IPv6. |
| `bad_port` | Use a port from 1 to 65535. The SSH, protection, and device ports must differ. | Leave SSH on 22. Ports 443 and 9445 are used for protection and for connecting devices. The name must point at an ordinary IPv4 address. |
| `empty_user` | Enter the login. | Enter the SSH login: letters, digits, a dot, an underscore, or a hyphen, up to 32 characters. |
| `auth_missing` | A password or a private key is required. | Fill in one of the two. |
| `auth_ambiguous` | Provide either a password or a private key. | Choose Password or Key. The app does not accept both at once. |
| `key_invalid` | The private key could not be read. | Paste the private key or choose its file. A `.pub` file does not work. An empty file, or a file larger than 256 KiB, does not work either. |
| `key_encrypted` | The key is encrypted. Enter its passphrase. | Fill in the passphrase and try again. |
| `key_passphrase` | The key passphrase was rejected. | Enter the passphrase again. It must not contain a line break. |
| `key_unsupported` | This key type is not supported. Use Ed25519, ECDSA, or RSA. | Use a key of one of those types. |
| `host_key_rejected` | Connection cancelled: the server key was not confirmed. | Start again. Press This is my server only after you have compared the fingerprint in the host console. If the saved fingerprint is damaged, forget the server record, as in the fingerprint section, and compare the new one. |
| `host_key_mismatch` | The server key does not match the saved fingerprint. Connection stopped. | Stop. The app will not offer to accept the new key. Check the machine in the host console. Forget the saved fingerprint only after you yourself reinstalled the VPS. |
| `host_key_unconfirmed` | Confirm the server key fingerprint, then connect again. | Compare the fingerprint and press This is my server. Cancel, and a wait that runs out, leave the install unstarted. |
| `host_key_certificate` | The server offered a certificate instead of a key. That connection is refused. | Press Cancel. An ordinary server key is required, not a certificate. |
| `connect_failed` | Could not connect to the server. | Check the address, the SSH port, and that the VPS is on. A name that does not resolve, and a port that does not answer, use this same sentence. The usual wait is about 20 seconds. |
| `auth_failed` | The server rejected the password or key. | Check the login and the password. For a key, the matching public half must already be on the server. The app does not install your key there. |
| `sudo_required` | Sign in as root, or as a user who can sudo. | Change the login to root, or to a user who is allowed to sudo. |
| `sudo_password_required` | sudo needs a password. Sign in with a password, or allow passwordless sudo. | The form has no separate sudo password. Sign in with a password, or allow sudo without a password for this user. |
| `sudo_failed` | sudo rejected the password. | This is the same password as the login. Check it. |
| `os_unsupported` | Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12, or Debian 13 is required. | Install one of those systems. Next to the sentence, the app may show what it actually saw. |
| `arch_unsupported` | This app has no package for the server's architecture. It needs x86_64 or aarch64. | Use a 64-bit Intel/AMD or ARM server. The app already carries both packages and chooses. This error means the server is a different architecture, and no AEGIS files were written. The word after the sentence is what the server called its processor. |
| `systemd_required` | The server needs systemd, which is how Ubuntu and Debian run services. | Use a normal VPS whose services are started by systemd. A container without systemd does not work. |
| `disk_full` | The server does not have enough free disk. It needs at least 1 GiB. | Free space on the root disk `/`. The number after the sentence is how many bytes are free now. |
| `port_busy` | A required port is already in use. | The number after the sentence is 443 or 9445. Free that port. A web server on 443 is using it. A server this app already installed is not reported this way. |
| `tool_missing` | The server is missing openssl or python3. Install them from the system packages. | Install the missing one from the Ubuntu or Debian packages and try again. The app itself installs only `nftables`, and only when it is absent and the server has no firewall rules. |
| `packages_unavailable` | Could not install the nftables package on this server. | In the host console, update the system packages and install `nftables`, then try again. This refusal writes no AEGIS files. A half-installed `nftables` is removed by the app. |
| `existing_choice_required` | AEGIS is already installed. Choose update, or leave it as it is. | Choose Update or Use as is. The same sentence also appears when Invite a device is used on a server that has no finished install yet: install the server first. |
| `existing_cancelled` | Installation cancelled. | The server was not changed. Start again if you still want to. |
| `unmanaged_install` | Another AEGIS install is present. This installer will not change it. | This is a different AEGIS install. This screen does not update it and does not remove it. |
| `package_invalid` | The server package is damaged. | Nothing was sent to the server. Install the app again. The Mac window may say the same thing in other words: The server package is not in the app. |
| `package_signature` | The package signature could not be confirmed. | Nothing was sent to the server. Install the app from a source you trust. |
| `package_arch` | The package architecture does not match this server. | The program file inside the package was not built for this server. Install the app again. Choosing the architecture is not your task: the app itself takes the package for the VPS processor. |
| `remote_failed` | The installer on the server stopped. | Try again. An unfinished first run removes its own trace. The words after the sentence name the step: a command on the server, the invitation, a service that did not start, a missing certificate during an update, or a program that did not match. |
| `ufw_ssh_not_allowed` | Could not confirm that UFW permits this SSH session. | No files were written. The details name the cause (a deny before the allow, an allow limited to an interface or address, no allow, a custom `before.rules` rule (any table) that may block SSH (the rule is shown), `IPV6=no` for an IPv6 session) and a command: `ufw insert 1 allow from <your address> to any port <port> proto tcp`, `ufw prepend …` for IPv6, or `ufw allow from …` when there are no rules yet. Resolve an unknown socket or status first. |
| `update_registry_incompatible` | The registry is incompatible with the previous server. | A format change requires explicit migration. If validation with the restored binary failed, do not start services manually: the journal and backups were retained. |
| `update_profile_changed` | The update profile/compatibility check failed. | Follow the app's advice: incompatibility or an incomplete plan cannot be fixed by simply retrying; there is no automatic configuration migration. A late refusal may follow a package reservation, registry epoch and P0 journal write: first inspect `aegis-server own-server owner-update-status`. `owner-update-recover` restores saved P0; it does not migrate configuration. An old reply without a stage tag does not confirm an unchanged server. Do not reset security floors. |
| `legacy_journal` | A legacy journal has backups without checksums. | Recover manually or explicitly confirm server removal. Repeating Update will not repair the journal. |
| `commit_applied` | The changes are already applied, but finalization or response delivery failed. | Do not roll back the server. Reuse it to obtain a new invitation. |
| `state_recovery_failed` | The server could not record the state of an earlier update: its disk is full or read-only. | This attempt applied nothing; the previous configuration is still running. Free space on the server's `/` and try again. This is not "installed". |
| `busy` | An AEGIS install, update or removal is already running on the server. | Nothing was written. An earlier attempt is still running on the server (up to 10 minutes after a dropped connection). Wait up to 10 minutes and try again. |
| `run_superseded` | Another AEGIS install or update started on the server after this attempt. | This attempt changed and rolled back nothing. Wait for the other one to end and try again. |
| `commit_timeout` | The server did not answer in time; the install may still be finishing there. | The app says this, not the server. Wait up to 10 minutes and retry; while the earlier attempt runs, a retry reports `busy`. |
| `rollback_failed` | The unfinished install could not be removed. | Try again. While there is no finished server, the next run tries again to remove the unfinished trace. |
| `enroll_failed` | This device could not be connected. | The server may already be installed. Try again. If the server is already there, open Invite a device and wait until the app shows the invitation. |
| `confirmation_required` | Removing the server requires confirmation. | Press Remove server, then Remove server now, and enter SSH before the second press. |
| `password_invalid` | The password is empty, too long, or contains a forbidden character. | Enter the password as one line, shorter than 1024 characters, with no line break. |
| `internal` | Internal installer error. | Try again. If the sentence stays, install the app again. This error usually stops before any file is written on the server. |

Several names from the server are shown with the same `remote_failed` sentence: `not_root`, `command_failed`, `digest_mismatch`, `invite`, `service_not_active`, `profile`, `request`, `usage`, `decision`, `not_installed`, `certs_missing`, `ca_algorithm`, `package_hash`. Read the word after the sentence.

The Mac window can also say The provision library is not next to the app. That is not the server. Install the app again.

## What the app does not do

- It does not install any system other than Ubuntu 22.04, 24.04, and 26.04, and Debian 12 and 13.
- It does not install a 32-bit server, or any other architecture.
- It does not run without systemd.
- It does not accept IPv6 in the address field, and it does not accept a certificate in place of the server key.
- It does not accept the old SSH signature that uses SHA-1, CBC ciphers, or ChaCha20-Poly1305. The ordinary SSH of Ubuntu 22.04, 24.04, and 26.04 and of Debian 12 and 13 works.
- It does not let you choose ports 443 and 9445 in the form. Only the SSH port is yours to change, and it must not be either of those two.
- It does not sign in without root or sudo, and it has no separate sudo password field.
- It does not keep the password or the key for next time.
- It does not invite another device without SSH entered again.
- It does not remove the `nftables` package, and it does not check how much RAM the server has.
- It does not change a different AEGIS install.
- It does not download the server program: the program is already in the app.
- It does not open ports in the hosting panel. You open them there if that panel blocks them.
