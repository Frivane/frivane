# Own server: how to install AEGIS on your own VPS from a Mac

[English](own-server-guide.md) · [Русский](own-server-guide-ru.md)

> The former entry point; below is kept the UI reference of older builds. Start
> with the [server guide](../../users/server-guide.ru.md) and the
> [client guide](../../users/client-guide.ru.md).

AEGIS provides no central service: the client works with your server on your
VPS. The project's relays are a temporary beta test stand, not part of the
product and not a promise of availability. Credentials and invitations belong
to the owner of the VPS. The independent CLI path and the remaining gates are
[here](../../users/self-hosted.md); this UI guide does not close
B-06.

This guide is for those who already have their own VPS and want AEGIS to
install its server on it by itself. Everything is done from the AEGIS menu on
the Mac. On the server, you only need to do one thing by hand: look up the
fingerprint of its key in the host console.

A detailed reference on all error codes and on what exactly changes on the
server is in [docs/clients/own-server-user-guide.md](../../clients/own-server-user-guide.md).

The menu and window labels below are the ones the English menu of the Mac app
shows. The app shows its name in them as "Frivane".

> **Which build you need.** In build 58, the "Own Server…" window installs the
> server but does not connect this Mac to it: the invitation is lost, and
> "Remove server" from the "Server" screen goes through without a password. A
> fix in source does not mean the next build is already accepted: you need the
> exact approved delivery and a verified Mac→own-server connection, not just a
> number greater than 58
> (B-06).

## 1. What the VPS needs

- **System**: Ubuntu 22.04, 24.04 or 26.04, Debian 12 or 13. The app rejects
  other versions.
- **Processor**: an ordinary 64-bit Intel/AMD (x86_64, amd64) or ARM (aarch64,
  arm64). The app carries the server for both and chooses by itself.
- **Rights**: sign in as `root` or as a user who is allowed `sudo`. There is no
  separate field for the sudo password; more on this below.
- **Space**: at least 1 GiB free on the `/` disk.
- **Programs**: `openssl`, `python3` and `systemd`. An ordinary Ubuntu and
  Debian image already has them.
- **Ports**: SSH/TCP (usually 22), TCP 443 and, for QUIC, UDP 443. On a new
  installation, enrollment and renewal also go through 443; the issuer listens
  on **127.0.0.1:9445**, so do not open it in the host panel. Both local TCP
  ports must be free; QUIC also needs a free UDP 443. An installation with the
  old public 9445 keeps that port until an explicit profile migration; an
  ordinary update does not move it. The owner configures the firewall in the
  host panel.
- **UFW** must already allow the SSH of this session. The installer keeps
  foreign permissions and adds only its own marked rules; for a new
  installation, the public enrollment port needs no separate 9445 rule.
- **Old devices.** The profile of a new server with QUIC is understood only by
  AEGIS builds with this fix (CHG-2026-11-12-07). A device with an old build
  will not join such a server: update AEGIS on it. If you need a server for old
  builds, install it without QUIC: tick **TCP only (no QUIC)** in the window
  (section 3).
- **Mac to your own server.** The macOS extension brings up the tunnel only
  with a profile that has a section for Mac. The profile of a server installed
  by a build with the fix CHG-2026-11-12-09 carries it, with QUIC and with "TCP
  only". A server installed earlier does not carry the section, and "Update
  server" does not add it (otherwise connected devices would lose renewal):
  remove such a server and install it again (section 5), then invite the
  devices again.
- **DNS.** When the Mac is connected, your server asks names from the shared
  public resolver `9.9.9.9` (Quad9) set in the source profile, not from a
  central AEGIS DNS service. The Mac does not open this address directly: the
  query goes inside the protected connection.

## 2. Password or key

The window has a **Password / Key** switch.

**Password** is the simplest option.
- It suits `root` with a password.
- It suits an ordinary user from the `sudo` group, even if sudo asks for a
  password: the app gives sudo the same password that was used to sign in.

**Key** is for when you sign in to the VPS with an SSH key.
- A **private** key is needed (usually `~/.ssh/id_ed25519`), not the `.pub`
  file. Ed25519, ECDSA and RSA work. Paste the key text into the field or click
  the file chooser button.
- If the key is protected by a passphrase, type it into the **Key passphrase,
  if any** field.
- The public half of the key must already be on the server in
  `~/.ssh/authorized_keys`. The app does not put it there.
- Important: when signing in with a key, **sudo must work without a password**
  (this is how the `ubuntu` user is usually set up at hosts), or sign in as
  `root`. If sudo asks this user for a password, choose the **Password**
  variant.

The password, the key and the passphrase are used once. The app does not save
them, erases them from memory right after the installation, an error or closing
the window, and does not write them to any logs. For "Update server", "Invite a
device" and "Remove server" you need to enter them again.

## 3. Installation

First set up AEGIS on this Mac by the ordinary guide
([friends-guide.md](friends-guide.md), steps 1 and 2.1–2.2): the network
extension and leak protection. An invitation file is not needed for your own
server: the step "Joining with an invitation" can be skipped.

1. Shield menu → **Own Server…**.
2. Fill in the **server address** (IPv4 or a name, no port), the **SSH port**
   (22), the **login** and the password or key. Tick **TCP only (no QUIC)** only
   if UDP 443 on the VPS is already taken by another server or you need a
   server for old AEGIS builds: without it, the server offers QUIC and itself
   falls back to TCP when UDP is closed on the way.
3. Click **Install server**.
4. The window shows the **server key fingerprint**: a `SHA256:` string and 43
   more characters. Do not click anything until you have compared it (section
   4). If it matches, click **This is my server**. If it does not match, click
   **Cancel**: nothing is installed on the server.
5. Then five steps: "Connecting", "Checking the server", "Installing",
   "Configuring protection", "Connecting this device". The app sends about 16
   MB to the server, and the installation itself takes a few seconds: usually
   everything takes less than a minute, longer on a slow connection. At the
   step "Checking the server", the app only reads the system; if something does
   not fit, it stops without having written anything.
6. At the end, the window says **"The server is installed. This Mac is joining
   it."**, and AEGIS immediately starts joining this Mac, as with an invitation
   file: macOS asks for the **administrator password** of this Mac. Enter it.
   If the installer finished with a warning, the window shows it before this
   joining and does not remove the success line. The registry refresh timer did
   not turn on: the invitation is saved, the device policy expires in an hour;
   repeat the registry refresh and check the timer. The certificate renewal did
   not start: choose **Update server** and check the timer. The warning text
   contains no address, password, key or invitation.
7. When **"You joined Frivane"** appears, add the VPN configuration if AEGIS
   asks (step 2.4 of the ordinary guide) and choose **Connect** in the menu.

If joining did not succeed, the invitation for this Mac stays in
`~/Library/Application Support/AEGIS/own-server/`. Repeat through the menu
**Join with Invitation…** with this file before a day passes, or issue a new
one with **Invite a device**.

## 4. How to compare the fingerprint

The fingerprint shows that you reached your own VPS and not someone else's
machine in the middle of the path. Take it **not from an email and not from a
chat**, but from the console in the host panel (the server screen in the
browser):

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

The output has a piece `SHA256:…`. It must match the AEGIS window character
for character (the `=` character at the very end can be ignored).

AEGIS remembers the confirmed fingerprint. Next time it does not ask, and if
the server key is suddenly different, it stops with the error "The server key
does not match the saved fingerprint. Connection stopped." This may mean
substitution: do not continue. If you yourself reinstalled the system on the
VPS, delete the file `~/Library/Application Support/AEGIS/own-server.json` and
go through the installation again, comparing the fingerprint in the console
again.

## 5. What next: the "Server" section

When the server is in place, the **Own Server…** window opens on the
**Server** section with three buttons. Each asks you to enter the SSH access
again.

- **Update server**: replace the program on the server with the one that is in
  this app. Connected devices stay. The profile does not change in this case: a
  server installed before QUIC stays TCP-only, and one installed before the
  section for Mac stays without it, otherwise already connected devices could
  not renew their access.
- **Invite a device**: issue an invitation for another device. The file
  `AEGIS-own-….aegis-invite` appears in the Downloads folder. It works once and
  for about a day. Send it only to the person you invite; on another Mac it is
  opened through **Join with Invitation…**.
- **Remove server**: opens the SSH form. Enter the access and click **Remove
  server now**. Nothing is deleted before that click. The services, the
  certificates and the AEGIS rules are removed; your login, keys and SSH stay,
  and so do the other UFW rules. If UFW was on, after removal a window "Server
  removed: firewall warnings" appears with English lines like `removing AEGIS
  allow 443/tcp` or `443/udp`: this is a report of the removed permissions for
  443 and 9445, not an error.

## 6. If something does not work

| What it says | What to do |
| --- | --- |
| Could not connect to the server. | Check the address, the SSH port and that the VPS is on. Check the firewall in the host panel. |
| The server rejected the password or key. | Check the login and the password. For a key, the public half must be on the server in `authorized_keys`. |
| The key passphrase was rejected. / The key is encrypted. Enter its passphrase. | Enter the passphrase of the key. |
| sudo needs a password. Sign in with a password, or allow passwordless sudo. | You signed in with a key, and sudo asks for a password. Choose "Password" or allow sudo without a password. |
| sudo rejected the password. | This is the same password as the login. Check it. |
| Sign in as root, or as a user who can sudo. | This user is not allowed sudo. Sign in as root or with another login. |
| Ubuntu 22.04, Ubuntu 24.04, Ubuntu 26.04, Debian 12, or Debian 13 is required. | Reinstall the VPS with one of these systems. |
| A required port is already in use. | Free 443 or 9445 (often 443 is taken by a web server). |
| The UDP port needed for QUIC is already in use on the server… Port: 443 | Free UDP 443 (another QUIC/HTTP3 server) or tick "TCP only (no QUIC)" and click "Install server" again. Nothing has been written to the server yet. |
| The Mac joined, but "Connect" does not bring up the tunnel | The server was installed by a build before CHG-2026-11-12-09: its profile has no section for Mac. Remove the server and install it again (section 5). |
| Could not confirm that UFW permits this SSH session. | Run in the console the command the app shows (usually `sudo ufw allow 22/tcp`) and repeat. |
| Confirm the server key fingerprint… / Connection cancelled | Compare the fingerprint (section 4) and click "This is my server". |
| The server key does not match the saved fingerprint. | Stop and check the server in the host console (section 4). |
| AEGIS is already installed. | Choose "Update" or "Use as is". |
| An AEGIS install, update or removal is already running on the server. | Wait up to 8 minutes and repeat. |
| The installer on the server stopped. | Repeat. An unfinished installation removes its own trace. |
| Joining did not finish | Repeat **Join with Invitation…** with the saved file (section 3). |

If the error repeats, send the person who helps you with AEGIS the text of the
error and the diagnostics (shield menu → **Copy Diagnostics**). Do not forward
the password, the key or the invitation to anyone.
