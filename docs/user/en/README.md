# AEGIS for people who were invited

[English](README.md) · [Русский](../ru/README.md)

AEGIS is a client and a server on your VPS; there is no central AEGIS service
and none is planned. The project's relays work as a temporary beta test stand,
with no availability promises. In the product model, the person who invited
you is the owner of your VPS/CA, whom you trust, not a mandatory project
service. Start with
[your VPS → invitation/bundle → client](../../users/self-hosted.md).
The descriptions of old builds below do not satisfy the current B-13.

This guide describes the menu shown by the historical build 54. It is not a choice of the current RC and not a confirmation of a ready Mac/Linux/gateway release. Old signatures/notarization do not accept new bytes; the current candidate needs separate installation/lifecycle/DNS checks (B-02, B-06, B-14).

## Mac: install the notarized build

Build 54 is signed and has already been checked by Apple. Open AEGIS only from the Applications folder.

Together with the zip you are sent the SHA-256 string of this archive. Compare it before you open the archive. In Terminal, with your own file:

```sh
shasum -a 256 path/to/archive.zip
```

The printed string must match the one you were sent in full. If it does not match, do not open the archive and ask for it to be sent again.

If you were sent a zip:

1. Open the zip and drag AEGIS into the Applications folder.
2. Open AEGIS from there, not from the archive and not from Downloads. A shield icon appears in the menu bar at the top of the screen.
3. If macOS asks whether to open a program downloaded from the internet, click "Open".

If you were sent an install shortcut — a file whose name contains the words Install AEGIS and the build number:

1. Double-click this file. If macOS asks whether to open it, click "Open".
2. Wait until it finishes. When the window asks you to press Enter, press Enter: the window closes.
3. AEGIS is already in Applications. Open it from there. Do not put the shortcut itself into Applications and do not copy it to another Mac: it fits only the computer it was made for. If the window says at once that the archive was not found, ask for the zip.

The shortcut itself checks the SHA-256 of the notarized archive, puts the verified program into Applications and asks macOS to turn on the network extension and the leak guard. If the string does not match the approved one, the program is not installed: ask for the zip and the SHA-256 string again. The shortcut does not supply the invitation or the VPN configuration: those steps remain below.

If AEGIS is opened from another place, the menu says "Move AEGIS to the Applications folder". The window "Move AEGIS to Applications" asks you to quit AEGIS, drag it into Applications in Finder and open it from there.

The first window is "Welcome to AEGIS". It has the button "Set Up Now". "Later" leaves the setup in the menu without breaking anything. The setup has four steps: turn on the AEGIS network extension, turn on the leak guard, join with the invitation file and add the VPN configuration. macOS confirms some of the steps.

## Mac: allow the extension

The menu may show "Needs approval in System Settings". The window "Allow AEGIS in System Settings" explains where to click. The button "Open System Settings" opens that place. The same item is in the menu: "Open System Settings…".

- macOS 15 and newer: "General" → "Login Items & Extensions" → "Network Extensions" (the ⓘ button next to it) → switch AEGIS on.
- Earlier macOS: "Privacy & Security" → the "Security" section → "Allow" next to the message about AEGIS.

A password may be needed. AEGIS waits up to two minutes. If the wait ran out, choose "Finish Setup After Approval…" in the menu.

When the menu line is "Setup needed: turn on the leak guard", choose "Continue Setup…". "Turn on the leak guard" opens: click "Continue". macOS asks whether AEGIS may filter network content: click "Allow". A separate item "Turn On Leak Guard…" appears later, when the extension is already on but the guard is not yet.

## Mac: allow the VPN configuration

When the menu line is "Setup needed: add the VPN configuration", choose "Continue Setup…". The window "Add the AEGIS VPN configuration" asks you to click "Allow".

Then macOS itself asks whether AEGIS may add VPN configurations. Click "Allow". A password or Touch ID may be needed. Answer within 30 seconds.

If you did not make it in time, the menu line stays "Setup needed: add the VPN configuration". Choose "Continue Setup…" again. The text "macOS did not answer in time. If it asked to add a VPN configuration, allow it, then try again." means: allow that request and repeat the step. "The VPN configuration was not added. Try again and allow it when macOS asks (your password or Touch ID)." means that the button was not clicked. "More than one AEGIS VPN configuration exists. Remove the extra ones in System Settings > VPN, then try again." — more than one AEGIS configuration is left in the VPN settings; remove the extra ones yourself.

Connecting and disconnecting are the items "Connect" and "Disconnect". The status line "Connected" means the tunnel is up. While a step is running, the menu may show "Adding the VPN configuration…".

## Mac: local network

The item "Local network" is in the main shield menu. The check mark next to the item is the saved VPN configuration. The item has no separate setting.

In the source mode described here, the check mark allows limited LAN access; it does not prove protection of all routes or DNS. The saved configuration and the line "Connected" are not by themselves physical packet capture or acceptance of the interface, sleep and break scenarios (B-06, B-14).

While the first line is "Disconnected", a click on the item re-saves the configuration. The tunnel does not turn on by itself. While saving is in progress, the menu may show "Adding the VPN configuration…". When saving has finished, the check mark shows the new choice.

While the first line is "Connected", a click opens the window "Local network" with the question "Reconnect to apply?". "Reconnect" disconnects the tunnel, waits for the disconnection, saves the new choice and connects again. "Cancel" leaves the check mark and the tunnel as they were. If saving failed after you agreed, the tunnel stays off and does not turn on by itself. Read the line "Last action:". The phrase "The VPN configuration changed. Refresh and try again." means the menu is no longer the one you saw: open the menu again and repeat the item.

The item is gray while there is no configuration yet or the menu is busy with another step. It can be clicked when the state is "Disconnected" and when it is "Connected".

## Mac: join with an invitation

The invitation file is an ordinary file; its name ends in `.aegis-invite`. Do not change anything in it and do not forward it to anyone. The same file will not work a second time.

While there is no identity yet, the item is at the top of the menu: "Join with Invitation…". During setup the same text is on the item "Setup needed: join with your invitation".

If an identity is already installed, the same entry is deeper: the AEGIS menu → "More" → "Join with Another Invitation…". Next to it in "More" there is "Import Invitation Folder…" — this is a different way, for a folder with the two folders `bundle` and `identity`, not for a single file.

In the window "Join with your invitation" click "Choose File…". While AEGIS works, the first line of the menu changes by itself:

- "Joining: checking the invitation…"
- "Joining: creating this Mac's key…"
- "Joining: contacting the AEGIS server…"
- "Joining: waiting for the administrator password…"
- "Joining: installing your identity…"

The key is created on this Mac. The administrator password is needed to write the identity. This usually takes less than a minute. If you do not enter the password, nothing is installed: the window then says "No administrator password was entered, so nothing was installed. Choose Join with Invitation again with the same file to finish." The same file is fine for that.

If this Mac already has a working identity, the window "Replace this Mac's AEGIS identity?" asks for confirmation. The text of the window: "This Mac already has an AEGIS identity that may still work. Joining with this invitation replaces it. Continue only if the person who invited you asked you to." Click "Replace" only if the person who invited you asked for it.

When everything worked, the window "You joined AEGIS" offers "Delete File" or "Keep File". If AEGIS could not delete the file itself, the window "The file was kept" asks you to move it to the Trash. If joining did not reach the end, the window is called "Joining did not finish": read the text in it, and do not throw the file away yet.

Next is the VPN configuration, as in the section above. Connecting and disconnecting are the items "Connect" and "Disconnect". The line "Connected" means the tunnel is up.

## Ubuntu: the DEB package

You are sent one client package file. Its name looks like `aegis-client_<version>_<architecture>.deb`. Install exactly this file:

```sh
sudo dpkg --install path/to/aegis-client_VERSION_ARCHITECTURE.deb
```

The package does not turn on the service by itself. Before turning it on, `/etc/default/aegis-client` and `/etc/aegis/client/aegis.toml` must be prepared. The person who invited you prepares them. Only after that is the service turned on like this:

```sh
sudo systemctl enable --now aegis-client.service
```

A check without the log and without the configuration files. `--lines=0` removes the log lines that `systemctl status` would otherwise print under the service state:

```sh
systemctl --no-pager --lines=0 status aegis-client.service
aegis-client --version
```

Do not send the output of `journalctl`, the contents of `/etc/aegis`, or the `.deb` file itself: they may hold data that does not belong in diagnostics.

## Ubuntu: local network with a full tunnel

This is not a menu item and not the sharing from the next section. It is about whether this computer itself sees the printers, disks and other devices of its home network while the tunnel runs.

In the prepared file the key is called `lan_access`. If the key is absent, the home network is closed: those devices are unreachable while the tunnel runs. A fresh preparation of the file for a full tunnel writes the permission. A fresh assessment of the computer, when there is no earlier record yet, also writes the permission and remembers the private networks that were connected to it at that moment. Device discovery in those networks is also open when permission is given. If an earlier assessment already existed and had no key, a new assessment does not add the key: the network stays closed. A permission or a ban that is already written is left as it is by the next assessment, and the list of networks is not widened. If the permission record has no network at all, the path to devices at home is not opened; only device discovery on the local network remains.

Do not edit the file and do not append the `lan_access` key yourself. If the home network is closed but you need the devices at home, write to the person who invited you.

## Ubuntu: sharing to the home network

The ordinary package shares the network with nobody by itself. Sharing is turned on only on the computer that the person who invited you named, and only after they have prepared a file for it. Do not compose or edit the file yourself.

Turning it on, if you were asked to:

```sh
sudo systemctl start aegis-auto-gateway-apply.service
systemctl --no-pager --lines=0 status aegis-auto-gateway-authority.service
```

An active service is only one source/liveness signal, not proof that LAN devices use the permitted WAN/DNS path or that a break closes all channels. An exact installed gateway matrix, an independent WAN observer and recovery/expiry checks are needed; this guide does not declare sharing ready (B-14).

A refusal looks like an error from the turn-on command, and the service from the check is not active. This happens if the file is missing, empty or damaged, sharing is not requested in it, or this computer is not yet enrolled. The network is not opened in that case. Do not run the command again and again and do not edit files in `/etc/aegis`. Write to the person who invited you and attach only the output of the check above, without the log.

Turn sharing off and keep this computer's key:

```sh
sudo systemctl start aegis-auto-gateway-optout.service
```

After that, the same check must show that the service is not active. The key on disk stays.

Remove the package and keep the key:

```sh
sudo dpkg --remove aegis-client
```

Erase both the package and this computer's stored key:

```sh
sudo dpkg --purge aegis-client
```

`purge` deletes the key. After it the computer must be enrolled again; it will not get in with the old key. Do not copy the key beforehand and do not send it to anyone. A service account may remain — that is by design.

## If AEGIS refuses

A refusal is a ready phrase in a window or in the first line of the menu, sometimes with the addition "code:" and a short code. It is not a reason to ask for a new file at once, and not a reason to change anything on the Mac.

The window "AEGIS could not connect" concerns the tunnel. The window "Joining did not finish" concerns the invitation file. The window "This file cannot be used" appears even before contact with the server. Read the phrase in the window and, if it asks for diagnostics, copy them as described at the end of this guide.

### Certificate

| What it says | What it means |
| --- | --- |
| "Certificate expired: ask for a new invitation" | The term has ended. A new file is needed; the old one cannot be repaired. |
| "Certificate expired: traffic blocked" | The term ended while the tunnel was still on. First "Disconnect" or "Force Stop Tunnel…", then a new file. |
| "The certificate issued for this invitation has already expired. Ask the person who invited you for a new invitation." | The file still opened, but the certificate from it is no longer valid. |
| "Certificate: replaced by the server; ask for a new invitation" | The server issued a different certificate and this Mac did not accept it. A new file is needed. |
| "Certificate: not valid yet; check the Mac's date and time" | The Mac's clock is wrong. |
| "The certificate can no longer connect: ask for a new invitation, then choose Join with Invitation" | The same as expired or replaced: a new file is needed. |

If the clock is wrong, the joining window says: "This Mac's date and time look wrong. Turn on Set time and date automatically in System Settings > General > Date & Time, then try again." After that, repeat with the same file.

### This Mac's identity

| What it says | What to do |
| --- | --- |
| "The AEGIS network extension refused the new identity." | Do not repeat endlessly. Copy the diagnostics and write to the person who invited you. |
| "This Mac already has a working AEGIS identity. Join with another invitation only if the person who invited you asked you to." | "Replace" — only if you were asked to. |
| "Disconnect first, then join." | "Disconnect", then the same file. |
| "This invitation has expired or was already used. Ask the person who invited you for a new one." | This file is no longer good. |
| "This file is not a valid AEGIS invitation, or it was changed. Ask the person who invited you to send it again." | The file was altered or is not an invitation. Ask for it to be sent again, without changing anything in it. |
| "AEGIS cannot use the invitation file where it is. Move it to your Downloads folder and try again." | Move the file to Downloads and choose it again. |
| "The AEGIS server cannot accept this Mac until the person who invited you fixes it there." | The problem is on the server. Another click on "Connect" does not fix it. |
| "You joined AEGIS, but the previous identity could not be removed completely." | Joining went through. Copy the diagnostics: the old identity may have remained. |

In the copied diagnostics, the code session_identity_expired is the same expired menu line. The codes session_identity_refused, session_peer_refused, session_peer_mismatch and session_binding_refused mean that this Mac's identity no longer agrees with the server. Do not edit or send the files on the Mac. Ask for a new invitation and choose "Join with Invitation…" only when the person who invited you confirms it.

### Old server certificate (Ed25519)

If after "code:" or in the copied diagnostics there is relay_outer_key_not_chrome_compatible, the server still shows an old certificate whose key is Ed25519. Your invitation file and this Mac's identity have nothing to do with it, nor does the password. Pressing "Connect" again will not help, and a new invitation file will not help by itself until the server is updated. Write to the person who invited you and attach the diagnostics.

## Certificate renewal

A new invitation file is needed only when the menu says outright that the certificate has expired, been replaced, or can no longer connect. Before that, AEGIS renews the certificate by itself, on the occasion when you connect. Look at the date in the menu line; do not count days yourself.

In this build the program is ready to issue a certificate for 30 days and to renew it after 20 days of that term. The server that issues invitations now has not yet been switched to this term. The certificate you are issued may remain the old one, for seven days. Renewal happens at two thirds of the term that was actually issued. For seven days, two thirds fall before the twentieth day. For 30 days, two thirds is the twentieth day. Thirty days are not promised. While the menu line shows a different date, that date applies.

- The line starts with "Certificate: valid until". If at the end of the same line there is "renews at the next connect", choose "Connect": renewal will happen at that connection.
- "Certificate: renewing (valid until" — renewal is already under way, the certificate still works. The first menu line may then be "Certificate renewing". Wait and, if needed, "Connect" again.
- "Certificate: renewal waits for the next connect; disconnect and connect before" — first "Disconnect", then "Connect", before the date in that line passes.
- "Certificate: renewal pending; Connect retries it" — just "Connect".
- "Certificate: renewal failing" — a short code is in parentheses; the certificate is still valid until the date in the line. Copy the diagnostics. Do not ask for a new file until the line changes to expired or replaced.
- "Certificate: renewal postponed; valid until" — the certificate is valid for now. "Connect" again later. If the line becomes about expiry or replacement, then a new file is needed.
- "Certificate: not checked yet" — wait a few seconds. If the line does not change, copy the diagnostics.

Do not turn off the leak guard for the sake of renewal. AEGIS turns it on itself before connecting.

## Mac: open the tunnel to other devices

Not every build can do this. Open the shield menu and the item "More". If there is no item about this Mac's network there, this build shares nothing: other devices cannot be let through it, and there is no separate AEGIS switch for this in the macOS settings.

If the item is there, it is called Share AEGIS with this Mac's network. The window has the same title. First turn on Internet Sharing yourself: "System Settings", the "General" section, Sharing. AEGIS cannot turn it on. If there is no shared network, the window says that no shared network was found: turn on Internet Sharing or start a virtual machine that uses this Mac's network, and open the item again.

The window is already filled in with the bridge and the range of device addresses. Check them and click Share. macOS asks for the administrator password. The prompt says that AEGIS will open this Mac's tunnel to local network devices and, while it is turned on like this, the Mac forwards nothing else. Enter the password only if you started this yourself.

What you see in the menu at that time:

- asks you to allow AEGIS in Login Items — open "System Settings", "General", "Login Items & Extensions" and switch AEGIS on, then repeat the item;
- waiting for the tunnel, devices are blocked — choose "Connect" and wait for "Connected"; while AEGIS is disconnected, these devices have no internet;
- sharing is on — devices from the named range reach the internet through AEGIS;
- sharing is locked — turn it off and on again;
- sharing is turning off — wait.

To close sharing: in "More" the item Stop Sharing with the Network…. The window asks for confirmation. The devices lose their internet through AEGIS, and the forwarding on the Mac returns to what it was. The administrator password is needed again.

If AEGIS refused, nothing changes. This happens when the bridge or the address range did not fit, the administrator did not confirm the password, the network helper is unavailable (then reinstall AEGIS with the same shortcut or zip and repeat) or sharing is locked (turn it off and on again).

While sharing is on:

- the devices of the shared network reach the internet only through AEGIS;
- the Mac forwards nothing else, and the shared network of other virtual machines stops;
- IPv6 and ping are not carried;
- the limit by device address (MAC) does not apply on this bridge;
- the Mac must not sleep.

## If it does not connect

Look at the first line of the shield menu. It matches what is missing:

| Menu line | What to do |
| --- | --- |
| "Move AEGIS to the Applications folder" | Quit AEGIS and open it from Applications. |
| "Needs approval in System Settings" | Allow the extension as above, then "Finish Setup After Approval…". |
| "Setup needed: turn on the network extension" | Choose "Set Up AEGIS…". |
| "Setup needed: turn on the leak guard" | "Continue Setup…", then "Continue" and, in the system window, "Allow". |
| "Setup needed: join with your invitation" | "Join with Invitation…" and the `.aegis-invite` file. |
| "Setup needed: add the VPN configuration" | "Continue Setup…". In the window "Add the AEGIS VPN configuration" confirm and click "Allow" within 30 seconds. |
| "Certificate expired: ask for a new invitation" | Ask for a new file. The item "Join with Invitation…". |
| "Network extension not responding" | Open AEGIS again from Applications. If the line is the same, copy the diagnostics. |
| "Blocked by leak guard (reconnecting)" or "(connection is taking too long)" | Wait. If it does not clear, copy the diagnostics. Do not turn off the guard yourself. |
| "Protection was switched off: traffic is blocked" (since version 0.3.52) | The leak guard was switched off during the connection, and the internet is blocked so that nothing leaves unprotected. Choose "Turn On Leak Guard…" and the connection restores itself. Or "Disconnect" to use the internet without a VPN. |
| "Connection refused: traffic is blocked" (since version 0.3.52) | The program stopped reconnecting and the internet is blocked. Choose "Disconnect", then "Connect". If the line comes back, copy the diagnostics. |
| The window "AEGIS could not connect" | Read the text of the window and copy the diagnostics. |

A separate line "The certificate can no longer connect: ask for a new invitation, then choose Join with Invitation" means the same: a new invitation file is needed; the old one cannot be repaired.

On Ubuntu, if `systemctl status` does not show an active service, do not turn it on again and do not edit files in `/etc/aegis`. Write to the person who sent the package and attach only the output of the two check commands above.

## How to send diagnostics

On the Mac, in the shield menu choose "Copy Diagnostics". On success the window is called "Diagnostics copied": paste the text into a message to the person who invited you. The text holds only states and error codes. The first line of the report says that keys, invitations, user names and full IP addresses are hidden. If the window "Diagnostics not copied" appears, macOS refused the clipboard: choose the item again.

To send a file rather than the text from the clipboard: the shield menu → "More" → "Save Diagnostics…". The window "Save diagnostics to the Desktop?" asks for confirmation, the button "Save". AEGIS writes one new file on the Desktop. On the first save macOS may ask whether to allow AEGIS access to the "Desktop" folder: click "Allow". If you do not give access, the file will not be written. The name starts with `AEGIS-` followed by the Russian word for "diagnostics" and a hyphen, and ends with `.txt`, with the date in between. This is a different report, not the text of the "Copy Diagnostics" item: the file holds the app version and build, the macOS version, the architecture, the state of the extension and the leak guard, the certificate state and dates, and the last tunnel and carrier error codes. It has no IP addresses, Wi-Fi network names, keys or the full device identifier. On success the window is called "Diagnostics saved": send this file to the person who invited you.

If the window "Diagnostics not saved" appears, no new file was written. "A file with today's name is already on the Desktop. AEGIS did not overwrite it." Remove the old file yourself and choose the item again. "That name on the Desktop is a link. AEGIS did not follow it and wrote nothing." "AEGIS could not write the file on the Desktop and left nothing there."

Do not add to the clipboard text, or put next to the file, a screenshot showing the account name, the invitation file, the `identity` folder, or the clipboard contents if you copied anything else there.

On Ubuntu there is no such separate button. Send only the output of `aegis-client --version` and `systemctl --no-pager --lines=0 status aegis-client.service`, without `sudo` and without other log lines.

## Questions

**AEGIS opened from Downloads.** Quit it and open it from Applications. The menu itself says "Move AEGIS to the Applications folder".

**The install shortcut on another Mac.** Do not copy it. Ask for the zip: the shortcut fits only the computer it was made for.

**The macOS window shows the button in a different language than "Allow".** It is the same button; the system language differs. Click it within 30 seconds when it is about the VPN configuration, and when macOS asks about the network content filter.

**The invitation file is requested a second time.** It has already been used. A new one is needed. The old one cannot be fixed by opening it.

**The administrator password window was closed.** Nothing was written. Again "Join with Invitation…" with the same file.

**The certificate line shows a near date.** Choose "Connect". Ask for a new file only if the menu says that the certificate has expired, been replaced or can no longer connect.

**The certificate line shows less than a month.** That happens while the server issues the old term, including seven days. Look at the date in the menu. Ask for a new file only if the menu says that the certificate has expired, been replaced or can no longer connect.

**The "Local network" check mark.** These are the devices at home while connected. On a new setup the check mark is set. When "Disconnected", a click re-saves the configuration. When "Connected", the menu asks "Reconnect to apply?". Sharing the tunnel with other devices is a different item, inside "More", and is not in every build.

**On Ubuntu the printers at home disappeared.** The full tunnel has no `lan_access` key, a ban is recorded there, or the earlier assessment did not contain the key. Do not edit the file. Write to the person who invited you.

**The diagnostics contain relay_outer_key_not_chrome_compatible.** An old server certificate, an Ed25519 key. It is not your file and not your password. The person who invited you fixes it on the server.

**The "More" menu has no item about this Mac's network.** This build does not share the tunnel with other devices.

**On Ubuntu, remove and purge.** `sudo dpkg --remove aegis-client` removes the package and keeps the key. `sudo dpkg --purge aegis-client` erases the key. After purge the computer is enrolled again. Do not copy or send the key.

**What to send if it does not work.** On the Mac — the text from "Copy Diagnostics" or the file from the Desktop. On Ubuntu — only the two check commands from the package section. Do not send the invitation file, the log or the package itself.
