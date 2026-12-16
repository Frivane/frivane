# Frivane for Windows: a short guide

Frivane runs on Windows 11 x64. The standard kit uses the Wintun network
driver, which is signed by Microsoft: you do not need to touch Secure Boot or
test mode. Windows 10 is not supported. The standard kit has not been checked on
Windows 11 ARM64.

There is a second kit with Frivane's own driver. It works only in Windows test
mode, which you turn on yourself. What that costs you and how to undo it is in
the section "Own driver (test mode)". If you are not sure, take the standard kit.

The standard kit was checked on 15 December 2026 in Windows 11 x64 with Secure
Boot on. The own driver was checked in test mode: on 11 December in Windows 11
ARM64 and on 15 December in Windows 11 x64. What was not checked is listed at
the end.

## Join with an invitation

1. Get the kit folder, the SHA-256 line of its `manifest.json` file and your
   personal `.aegis-invite` file. Get the line in a separate message from
   someone you trust. The invitation works only once: do not forward it to anyone.
2. Put the kit folder where it will stay, and run `aegis-tray.exe` from it.
   The Frivane icon appears next to the clock, sometimes under the arrow.
   The Frivane programs are not signed, so Windows SmartScreen may warn about
   an unknown publisher. If the SHA-256 line matched the one you were sent,
   click "More info" → "Run anyway".
3. In the icon menu, choose "Join with Invitation…", pick the file and
   allow the Windows prompt.
4. In the window that opens, paste the SHA-256, click "Install the service…" and
   allow the second prompt. After "The Frivane service is installed and started",
   traffic goes through the tunnel.
5. If the window offers to delete the used invitation, say yes.

The tunnel and the icon come back by themselves after a restart. If the icon
closed without you asking, it comes back within a minute. To turn off starting
at sign-in, use the menu item "Start with Windows". Do not move the kit folder:
the icon starts from it.

## What the icon shows

| Label | What it means |
|---|---|
| Connected | The server recently answered your computer. |
| No connection to the server | The network is closed, and Frivane reconnects by itself. If it lasts a long time, ask the person who gave you the invitation: the server is off, or your device was revoked. |
| Device revoked | The server refused this computer. The network is closed. You need a new invitation. |
| No network | Check Wi-Fi or the cable. |
| Off | You turned the tunnel off, and traffic goes directly. |
| Error — service stopped | There is no tunnel, and the network may be closed. Click "Connect". |
| Not installed | There is no service. |

With these errors, traffic does not go around the tunnel. If you need ordinary
internet without Frivane, choose "Disconnect".

"Quit Frivane" closes only the icon, and the tunnel keeps working. Frivane warns
you about this. To bring the icon back, open `aegis-tray.exe` again.

While Frivane is on, this computer cannot reach devices on your home network,
such as a printer, shared folders, a TV or another computer: Frivane neither
sends that traffic through the tunnel nor lets it go around it. To use them,
choose "Disconnect".

## Your own server

In the "Own Server…" menu, enter the address, SSH port, login and password.
Compare the whole key fingerprint with your hosting provider's console, and only
then click "This is my server".
After installation, click "Connect this PC…", then "Install the service…".
The same window is used to issue invitations, view devices and revoke them.

You cannot manage the server while Frivane is on: the computer reaches the
network through this same server. First "Disconnect", then the action, then
"Connect".
Details are in [the app description](tray-app-ru.md) (in Russian).

## Update, change profile, uninstall

All of these are in the icon menu. Windows asks for permission each time.

- **Update…** Unpack the new kit where it will stay, copy the SHA-256 line you
  were sent, and choose the `manifest.json` file from the new folder.
  Frivane checks the kit against the line on the clipboard. Your profile is kept.
- **Change Profile…** You need a file with a new invitation. While the change is
  in progress, the internet works directly, without Frivane.
- **Uninstall…** Frivane asks you to confirm. After uninstalling, the internet
  goes directly. The settings and the key of this computer stay on the disk:
  `C:\ProgramData\AEGIS-v…`, `AEGIS-Identity`, `AEGIS-OwnServer` and
  `%LOCALAPPDATA%\AEGIS-Join`. Do not send the key to anyone.

## Own driver (test mode)

This section is only for people who chose the kit with Frivane's own driver.
Microsoft has not signed this driver. Windows loads it only in test mode, and
only if you trust the certificate it is signed with. You take both steps
yourself: Frivane does not change boot settings and does not add certificates.

**What it costs you**

- You have to turn Secure Boot off. Without Secure Boot and in test mode,
  Windows loads any test-signed driver, including a malicious one.
- For the time of the installation you add the "Frivane test-mode driver"
  certificate to the trusted ones. While it is there, your computer trusts any
  program or driver signed with that certificate's key. Only the author of Frivane holds the key. If the key is
  stolen, your computer will also trust what the thief signs. The certificate
  cannot issue other certificates or impersonate websites: it is good only for
  signing programs.
- BitLocker or "Device encryption" may ask for the recovery key at the next
  start. Find the key beforehand. If you sign in to Windows with a Microsoft
  account, the key is on the page aka.ms/myrecoverykey.
- Some games with anti-cheat, video protection programs and banking apps do not
  run without Secure Boot or in test mode.
- "Test Mode" appears in the corner of the screen.

**How to turn it on**

1. If BitLocker is on, suspend protection: "Control Panel" → "BitLocker Drive
   Encryption" → "Suspend protection".
2. Turn Secure Boot off. Open "Settings" → "System" → "Recovery" and, next to
   "Advanced startup", click "Restart now". Then choose "Troubleshoot" →
   "Advanced options" → "UEFI Firmware Settings" and turn Secure Boot off. The
   item has different names on different computers.
3. Sign in to Windows and open "Terminal (Admin)". Run
   `bcdedit /set testsigning on` and restart the computer. While Secure Boot is
   on, Windows refuses this command.
4. Download `frivane-test-mode-driver.cer` from the release page. Run
   `certutil -dump frivane-test-mode-driver.cer` and compare the line
   "Cert Hash(sha1)" with the thumbprint printed on the release page next to
   the download. If it does not
   match, stop.
5. In the same terminal run
   `certutil -addstore Root frivane-test-mode-driver.cer` and
   `certutil -addstore TrustedPublisher frivane-test-mode-driver.cer`.
6. Then install Frivane as usual, following "Join with an invitation".
7. As soon as the service is installed (the tray icon reminds you), remove the
   certificate from the trusted ones. In the same terminal run
   `certutil -delstore TrustedPublisher <thumbprint>` and
   `certutil -delstore Root <thumbprint>`, where `<thumbprint>` is the same
   sha1 hash you compared in step 4. The driver is already installed and keeps
   working, also after a restart.

Before an update that brings a new driver, add the certificate again (step 5)
and remove it after the update (step 7). Without the certificate, Frivane refuses to
install the new driver before it stops the service: the tunnel and the previous
version keep working.

If test mode is off, Frivane refuses to install this kit and changes nothing.
It does not switch to Wintun by itself: Wintun needs the standard kit.

**How to undo it all**

1. Uninstall Frivane: choose "Uninstall…" in the icon menu. The icon asks whether
   to remove the "Frivane test-mode driver" certificate from the trusted ones too:
   say yes.
2. If the certificate is still trusted, remove it.
   `certutil -dump frivane-test-mode-driver.cer` shows the thumbprint (the line
   "Cert Hash(sha1)"). Run `certutil -delstore TrustedPublisher <thumbprint>` and
   `certutil -delstore Root <thumbprint>`.
3. Run `bcdedit /set testsigning off` and restart the computer.
4. Turn Secure Boot back on in the firmware settings, as in step 2. If you
   suspended BitLocker, resume protection.

## If something went wrong

| Message | What to do |
|---|---|
| Windows did not get administrator approval | Nothing changed. Try again and allow the prompt. |
| The invitation is damaged, or it was changed | Ask for a new one. |
| Frivane is already installed on this PC | The invitation is unused. Choose "Change Profile…". |
| Could not connect to the server (`connect_failed`) | Check the address and port. If Frivane is on, turn it off first. |

The "Support Information" item copies a report without addresses, keys or
invitations. You can send it to the person who helps you.

## Not checked

An ordinary x64 computer outside a virtual machine; Windows 11 ARM64 with the
standard kit; ordinary laptop sleep (only hibernation was checked); moving
between Wi-Fi networks (an address change and a return to DHCP were checked);
renewal of the device certificate; entering the administrator password from a
standard account. Windows 10 is not supported and was not checked.
