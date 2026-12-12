# AEGIS for Mac: how to install and connect

[English](friends-guide.md) · [Русский](friends-guide-ru.md)

This guide is for the approved test build. It is not a promise of a finished
release or of an installation time. The exact signed/notarized build, the
installed lifecycle and the independent Mac acceptance are still required
(B-06).

The menu and window labels below are the ones the English menu of the Mac app
shows. The app shows its name in them as "Frivane".

## What you need

- A Mac with an Apple processor (M1 or newer) and macOS 14.4 or newer.
- The `AEGIS-….zip` archive you were sent.
- The invitation file, whose name ends in `.aegis-invite`.
  It works once and is valid for about a day: use it right away.
  Do not forward it to anyone.
- The administrator password of this Mac.

## 1. Install the app

1. Double-click the `AEGIS-….zip` archive: `AEGIS` appears next to it.
2. Drag `AEGIS` into the **Applications** folder (in the Finder sidebar).
3. Open **Applications** and double-click `AEGIS`. If macOS asks whether to
   open an app downloaded from the internet, click **Open**.
4. A shield icon appears at the top of the screen, in the menu bar. AEGIS has
   no window: all control is in the menu of this icon.

AEGIS works only from the Applications folder. If it asks to move itself
there, quit it, drag it into Applications and open it again.

## 2. Set up AEGIS

On first launch, the window "Welcome to Frivane" appears. Click
**Set Up Now** and go through the steps in order. If the window was closed,
open the shield menu and choose the top setup item.

1. **Network extension.** Click **Continue**. macOS asks for permission:
   - macOS 15 and newer: **System Settings → General → Login Items &
     Extensions**, click ⓘ next to **Network Extensions** and switch on
     **AEGIS**;
   - macOS 14: **System Settings → Privacy & Security**, and at the bottom,
     next to the message about AEGIS, click **Allow**.

   A password may be needed. Then in the shield menu choose
   **Finish Setup After Approval…**.
2. **Leak protection.** Click **Continue**. macOS asks whether AEGIS may
   filter network content: click **Allow**. While the tunnel runs, the guard
   should restrict traffic in its own model. The macOS permissions do not prove
   capture of all interfaces/DNS and scenarios
   (B-06,
   B-14/DNS).
3. **Joining with an invitation.** Click **Choose File…** and select the
   `.aegis-invite` file (usually in the Downloads folder). AEGIS creates this
   Mac's key and contacts its server; the menu shows what it is doing. Then
   macOS asks for the **administrator password**: enter it. After that AEGIS
   offers to delete the invitation file: click **Delete File**; it is no longer
   needed.
4. **VPN configuration.** Click **Continue**. macOS asks whether AEGIS may add
   VPN configurations: click **Allow** (password or Touch ID) within 30
   seconds.

When setup is finished, the menu says **Frivane: Disconnected**.

## 3. Connecting and disconnecting

- **Connect**: shield menu → **Connect**. After a few seconds the icon becomes
  a shield with a lock, and the menu says **Frivane: Connected**.
- **Disconnect**: shield menu → **Disconnect**.
- "Blocked by leak guard" is a message about the state of the guard/reconnect,
  not independent proof that no packets go outside the tunnel. Wait a minute or
  choose **Disconnect**; platform checks are needed for an accepted
  configuration (B-06,
  B-14).
- The **Quit Frivane** item closes only the menu; the tunnel and the
  protection stay as they were. To control them again, open AEGIS from the
  Applications folder.

## 4. If the certificate has expired

AEGIS renews the certificate itself during connections. If the Mac has not
connected for a long time, the menu shows **Certificate expired: ask for a new
invitation**.

1. Ask the person who invited you for a new `.aegis-invite` file.
2. If the tunnel is connected, choose **Disconnect**.
3. In the menu choose **Join with Invitation…** and select the new file. The
   rest is as in step 2.3: administrator password, then **Delete File**.

## 5. If something does not work

| What it says | What to do |
| --- | --- |
| The invitation has expired, or it has already been used | Ask for a new invitation. |
| AEGIS could not reach its server | Check the internet and repeat **with the same file**: AEGIS continues from the same place. |
| The administrator password was not entered | Choose **Join with Invitation…** again with the same file. |
| Disconnect first | Choose **Disconnect**, then repeat. |
| The file cannot be chosen | The file name must end in `.aegis-invite`. |
| The network extension does not respond | Restart the Mac and open AEGIS again. |

## 6. How to send diagnostics

Shield menu → **Copy Diagnostics**, then paste the text (Command-V) into a
message to the person who invited you. The diagnostics contain only states and
error codes: no keys, no invitation, no user name and no full IP address.

The menu language follows the macOS language: Russian if it is first in
**System Settings → General → Language & Region**, otherwise English.
