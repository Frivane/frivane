# Windows: SOCKS password after an update

[English](windows-socks-auth.md) · [Русский](windows-socks-auth.ru.md)

A new managed SOCKS installation uses RFC1929 username/password.
When an earlier installation without authentication is updated, protection is
**turned on**: an independent random 256-bit password is created. An already
existing correct password is kept at the next upgrade, not rotated.

After a successful `aegis-winctl client upgrade`, the notice in the result
contains:

- "SOCKS now has a password", and the path to the new `config/aegis.toml`;
- a reminder to update the username/password in the consumer programs;
- the name of the explicit command for local viewing. The password itself is not
  in the notice.

The same safe notice is saved **before the service switch** in the new private
`install.log` and in the field `socks_authentication` of the `upgrade.json`
receipt. The phase `prepared` means durable staging before the switch, not a
successful start; the CLI result `ok=true` confirms that the switch completed.
`rollback.json` separately links the previous version; its earlier schema does
not change. If generating the credentials, or writing the config, the receipt or
the log fails, the upgrade refuses and does not switch the service to a no-auth
successor. Do not delete `auth_token` to get around the error; keep the refusal
and look into the staging/ACL.

## How to reconfigure the app

1. Open a local terminal as a user who has access to the installed private
   configuration. For a Machine policy an administrator may be required; the
   command does not bypass the installed ACL/ownership policy.
2. Run explicitly, substituting the root of the **new active** version:

   ```powershell
   aegis-winctl client show-socks-credentials --root 'C:\AEGIS\version-current'
   ```

   The command checks the installed custody/ACL and shows the username/password
   only to the local terminal. Redirected stdout is refused. Do not save the
   output to logs, screenshots, transcripts or public bug reports.
3. In the app's SOCKS5 settings, enable username/password authentication
   (RFC1929, method 0x02). Copy the shown fields, keeping the earlier loopback
   address and port from the installed configuration. If the username was not
   set explicitly before, it is `aegis`.
4. Reconnect the app. The old no-auth consumer can no longer use the managed
   listener; this is an intentional migration of protection.

Packet/full-wide roles do not get a separate SOCKS password with this change.
This is a local bearer: the password does not tell two processes of one
compromised user apart. There is no automatic configuration of the
browser/Credential Manager. The native Windows service/ACL/upgrade/rollback
acceptance is done separately; a saved staging/log does not mean a successful
switch. An explicit rollback to the earlier version keeps the earlier
configuration and requires a separate assessment of its no-auth policy; the
notice refers to the new successor, not to the old root.
