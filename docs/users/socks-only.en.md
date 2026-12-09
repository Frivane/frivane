# Set up an application for SOCKS-only

New installations choose a free port on `127.0.0.1` and save it in the private
client configuration. The port and password survive restarts. An explicit
nonzero `[socks].listen` port is preserved. If the saved port becomes busy,
startup fails visibly; stop the conflicting application or choose another port.

Read the saved endpoint, username and password locally, as the file owner:

```sh
aegis-client socks-credentials --config /absolute/path/client.toml
```

For a manually created configuration, enable SOCKS credentials explicitly:

```sh
aegis-client socks-credentials --config /absolute/path/client.toml --initialize
```

This command saves a free port when `listen` is `127.0.0.1:0` or the whole
`[socks]` table is absent, and generates a missing independent random password.
It preserves existing credentials and explicit ports. Unix settings are written
atomically with mode `0600`. Existing device installations keep their private
`auth_file` record; the command reads it without rotating it. Public or linked
files are refused. Keep displayed secrets out of logs and screenshots.

Enter SOCKS5, the displayed host and port, username and password in an application
that supports RFC 1929, and enable proxy-side DNS. Some browsers' built-in SOCKS
settings cannot send credentials; use a compatible application or system-tunnel
mode. Other applications keep their usual route.

Old configurations with a port but no password fail with migration instructions.
Run the initialization command or upgrade/reapply the installer, then update the
application's proxy credentials. Runtime startup never silently creates secrets.

No-auth greetings close without a single SOCKS response byte. Wrong credentials
close without an authentication failure reply. RFC 1929 still requires the
`05 02` method selection before a client can send its password: a probe offering
that method can see this selection. This is not complete local invisibility;
processes running as the credential owner can read the password.
