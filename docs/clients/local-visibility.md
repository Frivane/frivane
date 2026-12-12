# What other applications on this device can see

[English](local-visibility.md) · [Русский](local-visibility.ru.md) · [Español](local-visibility.es.md)

A neutral name makes the client less conspicuous in an ordinary process list.
It does not hide an installed program from an administrator or an application
with sufficient permissions, or promise an undetectable network connection.

## The Linux process name

For an ordinary user-mode Linux client, enable the same profile used on macOS
in your existing settings file. These are top-level TOML entries, before
sections such as `[socks]`:

```toml
local_stealth_profile = "local_hardened"
# Optional: your own neutral name instead of one from the list.
process_alias = "desk-helper"
```

Restart the client in the usual way. Without `process_alias`, the profile picks
`netd-helper`, `sysupdaterd`, or `cacheagentd` when loading settings. It does not
keep renaming a running process. A custom Linux name must contain 1–15 ASCII
letters, digits, dots, hyphens, or underscores, without `aegis`, `frivane`, `vpn`,
or `proxy` in any letter case. An empty name does not apply a rename; an invalid
name produces a warning.

Settings default to disabled profiles and leave the name unchanged.
Selecting `stealth_mode = "balanced"` also enables `local_hardened`; an installed
profile may already select it. To disable naming, set both profiles to
`"disabled"` and remove `process_alias`. The shared `local_hardened` profile also
disables automatic ingress fallback and selects a hidden state directory;
these are existing properties of that profile.

After reading settings and before accepting SOCKS connections, the Linux client
names its main thread with `PR_SET_NAME` and replaces the original `argv[0]` and
all remaining arguments with a neutral name and zero padding. With ordinary
procfs, `/proc/<pid>/comm` then contains the alias and `/proc/<pid>/cmdline` no
longer contains the original launch path or arguments. This needs no root access.
The original data is briefly visible before that step. Previously recorded
launch information is not erased.

Restricted procfs or a security policy can refuse the argument update. The
client continues with a warning; `comm` may already have changed while `cmdline`
remains original or is partially changed. A warning means the rename is not
confirmed. macOS retains its existing thread-name implementation; process lists
on different operating systems do not necessarily behave alike.

## What remains visible

| Signal | Effect of the neutral name |
| --- | --- |
| Process name and arguments | Changed for the Linux user-mode startup above, when permitted. |
| systemd unit and launch settings | Unchanged; the service and its original command remain visible. |
| `/proc/<pid>/exe` and installed executable path | Unchanged; OS permissions control access to the link. |
| Package name and package manager database | Unchanged; installation details may also be readable by ordinary users. |
| TUN interface name, its presence, and routes | Unchanged; SOCKS-only mode itself does not create a TUN interface. |
| Files, environment, logs, individual worker threads | Not cleared by this switch; access depends on permissions. |

Root and the package manager retain their ability to inspect the installation.
Renaming packages, units, paths, and TUN belongs to the future overall Frivane
rename. Those names are not changed here.

## When an application connects through SOCKS

An application configured for SOCKS knows the address, port, and credentials.
Other programs may discover local sockets within OS permission limits. A random
port and password reduce incidental discovery but do not make a listener invisible.

The listener sends no greeting banner. Without the offered authentication method
or with a wrong password, it closes without an error message. Method selection
and successful authentication use only standard SOCKS bytes. CONNECT/UDP
ASSOCIATE replies and failures use SOCKS5 numeric codes and address fields,
without a project name or product HTTP headers. Remote website content passes
through as website data; the client does not strip names from that content.

This does not hide information you enter into the application yourself. An
existing SOCKS username may be `aegis`: it is a credential, not a server banner.
Do not treat these settings as evidence of invisibility.

## Why a residential server address can look more natural than hosting

This concerns a remote website or network observer, rather than your local
process list. With the connection owner's consent, a server on a friend's home
connection uses an ordinary ISP address. Its traffic may resemble ordinary user
access and give fewer reasons to classify it as a data-centre exit. This is an
inference about likely classification, not a guarantee against blocking.

Hosting ranges are easier to distinguish through network ownership and address
reputation. For example, [MaxMind identifies hosting and suspected residential proxies separately](https://dev.maxmind.com/geoip/docs/databases/anonymous-ip/binary/).
Residential addresses can also be detected or blocked. An address does not remove
mismatched time zones, browser language, TCP stacks, or traffic patterns. Home
connections may have CGNAT, changing addresses, and inbound connection limits;
a neutral process name does not solve those issues.

Linux surface descriptions: [thread naming](https://man7.org/linux/man-pages/man2/PR_SET_NAME.2const.html)
and [the procfs command line](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html).
