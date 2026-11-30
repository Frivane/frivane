# Choose a Linux traffic mode

The relay is the server on **your VPS**, not a central AEGIS service; project
relays are a temporary beta test stand. [Self-hosted setup](../self-hosted.md)
comes first. A traffic mode does not select or subscribe to a project server.

For an operator-approved beta artifact, `--profile auto` examines source-defined
host prerequisites; choosing a mode is not installed acceptance or a general
support verdict ([B-02](../../operations/beta-exit-roadmap.md#b-02),
[B-03](../../operations/beta-exit-roadmap.md#b-03)). Use a named profile only when the
operator has approved its scope and prerequisites. A selected mode can carry
some traffic and deliberately block other traffic; a changed public IP alone
does not prove the whole device is protected.

| Mode | What it captures | DNS, UDP and IPv6 boundary |
| --- | --- | --- |
| `socks-only` | Only applications explicitly configured for the local SOCKS proxy | Other applications use their normal host route. Configure each app and its DNS behavior deliberately. |
| `wide-redirect-safe` (Limited) | Source-defined local IPv4 TCP guarded redirect, including DNS over TCP | Local resolver preview; unsupported IPv6/direct UDP is intended to be blocked, not carried. This is not a blanket no-leak claim; validate the installed guard/DNS scenarios ([B-02](../../operations/beta-exit-roadmap.md#b-02), [B-14](../../operations/beta-exit-roadmap.md#b-14)). |
| `full-wide-tun` | Selected IPv4 and IPv6 TCP/UDP through the guarded redirect/TUN path | Names resolved through the system resolver get the local DNS preview; DNS sent directly to a remote resolver is carried through the relay like other UDP. Enrolled UDP uses authenticated `grpc_datagram`; DNS and all declared families need separate observed acceptance. Missing relay or guard authority closes traffic. |

In `wide-redirect-safe`, restarting `aegis-client` (by hand, or automatically
after a crash) keeps the capture: each client start re-binds the redirect's
exemption for the new client process at the same rule position, so IPv4 TCP
is carried again without re-running the installer.

The AUTO planner does not prove Internet connectivity. A machine without the
required privileges, systemd, TUN, IPv6 or trusted boot policy can refuse
instead of silently dropping to a weaker mode. An enrolled full-wide device
cannot be downgraded by host planning. Do not change profile to work around a
refusal until the operator has checked the protected transition.

The gateway/TPROXY profile is a separate, unaccepted LAN-host design. It does
not turn this workstation into a protected LAN gateway. SOCKS is an
application setting; full-wide is a privileged host policy with a guard and
recovery lifecycle.

For an enrolled device, the operator's authenticated public bundle fixes
`socks-only` or `full-wide-tun`. Online enrollment uses an explicit profile, not
AUTO. The [SOCKS installation command](install.md#enrolled-socks-only-device) is
`install.sh client --upgrade --bundle <public-dir> --device-id DEVICE_ID --profile socks-only`
after prepare/inspect/redeem; it works without disabling cloud-init because it
does not capture the host. Do not select SOCKS to bypass a full-wide refusal on
the same profile. `systemctl stop aegis-client.service` closes its listener;
`systemctl start aegis-client.service` restores it. Other applications keep their
native route throughout. See the installation page for privileged commands,
private proxy credentials and package removal.
