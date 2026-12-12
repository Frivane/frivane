# Linux wide capture admission (B-09, 40/41)

[English](wide-strict-admission.md) · [Русский](wide-strict-admission.ru.md)

This is a **proposed source fix**, not an installed/native acceptance.

## Supported strict scopes

`aegis-wide-enable.sh --mode=redirect` forcibly selects
`AEGIS_WIDE_PROTECTION_SCOPE=strict`. The helper also selects `strict` by
default. Before probes, changes to the active firewall chains and the resolver,
it requires:

- `AEGIS_WIDE_BLOCK_LEAKS=1`, `AEGIS_WIDE_BLOCK_IPV6=1`; UDP is either blocked
  (`AEGIS_WIDE_BLOCK_UDP=1`) or moved through the canonical
  `AEGIS_WIDE_UDP_REDIRECT_PORT` in the range 1..65535;
- the cgroup of the verified **live service** (`AEGIS_WIDE_EXEMPT_SERVICE`), not
  only a caller-supplied path; the existing check of MainPID, membership and
  generation stays mandatory;
- without TUN: terminal IPv4 OUTPUT DROP, IPv6 OUTPUT REJECT and IPv4/IPv6
  FORWARD DROP;
- with `AEGIS_WIDE_IPV6_TUN_DEV=aegis-tun0`: an independent **armed guard**,
  verified against the trusted administrative state and the live inet
  OUTPUT/FORWARD base chains `type filter`, `policy drop`. The TUN name and the
  presence of a file are not sufficient by themselves.

The wrapper keeps `BLOCK_UDP=1`. The real installer and persisted units may pass
`BLOCK_UDP=0` together with a UDP redirect port: delivery to the local proxy is
allowed, and residual UDP runs into the terminal DROP (strict has no general UDP
RETURN). In both cases a verified live service cgroup is mandatory.

Legacy guard: schema/version `aegis_legacy_tun_guard_v1`, `armed=1`, the same
service and TUN, exact 980/981. Device guard: schema v1/v2, `armed=1`, the same
service/TUN, full-wide profile, ports 15080/15081. State is read through a
protected metadata reader. The guard lock is held for the duration of the
netfilter transaction; a device writer lock that is already held is not taken
again. `preflight` does only a readback, does not call guard block/bind and does
not create guard locks that are missing.

`install.sh` selects the service-cgroup model also for a direct
`client-wide-redirect`, not only for TUN/wrapper; broad UID/IP/mark exceptions
are not brought back for compatibility. Default full-wide TUN activation and
boot reapply are supported without an `AEGIS_WIDE_PROTECTION_SCOPE` override.

Non-cgroup UID/mark/relay-IP exceptions are not allowed in strict. If a service
cgroup is selected, these legacy parameters are still ignored, not turned into
extra exceptions. In the wrapper, SSH is released only by the exact IPv4 tuple
`SSH_CONNECTION`, `ESTABLISHED`, `REPLY` and the original tuple. There is no
port-only, peer-only or relay destination-only bypass.

## Explicitly disallowed combinations

- The wrapper `--mode=tproxy` always returns an error before the configuration
  is prepared and before any network/state mutations. Ownership/conntrack
  support for it is not proven; the old broad exceptions are removed. The
  independent disable and the Redirect deadman are kept; the refusal does not
  remove protection that is already installed.
- `BLOCK_LEAKS=0`, `BLOCK_IPV6!=1`, a UDP opt-out without a valid proxy port,
  non-service exemptions and TUN without an armed guard return an error from
  `preflight`/`apply` before firewall probes/writes.
- The earlier blanket refusal of full-wide TUN from `f0ee1de0` was an
  **unapproved narrowing of the product (P1/SOURCE NO-GO)** and has been
  removed, not worked around with a compatibility variable.

### TPROXY: open question for the coordinator

The public `gateway-tproxy` is already forbidden by the source B-14 gate of
`install.sh` before install mutations. The internal `client-wide-tproxy` still
calls the low-level TPROXY helper; it and the janitor cleanup were not changed.
But the generic persisted unit for such an internal path may call the wrapper
`--mode=tproxy`, which will refuse. The support status of this internal/boot
path must be confirmed, and an ownership-scoped TPROXY activation agreed;
permission to cut the product down is not assumed. The janitor is cleanup-only,
not an activation fallback.

## Non-full-wide compatibility only

A direct lab call of the helper may explicitly select
`AEGIS_WIDE_PROTECTION_SCOPE=compatibility`. This is **not full-wide**, is not
proof of no leak, and is not an automatic fallback. It keeps the old options for
component studies, warning `NOT full-wide`. The wrapper does not inherit this
opt-out. The installer does not switch to compatibility automatically on a
strict refusal. The only installer opt-out is the explicitly chosen non-full-wide
profile `wide-compat`; a local export variable does not survive its activation
call.

`teardown`, status and identity lookup do not require apply-admission: a stopped
service, old settings and an incomplete readiness generation do not block
recovery. The usual guards of paths/namespace/rollback files are kept.

## Checks

The inert contracts execute the real wrapper block and the relocated helper with
a command log. This is not a test of Linux kernel conntrack, cgroup lifetime or
packet denial. What is needed: exact-source Linux CI, an installed/hash-bound
package, independent IPv4/IPv6 packet witnesses, reload/stop/reboot/rollback and
positive owner/management flows. Findings 40/41 remain open for this acceptance.
