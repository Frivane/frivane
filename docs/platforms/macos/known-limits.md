# macOS: known limits

See [the user guide](user-guide.md) for installation and operation.

## Renewal outcomes that cannot be installed (v32)

Built, notarized and installed from v32 (S23c; v33 is extension
0.1.0/33). The parked and superseded paths below are tested in source;
no installed receipt of them is recorded here.

- **The incident (27 October, installed v31, macos-test-2).** The device
  certificate (2026-10-22T18:23:56Z to 2026-10-28T11:43:50Z) was renewed
  at the 06:20:41Z Connect. The authority signed a 24 h successor ending
  about 2026-10-28T06:20:41Z, before the predecessor; the provider refused
  it (`local_refused`, no check named) and kept the request journaled.
  Because the authority had already replaced the device's registry record,
  the relay no longer admits the predecessor, and every Connect recovered
  the same receipt, refused it again and failed the start.
- **The lifetime rule.** A renewal from the due instant (two thirds of the
  lifetime) extends its predecessor only while the device lifetime T is
  below about 3 x the authority's `lifetime_secs` L (plus 180 s). With
  T = 494394 s, L = 86400 s, the predecessor ending 2026-10-28T11:43:50Z
  and the CA 2026-10-28T11:52:13Z, the authority (which signs now + L and
  refuses a certificate that would outlive its CA) had three bands: from
  2026-10-26T13:58:12Z to 2026-10-27T11:43:50Z (78338 s) every renewal gave
  a shorter successor; only from 2026-10-27T11:43:50Z to 11:52:13Z (503 s)
  would one have extended it and fitted under the CA; from
  2026-10-27T11:52:13Z to the predecessor's expiry (85897 s) it refused
  every renewal ("cannot outlive its issuer"). Until v32b (below) every
  identity must have T <= 3L, and the CA's notAfter must be at least
  due + 60 s + L (due being the identity's renewal instant); otherwise its
  first renewal supersedes it.
- **Superseded.** An issued successor the provider refuses is never
  installed and the request is never parked: the start is refused
  (`identity_renewal_pending`), `--cert-status` shows `superseded` with
  `check` (for the incident: `renewal_successor_not_extending`), and later
  Connects ask only for the receipt, paced by the backoff (60 s doubling to
  15 min) instead of at every Connect. Only an import (or v32b) recovers.
- **Parked.** A request the authority only rejected (Rejected or
  RecoveryRequired, no issued answer seen) is parked: the installed
  certificate keeps carrying traffic and the request is retried after the
  backoff. A parked request runs an epoch, so disconnect before
  `--import` (`session_live` otherwise).
- **Only a settled request is parked (v32 review).** The authority answers
  Rejected for every issuer error (another device's retained issuance, a
  registry or receipt read error, a failure after it published the
  successor), so Rejected does not prove it committed nothing. A request
  is parked only when every request of it was answered in this provider
  process: written in that step, or parked before, and no answer lost,
  timed out or `Unavailable`. A request found journaled at a provider
  start (a v31 leftover, or after a reinstall or reboot), or one whose
  earlier answer was lost, is never parked: it stays journaled, every
  start is refused (`identity_renewal_pending`, state `pending`,
  `last_failure` `rejected`), so no relay dial presents a predecessor the
  authority may have superseded. Recovery is the authority issuing for it
  (its receipt) or an import.
- **Pacing after a rejection (v32 review).** Beside a journaled request
  whose last attempt the authority answered Rejected or RecoveryRequired,
  a Connect within the backoff (60 s doubling to 15 min) is refused with
  no attempt (log `state:pending`); only an unknown outcome (no answer, a
  timeout, `Unavailable`) is still retried at the next Connect. Once
  expired, only a definite outcome closes the gate for later Connects
  (nothing recoverable, a definitive receipt check, or a rejection of a
  settled request); any other rejection closes it for that start only, and
  the next Connect tries the receipt again after `EXPIRED_RECOVERY_SECS`
  (5 min).
- **v32b needs a shared change.** Accepting a shorter, otherwise verified
  successor needs one owner-approved aegis-client change (the library's
  "must extend" rule, checked again at every capture) together with the
  extension's own. Not in v32.
- **After a provider restart (v32 review).** The provider remembers an
  issued-but-refused answer only in process memory. The authority replays
  a retained receipt only until the earliest of: the successor's expiry
  (for macos-test-2 about 2026-10-28T06:20:41Z at L = 24 h), a change of
  the authority's device CA, profile or registry record of the device,
  and a revocation. A request journaled before the restart is never
  parked, so a Connect after any of those reads Rejected and is refused
  (`pending`, `last_failure` `rejected`, no check) instead of
  `superseded`, but it never captures the superseded predecessor and
  never dials the relay with it, whatever the time. macos-test-2 needs an
  import either way: import macos-test-3 without connecting macos-test-2,
  unless the relay owner confirms neither cut-off has passed and the
  `superseded` check is wanted.
- **Rollback.** Do not roll back to v31 while a request is parked: v31
  ignores the parked leaf and writes a fresh request. v32 never parks that
  request (its history is unknown to v32): it stays journaled, so every
  `--connect` is refused with `identity_renewal_pending` (the tunnel does
  not connect) and, after a rejection, retried only after the backoff,
  until the authority issues for it or an import replaces the identity.
- **Older hosts.** A v26 to v31 host cannot decode `parked`, `superseded`
  or `check` (`reply_malformed`); use the v32 host.

## Not yet proven on the installed client

Source tests do not establish installed acceptance, throughput, or leak-free operation.
