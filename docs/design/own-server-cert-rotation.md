# Own server: certificate lifetime and rotation

Status: design G-04/OS-10; the source for stages (1)–(3) is prepared for the
build, not Rust/native acceptance. [Implementation, limits and commands for the
builder](../operations/ownserver-rotation-source-20261116.md).
Lifecycle base: 5e61b1287174e0b07e8df6993b2f8a8f474ea405; the agreed wire
contract is `e09c0077:docs/operations/ownserver-wire-20261116.md`.
**Automatic leaf rotation and an explicit legacy migration are now mandatory
before release. Warnings alone do not close this release gate.**
G-06/G-07/G-08 belong to another line: descriptor policy, target policy and
service hardening are not changed in this change.

## What expires

In the original lifecycle base, `aegis-provision/installer/install-own-server.py:88–89,704–773`
creates a CA for 825 days and a server leaf for 824. Servers already installed
this way must be accounted for separately. In the wire contract e09c0077, **new**
installations get a leaf of 90…200 days and a CA of 730…1825 days. The old
lifetimes must not be used as an estimate of the margin of a new installation.
One server.pem in the original base is used for outer TLS, inner TLS and
enrollment TLS (`:935–964`); this does not mean the trust roles are the same.
Devices by default get a leaf of 30 days (`:966`), and renewal is due at
two thirds of the lifetime. A binary update does not replace the certificates
(`:801–811`); reinstalling over an existing state is not a safe rotation.

The first failure may come **before** day 824: the issuer may not issue a device
leaf with not_after beyond the CA. When the remaining CA lifetime is below
30 days, a new full default lifetime may no longer be issued. An old valid device
cert does not extend the CA and does not allow ignoring its expiry.

For each artifact, show not_before/not_after in UTC, seconds_left and the state:
not_yet_valid / valid / expiring / critical / expired. The original lifecycle.v1
used 90/30 days regardless of the leaf lifetime. The new source server status
v2/owner use a shared policy v2 module; old v1 replies are validated separately
by the old rules. This still requires paired compile/native qualification.
Policy v2 is below. Exact not_after is already expired.
Status shows the CA/server/enrollment roles, not private keys, PEM bodies or
device secrets. A read/parse error does not turn into healthy.

## What the owner sees

The local server status and the owner `aegis-provision status` get the same
certificate summary from the Rust server command. The warning says explicitly:
updating the program does not replace the CA/leaf by itself; prepare a
rotation/trust migration before the deadline. For expired, do not disable TLS
and do not move the clock back. The time check is a local observation, not a live
handshake or readiness of all devices. The command can successfully read an
expired certificate, but health must demand action and not report "certificates
are fine".

## Requirements for a full rotation

### Mandatory migration of already installed servers (OS-01/02/10)

Reissue is needed not only after two years. Already installed CA/leaf contain
shared subject/issuer/DNS markers and serial=1 (OS-01), and the saved profiles a
shared DNS ServerName/SNI (OS-02). Fixing the generator for new installations
**does not fix the existing ones**: the rollout must have an explicit owner action
"Reissue certificates", an inventory of the old markers and a verifiable outcome.

The wire parameters are defined by another line, OS-01/02/03/04. The signed
profile uses a **flat optional `secure_grpc_path`**. There is no nested
`own_server_wire` in the profile. `version=1`, `server_names=[IPv4; 3]` and
`secure_grpc_path` belong to the private `wire.json`/materials IPC, not to an
additional client trust anchor. The new TLS identities are the declared IPv4,
with a check of the pinned CA and the IP SAN; DNS SNI is not sent. The lifecycle
does not invent a second wire schema and does not change someone else's
generator. At the prepare stage, new CA/leaf with these parameters and a
successor profile are created; the previous profile and pins are not edited
in place. The public trust/profile and transport paths are delivered in one
authenticated transition. Changing only server.pem with the old SAN/profile is
forbidden.

With a legacy pin on a DNS name, a cross-signed CA alone will not fix the name
mismatch. A staged compatibility leaf/route for the old profile is needed, or an
explicit update of all devices before the new IP-only chain is activated. During
the overlap, the legacy listener/leaf still reveals the old markers; OS-01/02
must not be declared closed until it is retired and active probes of
TCP/QUIC/enrollment are run. Devices not updated by the end of the window require
explicit owner recovery, not a TLS bypass.

Automatic leaf renewal is a separate stage after the transactional
prepare/activate/rollback is ready: start it well before expiry, keep the same
valid trust/profile contract and private custody, and check all TLS roles after
the restart. The time check in status is only a warning, not this mechanism. The
application must show the warning and the migration/overlap state, and not
promise that a binary update replaced the certificates. Acceptance of OS-10
stays open until the reissue command, automatic leaf renewal and the native
migration matrix are implemented.

### Explicit transition P0 → P1 and exactly two routes

1. Before starting, the owner chooses "Reissue certificates and move the
   profile", and sees the P0/P1 digest, the old/new TLS identities, the path
   fingerprints, the lifetimes, the list of devices/compatibility and the cost of
   the cutoff. Ordinary update/reuse keeps the exact names, path and bytes of P0,
   even with `.invalid`; adding a new field there retroactively is forbidden.
   Binary update, leaf renewal and profile migration are three different
   intents, not one hidden flag.
2. First rebuild/check the current desktop and mobile readers as a pair. The old
   parser must reject P1, not ignore `secure_grpc_path` and open the historical
   path. The new reader keeps reading P0 without changing its bytes. An unknown
   capability/offline device is not counted as confirmation.
3. Prepare creates staged CA/leaf/keys and P1 with IP identities and one new flat
   `secure_grpc_path`; the four members of the bundle have an exact digest. Old
   private keys are not sent to devices. A predecessor-signed CA/profile
   transition links P0/P1, the roots, the window and the plan. Confirmed owner
   intent/root custody, journal/fsync and CAS precede any switch.
4. **Today the server supports one path; the alias is not implemented yet.** A
   future server-only transition owner holds primary P1 + one exact P0 alias.
   P0=None means exactly the historical secure path, not a wildcard. The profile
   still contains one flat field; no array/alias list is added to it. The alias
   allows only the same enrolled H2 carrier with the previous bounds/admission,
   device mTLS, live registry and target policy. Shared-token/WS/old ingress
   routes do not return. Knowing both paths does not give access.
5. The default grace is 14 days, the hard maximum is 30 days from activation. The
   deadline is also not later than the end of the signed transition and than the
   earliest not_after of the serving P0 server/CA certificates minus 24 hours of
   operational margin. If there is no margin, the plan refuses and offers
   recovery, and does not draw a fictitious 14 days. The deadline is stored
   durably; a restart and a clock rollback do not start the grace over. Before
   each new request/publication, a fail-closed check of the window applies. A
   persisted observed-time floor/terminal retired state and a monotonic
   projection are needed separately: on resume with an unprovable remainder/clock
   rollback, the alias is not enabled again. This is not hardware protection
   against root/a rollback of the whole disk. Already open P0 H2 streams and
   legacy-credential TCP/QUIC sessions also get a plan-bound expiry lease and a
   bounded cleanup (target guard 5 s when the runtime makes progress), otherwise
   removing the URL would leave an infinitely live grace. Check the path and the
   credential generation: knowing the P1 URL does not extend the P0 TLS lease.
   There is no such lease yet; the existing G05 registry guard does not implement
   it by itself.
6. Two paths **do not solve the name/CA mismatch**. Separately verified bounded
   TLS credential resolvers for outer/inner/enrollment/QUIC are needed: a legacy
   DNS SNI may select the old compatibility chain, no-SNI/IP the new IP chain.
   SNI selects a certificate, never authorization. Such distinguishability is
   acceptable only if it is proven for each paired-updated client/role. If two
   clients give an indistinguishable ClientHello but expect incompatible
   SAN/roots, the migration is blocked until a tested compatibility-chain/
   staged-trust solution; the URL path does not choose an already completed TLS
   handshake. One server.pem must not simply be replaced with an IP-only one.
7. Dual trust does not mean two permitted device identities. The registry still
   admits one published fingerprint per ID; a same-key migration publishes the
   successor through CAS, and the old sessions are revoked through the ordinary
   lease chain. An explicit authenticated migration grant/operation is needed for
   the transition **before** the ordinary renewal is due: the default device cert
   lives 30 days and the ordinary renewal is due around day 20, so waiting for
   renewal alone does not fit in the default grace. The ordinary Renew must not
   be silently extended, and an expired/revoked cert must not be allowed.
8. The device first verifies the transition with the old trust, atomically saves
   P1/pins, gets the successor cert and really connects over P1/IP/the new path.
   Only a fresh authenticated acknowledgment, bound to the plan nonce, the P1
   digest, the device/key and the current registry generation, counts as
   adoption. An issued receipt, reading a file, the owner status or a
   successfully written SSH result do not prove that the device applied the
   profile. There is no such migration ACK yet.
9. On the old P0 during the grace, the device works only while its cert and a
   compatible TLS chain are valid. The owner sees "X/Y confirmed P1; the rest
   will lose access on DATE", earlier at their own expiry; a client of the new
   version shows migration pending. An old binary can show only its own TLS/
   connection error — it must not be promised a new warning. After the cutoff the
   old path goes to the same decoy/unknown-resource handling, and the old
   credential resolver is removed. Auto-fallback to P0/the old public mount/TOFU
   is forbidden.
10. Before activation, the owner may postpone the plan. After it, there is no
    unnoticed extension beyond the hard deadline; unconfirmed devices go to
    explicit recovery, not un-revoke. A pending P0 invitation does not turn into
    a P1 invitation: it is cancelled for the old ID and, if needed, a new ID is
    issued at the owner's decision. The registry/floor/tombstones, the metadata
    names/chronology and the software build floor are not rolled back from the
    rotation backup. With a concurrent revoke/package upgrade, the old rotation
    plan does not pass CAS — a verified rebase/recovery is needed.

The old CA/DNS/paths stay visible to probes until real retirement. The presence
of P1 or the alias does not close OS-01/02/04. TCP, QUIC and enrollment must be
checked; 9445/its metadata are not closed without a separate accepted same-tuple
transition of OS-03.

### Automatic leaf renewal — a release minimum, not an identity change

- A separate local Rust command from the signed binary and a bounded scheduler/
  retry job; not part of the read-only status, device revoke/list or the public
  enrollment API. Neither a device CSR nor knowledge of the path gives the right
  to get a serverAuth certificate. The signature is under owner/issuer custody;
  the relay does not get the CA private key. The specific UID/fd/unit privileges
  are agreed with hardening separately, without a blanket chmod/chown.
- Ordinary renewal keeps the current CA, the IP/SAN or the **exact legacy names**,
  the profile bytes/digest and the path. A legacy `.invalid` stays legacy until an
  explicit P0→P1, and is not considered a fixed OS-01. The fresh IP-only
  generator must not be silently called to replace the identity of a legacy
  server. Leaf rotation does not itself require a change of the bundle if it
  contains only the previous roots/names/path, and not the hash of the server leaf
  itself.
- Due: `not_before + ceil(2L/3)`, L is the actual lifetime of the leaf. The
  scheduler looks no less than once a day and after startup; bounded retry with
  backoff/jitter and a deadline; the last attempt/success/next due/error code are
  shown to the owner. At 90 days the first attempt is after 60 days, margin ~30;
  at 200, after 133 days 8 hours, margin ~66 days. This is a calculation in
  seconds, not rounding the lifetime to whole days. Show a job error at once; do
  not wait for the certificate-warning threshold.
- New keys/leaf get verified SAN/EKU/chain, a chosen 90…200 days and not_after
  inside the CA. If the CA does not allow the minimum 90 days with margin, the
  ordinary renewal refuses and requires a CA transition/recovery. Do not sign
  beyond the CA lifetime and do not mask the problem with endless emergency short
  leaves.
- Staging/journal/CAS, atomic publication of key+chain/config, a bounded reload
  of all TLS roles, a new-handshake probe with the pinned CA/expected identity,
  rollback only to a still valid credential. Never "delete the old key first".
  The registry/device authorization and the durable software build floor are not
  reset by this. Two separate renames of key/cert are not an atomic pair:
  immutable credential generations and a consistent config publication/activation
  barrier for all TLS roles are needed, with recovery from a mixed state. The
  current custody loader does not allow aliased parents; its symlink-pointer check
  must not be silently replaced.
- Automatic server leaf renewal is mandatory before release. CA rollover has a
  separate owner-confirmed trust migration; unattended CA activation is not
  considered an automatically agreed replacement of this intent.

## Proposal for lifetime policy v2 (not code yet)

L=`not_after - not_before` in whole seconds, strictly positive; the remainder R is
a saturating subtraction. For the **server leaf**:

| Purpose | Threshold/moment | L=90 days | L=200 days |
| --- | --- | --- | --- |
| Auto-renew due | not_before + ceil(2L/3) | 60 days | 133 days 8 hours |
| expiring | R ≤ min(30 days, ceil(L/5)) | remainder 18 days | remainder 30 days |
| critical | R ≤ min(14 days, ceil(L/10)) | remainder 9 days | remainder 14 days |

First expired at now≥not_after, then not_yet_valid at now<not_before, then
critical/expiring/valid. An invalid window/PEM is not healthy. For the CA, a
warning at 180 and critical at 120 days are proposed separately: this is a budget
for the trust/device migration and for the ban on issuing a leaf beyond the CA,
not a rotation frequency of a short server leaf. In a chain, the kind (CA/leaf)
is taken from the X.509 metadata, not only from the role name of the file. The
states of staged/active certificates and automation failure must be
distinguished; "the leaf is still valid" does not hide a failure of the renewal
job.

The current owner `valid_notice` independently reproduces v1 90/30, so only the
server classifier cannot be changed: it would start rejecting status replies. A
paired shared Rust policy + versioned owner reply/negotiation and a rebuild of
UI/FFI are needed; do not confuse this version with the private wire
IPC.version=1 or the schema of the signed bundle. Until then v1 remains a
diagnostic, but **is not suitable for releasing leaves of 90…200 days**.
Tests for v2: lifetimes 90/91/120/199/200 days, the issue day is not expiring,
exact due, both thresholds ±1s, exact expiry, not-yet-valid, malformed/oversized
PEM, a legacy 824-day leaf, CA bounds, a CA/leaf chain, integer overflow and a
mixed-version refusal.

## Additional CA/trust transition invariants

1. Keep the device IDs, same-key identity, revocation tombstones, invitation
   consumption, registry generation/floor and the protected profile pins.
   Neither init of a new registry nor a rollback of snapshots is a migration.
   The owner names and the first/latest issuance summaries are also kept. Before
   the receipt_namespace changes, archive the dates of the still retained
   predecessor receipts while they can be verified by the old CA; do not invent
   unknown legacy dates.
2. The new CA1 and keys are generated by Rust from the signed AEGISOWN1; strict
   private custody, an explicit transaction journal, durable backups and a
   rollback intent **before** the first publication. Do not pass the CA private
   key to clients or to logs.
3. The old CA0/issuer and the new CA1/issuer overlap in time. Before the server
   chain is changed, the device verifier must accept both CAs, but registry
   authorization stays mandatory: a trust root alone does not give access.
4. Use the existing predecessor-signed CA transition/profile transition with exact
   predecessor/successor hashes and a bounded window. The public profile/CA pins
   are updated by an authenticated migration, not by replacing files "with the
   same name". This applies to the outer, inner and enrollment roots.
5. On a single 443 it cannot be assumed that an old client will report its trust
   CA. A candidate for a compatible chain: CA1 cross-signed by CA0 and a leaf
   under CA1. The old client builds a path through the cross-cert to CA0, the new
   one to CA1. The cross-cert cannot live longer than CA0. Separate webpki/Apple/
   Windows/Android path-builder tests are needed; without them do not declare
   such compatibility.
6. Same-key renewal moves the device certificate to CA1 inside the transition
   window. The registry fingerprint changes at a new generation; an authenticated
   client restart accepts the successor. A revoked ID does not return.
7. Only after dual trust/transition is ready, publish the new outer, inner and
   enrollment server chains and switch the services. TCP/QUIC and neighboring
   client versions are checked separately. A failure leaves a known valid
   configuration, not mixed-generation keys/certs.
8. Remove CA0 from the server device trust and finish the old issuance only after
   all permitted devices are migrated or after an explicit decision to revoke the
   offline devices. The grace is not infinite: the owner chooses the offline
   horizon before the work begins. The old CA0 key is deleted/archived by a
   separate permission.

## If the lifetime has already expired

For a leaf of 90…200 days this is a normally designed recovery, not a rare case
after two years. If **only the leaf expired**, the CA and the needed
identities/profile are still valid and the CA is enough for a new
policy-compliant leaf with margin, the owner's SSH/console runs a separate signed
Rust recovery-renew under the same CA with the same SAN/names/path, an atomic
key/chain deployment and a pinned handshake probe. A device with a valid device
cert then returns without a new CA/invitation. If the CA is still valid but no
longer allows the minimum 90 days, this is not a promise of leaf-only recovery: a
CA transition/out-of-band recovery is required. This is especially important for
the legacy pair of 824/825 days, whose CA is almost expired at the leaf expiry.
An expired old leaf is not a rollback candidate. Do not mix availability recovery
with a hidden `.invalid`→IP migration: first restore the previous trust, or
explicitly perform a full owner-confirmed transition with out-of-band delivery.

If the 30-day device cert also expired during the downtime, the ordinary renewal
is not obliged to accept it. A separate admin recovery grant/CSR same-key proof
with a CAS of the old fingerprint/ID and delivery through a verified owner
channel is required; not recognition of an expired certificate as valid TLS
proof. Revoked IDs are not restored. If the CA expired/the transition signature
is already unusable for a verifiable network path, owner out-of-band trust/
profile delivery and an explicit recovery of each device are needed. A retained
private device key/ID can be kept given a verified proof, but seamless network
recovery without valid trust is not promised.

- TLS verification must not be bypassed, a new CA must not be trusted
  automatically, any host key must not be accepted and the system time must not
  be reduced.
- The owner control plane is a separately verified SSH host key or the VPS
  console. Through it, the signed Rust package is installed, the inventory is
  collected, CA1 is created and the new public trust/profile is delivered to each
  device over an explicitly authenticated owner path.
- An expired cert does not become a valid network proof. For a still permitted
  ID, an explicit offline/admin rotate-invite/CSR flow is possible, with a CAS of
  the expected predecessor and a check of key ownership. This is a separate
  recovery intent, not an automatic "allow any old cert". Revoked IDs are
  excluded.
- If the owner trust, the backup or the keys are lost, an explicit new
  installation/re-enrollment of the devices is needed; this must not be presented
  as a seamless rotation. The old registry/floor/tombstones are kept as evidence
  of the outcome.

## Scope and estimate

The earlier 15–25 days of source/tests + 5–10 native no longer describe the
minimum: the contract now includes short-lived leaf automation, an explicit
legacy rollout, a two-route cutoff, TLS compatibility and real adoption proofs.

### Minimum before release — 32–48 engineering days of source/tests/integration

| Package | Days | Completion condition |
| --- | --- | --- |
| Inventory/plan/journal, CAS, atomic credential deployment | 3–5 | Crash-safe prepare/activate/recover; do not roll back the registry/build floors |
| Same-CA automatic leaf renewal and leaf-expired recovery | 5–7 | Scheduler, custody, retry, reload/probe, owner error state |
| Explicit CA/profile/IP transition and paired client adoption/recovery | 8–11 | Strict readers on all platforms, same-key migration grant, pin persistence |
| Two H2 routes + TLS compatibility + bounded cutoff | 6–9 | Exact alias/deadline, old/new roles, fresh authenticated ACK, no fallback |
| Owner UI/status, relative policy v2 and agreement on package/role custody | 6–8 | Not a version-only/file ACK, compatible status readers, warning UX |
| Fault/negative/integration tests and source qualification | 4–8 | Rust/full CI Clippy, isolated crash/fault tests, matrix inputs and review |

Plus **10–15 engineering days of native/installed acceptance** on the supported
Linux/macOS/Windows/Android/iOS once paired builds/devices are available:
90/200-day simulated clocks and real probes, leaf-only expiry, CA expiry, offline
devices, route cutoff/restart/clock rollback, wrong IP/CA/path, revoke during
migration, concurrent package update, TCP/QUIC/enrollment, fault cuts. This is
42–63 engineering days of total work, not a calendar date and not a grace length;
review, lab availability, the owner key ceremony and build queues are external
dependencies.

### After release — a guide of 10–18 source/tests + 5–8 native days

Additional owner policy/diagnostics of mass adoption, convenience of backup/VPS
move and IP change, opt-in unattended CA activation under a pre-approved policy,
additional private/public-domain deployment variants and long offline scenarios.
They do not replace the minimum above and do not allow silent trust edits.
Observability and convenience can be extended later; automatic leaf renewal, a
safe legacy transition and a fail-closed expired recovery cannot be postponed
beyond the release.

The estimate does not include a separate implementation of OS-03 same-tuple443,
other people's descriptor/target-policy/unit changes, release keys,
B-04/B-05/B-10 and proof of indistinguishability from a public site. The alias is
still absent; automation/policy v2 are prepared source-only, not qualified by a
build/native acceptance. OS-10 and the overall release remain open, not "closed
by a design document".
