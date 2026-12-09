# Cloud-init installer residue proof

`aegis-debian13 cloud-inert inspect` returns a typed `{proven_inert, evidence}`
observation. It distinguishes absence from structurally inert installer residue.
Neither an inspection nor a disable marker alone is installed boot admission.

The Rust collector requires negative package, executable, generator, seed and
execution-trace facts. It validates fragments, every supported directive,
conditions, overrides and dependencies, effective PID1 states and UnitPath,
then repeats PID1 and retained-descriptor observations. A loaded parent cannot
hide a live dependency behind a missing executable. An orphan dependency is
retained in the graph and needs a not-found parent with no effective pulls.
Unit names, configuration names and unit/configuration hashes grant nothing.

Remaining network YAML has a closed passive grammar: network, optional version2,
ethernets, interface names and literal dhcp4/dhcp6 booleans. The field's
90-installer-network.cfg sample is covered with and without a disable marker.
Aliases, tags, hooks, datasource directives and unknown syntax refuse. Receipts
contain digests and closed states, never seed/configuration contents.

`mounted-root-classic` reads the fixed `/root`; `mounted-root` reads `/sysroot`.
Neither runs mounted code, a candidate loader, systemctl or a chroot. These
observations and `inspect` keep `recurring_barrier=false`.

## Classic amd64 integration

The existing closed classic verifier remains the whole-image caller. Rust's
`factory-classic NONCE` authenticates the complete old late-helper with nonce
normalization and replaces only its mounted-cloud section. The parent `/init`,
root/namespace prelude, initrd cloud refusal, identity, overlay and final root
checks remain independently verified. PID1 holds on every failed late-helper
status; a child inspection exit status cannot substitute for the gate.

The factory derives a frozen amd64 ELF interpreter/transitive dependency graph
without ldd or candidate execution. It rejects RPATH/RUNPATH and loader audit/
filter extensions. Its no-clobber hook carries the program, private loader and
libraries, a closure manifest and exact generated helper. It also supplies
identical public loader/library witnesses when the stock copy omitted one.
`verify-classic-extension NONCE` validates the complete private projection,
metadata, public witnesses and absence of extra loader/hwcaps directories.
The existing whole-image verifier then checks every other role, public package
provenance, cache, modules and exact parent continuation. Its streamed native
roles are derived from this Rust factory, never an arbitrary path allowance.

`gate-classic NONCE` requires the frozen closure, mapped executable identities,
cleared loader environment, namespace, quiet early network and a complete mounted
observation. A 60-second alarm bounds it. Only success publishes the no-clobber
root-owned mode0600 tmpfs marker, bound to boot ID, nonce, closure and observation.
The marker cannot select its own expected bindings.

After the whole-image and normal-boot identity checks succeed, the trusted caller
passes its fresh projection to `bind-classic-boot`. Rust validates that projection
against the fixed current owner and image, changed boot and retained source files,
compares the marker to repeated current host facts, then revalidates custody.
The joined comparison has `recurring_barrier=true`; standalone
`whole_image_verified` and `host_admission` stay false and
`whole_image_caller_required=true`. Importing a saved projection or calling this
command manually does not replace the complete whole-image caller.

Preparation may defer a successful inert stage observation only on classic
amd64. The installer cannot take that pending state through its stock-image or
inactive-owner branch. A current inert host with an owned image missing the
native closure refuses. The native executable is carried with the classic owned
helpers, including the native removal footprint and a separate 32MiB executable
bound. Dracut and arm64 keep their existing residue refusals; an AArch64 CLI build
and portable ELF fixtures do not qualify an arm64 frozen closure.

## Validation and remaining qualification

Run `cargo test --locked -p aegis-boot-policy --lib cloud_inert` on Linux. The full
crate additionally needs protected root execution and the CI's serial test mode.
Python wiring tests exercise schema mutations, pending-state refusal, caller
ordering, missing whole-image/owner/closure and native-helper custody. Existing
boot/dracut behavioral contracts retain their stock-image negative cases.

This source is not an installed Desktop/full-wide PASS. A real complete amd64
image, parent/gate error and timeout execution, fresh Desktop boot/install/traffic/
DNS/reboot/purge cycle, separate stock cloud control, independent R10 review and
exact-source CI remain qualification gates. The private attempt report records
executed checks separately from preparations in section r8.
