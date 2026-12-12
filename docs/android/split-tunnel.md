# Apps outside the tunnel

[English](split-tunnel.md) · [Русский](split-tunnel.ru.md)

In Android, open the Frivane settings → "Apps outside the tunnel".
Find an app by name or package name, mark it and save the choice.
A running VPN reconnects so that Android applies the new list.
An empty list keeps all apps in the tunnel, as before this setting existed.

The selected apps reach the internet directly, from the address of the user's
network. Frivane protection does not extend to their connections. Android
without root does not hide the sign that a VPN is on: excluded apps can still
see it. The system setting "Block connections without VPN" may block their
direct access. So choosing an exclusion does not by itself guarantee that any
particular bank will work.

The mark "Often break under VPN" is a hint for some banks, Gosuslugi and MAX,
not an automatic exclusion. On first launch no apps are selected.
The list of hints does not use the network and does not install other apps.

Frivane, system apps and apps with a shared UID cannot be selected.
For system apps the ban is deliberately wider than the minimal list of network
services: it also protects the firmware components of different manufacturers.
A shared UID is forbidden because Android applies routing per UID and would
otherwise also send directly other packages that the user did not select.

Rust stores the list in the private file `excluded-apps.json` next to the other
core settings. A write replaces the file atomically only after the whole list is
checked. The shell passes the PackageManager facts: package name, UID and system
flags. Decisions about what is allowed, the hints, reading and writing belong to
Rust. The shell draws the screen, searches by displayed names and passes the
draft of the selection.

Before every creation of the interface, the core checks the saved packages
again. A removed app is skipped, and its selection is kept until the user next
saves the list. If a package has become a system one or has received a shared
UID, creation of the new interface stops. Open the list and clear the mark on
such a package. Damaged settings are not silently turned into an empty list: the
screen offers an explicit reset. A failure to read or apply also stops the
creation of the interface.

## Checks after the hosts are enabled

All compilation commands and test suites run on an allowed host, through the
installed wrapper and the matching lock. Do not run them on the owner's Mac.

1. On the full-contract commit `cdc185c4`, run
   `cargo test --locked -p aegis-client --test android_split_tunnel` and keep
   the RED result: the implementation module is still absent. The original
   contract is recorded in `45239372`.
2. On the final head, run the same command and get GREEN.
   The tests check an empty list, hints without auto-selection, saving and
   reading, clearing, wrong names, the ban on itself, system packages and a
   shared UID, package removal, a change of its properties, data corruption and
   write errors.
3. Run `bash scripts/test-android-split-tunnel-contract.sh`.
4. Run the whole executable list of `jobs.rust` steps from
   `.github/workflows/ci.yml`, including
   `cargo clippy --keep-going --workspace --all-targets --all-features -- -D warnings`
   and `cargo test --workspace --all-features --no-fail-fast -- --test-threads=1`.
   Check both ratchets without changing their baselines and exceptions.
5. On the Android host, build JNI for `aarch64-linux-android` with the `chrome`
   feature, compile the Compose shell and pack the APK with the standard
   process. Host tests do not compile the Android branch of JNI.
6. On a phone, check RU/EN, search, screen rotation during saving, the absence of
   auto-selection of hints, and that Frivane and system components are
   unavailable. On a controlled network resource, compare the exit address of an
   excluded app and of an app in the tunnel; check DNS, IPv4 and IPv6. Then clear
   the list and make sure both apps go through the tunnel again. Check the
   restart of the process and of the phone, removal of a selected app, and the
   block-without-VPN mode.

The run hosts were switched off when the change was prepared. RED, GREEN,
clippy, the full CI suite, the APK build and the phone trials were not executed.
Local short checks are recorded separately in a private receipt.
