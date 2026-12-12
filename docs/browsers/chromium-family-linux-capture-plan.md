# Chrome, Edge and Opera measurement in a Linux guest

The scenario lives in `scripts/qa/browser-capture/linux-guest/`. This document describes what it captures and what it does not. The run itself was not executed here: no browsers were launched, no packages were downloaded, the network was not opened.

The guest is a disposable Ubuntu 24.04, amd64, with no graphical environment. The scenario does not change the host: the host's trust store, keychain and system settings stay as they are. The apt keys and packages are installed only inside the guest and disappear with it. Rollback is destroying the guest, not a partial cleanup of the host.

## What is captured

For Chrome `157.0.8103.38`, Edge `157.0.4341.60` and Opera `140.0.6074.18`, two modes:

- headless — the process flag `--headless`;
- headed — the same browser under `xvfb-run`, with no graphical environment. The `xvfb` package is taken from the Ubuntu archive, which is already trusted by the image. If it is missing, the scenario stops before the measurement and does not substitute headless for headed.

For each mode, against a listener on `127.0.0.1` only:

- TCP ClientHello with SNI;
- TCP ClientHello by IP, without SNI;
- the HTTP/2 stream of this session with SNI, including the preface;
- QUIC Initial (datagrams without a reply).

The full set of files for one mode: `tcp-sni-clienthello.bin`, `tcp-ip-clienthello.bin`, `tcp-sni-h2.bin`, `quic-initial.bin`. `SHA256SUMS` is written first, and only then the status. A file must reach the minimum for its kind (ClientHello from 200 bytes, HTTP/2 no shorter than the magic, QUIC Initial from 1200 bytes) and be listed in `SHA256SUMS` with the same hash. The minimum is not enough. HTTP/2 is called complete only if the preface is assembled the same way as `connection_preface`: the magic, then SETTINGS and the connection WINDOW_UPDATE. The magic alone is not enough: that is a refusal, status `partial`. The SETTINGS body is a multiple of 6 bytes, the connection WINDOW_UPDATE body is exactly 4 bytes. A length of 0, 3 or any other that is not 4 is a refusal, status `partial`. A HEADERS frame with priority shorter than 5 bytes is the same refusal. A ClientHello is called complete only if its fields are read by the same parser as the TCP record: a frame that adds up while the length runs past the end is `partial`. This applies both to the file with SNI and to the file by IP. A QUIC Initial is called complete only if the datagram is exactly one decrypted Initial, as in `_flow_packets`, and the length of each CRYPTO frame fits in the plaintext of this datagram. One such Initial need not contain the whole ClientHello. A long header without such an Initial, including 1200 bytes of `0xC0`, is a refusal, status `partial`. A hash computed only from the file itself and written into both fields does not count as complete. Otherwise the record gets status `partial`. Status `full` is written only when every requested browser and mode (headless and headed, TCP and QUIC) has the full set and a deb with sha256 is found. `partial` is not a full measurement and is not called one.

The listener certificate is generated in the guest's result directory and is not added to the trust store. The browser accepts it with the process flag `--ignore-certificate-errors`. This is the phase 0 path, not an H3 measurement.

## Network and limits

The network is needed only for installation. After the packages and, if headed is needed, after `xvfb`, the scenario itself removes the IPv4 and IPv6 default route (`ip route del default` and `ip -6 route del default`, several times each). Then it reads `/proc/net/route` and `/proc/net/ipv6_route`. A remaining default route is a stop with a message that the external network is reachable. An unreadable IPv4 table is a separate stop: the table is unreadable, which is not the same as "the network is reachable". A missing IPv6 table means there is no stack, and by itself does not count as a route. Until the route is removed, the measurement does not start: headless and headed, Edge and Opera, TCP and QUIC go only after this check.

Each step has a limit: package list update 180 s, browser installation 300 s, signature 30 s, exit check 5 s, one mode 120 s, virtual screen 20 s, listener certificate 20 s, cleanup 15 s. The overall limit of the scenario is 2700 s (45 minutes).

Before the browser, the scenario takes fingerprints of allowlisted paths and takes them again after the measurement. Cleanup removes only a path from this list whose fingerprint appeared or changed, and only processes whose pid, start time and working directory the scenario recorded itself. A foreign pid gets no signal. A `cleanup` step without a "before" snapshot does not count as completed cleanup.

## Versions and signatures

The version is taken from the signed repository and must match the pin (a Debian revision after the hyphen is allowed, a newer version is not). The repositories, key pages and `suite` lines in `signing_sources.toml` are to be checked by the executor against the named page. The fingerprints in the file are deliberately left empty.

| Family | Version | Repository | Key page | Key file |
|---|---|---|---|---|
| Chrome | 157.0.8103.38 | `https://dl.google.com/linux/chrome/deb/` | `https://www.google.com/linuxrepositories/` | `https://dl.google.com/linux/linux_signing_key.pub` |
| Edge | 157.0.4341.60 | `https://packages.microsoft.com/repos/edge/` | `https://learn.microsoft.com/en-us/microsoft-edge/deploy/linux` | `https://packages.microsoft.com/keys/microsoft.asc` |
| Opera | 140.0.6074.18 | `https://deb.opera.com/opera-stable/` | `https://deb.opera.com/` | `https://deb.opera.com/archive.key` |

The component lines (`stable main` for Chrome and Edge, `stable non-free` for Opera) should also be checked against these pages and corrected in the file if a page gives a different set. The executor enters the fingerprint themselves after reading it on the page. While it is `pending-executor-check`, the scenario does not download the key and does not install the package.

## Guest budget

The size of the packages was not measured here. The budget built into the scenario is not a measurement: at least 12 GiB free before installation, 4 GiB of memory, a time limit of 45 minutes. If the guest is smaller, do not start the run.

## What stays `not_captured`

This scenario has not been run yet, so the `not_captured` lists of the profiles do not change.

After a future run with status `full`, only the following can be removed, and only from the bytes of that run: `linux_clienthello`, `linux_user_agent`. If the headed mode is also `full`, then also `non_headless_user_agent` and `headed_sec_ch_ua`.

Even after such a run, the following remain:

- `h3` — the listener does not bring QUIC to 1-RTT and does not write SETTINGS;
- `d6_webrtc`, `android`, `ios`, `windows_clienthello`, `windows_user_agent`;
- `field_experiments`, `accept_language_other_locales`;
- whether the X25519 key matches the hybrid share was already measured in the 2026-11-16 measurement: `x25519_shared_with_hybrid = false`, and this name is not in `not_captured`. The guest run does not return the name to the list;
- for Edge, `chromium_full_version`: the deb version is the version of the package set, not a ClientHello field;
- for Opera, `session_resumption` and `wire_chromium_full_version`: this scenario does not capture resumption.

## HTTP/3, briefly

To capture H3, a server is needed that completes the handshake and sends SETTINGS, and a certificate the browser trusts. The `--ignore-certificate-errors` flag is not enough for this: it does not show that the browser accepted the certificate as trusted.

In a disposable guest, a local CA may be added to the guest's trust: the guest's system store and the NSS profile of this run only. Do not touch the host. Rollback is destroying the whole guest; there is no separate rollback on the host, because the host was not changed. Until such a server exists, `h3` stays in `not_captured`.

## How to run in the guest

First enter the checked fingerprints and, if needed, the repository components. Then, already inside the guest:

The guest image already contains the file `/run/aegis-browser-capture-guest` with the text `disposable-linux-guest` and a newline. The scenario does not create this file. On a shared build machine it is absent, and an environment variable alone is not enough: `--execute` refuses before `apt-get`.

```
AEGIS_BROWSER_CAPTURE_GUEST=1 python3 -I -B scripts/qa/browser-capture/linux-guest/guest_capture.py --guest --execute --output /var/tmp/chromium-capture --presentation both
```

The `--output` directory is absolute and outside the repository tree: the browser profile for TCP and QUIC, headless and headed, is placed there too. Without the marker, not on Linux, or without the witness file, the command refuses and installs nothing. Offline check of the scenario on this machine: `python3 -I -B scripts/qa/browser-capture/linux-guest/test_scenario.py`.
