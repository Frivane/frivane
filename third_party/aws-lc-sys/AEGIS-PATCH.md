# aws-lc-sys 0.44.0, vendored for the Chrome 157 TCP ClientHello

Upstream crate checksum `f09fae7be8bb3174e05c6afdb34199e6dc0c7c04ba9fa237b1967adfbde27483`.
The crate root `LICENSE` and `aws-lc/LICENSE` are the upstream texts. This
crate publishes no separate NOTICE file. `aws-lc-sys` 0.45.0, pulled in by
`aws-lc-rs`, stays the registry crate.

## The delta

* `aws-lc/ssl/internal.h` adds `ssl_grease_signature_algorithm` and stores one
  outer ClientHello extension order on the handshake.
* `aws-lc/ssl/extensions.cc` prepends one GREASE signature scheme when GREASE
  is enabled and the connection is neither QUIC nor DTLS. The value is written
  only into the ClientHello extension. `verify_sigalgs` is unchanged, and
  `SSL_CTX_set_verify_algorithm_prefs` still rejects a GREASE code point.
  The same file places client custom extensions among the built-in
  extensions on the outer ClientHello. The built-ins keep the upstream
  `extension_permutation` order, and each custom extension is inserted at a
  uniformly random slot, so the whole order is a uniform permutation. Keeping
  the built-in relative order is required for real ECH: the inner
  ClientHello lists its compressed extensions (`ech_outer_extensions`) in
  `extension_permutation` order, and the server looks them up in that order
  in ClientHelloOuter. The order is drawn once, so a HelloRetryRequest
  repeats it. The inner ECH ClientHello is not changed and still does not
  carry custom extensions. Without `permute_extensions`, custom extensions
  trail the built-ins as upstream.
* `aws-lc/ssl/custom_extensions.cc` can emit one registered client custom
  extension by index. ServerHello behaviour is unchanged.
* `aws-lc/ssl/extensions.cc` also defines
  `AEGIS_aws_lc_sys_chrome157_patch()`, a link-time marker returning
  `aegis-aws-lc-sys-0.44.0-chrome157-r2`. Contract tests in `aegis-core` and
  `aegis-quic-boring` call it, so a binary linked against a stock or system
  AWS-LC does not link, and another patch revision fails the assertion.
* `builder/main.rs` never links a system AWS-LC: `AWS_LC_SYS_SYSTEM_DIR` or
  `AWS_LC_SYS_USE_SYSTEM=1` (also their `_<target>` forms) stop the build
  with an error, and the auto-detection through `OPENSSL_DIR`,
  `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR` and pkg-config is off. Stock 0.44
  links a detected system AWS-LC silently, which would drop this patch.

## Why

Stock AWS-LC 0.44 writes `signature_algorithms` from the verify-preference
list, which cannot contain GREASE, and it appends custom extensions after the
permuted built-ins. Chrome 157 TCP puts one `0x?a?a` scheme first and places
`0x12e0` and `0xca34` among the other extensions. Rewriting the ClientHello
after AWS-LC has hashed it would break the transcript. QUIC and DTLS captures
have no signature GREASE, so those paths are left alone.
The patch lives in this crate's own sources, so the build must compile them;
the builder and the marker make that a hard requirement.

## Custody

The four modified files carry prominent `Modified by AEGIS` headers describing
their respective deltas. The 16 November attribution update adds comments only;
it does not change the library/builder logic. Patch artifacts include those
headers and still reverse to the same authenticated 0.44.0 archive bytes.

The tree is the crates.io archive `aws-lc-sys-0.44.0.crate` (the checksum
above, the same one `Cargo.lock` pinned for the registry crate), unpacked
without `.cargo-ok`. Only the four files above and the AEGIS-PATCH-5, -6, -7
and -8 files below differ from it. Each
`AEGIS-PATCH-N.diff` is the unified diff of one of them against the archive;
`scripts/audit-vendored-dependencies.sh` reverses every diff and requires the
recorded upstream SHA-256. To move to a newer `aws-lc-sys`, unpack its
archive, re-apply the eight diffs by hand, rerun the Chrome 157 ClientHello
tests (`chrome_outer_tls_tests`, `chrome_family_tests`, the QUIC hello
tests and the real-ECH edge tests) and regenerate `UPSTREAM.json`.

## AEGIS-PATCH-5: ECH GREASE parameters per connection (Firefox family), 2026-11-17

`aws-lc/ssl/encrypted_client_hello.cc`, diff `AEGIS-PATCH-5.diff`; no other
file changes. Firefox (NSS `tls13_MaybeGreaseEch`) picks the GREASE ECH AEAD
from one random bit (AES-128-GCM or ChaCha20-Poly1305) and sends a payload
whose length follows the padded inner ClientHello: 240 bytes for Firefox 160
and 239 for ESR 153.7 in every phase-0 capture with a 23-byte name. Stock
AWS-LC picks the AEAD from the CPU's AES support and draws the length from
144, 176, 208 or 240 (`aegis-family-firefox/fixtures/`,
`docs/design/firefox-fingerprint-spec.md` §4).

`AEGIS_SSL_set_ech_grease_params(SSL *, int aead_mode, size_t payload_len)`
stores both values as one integer in SSL ex_data, so no shared header and no
struct layout change. `aead_mode` 0 keeps upstream, 1 draws one bit per
connection (1 selects AES-128-GCM, as in NSS); `payload_len` 0 keeps the
upstream random length, otherwise it is the exact payload field length
including the tag (17..16384). Invalid arguments return 0 and leave the
connection unchanged. A connection that never calls the setter behaves
exactly as before, so the Chrome 157 hello and the marker
`aegis-aws-lc-sys-0.44.0-chrome157-r2` are unchanged. The ex_data index is
published once per process with `CRYPTO_once` (see the extension-order
section); it is not a function-local static. The setter has C
linkage and no symbol prefix, like the marker; callers declare it in Rust.

Not built or run on the author's machine. Tests in source, not yet
executed: see "Family patch tests" below (`inert::a1_*`, `setters::a1_*`),
plus the Chrome 157 ClientHello tests listed above and
`audit-vendored-dependencies.sh`.

## Client delegated_credentials (Firefox family, A2), 2026-11-17

`aws-lc/ssl/extensions.cc`; the cumulative `AEGIS-PATCH-2.diff` is
regenerated against the same upstream bytes (one diff per file, as the
integrity audit requires). Firefox 160 and ESR announce
`delegated_credentials` (0x0022) with ecdsa_secp256r1_sha256,
ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512 and ecdsa_sha1 in every
hello. AWS-LC owns 0x0022 as a built-in extension whose client add function
is empty, and `SSL_CTX_add_client_custom_ext` refuses a built-in code point.

`AEGIS_SSL_set_delegated_credential_schemes(SSL *, const uint16_t *, size_t)`
stores 1..16 schemes in SSL ex_data (freed with the SSL); the built-in add
function then writes them in the given order for a TLS 1.3 capable client.
Count 0 removes them. Without the setter nothing is written, so Chrome 157
and every other caller are unchanged. The ex_data index is published once
per process with `CRYPTO_once` (see the extension-order section). Announce
only, never use: a server
delegated credential is refused, not ignored. In a CertificateEntry it fails
`ssl_parse_extensions` with unknown extensions not ignored (alert
unsupported_extension); in ServerHello or EncryptedExtensions the entry is
`forbid_parse_serverhello`.

The extension is written to `out_compressible`: its bytes are the same in
ClientHelloOuter and ClientHelloInner, so with real ECH the inner hello
compresses it into `ech_outer_extensions` like supported_groups and
signature_algorithms (NSS also compresses extensions that are identical in
both hellos). In the outer hello both buffers are the same. The add function
refuses a stored count above the 16-entry array instead of trusting it
(review of 2026-11-18, remarks 3 and 6).

Not built or run on the author's machine. Tests in source, not yet
executed: "Family patch tests" below (`inert::restored_setters_leave_the_upstream_hello`,
`setters::a2_*`, `delegated_credential::*` with an AWS-LC server that
serves a TEST-ONLY delegated credential, `ech_order::*` with real ECH).

## Explicit outer extension order (Firefox family, A3), 2026-11-17

`aws-lc/ssl/extensions.cc`, cumulative `AEGIS-PATCH-2.diff` regenerated.
NSS sends the TCP extensions in one constant order (22 of 22 fresh hellos)
that is neither upstream `kExtensions` nor a permutation; in QUIC it
shuffles every extension except `quic_transport_parameters` and
`encrypted_client_hello`, which always end the hello in that order.

`AEGIS_SSL_set_extension_order(SSL *, int mode, const uint16_t *types,
size_t count)` keeps 1..32 distinct types in SSL ex_data. Mode 1 sorts
every built-in and client custom extension by its position in `types`
(unlisted ones keep upstream order after the listed ones); mode 2 shuffles
the unlisted ones uniformly (Fisher-Yates over `RAND_bytes`) and appends
`types` in order. The order is computed once in
`ssl_setup_extension_permutation`, so a HelloRetryRequest repeats it, and
`extension_permutation` is derived from it, so a real ECH inner hello lists
its compressed extensions in the outer relative order. Without the setter
the upstream and Chrome 157 path runs unchanged.

The index and the sort do not use the C++ runtime. This index, and the
indexes for ECH GREASE, delegated credentials and key shares, are published
once per process with `CRYPTO_once`, as `ssl/test/test_state.cc` already
does. The variables are constant-initialized, so the objects do not
reference `__cxa_guard`. If `SSL_get_ex_new_index` fails, the index stays
negative and the feature stays off; the process does not abort. The order
is an insertion sort (`aegis_stable_sort`): a slot moves left, toward a
lower index, only while its key is strictly smaller, so equal keys stay in
the order the slots were filled (0, 1, 2, …), which is the order
`std::stable_sort` used to keep. It
allocates nothing. An empty list and a one-slot list are unchanged. Mode 2
still shuffles only the unlisted head, so the same `RAND_bytes` sequence
meets the same head it met before.
`scripts/qa/aws-lc-libstdcxx-guard/check.py --order` checks that order
offline (equal keys, empty, one slot, and a list longer than the 32-type
template). The added lines of every C/C++ fork patch
are scanned by the same script; `std::move`, `std::swap` and `std::find` on
a span stay, because they are header-only and do not pull libstdc++.

What the order does not own: the two context GREASE extensions stay first
and last around the template while `SSL_CTX_set_grease_enabled` is on, the
padding extension and the pre_shared_key extension still follow every
slot. A caller that needs the Firefox order (which has no GREASE) turns
context GREASE off itself. A template cannot remove an extension: unlisted
types are still sent after the listed ones, so server_name,
supported_versions and key_share stay whatever the template says.

Not built or run on the author's machine. Tests in source, not yet
executed: "Family patch tests" below (`inert::a3_*`, `setters::a3_*`: the
Firefox TCP template, a shuffled head with a fixed tail, HRR repetition,
invalid arguments; `ech_order::*`: both modes with real ECH accepted by an
AWS-LC ECH server, an incomplete template, GREASE framing).

## Three key shares on one X25519 key (Firefox family, A4), 2026-11-17

`aws-lc/ssl/internal.h` (cumulative `AEGIS-PATCH-1.diff`),
`aws-lc/ssl/extensions.cc` (cumulative `AEGIS-PATCH-2.diff`), and two newly
touched files: `aws-lc/ssl/ssl_key_share.cc` (`AEGIS-PATCH-6.diff`) and
`aws-lc/ssl/tls13_client.cc` (`AEGIS-PATCH-7.diff`). Firefox 160 offers
three key shares, X25519MLKEM768, X25519 and P-256, and NSS builds the
X25519 share and the X25519 half of the hybrid share on one private key (26
of 26 hellos per version; Chrome 157: 0 of 22). Upstream AWS-LC predicts at
most two shares, each on its own key.

`AEGIS_SSL_set_key_share_groups(SSL *, const uint16_t *groups, size_t
count, int share_x25519)` keeps 1..3 distinct groups AWS-LC can create in
SSL ex_data; count 0 removes them. `share_x25519` 1 needs X25519 and
X25519MLKEM768 in the list; one `X25519_keypair` private key then seeds both
(`AegisCreateX25519KeyShareWithPrivate`,
`AegisCreateHybridKeyShareWithX25519Private` in `ssl_key_share.cc`) and is
cleansed after the offer. `SSL_HANDSHAKE::key_shares` grows from two to three
slots; the third is filled only by this list. Every listed group must be in
supported_groups when the hello is built, or the handshake fails with
`SSL_R_WRONG_CURVE` before anything is sent. A GREASE share, when enabled,
still comes first. A HelloRetryRequest takes the upstream path: one share of
the named group.

| Server choice | Result |
|---|---|
| ServerHello on X25519MLKEM768, X25519 or P-256 | handshake on that share |
| HelloRetryRequest naming another supported group (P-384, P-521) | one share of it, handshake continues |
| HelloRetryRequest naming any offered group | `illegal_parameter`, refused (`tls13_client.cc` checks the third slot) |
| ServerHello on a group without a share | `illegal_parameter`, refused (upstream) |

Firefox 160 announces no group AWS-LC lacks; ffdhe (ESR only) stays deferred.
Without the setter the upstream prediction runs unchanged, so the Chrome 157
key_share (GREASE, X25519MLKEM768, X25519 on independent keys) and the marker
`aegis-aws-lc-sys-0.44.0-chrome157-r2` are unchanged. The ex_data index is
published once per process with `CRYPTO_once` (see the extension-order
section). The server and the
handoff serialization use only the first slot, as upstream.

The third slot exists in every build: `SSL_HANDSHAKE` is one pointer larger
and the members after `key_shares` move even when the setter is never
called. `SSL_HANDSHAKE` is private to the library (`ssl/internal.h`, not in
`include/openssl`, not in the Rust bindings), is built only by
`ssl_handshake_new` and is never serialized, so no wire byte, handoff or
hint encoding changes.

## AEGIS-PATCH-8: TLS 1.2 fallback clears the third share (Firefox A4), 2026-11-18

`aws-lc/ssl/handshake_client.cc`, diff `AEGIS-PATCH-8.diff`. When the server
picks TLS 1.2 the client already drops the first two key shares; it now
drops the third as well, so a private key from the A4 list does not live on
until the handshake object is freed. Without the A4 list the slot is empty
and resetting it does nothing. Safari's `handshake_client.cc` change
(`aws-lc-safari-wire-controls.diff`) joins this cumulative diff at
integration.

Not built or run on the author's machine. Tests in source, not yet executed:
"Family patch tests" below (`inert::a4_*`, `key_shares::*`,
`key_share_counts::*`). The reset itself cannot be seen from outside the
library; `key_share_counts::a4_tls12_fallback_after_three_shares_completes`
runs the path.

## Family patch tests (A1-A4), 2026-11-17, moved 2026-11-18

Integration test `aws_lc_family_patch` of `aegis-client`, built only with
`chrome-like-tls` (`aegis-client/tests/aws_lc_family_patch/`; raw AWS-LC
clients over memory BIOs, an AWS-LC server where a handshake must complete,
no socket):

    cargo test --locked -p aegis-client --no-default-features \
      --features chrome-like-tls --test aws_lc_family_patch -- --test-threads=1

The test crate includes `tests/common/mod.rs`, as the other `aegis-client`
integration tests do, so the Linux link `-Wl,--wrap=fork -u __wrap_fork`
resolves `__wrap_fork`. On Linux that adds
`linux_fork_wrapper_object_is_linked` beside the 30 family tests
named below.

The review substitutions (one source edit each, every one must turn a named
test red) run with
`python3 -I -B scripts/qa/aws-lc-family-mutations/run.py` on a build host.

* `inert`: `restored_setters_leave_the_upstream_hello`,
  `a1_ech_grease_keeps_the_upstream_aead_and_lengths`,
  `a3_permutation_without_setter_is_upstream`,
  `a4_upstream_two_shares_keep_independent_keys`: without a setter, and after
  each setter's removal or upstream form, the hello is the upstream one;
* `setters`: `a1_firefox_form_fixes_the_payload_and_draws_the_aead`,
  `a1_invalid_arguments_are_refused_and_change_nothing`,
  `a2_schemes_are_written_in_order_for_tls13_only`,
  `a2_invalid_arguments_are_refused_and_change_nothing`,
  `a3_fixed_template_overrides_permutation`, `a3_shuffle_with_fixed_tail`,
  `a3_hello_retry_repeats_the_order`,
  `a3_invalid_arguments_are_refused_and_change_nothing`;
* `key_shares`: `a4_firefox_three_shares_carry_one_x25519_key`,
  `a4_without_sharing_every_key_is_independent`,
  `a4_server_choosing_each_offered_group_completes`,
  `a4_server_choosing_another_group_retries_with_its_single_share`,
  `a4_retry_naming_an_offered_group_is_refused`,
  `a4_group_outside_supported_groups_fails_before_sending`,
  `a4_tls12_only_client_sends_no_key_share`,
  `a4_invalid_arguments_are_refused_and_change_nothing`;
* `key_share_counts`: `a4_one_listed_share`, `a4_two_listed_shares`,
  `a4_tls12_fallback_after_three_shares_completes`;
* `delegated_credential`: `a2_server_delegated_credential_is_refused`,
  `a2_without_schemes_the_server_keeps_its_credential`,
  `a2_schemes_without_the_dc_algorithm_complete_on_the_leaf`;
* `ech_order`: `a3_template_with_real_ech_is_accepted`,
  `a3_fixed_tail_with_real_ech_is_accepted`,
  `a3_incomplete_template_keeps_every_extension`,
  `a3_context_grease_frames_the_template`.

The production Chrome 157 hello against the literal captures stays pinned by
the tests listed under "Custody" and by the QUIC hello tests
(`aegis-quic-boring`, `--test chrome_quic_clienthello`).

## Исправление времени жизни буфера A4, 04.12.2026

Писатель opt-in списка key_share завершает `CBB_flush` родителя до выхода
локального `key_exchange` из области видимости. Иначе родитель хранит
указатель на уже недействительный дочерний CBB, и финализация ClientHello
может завершиться `ERR_R_INTERNAL_ERROR`. Путь без сеттера не меняется.

## Клиентский record_size_limit, 2026-12-05

Cargo-фича `browser-family-firefox` задаёт `AEGIS_FIREFOX_CLIENT` только при
сборке клиентского Firefox. Без неё таблица расширений и обработка записей
побайтно остаются прежними. Серверный рецепт эту фичу не включает.

Новый `aws-lc/ssl/aegis_record_size_limit.h` включается только в extensions.cc.
Сеттер принимает 0 (выключить) или 64..16385 до первого ClientHello.
Обработчик пишет расширение 28 и проверяет его ответ: ровно два байта,
не меньше 64, не больше максимума согласованной версии. В TLS 1.3 ответ
разбирается в EncryptedExtensions. Отсутствие ответа сохраняет прежние лимиты.
При согласовании размер отправляемых защищённых записей учитывает байт типа
TLSInnerPlaintext; входной предел проверяется до удаления padding. В QUIC
расширение объявляется, но ограничение TLS-записей не применяется.
Серверного обработчика или изменений криптографических алгоритмов нет.

Изменены накопительный AEGIS-PATCH-2.diff и новые AEGIS-PATCH-9.diff
(tls_record.cc), AEGIS-PATCH-10.diff (Cargo.toml), AEGIS-PATCH-11.diff
(builder/cmake_builder.rs). UPSTREAM.json сохраняет хеши первоначальных
upstream-файлов и добавляет новый заголовок в local_additions. Границы и
объявление расширения проверяет bindings::tests в aegis-family-firefox.

Первый защищённый record с EncryptedExtensions открывается до разбора ответа.
Его полный размер запоминается и проверяется при согласовании RSL, чтобы
совмещённые EE/Certificate не обходили объявленный предел. Отсутствие ответа
RSL по-прежнему не ограничивает записи дополнительно. Это правило требует
отдельной полной проверки защищённого серверного полёта перед подключением
драйвера; тесты текущего изолированного API проверяют объявление и границы.

## Явный QUIC fixed-tail шаблон Firefox, 05.12.2026

Сверка применённого QUIC ClientHello выявила ещё девять байтов NSS:
расширения 0x0017 (пустое) и 0xff01 (00). AWS-LC обычно убирает их при
минимуме TLS 1.3. Только при `AEGIS_FIREFOX_CLIENT`, клиентском QUIC и
явном вызове прежнего сеттера порядка с mode=2 и точным хвостом
[0x0039, 0xfe0d] они остаются в объявлении. Сброс сеттера, другой хвост,
TCP, сервер и сборка без фичи сохраняют прежний выбор. Диапазон протокола
остаётся TLS 1.3; обработчики сервера, renegotiation и EMS key schedule
не меняются. Тест прикладного Initial сравнивает эти байты с 11 Firefox
фикстурами, а Chrome QUIC regression проверяет путь без явного шаблона.
Изменён только прежний накопительный AEGIS-PATCH-2.diff и его опись.

## Аппаратный AES для контекстов Chrome, 13.12.2026

`aws-lc/ssl/encrypted_client_hello.cc`, накопительный `AEGIS-PATCH-5.diff`;
другие файлы не меняются. `SSL_CTX_set_aes_hw_override_for_testing` в
`ssl.h` объявлена только для C++ (`extern "C++"`, пространство `bssl`), и
Rust не может вызвать её через C ABI. Добавлена обёртка с C-связыванием и без
префикса символов, как у прежних сеттеров:
`AEGIS_SSL_CTX_set_aes_hw_override(SSL_CTX *, int value)`. Она вызывает
upstream-функцию с `value != 0` и возвращает 1, для нулевого контекста — 0.

AEGIS вызывает её со значением 1 для каждого контекста Chrome: TLS
ретранслятора (`aegis-client`), общий внешний TLS (`aegis-core`) и QUIC
(`aegis-quic-boring`). Override в AWS-LC 0.44 читается только в
`encrypted_client_hello.cc`: при выборе AEAD для GREASE ECH и набора шифров
настоящего ECH. Без него процессор без AES (armv7, aarch64 без crypto)
объявлял ChaCha20-Poly1305 рядом с закреплённым списком «AES впереди». Такой
пары Chrome не шлёт. Порядок шифров задаётся явно и не меняется, выбор шифра
сервером тоже. Контекст без вызова ведёт себя как раньше, поэтому метка
`aegis-aws-lc-sys-0.44.0-chrome157-r2` не меняется. Тесты:
`chrome_outer_tls_no_aes_tests.rs`, `relay/secure/chrome_family_tests.rs`,
`aegis-quic-boring/tests/no_aes_hardware.rs`. Каждый перезапускает себя без
AES через `OPENSSL_ia32cap`/`OPENSSL_armcap` и требует AEAD 0x0001.
