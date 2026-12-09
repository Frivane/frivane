# Семейство Safari (`aegis-family-safari`)

Линия «мимикрия под другие браузеры», ветка `degree/browsers-safari-20261117`
(от `31c75428`). Ветка не вливается в кандидат и слой до решения владельца.

## Что есть

| Часть | Где | Статус |
|---|---|---|
| Фикстуры Safari 26.3.1 (macOS 26.3.1) | `aegis-family-safari/fixtures/` | из замеров фазы 0, побайтно; `PROVENANCE.json` — путь и sha256 каждого источника, сверены с `SHA256SUMS` обследования |
| Фикстуры симулятора iOS 26.5 | `aegis-family-safari/fixtures/simulator/` | помечены «симулятор»; в профиль iOS не записаны |
| Профиль | `aegis-family-safari/profiles/safari-26.3.1.toml` | `qualified = false`; ID `safari-26.3.1-<sha256 TOML>` |
| Правила и планы | `aegis-family-safari/src/` | перенесены на типы v1.1; исходник; не собран |
| Тесты крейта | `aegis-family-safari/tests/` | исходник; не исполнены |
| Офлайн-проверка фикстур | `scripts/qa/safari-fixtures/check.py` | исполнена: PASS |
| Патч AWS-LC | `aegis-family-safari/patches/aws-lc-safari-wire-controls.diff` | исходник; `git apply --check` и `clang++ -fsyntax-only` — чисто; не собран |
| Патч h2 | `aegis-family-safari/patches/h2-settings-wire-order.diff` | исходник с юнит-тестами; `git apply --check` — чисто; не собран |
| Спецификация патчей | `docs/browsers/safari-fork-patches.md` | — |
| Нативный стек Apple | `docs/browsers/safari-native-apple-stack.md`, пробник `tools/qa/apple-native-probe/`, фикстуры `fixtures/native-probe/` | опыт исполнен: TCP через `nw_connection` совпал с Safari, QUIC — кроме `0xff080808` |

## Что измерено и что нет

Измерено (macOS 26.3.1): ClientHello по TCP самого Safari (10 с SNI, 2 по
IP); тот же ClientHello у WKWebView (6) и URLSession (11); HTTP/2 WKWebView
(6 соединений) и URLSession (11); QUIC Initial URLSession (5 прогонов,
расшифрованы, все теги GCM верны).

`not_captured` (в TOML и в `fixtures/safari-26.3.1-observation.json`):
UA самого Safari на macOS; все значения iOS; H2 и QUIC самого Safari
(вместо них — WKWebView и URLSession того же стека); распределение
ротаций transport parameters (видны сдвиги 0, 4, 5); H3; возобновление TLS.
План кампании замеров — приватная квитанция «capture-plan-r1» от 17.11.

## Правила семейства (`SafariRules::validate`, поверх общего разбора schema 2)

- Допуск по ОС (`OsAdmission`): macOS и iOS — `Pending` до квалификации,
  Windows, Linux и Android — `Refused`; identity там — `Incoherent`, без
  отката на другое семейство.
- Порядок расширений — `ExtensionOrder::StackDefault` (`kExtensions`
  AWS-LC без перестановки); `tls::stack_extension_order` выводит его из полей
  hello; GREASE первым и последним; нет session ticket, ECH, ALPS,
  record_size_limit, delegated_credentials; ключи X25519 раздельные.
- 3DES (`c008`, `c012`, `000a`) — только `CipherSupport::AdvertiseOnly`,
  после всех настоящих шифров TLS 1.2; в QUIC только шифры TLS 1.3.
- `signature_algorithms_wire` = `signature_algorithms` плюс повторы на
  месте; GREASE в подписях — флаг `GreasePlan.signature_algorithm`, выключен.
- Не больше двух key_share (предел AWS-LC); сжатие сертификата — только zlib.
- QUIC: `TpOrder::RotateAmong` из семи стандартных параметров,
  `extra_tail = [(0xff080808, 07)]`; 0x01, 0x03, 0x08, max_ack_delay,
  0x20, version_information, GREASE — `Absent`/`None`; Initial
  `{Fixed(8), 0, Fixed(0), 1200, PaddingFrames, InOrder}`.
- H2: SETTINGS `2,4,3,9`, `m,s,p,a`, первый поток 1, без флага PRIORITY
  (заголовок RFC 9218 в `extra_headers`), CONNECT не измерен.
- Identity — только измеренные значения; неснятое —
  `IdentityError::NotCaptured { os, field }`.

Планы называют нужные патчи в `required_stack_patches`. Пока «Основа» не
дала номера `AEGIS-PATCH-N`, там стоят имена с префиксом
`AEGIS-PATCH-PENDING:` (`aws-lc/safari-wire-controls`,
`h2/settings-wire-order`, `h2/pseudo-header-order`,
`aegis-quic-boring/tp-rotate-tail`); ни одна библиотека их не объявляет,
поэтому модуль применения отказывает до рукопожатия.

## Перенос на интерфейс v1.1 (исходник; не собран)

Крейт больше не держит своих типов: `profile.rs`, `raw.rs`, `platform.rs`,
`validate.rs` удалены, разбор TOML — общий `parse_profile` из
`aegis-browser-profile` (имя — то же, что ждёт семейство Firefox), правила —
`impl FamilyRules for SafariRules`. В ветке семейства общего крейта с
типами v1.1 нет, поэтому крейт собирается только после интеграции
«Основой»; вопрос о порядке подключения — в файле правил линии.

Общий интерфейс v1.1b и значения, которые остаются в правилах:

| Значение | Где |
|---|---|
| Допустимые сдвиги цикла TP (0, 4, 5) | TOML `rotate_among = { ids, starts }`, принято с v1.1a; правило сверяет `starts` с `quic::OBSERVED_ROTATION_STARTS` |
| Длина номера пакета Initial (1 байт) | `quic::PACKET_NUMBER_LEN`, проверка фикстурами |
| Accept, Accept-Encoding, Accept-Language macOS; значения `priority` | константы `identity.rs`, сверяются `check.py` с HPACK фикстур |
| supported_versions, psk_ke_modes, ec_point_formats, длина session id | поведение стека AWS-LC; сверяются `check.py` |
| Имена шифров `ECDHE-ECDSA-AES256-SHA`, `ECDHE-ECDSA-AES128-SHA` и трёх 3DES | выражены общим `codepoints.rs`; 3DES допускаются только как `advertise_only` |

## Что добавляет интеграция («Основа»)

Семейство корневых файлов не трогает. Нужно:

1. `Cargo.toml` рабочего пространства: член `aegis-family-safari`.
2. `Cargo.lock`: пакет `aegis-family-safari` 0.3.50 с зависимостями
   `aegis-browser-profile`, `flate2`; для тестов `sha2 0.10.9`.
3. `scripts/security/public-export-rules.json`: класс `a` для
   `aegis-family-safari/**` (иначе путь «unclassified»).
4. `THIRD-PARTY-NOTICES` и аудит лицензий: `flate2`, `miniz_oxide`,
   `adler2`, `crc32fast`, `simd-adler32` впервые в поставке; проверить, не
   затягивает ли объединение фич бэкенд `zlib-rs`.
5. Перенос диффов в `third_party/` по `docs/browsers/safari-fork-patches.md`;
   для h2 — пересчёт закреплений R10.
6. Сборка и тесты: `cargo test -p aegis-family-safari`, clippy всего
   рабочего пространства с флагами CI, `rustfmt --check`.

## Как проверить без сборки

```sh
python3 -I -B scripts/qa/safari-fixtures/check.py
```

Сверяет `PROVENANCE.json`, каждую запись каждой фикстуры с TOML schema 2 и
константами крейта (порядок
расширений, шифры, группы, key_share, подписи с повтором, сжатие,
версии, H2 с декодированием HPACK, QUIC с расшифровкой Initial и
ротацией TP), порядок `AWS_LC_EXTENSION_ORDER` крейта с вендорным
`kExtensions` и записи симулятора с TCP-планом macOS. Затем применяет 25
мутаций TOML (перестановка, билет, ECH, GREASE в подписях, 3DES, повтор
`0805`, key_share, сжатие, SETTINGS, псевдозаголовки, первый поток, порядок
заголовков и TP, хвост, параметры, Initial, общий ключ X25519, ALPN, UA,
схема) и требует, чтобы каждая была поймана.
