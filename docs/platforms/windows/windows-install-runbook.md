# Windows client developer kit

The IPv4/IPv6 tunnel, DNS, guard, enrollment and upgrade **source procedures**
are documented in [Windows system tunnel](windows-system-tunnel.md), not
accepted as a complete Windows product. The commands below retain a historical
13 September SOCKS developer recipe; current builders/kit schemas must be
checked separately (B-04,
B-05).

Updated: 2026-09-13. This is a Windows x64 development build, separate from the
signed Linux release. Windows 10/11 with NTFS is the intended platform.

## Implemented scope

- Foreground loopback SOCKS5 relay client, using the existing transport core.
- Fresh installations with a hash-verified, exact client-only kit.
- Native SCM registration as LocalService, start/stop/restart, bounded transitions
  and honest initialization failures. The installer uses manual startup.
- Private configuration and imported identity use explicit ACLs before secret
  bytes are written. Persisted encrypted learning state is opt-in for direct/auto;
  relay mode stays in RAM even when disk consent is configured. Links/reparse points and broad
  grants are rejected. The service can read config and write its state directory.
- Uninstall verifies binary hashes and SCM ownership, removes registered service
  and known binaries, and preserves configuration, identity and state.

This installer does not provision a relay, enroll a new device, install a WFP
driver, enable system proxy settings, capture system-wide DNS/UDP/IPv6, or provide
a signed production release. Applications must use the SOCKS listener explicitly.
The portable build uses Rustls; Chrome fingerprint features are not included.

## Build and package

Use the repository-pinned Rust toolchain and Visual Studio C++ build tools:

```powershell
cargo build --locked --release -p aegis-client -p aegis-winctl --no-default-features
$source = git rev-parse HEAD
.\target\release\aegis-winctl.exe package build `
  --client .\target\release\aegis-client.exe `
  --winctl .\target\release\aegis-winctl.exe `
  --output C:\AEGIS-kit --source-commit $source
```

The output directory must be new. The old four-file kit description is not the
current inventory: legal texts, including THIRD-PARTY-NOTICES in new schemas,
are mandatory according to the exact selected manifest. Do not bypass a builder
that rejects these old flags/contents (B-04,
B-10). It contains no configuration,
credentials, server executable, source tree or driver. Build output includes the
manifest SHA-256. Transfer that pin through an authenticated channel independently
of the package. Hash verification detects modification; it is not a publisher
signature. `source_commit` is the builder's supplied provenance, so package only
a clean, reviewed checkout for distribution.

```powershell
C:\AEGIS-kit\aegis-winctl.exe package verify `
  --package C:\AEGIS-kit --manifest-sha256 <independent-sha256>
```

## Configuration and fresh install

Import an existing private client configuration and credentials. Required scope:

```toml
mode = 'relay'
[ingress]
primary = 'socks5'
allow_fallback = false
[socks]
listen = '127.0.0.1:1080'
require_loopback = true
[relay]
# Use your existing authenticated relay settings and trust material.
tls_backend = 'rustls'
```

This fragment is not a complete access configuration. Keep existing relay token
or inner TLS authentication, CA and device identity. The installer copies the
specified existing identity; it never generates a replacement key. Original
source material remains under the operator's control. Config and private-key
source files must be accessible only to their owner, SYSTEM and Administrators;
a system-owned config may also grant LocalService read access. Do not relax
permissions to Everyone/Users to work around a rejected import.

For a service install, run elevated PowerShell and choose a new version directory
under ProgramData. User-profile/TEMP ancestry may deny access to LocalService:

```powershell
C:\AEGIS-kit\aegis-winctl.exe client install `
  --package C:\AEGIS-kit --manifest-sha256 <independent-sha256> `
  --config C:\Private\aegis.toml --root C:\ProgramData\AEGIS-Windows-v1 `
  --service --start
```

The source config is validated before writes; imported paths are relocated to
`config`, state to `state/brain.json`, and binaries to `bin`. Existing roots or an
existing `AegisClient` service are refused. Failed setup retains protected staging
for diagnosis. Use a new version directory for upgrades and explicitly manage the
old installation; there is no implicit adoption or overwrite.

For a per-user foreground install, omit `--service --start` and choose a new root
under your local application data directory. Start the installed executable with
`--config <root>\config\aegis.toml`.

## Status and lifecycle

```powershell
C:\AEGIS-kit\aegis-winctl.exe client status --root C:\ProgramData\AEGIS-Windows-v1
C:\AEGIS-kit\aegis-winctl.exe service status --service-name AegisClient
C:\AEGIS-kit\aegis-winctl.exe service stop --service-name AegisClient
C:\AEGIS-kit\aegis-winctl.exe service start --service-name AegisClient
C:\AEGIS-kit\aegis-winctl.exe client uninstall --root C:\ProgramData\AEGIS-Windows-v1
```

Invoke uninstall using winctl from the external kit, not the installed directory.
It preserves `config`, `state`, and the install receipt. Deletion can wait for
external SCM handles to close. It refuses binaries that changed. Automatic start
is disabled first, then the process is stopped and its exit awaited, then the
network is released and the service record deleted. An installation that is not
the active version loses only its own programs: the output says
`active_version_kept: true`, and the active service keeps running. A damaged
installation whose client program is missing can be removed the same way.

SCM states use numeric Win32 APIs, independently of Windows display language.
The service reports Running only after ingress initialization. Failure uses Win32
1066 and a non-sensitive service-specific stage: 1=early initialization,
10=config, 20=ingress selection, 30=listener/runtime initialization, 50=runtime.
No raw error file is created in ProgramData. Opt-in diagnostic logs remain private
operational material. For direct/auto disk-state opt-in, state replacement on
Windows fails safely while a reader holds the old file open; it never truncates the old snapshot.

## Development verification

```powershell
cargo test --locked -p aegis-core --lib
cargo test --locked -p aegis-client --no-default-features --bin aegis-client -- --test-threads=1
cargo test --locked -p aegis-winctl
cargo clippy --locked -p aegis-client -p aegis-winctl --all-targets --no-default-features -- -D warnings
```

Two opt-in tests use actual built binaries. The SCM test requires elevation and
creates/removes only a unique `AEGIS-Development-Test-*` service in ProgramData:

```powershell
cargo build --locked -p aegis-client -p aegis-winctl --no-default-features
$env:AEGIS_SCM_TEST_CLIENT = (Resolve-Path target\debug\aegis-client.exe).Path
$env:AEGIS_TEST_CLIENT = $env:AEGIS_SCM_TEST_CLIENT
$env:AEGIS_TEST_WINCTL = (Resolve-Path target\debug\aegis-winctl.exe).Path
cargo test --locked -p aegis-winctl -- --include-ignored
```

See Windows WFP development (archived: `docs/archive/design-baselines/windows-wide-capture-plan.md`) for the separate
controlled IPv4 TCP lab. Historical reboot/browser receipts do not establish a
current-build system-wide or reboot acceptance result.

## Аварийное восстановление интернета

Остановка службы и перезагрузка сохраняют блокировку AEGIS. Если установка
повреждена и `client disconnect` не работает, откройте PowerShell от имени
администратора и запустите программу из отдельного сохранённого комплекта:

```powershell
C:\AEGIS-Recovery\aegis-winctl.exe tunnel restore-internet --service-name AegisClient
```

Команда намеренно возвращает прямую сеть. Она отключает автозапуск указанной
службы, останавливает её и удаляет фильтры только провайдера AEGIS, включая
загрузочные. Конфигурация, квитанция установки и установленный EXE ей не нужны.
Фильтры команда снимает и тогда, когда остановить службу не удалось: в этом случае
сеть уже открыта, но команда завершается ошибкой и называет причину. Клиент,
запущенный вручную, остановите и повторите команду, иначе он поставит блокировку
снова. Ошибку WFP нельзя считать успехом. Повторный запуск безопасен.

Если `client disconnect` находит повреждённую установку, он сам называет эту команду.

Маршруты без журнала команда не удаляет. После успешного снятия фильтров
перезагрузите Windows, если сеть не вернулась: оставшиеся непостоянные маршруты
будут очищены. Защита после этого выключена; подключайте AEGIS только после
восстановления установки. Не сбрасывайте весь Windows Firewall и не отключайте BFE.

Храните проверенную копию комплекта отдельно от установки, например на USB.
Если повреждена и эта копия, получите чистый комплект на другом устройстве.
Эта процедура требует нативной проверки на конкретном Windows-кандидате;
наличие команды в исходнике само по себе её не подтверждает.

Родные проверки без драйвера, только в одноразовой тестовой Windows:
`tools/windows/Test-ClientWithoutDriver.ps1` запускают от администратора, не от
SYSTEM. Проверки, которые к Windows не относятся, названы в нём поимённо.

Блокировка сети без драйвера, тоже только в одноразовой Windows: сценарий
`tools/windows/Test-TunnelWithoutDriver.ps1` закрывает всю сеть гостя, поэтому
его запускают от SYSTEM. Он ведёт журнал на диск, а отдельная задача снимает
защиту не позже чем через 10 минут, в том числе после перезагрузки. Утечку
подтверждает приёмник вне гостя: проб с именем `LEAK` у него быть не должно.

## Тестовый комплект с драйвером

Обычный комплект драйвера не содержит. Комплект схемы 19 собирают отдельно, из
готовых пакетов `build-driver.ps1` для ARM64 и x64:

```powershell
aegis-winctl.exe package build --client <aegis-client.exe> --winctl <aegis-winctl.exe> `
  --driver <каталог с ARM64 и x64> --output C:\AEGIS-test-kit --source-commit <SHA>
```

Комплект с приложением `aegis-tray.exe`, пакетами своего сервера и драйвером имеет
схему 20: `package build-desktop … --desktop <каталог> --driver <каталог>`.

Драйвер в нём подписан только тестовым сертификатом «Frivane test-mode driver».
Windows примет его лишь там, где пользователь сам включил testsigning (Secure
Boot выключен) и на время установки доверяет этому сертификату. Как это сделать,
чего это стоит и как всё вернуть, написано в разделе руководства «Свой драйвер
(тестовый режим)» ([RU](friends-guide-ru.md), [EN](friends-guide-en.md),
[ES](friends-guide-es.md)). Установщик загрузку Windows не меняет и сертификат не
добавляет. Убрать сертификат он может только по просьбе пользователя:
`client uninstall --remove-driver-certificate`, а значок спрашивает об этом при
«Удалить…». Обычный комплект для друзей — с Wintun (схема 21).

Что делает установщик. Архитектуру он берёт у самой Windows: программа x86_64 под
эмуляцией на ARM64 ставит драйвер ARM64.

- **Установка.** Сначала пакет драйвера, потом блокировка и служба. Если Windows
  отвергла пакет, прямая сеть не закрывается и служба не создаётся. Если служба не
  зарегистрировалась, добавленный пакет снимается.
- **Обновление и откат.** Доверие Windows к новому пакету и чужой пакет
  проверяются, пока прежняя служба ещё работает: такой отказ ничего не меняет.
  Затем служба останавливается, блокировка остаётся. Узел
  адаптера удаляется, новый пакет добавляется, потом снимается прежний. Отказ
  возвращает прежний пакет и прежнюю службу. Одинаковый драйвер не переставляется.
  Комплект без драйвера не заменит версию, которая свой драйвер принесла.
- **Удаление.** Служба, маршруты и блокировка, затем `pnputil /remove-device` для
  узла, затем `pnputil /delete-driver`. Если узел не удалился, пакет остаётся на
  месте, прямая сеть уже открыта, а команду можно повторить. Удаление неактивной
  версии драйвер не трогает.
- Чужой пакет aegis-tun, который поставили вручную, установщик не заменяет и не
  удаляет: он называет его имя и останавливается.

После удаления запись службы `AegisTun` остаётся с `DeleteFlag=1` и исчезает
после перезагрузки: так Windows заканчивает снятие драйвера. Пакеты узнаются по
INF, поэтому каждому выпуску драйвера нужен новый `DriverVer`.

`client doctor` показывает это в `tunnel.driver_package`. Поле `reboot_required`
означает, что Windows закончит замену после перезагрузки.

Приёмка: `tools/windows/Test-TunnelWithDriver.ps1`, только в одноразовом госте с
testsigning и со своим тестовым сервером. Он закрывает прямую сеть, поэтому его
запускают задачей от SYSTEM.
