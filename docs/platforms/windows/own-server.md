# Свой сервер на Windows

Продукт — клиент и свой VPS, не центральный сервис AEGIS. Реле проекта —
временный стенд беты; от него не зависит ваш УЦ/выдача приглашений.
Общий [self-hosted путь](../../users/self-hosted.md) не объявляет принятой
Windows-поставку: native/driver/signing gates остаются в [B-04](../../operations/beta-exit-roadmap.md#b-04).

Ниже — source-процедура Windows own-server, а не подтверждённая установка и
подключение обычного ПК. Native Windows, драйвер и подписанная поставка
требуют отдельной приёмки ([B-04](../../operations/beta-exit-roadmap.md#b-04),
[B-05](../../operations/beta-exit-roadmap.md#b-05)). Вход на VPS предусмотрен по SSH-ключу или паролю. Ядро то же,
что у окна macOS «Свой сервер…»: библиотека `aegis-provision` (russh, проверка
подписи пакета, установщик, приглашение). Порядок экрана, тексты и коды ошибок
описаны в [own-server-flow.md](../../clients/own-server-flow.md); здесь только
то, чем Windows отличается.

## Фаза 1 — `aegis-winctl own-server`: source, не native acceptance ([B-04](../../operations/beta-exit-roadmap.md#b-04))

Код: [own_server.rs](../../../tools/windows/aegis-winctl/src/own_server.rs),
вопросы к консоли — [own_server/console.rs](../../../tools/windows/aegis-winctl/src/own_server/console.rs).
Библиотека вызывается напрямую (`aegis_provision::install`), без окна macOS и
без отдельного процесса.

```powershell
# По паролю: пароль спросим без эха, отпечаток покажем целиком.
.\aegis-winctl.exe own-server install --host 203.0.113.10 --user root

# По ключу OpenSSH: парольную фразу спросим без эха, если ключ зашифрован.
.\aegis-winctl.exe own-server install --host vps.example --user admin --key $HOME\.ssh\id_ed25519

# Для скрипта: пароль из stdin и заранее известный отпечаток.
Get-Content .\pw.txt | .\aegis-winctl.exe own-server install --host 203.0.113.10 `
  --user root --password-stdin --fingerprint SHA256:...
```

**Вход.** `--key PATH` — файл ключа OpenSSH (Ed25519, ECDSA, RSA). Без
`--key` пароль спрашивается в консоли без эха. `--password-stdin` читает одну
строку из stdin. Ключ и пароль одновременно — `auth_ambiguous`. Без ключа, без
stdin и без консоли — `auth_missing`, соединения нет. Флагов `--password`,
`--passphrase`, `--sudo-password` нет: секреты в командной строке не
принимаются.

**sudo.** Ядро отдаёт sudo тот же пароль, что и при входе. Если вход был по
ключу, а sudo на сервере спрашивает пароль (`sudo_password_required`), команда
в консоли предлагает войти по паролю этого пользователя и повторяет установку
с уже подтверждённым отпечатком. Без консоли возвращается
`sudo_password_required`, как в macOS.

**Отпечаток ключа сервера.** Правила `hostkey.rs` без ослаблений:

- сохранённые отпечатки лежат в `fingerprints.json` каталога состояния (тот же
  формат `host:port → SHA256:…`, что у `aegis-provision --state-dir`);
- при первой встрече отпечаток показывается целиком, принимает его только
  «да»/«yes», набранное в консоли; молчаливого принятия нет;
- без консоли и без `--fingerprint` — `host_key_unconfirmed`;
- `--fingerprint`, отличный от сохранённого, останавливает запуск до
  соединения (`host_key_mismatch`); сохранённый не заменяется;
- повреждённый `fingerprints.json` — `host_key_rejected`, а не новый вопрос;
- сертификат хоста вместо ключа — `host_key_certificate` (решает ядро).

Отпечаток сохраняется только после успеха или `commit_applied`.

**Ход.** Пять строк `[1/5] Подключаемся … [5/5] Подключаем это устройство` —
`stage_title` из `text.rs`. На сервере уже стоит свой AEGIS: консоль
предлагает «Обновить / Использовать как есть / Отмена», без консоли —
`existing_choice_required`; `--existing update|reuse` выбирает заранее.

**Носители.** `--carriers quic|tcp-only` — явный выбор (CHG-2026-11-12-09).
Без флага новый сервер предлагает enrolled QUIC и запасной TCP, а
обновление оставляет профиль сервера байт в байт. С флагом библиотека
пишет текущий профиль для этого выбора (с разделом `macos_packet`); у
обновления это смена дайджеста, и подключённые устройства присоединяются
заново по новым приглашениям. Занятый чужой программой UDP 443 перед QUIC
останавливает установку до записи с `udp_port_busy`.

**Ошибки.** Код и фраза — из `aegis-provision/src/error.rs` и `text.rs`
(`--lang ru` по умолчанию, `--lang en`). Выход 2 и одна строка JSON
`{"ok":false,"code","detail","text"}` в stderr, как у `aegis-provision`.
Сообщение паники заменяется кодом `internal`.

**Секреты.** Пароль, ключ, парольная фраза и приглашение живут в
`SecretString` и стираются `zeroize` при успехе, ошибке и повторе; буферы
чтения выделены заранее, чтобы перераспределение не оставило копию. В stdout,
stderr, `result.json` и аргументы `aegis-client` они не попадают; приглашение
передаётся файлом.

**Где результат.** Каталог состояния `--state-dir`, по умолчанию:
от администратора `%ProgramData%\AEGIS-OwnServer` (доступ только SYSTEM и
Администраторам), иначе `%LOCALAPPDATA%\AEGIS-OwnServer` (только этот
пользователь). Каталоги и файлы создаются с защищёнными ACL
`aegis_core::windows_file` до первой записи. Внутри:

```
fingerprints.json
own-<id>\result.json            публичная сводка
own-<id>\bundle\                bundle.json, outer-ca.pem, inner-ca.pem, device-ca.pem
own-<id>\invitation             приглашение; стирается после зачисления
own-<id>\config\client.toml     после зачисления (bundle-render)
own-<id>\config\aegis-online.toml  профиль системного туннеля Windows
```

**Подключение этого компьютера.** Если рядом лежит `aegis-client.exe` (или
указан `--client`) и PowerShell запущен от администратора, команда сразу
выполняет шаги [онлайн-зачисления Windows](windows-system-tunnel.md#managed-online-certificates):
`device prepare-system` (ключ в `%ProgramData%\AEGIS-Identity\<id>`),
`bundle-inspect`, `redeem` по файлу приглашения, `bundle-render`. Затем
пишет `aegis-online.toml` — тот же перевод, что `client prepare-config`:
`windows_tunnel` включён, `ingress.primary = socks5`, без запасного пути. Без
прав администратора приглашение остаётся сохранённым, а в `next` выдаётся
`aegis-winctl own-server enroll --dir <каталог>` для запуска от администратора.
Этот каталог лежит в `%LOCALAPPDATA%`, поэтому `enroll` от администратора
сначала копирует его входные файлы в `%ProgramData%\AEGIS-OwnServer\<устройство>`
и дальше работает там (см. фазу 2).
Последний шаг — обычная установка клиента:

```powershell
.\aegis-winctl.exe client install --package <комплект> --manifest-sha256 <sha256> `
  --config <каталог>\config\aegis-online.toml --device-online-bundle <каталог>\bundle `
  --root C:\ProgramData\AEGIS-v1 --service --start
```

**Пакеты сервера.** `--package` (один или два: x86_64 и aarch64) и `--pubkey`
(hex Ed25519). Без флагов берутся `own-server-x86_64.aegis`,
`own-server-aarch64.aegis` и `own-server.pub` рядом с `aegis-winctl.exe` —
те же имена, что в `.app` macOS. Ядро проверяет подпись и sha256 выбранного
пакета до первой записи на сервер. Ограничение: комплект Windows (`package
build`) пока не несёт эти файлы, и манифест/Authenticode их не запечатывают;
ключ подписи нужно получить по независимому каналу. Включение их в закрытый
инвентарь комплекта — отдельная работа B-04/B-05.

## Фаза 2 — приложение в трее (сделано в исходниках; на Windows не запускалось)

Инструкция для человека — [приложение в трее](tray-app-ru.md). Код:
[tray_main.rs](../../../tools/windows/aegis-winctl/src/tray_main.rs) (второй
бинарник `aegis-tray.exe` того же крейта `aegis-winctl`),
[tray.rs](../../../tools/windows/aegis-winctl/src/tray.rs) и `tray/` — вся
логика, [tray_win.rs](../../../tools/windows/aegis-winctl/src/tray_win.rs) и
`tray_win/` — тонкий слой Win32 на `windows-sys` 0.61.2 из `Cargo.lock`.
WebView2, WinUI, .NET, Qt и других каркасов нет, ничего не скачивается.

- **Значок и меню.** `Shell_NotifyIconW` (версия 4), меню `TrackPopupMenu`:
  состояние, «Подключить», «Отключить», «Присоединиться по приглашению…»,
  «Свой сервер…», «Поделиться журналом», «Запускать при входе в Windows»,
  «Выход». Все строки двуязычные, `tr("English", "Русский")`; язык — язык
  интерфейса Windows (`GetUserDefaultUILanguage`) или `--lang ru|en`.
  Значок — знак AEGIS из `assets/branding/aegis-mark.png`, собранная в `.ico`
  скриптом `tools/windows/aegis-winctl/assets/make-tray-icon.py` и вшитая в
  программу (`CreateIconFromResourceEx`, без компилятора ресурсов);
  состояние показывает оттенок значка.
- **Состояние** — тот же запрос к SCM, что `service::query`
  (`QueryServiceStatusEx` службы `AegisClient`), и, когда служба
  остановлена, число постоянных блокирующих фильтров (`firewall::inspect`,
  как в `client doctor`). Защищено / подключается / отключается / отключено /
  не установлен / ошибка (сеть заблокирована, служба упала, SCM не ответил).
  RUNNING не выдаётся за проверку сервера.
- **Подключить и Отключить** — установленный `aegis-winctl client connect|
  disconnect --root <корень>` через UAC (`ShellExecuteExW`, `runas`); корень
  берётся из командной строки самой службы в SCM. Туннель приложение не
  запускает никогда; «Выход» туннель не трогает.
- **Окно «Свой сервер…»** вызывает `own_server::execute` — тот же код, что
  `aegis-winctl own-server install`, с теми же аргументами (`--host --port
  --user [--key] --lang --existing ask`, с галочкой «Только TCP (без QUIC)»
  ещё `--carriers tcp-only`). Окно служит консолью этого кода: в
  трейт `Console` добавлены смысловые вопросы с поведением по умолчанию для
  терминала (`secret_for`, `host_key_decision`, `existing_decision`,
  `stage`). Терминал по-прежнему спрашивает «да»/«нет» текстом; окно
  показывает отпечаток целиком и кнопки «Это мой сервер» / «Отмена», три
  кнопки для уже установленного AEGIS, поле пароля для повтора sudo и пять
  этапов из `stage_title`. Правила отпечатка, повтор sudo, запись результата
  и коды ошибок не продублированы.
- **Секреты.** Поля пароля — `ES_PASSWORD` (копировать из них Windows не
  даёт). Текст забирается `GetWindowTextW` в буфер, который тут же
  обнуляется; поле очищается сразу после чтения и при закрытии окна.
  Пароль и парольная фраза отдаются коду установки один раз и стираются
  вместе с ним (`SecretString`, `zeroize`), как в CLI.
- **Права администратора.** Окно работает без них. Подключение этого ПК —
  `aegis-winctl own-server enroll --dir <каталог>` через UAC; установка
  службы — `aegis-winctl client install … --service --start` через UAC, в
  первый свободный `%ProgramData%\AEGIS-vN`, с SHA-256 `manifest.json`,
  который человек вставляет из письма.
- **Приглашение** `.aegis-invite` (схема `aegis_device_invite_v1`, как на
  Mac) принимается по тем же правилам и с теми же кодами (каноничный JSON,
  идентификатор устройства, ключ приглашения), складывается как итог
  установки сервера (`bundle\`, `result.json`, `invitation`) в
  `%LOCALAPPDATA%\AEGIS-Join\<устройство>` и подключается тем же
  `own-server enroll`. Глубокая проверка профиля и УЦ — `aegis-client device
  bundle-inspect` внутри зачисления.
- **Один экземпляр** (`CreateMutexW` `Local\AEGIS.Tray.v1`; второй запуск
  открывает меню первого) и **автозапуск** для одного пользователя —
  значение `AEGIS` в `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
- **Журнал** — JSON из кодов и чисел в буфер обмена, без адресов, путей,
  отпечатков, ключей и приглашений.

**Исправлено попутно в фазе 1.** `own-server enroll` от администратора
пишет файлы с машинными ACL, а `trusted_system_directory` отвергает каталог,
родитель которого принадлежит пользователю (`C:\ProgramData\…`). Значит, задуманный
путь «установка без прав → `enroll --dir` из `%LOCALAPPDATA%` от
администратора» на настоящей Windows отказал бы (вывод по коду, не по
запуску). Теперь `enroll` в этом случае сначала копирует `bundle\`,
`result.json` и приглашение в `%ProgramData%\AEGIS-OwnServer\<устройство>`
(машинные ACL) и подключает оттуда; после успеха стирается и исходное
приглашение, после неудачи — только копия. Каталог другого устройства с тем
же именем не трогается.

**Отступления от плана.** Окно не держит своё состояние в
`aegis_provision::screen::Model`: шаги окна (`tray::screen`) — те же форма →
отпечаток → пять этапов → итог, плюс два шага Windows (подключить ПК,
установить службу). Пакеты сервера и ключ подписи по-прежнему кладутся рядом
с программой и не запечатаны манифестом комплекта; `aegis-tray.exe` в
комплект тоже пока не входит (B-04/B-05). Без манифеста приложения окна
рисуются без визуальных стилей.

## Проверено и не проверено

Фаза 2 — запись CHG-2026-11-12-01: 55 тестов `aegis-tray` (33 логики
трея и 22 own-server) и 67 `aegis-winctl` на Linux, каждое из 21 ослабления
правил ловится, clippy без предупреждений, проверка типов и clippy
`--no-deps` для `x86_64-pc-windows-gnu`. На Windows приложение не
запускалось.

Фаза 1 — подробно в записи CHG-2026-11-11-25 в
[журнале изменений](../../operations/change-and-incident-log.md). Коротко:
22 юнит-теста команды (каждое из десяти ослаблений правил ловится), clippy
без предупреждений, проверка типов для `x86_64-pc-windows-gnu`, сквозной
прогон той же команды, собранной для Linux, против одноразовой ВМ Ubuntu
24.04 на linux-builder: установка, зачисление, трафик через новое реле, отказы с
кодами macOS. На настоящей Windows команда не запускалась: консоль без эха
(`ReadConsoleW`), ACL каталогов, `prepare-system` и `client install` с
`aegis-online.toml` проверены только чтением кода и проверкой типов. Для
полной сборки под Windows на linux-builder нет `x86_64-w64-mingw32-gcc` (нужен
`ring` и `aws-lc-sys`).
