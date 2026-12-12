# Свой сервер: отзыв устройства и срок сертификатов

[English](own-server-lifecycle.md) · [Русский](own-server-lifecycle.ru.md)

> Прежняя точка входа; сохранён технический справочник. Текущий путь:
> [сервер](../users/server-guide.ru.md) → [клиент](../users/client-guide.ru.md).

Это команды нового подписанного пакета AEGISOWN1 и `aegis-provision`.
В compiled roster уже есть один выпускной ключ с SHA-256
`1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa`.
Проверяйте конкретный пакет штатным `release-gate`; успех не заменяет приёмку
установленной сборки. Подробности —
ключ и build floor.
Старый сервер без `own-server` subcommand сначала обновите обычным подписанным
пакетом. Никакой загрузки unsigned helper или нового Python-шага для этих
действий нет. G-06/G-07/G-08 этим изменением не затрагиваются.

## Отозвать потерянное устройство или отменить приглашение

Сначала откройте список (те же SSH/auth/pin-флаги, что у status):

```sh
aegis-provision devices --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key
sudo /opt/aegis-own/bin/aegis-server own-server devices
```

Список содержит ID, имя, pending/revoked, срок текущего device certificate и
доступные даты первичной выдачи/продления из проверенных receipts и их сохранённых
owner-summary. Перед штатным pruning истёкшего receipt его первые/последние даты
атомарно сохраняются в `registry.json.owner-history.json`; при ошибке receipt
не удаляется и новый issuance journal ещё не создаётся. Это metadata, не второй
источник разрешений: она никогда не разрешает enrollment/renewal/session.
Даты — signed certificate not_before (UTC epoch), не журнал входов/активности.
История до этого механизма может быть неполной: уже удалённые старые записи восстановить невозможно,
поэтому неизвестные даты/имя равны null/«—», `history_complete=false`.
Токены, их хеши, CSR/PEM, ключи и адреса устройств в список не включаются.

При `aegis-provision install`/`invite` можно передать `--device-name 'Телефон'`;
имя подтверждается через Rust до выдачи приглашения клиенту. Если сервер уже
зафиксировал установку, а имя сохранить не удалось, результат — `commit_applied`,
не rollback установки: явно повторите reuse или используйте `name-device`.
Уже существующее устройство можно назвать/переименовать:

```sh
aegis-provision name-device --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key \
  --device-id phone_lost --name 'Потерянный телефон'
```

Имя — только owner-аннотация, никогда не разрешение доступа и не замена ID.
На Mac: «Свой сервер → Устройства и сертификаты», затем повторный SSH-доступ;
доступны список, сертификаты, имя и отзыв с повторным вводом ID. Имя приглашения
спрашивается до установки/приглашения. В Windows-трее: в форме «Свой сервер»
кнопки «Устройства», «Сертификаты», «Назвать устройство», «Отозвать устройство»;
для отзыва нужна отдельная подтверждающая кнопка с точным ID. Пароли вводятся
снова для каждого действия. Windows CLI: `aegis-winctl own-server manage`
с `--action devices|status|name-device|revoke-device`, для отзыва ещё
`--device-id ID --confirm-revoke`; SSH-опции те же, что у own-server install.

Укажите **идентификатор**, выданный при приглашении/зачислении. Допускаются
1–64 ASCII letters/digits/`-`/`_`. Отзыв постоянный для этого ID: старое
приглашение, CSR или сохранённый ответ не возвращают доступ. Для новой записи
после осознанного повторного enrollment используйте другой device ID.

На VPS, от имени владельца/root:

```sh
sudo /opt/aegis-own/bin/aegis-server own-server revoke-device --device-id phone_lost
```

С клиентской машины владельца:

```sh
aegis-provision revoke-device --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key \
  --password-file /private/sudo-password --device-id phone_lost
```

`--password-file` нужен только для password login или password-requiring sudo.
Без него key login использует sudo -n. Для SSH root sudo не вызывается.
Можно использовать сохранённый известный pin через `--state-dir`; новый
неизвестный host key для lifecycle-команд автоматически не принимается.
Пароль/ключ/приглашение не передаются inline и не печатаются из remote stderr.

Server command использует существующую atomic inspect→selected CAS cancellation:
отменяет неиспользованное приглашение, отзывает опубликованный fingerprint,
сохраняет permanent tombstone и generation/floor. Чужая pending issuance или
изменившаяся selection отказывает, не повторяется автоматически.

Живые TCP/UDP сессии используют dynamic registry leases. Их software safety
bound состоит из 3 s freshness, 100 ms lease checks и 500 ms cleanup; regression
guard 5 s при прогрессе runtime. Это не hard-real-time гарантия зависшего ядра.
JSON `live_sessions_confirmed=false` честно означает: конкретный live process
ACK не получен. Durable revoke result не выдаётся за наблюдённое закрытие VPS.
При обрыве SSH исход может быть уже зафиксирован; не запускайте обходные
скрипты или новый registry init. Проверьте состояние владельцем/повторным
явным запросом того же ID; permanent cancellation идемпотентна.

## Проверить сертификаты

```sh
sudo /opt/aegis-own/bin/aegis-server own-server status
aegis-provision status --host server.example --user admin \
  --fingerprint 'SHA256:<known-SSH-host-key>' --identity-file /private/owner-key
```

Статус read-only. Показывает роли CA/relay/enrollment, UTC epochs, seconds_left
и warning state; не показывает private keys, PEM bodies или SSH credentials.
Политика v2: для CA expiring ≤180 дней, critical ≤120; для leaf — меньший
из 20% срока и 30 дней, critical — меньший из 10% и 14 дней. Срок продления —
две трети срока сертификата. Обычный update бинарника CA не заменяет.
При неверном формате/чтении status отказывает, а не сообщает healthy.

Если сертификат уже истёк, не отключайте TLS checks и не переводите clock назад.
Вход для восстановления — проверенный SSH host key или VPS console. Безопасный
порядок перекрытия старого/нового CA, recovery и оценка отдельной реализации:
[дизайн ротации](../design/own-server-cert-rotation.md). Автоматическая ротация CA
не включена; продление общего серверного leaf уже выполняет Rust timer
`aegis-own-leaf-renewal.timer` (подробности в новой инструкции). GUI bindings подготовлены исходниками;
native installed/UI acceptance — отдельная проверка. Нового сетевого admin API нет.
