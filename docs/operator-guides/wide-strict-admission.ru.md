# Допуск Linux wide capture (B-09, 40/41)

[English](wide-strict-admission.md) · [Русский](wide-strict-admission.ru.md)

Это **предложение исходного исправления**, не installed/native-приёмка.

## Поддерживаемые строгие контуры

`aegis-wide-enable.sh --mode=redirect` принудительно выбирает
`AEGIS_WIDE_PROTECTION_SCOPE=strict`. Helper по умолчанию тоже выбирает `strict`.
До probes, изменения активных firewall chains и resolver он требует:

- `AEGIS_WIDE_BLOCK_LEAKS=1`, `AEGIS_WIDE_BLOCK_IPV6=1`; UDP либо блокируется
  (`AEGIS_WIDE_BLOCK_UDP=1`), либо переносится через канонический
  `AEGIS_WIDE_UDP_REDIRECT_PORT` в диапазоне 1..65535;
- cgroup проверяемой **живой службы** (`AEGIS_WIDE_EXEMPT_SERVICE`), а не только
  caller-supplied path; существующая проверка MainPID, membership и generation
  остаётся обязательной;
- без TUN — terminal IPv4 OUTPUT DROP, IPv6 OUTPUT REJECT и IPv4/IPv6 FORWARD DROP;
- с `AEGIS_WIDE_IPV6_TUN_DEV=aegis-tun0` — независимый **armed guard**, проверенный
  по доверенному administrative state и живым inet OUTPUT/FORWARD base chains
  `type filter`, `policy drop`. Имя TUN и наличие файла сами по себе недостаточны.

Wrapper оставляет `BLOCK_UDP=1`. Реальный installer и persisted units могут
передавать `BLOCK_UDP=0` вместе с UDP redirect port: доставка в локальный proxy
разрешена, а остаточный UDP упирается в terminal DROP (общего UDP RETURN в strict
нет). В обоих случаях обязателен проверенный live service cgroup.

Legacy guard: schema/version `aegis_legacy_tun_guard_v1`, `armed=1`, та же служба
и TUN, точные 980/981. Device guard: schema v1/v2, `armed=1`, та же служба/TUN,
full-wide profile, порты 15080/15081. State читается через защищённый metadata
reader. Guard lock удерживается на время netfilter transaction; уже удержанный
device writer lock повторно не берётся. `preflight` делает только readback,
не вызывает guard block/bind и не создаёт отсутствующие guard locks.

`install.sh` выбирает service-cgroup модель также для прямого
`client-wide-redirect`, а не только TUN/wrapper; широкие UID/IP/mark исключения
не возвращаются ради совместимости. Default full-wide TUN activation и boot
reapply поддерживаются без `AEGIS_WIDE_PROTECTION_SCOPE` override.

Non-cgroup UID/mark/relay-IP исключения не допускаются в strict. Если service
cgroup выбран, эти legacy параметры по-прежнему игнорируются, а не превращаются
в дополнительные исключения. В wrapper SSH освобождается только по точному
IPv4-кортежу `SSH_CONNECTION`, `ESTABLISHED`, `REPLY` и original tuple. Port-only,
peer-only и relay destination-only bypass отсутствуют.

## Явно недопущенные сочетания

- Wrapper `--mode=tproxy` всегда возвращает ошибку до подготовки конфигурации и
  network/state mutations. Поддержка ownership/conntrack для него не доказана;
  старые широкие исключения удалены. Независимый disable и deadman Redirect
  сохраняются; отказ не снимает уже установленную защиту.
- `BLOCK_LEAKS=0`, `BLOCK_IPV6!=1`, UDP opt-out без валидного proxy port,
  non-service exemptions и TUN без armed guard возвращают ошибку из
  `preflight`/`apply` до firewall probes/writes.
- Прежний blanket-отказ full-wide TUN из `f0ee1de0` был **неодобренным сужением
  продукта (P1/SOURCE NO-GO)** и устранён, а не обходится compatibility-переменной.

### TPROXY: оставшийся вопрос координатору

Публичный `gateway-tproxy` уже запрещён исходным B-14 gate `install.sh` до
install mutations. Внутренний `client-wide-tproxy` всё ещё вызывает низкоуровневый
TPROXY helper; он и janitor-cleanup не менялись. Но generic persisted unit для
такого внутреннего пути может вызвать wrapper `--mode=tproxy`, который откажет.
Нужно подтвердить статус поддержки этого internal/boot пути и согласовать
ownership-scoped TPROXY activation; разрешение на сокращение продукта не
предполагается. Janitor — cleanup-only, а не activation fallback.

## Только non-full-wide compatibility

Прямой лабораторный вызов helper может явно выбрать
`AEGIS_WIDE_PROTECTION_SCOPE=compatibility`. Это **не full-wide**, не доказательство
no-leak и не автоматический fallback. Он сохраняет старые опции для компонентных
исследований, предупреждая `NOT full-wide`. Wrapper не наследует этот opt-out.
Installer не переключается в compatibility автоматически при строгом отказе.
Единственный installer opt-out — явно выбранный non-full-wide профиль
`wide-compat`; локальная export-переменная не переживает его activation call.

`teardown`, status и identity lookup не требуют apply-admission: остановленная
служба, старые настройки и неполная readiness-generation не блокируют recovery.
Обычные guards путей/namespace/rollback-файлов сохраняются.

## Проверки

Inert-контракты исполняют настоящий wrapper block и relocated helper с записью
команд. Это не тест Linux kernel conntrack, cgroup lifetime или packet denial.
Нужны exact-source Linux CI, installed/hash-bound package, независимые IPv4/IPv6
packet witnesses, reload/stop/reboot/rollback и положительные owner/management
flows. Находки 40/41 остаются открыты для этой приёмки.
