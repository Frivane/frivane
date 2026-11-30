# Свой сервер: срок действия и ротация сертификатов

Статус: дизайн G-04/OS-10; исходники этапа (1)–(3) подготовлены для сборки,
не Rust/native acceptance. [Реализация, границы и команды сборщику](../operations/ownserver-rotation-source-20261116.md).
База lifecycle: 5e61b1287174e0b07e8df6993b2f8a8f474ea405; согласованный
wire-контракт — `e09c0077:docs/operations/ownserver-wire-20261116.md`.
**Автоматическая ротация листа и явная миграция legacy теперь обязательны до
выпуска. Предупреждения сами по себе этот release gate не закрывают.**
G-06/G-07/G-08 принадлежат другой линии: descriptor policy, target policy и
service hardening в этом изменении не меняются.

## Что истекает

В исходной lifecycle-базе `aegis-provision/installer/install-own-server.py:88–89,704–773`
создаёт CA на 825 дней и server leaf на 824. Такие уже установленные серверы
нужно учитывать отдельно. В wire-контракте e09c0077 **новые** установки получают
лист на 90…200 дней и CA на 730…1825 дней. Старые сроки нельзя использовать
как оценку запаса новой установки. Один server.pem в исходной базе используется для outer TLS,
inner TLS и enrollment TLS (`:935–964`); это не означает одинаковые trust roles.
Устройства по умолчанию получают leaf на30 дней (`:966`), продление due на
двух третях lifetime. Обновление бинарника сертификаты не заменяет
(`:801–811`); повторная установка поверх существующего состояния не является
безопасной ротацией.

Первый отказ может наступить **до**824-го дня: issuer не вправе выпустить
device leaf с not_after за пределами CA. При оставшемся CA lifetime меньше
30 дней новый полный default lifetime может уже не выдаваться. Старый valid
device cert не продлевает CA и не позволяет игнорировать её expiry.

Для каждого artifact нужно показывать not_before/not_after UTC, seconds_left
и состояние: not_yet_valid / valid / expiring / critical / expired. Исходный
lifecycle.v1 использовал90/30 дней независимо от срока листа. Новые source server
status v2/owner используют общий модуль policy v2; старые v1 replies валидируются
отдельно по старым правилам. Это ещё требует paired compile/native qualification.
Политика v2 — ниже. Exact not_after уже expired.
Status выводит роли CA/server/enrollment, не private keys, PEM bodies или
device secrets. Ошибка чтения/разбора не превращается в healthy.

## Что видит владелец

Локальный server status и owner `aegis-provision status` получают одинаковую
certificate summary из Rust server command. В предупреждении явно написано:
обновление программы само CA/leaf не заменяет; подготовьте rotation/trust
migration до срока. Для expired — TLS не отключать и clock назад не переводить.
Проверка времени — локальное наблюдение, не live handshake или готовность
всех устройств. Команда может успешно прочитать expired certificate, но health
должен требовать действия, не сообщать «сертификаты исправны».

## Требования к полноценной ротации

### Обязательная миграция уже установленных серверов (OS-01/02/10)

Перевыпуск нужен не только через два года. Уже установленные CA/leaf содержат
общие subject/issuer/DNS markers и serial=1 (OS-01), а сохранённые профили —
общий DNS ServerName/SNI (OS-02). Исправление генератора для новых установок
**не исправляет существующие**: rollout должен иметь явный owner action
«Перевыпустить сертификаты», inventory старых маркеров и проверяемый outcome.

Wire-параметры определяет другая линия OS-01/02/03/04. В подписываемом профиле
используется **плоское необязательное `secure_grpc_path`**. Вложенного
`own_server_wire` в профиле нет. `version=1`, `server_names=[IPv4; 3]` и
`secure_grpc_path` относятся к приватному `wire.json`/materials IPC, а не к
дополнительному trust anchor клиента. Новые TLS identities — объявленный IPv4,
с проверкой закреплённого CA и IP SAN; DNS SNI не посылается. Lifecycle не изобретает второй wire schema и
не меняет чужой генератор. На этапе prepare создаются новые CA/leaf с этими
параметрами и successor profile; прежний профиль и pins не редактируются in-place.
Публичный trust/profile и transport paths доставляются одним аутентифицированным
переходом. Смена только server.pem при старом SAN/profile запрещена.

При legacy pin на DNS-имя cross-sign CA сам по себе не исправит name mismatch.
Нужен staged compatibility leaf/маршрут для старого профиля либо явное обновление
всех устройств до активации новой IP-only цепочки. Legacy listener/leaf на время
перекрытия всё ещё раскрывает старые markers; нельзя объявлять OS-01/02 закрытыми,
пока его не вывели и не выполнили active probes TCP/QUIC/enrollment. Устройства,
не обновлённые до окончания окна, требуют явного owner recovery, не bypass TLS.

Автоматический leaf renewal — отдельный этап после готовности транзакционного
prepare/activate/rollback: запускать задолго до expiry, сохранять тот же valid
trust/profile contract и private custody, проверять все TLS-роли после рестарта.
Проверка времени в status — только предупреждение, не этот механизм. Приложение
должно показывать warning и состояние migration/overlap, а не обещать, что update
бинарника заменил сертификаты. Приёмка OS-10 остаётся открытой до реализации
команды перевыпуска, автоматического leaf renewal и native migration matrix.

### Явный переход P0 → P1 и ровно два маршрута

1. До начала владелец выбирает «Перевыпустить сертификаты и перевести профиль»,
   видит P0/P1 digest, старые/новые TLS identities, path fingerprints, сроки,
   список устройств/совместимость и цену cutoff. Обычные update/reuse сохраняют
   точные имена, путь и байты P0, даже с `.invalid`; добавление нового поля туда
   задним числом запрещено. Binary update, leaf renewal и profile migration —
   три разных intent, не один скрытый флаг.
2. Сначала парно пересобрать/проверить текущие desktop и мобильные readers.
   Старый parser должен отказать P1, а не проигнорировать `secure_grpc_path` и
   открыть исторический путь. Новый reader продолжает читать P0 без изменения
   его байтов. Неизвестная capability/offline device не считается подтверждением.
3. Prepare создаёт staged CA/leaf/keys и P1 с IP identities и одним новым плоским
   `secure_grpc_path`; четыре члена bundle имеют exact digest. Старые private
   keys не отправляются устройствам. Predecessor-signed CA/profile transition
   связывает P0/P1, roots, окно и план. Подтверждённый owner intent/root custody,
   journal/fsync и CAS предшествуют любому переключению.
4. **Сейчас server поддерживает один path; alias ещё не реализован.** Будущий
   server-only transition owner держит primary P1 + один exact P0 alias. P0=None
   означает ровно исторический secure path, не wildcard. Профиль по-прежнему
   содержит одно плоское поле; array/alias-list в него не добавляется. Alias
   разрешает только тот же enrolled H2 carrier с прежними bounds/admission,
   device mTLS, live registry и target policy. Shared-token/WS/старые ingress
   маршруты не возвращаются. Знание обоих путей не выдаёт доступ.
5. Default grace — 14 дней, hard maximum — 30 дней от activation. Deadline также
   не позже конца signed transition и самого раннего not_after обслуживающих P0
   server/CA certificates минус 24 часа операционного запаса. Если запаса нет,
   план отказывает и предлагает recovery, не рисует фиктивные 14 дней. Дедлайн
   сохраняется durable; restart и clock rollback не начинают grace заново.
   Перед каждым новым запросом/публикацией действует fail-closed проверка окна.
   Persisted observed-time floor/terminal retired state и monotonic projection
   нужны отдельно: при resume с недоказуемым остатком/clock rollback alias не
   включается заново. Это не hardware защита от root/отката всего диска.
   Уже открытые P0 H2 streams и legacy-credential TCP/QUIC sessions тоже получают
   plan-bound expiry lease и bounded cleanup (целевой guard 5 с при прогрессе
   runtime), иначе снятие URL оставит бесконечно живой grace. Проверять path и
   credential generation: знание P1 URL не продлевает P0 TLS lease. Такого lease
   пока нет; существующий G05 registry guard сам по себе его не реализует.
6. Два пути **не решают name/CA mismatch**. Нужны отдельно проверенные bounded
   TLS credential resolvers для outer/inner/enrollment/QUIC: legacy DNS SNI может
   выбрать старую compatibility chain, no-SNI/IP — новую IP chain. SNI выбирает
   сертификат, никогда authorization. Такая различимость допустима только если
   доказана для каждого парно обновлённого клиента/роли. Если два клиента дают
   неразличимый ClientHello, но ждут несовместимые SAN/roots, миграция блокируется
   до tested compatibility-chain/staged-trust решения; путь URL не выбирает уже
   завершённый TLS handshake. Нельзя просто подменить один server.pem на IP-only.
7. Dual trust не означает две разрешённые device identities. Registry по-прежнему
   допускает один published fingerprint на ID; same-key migration публикует
   successor через CAS, старые sessions отзываются обычной lease-цепочкой.
   Нужен явный authenticated migration grant/operation для перехода **до** ordinary
   renewal due: default device cert живёт 30 дней и обычный renewal due около
   20-го дня, поэтому ожидание только renewal не помещается в default grace.
   Нельзя молча расширить обычный Renew или разрешить expired/revoked cert.
8. Устройство сначала проверяет переход старым trust, атомарно сохраняет P1/pins,
   получает successor cert и реально подключается по P1/IP/новому пути. Только
   fresh authenticated acknowledgment, связанный с plan nonce, P1 digest,
   device/key и текущей registry generation, засчитывается как adoption. Выданный
   receipt, чтение файла, owner status или успешно записанный SSH результат не
   доказывают, что устройство применило профиль. Такого migration ACK пока нет.
9. На старом P0 во время grace устройство работает только пока действительны его
   cert и совместимая TLS chain. Владелец видит «X/Y подтвердили P1; остальные
   потеряют доступ в DATE», раньше при собственной expiry; клиент новой версии
   показывает migration pending. Старый binary может показать лишь свой TLS/
   connection error — нельзя обещать ему новое предупреждение. После cutoff
   старый path уходит в тот же decoy/unknown-resource handling, старый credential
   resolver удаляется. Авто-fallback на P0/старый публичный mount/TOFU запрещён.
10. Перед activation владелец может отложить план. После неё нет незаметного
    продления за hard deadline; неподтверждённые устройства переходят в explicit
    recovery, не un-revoke. Pending P0 invitation не превращается в P1 invitation:
    её отменяют старому ID и при необходимости выдают новый ID по решению хозяина.
    Registry/floor/tombstones, metadata names/chronology и software build floor
    не откатываются из backup ротации. При concurrent revoke/package upgrade
    старый rotation plan не проходит CAS — нужен проверенный rebase/recovery.

Старые CA/DNS/paths остаются видимыми пробам до реального retirement. Наличие P1
или alias не закрывает OS-01/02/04. Нужно проверить TCP, QUIC и enrollment;
9445/его metadata не закрываются без отдельного принятого same-tuple перехода OS-03.

### Автоматический leaf renewal — минимум выпуска, не смена identity

- Отдельная локальная Rust-команда из подписанного binary и bounded scheduler/
  retry job; не часть read-only status, device revoke/list или публичного enrollment
  API. Ни device CSR, ни знание пути не дают права получить serverAuth certificate.
  Подпись — под owner/issuer custody; relay не получает CA private key. Конкретные
  UID/fd/unit privileges согласуются с hardening отдельно, без blanket chmod/chown.
- Обычный renewal сохраняет текущие CA, IP/SAN или **точные legacy names**,
  profile bytes/digest и путь. Legacy `.invalid` остаётся legacy до явного P0→P1,
  не считается исправленным OS-01. Fresh IP-only generator нельзя молча вызывать
  для замены identity legacy-сервера. Ротация leaf сама не требует смены bundle,
  если в нём только прежние roots/names/path, а не hash самого server leaf.
- Due: `not_before + ceil(2L/3)`, L — фактический lifetime листа. Scheduler смотрит
  не реже раза в сутки и после startup; bounded retry с backoff/jitter и deadline,
  last attempt/success/next due/error code показываются владельцу. При 90 днях
  первая попытка через 60 дней, запас ~30; при 200 — через 133 дня 8 часов,
  запас ~66 дней. Это расчёт в секундах, не округление срока до целых суток.
  Ошибку job показывать сразу, не ждать certificate-warning threshold.
- Новые keys/leaf получают проверенные SAN/EKU/chain, выбранные 90…200 дней и
  not_after внутри CA. Если CA не позволяет минимальные 90 дней с запасом,
  обычный renewal отказывает и требует CA transition/recovery. Не подписывать
  за срок CA и не маскировать проблему бесконечными emergency short leaves.
- Staging/journal/CAS, атомарная публикация key+chain/config, bounded reload всех
  TLS ролей, new-handshake probe с pinned CA/ожидаемой identity, rollback только
  к ещё valid credential. Никакого «сначала удалить старый ключ». Registry/device
  authorization и durable software build floor этим не сбрасываются.
  Два отдельных rename key/cert не считаются атомарной парой: нужны immutable
  credential generations и согласованная config publication/activation barrier
  для всех TLS ролей, с recovery смешанного состояния. Текущий custody loader
  не разрешает aliased parents; нельзя молча заменить его проверку symlink-pointer.
- Автоматический server leaf renewal обязателен до выпуска. CA rollover имеет
  отдельный owner-confirmed trust migration; unattended CA activation не считается
  автоматически согласованной заменой этого intent.

## Предложение lifetime policy v2 (ещё не код)

L=`not_after - not_before` в целых секундах, строго положительный; остаток R —
saturating subtraction. Для **server leaf**:

| Назначение | Порог/момент | L=90 дней | L=200 дней |
| --- | --- | --- | --- |
| Авто-renew due | not_before + ceil(2L/3) | 60 дней | 133 дня 8 часов |
| expiring | R ≤ min(30 дней, ceil(L/5)) | остаток 18 дней | остаток 30 дней |
| critical | R ≤ min(14 дней, ceil(L/10)) | остаток 9 дней | остаток 14 дней |

Сначала expired при now≥not_after, затем not_yet_valid при now<not_before,
затем critical/expiring/valid. Invalid window/PEM не healthy. Для CA отдельно
предлагаются warning 180 и critical 120 дней: это бюджет trust/device migration
и запрета выдачи листа за пределы CA, а не частота ротации короткого server leaf.
В цепочке kind (CA/leaf) берётся из X.509 metadata, а не только имени роли файла.
Состояния staged/active certificates и automation failure должны различаться;
«лист пока valid» не скрывает провал renewal job.

Текущий owner `valid_notice` независимо воспроизводит v1 90/30, поэтому нельзя
изменить только server classifier: он начнёт отклонять status replies. Нужны
парные shared Rust policy + versioned owner reply/negotiation и rebuild UI/FFI;
не спутать эту версию с private wire IPC.version=1 или schema подписанного bundle.
До этого v1 остаётся диагностикой, но **не годится для выпуска листов 90…200 дней**.
Тесты v2: lifetimes 90/91/120/199/200 дней, день выпуска не expiring, exact due,
оба threshold±1s, exact expiry, not-yet-valid, malformed/oversized PEM, legacy
824-day leaf, CA bounds, chain CA/leaf, integer overflow и mixed-version отказ.

## Дополнительные инварианты CA/trust transition

1. Сохранить device IDs, same-key identity, revocation tombstones, invitation
   consumption, registry generation/floor и protected profile pins. Ни init
   нового registry, ни откат snapshots не являются миграцией.
   Owner names и first/latest issuance summaries тоже сохраняются. До смены
   receipt_namespace архивировать даты ещё retained predecessor receipts, пока
   их можно проверить по старой CA; не придумывать неизвестные legacy даты.
2. Новую CA1 и keys генерирует Rust из подписанного AEGISOWN1; строгая private
   custody, explicit transaction journal, durable backups и rollback intent
   **до** первой публикации. Не передавать CA private key клиентам/в логи.
3. Старые CA0/issuer и новые CA1/issuer перекрываются по времени. До смены
   server chain verifier устройств должен принимать обе CA, но authorization
   по registry остаётся обязательной: trust root сам по себе не выдаёт доступ.
4. Использовать существующий predecessor-signed CA transition/profile
   transition с exact predecessor/successor hashes и ограниченным окном.
   Public profile/CA pins обновляются authenticated migration, не заменой
   файлов «с тем же именем». Это касается outer, inner и enrollment roots.
5. На одном443 нельзя предполагать, что старый клиент сообщит свою trust CA.
   Кандидат совместимой цепочки: CA1 cross-signed CA0 и leaf под CA1. Старый
   клиент строит путь через cross-cert к CA0, новый — к CA1. Cross-cert не
   может жить дольше CA0. Нужны отдельные webpki/Apple/Windows/Android path
   builder tests; без них такую совместимость не объявлять.
6. Same-key renewal переводит device certificate на CA1 внутри transition
   window. Registry fingerprint меняется на новой generation; authenticated
   client restart принимает successor. Отозванный ID не возвращается.
7. Только после готовности dual trust/transition публиковать новые outer,
   inner и enrollment server chains и переключать службы. TCP/QUIC и соседние
   версии клиентов проверяются раздельно. Отказ оставляет известную valid
   конфигурацию, не mixed-generation keys/certs.
8. Удалять CA0 из server device trust и завершать старое issuance только после
   миграции всех разрешённых устройств либо явного решения отозвать offline
   устройства. Grace не бесконечный: владелец выбирает offline horizon до
   начала работ. Старый CA0 key удаляется/архивируется по отдельному разрешению.

## Если срок уже истёк

Для листа 90…200 дней это штатно проектируемое восстановление, не редкий случай
через два года. Если **истёк только leaf**, CA и нужные identities/profile ещё valid
и CA хватает на новый policy-compliant leaf с запасом,
owner SSH/консоль запускают отдельный подписанный Rust recovery-renew под той же CA
с теми же SAN/именами/путём, атомарным key/chain deployment и pinned handshake probe.
Устройство с действующим device cert после этого возвращается без новой CA/инвайта.
Если CA ещё valid, но уже не позволяет минимальные 90 дней, это не обещание
leaf-only recovery: требуется CA transition/out-of-band recovery. Особенно
важно для legacy пары 824/825 дней, у которой к leaf expiry CA почти истекла.
Истёкший старый leaf rollback-кандидатом не является. Не смешивать availability
recovery со скрытой миграцией `.invalid`→IP: сначала восстановить прежний trust,
либо явно выполнить полный owner-confirmed transition с внеполосной доставкой.

Если за время простоя истёк и 30-дневный device cert, обычный renewal не обязан
его принять. Требуется отдельный admin recovery grant/CSR same-key proof с CAS
старого fingerprint/ID и доставкой через проверенный owner channel; не признание
expired certificate действующим TLS proof. Revoked IDs не восстанавливаются.
Если истекла CA/переходная подпись уже непригодна для проверяемого сетевого пути,
нужны owner out-of-band trust/profile delivery и явное восстановление каждого
устройства. Retained private device key/ID можно сохранить при проверенном proof,
но бесшовный network recovery без действующего trust не обещается.

- Нельзя обходить TLS verification, автоматически доверять новой CA, принимать
  любой host key или уменьшать системное время.
- Owner control plane — отдельно проверенный SSH host key либо консоль VPS.
  Через него устанавливается подписанный Rust package, собирается inventory,
  создаётся CA1 и доставляется новый public trust/profile каждому устройству
  по явно аутентифицированному пути владельца.
- Истёкший cert не становится valid network proof. Для ещё разрешённого ID
  возможен explicit offline/admin rotate-invite/CSR flow с CAS ожидаемого
  predecessor и проверкой владения ключом. Это отдельный recovery intent,
  не автоматическое «разрешить любой старый cert». Revoked IDs исключаются.
- Если owner trust, backup или ключи потеряны, нужна явная новая установка/
  повторное enrollment устройств; нельзя выдавать это за бесшовную ротацию.
  Старый registry/floor/tombstones сохраняются для доказательства исхода.

## Объём и оценка

Прежние 15–25 дней source/tests + 5–10 native больше не описывают минимум:
контракт теперь включает short-lived leaf automation, явный legacy rollout,
двухмаршрутный cutoff, TLS compatibility и реальные adoption proofs.

### Минимум до выпуска — 32–48 инженерных дней source/tests/integration

| Пакет | Дни | Условие завершения |
| --- | --- | --- |
| Inventory/plan/journal, CAS, atomic credential deployment | 3–5 | Crash-safe prepare/activate/recover; не откатить registry/build floors |
| Same-CA automatic leaf renewal и leaf-expired recovery | 5–7 | Scheduler, custody, retry, reload/probe, owner error state |
| Явный CA/profile/IP переход и paired client adoption/recovery | 8–11 | Strict readers всех платформ, same-key migration grant, pin persistence |
| Два H2 маршрута + TLS compatibility + bounded cutoff | 6–9 | Exact alias/deadline, old/new roles, fresh authenticated ACK, no fallback |
| Owner UI/status, relative policy v2 и согласование package/role custody | 6–8 | Не version-only/файловый ACK, совместимые status readers, warning UX |
| Fault/negative/integration tests и квалификация исходника | 4–8 | Rust/полный CI Clippy, изолированные crash/fault tests, matrix inputs и review |

Плюс **10–15 инженерных дней native/installed acceptance** на поддерживаемых
Linux/macOS/Windows/Android/iOS после доступности paired builds/устройств:
90/200-day simulated clocks и реальные probes, leaf-only expiry, CA expiry,
offline devices, route cutoff/restart/clock rollback, wrong IP/CA/path, revoke
во время migration, concurrent package update, TCP/QUIC/enrollment, fault cuts.
Это 42–63 инженерных дня совокупного труда, не календарная дата и не grace length;
ревью, доступность лаборатории, owner key ceremony и очереди сборки — внешние зависимости.

### После выпуска — ориентир 10–18 source/tests + 5–8 native дней

Дополнительные owner policy/диагностика массового adoption, удобство backup/
переезда VPS и смены IP, opt-in unattended CA activation по заранее утверждённой
политике, дополнительные private/public-domain deployment варианты и длинные
offline сценарии. Они не заменяют минимум выше и не разрешают silent trust edits.
Наблюдаемость и удобство можно расширять потом; auto leaf renewal, безопасный
legacy переход и fail-closed expired recovery откладывать за выпуск нельзя.

Оценка не включает самостоятельную реализацию OS-03 same-tuple443, чужие
descriptor/target-policy/unit изменения, выпускные ключи, B-04/B-05/B-10 и доказательство
неотличимости от публичного сайта. Alias ещё отсутствует; automation/policy v2
подготовлены source-only, не квалифицированы сборкой/нативными приёмками.
OS-10 и общий выпуск остаются открытыми, не «закрыты дизайн-документом».
