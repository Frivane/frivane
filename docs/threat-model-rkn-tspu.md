# Threat model — RKN / ТСПУ (centralized inline DPI)

**Current compatibility summary, reconciled 2026-10-11.** The canonical current
security and privacy model is [AEGIS Threat Model](security/22-threat-model.md).
This path remains for existing links and the documentation status contract. Its
RKN/TSPU matrix is subordinate to that model and the current
92-finding disposition register.
Dated observations below do not establish current installed or field acceptance.

## What AEGIS is

AEGIS is Linux-first, operator-owned censorship-resilient transport: a client
tunnels to an operator's relay, optionally through Cloudflare. It is **not a universal bypass**, **not browser-identical**, and **not an anonymity network**.
A restricted-network smoke PASS at one place and time does not prove nationwide
or lasting availability. The adversary considered here can block endpoints,
inspect client handshakes and flow metadata, and actively probe reachable relays.

Statuses used here: `SCOPED_PASS` means only the named observation passed;
`LAB_PROVEN` means a controlled fixture; `PARTIAL` means an implemented mitigation
with remaining gaps; `NOT_PROVEN` means evidence is absent or insufficient;
`NOT_CLAIMED` means the property is outside the current product claim.

## Adversary × source/evidence scope × gap

| # | Adversary capability | AEGIS response and evidence scope | Status | Remaining boundary |
|---|---|---|---|---|
| 1 | **IP/range block** of origin | An operator hostname proxied through Cloudflare can keep the origin address out of the primary client endpoint | SCOPED_PASS for the configured proxied path only | Direct-origin paths expose their endpoint; the operator domain or CDN ranges can still be blocked. This does not establish origin secrecy against discovery or historical disclosure |
| 2 | **SNI/domain filtering** | Fronted SNI is the operator's own domain behind Cloudflare, not a shared unrelated hostname. Opt-in pinned outer ECH has a fail-closed source contract | PARTIAL | The clear SNI can be blocked by domain without blocking half the CDN. ECH needs compatible pinned configuration and the actual effective backend; deployment, discovery and target-network behavior remain unaccepted (B-07, B-08) |
| 3 | **Passive DPI by protocol signature** | TLS carries HTTP-like legacy transports; enrolled channels use their configured outer backend and device-authenticated inner TLS. Cloudflare's documented gRPC contour does not accept `https_ws` fallback (B-07, B-08) | PARTIAL | Encryption does not hide the client handshake, endpoint, sizes or timing. Inner TLS protects content from a terminating CDN, not from the relay or classifiers |
| 4 | **Active probing** | The shared web decoy uses one stable identity per process, including HEAD handling; repeated connections do not rotate the `Server` header | PARTIAL | The 2026-08-11 artifact records **0.375 against a 0.8 target, FAIL**, with five distinguishing probes out of eight. Its later notes describe control/metric instability and individual fixes; they do not turn that recorded gate into a PASS. Branded primary paths remain finding #8 |
| 5 | **TLS fingerprinting (JA3/JA4)** | Legacy feature-enabled AWS-LC/BoringSSL-family paths have dated JA4 observations; enrolled Chrome157 has canonical source-fixture comparisons (B-07) | SCOPED_PASS for the named old captures; full-session parity NOT_PROVEN | Profile/build and effective backend must be checked; enrollment does not always select rustls. Source-fixture matches do not establish current installed/wire parity, complete H2/H3/D6 behavior, timing or browser indistinguishability |
| 6 | **Statistical / ML traffic analysis** | Compatibility transports apply application-write chunking and jitter; legacy TLS probabilistic splitting divides application writes. Separate opt-in authenticated traffic-privacy owners are implemented in source | PARTIAL | Write splitting inserts no padding bytes and guarantees no separate TLS records. Research owners shape inner application records under their documented assumptions; local composition checks do not prove classifier resistance, fixed physical packets, whole-flow DP or target-network acceptance |
| 7 | **Bootstrap / rendezvous block** | Configured mirror fallback has a `file://` primary-down/all-down fixture. Public signed RC18 delivery was also anonymously verified from a versioned non-Cloudflare Yandex mirror for both architectures and all nine public files; a September 11 read-only inventory records 292 mirror objects | LAB_PROVEN for fallback fixture; SCOPED_PASS for dated public RC18 mirror readback | Public client distribution is separate from private enrollment/bundle delivery. Dated mirror inventory/readback is not a current reachability measurement or a guarantee against correlated provider/domain blocks |
| 8 | **Endpoint reuse / small anonymity set** | Operator-owned relays and shared deployment profiles | NOT_CLAIMED | The endpoint/traffic population is deployment-dependent. No anonymity set or unlinkability from an operator, CDN or relay is guaranteed |
| 9 | **Device seizure / forensic traces** | `--no-runtime-events` disables the event sink; runtime forensic policy and `--cfg forensic_safe` also restrict diagnostics/state behavior. The compiled profile does not initialize the event JSONL sink | PARTIAL | The logging constructor remains compiled. Private warnings/errors can reach stderr/journal; old logs, keys, caches, backups, system metadata and application logs remain. This is not a no-trace or complete disk-privacy guarantee (#91, T13/T15) |
| 10 | **Android mass-user channel** | Historical experiment | NOT_CLAIMED | No accepted production Android client is claimed |

## Остановка внешнего TCP после объёма около 16 КиБ

Наблюдалась остановка TLS-поверх-TCP к зарубежным хостингам в мобильной сети
после передачи примерно 16 КиБ. Причина и точная область действия не установлены.
Противник с контролем пути может применять такой лимит независимо от размеров
ClientHello, записей TLS и кадров H2. Нарезка внутри одного TCP-соединения не
сбрасывает накопленный объём. QUIC первым и переход следующих сессий по сигналу
`SessionFreeze` сохраняют значение, но не восстанавливают уже оборванный поток.

Добавлен выключенный по умолчанию режим коротких соединений web-response/H2.
Поскольку неизвестно, суммирует ли наблюдатель направления, по умолчанию общий
бюджет 12 КиБ относится к сумме чтения и записи одного TCP-соединения. Счётчик
под TLS учитывает уникальные байты потока TCP: ClientHello, сертификаты,
шифротекст TLS, заголовки, управляющие кадры и полезные данные H2. Заголовки
IP/TCP, чистые ACK и повторные передачи сети в него не входят. При потерях
объём на проводе может превысить бюджет; соответствие неизвестному счётчику
наблюдателя и защита на реальном радиоканале не доказаны. Раздельный режим
`accounting = "per_direction"` оставлен только как явная совместимая настройка;
его сумма может достигнуть двух бюджетов. Режим и бюджет согласуются в OPEN.

При общем бюджете 12 КиБ полезный кадр ограничен 2 КиБ: после запаса 8 КиБ
остаток делится между запросом и ответом. Перед фиксацией кадра сервер
проверяет остаток записи и резервирует полный максимальный ответ, включая
заголовок протокола, HEADERS/DATA H2, записи TLS и служебный запас. Последующее
чтение не расходует этот резерв. Если места мало, последовательность, очередь
скачивания и загрузка приложению не меняются. Только явный отказ без фиксации
разрешает один повтор того же кадра на новом соединении. Если сам отказ не
поместился или соединение оборвалось, результат остаётся неоднозначным и
автоматического повтора нет. Постоянно крупный TLS-полёт завершает поток ошибкой.

Один внутренний поток продолжается через новые внешние соединения без нового
целевого открытия. Сервер с включённым режимом отказывает OPEN без согласования
до создания сессии и выдачи потока приложению. Выбран ранний отказ: ограничение
одним POST на соединение требует согласованного клиента, а молчаливое принятие
старого клиента создавало бы непригодную сессию. Для прежних клиентов нужен
отдельный вход с выключенной ротацией.

Подготовлены тесты общего обрыва после N байт, крупного серверного TLS-полёта,
повтора без двойной доставки и раннего отказа прежнему клиенту. Их исполнение,
замер стоимости, проверка Chrome-профиля на проводе и испытание в целевой сети
ещё требуются. Крупное рукопожатие, меньший фактический порог, смена внешнего IP
или отказ пути могут завершить поток. Это исходная реализация, а не
подтверждённая полевая защита.
Настройка и ограничения.

## Admission freshness and deployment risk

Legacy v3 admission authenticates a random client nonce. The relay now also
remembers that nonce before opening a target: one process-wide window of 8
credentials and 1024 nonces, retained for 15 minutes, on raw TLS, WebSocket,
gRPC stream, gRPC datagram and MASQUE TCP/UDP. A repeat inside those bounds is
refused and the target is not opened. The same frame is accepted again after
process restart, after 15 minutes, or after eviction of the oldest nonce or
credential. That is not a server challenge or an expiry on the frame, and it
does not close finding F09. The opt-in `legacy-challenge-v1` raw-legacy v4
challenge/proof implementation stays default-off and requires matching builds
with a `legacy_tls`-only TCP profile; it is not a claim about every carrier.
Enrolled inner TLS has a separate authenticated boundary. See canonical T17;
legacy confidentiality T12 does not resolve admission freshness.

A relay pool can share provider, DNS, discovery, authority or ingress failures.
Current fleet/default-deny acceptance and independent sustained target-network
measurements remain required; local tests and dated captures do not establish
resilience against state/commercial DPI or strict IP allowlists.

## Evidence and current acceptance

- Canonical TCP JA4 observation (`evidence-archive/live/2026-08-10/chrome-canonical-ja4-parity/result.json`)
  supersedes the older custom cipher/extension hash dialect, which omitted
  signature algorithms. QUIC observation (`evidence-archive/live/2026-08-11/quic-masque-ja4-parity`)
  has the same legacy feature scope. Neither measures enrolled Rustls parity.
- Stable decoy identity (`evidence-archive/live/2026-08-10/red-team-decoy-rotation`)
  and active-probe evidence (`evidence-archive/live/2026-08-11/active-probe-resistance/result.json`)
  retain their original failures and qualification notes.
- Public client delivery records the
  dated mirror boundary. [Traffic privacy](operations/traffic-privacy.md) and
  [the composition matrix](research/implementation-and-composition.md) define
  the optional research mechanisms and their assumptions.
- Private diagnostics defines sink and
  state policy. It does not promise removal of every logging mechanism.

Documentation reconciliation does not close the 92 security findings, the eleven
research acceptance gates, installed lifecycle, exact-commit CI, independent
review, or beta exit. Use the canonical model and current disposition register
for decisions; retain dated proof as evidence of its stated scope.
