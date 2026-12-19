# Connection status v1

The client owns one RAM-only snapshot in `aegis_client::connection`.
`connection_status_v1()` returns the closed Rust types in `connection/wire.rs`.
Android embeds the same projection using `mobile_status` with its session clock,
actual transport and RTT. The Linux desktop helper reads the service snapshot
over an abstract Unix socket. The service requires a root peer. The helper
checks the peer against systemd MainPID and applies its existing owner check.
Neither side reads event log files.

| Field | Meaning |
| --- | --- |
| schema | `connection_status_v1` |
| running, uptime_ms | Ingress started and monotonic elapsed milliseconds, or the mobile session's running state and elapsed time. Service uptime does not establish relay reachability. |
| network_type | `wifi`, `mobile`, `ethernet` or null. Linux classifies the physical default interface. No SSID access. |
| transport | Last observed `direct`, `tls`, `websocket`, `grpc_stream`, `grpc_datagram` or `quic`. |
| latency_ms | Successful direct probe or session opening, measured relay opening, mobile RTT or Quinn path RTT. |
| jitter_ms, loss_percent | Absolute change in successive path RTT estimates with new ACKs on the same QUIC connection and peer, and 100 × lost / sent packets from Quinn. |
| feed_enabled, events | At most 50 events in observation order. Each has schema `connection_event_v1`, process-local sequence and code. |

Unknown metrics are null and render as —. Runtime measurements expire after
60 seconds. Jitter requires two observations. Loss requires a nonzero sent count.
A different transport clears QUIC measurements.

The client maps typed runtime events and observed changes of network type to
`network_changed`, `route_unavailable`, `alternative_route_selected`,
`connection_restored`, `certificate_renewed`, `renewal_failed` and `path_blocked`.
The last code means a policy block. The UI resolves English, Russian or
Spanish locally.

### События connection_event_v1

Лента видна и при включённых приватных журналах. Сборка `forensic_safe`
и режим `forensic_redact` отключают её. При остановке, включении приватных
журналов или переходе в режим forensic история очищается. Последние 50 событий
хранятся только в памяти. Приложение передаёт их только локальной панели.
Они не попадают в JSONL, диагностику и журналы для отправки.

У записи остаются обязательные поля `schema`, `sequence` и `code`.
Новые поля необязательны. Читатели принимают старые записи и отклоняют
посторонние поля. Производитель и панель обновляются вместе.

| Поле | Значение |
| --- | --- |
| `local_seconds` | Число секунд с местной полуночи в момент события (0–86399). Панель показывает ЧЧ:ММ:СС, а для записи без времени ставит прочерк. |
| `from`, `to` | Предыдущий и новый протокол из того же списка, что и `transport`. |
| `reason` | Причина из закрытого списка `timeout`, `blocked`, `cooldown`, `refused`, `reset`, `slow`. Без достоверной причины поле пропускается. |

Код `protocol_switched` означает первый выбор протокола (только `to`)
или его смену (`from` и `to`). Повторный замер на том же протоколе
не добавляет запись. Номер узла не определяет протокол. Если событие смены
маршрута или восстановления содержит название протокола, панель показывает
его рядом с сообщением.

## Diagnostics

Run `frivane diagnose` in the Linux package or
`aegis-client --config FILE diagnose`. Apps use `connection::diagnostics::diagnose`
with their carrier connector. The result is a `diagnostics_v1` array of
`check`, optional `transport` and nullable `refusal_site`. Only a null refusal
means the named check succeeded. No raw errors, addresses or credentials cross
this boundary.

Linux queries kernel routes for IPv4, IPv6 and configured DNS resolvers
without sending traffic to an external test site. `outside_tunnel` means a
route bypasses the standard full-wide interface and needs review. Firewall
rules can still block it. A local DNS stub, absent route or unsupported OS
is inconclusive. These checks cannot attest to public egress or upstream
resolver identity. Each distinct configured transport gets a bounded outer
handshake against its first admitted endpoint. This tests reachability and
does not send an application request or confirm enrollment.

## App projections

The Android home panel uses the session snapshot and Rust-rendered EN/RU/ES
strings. The VPN callback supplies only transport flags for the selected
underlying network. A diagnostic reads active VPN link properties in memory,
checks the tunnel addresses, DNS anchor and routes to documentation prefixes,
then discards the inputs. Relay handshakes use the existing protected sockets.
The share log uses an allowlist for status fields.

The macOS host reads the provider over the existing pinned XPC channel.
The connection reply contains the typed snapshot and an optional report.
A check asks the active session monitor for a fresh policy ACK on its selected
carrier, subject to normal spacing and lease checks. It does not open other
carriers outside the provider's admission policy. The host checks kernel
routes against the active tunnel and examines unscoped system resolvers.

The Windows tray queries local, outbound-only service pipes and checks the
server PID against the service manager. Each response is a length-prefixed
snapshot or report, capped at 16 KiB by the reader. Route checks compare the
kernel-selected interface with the tunnel LUID. The system IPv4 DNS list
must use the tunnel anchor. A route check describes local forwarding evidence,
not an external observation of egress. Only the closed diagnostics report
is added to each app's existing export.
