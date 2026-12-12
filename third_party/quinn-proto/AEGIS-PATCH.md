# quinn-proto 0.11.19: datagram limit and opt-in Chrome client Initial candidate

Upstream crate checksum `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`. Downloaded from
`static.crates.io` and checked against the `cksum` of 0.11.19 in the crates.io
sparse index (`index.crates.io/qu/in/quinn-proto`).

## The delta

`TransportParameters::new` used to encode `max_datagram_frame_size` as
`datagram_receive_buffer_size.min(u16::MAX) as u16`. `u16::MAX` is 65535.
Chrome 157's Initial advertises 65536. The parameter is now
`min(buffer, 65536)` as a QUIC varint, through
`advertised_max_datagram_frame_size`. A smaller buffer is still advertised
as itself. Datagrams stay disabled when the buffer is `None`.

The enrolled hello rewrite still writes 65536. Quinn's own parameter is now
the same value when the receive buffer is at least 65536, which is the
default (`STREAM_RWND` is 1_250_000).

## Why

The cast through `u16` cannot represent 65536. There is no setter for the
advertised frame size apart from the receive buffer, and raising the buffer
alone could not pass the cast. The hello rewrite cannot change the value
Quinn stores on the connection.

## History

The patch was first applied to 0.11.18 (archive
`a9746dbde176634f4f2f1faf2404e30a31b2bc1e9cafb5329c95d8177a18c9fc`). The fork
moved to 0.11.19 for RUSTSEC-2026-0523 (MAX_STREAM_DATA opening streams past
the limit) and RUSTSEC-2026-0524 (long Retry token panic or allocation).
Upstream `src/transport_parameters.rs` is byte-identical in 0.11.18 and
0.11.19, so the patched file and `AEGIS-DATAGRAM-FRAME.diff` carried over
unchanged. Before the16 November addition below, every other file was the
0.11.19 upstream file.

## 16 November: fresh-client first-flight source candidate

Independent analysis of a single headed CfT157.0.8103.78 sample found source-
derived gaps in our client: DCID20/1200B/PN0/contiguous CRYPTO/default PTO.
`crypto::{ClientConfig,Session}` now have documented default-false opt-ins;
only AEGIS Chrome-157 client crypto enables them, and Connection additionally
requires client side. Default rustls and server behavior is not selected.

The opt-in chooses random8B DCID,1250B initial/min MTU,100ms internal initial
RTT; client Initial PN1 then2, header/PADDING shape, budgeted head+suffix/middle
CRYPTO partition and CSPRNG split/PING/PADDING permutation. Normal sent-frame
retransmission bookkeeping retains every emitted CRYPTO fragment. Silent-peer
PTO uses one probe+one burned PN and a4s unanswered-only deadline; authenticated
receive cancels that timer. Framing errors drain/refuse rather than emit an
unshaped fallback. Other spaces/default config constants are not changed.

`src/connection/chrome_initial{,_plan,_chaos}.rs` and unit tests are **new AEGIS
implementation**, written from observed behavior and our existing QA invariants.
No Chromium source was copied, vendored or translated. Existing upstream MIT
and Apache2 license/notice texts remain unchanged; new work uses the same project
licensing. No third-party source borrowing/notice exception is introduced.

The opt-in transport copy is built field by field inside
`chrome_initial.rs`; `TransportConfig` stays without `Clone`, so its public
API and every other consumer are unchanged. A unit test requires the frame
order to be permuted across seeds (the wire tests check only counts and
budgets). The number of extra CRYPTO frames is drawn per packet from 2..=10 and
stops early when the padding budget runs out (no connection kill for one
split); the padding is cut into a random number of runs, one per gap at most,
instead of at most four. A 200-flight unit test rejects a split histogram that
piles at 10 and a padding generator that cannot produce five runs. These
ranges are a model: the single capture shows one draw only.
Silent-peer probes rejoin queued retransmit fragments into contiguous ranges
before cutting them again, so a probe carries at most 12 CRYPTO frames instead
of every earlier split (up to 19 were seen before this change). The upstream files keep their original import order; the
`AEGIS-CHROME-*.diff` files contain only functional hunks.

This is not measured full Chrome equivalence; the carrier flag remains false.
See `docs/operations/quic-first-flight.md` and the beta follow-ups for limitations
and required BUILD/wire measurement. No new profile registration occurs.

## Custody

`UPSTREAM.json` records crate `quinn-proto` 0.11.19 and archive SHA-256
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
`AEGIS-DATAGRAM-FRAME.diff` restores transport_parameters; separate
`AEGIS-CHROME-*.diff` restore each newly modified upstream file. The
`local_additions` inventory records every new AEGIS source file. Reverse patches
and checksums are deterministic against the recorded upstream bytes, not a
claim that native tests or client measurements have run.

## Обновление lock-файла, 03.12.2026

Версия pin-project-lite 0.2.17 отозвана в crates.io. Lock-файл выбирает
0.2.19; исходный хеш upstream сохранён, а отдельная разница записана
в AEGIS-LOCK-PATCH.diff. Исходный код библиотеки не меняется.

## 17 November: Firefox (neqo) fresh-client Initial laws, opt-in

`crypto::ClientConfig::firefox_initial_flight` and
`crypto::Session::firefox_initial_flight` (default `false`; ignored when
`chrome_initial_flight` is on) select two neqo laws measured in the phase-0
Firefox captures (`docs/design/firefox-fingerprint-spec.md` §3), from the
public neqo source; no neqo code is included:

* Q1, `config::ClientConfig::new`: the Initial destination CID gets neqo's
  random length `max(8, 5 + (v & (v >> 4)))` (8 with probability 9/16, at
  most 20) instead of 20.
* Q2, `Connection::new`: a client's Initial space starts at packet number
  `1 + (r0 & 31) + 32 * max(0, r1 - 224)` (1..=1024) instead of 0, drawn
  from the connection RNG.

Q3, neqo's datagram layout (one Initial per 1252-byte datagram, zeros after
the packet, no PADDING frames, CRYPTO cut in the middle of the SNI host with
`limit = len / ceil(len / packet_limit)` and the right part first): see the
18 November section below.

Without the flag nothing changes: no extra RNG draw, the same DCID length
and the same packet numbers, so the Chrome 157 Initial and every default
connection are unchanged. `src/transport_parameters.rs` is not touched. The
cumulative `AEGIS-CHROME-crypto.diff`, `AEGIS-CHROME-config-mod.diff` and
`AEGIS-CHROME-connection-mod.diff` now also carry these hooks (one diff per
file); the new files are local additions:
`src/connection/firefox_initial.rs`, `firefox_initial_plan.rs`,
`firefox_initial_tests.rs`.

Tests (not run on the author's machine): `cargo test -p quinn-proto --lib
connection::firefox_initial` (`q1_dcid_length_follows_neqo`,
`q2_first_packet_number_follows_neqo`,
`q3_sni_slicing_matches_the_captured_layout`, `q3_without_sni_is_in_order`);
inertness: the whole `cargo test -p quinn-proto --lib` (Chrome
`chrome_initial` tests included) and `aegis-quic-boring --test
chrome_quic_clienthello` unchanged. `third_party/quinn-proto` is inside the
R10 server closure: `--check` of the R10 pins on this branch goes stale
until re-derivation at integration.

## 18 November: Firefox (neqo) first-flight layout (Q3), same opt-in

With `firefox_initial_flight` on (client only, never with
`chrome_initial_flight`), the first ClientHello flight is laid out as neqo
lays it out; everything else is unchanged:

* `firefox_initial::transport` copies the transport field by field (as the
  Chrome copy does) with `initial_mtu` 1252, neqo's IPv4 datagram, so each
  first-flight datagram is exactly one GSO segment. `min_mtu` and
  `initial_rtt` keep the caller's values.
* `firefox_initial_flight.rs` (new local addition): on the first Initial
  CRYPTO write the single ClientHello frame is cut by the planner
  (`firefox_initial_plan.rs`) into chunks per packet; each packet gets its
  chunks as CRYPTO frames and nothing else. A chunk that does not fit is cut
  and the rest moves to the next packet in order. A first queue that is not
  one ClientHello from offset 0 refuses the connection (no unshaped
  fallback, as for Chrome). After the planned packets, quinn's own CRYPTO
  writer handles acknowledgements and retransmissions.
* `connection/mod.rs` (cumulative `AEGIS-CHROME-connection-mod.diff`): the
  writer runs before quinn's CRYPTO loop; a packet that carried planned
  frames ends its datagram (no coalescing), is not padded inside (no
  PADDING frames, no GSO padding), and after `finish_and_track` the datagram
  is filled with zero bytes after the packet up to 1252 (never past the
  datagram's capacity).

Not changed: `src/transport_parameters.rs`, `packet_builder.rs`, the Chrome
path (`chrome_initial*`), servers, and every client without the opt-in: the
hooks run only while `Connection::firefox_initial` is `Some`.

Known limits: only the first flight is shaped (later Initial packets keep
quinn's PADDING inside the packet); a frame lost from the first flight
before every planned packet was sent can shift the remaining plan; IPv6
(neqo 1232) is not modelled.

Tests (not run on the author's machine): `cargo test -p quinn-proto --lib
connection::firefox_initial` adds `q3_writer_follows_the_planner`,
`q3_writer_carries_an_overflow_to_the_next_packet`,
`q3_writer_refuses_an_unexpected_first_queue`, `q3_zeros_after_the_packet`,
`q3_transport_changes_only_the_initial_mtu` and, in
`firefox_initial_wire_tests.rs` (new local addition), the comparison
`q3_default_first_flight_is_unchanged` (without the opt-in: 1200-byte
datagrams padded inside the packet, 20-byte DCID) and
`q3_firefox_first_flight_has_zeros_after_one_initial`.

## Сведение браузерной линии, 04.12.2026

Видимость `firefox_initial::write_frames` ограничена модулем `connection`,
которому принадлежит закрытый тип `SentFrames`. Писатель и его вызовы не
меняются; наружу крейта и в остальные модули эта функция не экспортируется.

## Клиентская очередь CID Firefox, 05.12.2026

Опциональная фича `browser-family-firefox` добавляет явную настройку
`TransportConfig::firefox_active_connection_id_limit(bool)`. По умолчанию
настройка выключена. Сервер игнорирует её даже при повторном использовании
клиентского TransportConfig: объявление и очередь остаются равны пяти.
Клиент с настройкой объявляет восемь и принимает восемь активных CID,
включая начальный. Нулевые CID по-прежнему объявляют два.

Без фичи используется исходный массив пяти элементов. При включённой
фиче очередь по умолчанию также хранится в массиве пяти элементов без
выделения памяти; только явная настройка выбирает Box массива восьми.
Тест проверяет равенство размера CidQueue исходной структуре, границы 5/8,
отказ на 6-м/9-м CID, переход через кольцо и массовое retire_prior_to.
Обе копии TransportConfig сохраняют настройку. Нового unsafe нет.

Накопительные патчи каждого изменённого upstream-файла и неизменные
upstream-хеши перечислены в UPSTREAM.json. Новые файлы
firefox_cid_buffer.rs и firefox_cid_tests.rs принадлежат локальной описи.

## Явные клиентские receive limits Firefox, 05.12.2026

Фича `browser-family-firefox` добавляет
`TransportConfig::firefox_receive_limits(max_ack_delay_ms, [bidi_local,
bidi_remote, uni])`. Настройка отсутствует по умолчанию. Значение ACK
ограничено 1..16383 мс: нуль несовместим с объявляемым min_ack_delay=1 мс.
Сервер игнорирует настройку. Оба копирующих конструктора сохраняют её.

В клиентском TP и локальном ACK-таймере используется один deadline;
peer_max_ack_delay остаётся прежним до получения параметров peer. Окно
приёма выбирается по initiator/direction при STREAM, RESET_STREAM,
чтении, остановке, MAX_STREAM_DATA и повторном использовании Recv.
Пул Recv остаётся общим; при смене типа потока объект переинициализируется
окном нового потока. Окно соединения и число потоков применяются штатными
TransportConfig setter-ами. При выключенной фиче новых полей нет, а
receive_window_for возвращает прежнее единое stream_receive_window.

Новые модули: config/firefox_transport.rs, connection/firefox_transport.rs,
connection/firefox_transport_tests.rs, connection/streams/receive_limits.rs.
Новые накопительные патчи покрывают streams/state.rs, streams/recv.rs,
streams/mod.rs. Прежние патчи transport, connection и TP обновлены от тех
же upstream-байтов. Upstream-хеши не заменены хешами форка. Нового unsafe,
зависимостей, криптопримитивов и серверных настроек нет.

Проверки включают фактическое взведение ACK-таймера, сохранение peer=25 мс,
границы сеттера, STREAM/RESET_STREAM на границе и за ней для трёх окон,
MAX_STREAM_DATA после чтения, переиспользование буфера между типами
потоков, TP сервера с ошибочно переданным клиентским opt-in и тесты CID r5.

## QUIC v2, 05.12.2026

Модуль `src/version.rs` добавляет явную поддержку номера `0x6b3343cf`.
Список версий по умолчанию не расширяется. Проверка допустимого номера
в модуле Chrome Initial разрешает v1 и явно выбранную v2; разбиение CRYPTO,
размеры, PN и таймеры v1 не меняются. Кодирование и разбор длинного
заголовка используют таблицу RFC 9369, включая Retry. Пакеты другой версии
отбрасываются до снятия защиты заголовка; Version Negotiation остаётся
терминальным отказом и не запускает повторное подключение.

Rustls получает `Version::V2`, поэтому использует соль Initial и метки
`quicv2 key`, `quicv2 iv`, `quicv2 hp`, `quicv2 ku`. Константы Retry v2
взяты из RFC 9369 §3.3.3. Обе стороны v2 передают и проверяют аутентифицированный
`version_information`: отсутствие параметра, несовпадение выбранной версии,
нулевые версии, дубликат и неверная длина отвергаются. Клиент объявляет только
выбранную версию. Совместимое переключение внутри соединения не реализовано.

Соединения v2 начинают полный TLS handshake: отдельная копия rustls config
отключает resumption, tickets и 0-RTT. Клиентское хранилище NEW_TOKEN имеет
отдельное пространство имён; Retry и NEW_TOKEN на сервере защищены отдельными
associated data. Токен другой версии не подтверждает адрес. Режим v1
сохраняет прежние метки, токены и параметры первого полёта.

Тесты в `src/tests/quic_v2.rs` используют независимые контрольные значения
[RFC 9369, Appendix A](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A):
полные Client Initial и Server Initial, Retry, рукопожатие и обновление ключей.
`src/version_tests.rs` проверяет типы заголовков и отрицательные случаи.
Отдельные тесты Chrome-криптопровайдера проверяют Initial key/IV/HP и
ChaCha20-Poly1305 с обновлением ключа по Appendix A.5.

Патчи в `UPSTREAM.json` остаются накопительными относительно неизменного
архива upstream 0.11.19. Новые файлы перечислены в `local_additions`.
Результаты прогонов, границы продуктового подключения и недостающие проверки
записаны в частном журнале задачи; этот раздел не объявляет готовность Brain
или полевую эффективность запасного пути.

## Сведение QUIC v2 и линии Firefox, 06.12.2026

Обе ветки меняли одни и те же файлы upstream (`src/crypto.rs`,
`src/connection/mod.rs`, `src/transport_parameters.rs`). Исходный код
сведён слиянием, а накопительные диффы этих файлов заново построены от
неизменного архива 0.11.19 к сведённым байтам. `UPSTREAM.json` объединяет
списки изменённых файлов и локальных добавлений обеих веток; хеши
пересчитаны по дереву. Поведение каждой ветки не менялось.

## Lock standalone-зависимостей, 08.12.2026

Коммит от 07.12 поднял в `Cargo.lock` транзитивные rustls 0.23.45 → 0.23.46,
rustls-webpki 0.103.15 → 0.103.16, serde_json 1.0.151 → 1.0.157 и
webpki-root-certs 1.0.9 → 1.0.10 и не обновил опись целостности.
`AEGIS-LOCK-PATCH.diff` собран заново от тех же записанных upstream-байтов
`Cargo.lock`. Исходный upstream-хеш, исходники quinn-proto и провод не менялись.

## Поддельный Initial после рукопожатия, 11.12.2026

Клиент становится `Established`, когда прочитает последний пакет Handshake
сервера, а ключи Initial удаляет только при отправке своего первого пакета
Handshake. Ключи Initial выводятся из идентификатора соединения в открытом
первом пакете (RFC 9001, раздел 5.2), поэтому в этом промежутке любой
наблюдатель мог прислать CONNECTION_CLOSE, и клиент принимал его как закрытие
от проверенного сервера. Теперь клиент в состоянии `Established` отбрасывает
пакеты Initial до учёта и разбора. Сервер и клиент до завершения рукопожатия
работают как раньше; на провод это не влияет.

Изменён `src/connection/mod.rs` (накопительный
`AEGIS-CHROME-connection-mod.diff` собран заново от записанных байтов
upstream), добавлен тест `src/tests/forged_initial.rs`.
