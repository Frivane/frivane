# Обмен ключами по каналам AEGIS

Срез исходников: кандидат `54c08c9f369a4ba5849a950b8d791708bafb04b4`,
05.12.2026. Этот документ задаёт область тестов, а не утверждает, что все
платформенные приложения испытаны. Результаты исполненных прогонов находятся
в приватном отчёте аудита от 05.12.2026. Исправление PQ-01 отдельно
переводит закрытый broker hop на общий гибридный провайдер.

## Каналы и исключения

| Канал | Конфигурация и ожидаемая группа | Сторож / исключение |
|---|---|---|
| Внешний TCP Chrome: H2, WS, web-response, enrollment carrier | `aegis-core/src/chrome_outer_tls.rs` → `aegis-server/src/tls.rs`: X25519MLKEM768 | `tls::pq_audit_tests`; настоящий клиент и загрузчик сервера, H2 и HTTP/1.1 |
| Внешний QUIC Chrome: H3, MASQUE, enrolled QUIC | `chrome_enrolled_quic.rs`, `aegis-quic-boring/src/config/groups.rs` → `session/quic.rs`: X25519MLKEM768 | `chrome_enrolled_quic_gets_x25519mlkem768_from_the_relay_through_quinn`; группа 0x11ec читается из ServerHello на UDP |
| Edge и Opera, TCP и QUIC | В `aegis-chrome-profile/src/lib.rs::EMBEDDED_PROFILES` нет таких поставляемых профилей | Нельзя выдавать Chrome за измеренный Edge/Opera. Неизвестный ID отклоняется до I/O; `pq_audit_unshipped_edge_and_opera_are_refused_before_io` |
| Внешний rustls TCP и QUIC, включая сборку без Chrome backend | ring, обычно X25519; не имеет ML-KEM | Исключение совместимости. `prepared_outer_tls::tests::rustls_outer_client_still_gets_x25519_from_the_relay`; внутренний TLS остаётся гибридным |
| Внутренний TLS устройств, TCP/WS/H2/H3/web-response | `secure_channel::Client::{load,from_captured_pem,from_signing_key}` и `Server::load`: TLS 1.3, X25519MLKEM768 | `pq_audit_all_device_constructors_and_datagram_exporters`; проверяются обе стороны и отсутствие resumption |
| Enrollment и renewal: устройство → authority | `secure_channel/enrollment_tls.rs`, общий `tls_provider::inner`: X25519MLKEM768 | `enrollment_tls_negotiates_x25519mlkem768_and_keeps_x25519_for_classic_peers` |
| Enrollment forwarding: relay → authority, внешний TLS authority | `session/fronted_forward.rs`, `enrollment_service.rs`, `tls_provider::relay` | Имеющиеся `hybrid_kx` и authority-тесты; внутренний enrollment TLS проходит сквозь носитель |
| QUIC DATAGRAM | Нет отдельного KEM. Дополнительный AEAD получает 64 байта из **внутреннего** TLS exporter `EXPORTER-aegis-enrolled-udp-v1` | `held_udp_datagrams_echo_and_drop_with_their_driver` проверяет группу перед экспортом; `pq_audit_all_device_constructors_and_datagram_exporters` сравнивает экспортёр обеих сторон |
| Надёжная полоса UDP, H2 после отказа UDP/443 | Поток внутри внутреннего TLS; новый независимый KEM отсутствует | `datagram::write/read`, `blocked_udp_443_falls_back_to_h2_without_losing_open_tcp`; смена носителя не разрешает открытый UDP. Переполнение MTU/очереди уже выбранного DATAGRAM не переключается молча на STREAM: возвращается явная ошибка |
| WebRTC DataChannel: ICE/DTLS/SCTP | Носитель: классический ECDHE, X25519; поверх него device TLS X25519MLKEM768 | `pq_audit_real_webrtc_carries_hybrid_device_tls` выполняет настоящий UDP WebRTC, читает группу 0x001d из DTLS ServerKeyExchange на UDP и проверяет внутреннее рукопожатие |
| WebRTC SFU: DTLS/SRTP, VP8 | Классический DTLS. `sfu_media` дополнительно использует PSK/HKDF/ChaCha20-Poly1305; device TLS остаётся обязательным | Исключение браузерной совместимости по [RFC 8827](https://www.rfc-editor.org/rfc/rfc8827.html). Не считать SDP fingerprint или media key обменом ML-KEM |
| WebRTC/SFU broker signaling, клиент и macOS NE | Явный `tls_provider::relay`, TLS 1.3 → наш relay: X25519MLKEM768 | **PQ-01 исправлен**. `webrtc_local_auth_tests`, `webrtc_broker_tls_tests` и NE `sfu_broker_tls_tests`: обязательный гибрид; группа читается на обеих сторонах живого TLS |
| SFU bootstrap relay → WSS LiveKit; клиент/NE → SFU WSS | Chrome outer connector, X25519MLKEM768 с поддерживающим сервером; X25519 с классическим | `sfu_bootstrap_tls_offers_x25519mlkem768_and_keeps_x25519`; сервер LiveKit в тесте заменяется TLS fixture, не заявлять испытание живого флота |
| First-hop | `aegis-server/src/first_hop.rs` — прозрачный L4, сам ключей не имеет | `first_hop_ciphertext_hides_payload_and_modification_breaks_tls` проверяет гибридное сквозное рукопожатие и нарушение целостности |
| Home-exit | `aegis-core/src/own_fleet/home_exit.rs` — только подписанные метаданные; агент и rendezvous транспорт отсутствуют | Исключение отсутствующего канала: невозможно честно выполнить его рукопожатие |
| Android JNI | `aegis-android-jni` — PoC ABI/JSON, без TLS/транспортного движка и зависимости от client | Исключение отсутствующего канала; не переносить результат desktop core на Android VPNService |
| macOS NE: device TLS и renewal | Общий core, captured PEM/external signer; renewal явно использует `tls_provider::inner` | Общие конструкторы проверены сторожем; `identity_renewal_tests::renewal_inner_tls_keeps_the_product_crypto_policy` проверяет отдельный held config. Запуск NE требует macOS и feature apple |
| Provision SSH | `aegis-provision/src/ssh.rs`: `mlkem768x25519-sha256` первым; это не TLS-группа 0x11ec | `pq_audit_ssh_hybrid_first_and_classical_server_exception`: реальный russh клиент с продуктовым config ↔ fixture server; имя из `kex_done` |
| ECH HPKE Chrome TCP/QUIC | DHKEM(X25519, HKDF-SHA256), KEM 0x0020, классический | Исключение браузерного ECH. `ech_policy.rs::aws_lc_offers_ech`; живые ECH TCP/QUIC тесты с X25519 HPKE сервером. HPKE «hybrid» означает асимметричное + симметричное шифрование, не ML-KEM: [RFC 9180 §7.1](https://www.rfc-editor.org/rfc/rfc9180.html#section-7.1) |
| ECH rustls | Набор HPKE определяется `aws_lc_rs::hpke::ALL_SUPPORTED_SUITES`, отдельно от ring KX внешнего TLS | Не приписывать группе TLS свойства KEM ECH. Неподдерживаемый required ECH отклоняется, GREASE не шифрует реальное имя |
| Прямой egress к произвольному сайту, decoy/fallback proxy | TLS самого приложения/удалённого сайта либо прозрачные байты | Не пара «наш клиент ↔ наш сервер». Нельзя гарантировать группу чужого origin |
| Локальный SOCKS, IPC/Unix socket, TUN, ICE/STUN/TURN | Локальные байты/допуск, маршрутизация или PSK; независимого гибридного KEM нет | Защита удалённого payload обеспечивается перечисленными TLS, не локальным сокетом. TURN/ICE не заменяют device TLS |
| Fleet/PolicyAck, control/cover/Poisson/arrival/schedule/overflow | Защищённые управляющие сообщения и экспортёры поверх внутреннего TLS; отдельного KEM нет | `secure_channel/{private_control,poisson_control,poisson_insertion}.rs`; свойства KX наследуются от свежего device TLS, независимо от способа кодирования/переполнения |
| Legacy raw/gRPC/WS/MASQUE без enrollment | Внешний backend ring/Chrome как выше; auth token/challenge не добавляют KEM | Классический backend — документированное исключение; без inner TLS нельзя обещать PQ при X25519 outer |

## Отказ гибрида

`tls_provider::inner` предлагает `[X25519MLKEM768, X25519]`, `relay` добавляет
P-256/P-384. Обе стороны текущей версии должны согласовать гибрид. Старый
сервер может выбрать X25519 без HelloRetryRequest, потому что клиент отправляет
два key share. Старый клиент тоже принимается на X25519. Это совместимость,
а не строгая политика PQ: нет проверки negotiated group перед payload.

Для внешнего браузерного TLS такое предложение классических групп необходимо
сохранять по измеренному профилю. Для внутреннего канала это **PQ-02**:
если требование продукта означает «только PQ», нужен отдельно версионированный
минимум в подписанной политике, а затем отказ при классической группе на обеих
сторонах. Этот аудит не меняет совместимость без решения владельца.

Повреждение key share или Finished не является разрешением на повторную
попытку без ML-KEM. `pq_audit_malformed_hybrid_share_is_fatal_without_classical_retry`
проверяет фатальный отказ парсера. Required ECH имеет отдельный одинарный
аутентифицированный retry; переключение на clear SNI запрещено его тестами.

В `third_party/rtc-dtls/src/flight/chrome_client_hello.rs::chrome_key_share`
поле ML-KEM публичного ключа заполнено случайными байтами для воспроизведения
браузерного ClientHello. Это не реализация ML-KEM. DTLS 1.2 согласует ECDHE
через ServerKeyExchange и не использует этот TLS 1.3 key_share. Наличие 0x11ec
в дампе ClientHello само по себе не доказывает постквантовую защиту.

SSH допускает Curve25519, NIST ECDH и DH group14/16 для сервера владельца,
который ещё не поддерживает ML-KEM. Приоритет гибрида проверяется на сервере,
который первым предпочитает классический алгоритм. Приобретение чужого сервера
не даёт оснований заявлять гибридное рукопожатие с его sshd без измерения.

## Пробелы, требующие отдельного решения

**PQ-01 исправлен.** Обычный и удержанный broker connector клиента
используют `webrtc_broker_tls`, а NE —
`sfu_media_owner.rs::connector`. Оба явно выбирают `tls_provider::relay`.
Сторож требует X25519MLKEM768 с нашим гибридным сервером; отдельные живые
тесты проверяют обычную загрузку, удержанный PEM и NE с наблюдением группы
на обоих концах. Публичный SFU WSS ClientHello остаётся прежним.
Совместимость общего провайдера с классическим peer сохраняется; строгий
минимум PQ по-прежнему относится к отдельному решению PQ-02.

**PQ-02.** Внутренние device/enrollment TLS допускают классического peer.
Активный посредник без ключей сертификатов не может незаметно переписать
подписанный TLS transcript ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)),
но это не гарантия минимального PQ при ошибочной конфигурации/старом peer.

**PQ-03.** Аутентификация остаётся классической: сертификаты устройств/CA,
fleet manifest, envelope. Гибридный KX сам по себе не даёт гибридных подписей.

## Ed25519 + ML-DSA внутри и для флота

Нужны два независимых доверенных ключа, версии алгоритма/формата, разделение
доменов и проверка **обеих** подписей над одними каноническими байтами.
`ML-DSA` стандартизован в [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final);
точный набор параметров надо выбрать и закрепить протоколом. Простое добавление
ML-DSA в `signature_algorithms` означает альтернативный алгоритм, а не AND.

Для внутреннего TLS необходимо выбрать поддерживаемый обеими TLS библиотеками
формат составного сертификата/CertificateVerify либо отдельное обязательное
подтверждение владения обоими ключами, привязанное к transcript/exporter,
identity, роли и версии. До этого подтверждения нельзя выдавать lease или
открывать target. Нужны CA/leaf issuance, отзыв, ротация, хранение второго ключа,
NE signing API и новая политика, запрещающая снятие требования одной подписи.

Для `own_fleet::Manifest` нужна новая схема с Ed25519 и ML-DSA подписью тех же
`signing_bytes`, независимыми trust anchors, monotonic revision/expiry и
подписанной миграцией доверия. Конверт `own_fleet::envelope` — упаковка уже
подписанного manifest; SHA256 в нём не вторая подпись. Новые поля/версия конверта
должны охватываться подписью либо строго проверяться по подписанному manifest.
Нужны отрицательные тесты отсутствующей/повреждённой/переставленной подписи,
смешивания manifest/ключей, отката версии и ротации только одного ключа.

Во внешнем TLS нельзя по собственной инициативе добавлять ML-DSA/Ed25519
signature schemes, составные сертификаты, новые KEM/расширения или менять порядок
групп, GREASE, размеры key share, ECH, ALPN и resumption. Публичный wire должен
оставаться измеренным браузерным профилем. Постквантовая аутентификация внутри
носителя не требует такой модификации внешнего ClientHello.
