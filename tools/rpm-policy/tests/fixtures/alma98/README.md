# Официальный снимок AlmaLinux 9.8

Дата получения: 23.11.2026. Источник: официальный BaseOS x86_64 и каталог ISO 9.8.
Сценарий `scripts/qa/almalinux/prepare-fixtures.py` воспроизводит цепочку:
закреплённый SHA256 ключа → полный fingerprint → подпись repomd → compressed/open
checksum primary → точная NEVRA и SHA256 выбранного RPM. Затем Rust отдельно
проверяет OpenPGP заголовка, payload и таблицу файлов каждого настоящего RPM.

Основной fingerprint: `BF18AC2876178908D6E71267D36CB86CB86B3716`.
SHA256 ASCII-ключа: `387a8be6b70ecff4949d28778bf8abd06231654283b6e9515afc9305a1391458`.
SHA256 бинарного keyring: `6c88866a2bb070efc1fa0c6a289c20f7d2080f61c43c34ed10942a496dd8875b`.
Ключ берётся только с `https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-9`.
Сам ключевой материал в Git не хранится.

Файлы `.header` содержат неизменяемый подписанный заголовок RPM, `.signature` —
его OpenPGP-подпись, `.status` — только строку полного VALIDSIG от выполненной
проверки. Статус не заменяет криптографию; отдельный тест повторяет проверку
на настоящем архиве. JSON содержит опубликованные метаданные, а не доверенные
булевы результаты. Три заголовка принадлежат dracut, dracut-network и firewalld.
Для положительных правил также используются официальные systemd и targeted policy.
Программные тела RPM не коммитятся. Большие XML и извлечённые тела находятся
только во временном QA-cache на Linux и удаляются с каталогом задания.

```sh
export AEGIS_ALMA_FIXTURES=/absolute/private-test-cache
python3 -I -B scripts/qa/almalinux/prepare-fixtures.py
$HOME/.cargo/bin/cargo test --locked -p aegis-rpm-policy -- --include-ignored --test-threads=1
```

Команды предназначены для разрешённого Linux-хоста испытаний. Нужны GnuPG,
libzstd и сеть к официальному репозиторию. Это не команда для Mac владельца.
Снимок keyring намеренно истекает 15.12.2026: после этого нужен просмотренный
новый снимок, а не выключение проверки срока. Отрицательные тесты портят данные
только в памяти. Фикстура newc в Rust-тесте синтетическая; её проверенные ELF
и dracut-lib взяты из официальных подписанных RPM и никогда не исполняются.
