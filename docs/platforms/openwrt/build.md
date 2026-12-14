# Сборка пакетов Frivane для OpenWrt

Установка на роутер описана в [другой инструкции](install.md).

## Программы

Сборка выполняется на Linux x86_64, не на роутере. Нужны Rust с musl targets,
заранее подготовленный Cargo cache, CMake, Perl, Python 3.11+, readelf и
официальные SDK. Сценарии работают offline для Cargo и не скачивают crates.
Используется GCC 14.3.0 и musl 1.2.5 из OpenWrt 25.12.6:

| Цель Rust | SDK | Размер архива | SHA256 |
| --- | --- | ---: | --- |
| aarch64-unknown-linux-musl | mediatek/filogic | 252756332 | `1c04ac47bdfc361d6aab299eb520d570e368013dedcb8d29cf39dc7168ae642e` |
| x86_64-unknown-linux-musl | x86/64 | 285832189 | `1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc` |
| armv7-unknown-linux-musleabihf | mvebu/cortexa9 | не записан | `fc59dddc696b88e32662f4b1611c880bed24a88115ae423b640c81d071bec8ab` |

Для ARMv7 взят SDK Cortex-A9: в нём нет NEON и аппаратного деления, поэтому
один файл рассчитан на Cortex-A7, A9 и A15. С этим SDK цель ещё не собиралась.
Пробная сборка 11.12.2026 прошла на Linux aarch64 с clang 18 и musl из Alpine:
все три программы статические, ARM EABI5 hard-float, VFPv3-D16, без обязательного
NEON. На процессоре ARMv7 они не запускались.

Адреса и опубликованные sha256sums находятся в
[официальном каталоге filogic](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/)
и [каталоге x86/64](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/).
Скачивание и проверку выполняет `scripts/release/build-openwrt-sdk.sh`.

```sh
scripts/release/build-openwrt-sdk.sh aarch64 /каталог/sdk-arm
scripts/release/build-openwrt-client.sh aarch64 /каталог/распакованного/sdk /каталог/bin-arm
scripts/release/build-openwrt-sdk.sh x86_64 /каталог/sdk-x86
scripts/release/build-openwrt-client.sh x86_64 /каталог/распакованного/sdk /каталог/bin-x86
```

Набор features взят из `scripts/build-package-root.sh` и
`scripts/build-release-bundle.sh`: `raw-socket,chrome-like-tls,chrome-like-quic`.
Он совпадает с обычным Linux-выпуском. Используются release path remap,
статический CRT и статический libstdc++. Сценарий проверяет `file`, отсутствие
`INTERP`/`NEEDED`, пишет исходные размеры и readelf в `elf-receipt.txt`,
выполняет strip и пишет конечный размер, SHA256 и версию в `build-receipt.txt`.
Для ARM нужны `qemu-aarch64-static` и `qemu-arm-static`: через них выполняется
`--version` на самом слабом процессоре цели, Cortex-A53 и Cortex-A9.
Перед каждой сборкой требуется 5 ГиБ доступной памяти и 30 ГиБ места на `/`.
Запуск ограничивают четырьмя заданиями Cargo и пользовательской scope systemd
с MemoryMax=6G и nice 15. Одновременно выполняется одна сборка.
Переменная `AEGIS_OPENWRT_EXTRA_PACKAGES` принимает разделённые пробелами
`aegis-server` и `aegis-openwrt-gateway`, чтобы собрать их тем же компилятором.
Для отдельной диагностики `AEGIS_OPENWRT_COMPONENTS` позволяет явно выбрать
компоненты; по умолчанию это `aegis-client aegis-openwrt-control`.
При сборке копии без `.git` нужно передать исходные `AEGIS_BUILD_GIT_SHA`
и `AEGIS_BUILD_TIMESTAMP` явно.

### Размер

`AEGIS_OPENWRT_PROFILE=small` собирает клиент с `opt-level = "s"`. Шифры,
хеши, TLS и сетевой стек остаются на `opt-level = 3`: иначе aws-lc собирает
другой набор кода, а скорость туннеля падает. Список таких пакетов ведёт
`scripts/lib/openwrt_fast_crates.py`. Набор функций и `panic = "unwind"` не
меняются: от них зависит закрытие сети при сбое. По умолчанию действует
обычный профиль `speed`.

Пробные сборки 11.12.2026, размер клиента после strip. Компилятор не из SDK;
`speed` для aarch64 отличается от сборки SDK на 0,2%.

| Цель | `speed`, байт | `small`, байт | Меньше на | В gzip: `speed` / `small` |
| --- | ---: | ---: | ---: | ---: |
| aarch64 musl | 32 072 768 | 27 092 048 | 15,5% | 14 190 202 / 11 540 709 |
| armv7 musl | 30 603 532 | 25 275 308 | 17,4% | 13 597 191 / 11 009 842 |

Первый TLS-запрос у `small` такой же. Цена в скорости туннеля не измерена,
поэтому для выпуска этот профиль не выбран.

## Упаковка

Для упаковки требуются готовый статический gateway и полный набор его лицензий.
Без них сборка намеренно отказывает. Также передайте COPYRIGHT musl из
исходного архива с проверенной опубликованной суммой, SHA256 самого COPYRIGHT
и каталог `COPYING3`/`COPYING.RUNTIME` GCC 14.3.0:

Их можно получить командой `scripts/release/build-openwrt-legal.sh /каталог/лицензий`.
Она скачивает исходные архивы с downloads.openwrt.org, сверяет суммы из
официальных `toolchain/musl/common.mk` и `toolchain/gcc/common.mk`, извлекает
только лицензии и записывает размеры и суммы в квитанцию.

```sh
export AEGIS_OPENWRT_GATEWAY=/каталог/aegis-openwrt-gateway
export AEGIS_OPENWRT_GATEWAY_LEGAL=/каталог/лицензий-gateway
export AEGIS_OPENWRT_MUSL_COPYRIGHT=/каталог/musl/COPYRIGHT
export AEGIS_OPENWRT_MUSL_SHA256=сумма_файла_COPYRIGHT
export AEGIS_OPENWRT_GCC_LEGAL=/каталог/лицензий-gcc
scripts/release/build-openwrt-package.sh aarch64 /каталог/sdk /каталог/bin-arm /каталог/apk-arm
```

Повторите упаковку для x86_64 с соответствующими бинарными файлами. Лицензии
собираются существующими `generate-third-party-notices.py --check` и
`scripts/lib/musl_legal.py`; добавлены уведомления gateway, Rust std и GCC runtime.
Зависимости отдельного Rust-helper сверяются с уже проверенным Cargo.lock
проекта. На устройство эти Python-сценарии не попадают.

Для ARM-стенда `armsr/armv8` задайте `AEGIS_OPENWRT_PACKAGE_ARCH=aarch64_generic`.
По умолчанию ARM-пакет использует имя архитектуры Filogic `aarch64_cortex-a53`.
Это разные метки APK для одного статического ARMv8-файла; обе упаковки
сохраняют один SHA256 исполняемых файлов. Имена подтверждаются официальными
`profiles.json` соответствующих целей OpenWrt 25.12.6.

Версия пакета берётся из `aegis-client/Cargo.toml` (в исходной базе 0.3.51),
а не из названия прошлого выпуска. При согласованном выпуске её можно задать
через `AEGIS_OPENWRT_VERSION`, например `0.3.52-r1`. Это не изменяет `--version`
самого клиента. Архив создаёт официальный apk v3 из SDK под fakeroot;
дополнительно сохраняются `contents.json` и `package.json`.

### ipk для OpenWrt 24.10

Формат выбирается по SDK. Программы заново не собирают: статические файлы из
SDK 25.12.6 упаковывает штатный `ipkg-build` из SDK 24.10.8.

```sh
scripts/release/build-openwrt-sdk.sh x86_64 /каталог/sdk-2410 24.10.8
export SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
scripts/release/build-openwrt-package.sh x86_64 /каталог/sdk-2410/openwrt-sdk-24.10.8-x86-64_gcc-13.3.0_musl.Linux-x86_64 \
  /каталог/bin-x86 /каталог/ipk-x86
```

Вместе с `aegis` создаётся `luci-app-aegis`: для apk с архитектурой `noarch`,
для ipk — `all`.

## Источник пакетов и подпись

Источник — обычный каталог на веб-сервере, отдельный для каждой пары «выпуск и
архитектура». Сборка и подпись разделены, сборщику ключ не нужен:

```sh
scripts/release/build-openwrt-feed.sh /каталог/sdk /каталог/apk-x86 /каталог/feed/25.12/x86_64
scripts/release/sign-openwrt-feed.sh /каталог/sdk /каталог/feed/25.12/x86_64 \
  /закрытый/каталог/feed.sec /закрытый/каталог/feed.pub
```

| Выпуск | Подписывается | Ключ |
| --- | --- | --- |
| 25.12 | `packages.adb` | ECDSA P-256, PEM |
| 24.10 | `Packages`, подпись в `Packages.sig` | Ed25519 в формате usign |

Настоящие ключи создаёт и хранит владелец, в Git их нет. Подпись отказывает,
если закрытый ключ лежит в исходниках или в самом источнике, доступен другим
пользователям, или если список изменился после сборки. Она читает результат
одним открытым ключом. Для стенда `scripts/qa/openwrt/training-keys.sh` создаёт
учебную пару, и в источнике появляется файл `TRAINING-KEY-DO-NOT-PUBLISH`.

На роутере 25.12 открытый ключ кладут в `/etc/apk/keys/frivane.pem`, а адрес
`https://…/packages.adb` — в файл `/etc/apk/repositories.d/frivane.list`.
На 24.10 ключ кладут в `/etc/opkg/keys/` под именем его отпечатка, а строку
`src/gz frivane https://…` добавляют в `/etc/opkg/customfeeds.conf`. Отпечаток
печатает сценарий подписи. Ключ передают отдельно от источника и сверяют.

Ограничения:

- подпись не содержит срока действия. Веб-сервер может отдать старый
  подписанный список, и роутер не узнает о новой версии;
- инструменты подписи из SDK работают на Linux x86_64. Владельцу нужна такая
  машина, которой он доверяет ключ;
- ни один источник ещё не собирался и не подписывался, адрес не опубликован.

## Квитанции

Сборку конкретного коммита подтверждают отдельные квитанции ELF, версий,
упаковки и SHA256. Для стенда нужны два APK x86_64 с разными номерами релиза и
сервер из одного коммита. Второй релиз задают через `AEGIS_OPENWRT_VERSION`,
например `0.3.51-r2`. Формат `artifacts-x86.json` и `artifacts-arm.json` описан в
[инструкции испытаний](testing.md).
