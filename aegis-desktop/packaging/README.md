# Desktop delivery preparation

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 15:02Z:**
Новые гости **4/4**: Ubuntu 24.04.5 → Ubuntu 26.04.1 → Debian 13 →
AlmaLinux 9.8 x86_64 прошли полный базовый цикл новой пары
`0.3.50-16411`: штатная установка, сравнение установленных файлов,
Welcome без приглашения, отрицательные status/resume/connect, обычная
перезагрузка, штатное удаление и отдельная проверка чистоты. Источник
всех восьми Desktop и четырёх свежих client —
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; последующие коммиты документации
не меняют байты пакетов. Лабораторный неподписанный манифест имеет SHA
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`;
полный список SHA находится в `delivery-r16/SHA256SUMS` приватного комплекта.

На AlmaLinux 9.8 с ядром 5.14.0-687.5.3.el9_8 и SELinux Enforcing
`dpkg-query` отсутствовал. Четыре установленных helper совпали с Git,
три ELF — с пакетами; после обычной перезагрузки доступные файлы
повторно совпали, boot ID сменился. Клиент остался inactive/dead/disabled,
загруженных Aegis-юнитов нет. Штатное удаление rc0 вернуло
removed/disconnected. DNF-журнал подтвердил
`dnf -y --setopt=clean_requirements_on_remove=False remove aegis-client`.
Оба `rpm -q` вернули rc1 с точным сообщением об отсутствии пакета;
все проверенные пути и юниты отсутствуют, GDM/NetworkManager active,
SELinux остался Enforcing. Первый опрос удаления был PENDING; сам процесс
не повторялся. Квитанция `receipts/r16/almalinux98-basic-cycle.json` связана
с сырым логом и проверенными удалёнными результатами.

Все четыре принятые гостевые квитанции сверены с экспортом 422 файлов,
включая скриншоты и сохранённую неудачную Ubuntu24 attempt01. SHA архива
`remote-results-01.tar.gz` —
`650d0a62ef5f45f625b8ea484910bbc9d3c3d4fd712e1896c73104e4a12bb50b`.
После повторной проверки всех 422 SHA удалены только собственные toolkit
и удалённые результаты. Все собственные гостевые scopes inactive; ISO,
диски и временные ключи удалены. KVM ACL отозван, отсутствие записи
подтверждено. Общие caches и ВМ раннера CI не менялись. Отложенной удалённой
очистки нет; свободно 76 663 758 848 байт. Квитанция
`receipts/r16/guest-cleanup-01.receipt.json` фиксирует результат.

Успешный обязательный CI итоговой головы не подтверждён; при передаче
сохраняется отдельная read-only квитанция точной головы. Целевые контракты,
Desktop test/clippy/fmt относятся к sourcecc805ded; полный workspace
на macOS завершился отказом из-за pinned libvpx и Linux-only кода,
а не полным PASS. Join/full-wide/DNS — NOT RUN. Подпись, workflow,
публикация и push не выполнялись. Аудит, гранты, все платформы,
все одиннадцать исследований, независимая и длительная приёмка остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 14:25Z:**
Новые гости **3/4**: Ubuntu 24.04.5, Ubuntu 26.04.1 и Debian 13 x86_64
прошли полный базовый цикл новой пары `0.3.50-16411`. Источник восьми
Desktop и четырёх свежих client остаётся
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; неподписанный лабораторный
манифест имеет SHA
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

На Debian 13 с ISO13.8 и ядром 6.12.117 исполнены штатная установка,
сравнение семи файлов, Welcome, отрицательные команды из активной GNOME
с polkit, обычная перезагрузка со сменой boot ID, штатное удаление и
независимая чистота. Клиент остался inactive/dead/disabled, загруженных
Aegis-юнитов нет. Приглашение не выбиралось. Первый опрос удаления вернул
PENDING; процесс не повторялся, итоговый опрос подтвердил rc0. Отдельная
чистота дала rc0: оба пакета и все проверенные пути отсутствуют, GDM и
NetworkManager активны. QEMU завершён rc0, собственные ISO, диск и ключи
удалены, KVM ACL отозван, отсутствие записи подтверждено. Отложенной
очистки гостя нет; свободно 76 744 552 448 байт. Квитанция
`receipts/r16/debian13-basic-cycle.json` связана SHA с сырым логом.

Публичные удалённые результаты трёх гостей сохранены до общего проверенного
экспорта. AlmaLinux 9.8 получила слот; её установленная RPM-приёмка пока
не принята. Join/full-wide/DNS — NOT RUN. Полный CI не PASS. Подпись,
workflow, публикация и push не выполнялись. Аудит, гранты, все платформы,
все одиннадцать исследований, независимая и длительная приёмка остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 13:56Z:**
Новые гости **2/4**: Ubuntu 24.04.5 и Ubuntu 26.04.1 x86_64 прошли полный
базовый цикл новой пары `0.3.50-16411`. Источник восьми Desktop и четырёх
свежих client остаётся `cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`,
неподписанный лабораторный манифест имеет SHA
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

На Ubuntu 26.04.1 с ядром 7.0.0-48 исполнены штатная установка, сравнение
семи установленных файлов, первый Welcome, отрицательные команды из
GNOME-сессии с polkit, обычная перезагрузка со сменой boot ID, штатное
удаление и независимая чистота. Клиент остался inactive/dead/disabled,
загруженных Aegis-юнитов нет. Приглашение не выбиралось. Все исполненные
шаги этой попытки дали ожидаемый результат. После удаления оба пакета,
клиент, helpers, конфигурация и автозапуск отсутствуют; GDM и NetworkManager
активны. QEMU завершён rc0, собственные ISO, диск и ключи удалены, KVM ACL
отозван и отсутствие записи подтверждено. Отложенной очистки гостя нет;
свободно 76 782 641 152 байт. Квитанция
`receipts/r16/ubuntu2604-basic-cycle.json` связана SHA с сырым логом.

Публичные удалённые результаты обоих принятых гостей сохранены до общего
проверенного экспорта. Debian 13 ожидает общую очередь; AlmaLinux 9.8 для
новых байтов ещё не исполнена. Исправление RPM остаётся проверенным
контрактом, установленная Alma-приёмка пока не принята. Join/full-wide/DNS —
NOT RUN. Полный CI не PASS. Подпись, workflow, публикация и push не
выполнялись. Аудит, гранты, все платформы, все одиннадцать исследований,
независимая и длительная приёмка остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 12:34Z:**
Новые гости **1/4**: Ubuntu 24.04.5 x86_64 прошла полный базовый цикл
пары `0.3.50-16411`. Источник всех новых пакетов остаётся
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; последующие коммиты документации
не меняют идентичность байтов. Все восемь Desktop и четыре свежих client
связаны с неподписанным лабораторным манифестом
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

На Ubuntu 24.04 исполнены штатная установка, сравнение четырёх helpers и
трёх ELF, первый Welcome, отрицательные status/resume/connect из активной
GNOME-сессии с polkit, обычная перезагрузка со сменой boot ID, штатное
удаление и независимая чистота. Клиент оставался inactive/dead/disabled,
загруженных Aegis-юнитов не было. Приглашение не выбиралось. Установленные
helpers совпали с Git, исполняемые файлы — с принятыми пакетами. Два
защищённых файла измерены штатной корневой установкой; остальные пять
повторно проверены обычным пользователем. Неудачные QA-шаги чтения закрытых
файлов, одновременного CLI и GUI и авторизации из SSH сохранены и не
засчитаны как продуктовая приёмка. Прежняя attempt01 также сохранена;
реальная проверка исправленного Ctrl+A прошла в attempt02.

Удаление вернуло rc0 и removed/disconnected, отдельная чистота вернула rc0.
Оба пакета, клиент, helpers, конфигурация и автозапуск отсутствуют; GDM и
NetworkManager активны. QEMU завершён rc0, собственные ISO, диск и ключи
удалены. KVM ACL отозван rc0, отсутствие записи подтверждено; отложенной
очистки нет. После очистки свободно 83 212 005 376 байт. Квитанция
`receipts/r16/ubuntu2404-basic-cycle.json` и raw SHA сохранены в приватном
комплекте r16; публичные удалённые скриншоты и пошаговые JSON ждут общего
экспорта. Ubuntu 26.04 ожидает общую очередь. Debian 13 и AlmaLinux 9.8
для новых байтов ещё не исполнены. Toolkit и результаты принадлежат r16
и остаются только до окончания их потребителей.

Join/full-wide/DNS — NOT RUN. Подпись, workflow, публикация и push не
выполнялись. Полный CI не PASS. Аудит, гранты, все платформы, все одиннадцать
исследований, независимая и длительная приёмка остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 11:45Z:** Ubuntu
24.04 attempt01 загрузил проверенный ISO и штатный GUI installer, но
завершился до установки ОС из-за ошибки QA-транспорта: сочетание клавиш
передано массивом вместо строки ctrl-a. Это не отказ клиентского удаления;
продуктовые команды не исполнялись. Неудачная квитанция и прежний helper
сохранены по SHA. QEMU завершён0, собственные ISO, disk и private key удалены,
ACL снят0 и отсутствие записи подтверждено, deferred=null. Формат входа helper
исправлен до отправки команды; отдельный retry02 подготовлен с новыми job,
путями и портом. Его реальное QMP-подтверждение ещё не исполнено. Все 8
Desktop, 4 client16411 и manifest74e4e5fa…c96098 сохраняют sourcecc805ded;
новые guests0/4. Подпись, workflow, публикация и push не выполнялись.
Join/full-wide/DNS — NOT RUN; все остальные требования остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 08:42Z:**
ARM64-попытка1 завершена137 до упаковки. Причина установлена по собственному
маркеру монитора: свободное место опустилось до31 891 345 408байт ниже
его30ГиБ; монитор удалил только свой контейнер. Гипотеза OOM снята.
Диагностика подтвердила inactive scope, отсутствие контейнера и чистый
источник `cc805ded`. Повтор2 поставлен с одним worker и прежними6ГиБ, входным
порогом30ГиБ и порогом остановки сборки22ГиБ. Compiler, profile, features и
гостевой порог30ГиБ не менялись. Неудачный лог сохранён. Принятые пакеты
остаются4/8, новые guests0/4, ACL0. Полный manifest, ARM64 и четыре новых
установленных цикла ещё не приняты. Join/full-wide/DNS — NOT RUN; остальные
требования остаются OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 08:04Z:**
Приняты **4/8** новых Desktop-пакетов x86_64 ревизии16411 и два новых
клиентских пакета. Весь новый клиент и административный архив собраны из
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; опубликованный клиент r13 не
переиспользован. Клиентский ELF SHA
`21a79ed568d269ae173baaf46f13095389929a96aefdb44173cd3913b432578d`,
GLIBC≤2.34, GLIBC_PRIVATE отсутствует. Все четыре Desktop и оба client
SBOM прошли. В клиентских DEB/RPM и административном архиве четыре helper,
включая uninstall, manual-purge, AUTO coordinator и editions JSON,
побайтно равны Git. Установленная копия на новых гостях ещё не измерялась.
Артефакты и полный экспорт проверены по SHA; это пакетная приёмка x86_64,
а не установленная или протокольная приёмка.

Вторая попытка дополнительно выявила автоматический reset CMake cache при
смене compiler path, который сбросил DISABLE_GO и остановил конфигурацию.
Третья попытка сохранила тот же проверенный compiler path и штатные флаги;
до неё actual AWS-LC CMake ABI дал TRUE/8. Cache вручную не очищался,
ASM/GLIBC-проверки не ослаблялись. Штатный build-release-delivery rc0 и
четыре companion SBOM rc0; свежие client SBOM дополнительно rc0.
Неудачные попытки1/2 сохранены, приняты только результаты попытки3.

После consumers собственные EL9 root, временный export и все x86_64
remote copies удалены; шесть SHA перед удалением повторно совпали.
Собственные scopes inactive; общий target и CI runner сохранены,
deferred=null. Свободно60 232 114 176→63 792 828 416байт. Rootless QEMU toolkit
готов в отдельном собственном каталоге для четырёх будущих гостей;
его download-cache и копия задания удалены, после этого63 423 668 224байт.
ВМ и ACL ещё не создавались. Единственная ARM64 сборка поставлена в общую
очередь; вывода исполнения пока нет. Нового полного manifest ещё нет,
**новые guests0/4**, прежние3/4 относятся только к старым SHA.

Кодовый RED/GREEN, notices, целевые Desktop test/clippy/fmt пройдены в
ранее указанном объёме. Полный workspace/CI остаётся не PASS. Join/full-wide/
DNS — NOT RUN; приглашения не открывались. Аудит, гранты, все платформы,
одиннадцать исследований, независимая и длительная приёмка остаются OPEN.
Подпись, workflow, публикация и push не выполнялись. Квитанции сохраняются
в приватном комплекте сборщикаr16 от07.12.2026. Остатки toolkit принадлежат
сборщикуr16 и сохраняются только до окончания четырёх гостевых consumers.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, срез 07.12.2026 07:15Z:**
Кодовая голова `cc805ded44f2fba2da7ab8c01fa7c0c35878bf16` закрепляет
ревизию16411 во всех статических именах клиента, Desktop, loader и policy.
Workflow не запускался; изменены только две константы имён в его исходнике.
RPM теперь не обращается к dpkg даже при совместной установке инструментов,
не переходит к ручной очистке при ошибке своей базы и требует доказанного
отсутствия пакета до очистки и в отдельном verify. Активная собственность
сохраняет отказ. Исправление ограничено уже поставляемым shell.

Контракт усилен до исполнения настоящего `passive_package_uninstall()`:
на RED `b6c0ab95` исходный shell привёл к настоящему FileNotFoundError
в `_uninstall_dpkg_status`, строка11085, на отсутствующем dpkg-query fixture.
Первая усиленная попытка ещё использовала старый mock launcher и не прошла
усиленную проверку причины; её квитанция сохранена. GREEN `cc805ded` исполнил
12 новых и76 прежних Python-тестов удаления, shell-контракт, loader,
policy/hybrid-signing, RPM SBOM, обе трещотки и coverage с rc0 на Linux arm64.
На разрешённой macOS-площадке тот же точный Git прошёл notices --check,
Desktop tests all-targets/all-features, целевой Clippy с -D warnings и fmt.
Linux-only cfg этим не проверен. Полный workspace Clippy/tests rc101:
нет закреплённого libvpx1.17.0; Clippy также нашёл dead_code в Linux-only
ветвях диагностического инструмента на macOS. База там не прогонялась;
полный CI и эти проверки не объявлены PASS.

Первая x86_64 сборка снимка `7b096822` завершилась rc101 до упаковки.
В частном EL9 PRoot компилятор не видел ABI.c/ABI.cpp host CMake; размер
указателя оставался пустым и AWS-LC выбирал x86 ASM для64-битного кода.
Полный failed-log и CMake facts сохранены. Контроллер второй попытки
показывает host CMake modules компилятору в частном PRoot; независимые
C/CXX ABI-проверки дали compiled=TRUE и pointer_bytes=8. Размер указателя
не задаётся принудительно, ASM и GLIBC-проверки не ослаблены. Вторая
штатная сборка на `cc805ded` ещё исполняется. Новые принятые пакеты0/8,
манифеста нет, **новые guests0/4**; прежние3/4 не переносятся на новые байты.

Собственные macOS source/copy удалены, общий target сохранён. Диагностические
копии Linux отложены за сборщикомr16 до освобождения общего heavy-lock;
EL9 root сохраняется для активного потребителя второй сборки. Гостей и ACL
ещё не создавали. Join/full-wide/DNS — NOT RUN; приглашения не открывались.
Все требования аудита, грантов, платформ, одиннадцати исследований,
независимой и длительной приёмки остаются OPEN. Push, подпись, workflow
и публикация не выполнялись. Квитанции: приватный комплект сборщикаr16
от07.12.2026. Срез не является окончательной установленной приёмкой.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, 07.12.2026:**
Расхождение helper r15 объяснено: r13 собирал Desktop из `a0aeb96e`,
но клиент и административный архив брал из опубликованного v0.3.50 на
`d9bdf51d2f8aae0d17b42187ffcf15f042c6c8fa`. Helper этого Git имеет ровно
SHA `bfc1a99d91d0b4acf1da1dc658ec4eb01af2cfccf36cbf20524c4d3d2e8ae266`,
как установленная копия и RPM. Коммит `275d3456455fd51c1b03b43d00b0135d03bcf751`
позже добавил две ссылки editions JSON. Переписывания упаковкой или
намеренных изменений по хостам не обнаружено. Источник `a0aeb96e` относится
к Desktop r13; он не задаёт источник вложенного опубликованного клиента.

В исходниках исправлен существующий shell-путь пассивного удаления EL9:
реальная RPM-система выбирается по системному маркеру и штатным rpm/dnf;
пакет удаляет DNF с сохранением посторонних зависимостей. Дальнейшая очистка
требует строгого отсутствия `aegis-client` по `rpm -q`; ошибка базы не есть
отсутствие. Та же проверка включена в отдельный verify. Активное или
прерванное RPM-состояние сохраняет отказ до транзакции. DEB-путь и его
команды сохранены. Нового поставляемого Python нет. Это ограниченное
исправление shipped shell, а не новый механизм удаления.

RED `0d6b1c52` исполнил fixture EL9 без dpkg-query: старый маршрут вошёл
в DEB-координатор и отказал. Первый RED остановился раньше из-за ошибочной
неизолированной nft-пробы fixture; обе квитанции сохранены. GREEN `825a5494`:
семь новых тестов, прежние shell/standard-input/passive/template/orchestration
контракты (76 Python-тестов), source-size/runtime-Python и coverage rc0
на Linux arm64. Эти проверки не заменяют установленный исход на EL9.

Кодовая голова `7b096822` закрепляет новую ревизию `0.3.50-16411`.
В очереди одна собственная x86_64 сборка штатным build-release-delivery,
с новым клиентом и административным архивом. Пакеты новой ревизии пока
не приняты, манифеста нет, **новые guests 0/4**. Старые базовые циклы3/4
привязаны только к прежним SHA. Новый порядок: Ubuntu24.04 → Ubuntu26.04 →
Debian13 → AlmaLinux9.8, с удалением и чистотой; каждый гость≤20ГБ,
старт при≥30ГиБ. Перед каждым гостем разрешены только grant ACL и проверка
R/W, в конце или при остановке — revoke и проверка отсутствия. ВМ CI,
общие кэши и конфигурация хоста сохраняются.

Join/full-wide/DNS — NOT RUN; приглашения не открываются. Аудит, гранты,
платформы, все одиннадцать исследований, независимая и длительная приёмка
остаются OPEN. Полный CI точной головы ещё не исполнен и не есть PASS.
Подпись, workflow, публикация и push не выполняются. Квитанции и неудачи
сохраняются в приватном комплекте сборщика r16 от07.12.2026.
Roadmap.
Журнал.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r15, 07.12.2026:**
Координатор установил причину потери ACL: KVM uevent при создании и
уничтожении ВМ вызывает uaccess, который заново выставляет seat-ACL.
Владелец разрешил перед каждым оставшимся гостем единственное добавление
ACL учётной записи сборки и проверку чтения/записи; после остановки запись
удаляется с отдельной проверкой отсутствия. Другие права, группы, udev,
logind и конфигурация хоста не меняются. Ресурсы ВМ раннера сохраняются.
Порядок продолжения: Ubuntu 26.04, Debian 13 GNOME, AlmaLinux 9.8 GNOME,
по одному. Пакеты r13 не пересобираются; для AlmaLinux используется EL9 x86_64.
Виртуальный диск каждого нового гостя не больше 20 ГБ; допуск требует
не менее 30 ГиБ свободного места и полного бюджета ISO/диска.
Базовые циклы **3/4**: Ubuntu 24.04 исполнена в r14, Ubuntu 26.04.1
amd64 Desktop и Debian 13.8 amd64 GNOME завершены в r15. Для Debian
07.12.2026 05:17:41Z подтверждены kernel `6.12.117+deb13-amd64`, ext4 на
собственном vda1, GDM/NetworkManager active. Штатная установка ОС без seed,
SHA точных DEB r13 внутри гостя, apt rc0, службы и отказы без приглашения,
обычный systemctl reboot rc0 со сменой boot ID, штатный uninstall rc0/removed
и отдельная чистота rc0 исполнены. Ubuntu26 имеет тот же объём исполненных
базовых шагов с обычным GNOME Restart. Для обоих гостей QEMU rc0,
свои ISO/диски/временные QA-ключи и копии заданий удалены; разрешённое
снятие ACL rc0, отсутствие записи проверено. После Debian свободно
59 390 177 280 байт. Первая Debian попытка отказала до ISO/ВМ из-за
завышенного общего резерва ISO, её квитанция сохранена. Повтор02 сохранил
резерв30ГиБ и все критерии. AlmaLinux 9.8 attempt01 остановилась до ISO/ВМ
на HTTP404 официальных метаданных; attempt02 из официального vault
установила ту же AlmaLinux 9.8 GNOME с SELinux Enforcing. SHA точных RPM r13,
DNF rc0, состояние служб, отказы без приглашения и обычный reboot rc0
исполнены. Штатный uninstall rc1: `passive_package / os_error`, строка11085;
отдельная чистота rc1. Desktop снят, клиент RPM и остатки сохранились.
Причина: установленный helper использует DEB handoff и вызывает отсутствующий
`/usr/bin/dpkg-query`. Его SHA совпал с payload RPM; обхода и пересборки нет.
Alma не засчитана: итог **guests 3/4, REQUEST** на исправление RPM-удаления
и новый отдельный цикл. Гость удалён, QEMU rc0, разрешённый ACL revoke rc0,
отсутствие записи проверено. Все 301 файла итогового экспорта сверены по SHA;
собственные toolkit/results и копии заданий удалены, deferred=null.
После уборки свободно63 398 440 960 байт. Это базовые циклы без приглашения;
полная положительная установленная приёмка остаётся открытой. Заявленный
источник сборки r13 `a0aeb96e08496571e473aaa76eb48e29c6bc8b81`, features `none`,
версия `0.3.50-16410`; тождество всего payload этому Git не подтверждено:
helper RPM отличается от Git удалением двух ссылок на classic editions JSON.
Сравнение сохранено, причина различия требует разбора. PASS ограничен
исполненными шагами конкретных SHA пакетов, а не новым релизом или всей головой.
Join, full-wide и DNS остаются NOT RUN; приглашения не открываются и не
запрашиваются. Требования аудита, грантов, платформ, всех одиннадцати
исследований, независимой и длительной приёмки сохранены. Строки не закрыты.
Квитанции сохраняются в приватном комплекте сборщика r15 от 07.12.2026.
Полный CI этой головы не исполнен; подпись, workflow, публикация и push запрещены.
Roadmap.
Журнал.


The DEB filenames distinguish distro-specific dependencies while retaining the
same package name/version. The shared Rust builder generates six DEBs (three
systems, two architectures) and two EL9 RPMs. The ordinary package builders
have an explicit `AEGIS_BUILD_DESKTOP=1` companion hook; existing split-role
completion markers continue to describe their original package pairs.

Collect the verified client packages and desktop companions in one private,
flat directory. Before handing it to the signing owner, run the build-only tool:

```sh
cargo run --locked -p aegis-desktop --bin aegis-desktop-package -- manifest \
  --packages /absolute/delivery --output /absolute/delivery/desktop-release.manifest.json \
  --tag v0.3.50 --sequence RELEASE_SEQUENCE --issued UNIX_TIME --expires UNIX_TIME
python3 -I -B scripts/render-get-frivane.py --check
```

The manifest builder refuses a missing package for any of the eight platform
pairs. Use a positive release sequence and validity of at most 30 days. The
output is **unsigned**. For a publishable manifest build it with the
placeholder freshness `--sequence 1 --issued 1 --expires 2` and pass its bytes
to the main-only `release-desktop-policy.yml` dispatch; that keyless hosted run
alone stamps sequence, issue time and the 30-day expiry (hybrid signing,
27 November 2026). A locally chosen freshness is a lab witness only. The signing owner must independently review all exact
packages/SBOMs, then supply `desktop-release.manifest.json.sig`. This task does
not read private keys, sign, upload or publish. The established public-client
publication allowlist does not yet accept administrative Desktop companions;
review of that delivery boundary remains required before publication.

Для Desktop RPM используйте `scripts/security/generate-rpm-artifact-sbom.py`.
Генератор сверяет полный состав с закреплённым рецептом, документацию и ресурсы
с исходным коммитом, режимы двух ELF и отсутствие скриптов установки. Он допускает
только ссылки `.build-id` на эти два ELF; хеширует текст ссылки, не переходя по ней.
Вложенный клиентский RPM и административный архив учитываются как отдельные
непрозрачные файлы. Их SHA следует отдельно сверить с подписанным опубликованным
выпуском; этот инвентарь не заменяет SBOM вложенных ELF или проверку актуальности
notice scopes. Проверка готового arm64 RPM выполнена без изменения его байтов.

В r14 KVM-допуск предоставлен координатором, управление ACL остаётся
у координатора. SHA всех восьми пар r13 повторно проверены без пересборки.
Ошибки toolkit Nice, закрытый stdin и временный отказ KVM сохранены в журнале;
read-only проверка подтвердила восстановление R/W, ACL этой работой не менялся.
07.12.2026 03:05:46Z Ubuntu 24.04 amd64 завершила базовый установленный
цикл с неизменёнными пакетами r13. ОС установлена обычным GUI без seed,
корень /dev/vda2 ext4, GNOME/GDM и NetworkManager active. SHA манифеста
и двух DEB сверены внутри гостя до apt; клиент и Desktop 0.3.50-16410
установлены, apt rc0. Status: welcome/disconnected, invitation_consumed=false;
resume и connect честно отказали без настройки, join с EOF потребовал путь.
Службы Aegis не запущены, клиент inactive/dead/disabled. После обычного
reboot boot ID изменился, пакеты сохранились. Первая попытка uninstall
отказала Frivane is already open из-за autostart после resume. После штатного
закрытия GUI повтор завершился rc0, step=removed; штатный helper прошёл
свои purge и verify. Отдельная проверка rc0 не нашла оба пакета, Aegis units,
системные каталоги, recovery helper и пользовательский autostart.
Это **1/4 исполненных базовых циклов без приглашения**, а не полная
положительная установленная приёмка. Ubuntu 26.04, Debian 13 GNOME и
AlmaLinux 9.8 Workstation ещё NOT RUN. Join/redeem, две setup reboot-barrier,
full-wide, TCP/UDP и DNS/no-leak остаются NOT RUN: не предоставлены
приглашение и независимый global IPv4/IPv6 + DNS53 ready/liveness с
source/host custody. Независимая, длительная, платформенная и all-eleven
приёмка сохраняются открытыми. Подпись, policy workflow, публикация и push
не выполнялись. Исходник пакетов a0aeb96e08496571e473aaa76eb48e29c6bc8b81,
features none; новая голова документации не меняет идентичность выпуска.
QEMU завершён rc0; свой ISO/диск/private QA key и копия задания удалены,
последний df после этого гостя 62 281 367 552 байт. Все 88 файлов результатов
экспортированы, SHA архива f9f402c7acccc2dc7b4af5bac91ec62dc673b8dddf4e240ee8039231aa03d4db
и каждого файла сверены. Ubuntu 26.04 attempt01 подтвердила канал, затем
до ISO/ВМ отказала: os.access(/dev/kvm, R_OK|W_OK)=false. Read-only state
07.12 03:12:48Z: UID1000, ACL учётной записи сборки отсутствует, ACL графического seat-сеанса есть.
Причина изменения ACL не установлена; управление остаётся у координатора.
Новые ISO/ВМ не создавались. REQUEST — восстановить уже предоставленный
R/W и сохранить его на три оставшихся последовательных гостя.
Финальная уборка 03:16:15Z повторно сверила все 88 экспортированных SHA
и inactive собственных scope, затем удалила собственные toolkit/results.
После удаления копии задания свободно 60 068 769 792 байт, отложенной
удалённой уборки нет. Общие caches, ACL и ресурсы раннера не менялись.
Подготовленные Debian/Alma контроллеры не исполнялись. CI этой локальной
головы не запускался; read-only exact-head снимок фиксируется отдельно.

В r13 все восемь Desktop-пакетов пересобраны из точного исходного коммита
`a0aeb96e08496571e473aaa76eb48e29c6bc8b81`, features `none`, с опубликованными
клиентами v0.3.50. Шесть DEB SBOM и два RPM inventory завершились rc0;
все notices совпали с источником, оба lock digest актуальны, встроенные
клиенты совпадают с опубликованными SHA. Два runtime ELF каждой архитектуры
одинаковы между тремя DEB и RPM. x86_64 собран обычным пользователем с
закреплённым EL9 GCC/ld/rpmbuild через PRoot, GLIBC<=2.34 и без GLIBC_PRIVATE.
ARM64 собран в прежнем закреплённом образе на Linux ARM64 ВМ, с отключённой
инкрементальной сборкой и порогом свободного диска 12 ГиБ.

Notices получены штатным генератором после явного обновления Cargo scopes
через `scripts/refresh-third-party-notice-scopes.py`. Все прежние аудированные
связи пакетов с профилями и независимый Android scope сохранены, upstream-блок текстов
не изменился побайтно. Public-client THIRD-PARTY-NOTICES.txt не менялся.
RED исходной `9c592542`, GREEN исходника сборки и 38 тестов notices исполнены
на mac-builder; там же прошли целевые Rust-тесты Desktop, Clippy и fmt. Все 12
целевых Linux-контрактов прошли на Linux ARM64. Это не полный CI и не
проверка Linux-only cfg на macOS.

Новый манифест создан штатным packager из того же исходного коммита.
SHA256: `0a42cd7c7f6574e50df48a7d8a74483e171e7c6282308ac4c47afe5091c0ce8e`.
Он неподписан и содержит только заглушки 1/1/2; размещённая политика не
запускалась. SHA всех файлов, восемь SBOM bindings и полный состав связаны
в приватном комплекте сборщика r13 от 06.12.2026. Runtime identity задаёт
исходный коммит сборки и SHA точных пакетов; последующие изменения
документации не заменяют эту привязку. Положительная установленная приёмка
остаётся 0/4: строки KVM-GRANTED desktop нет, гости и изменение ACL не
исполнялись. Политика, подпись B, полный CI, независимая и установленная
приёмка остаются отдельными незакрытыми требованиями.

Исторически на 06.12.2026 подготовлены восемь кандидатов из `448f7157` и неподписанный
манифест штатного упаковщика с заглушками свежести 1/1/2. Клиенты остаются
опубликованными файлами v0.3.50; их подписи и SHA проверены. В x86_64 сборке
Cargo/Rust работают на Linux-хосте, GCC/ld и rpmbuild — из закреплённого EL9
образа через PRoot с реальным UID1000. Оба ELF прошли GLIBC<=2.34, отсутствие
GLIBC_PRIVATE и проверку штампов. Проверки RPM BuildRequires сохранены.
CDX/SPDX и binding готовы для всех восьми пакетов; шесть DEB фиксируют отказ
устаревших notice headers, два RPM проходят проверку инвентаря. Положительная
установленная приёмка остаётся 0/4. Это кандидаты для ревью, а не готовый выпуск:
notice scopes требуют обновления, затем нужны размещённая политика и подпись B.

Release attachments consumed by the one-line loader are `get-frivane.sh`, that
manifest/signature pair and the named client/desktop packages. The public key
embedded by the renderer must match `scripts/release-ed25519-public.pem` and
the already reviewed SPKI SHA-256
`79f6f90f1b5a712c155b725842db75f114a417940974727765750489a4196eb4`.
The OpenSSL verification block is generated from `bootstrap-install.sh`, with
no operator key override. Generated drift is a CI error.

```sh
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

On a disconnected lab guest use the exact same loader with
`--source file:///absolute/local-release-mirror`; it still requires the real
production signature and package hashes. Do not insert a lab trust key or
unsigned mode into the loader. Missing curl/OpenSSL/jq/coreutils are installed
through apt/dnf repositories; use a prepared guest if those are also offline.
The loader opens `aegis-desktop --join` as the original desktop user, or prints
`aegis-desktop --no-gui join` for a terminal. The latter prompts for a file path;
invitation bytes stay out of arguments and loader logs.

A signature verifies release metadata; it does not demonstrate an installed
Desktop cycle. In particular the existing RPM read-only assessment refusal
remains a blocker before invitation redemption. Preserve it for policy review.
