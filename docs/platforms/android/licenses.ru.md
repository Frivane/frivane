# Android: лицензии и уведомления (только мобильная ветка)

[English](licenses.md) · [Русский](licenses.ru.md)

В main/round12 эти изменения не переносятся. Debug и release собраны на mac-builder
из `6ae94656` и проверены read-only (см. журнал CHG-2026-11-16-ANDROID-LICENSES,
дополнение r2); на устройстве экран не открывался.

## Входы

- `android/compose-dependencies.json`:61 точных координат/version/file/size/SHA256
  из предоставленного MANIFEST и фактических локальных AAR/JAR. Никаких
  «ближайших» версий из cache, POM resolution, fallback или скачивания.
- `android/rust-notice-graph.json`:309 сторонних normal/build пакетов JNI
  `aarch64-linux-android`, feature `chrome`. Источник — проверенные SHA receipts
  `~/.aegis-lab/evidence/license-audit-20261116/android-graph/`; Cargo здесь
  не запускался. Graph bound к Cargo.lock и Cargo.toml inputs; изменение
  dependencies требует нового metadata/tree receipt и review графа.
  Повтор генерации принимает исходные файлы параметрами `--android-metadata`
  и `--android-tree`, проверяет их точные SHA и строит список из metadata JSON
  и normal/build tree. Оба файла обязательны вместе; Cargo не вызывается.
- Общий `scripts/generate-third-party-notices.py` и supplements перенесены
  из RC/license-fix `57f3635c` минимально для Android. Его Android-режим
  использует записанный graph; остальные Linux/macOS режимы не запускаются.
  Уведомления сохранены в main assets/legal/RUST-THIRD-PARTY-NOTICES.txt.
- `android/gradle-runtime-dependencies.json`: всё, что Gradle сам разрешает в
  runtime classpath варианта (сейчас kotlin-stdlib 2.3.20, принудительно, и его
  транзитивный org.jetbrains:annotations 13.0), с file/size/SHA256 в той же схеме.
  Оба jar есть в Gradle-кеше mac-builder и побайтно равны Maven Central. Local compile
  fallback 2.3.21 не подменяет runtime: это другая координата и другой файл.
  Новая транзитивная зависимость в classpath останавливает сборку, пока её не
  закрепят здесь: в TPN попадает всё, что входит в любой вариант APK.

## Упаковка

Gradle `stageApkNoticesDebug`/`stageApkNoticesRelease` — prerequisites
mergeDebugAssets/mergeReleaseAssets. Они передают Python каждый артефакт,
который Gradle разрешил для варианта (`--runtime coordinate=path`, без фильтра);
`android_runtime_roster.py` отказывает при незакреплённом или недостающем.
Каталог отдаётся AGP как File (`output.get().asFile`): AGP 9 запрещает Provider
в SourceSet API. APK assets получают:

- `THIRD-PARTY-NOTICES.txt`: Rust JNI, 61 Android artifacts + 2 Gradle runtime,
  Material Icons/ic_settings и полные проектные MIT/Apache/NOTICE тексты;
- `legal/LICENSE-APACHE.txt`, `legal/LICENSE-MIT.txt`, `legal/NOTICE.txt`;
- `legal/upstream/<sha256>.txt`: байты LICENSE/NOTICE из конкретных AAR/JAR,
  в том числе classes.jar и libs/*.jar внутри AAR. Никакие upstream NOTICE
  не сочиняются. Отсутствие встроенного NOTICE честно указано, Apache text
  всё равно включён; архивы с дублями/unsafe paths/слишком большими текстами
  отвергаются без извлечения путей на диск.

`stage-compose-libs.py` проверяется также в build-rust-jni.sh до копирования
зависимостей и сразу после. Generated output нельзя смешивать со старыми
legal assets: при смене состава выбрать свежий output или штатный Gradle clean.

В настройках «О приложении» → «Лицензии и уведомления». Чтение локального файла
в IO dispatcher, lazy scroll, выделение/копирование, системный и явный Back,
динамический размер текста и существующая светлая/тёмная палитра. WebView и
сеть не используются. Ошибка чтения видима, не заменяется заявлением об успехе.
Экран и загрузчик вынесены в `LicensesScreen.kt` и `NoticeLoader.kt`; в большом
Screens.kt осталась только точка подключения. Python receipt loader — отдельный
`scripts/android_notice_graph.py`. Перенос был отдельным behavior-preserving
коммитом по coding-rules.md, без изменения текста уведомлений или UI-логики.

## Команды координатора

Проверки Python:

```sh
umask 022
python3 -I -B android/scripts/test-android-licenses.py
python3 -I -B android/scripts/test-android-runtime-notices.py
python3 -I -B android/scripts/test-android-gradle-sourcesets.py
python3 -I -B android/scripts/test-android-notice-graph.py
python3 -I -B scripts/test-third-party-notice-source-custody.py
python3 -I -B android/scripts/stage-compose-libs.py --verify "$HOME/aegis-agents/android-r1-compose-libs"
graph="$HOME/.aegis-lab/evidence/license-audit-20261116/android-graph"
python3 -I -B scripts/generate-third-party-notices.py --android \
  --android-metadata "$graph/metadata-aarch64-linux-android-chrome.json" \
  --android-tree "$graph/tree-aarch64-linux-android-chrome-normal-build.txt" \
  --check --output android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt
```

Если staging отсутствует — отдельный вызов stage-compose-libs.py с новым
`--out` и существующим `--cache`; при отсутствии exact входов STOP, не download.

**Пересобрать shell.jar обязательно:** Gradle сам Kotlin/Rust не компилирует.
Полная прежняя сборочная команда на mac-builder (только координатор):

```sh
bash android/scripts/build-rust-jni.sh
```

Она включает компиляцию Kotlin wildcard, проверку61 pins и обе offline Gradle
сборки с новым assets task. Для уже заново собранного JNI/shell.jar на хосте:

```sh
cd android
./gradlew :app:assembleDebug --offline --no-daemon --max-workers=4
./gradlew :app:assembleRelease --offline --no-daemon --max-workers=4
```

Нужны offline runtime jar из gradle-runtime-dependencies.json в Gradle-кеше,
signer/own-server inputs и NDK/SDK как в текущем build script. После сборки
распаковать APK read-only, проверить assets/THIRD-PARTY-NOTICES.txt, LICENSE-APACHE
и upstream notices, затем открыть экран на устройстве (Back, поворот, крупный
шрифт, обе темы). Read-only проверка выполнена для r2; устройство — нет.
Gradle release подписан только v2 текущим ключом; для обновления поверх r1–r5
по-прежнему нужен `sign-release-rotation.sh`.

## Открытые условия раздачи

**TODO AEGISOWN1:** дождаться решения линии
`degree/round12-lane-license-fix-20261116` для уведомлений Linux server package
и установки на VPS. JNI notices не выдаются за полный server scope. Формат
подписанного пакета и установщик здесь не менялись. Release с собственным
сервером не объявляется лицензионно принятым до закрытия этого TODO.

Ранее разданный APK r1 от этих source changes не обновился: координатору
нужно передать друзьям корректирующую сборку/файл уведомлений после проверки.
