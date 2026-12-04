# Workflows

`CI` runs formatting, strict linting, builds and source-only tests on GitHub-hosted runners. `Public source boundary`, `Supply chain metadata` and `Knowledge Corpus` check the exported source.

Правки только Markdown и документов в `docs/` запускают лёгкий `Documentation`: относительные ссылки и якоря в изменённых Markdown, быстрые Python-контракты пользовательских руководств, установки, лицензирования и сайта. Проверка не обращается к внешним ссылкам и не собирает Rust. `Public source boundary` продолжает запускаться отдельно при каждом push в main и PR.

`CI` и `Supply chain metadata` используют упорядоченный `paths`, чтобы вернуть в полный прогон входные данные из `docs/`: JSON, TXT и TOML. Сейчас это `grants/study-receipt.schema.json`, `grants/study-receipt-example.json`, `operations/release-evidence-manifest.schema.json`, `platforms/macos/v35-ab-plan.json` и `platforms/macos/v36-ab-plan.json`. Файлы сайта вне `docs/`, каталоги `docs/**/assets/`, тексты `LICENSE*`, `COPYING*`, `NOTICE*` и атрибуция `AEGIS-PATCH.md` также сохраняют полный прогон. Изменения документов вместе с кодом запускают оба workflow.

Каждый понедельник в 04:23 UTC полный `CI` запускается на main без фильтра путей, включая Rust-контракты документов. Ручной запуск также сохранён. `Knowledge Corpus` проверяет JSON/YAML корпуса и Rust-код, а Markdown не читает. В его фильтрах исключены только Markdown-файлы внутри `aegis-knowledge/`.

Installed-system/root, signed-package, native-generation seal and release acceptance remain in private CI; optional native portability and packaging workflows here run only by manual dispatch.

Source tests do not claim installed acceptance or a signed release. Full native Liu evidence remains an explicit manual workflow and still requires every platform.
