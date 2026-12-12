# Workflows

`CI` runs formatting, strict linting, builds and source-only tests on GitHub-hosted runners. `Public source boundary`, `Supply chain metadata` and `Knowledge Corpus` check the exported source.

Changes to Markdown only and to documents in `docs/` start the light `Documentation` workflow: relative links and anchors in the changed Markdown, plus fast Python contracts for the user guides, installation, licensing and the website. It does not visit external links and does not build Rust. `Public source boundary` still runs on its own for every push to main and every PR.

`CI` and `Supply chain metadata` use an ordered `paths` list to bring inputs from `docs/` back into the full run: JSON, TXT and TOML. Today these are `grants/study-receipt.schema.json`, `grants/study-receipt-example.json`, `operations/release-evidence-manifest.schema.json`, `platforms/macos/v35-ab-plan.json` and `platforms/macos/v36-ab-plan.json`. Website files outside `docs/`, `docs/**/assets/` folders, `LICENSE*`, `COPYING*` and `NOTICE*` texts, and `AEGIS-PATCH.md` attribution also keep the full run. Document changes made together with code start both workflows.

Every Monday at 04:23 UTC the full `CI` runs on main without a path filter, including the Rust document contracts. Manual runs are still available. `Knowledge Corpus` checks the corpus JSON/YAML and Rust code and does not read Markdown. Its filters exclude only Markdown files inside `aegis-knowledge/`.

Installed-system/root, signed-package, native-generation seal and release acceptance remain in private CI; optional native portability and packaging workflows here run only by manual dispatch.

Source tests do not claim installed acceptance or a signed release. Full native Liu evidence remains an explicit manual workflow and still requires every platform.
