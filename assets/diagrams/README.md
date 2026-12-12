# README diagrams

`how-it-works.en.svg`, `how-it-works.ru.svg` and `how-it-works.es.svg` show how traffic
passes the DPI barrier, in the same layout as the diagram on the project site.
They animate with SVG and CSS only, so they work as images on GitHub. The
cycled routes are limited to the carriers in the current release.

Regenerate them after a label or layout change:

```sh
python3 tools/make-readme-diagram.py assets/diagrams
```

The script uses only the Python standard library and is not part of any package.
Parent: [assets](../README.md).
