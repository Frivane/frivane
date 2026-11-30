# Debian 13 unit data

No Debian ELF, shared library, executable or compressed module body is stored
in this tree. The unit helper builds small deliberately synthetic ELF64 records
and a test-only catalogue; production builds retain the published hashes, sizes
and modes from `src/debian13/data/publisher/files.jsonl` and `modules.jsonl`.
Their positional records preserve every original field, including dependencies,
aliases, exports and vermagic. Package/version provenance remains compiled.

The remaining initramfs-tools and hook text is needed for exact control-flow
factory tests; its corresponding copyright files are retained. Real distributor
bodies are verified only on the stand through the pinned snapshot fetch and the
native collector/archive verifier. They must never be copied back into Git.
