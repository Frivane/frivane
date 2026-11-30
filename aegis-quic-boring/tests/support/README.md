# aegis-quic-boring/tests/support

Shared first-flight input for the QUIC ClientHello suites.

## Contract

mod.rs builds the client transport-parameter block an enrolled Quinn endpoint hands to the Chrome QUIC session: the stable profile's flow-control limits and source CID length, Quinn's default UDP payload size, and the Quinn-only parameters the Chrome rewrite must remove. It includes `initial_source_connection_id`, which RFC 9000 requires and Chrome 157 sends empty; a block without it is refused before any ClientHello. Expected wire values belong in the suites as captured Chrome bytes, never in this helper.

## Key files

- [mod.rs](mod.rs)

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-quic-boring --features boring --tests
```

Shared support directories are included by their parent suites, not standalone Cargo test targets.

[Repository overview](../../../README.md) · [Parent directory](../README.md)
