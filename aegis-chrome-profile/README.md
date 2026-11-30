# aegis-chrome-profile

TLS, QUIC and HTTP/2 code consume the same versioned profile data. This crate owns the catalog, profile identity and validation against a recorded HTTP/2 connection preface. Keeping these inputs together lets consumers identify exactly which profile a build uses.

The [catalog loader](src/lib.rs) embeds the [profile](chrome-stable.toml). The [build script](build.rs) checks it against a fixture, and the [identity test](tests/content_id_with_fixture.rs) exercises the relationship between the data and its identifier. A passing fixture check establishes consistency inside the checkout. A comparison with an observed browser connection requires its own measurement.

Run `cargo test --locked -p aegis-chrome-profile` from the workspace root. [Transport reference](../docs/transports/README.md)
