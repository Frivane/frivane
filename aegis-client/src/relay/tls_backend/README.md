# aegis-client/src/relay/tls_backend

Optional AWS-LC outer TLS implementation beneath the backend selection seam.

## Contract

The parent tls_backend.rs reports the compiled/effective backend separately from the configured preference. Without chrome-like-tls, the Chrome-like implementation is absent and selection can use rustls. Trust verification must remain enforced by the actual backend; backend naming is not browser equivalence evidence. This module serves the legacy carriers. The enrolled carriers (device inner TLS) build their outer TLS through `aegis_client::prepared_outer_tls::enrolled_outer_connector`, whose Chrome-class stack is `aegis_client::chrome_outer_tls`; see [docs/chrome-mimicry-profile.md](../../../../docs/chrome-mimicry-profile.md). AWS-LC offers real ECH from a pinned list it can use and ECH GREASE otherwise; a list it cannot offer is refused before I/O. AWS-LC ECH server helpers belong to controlled tests.

## Key files

- [aws_lc.rs](aws_lc.rs)

The enclosing module is [tls_backend.rs](../tls_backend.rs); this directory contains its split implementation or test modules.

## Directories

| Directory | Responsibility |
| --- | --- |
| [aws_lc/](aws_lc/README.md) | Windows-specific AWS-LC TLS transport using Tokio-owned Winsock and memory BIOs. |

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p aegis-client --features chrome-like-tls --bin aegis-client relay::tls_backend
```

The filter names the enclosing module; feature and OS gates can exclude its tests. Confirm the expected tests are present on the supported target.

Enable `chrome-like-tls` to cover the optional AWS-LC client and controlled ECH-server helpers; Windows-specific modules additionally require Windows.

For dependency features and launch procedures, see [aegis-client](../../../README.md).

[Repository overview](../../../../README.md) · [Parent directory](../README.md)
