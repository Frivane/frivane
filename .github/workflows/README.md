# Workflow map

Every job in this repository runs on GitHub-hosted runners;
`scripts/test-self-hosted-runner-routing-contract.py` fails if a workflow
names a self-hosted runner or selects one through a repository variable.

| Workflow | Triggers and responsibility |
| --- | --- |
| `ci.yml` | Main pushes, pull requests and manual dispatch. Linux x86_64 and ARM64, Darwin and Windows lanes run source and runtime contracts; the Linux Rust lane also runs PostgreSQL session-fence tests against a disposable PostgreSQL 16 service. |
| `installer-auto-native-qa.yml` | Path-filtered pull requests and manual dispatch. A disposable Ubuntu guest runs the exact R10 source and the filesystem AUTO methods. |
| `liu-platform.yml` | Main pushes, pull requests and dispatch. Runs the fixed-model Liu fixtures natively on Ubuntu, Windows and macOS, then requires all three. |
| `knowledge-corpus.yml` | Path-filtered changes and dispatch; checks the knowledge corpus. |
| `public-source-boundary.yml` | Pull requests, main pushes and dispatch; runs the inert public-tree verifier and exporter fixtures. |
| `supply-chain.yml` | Pull requests, main pushes and dispatch; dependency policy and SBOM checks with pinned tools. |
| `chrome-profile-refresh.yml` | Только manual dispatch; по умолчанию отчёт о дрейфе Chrome. Ветка без PR — явный `publish_branch=true`, PR — отдельный `open_pr=true`; оба выключены по умолчанию. |
| `windows-package.yml`, `windows-arm64-clang-neon.yml` | Manual Windows candidate build and the ARM64 Clang NEON cross-check. |

Read each workflow's `on`, job and step `if`, permissions and environment
before interpreting a run. A cancelled or failed run is not a pass, and local
contract scripts cannot establish external Actions status, signatures,
restricted-network performance or independent leak capture.

Releases are built and signed outside this repository.
