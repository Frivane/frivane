# AEGIS documentation

## Run a client or server

| Task | Guide |
| --- | --- |
| Install and manage your VPS server | **[Server guide — English](users/server-guide.en.md) · [Русский](users/server-guide.ru.md)** |
| Install, enroll and use a client | **[Client guide — English](users/client-guide.en.md) · [Русский](users/client-guide.ru.md)** |
| Check which servers are accepted and what to prepare | [VPS requirements](users/server-guide.en.md#1-prepare-a-vps) |
| Detailed operator reference | [Installation](../INSTALL.md) |
| Choose a Linux client mode or recover an installation | [Modes](users/linux/modes.md) · [Installation](users/linux/install.md) · [Recovery](users/linux/recovery.md) |
| Use the Mac client | [Install and enable](platforms/macos/install-and-enable.md) · [Troubleshooting](platforms/macos/troubleshooting.md) |
| Use the Android app | [User guide](platforms/android/user-guide.md) |

## Understand or change the code

| Question | Reference |
| --- | --- |
| Which crate owns this behavior? | [Workspace map](PROJECT-MAP.md) with an entry for each package and links to the crate guides |
| How does Brain choose a path? | [Brain](../README.md#brain-how-a-path-is-chosen) · [Carrier pool](transports/carrier-pool.md) · [Source](../aegis-core/src/brain/README.md) |
| How do devices authenticate, and how do streams and datagrams reach the relay? | [Protocols and transports](transports/README.md) |
| How do I build, test or submit a change? | [Local development](development/local-development.md) · [Contributing](../CONTRIBUTING.md) |
| What can a relay or an observer see? | [Threat model](security/22-threat-model.md) · [Transport and platform limits](architecture/profile-limits.md) |
| Where are the research methods implemented and tested? | [Implementation and composition](research/implementation-and-composition.md) |
| Where should a new document live? | [Documentation maintenance](development/documentation-maintenance.md) |

Keep a module's responsibilities, interfaces and local tests with its source. Put a wire contract shared by a client and a server in the protocol guide, and host-specific procedures in the platform guides. This gives maintainers one place to update each behavior when the implementation changes.
