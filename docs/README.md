# AEGIS documentation

## Run a client or server

| Task | Guide |
| --- | --- |
| Set up a relay on your VPS from a client application | [Own Server](clients/own-server-user-guide.en.md) · [Russian guide](clients/own-server-user-guide.md) |
| Install as an operator and issue access for a device | [Installation](../INSTALL.md) · [Self-hosting and enrollment](users/self-hosted.md) |
| Check which servers are accepted and what to prepare | [What to prepare](users/self-hosted.md#what-to-prepare) |
| Choose a Linux client mode or recover an installation | [Modes](users/linux/modes.md) · [Installation](users/linux/install.md) · [Recovery](users/linux/recovery.md) |
| Use the Mac client | [Install and enable](platforms/macos/install-and-enable.md) · [User guide](platforms/macos/user-guide.md) |
| Use the Android client | [User guide](platforms/android/user-guide.md) |

## Understand or change the code

| Question | Reference |
| --- | --- |
| Which crate owns this behavior? | [Workspace map](PROJECT-MAP.md) with an entry for each package and links to the crate guides |
| How does Brain choose a path? | [Brain](../aegis-core/src/brain/README.md) · [Carrier pool](transports/carrier-pool.md) |
| How do devices authenticate, and how do streams and datagrams reach the relay? | [Protocols and transports](transports/README.md) |
| How do I build, test or submit a change? | [Local development](development/local-development.md) · [Contributing](../CONTRIBUTING.md) |
| What can a relay or an observer see? | [Threat model](security/22-threat-model.md) · [Transport and platform limits](architecture/profile-limits.md) |
| Where are the research methods implemented and tested? | [Implementation and composition](research/implementation-and-composition.md) |
| Where should a new document live? | [Documentation maintenance](development/documentation-maintenance.md) |

Keep a module's responsibilities, interfaces and local tests with its source. Put a wire contract shared by a client and a server in the protocol guide, and host-specific procedures in the platform guides. This gives maintainers one place to update each behavior when the implementation changes.
