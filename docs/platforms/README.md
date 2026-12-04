# Platform responsibilities

| Platform | Guide | Runtime / tool owner |
|---|---|---|
| Linux | [Linux](linux/README.md) | Client ingress/OS routing plus packaging systemd helpers. First-release plan: Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8. The own-server installer separately recognizes Ubuntu 22.04, Ubuntu 24.04 and Debian 12 |
| Windows | [Windows](windows/README.md) | Deferred until after the first release. Source: native tunnel/service plus aegis-winctl; no signed driver |
| macOS | [macOS](macos/README.md) | Menu app, packet tunnel, Own Server window and the utun lab. Notarized-build acceptance remains open. First release |
| Android | [Android](android/README.md) · [User guide](android/user-guide.md) | In real use on phones; the app is not in this tree. Formal acceptance of an exact build remains open. First release |

Common relay/authentication logic belongs to core/server rather than being
duplicated per OS. [Component ownership](../architecture/OWNERSHIP.md) explains
that boundary; [operator guides](../operator-guides/README.md) describe profiles.
Parent: [documentation](../README.md).
