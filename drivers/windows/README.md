# Windows kernel driver sources

The aegis-tun directory contains the AEGIS virtual L3 adapter (NDIS miniport) that replaces Wintun in the Windows client. The aegis-wfp directory contains the controlled Windows Filtering Platform redirect proof and its Visual C++ project/INF metadata.

### Contracts and limits

aegis-tun is source only until it is built with the WDK and signed; its shared-ring validation core is host-tested. The controlled IPv4 TCP redirect proof is separate from the supported Rust client full-host lifecycle. Do not infer UDP, DNS, IPv6 or production signing from a kernel callout compiling.

### Entry points and maintenance

aegis-tun's userspace half is aegis-core/src/aegis_tun_ring.rs and aegis-core/src/windows_tunnel/aegis_tun.rs. The aegis-wfp companion userspace controller is tools/windows/aegis-wfpctl. Read both source scopes before a deliberately authorized driver test.

### Local map

- [aegis-tun/](aegis-tun/README.md)
- [aegis-wfp/](aegis-wfp/README.md)
