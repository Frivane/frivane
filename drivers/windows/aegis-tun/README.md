# aegis-tun Windows virtual adapter driver

Own L3 virtual network adapter for the Windows client, replacing Wintun. An
NDIS 6.30 miniport (x64 and ARM64) that exchanges raw IPv4/IPv6 packets with
the AEGIS service through two shared rings, like TUN/utun.

Status: builds for x64 and ARM64 with WDK 26100.6584 without compiler or Code
Analysis warnings, and passes InfVerif and Inf2Cat. The ARM64 build has been
test-signed, loaded under Driver Verifier in a Windows 11 ARM64 guest and has
moved traffic through both rings; the full acceptance run is not finished. The
x64 driver has only been built, never loaded. Nothing is production-signed.

### Contracts and limits

The ring ABI is `docs/platforms/windows/aegis-tun-ring.md`; the userspace half
is `aegis-core/src/aegis_tun_ring.rs`. Every read of user-shared memory is in
`src/ring_core.c`, which includes no WDK header. Until Microsoft attestation
signing exists the driver loads only on machines in test-signing mode. Leak
blocking stays on the user-mode WFP filters; this driver is not a filter.

### Entry points and maintenance

Read `DESIGN.md` (Russian) for the ring format, lifecycle, locking, error
handling and service-crash behaviour. `TESTPC-ACCEPTANCE.md` (Russian) is the
first-run checklist for the x64 test PC: build, Driver Verifier, kernel dump,
no service autostart, crash/stop loops, reboot, uninstall and the external
pcap leak check. Uninstall must run `pnputil /remove-device` for the absent
`SWD\AEGIS\<guid>` node before `pnputil /delete-driver`: in the reverse order
any persistent IP address of the adapter stays behind. Run `tests/run-host-tests.sh` and
`tests/run-mutants.sh` after any change to `src/ring_core.*` or
`src/atr_platform_km.c`. Build packages on Windows with
`build-driver.ps1`, which needs Visual Studio Build Tools and the WDK.

### Local map

- [DESIGN.md](DESIGN.md)
- [TESTPC-ACCEPTANCE.md](TESTPC-ACCEPTANCE.md)
- [aegis-tun.inf](aegis-tun.inf)
- [aegis-tun.vcxproj](aegis-tun.vcxproj)
- [build-driver.ps1](build-driver.ps1)
- [src/](src/)
- [tests/](tests/)

### Подготовка проверки 10 декабря 2026 года

[Состав инструментов](TOOLCHAIN.md) и [гостевой сценарий](tests/README.md)
описывают отдельный выпуск Windows. `tests/run-abi-tests.sh` сравнивает
скомпилированный C-кодек с Rust-структурами. Тестовая Rust-служба использует
рабочий бэкенд для IPv4/IPv6 и проверки удаления после падения. Результаты
каждого прогона хранятся в квитанциях попытки, а не в этом файле.
