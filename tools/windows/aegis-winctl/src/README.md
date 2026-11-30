# winctl commands and native lifecycle

main.rs parses package/client/tunnel/service/WFP/proof/artifact commands and reports results. package.rs is reusable validation; Windows-gated install.rs, service.rs and tunnel.rs own native actions.

tray_main.rs is the second binary, `aegis-tray.exe`, the notification-area app. Its logic is in tray.rs and `tray/` (tested by `cargo test -p aegis-winctl --bin aegis-tray` on every platform); tray_win.rs and `tray_win/` are the thin Win32 layer. The own-server window runs `own_server::execute` with the window as its console; Connect/Disconnect start the installed `aegis-winctl client connect|disconnect` through UAC. The app never runs the tunnel.

### Contracts and limits

Service or tunnel commands can change SCM, routes and policy. Preserve original process ownership, finite waits and separate operation-versus-recovery status; successful metadata validation is not completed installation or safe reboot proof.

### Entry points and maintenance

Read nested install/package contracts first. install_native_tests.rs contains platform-specific lifecycle tests; ordinary parser/fixture checks do not replace them.

### Local map

- [install.rs](install.rs)
- [install_native_tests.rs](install_native_tests.rs)
- [main.rs](main.rs)
- [own_server.rs](own_server.rs)
- [package.rs](package.rs)
- [service.rs](service.rs)
- [tray.rs](tray.rs) — aegis-tray logic (`tray/`)
- [tray_main.rs](tray_main.rs) — aegis-tray binary
- [tray_win.rs](tray_win.rs) — aegis-tray Win32 layer (`tray_win/`)
- [tunnel.rs](tunnel.rs)
- [install/](install/README.md)
- [package/](package/README.md)

See the [parent guide](../README.md) for the enclosing component and runtime scope.
