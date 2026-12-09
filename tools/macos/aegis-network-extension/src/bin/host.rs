// v39 menu-bar app (AppKit glue; its model and flows are in the library).
#[cfg(target_os = "macos")]
#[path = "host/appkit.rs"]
mod appkit;
#[cfg(target_os = "macos")]
#[path = "host/menu_app.rs"]
mod menu_app;
#[cfg(target_os = "macos")]
#[path = "host/menu_brand.rs"]
mod menu_brand;
#[cfg(target_os = "macos")]
#[path = "host/own_server_window.rs"]
mod own_server_window;

#[cfg(target_os = "macos")]
#[path = "host/native.rs"]
mod native;
#[cfg(target_os = "macos")]
fn main() {
    native::run();
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macOS containing app requires macOS");
    std::process::exit(2);
}
