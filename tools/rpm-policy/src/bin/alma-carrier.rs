fn main() {
    #[cfg(not(target_os = "linux"))]
    std::process::exit(69);
    #[cfg(target_os = "linux")]
    {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if let Err(code) = aegis_rpm_policy::carrier::system::run(&args) {
            std::process::exit(code);
        }
    }
}
