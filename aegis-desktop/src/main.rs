mod ui;

fn main() {
    std::hint::black_box(aegis_desktop::provenance());
    if let Err(error) = ui::run() {
        if std::env::args().any(|a| a == "--no-gui") {
            eprintln!("{error}");
        } else {
            ui::error(&error.to_string());
        }
        std::process::exit(1);
    }
}
