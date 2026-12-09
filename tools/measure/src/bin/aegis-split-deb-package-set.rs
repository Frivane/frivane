#[path = "../split_deb/cli.rs"]
mod cli;
#[path = "../split_deb/mod.rs"]
mod split_deb;

fn main() {
    let options = match cli::parse() {
        Ok(Some(options)) => options,
        Ok(None) => return,
        Err(error) => {
            eprintln!(
                "{}\nverify-split-deb-package-set.py: error: {error}",
                cli::USAGE
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = split_deb::verify(&options) {
        eprintln!("split DEB set REFUSED: {error}");
        std::process::exit(1);
    }
    println!("PASS: split DEB pair, original sidecars, manifests and archive owners");
}
