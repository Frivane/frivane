use aegis_rpm_policy::payload;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: aegis-rpm-policy <stage-client|verify-client> <rootfs> <repo> <payload>".into(),
        );
    }
    let rootfs = Path::new(&args[1]);
    let repo = Path::new(&args[2]);
    let payload = Path::new(&args[3]);
    if args[0] == "stage-client" {
        println!("{}", payload::stage(rootfs, repo, payload)?);
    } else if args[0] == "verify-client" {
        payload::verify(rootfs, repo, payload)?;
    } else {
        return Err("unknown RPM payload operation".into());
    }
    Ok(())
}
