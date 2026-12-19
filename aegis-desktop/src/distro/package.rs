//! Native package metadata shared by the builder and contract tests.
use crate::Result;

pub fn deb_control(distro: &str, arch: &str, version: &str) -> Result<String> {
    let title = match distro {
        "ubuntu2404" => "Ubuntu 24.04",
        "ubuntu2604" => "Ubuntu 26.04",
        "debian13" => "Debian 13 GNOME",
        _ => return Err("unsupported DEB distribution".into()),
    };
    if !matches!(arch, "amd64" | "arm64") || version != "0.3.55-16411" {
        return Err("unsupported DEB architecture/version".into());
    }
    let extra = if distro == "debian13" {
        ", polkitd, nftables (>= 1.1.3), libnftables1 (>= 1.1.3)"
    } else {
        ""
    };
    Ok(format!("Package: frivane-desktop\nProvides: aegis-desktop (= {version})\nReplaces: aegis-desktop (<< {version})\nBreaks: aegis-desktop (<< {version})\nVersion: {version}\nArchitecture: {arch}\nMaintainer: degree team <degree-team@users.noreply.github.com>\nSection: net\nPriority: optional\nDepends: frivane-client (= {version}), zenity, pkexec | policykit-1, libc6, libgcc-s1{extra}\nDescription: Frivane invitation desktop client for {title}\n Graphical setup, boot-policy continuation and protected connection controls.\n"))
}
