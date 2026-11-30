//! Reproduce the builder's pinned boot-removal splice before authenticating hooks.
use sha2::{Digest, Sha256};

const FRAGMENT: &str = include_str!("../../../scripts/lib/boot-removal-generation.inc");
const MARKER: &str = "AEGIS_BOOT_REMOVAL_GENERATION = None\n";

pub(super) fn assemble(builder: &str) -> Result<String, Box<dyn std::error::Error>> {
    assemble_with_fragment(builder, FRAGMENT)
}

fn assemble_with_fragment(
    builder: &str,
    fragment: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let source = builder.replace("\r\n", "\n");
    let body = source
        .split_once("<<'PY_REMOVAL'\n")
        .and_then(|(_, rest)| rest.split_once("\nPY_REMOVAL\n"))
        .map(|(body, _)| format!("{body}\n"))
        .ok_or("authenticated client removal template missing")?;
    let pins: Vec<_> = source
        .lines()
        .filter_map(|line| line.strip_prefix("FRAGMENT_SHA256 = '")?.strip_suffix('\''))
        .collect();
    let digest = format!("{:x}", Sha256::digest(fragment.as_bytes()));
    if pins != [digest.as_str()] || body.matches(MARKER).count() != 1 {
        return Err("authenticated client removal fragment or marker mismatch".into());
    }
    // No normalization of generated hooks: the entire spliced body still has
    // to equal the authenticated template after its three typed bindings.
    Ok(body.replacen(MARKER, fragment, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILDER: &str = include_str!("../../../scripts/build-split-deb-packages.sh");

    #[test]
    fn removal_template_includes_the_pinned_generation() {
        let template = assemble(BUILDER).unwrap();
        assert!(template.contains(FRAGMENT));
        assert!(!template.contains(MARKER));
        assert!(template.contains("HOOK = 'AEGIS_REMOVAL_HOOK'"));
    }

    #[test]
    fn removal_template_refuses_changed_fragment_pin_or_marker() {
        assert!(assemble_with_fragment(BUILDER, &format!("{FRAGMENT}\n")).is_err());
        assert!(assemble(&BUILDER.replace("FRAGMENT_SHA256 = '", "FRAGMENT_SHA256 = '0")).is_err());
        assert!(assemble(&BUILDER.replace(MARKER, "")).is_err());
        assert!(assemble(&BUILDER.replace(MARKER, &format!("{MARKER}{MARKER}"))).is_err());
    }
}
