//! M0 reference test for the browser-profile move (browsers line, 2026-11-17).
//!
//! Pins the Chrome 157 transport-parameter rewrite before it moves to the
//! Chromium family crate. The rewrite draws its parameter order and the
//! GREASE version from `RAND_bytes`; the golden text therefore records the
//! parameter set with exact value bytes, sorted by id, and the
//! `version_information` value with the GREASE version masked and the
//! available list sorted. Nothing else is normalized. The golden text lives
//! with the crate's integration tests so the moved code checks the same file.
//!
//! `AEGIS_M0_BLESS=1` rewrites the golden text from the current code. Use it
//! only on the commit that introduces this file, never during a move.

use super::fixtures::quinn_enrolled_block;
use super::tests::chrome_stable;
use super::{chrome_client_parameters_for_profile, parse, VERSION_INFORMATION};

const GOLDEN: &str =
    include_str!("../../../aegis-quic-boring/tests/golden/m0-chrome-transport-params.txt");
const GOLDEN_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../aegis-quic-boring/tests/golden/m0-chrome-transport-params.txt"
);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_grease_version(version: u32) -> bool {
    version & 0x0f0f_0f0f == 0x0a0a_0a0a
}

fn normalized(encoded: &[u8]) -> String {
    let mut params = parse(encoded).expect("shaped block parses");
    params.sort_by_key(|(id, _)| *id);
    let mut out = String::new();
    for (id, value) in params {
        if id == VERSION_INFORMATION {
            assert_eq!(value.len() % 4, 0, "version_information length");
            let mut versions = value
                .chunks_exact(4)
                .map(|chunk| u32::from_be_bytes(chunk.try_into().expect("4 bytes")))
                .map(|version| {
                    if is_grease_version(version) {
                        "GREASE".to_owned()
                    } else {
                        format!("{version:08x}")
                    }
                })
                .collect::<Vec<_>>();
            let chosen = versions.remove(0);
            versions.sort();
            out.push_str(&format!(
                "{id:#x} version_information chosen={chosen} available={}\n",
                versions.join(",")
            ));
        } else {
            out.push_str(&format!("{id:#x} {}\n", hex(&value)));
        }
    }
    out
}

#[test]
fn m0_chrome_157_transport_parameters_match_the_golden_text() {
    let profile = chrome_stable();
    let input = quinn_enrolled_block();
    let first = normalized(
        &chrome_client_parameters_for_profile(&input, profile, true).expect("stable rewrite"),
    );
    for _ in 0..32 {
        let again =
            chrome_client_parameters_for_profile(&input, profile, true).expect("stable rewrite");
        assert_eq!(normalized(&again), first, "only order and GREASE vary");
    }
    let actual = format!("input {}\n{first}", hex(&input));
    if std::env::var_os("AEGIS_M0_BLESS").is_some() {
        std::fs::write(GOLDEN_PATH, &actual).expect("write M0 golden");
        return;
    }
    assert_eq!(
        actual, GOLDEN,
        "M0 Chrome transport-parameter golden changed"
    );
}
