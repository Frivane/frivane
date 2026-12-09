//! The checked-in Chrome 157 profile and its measured H2 preface fixture.
//! The files stay in `aegis-chrome-profile/`, where QA tools address them.

// Name the byte allocation itself: const evaluation of a static &str can still
// copy its anonymous pointee into a consumer's constant catalog table.
static PROFILE_BYTES: [u8; include_bytes!("../../../aegis-chrome-profile/chrome-stable.toml")
    .len()] = *include_bytes!("../../../aegis-chrome-profile/chrome-stable.toml");
static PREFACE_BYTES: [u8; include_bytes!(
    "../../../aegis-chrome-profile/fixtures/h2-connection-preface.hex"
)
.len()] = *include_bytes!("../../../aegis-chrome-profile/fixtures/h2-connection-preface.hex");

pub const PROFILE_TEXT: &str = match std::str::from_utf8(&PROFILE_BYTES) {
    Ok(text) => text,
    Err(_) => panic!("checked-in Chrome profile is not UTF-8"),
};
pub const PREFACE_HEX: &str = match std::str::from_utf8(&PREFACE_BYTES) {
    Ok(text) => text,
    Err(_) => panic!("checked-in H2 fixture is not UTF-8"),
};
