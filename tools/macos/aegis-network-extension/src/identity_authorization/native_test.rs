//! Non-interactive handles for lib tests: never a prompt, never a write
//! to the authorization database.
use super::*;

/// The external form of a fresh reference that holds no credential;
/// `None` when authd refuses this test binary (below).
pub(crate) fn uncredentialed_form() -> Option<([u8; EXTERNAL_FORM_LENGTH], impl Drop)> {
    let authorization = authd_reachable(Authorization::create())?;
    let form = authorization.external_form().expect("external form");
    Some((form, authorization))
}

/// authd answers `errAuthorizationInternal` to a client whose
/// executable it cannot read, such as a test binary below a
/// TCC-protected folder (`~/Documents`). Only that refusal is tolerated,
/// loudly; the production host and provider are installed elsewhere.
pub(crate) fn authd_reachable<T>(result: Result<T, &'static str>) -> Option<T> {
    match result {
        Err("identity_authorization_unavailable") => {
            eprintln!(
                "authd refused this test binary (errAuthorizationInternal): native authorization checks not run here; run the test binary from outside a protected folder"
            );
            None
        }
        other => Some(other.expect("authorization services")),
    }
}

/// `registered_cf_definition(right)` parsed back by the parser.
pub(crate) fn registered_round_trip(right: &CStr) -> RightDefinition {
    let definition = registered_cf_definition(right).expect("definition");
    let (parsed, _) = parse_shaped(definition.0).expect("parse");
    // AuthorizationRightSet takes the description separately; authd
    // stores it as `default-prompt` {"": description}.
    RightDefinition {
        default_prompt: Some(right_text(right).0.to_string_lossy().into_owned()),
        ..parsed
    }
}

/// The parser over a CF dictionary built from `entries` (strings,
/// booleans, numbers, string arrays and a `default-prompt` map), as
/// authd would return it.
pub(crate) enum Value<'a> {
    Text(&'a str),
    Flag(bool),
    Number(i64),
    Real(f64),
    List(&'a [&'a str]),
    Prompts(&'a [(&'a str, &'a str)]),
    /// `default-prompt` with string `""` = `text` and numeric `lang`.
    PromptNumber {
        text: &'a str,
        lang: &'a str,
    },
}
pub(crate) fn parse_entries(entries: &[(&str, Value)]) -> RightDefinition {
    parse_entries_shaped(entries).0
}
/// `parse_entries` with the rule's shape (`RuleShape`).
pub(crate) fn parse_entries_shaped(entries: &[(&str, Value)]) -> (RightDefinition, RuleShape) {
    let dictionary = Cf::dictionary().unwrap();
    let mut kept = Vec::new();
    let text = |text: &str| Cf::string(&CString::new(text).unwrap()).unwrap();
    for (key, value) in entries {
        let value = match value {
            Value::Text(t) => text(t),
            Value::Flag(f) => {
                let key = text(key);
                unsafe {
                    CFDictionarySetValue(
                        dictionary.0,
                        key.0,
                        if *f { kCFBooleanTrue } else { kCFBooleanFalse },
                    )
                };
                kept.push(key);
                continue;
            }
            Value::Number(n) => Cf::number(*n).unwrap(),
            Value::Real(r) => Cf::new(unsafe {
                CFNumberCreate(
                    std::ptr::null(),
                    CF_NUMBER_FLOAT64,
                    (r as *const f64).cast(),
                )
            })
            .unwrap(),
            Value::List(items) => {
                let items: Vec<Cf> = items.iter().map(|item| text(item)).collect();
                let raw: Vec<CfRef> = items.iter().map(|item| item.0).collect();
                let array = Cf::new(unsafe {
                    CFArrayCreate(
                        std::ptr::null(),
                        raw.as_ptr(),
                        raw.len() as isize,
                        &raw const kCFTypeArrayCallBacks,
                    )
                })
                .unwrap();
                kept.extend(items);
                array
            }
            Value::Prompts(prompts) => {
                let map = Cf::dictionary().unwrap();
                for (lang, prompt) in prompts.iter() {
                    let (lang, prompt) = (text(lang), text(prompt));
                    unsafe { CFDictionarySetValue(map.0, lang.0, prompt.0) };
                    kept.push(lang);
                    kept.push(prompt);
                }
                map
            }
            Value::PromptNumber { text: prompt, lang } => {
                let map = Cf::dictionary().unwrap();
                let empty = text("");
                let prompt = text(prompt);
                let lang = text(lang);
                let number = Cf::number(1).unwrap();
                unsafe {
                    CFDictionarySetValue(map.0, empty.0, prompt.0);
                    CFDictionarySetValue(map.0, lang.0, number.0);
                }
                kept.push(empty);
                kept.push(prompt);
                kept.push(lang);
                kept.push(number);
                map
            }
        };
        let key = text(key);
        unsafe { CFDictionarySetValue(dictionary.0, key.0, value.0) };
        kept.push(key);
        kept.push(value);
    }
    parse_shaped(dictionary.0).expect("parse")
}

/// UTF-16 code units of `text`.
pub(crate) fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// A CFString from UTF-16 units. A unit may be U+0000, which `CString`
/// rejects, so a test can plant an embedded NUL the C-string reader drops.
fn string_units(units: &[u16]) -> Cf {
    Cf::new(unsafe {
        CFStringCreateWithCharacters(std::ptr::null(), units.as_ptr(), units.len() as isize)
    })
    .unwrap()
}

/// One judged string built from UTF-16 units (the value may contain U+0000).
pub(crate) fn parse_unit_string(key: &str, units: &[u16]) -> RightDefinition {
    let dictionary = Cf::dictionary().unwrap();
    let key_cf = Cf::string(&CString::new(key).unwrap()).unwrap();
    let value = string_units(units);
    unsafe { CFDictionarySetValue(dictionary.0, key_cf.0, value.0) };
    parse_shaped(dictionary.0).expect("parse").0
}

/// A string array (`rule` or `mechanisms`) whose items may contain U+0000.
pub(crate) fn parse_unit_list(key: &str, items: &[&[u16]]) -> RightDefinition {
    let dictionary = Cf::dictionary().unwrap();
    let key_cf = Cf::string(&CString::new(key).unwrap()).unwrap();
    let owned: Vec<Cf> = items.iter().copied().map(string_units).collect();
    let raw: Vec<CfRef> = owned.iter().map(|item| item.0).collect();
    let array = Cf::new(unsafe {
        CFArrayCreate(
            std::ptr::null(),
            raw.as_ptr(),
            raw.len() as isize,
            &raw const kCFTypeArrayCallBacks,
        )
    })
    .unwrap();
    unsafe { CFDictionarySetValue(dictionary.0, key_cf.0, array.0) };
    parse_shaped(dictionary.0).expect("parse").0
}

/// `default-prompt` whose values are UTF-16 units (keys are ordinary strings).
pub(crate) fn parse_prompt_units(entries: &[(&str, &[u16])]) -> RightDefinition {
    let dictionary = Cf::dictionary().unwrap();
    let prompts = Cf::dictionary().unwrap();
    let mut kept = Vec::new();
    for (lang, units) in entries {
        let lang = Cf::string(&CString::new(*lang).unwrap()).unwrap();
        let value = string_units(units);
        unsafe { CFDictionarySetValue(prompts.0, lang.0, value.0) };
        kept.push(lang);
        kept.push(value);
    }
    let key = Cf::string(c"default-prompt").unwrap();
    unsafe { CFDictionarySetValue(dictionary.0, key.0, prompts.0) };
    parse_shaped(dictionary.0).expect("parse").0
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayCreate(
        allocator: CfRef,
        values: *const CfRef,
        count: isize,
        callbacks: *const CfOpaque,
    ) -> CfRef;
    fn CFStringCreateWithCharacters(allocator: CfRef, chars: *const u16, count: isize) -> CfRef;
    static kCFTypeArrayCallBacks: CfOpaque;
}
/// `kCFNumberFloat64Type`.
const CF_NUMBER_FLOAT64: isize = 6;
