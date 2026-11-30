use super::*;

// ---------------------------------------------------------------------------
// Authorization Services and CoreFoundation, hand-declared.

type CfRef = *const c_void;
type AuthorizationRef = *mut c_void;

#[repr(C)]
struct AuthorizationItem {
    name: *const c_char,
    value_length: usize,
    value: *mut c_void,
    flags: u32,
}
#[repr(C)]
struct AuthorizationItemSet {
    count: u32,
    items: *mut AuthorizationItem,
}
#[repr(C)]
struct ExternalForm {
    bytes: [u8; EXTERNAL_FORM_LENGTH],
}
#[repr(C)]
struct CfOpaque {
    _private: [u8; 0],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CfRange {
    location: isize,
    length: isize,
}

const FLAG_DEFAULTS: u32 = 0;
pub(super) const FLAG_INTERACTION_ALLOWED: u32 = 1 << 0;
pub(super) const FLAG_EXTEND_RIGHTS: u32 = 1 << 1;
const FLAG_DESTROY_RIGHTS: u32 = 1 << 3;
pub(super) const ERR_AUTHORIZATION_DENIED: i32 = -60005;
pub(super) const ERR_AUTHORIZATION_CANCELED: i32 = -60006;
pub(super) const ERR_AUTHORIZATION_INTERACTION_NOT_ALLOWED: i32 = -60007;
/// `kAuthorizationEnvironmentPrompt`.
const ENVIRONMENT_PROMPT: &CStr = c"prompt";
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const CF_NUMBER_SINT64: isize = 4;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn AuthorizationCreate(
        rights: *const AuthorizationItemSet,
        environment: *const AuthorizationItemSet,
        flags: u32,
        authorization: *mut AuthorizationRef,
    ) -> i32;
    fn AuthorizationFree(authorization: AuthorizationRef, flags: u32) -> i32;
    fn AuthorizationCopyRights(
        authorization: AuthorizationRef,
        rights: *const AuthorizationItemSet,
        environment: *const AuthorizationItemSet,
        flags: u32,
        authorized_rights: *mut *mut AuthorizationItemSet,
    ) -> i32;
    fn AuthorizationMakeExternalForm(
        authorization: AuthorizationRef,
        external_form: *mut ExternalForm,
    ) -> i32;
    fn AuthorizationCreateFromExternalForm(
        external_form: *const ExternalForm,
        authorization: *mut AuthorizationRef,
    ) -> i32;
    fn AuthorizationRightGet(right_name: *const c_char, right_definition: *mut CfRef) -> i32;
    fn AuthorizationRightSet(
        authorization: AuthorizationRef,
        right_name: *const c_char,
        right_definition: CfRef,
        description_key: CfRef,
        bundle: CfRef,
        locale_table_name: CfRef,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: CfRef);
    fn CFGetTypeID(value: CfRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: CfRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CfRef, index: isize) -> CfRef;
    fn CFStringCreateWithCString(allocator: CfRef, text: *const c_char, encoding: u32) -> CfRef;
    fn CFStringGetLength(value: CfRef) -> isize;
    fn CFStringGetCharacters(value: CfRef, range: CfRange, buffer: *mut u16);
    fn CFStringGetBytes(
        value: CfRef,
        range: CfRange,
        encoding: u32,
        loss_byte: u8,
        external: u8,
        buffer: *mut u8,
        max_len: isize,
        used: *mut isize,
    ) -> isize;
    fn CFBooleanGetValue(value: CfRef) -> u8;
    fn CFNumberCreate(allocator: CfRef, kind: isize, value: *const c_void) -> CfRef;
    fn CFNumberGetValue(value: CfRef, kind: isize, out: *mut c_void) -> u8;
    fn CFDictionaryGetValue(dictionary: CfRef, key: CfRef) -> CfRef;
    fn CFDictionaryGetCount(dictionary: CfRef) -> isize;
    fn CFDictionaryGetKeysAndValues(dictionary: CfRef, keys: *mut CfRef, values: *mut CfRef);
    fn CFDictionaryCreateMutable(
        allocator: CfRef,
        capacity: isize,
        key_callbacks: *const CfOpaque,
        value_callbacks: *const CfOpaque,
    ) -> CfRef;
    fn CFDictionarySetValue(dictionary: CfRef, key: CfRef, value: CfRef);
    static kCFTypeDictionaryKeyCallBacks: CfOpaque;
    static kCFTypeDictionaryValueCallBacks: CfOpaque;
    static kCFBooleanTrue: CfRef;
    static kCFBooleanFalse: CfRef;
}

/// One owned (+1) CoreFoundation object, released on drop.
pub(super) struct Cf(pub(super) CfRef);
impl Cf {
    fn new(value: CfRef) -> Option<Self> {
        (!value.is_null()).then_some(Self(value))
    }
    pub(super) fn string(text: &CStr) -> Option<Self> {
        Self::new(unsafe {
            CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), CF_STRING_ENCODING_UTF8)
        })
    }
    fn number(value: i64) -> Option<Self> {
        Self::new(unsafe {
            CFNumberCreate(
                std::ptr::null(),
                CF_NUMBER_SINT64,
                (&value as *const i64).cast(),
            )
        })
    }
    fn dictionary() -> Option<Self> {
        Self::new(unsafe {
            CFDictionaryCreateMutable(
                std::ptr::null(),
                0,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        })
    }
}
impl Drop for Cf {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) }
    }
}

/// One owned `AuthorizationRef`. Its rights are destroyed on drop (so a
/// form made from it is spent once its holder is done), except for the
/// provider's own probe reference, which holds none.
pub(super) struct Authorization {
    reference: AuthorizationRef,
    destroy: bool,
}
impl Authorization {
    fn create_with(destroy: bool) -> Result<Self, &'static str> {
        let mut reference: AuthorizationRef = std::ptr::null_mut();
        let status = unsafe {
            AuthorizationCreate(
                std::ptr::null(),
                std::ptr::null(),
                FLAG_DEFAULTS,
                &mut reference,
            )
        };
        if status != 0 || reference.is_null() {
            return Err("identity_authorization_unavailable");
        }
        Ok(Self { reference, destroy })
    }
    pub(super) fn create() -> Result<Self, &'static str> {
        Self::create_with(true)
    }
    /// Freed without destroying rights: destroying also purges the
    /// session's shared credentials, which a probe must not touch.
    pub(super) fn create_kept() -> Result<Self, &'static str> {
        Self::create_with(false)
    }
    pub(super) fn from_external(form: &[u8; EXTERNAL_FORM_LENGTH]) -> Result<Self, &'static str> {
        let external = ExternalForm { bytes: *form };
        let mut reference: AuthorizationRef = std::ptr::null_mut();
        let status = unsafe { AuthorizationCreateFromExternalForm(&external, &mut reference) };
        if status != 0 || reference.is_null() {
            return Err("identity_authorization_invalid");
        }
        Ok(Self {
            reference,
            destroy: true,
        })
    }
    /// `AuthorizationCopyRights` for `right` alone, with an optional
    /// `kAuthorizationEnvironmentPrompt`; the authorized set is not
    /// requested.
    pub(super) fn copy_right(&self, right: &CStr, flags: u32, prompt: Option<&CStr>) -> i32 {
        let mut item = AuthorizationItem {
            name: right.as_ptr(),
            value_length: 0,
            value: std::ptr::null_mut(),
            flags: 0,
        };
        let rights = AuthorizationItemSet {
            count: 1,
            items: &mut item,
        };
        let mut prompt_item = prompt.map(|text| AuthorizationItem {
            name: ENVIRONMENT_PROMPT.as_ptr(),
            value_length: text.to_bytes().len(),
            value: text.as_ptr().cast_mut().cast(),
            flags: 0,
        });
        let environment = prompt_item.as_mut().map(|item| AuthorizationItemSet {
            count: 1,
            items: item,
        });
        let environment = environment
            .as_ref()
            .map_or(std::ptr::null(), |set| set as *const AuthorizationItemSet);
        unsafe {
            AuthorizationCopyRights(
                self.reference,
                &rights,
                environment,
                flags,
                std::ptr::null_mut(),
            )
        }
    }
    pub(super) fn external_form(&self) -> Result<[u8; EXTERNAL_FORM_LENGTH], &'static str> {
        let mut external = ExternalForm {
            bytes: [0; EXTERNAL_FORM_LENGTH],
        };
        if unsafe { AuthorizationMakeExternalForm(self.reference, &mut external) } != 0 {
            return Err("identity_authorization_unavailable");
        }
        Ok(external.bytes)
    }
}
impl Drop for Authorization {
    fn drop(&mut self) {
        let flags = if self.destroy {
            FLAG_DESTROY_RIGHTS
        } else {
            FLAG_DEFAULTS
        };
        unsafe { AuthorizationFree(self.reference, flags) };
    }
}

fn dictionary_value(dictionary: CfRef, key: &CStr) -> Result<CfRef, &'static str> {
    let key = Cf::string(key).ok_or("identity_authorization_unavailable")?;
    Ok(unsafe { CFDictionaryGetValue(dictionary, key.0) })
}

fn is_cf(value: CfRef, type_id: usize) -> bool {
    !value.is_null() && unsafe { CFGetTypeID(value) } == type_id
}

/// UTF-8 of a CFString, at most `MAX_RULE_STRING - 1` bytes.
///
/// The length is `CFStringGetLength` and the bytes are `CFStringGetBytes`,
/// not a C string: a C string stops at the first U+0000 and would hide the
/// rest. A string that contains U+0000, does not convert to UTF-8, or does
/// not fit is `None`. Callers mark that field malformed. The `""` prompt
/// and every language copy are read here, as are `class`, `group`, rule
/// names and mechanisms.
fn cf_string(value: CfRef) -> Option<String> {
    if !is_cf(value, unsafe { CFStringGetTypeID() }) {
        return None;
    }
    let length = unsafe { CFStringGetLength(value) };
    let Ok(units) = usize::try_from(length) else {
        return None;
    };
    // `CFStringGetCString` into `MAX_RULE_STRING` bytes kept at most
    // `MAX_RULE_STRING - 1` UTF-8 bytes. Each UTF-16 unit is at least one
    // of those bytes, so a longer string cannot fit.
    if units >= MAX_RULE_STRING {
        return None;
    }
    if units == 0 {
        return Some(String::new());
    }
    let mut chars = vec![0u16; units];
    let range = CfRange {
        location: 0,
        length,
    };
    unsafe { CFStringGetCharacters(value, range, chars.as_mut_ptr()) };
    if chars.contains(&0) {
        return None;
    }
    // At most three UTF-8 bytes per UTF-16 unit. A supplementary character
    // is four bytes across two units, so this buffer still holds it.
    let mut bytes = vec![0u8; units * 3];
    let mut used: isize = 0;
    let converted = unsafe {
        CFStringGetBytes(
            value,
            range,
            CF_STRING_ENCODING_UTF8,
            0,
            0,
            bytes.as_mut_ptr(),
            bytes.len() as isize,
            &mut used,
        )
    };
    let Ok(used_len) = usize::try_from(used) else {
        return None;
    };
    if converted != length || used_len > bytes.len() || used_len >= MAX_RULE_STRING {
        return None;
    }
    bytes.truncate(used_len);
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// One CFString, or a CFArray of at most `MAX_RULE_LIST` CFStrings.
fn cf_strings(value: CfRef) -> Option<Vec<String>> {
    if is_cf(value, unsafe { CFStringGetTypeID() }) {
        return cf_string(value).map(|text| vec![text]);
    }
    if !is_cf(value, unsafe { CFArrayGetTypeID() }) {
        return None;
    }
    let count = unsafe { CFArrayGetCount(value) };
    if !(0..=MAX_RULE_LIST).contains(&count) {
        return None;
    }
    (0..count)
        .map(|index| cf_string(unsafe { CFArrayGetValueAtIndex(value, index) }))
        .collect()
}

/// The parser's view of one definition dictionary: each judged key read
/// once, a present key of an unexpected type marking it malformed (and
/// named, for the refusal report).
struct Fields {
    dictionary: CfRef,
    malformed: bool,
    malformed_keys: Vec<String>,
}
impl Fields {
    fn read<T>(
        &mut self,
        key: &CStr,
        convert: impl Fn(CfRef) -> Option<T>,
    ) -> Result<Option<T>, &'static str> {
        let value = dictionary_value(self.dictionary, key)?;
        if value.is_null() {
            return Ok(None);
        }
        let converted = convert(value);
        if converted.is_none() {
            self.mark_malformed(key);
        }
        Ok(converted)
    }
    fn string(&mut self, key: &CStr) -> Result<Option<String>, &'static str> {
        self.read(key, cf_string)
    }
    fn flag(&mut self, key: &CStr) -> Result<Option<bool>, &'static str> {
        self.read(key, |value| {
            is_cf(value, unsafe { CFBooleanGetTypeID() })
                .then(|| unsafe { CFBooleanGetValue(value) } != 0)
        })
    }
    fn number(&mut self, key: &CStr) -> Result<Option<i64>, &'static str> {
        self.read(key, |value| {
            let mut number: i64 = 0;
            (is_cf(value, unsafe { CFNumberGetTypeID() })
                && unsafe {
                    CFNumberGetValue(value, CF_NUMBER_SINT64, (&mut number as *mut i64).cast())
                } != 0)
                .then_some(number)
        })
    }
    fn present(&self, key: &CStr) -> Result<bool, &'static str> {
        Ok(!dictionary_value(self.dictionary, key)?.is_null())
    }
    fn mark_malformed(&mut self, key: &CStr) {
        self.malformed = true;
        self.malformed_keys
            .push(report_token(&key.to_string_lossy()));
    }
}

/// The keys of a CF dictionary as report tokens, sorted; a key that is not
/// a string reads as `?`. At most `MAX_REPORT_KEYS` (then `...`).
fn dictionary_keys(dictionary: CfRef) -> Vec<String> {
    let count = unsafe { CFDictionaryGetCount(dictionary) };
    let Ok(count) = usize::try_from(count) else {
        return Vec::new();
    };
    let mut raw: Vec<CfRef> = vec![std::ptr::null(); count];
    unsafe { CFDictionaryGetKeysAndValues(dictionary, raw.as_mut_ptr(), std::ptr::null_mut()) };
    let mut keys: Vec<String> = raw
        .into_iter()
        .map(|key| cf_string(key).map_or_else(|| "?".into(), |key| report_token(&key)))
        .collect();
    keys.sort();
    if keys.len() > MAX_REPORT_KEYS {
        keys.truncate(MAX_REPORT_KEYS);
        keys.push("...".into());
    }
    keys
}

/// The `""` text of a `default-prompt` map, whether another entry's text
/// differs from it, and whether an entry is not a string. The `""` value
/// and every other value are the UTF-8 bytes `cf_string` returns (the
/// CFString's length, not a C string). An unreadable value, including one
/// with U+0000 inside, is malformed.
fn prompt_copy_state(prompts: CfRef) -> (Option<String>, bool, bool) {
    let count = unsafe { CFDictionaryGetCount(prompts) };
    let Ok(count) = usize::try_from(count) else {
        return (None, false, true);
    };
    let mut keys: Vec<CfRef> = vec![std::ptr::null(); count];
    let mut values: Vec<CfRef> = vec![std::ptr::null(); count];
    unsafe { CFDictionaryGetKeysAndValues(prompts, keys.as_mut_ptr(), values.as_mut_ptr()) };
    let mut canonical = None;
    let mut saw_empty = false;
    let mut copies = Vec::with_capacity(count);
    for (key, value) in keys.into_iter().zip(values) {
        if cf_string(key).as_deref() == Some("") {
            saw_empty = true;
            canonical = cf_string(value);
            continue;
        }
        copies.push(cf_string(value));
    }
    let mut differs = false;
    let mut malformed = saw_empty && canonical.is_none();
    for copy in copies {
        match &copy {
            Some(text) if canonical.as_deref() == Some(text.as_str()) => {}
            Some(_) if canonical.is_some() => differs = true,
            Some(_) => {}
            None => malformed = true,
        }
    }
    (canonical, differs, malformed)
}

/// The judged fields of one CF right definition, and the rule's shape
/// (`RuleShape`, report only).
pub(super) fn parse_shaped(
    dictionary: CfRef,
) -> Result<(RightDefinition, RuleShape), &'static str> {
    if !is_cf(dictionary, unsafe { CFDictionaryGetTypeID() }) {
        let definition = RightDefinition {
            malformed: true,
            ..RightDefinition::default()
        };
        let shape = RuleShape {
            malformed: vec!["definition".into()],
            ..RuleShape::default()
        };
        return Ok((definition, shape));
    }
    let mut fields = Fields {
        dictionary,
        malformed: false,
        malformed_keys: Vec::new(),
    };
    let mut shape = RuleShape {
        keys: dictionary_keys(dictionary),
        ..RuleShape::default()
    };
    let mut definition = RightDefinition {
        class: fields.string(c"class")?,
        group: fields.string(c"group")?,
        shared: fields.flag(c"shared")?,
        timeout: fields.number(c"timeout")?,
        authenticate_user: fields.flag(c"authenticate-user")?,
        allow_root: fields.flag(c"allow-root")?,
        session_owner: fields.flag(c"session-owner")?,
        password_only: fields.flag(c"password-only")?,
        k_of_n: fields.number(c"k-of-n")?,
        rules: fields.read(c"rule", cf_strings)?,
        mechanisms: fields.read(c"mechanisms", |value| {
            is_cf(value, unsafe { CFArrayGetTypeID() })
                .then(|| cf_strings(value))
                .flatten()
        })?,
        ..RightDefinition::default()
    };
    let prompts = dictionary_value(dictionary, c"default-prompt")?;
    if !prompts.is_null() {
        if is_cf(prompts, unsafe { CFDictionaryGetTypeID() }) {
            let (text, differs, bad) = prompt_copy_state(prompts);
            definition.default_prompt = text;
            definition.prompt_differs = differs;
            if bad {
                fields.mark_malformed(c"default-prompt");
            }
            shape.prompt_langs = dictionary_keys(prompts);
        } else {
            fields.mark_malformed(c"default-prompt");
        }
    }
    for key in ENTITLEMENT_KEYS {
        definition.entitlement_keys |= fields.present(key)?;
    }
    for key in ESCALATING_KEYS {
        definition.escalating |= fields.present(key)?;
    }
    definition.malformed = fields.malformed;
    shape.malformed = fields.malformed_keys;
    Ok((definition, shape))
}

/// The authorization database's definition of `right`; `None` when it is
/// not defined. Read-only (no sandbox check in authd).
pub(crate) fn read_right(right: &CStr) -> Result<Option<RightDefinition>, &'static str> {
    read_right_shaped(right).map(|read| read.map(|(definition, _)| definition))
}

/// `read_right` with the rule's shape (refusal report only).
pub(crate) fn read_right_shaped(right: &CStr) -> ShapedRead {
    let mut raw: CfRef = std::ptr::null();
    let status = unsafe { AuthorizationRightGet(right.as_ptr(), &mut raw) };
    if status == ERR_AUTHORIZATION_DENIED {
        return Ok(None);
    }
    if status != 0 {
        return Err("identity_authorization_unavailable");
    }
    let owned = Cf::new(raw).ok_or("identity_authorization_unavailable")?;
    parse_shaped(owned.0).map(Some)
}

/// What the prompt (`description`, shown as "<host> is trying to ...") and
/// the authorization database (`comment`) say about `right`.
pub(crate) fn right_text(right: &CStr) -> (&'static CStr, &'static CStr) {
    if right == GATEWAY_RIGHT {
        return (
            c"share or stop sharing the AEGIS VPN with this Mac's local network",
            c"AEGIS: an administrator types a password to approve each change of the LAN gateway.",
        );
    }
    if right == FILTER_RIGHT {
        (
            c"turn off or remove the AEGIS leak guard",
            c"AEGIS: an administrator types a password to approve each change that turns off or removes the leak guard.",
        )
    } else {
        (
            c"change the AEGIS VPN device identity",
            c"AEGIS: an administrator types a password to approve each identity change.",
        )
    }
}

/// `registered_definition(right)` as the CF dictionary `AuthorizationRightSet`
/// takes, with its `comment` (the description goes separately and comes
/// back as `default-prompt`).
pub(super) fn registered_cf_definition(right: &CStr) -> Result<Cf, &'static str> {
    let unavailable = codes(right).unavailable;
    let dictionary = Cf::dictionary().ok_or(unavailable)?;
    let set = |key: &CStr, value: CfRef| -> Result<(), &'static str> {
        let key = Cf::string(key).ok_or(unavailable)?;
        unsafe { CFDictionarySetValue(dictionary.0, key.0, value) };
        Ok(())
    };
    let definition = registered_definition(right);
    let class = Cf::string(c"user").ok_or(unavailable)?;
    let group = Cf::string(c"admin").ok_or(unavailable)?;
    let comment = Cf::string(right_text(right).1).ok_or(unavailable)?;
    let timeout = Cf::number(definition.timeout.ok_or(unavailable)?).ok_or(unavailable)?;
    let tries = Cf::number(10_000).ok_or(unavailable)?;
    let boolean = |value: Option<bool>| -> Result<CfRef, &'static str> {
        let value = value.ok_or(unavailable)?;
        Ok(unsafe {
            if value {
                kCFBooleanTrue
            } else {
                kCFBooleanFalse
            }
        })
    };
    set(c"class", class.0)?;
    set(c"group", group.0)?;
    set(c"shared", boolean(definition.shared)?)?;
    set(c"timeout", timeout.0)?;
    set(c"tries", tries.0)?;
    set(c"authenticate-user", boolean(definition.authenticate_user)?)?;
    set(c"allow-root", boolean(definition.allow_root)?)?;
    set(c"session-owner", boolean(definition.session_owner)?)?;
    set(c"password-only", boolean(definition.password_only)?)?;
    set(c"comment", comment.0)?;
    Ok(dictionary)
}

/// Host only: register `right` with its rule and description.
pub(super) fn write_right(authorization: &Authorization, right: &CStr) -> Result<(), &'static str> {
    let codes = codes(right);
    let definition = registered_cf_definition(right)?;
    let description = Cf::string(right_text(right).0).ok_or(codes.unavailable)?;
    let status = unsafe {
        AuthorizationRightSet(
            authorization.reference,
            right.as_ptr(),
            definition.0,
            description.0,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(codes.unregistered)
    }
}

// ---------------------------------------------------------------------------
// Provider side.

/// Re-create the host's reference from `form` and copy `right` without
/// interaction; the rights are destroyed on return. A refusal's raw status
/// is logged (a stable code line, never the form).
pub(super) fn copy_external(
    form: &[u8; EXTERNAL_FORM_LENGTH],
    right: &CStr,
) -> Result<i32, &'static str> {
    let authorization = Authorization::from_external(form)?;
    let status = authorization.copy_right(right, FLAG_EXTEND_RIGHTS, None);
    if status != 0 {
        crate::apple::log_fields("identity_proof_refused", &[&format!("status:{status}")]);
    }
    Ok(status)
}

#[cfg(test)]
#[path = "native_test.rs"]
pub(crate) mod native_test;
