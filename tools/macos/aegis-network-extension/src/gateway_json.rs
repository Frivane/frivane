//! B-06 macOS LAN gateway: one strict, bounded JSON reader for every
//! gateway input (the admin scope, the capability, the helper journal and
//! the helper/provider/host wire payloads).
//!
//! RFC 8259 syntax with these limits: ASCII strings whose only escapes are
//! `\"` and `\\`, depth at most 8, strings at most 4096 bytes, no
//! duplicate keys, integers only (no sign, fraction, exponent or leading
//! zero, at most `u64::MAX`), nothing after the value. Every value the
//! gateway accepts is ASCII without escapes, so a lenient parser could only
//! accept spellings that another reader might read differently.

/// A decimal number with no sign, no leading zero (except `0` itself) and
/// at most `max`.
pub fn canonical_decimal(text: &str, max: u32) -> Option<u32> {
    canonical_decimal_u64(text, u64::from(max)).map(|value| value as u32)
}

/// `canonical_decimal` for 64-bit values (pf reference tokens).
pub fn canonical_decimal_u64(text: &str, max: u64) -> Option<u64> {
    if text.is_empty()
        || text.len() > 20
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse::<u64>().ok().filter(|value| *value <= max)
}

/// A JSON value parsed by the strict reader below: objects keep their keys
/// in order and refuse duplicates; numbers are non-negative integers only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Bool(bool),
    Int(u64),
    Str(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
    Null,
}

impl Json {
    pub fn object(&self, keys: &[&str]) -> Option<&[(String, Json)]> {
        let Json::Object(fields) = self else {
            return None;
        };
        (fields.len() == keys.len() && keys.iter().all(|key| fields.iter().any(|(k, _)| k == key)))
            .then_some(fields.as_slice())
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            Json::Str(text) => Some(text),
            _ => None,
        }
    }
    pub fn list(&self) -> Option<&[Json]> {
        match self {
            Json::List(items) => Some(items),
            _ => None,
        }
    }
}

pub fn field<'a>(fields: &'a [(String, Json)], key: &str) -> &'a Json {
    // `object` has checked that every expected key is present.
    &fields
        .iter()
        .find(|(k, _)| k == key)
        .expect("checked key")
        .1
}

/// A strict, bounded JSON reader: RFC 8259 syntax, ASCII strings without
/// escapes other than `\"` and `\\`, depth at most 8, no duplicate keys, no
/// floats or negative numbers, nothing after the value. Every value this
/// module accepts is ASCII without escapes, so a lenient parser could only
/// accept spellings that a different reader might read differently.
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    pub fn parse(bytes: &[u8]) -> Result<Json, &'static str> {
        let mut reader = Reader { bytes, at: 0 };
        let value = reader.value(0)?;
        reader.space();
        if reader.at != bytes.len() {
            return Err("json_trailing_data");
        }
        Ok(value)
    }
    fn space(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.at += 1;
        }
    }
    fn eat(&mut self, byte: u8) -> bool {
        self.space();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn literal(&mut self, word: &[u8]) -> bool {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            true
        } else {
            false
        }
    }
    fn value(&mut self, depth: usize) -> Result<Json, &'static str> {
        if depth > 8 {
            return Err("json_too_deep");
        }
        self.space();
        match self.bytes.get(self.at).copied() {
            Some(b'{') => {
                self.at += 1;
                let mut fields: Vec<(String, Json)> = Vec::new();
                if self.eat(b'}') {
                    return Ok(Json::Object(fields));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    if fields.iter().any(|(k, _)| *k == key) {
                        return Err("json_duplicate_key");
                    }
                    if !self.eat(b':') {
                        return Err("json_malformed");
                    }
                    let value = self.value(depth + 1)?;
                    fields.push((key, value));
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b'}') {
                        return Ok(Json::Object(fields));
                    }
                    return Err("json_malformed");
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                if self.eat(b']') {
                    return Ok(Json::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    if self.eat(b',') {
                        continue;
                    }
                    if self.eat(b']') {
                        return Ok(Json::List(items));
                    }
                    return Err("json_malformed");
                }
            }
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') if self.literal(b"true") => Ok(Json::Bool(true)),
            Some(b'f') if self.literal(b"false") => Ok(Json::Bool(false)),
            Some(b'n') if self.literal(b"null") => Ok(Json::Null),
            Some(b'0'..=b'9') => {
                let start = self.at;
                while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
                    self.at += 1;
                }
                if matches!(self.bytes.get(self.at), Some(b'.' | b'e' | b'E')) {
                    return Err("json_number_not_integer");
                }
                let text = std::str::from_utf8(&self.bytes[start..self.at])
                    .map_err(|_| "json_malformed")?;
                canonical_decimal_u64(text, u64::MAX)
                    .map(Json::Int)
                    .ok_or("json_number_not_canonical")
            }
            _ => Err("json_malformed"),
        }
    }
    fn string(&mut self) -> Result<String, &'static str> {
        if self.bytes.get(self.at) != Some(&b'"') {
            return Err("json_malformed");
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            match self.bytes.get(self.at).copied() {
                None => return Err("json_malformed"),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => match self.bytes.get(self.at + 1).copied() {
                    Some(c @ (b'"' | b'\\')) => {
                        out.push(char::from(c));
                        self.at += 2;
                    }
                    _ => return Err("json_escape_refused"),
                },
                Some(c) if (0x20..0x7f).contains(&c) => {
                    out.push(char::from(c));
                    self.at += 1;
                }
                Some(_) => return Err("json_string_not_ascii"),
            }
            if out.len() > 4096 {
                return Err("json_string_oversized");
            }
        }
    }
}

impl Json {
    /// A non-negative integer field.
    pub fn int(&self) -> Option<u64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }
    pub fn bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }
}

/// `text` as a JSON string literal; refused (`None`) unless it is printable
/// ASCII without `"` or `\\`, the only strings the gateway emits.
pub fn quoted(text: &str) -> Option<String> {
    text.bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
        .then(|| format!("\"{text}\""))
}
