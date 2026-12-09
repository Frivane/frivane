//! Совместимый с json.loads разбор небольших manifests P34.
//! Числовые значения не участвуют ни в одном сравнении P34: сохраняется
//! их отличие от строк, массивов, объектов и null, без ограничения на u64.
use serde_json::{Map, Value};

pub(super) fn parse(text: &str) -> Result<Value, String> {
    let mut parser = Parser { text, offset: 0 };
    if text.starts_with('\u{feff}') {
        return Err(parser.error("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let result = parser.value(0)?;
    parser.whitespace();
    if parser.offset != text.len() {
        return Err(parser.error("Extra data", parser.offset));
    }
    Ok(result)
}

struct Parser<'a> {
    text: &'a str,
    offset: usize,
}

impl Parser<'_> {
    fn error(&self, message: &str, position: usize) -> String {
        let before = &self.text[..position];
        let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
        let column = before.rsplit('\n').next().unwrap_or("").chars().count() + 1;
        format!(
            "{message}: line {line} column {column} (char {})",
            before.chars().count()
        )
    }

    fn whitespace(&mut self) {
        while self.peek().is_some_and(|b| b" \t\r\n".contains(&b)) {
            self.offset += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.offset).copied()
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        self.whitespace();
        if depth > 990 {
            return Err("maximum recursion depth exceeded while decoding a JSON object from a unicode string".into());
        }
        match self.peek() {
            Some(b'"') => self.string().map(Value::String),
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            _ => {
                for (token, value) in [
                    ("null", Value::Null),
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                    ("NaN", Value::Bool(false)),
                    ("Infinity", Value::Bool(false)),
                    ("-Infinity", Value::Bool(false)),
                ] {
                    if self.text[self.offset..].starts_with(token) {
                        self.offset += token.len();
                        return Ok(value);
                    }
                }
                self.number()
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, String> {
        self.offset += 1;
        self.whitespace();
        let mut object = Map::new();
        if self.peek() == Some(b'}') {
            self.offset += 1;
            return Ok(Value::Object(object));
        }
        loop {
            self.whitespace();
            if self.peek() != Some(b'"') {
                return Err(self.error(
                    "Expecting property name enclosed in double quotes",
                    self.offset,
                ));
            }
            let key = self.string()?;
            self.whitespace();
            if self.peek() != Some(b':') {
                return Err(self.error("Expecting ':' delimiter", self.offset));
            }
            self.offset += 1;
            object.insert(key, self.value(depth)?);
            self.whitespace();
            match self.peek() {
                Some(b'}') => {
                    self.offset += 1;
                    return Ok(Value::Object(object));
                }
                Some(b',') => self.offset += 1,
                _ => return Err(self.error("Expecting ',' delimiter", self.offset)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.offset += 1;
        self.whitespace();
        let mut array = vec![];
        if self.peek() == Some(b']') {
            self.offset += 1;
            return Ok(Value::Array(array));
        }
        loop {
            array.push(self.value(depth)?);
            self.whitespace();
            match self.peek() {
                Some(b']') => {
                    self.offset += 1;
                    return Ok(Value::Array(array));
                }
                Some(b',') => self.offset += 1,
                _ => return Err(self.error("Expecting ',' delimiter", self.offset)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        let start = self.offset;
        self.offset += 1;
        let mut value = String::new();
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    self.offset += 1;
                    return Ok(value);
                }
                b'\\' => self.escape(&mut value, start)?,
                0..=31 => return Err(self.error("Invalid control character at", self.offset)),
                _ => {
                    let ch = self.text[self.offset..].chars().next().unwrap();
                    self.offset += ch.len_utf8();
                    value.push(ch);
                }
            }
        }
        Err(self.error("Unterminated string starting at", start))
    }

    fn escape(&mut self, value: &mut String, start: usize) -> Result<(), String> {
        let slash = self.offset;
        self.offset += 1;
        let escaped = match self.peek() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                let mut code = self.hex4()?;
                if (0xd800..=0xdbff).contains(&code) && self.text[self.offset..].starts_with("\\u")
                {
                    let saved = self.offset;
                    self.offset += 1;
                    if let Ok(low) = self.hex4() {
                        if (0xdc00..=0xdfff).contains(&low) {
                            code = 0x10000 + ((code - 0xd800) << 10) + low - 0xdc00;
                        } else {
                            self.offset = saved;
                        }
                    } else {
                        self.offset = saved;
                    }
                }
                // Одинокие суррогаты Python допускает; ни одно допустимое
                // имя/версия P34 их не содержит. Они остаются не ASCII.
                value.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                return Ok(());
            }
            Some(_) => return Err(self.error("Invalid \\escape", slash)),
            None => return Err(self.error("Unterminated string starting at", start)),
        };
        value.push(escaped);
        self.offset += 1;
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let start = self.offset;
        self.offset += 1;
        let digits = self.text.as_bytes().get(self.offset..self.offset + 4);
        if let Some(digits) = digits.filter(|d| d.iter().all(u8::is_ascii_hexdigit)) {
            let code = u32::from_str_radix(std::str::from_utf8(digits).unwrap(), 16).unwrap();
            self.offset += 4;
            Ok(code)
        } else {
            Err(self.error("Invalid \\uXXXX escape", start))
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.offset;
        if self.peek() == Some(b'-') {
            self.offset += 1;
        }
        let digits = self.offset;
        match self.peek() {
            Some(b'0') => self.offset += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.offset += 1;
                }
            }
            _ => return Err(self.error("Expecting value", start)),
        }
        let integer_digits = self.offset - digits;
        let mut float = false;
        if self.peek() == Some(b'.') {
            let saved = self.offset;
            self.offset += 1;
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                float = true;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.offset += 1;
                }
            } else {
                self.offset = saved;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let saved = self.offset;
            self.offset += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.offset += 1;
            }
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                float = true;
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.offset += 1;
                }
            } else {
                self.offset = saved;
            }
        }
        if !float && integer_digits > 4300 {
            return Err(format!("Exceeds the limit (4300 digits) for integer string conversion: value has {integer_digits} digits; use sys.set_int_max_str_digits() to increase the limit"));
        }
        Ok(Value::Bool(false))
    }
}
