//! Лабораторное разбиение первой TLS-записи ClientHello.
//!
//! Смещения считаются от начала содержимого записи, без пяти байтов заголовка.
//! N = boundaries.len() + 1; пустые границы означают тождество после проверки.
//! Handshake не меняется: новые заголовки вставляются только на уровне записей.
//! Разрез разрешён внутри заголовка handshake и внутри SNI. Остаток входного
//! буфера сохраняется буквально и не разбирается (он может быть неполным).
//!
//! Принимается одна полная незашифрованная запись с одним ClientHello.
//! Проверяется формат заголовков, но не семантика тела ClientHello. Уже
//! разделённый между записями или TCP-буферами ClientHello нужно сначала собрать.
//! Здесь нет IP-фрагментации, TCP-сегментации, сокетов и коррекции sequence/ACK.

use std::fmt;

const HEADER: usize = 5;
const MAX_PLAINTEXT: usize = 16384;
pub const MAX_RECORDS: usize = 16;
pub const MAX_INPUT_BYTES: usize = 65536;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SplitError {
    #[error("TLS record split: input exceeds 65536 bytes")]
    InputTooLarge,
    #[error("TLS record split: truncated first record")]
    Truncated,
    #[error("TLS record split: expected plaintext handshake record version 0301..0303")]
    RecordType,
    #[error("TLS record split: record length must be 1..=16384")]
    RecordLength,
    #[error("TLS record split: expected one complete ClientHello handshake")]
    Handshake,
    #[error("TLS record split: boundaries must strictly increase inside the first record payload")]
    Boundaries,
    #[error("TLS record split: at most 16 records are allowed")]
    TooManyRecords,
}

/// Проверенный план с неизменяемыми границами. Длина конкретной записи
/// проверяется отдельно при применении; смещения никогда не округляются.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitPlan {
    boundaries: Vec<usize>,
}

impl SplitPlan {
    pub fn new(boundaries: Vec<usize>) -> Result<Self, SplitError> {
        if boundaries.len() >= MAX_RECORDS {
            return Err(SplitError::TooManyRecords);
        }
        let mut previous = 0;
        for &boundary in &boundaries {
            if boundary <= previous || boundary >= MAX_PLAINTEXT {
                return Err(SplitError::Boundaries);
            }
            previous = boundary;
        }
        Ok(Self { boundaries })
    }

    pub fn record_count(&self) -> usize {
        self.boundaries.len() + 1
    }

    /// Явный байтовый API возвращает причину отказа. Вход не изменяется,
    /// частичный результат при ошибке не возвращается.
    pub fn split(&self, input: &[u8]) -> Result<Vec<u8>, SplitError> {
        let payload = first_payload(input)?;
        if self.boundaries.last().is_some_and(|&n| n >= payload.len()) {
            return Err(SplitError::Boundaries);
        }
        let mut out = Vec::with_capacity(input.len() + HEADER * self.boundaries.len());
        let mut start = 0;
        for end in self.boundaries.iter().copied().chain([payload.len()]) {
            out.extend_from_slice(&input[..3]);
            out.extend_from_slice(&((end - start) as u16).to_be_bytes());
            out.extend_from_slice(&payload[start..end]);
            start = end;
        }
        out.extend_from_slice(&input[HEADER + payload.len()..]);
        Ok(out)
    }

    /// Тело DSL: `2:56:61`; пустая строка означает одну запись.
    pub(crate) fn parse(body: &str) -> crate::Result<Self> {
        let mut boundaries = Vec::new();
        if !body.trim().is_empty() {
            for value in body.split(':') {
                if boundaries.len() >= MAX_RECORDS - 1 {
                    return Err(crate::Error::Syntax(SplitError::TooManyRecords.to_string()));
                }
                boundaries.push(value.trim().parse::<usize>().map_err(|_| {
                    crate::Error::Syntax("TLS record split: expected unsigned byte offset".into())
                })?);
            }
        }
        Self::new(boundaries).map_err(|error| crate::Error::Syntax(error.to_string()))
    }
}

fn first_payload(input: &[u8]) -> Result<&[u8], SplitError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(SplitError::InputTooLarge);
    }
    let header = input.get(..HEADER).ok_or(SplitError::Truncated)?;
    if header[0] != 22 || header[1] != 3 || !(1..=3).contains(&header[2]) {
        return Err(SplitError::RecordType);
    }
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if !(1..=MAX_PLAINTEXT).contains(&length) {
        return Err(SplitError::RecordLength);
    }
    let payload = input
        .get(HEADER..HEADER + length)
        .ok_or(SplitError::Truncated)?;
    if payload.len() < 4 || payload[0] != 1 {
        return Err(SplitError::Handshake);
    }
    let handshake_length =
        (usize::from(payload[1]) << 16) | (usize::from(payload[2]) << 8) | usize::from(payload[3]);
    if handshake_length != payload.len() - 4 {
        return Err(SplitError::Handshake);
    }
    Ok(payload)
}

impl fmt::Display for SplitPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, boundary) in self.boundaries.iter().enumerate() {
            if index != 0 {
                write!(f, ":")?;
            }
            write!(f, "{boundary}")?;
        }
        Ok(())
    }
}
