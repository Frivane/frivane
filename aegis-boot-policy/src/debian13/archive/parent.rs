//! Запасной init не должен превращать отказ локальной загрузки в shell.
use super::super::error::{need, refuse, Result};

pub(super) fn close_fallback(text: String) -> Result<String> {
    let start = "# Check init is really there\n";
    let end = "maybe_break init\n";
    need(
        text.matches(start).count() == 1 && text.matches(end).count() == 1,
        "archive_parent",
    )?;
    let first = text.find(start).ok_or_else(|| refuse("archive_parent"))?;
    let last = text.find(end).ok_or_else(|| refuse("archive_parent"))?;
    need(first < last, "archive_parent")?;
    let strict = "# Единственная цель уже проверена поздним Rust gate.\n[ \"${init}\" = /sbin/init ] || aegis_debian13_hold\nvalidate_init /sbin/init || aegis_debian13_hold\n\n";
    Ok(format!("{}{strict}{}", &text[..first], &text[last..]))
}
