"""Owner/expiry/reason reviews of the public source tree exceptions (schema /2).

Loaded by check-public-source-tree.py next to it; moved out of that file
unchanged under the source-size rule (CONTRIBUTING.md, "Source size"). The
caller passes `bad`, the factory of its static invalid-reviewed-exceptions
GateError, so every refusal here keeps that exact class and text.
"""

from datetime import datetime, timedelta, timezone
import re


def unique_object(pairs):
    """Reject duplicate JSON keys at every depth, never echo private keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate-json-key")
        result[key] = value
    return result


def exception_review(entry, now, bad):
    """Real owners/reasons are supplied by humans, never manufactured here."""
    if not isinstance(entry, dict) or set(entry) != {"owner", "expiry", "reason"}:
        raise bad()
    for field, maximum in (("owner", 512), ("reason", 4096)):
        item = entry[field]
        if (not isinstance(item, str) or not 0 < len(item) <= maximum or item != item.strip()
                or any(ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in item)):
            raise bad()
    reason = " ".join(re.findall(r"\w+", entry["reason"].casefold()))
    if (len(reason) < 32 or reason in {
            "reviewed exception for this selector", "temporary exception pending review",
            "approved for public export", "approved exception for public source export"}
            or set(reason.split()) & {"todo", "tbd", "changeme", "placeholder"}):
        raise bad()
    expiry = entry["expiry"]
    if not isinstance(expiry, str) or re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", expiry) is None:
        raise bad()
    try:
        deadline = datetime.strptime(expiry, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise bad() from None
    # A conservative 365-day window at validation/publication time, not an
    # invented original review date. Fixed expiry is never renewed by a run.
    if deadline <= now or deadline - now > timedelta(days=365):
        raise bad()
    return reason


def check_reviews(reviews, review_sections, ipv4, approved_domains, sections, now, bad):
    """Every exception selector, approved domains included, has exactly one review."""
    if not isinstance(reviews, dict) or set(reviews) != review_sections:
        raise bad()
    expected = {"approved_ipv4": set(ipv4), "approved_domains": set(approved_domains)}
    expected.update({name: set(section) for name, section in sections.items()})
    now = datetime.now(timezone.utc) if now is None else now
    reasons = set()
    for name, selectors in expected.items():
        if not isinstance(reviews[name], dict) or set(reviews[name]) != selectors:
            raise bad()
        for entry in reviews[name].values():
            reason = exception_review(entry, now, bad)
            if reason in reasons:
                raise bad()
            reasons.add(reason)
