#!/usr/bin/env python3
"""Substitutions the libstdc++ watchdog must reject.

Independent review inserted one line into aegis_explicit_extension_order and
kept three of them green. Those three are function-local statics whose
initializer does not contain a call, the same pattern that emits
__cxa_guard_acquire / __cxa_guard_release. This runner requires all 18
insertions, plus two variants of each miss. Controls are forms that stay
linkable without libstdc++ and must stay green.

  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/review_mutations.py

Exit 0 when every required insertion is red and every control is green.
Exit 1 otherwise. No cargo and no rustc.
"""

import sys
from pathlib import Path

# python3 -I does not put the script directory on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check

# The 18 insertions. The last three stayed green before this round.
REVIEW = (
    "std::deque<unsigned> aegis_probe;",
    "std::map<int, int> aegis_probe;",
    "std::shared_ptr<int> aegis_probe;",
    "std::make_unique<int>(1);",
    "std::basic_string<char> aegis_probe;",
    "std::list<int> aegis_probe;",
    "std::set<int> aegis_probe;",
    "std::unique_ptr<int> aegis_probe;",
    "std::pmr::vector<int> aegis_probe;",
    "try { int aegis_probe = 0; } catch (int) {}",
    "int *aegis_probe = new (std::nothrow) int(1);",
    "delete[] aegis_probe;",
    "::operator new(4);",
    "static thread_local int aegis_probe = 0;",
    "static int aegis_probe = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);",
    "static int aegis_probe = g_aegis_key_share_index;",
    "static int aegis_probe = (g_aegis_key_share_index);",
    "static Array<uint16_t> aegis_probe;",
)

# Two variants of each of the three misses, in the same order.
VARIANTS = (
    "static const int aegis_probe = g_aegis_key_share_index;",
    "static int aegis_probe = g_aegis_key_share_index + 0;",
    "static int aegis_probe = ((g_aegis_key_share_index));",
    "static int aegis_probe = ( g_aegis_key_share_index );",
    "static Array<uint16_t> aegis_probe{};",
    "static const Array<uint8_t> aegis_probe;",
)

# Same class, so a later substitution of this shape cannot go green.
EXTRA = (
    "static int aegis_probe{g_aegis_key_share_index};",
    "static int aegis_probe = *&g_aegis_key_share_index;",
    "static GrowableArray<uint16_t> aegis_probe;",
)

# Constant initializers, pointers, and header-only names. Must stay green.
CONTROLS = (
    "static const int aegis_probe = 1;",
    "static const int aegis_probe = (1);",
    "static int aegis_probe = -1;",
    "static int aegis_probe;",
    "static bool aegis_probe = false;",
    "static const uint8_t aegis_probe[] = {0};",
    "static const uint8_t aegis_probe[] = {SSL3_MT_CCS};",
    "static const int aegis_probe = kECHConfigVersion;",
    "static const uint8_t aegis_probe[] = {kECHConfigVersion >> 8, kECHConfigVersion & 0xff};",
    "static const int aegis_probe[] = {NID_X9_62_prime256v1};",
    "static Array<uint16_t> *aegis_probe;",
    "static int *aegis_probe = &g_aegis_key_share_index;",
    "static CRYPTO_once_t aegis_probe = CRYPTO_ONCE_INIT;",
    "// std::vector<int> aegis_probe;",
    "auto aegis_probe = std::move(outer);",
    "auto *aegis_probe = static_cast<int *>(pointer);",
)


def extension_entry():
    entries, _rust = check.iter_patches(check.read_worktree)
    by_path = {entry["path"]: entry for entry in entries}
    entry = by_path.get(check.EXT)
    if entry is None or entry.get("upstream") is None:
        raise SystemExit(f"missing scanned patch: {check.EXT}")
    return entry


def findings_for(entry, line):
    item = check.probe("probe", line)
    if entry["current"].count(item["old"]) != 1:
        raise SystemExit("order anchor not found exactly once")
    # This control names a constant from encrypted_client_hello.cc, rather
    # than a header included by extensions.cc. Supply its actual declaration.
    context = "constexpr uint16_t kECHConfigVersion = 0xfe0d;\n"
    mutated = context + entry["current"].replace(item["old"], item["new"], 1)
    if mutated == entry["current"]:
        raise SystemExit("insertion did nothing")
    return check.patch_findings(mutated, entry["upstream"])


def missed(entry, lines):
    pending = []
    for line in lines:
        if not findings_for(entry, line):
            pending.append(line)
    return pending


def flagged(entry, lines):
    pending = []
    for line in lines:
        found = findings_for(entry, line)
        if found:
            kinds = ",".join(sorted({item["kind"] for item in found}))
            pending.append(f"{line} [{kinds}]")
    return pending


def main():
    entry = extension_entry()
    review_missed = missed(entry, REVIEW)
    variant_missed = missed(entry, VARIANTS)
    extra_missed = missed(entry, EXTRA)
    control_hits = flagged(entry, CONTROLS)
    review_caught = len(REVIEW) - len(review_missed)
    variant_caught = len(VARIANTS) - len(variant_missed)
    extra_caught = len(EXTRA) - len(extra_missed)
    print(f"review substitutions: {review_caught} of {len(REVIEW)} caught")
    print(f"variants: {variant_caught} of {len(VARIANTS)} caught")
    print(f"extra forms: {extra_caught} of {len(EXTRA)} caught")
    print(f"controls flagged: {len(control_hits)}")
    for line in review_missed:
        print(f"missed review: {line}")
    for line in variant_missed:
        print(f"missed variant: {line}")
    for line in extra_missed:
        print(f"missed extra: {line}")
    for line in control_hits:
        print(f"control flagged: {line}")
    if review_missed or variant_missed or extra_missed or control_hits:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
