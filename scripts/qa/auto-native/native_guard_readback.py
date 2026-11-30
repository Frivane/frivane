"""Non-authorizing nft kernel readback primitive for a future installed collector.

This module never applies nft policy, starts capture, emits an ACK, or grants an
AUTO phase. A protected installed supervisor must supply the policy digest and
independently witness a real packet before this diagnostic can contribute to an
ACK. Caller-controlled JSON/digests are never authority.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

MAX_JSON = 1 << 20
TABLE = "aegis_device_guard"


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate nft JSON key")
        result[key] = value
    return result


def _read(data: bytes) -> dict:
    if not 0 < len(data) <= MAX_JSON:
        raise ValueError("unbounded or empty nft readback")
    value = json.loads(data, object_pairs_hook=_unique)
    if type(value) is not dict or set(value) != {"nftables"} or type(value["nftables"]) is not list:
        raise ValueError("invalid nft top level")
    return value


def _counter(rule: dict, chain: str) -> tuple[int, int] | None:
    if rule.get("family") != "inet" or rule.get("table") != TABLE or rule.get("chain") != chain:
        return None
    expr = rule.get("expr")
    if type(expr) is not list or len(expr) != 2:
        return None
    if type(expr[0]) is not dict or set(expr[0]) != {"counter"} or expr[1] != {"drop": None}:
        return None
    counts = expr[0]["counter"]
    if type(counts) is not dict or set(counts) != {"packets", "bytes"}:
        return None
    packets, size = counts["packets"], counts["bytes"]
    if type(packets) is not int or type(size) is not int or packets < 0 or size < 0:
        raise ValueError("invalid kernel counter")
    return packets, size


def _projection(value: dict) -> tuple[bytes, dict[str, tuple[int, int]]]:
    records = value["nftables"]
    tables, chains, drops, projected = [], {}, {}, []
    for item in records:
        if type(item) is not dict or len(item) != 1:
            raise ValueError("invalid nft item")
        kind, body = next(iter(item.items()))
        if kind == "metainfo":
            continue
        if kind not in {"table", "chain", "rule"} or type(body) is not dict:
            raise ValueError("unexpected nft item")
        copy = dict(body)
        copy.pop("handle", None)  # kernel handle changes are not a policy change
        if kind == "table":
            tables.append(body)
        elif kind == "chain":
            name = body.get("name")
            if name in chains:
                raise ValueError("duplicate chain")
            chains[name] = body
        else:
            if body.get("family") != "inet" or body.get("table") != TABLE or body.get("chain") not in {"incoming", "output", "forward", "postroute"}:
                raise ValueError("rule outside owned guard chains")
            for name in ("output", "forward", "postroute"):
                found = _counter(body, name)
                if found is not None:
                    if name in drops:
                        raise ValueError("duplicate terminal drop")
                    drops[name] = found
            expressions = copy.get("expr")
            if type(expressions) is not list:
                raise ValueError("invalid rule expressions")
            clean = []
            for expression in expressions:
                if type(expression) is not dict or len(expression) != 1:
                    raise ValueError("invalid rule expression")
                if "counter" in expression:
                    counter = expression["counter"]
                    if type(counter) is not dict or set(counter) != {"packets", "bytes"}:
                        raise ValueError("unknown counter schema")
                    if any(type(counter[key]) is not int or counter[key] < 0 for key in ("packets", "bytes")):
                        raise ValueError("invalid kernel counter")
                    clean.append({"counter": {"packets": 0, "bytes": 0}})
                else:
                    clean.append(expression)
            copy["expr"] = clean
        projected.append({kind: copy})
    if len(tables) != 1 or tables[0].get("family") != "inet" or tables[0].get("name") != TABLE:
        raise ValueError("wrong table")
    if set(chains) != {"incoming", "output", "forward", "postroute"}:
        raise ValueError("wrong chains")
    for name, hook, priority, policy in (
        ("incoming", "prerouting", -190, "accept"),
        ("output", "output", 2147483647, "drop"),
        ("forward", "forward", 10, "drop"),
        ("postroute", "postrouting", 2147483647, "drop"),
    ):
        c = chains[name]
        if any(c.get(key) != expected for key, expected in (
            ("family", "inet"), ("table", TABLE), ("hook", hook),
            ("prio", priority), ("policy", policy),
        )):
            raise ValueError("chain policy changed")
    if set(drops) != {"output", "forward", "postroute"}:
        raise ValueError("terminal drop counter missing")
    projection = json.dumps(projected, sort_keys=True, separators=(",", ":")).encode()
    return projection, drops


@dataclass(frozen=True)
class DiagnosticReadback:
    policy_sha256: str
    output_drop_delta: int
    forward_drop_delta: int
    # No ACK or authorization field: independent packet and process witnesses
    # are not available to this parser.


@dataclass(frozen=True)
class DiagnosticDropHandles:
    output: int
    forward: int
    # Handles are reported by nft JSON. They are not a packet trace or ACK.


def reported_terminal_drop_handles(raw: bytes) -> DiagnosticDropHandles:
    """Require unique, terminal counter+DROP handles in reported guard JSON.

    This does not authenticate the reporting executable, installed generation,
    challenged packet, or sink. A caller must never treat it as a deny ACK.
    """
    value = _read(raw)
    _projection(value)  # Reject changed guard shape before extracting handles.
    last = {}
    handles = set()
    for item in value["nftables"]:
        if "rule" not in item:
            continue
        rule = item["rule"]
        handle = rule.get("handle")
        if type(handle) is not int or handle <= 0 or handle in handles:
            raise ValueError("missing or duplicate nft rule handle")
        handles.add(handle)
        chain = rule["chain"]
        last[chain] = rule
    result = {}
    for chain in ("output", "forward", "postroute"):
        rule = last.get(chain)
        if rule is None or _counter(rule, chain) is None:
            raise ValueError("persistent drop is not terminal")
        result[chain] = rule["handle"]
    return DiagnosticDropHandles(result["output"], result["forward"])


def compare_kernel_readbacks(before: bytes, after: bytes, expected_policy_sha256: str) -> DiagnosticReadback:
    if len(expected_policy_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in expected_policy_sha256):
        raise ValueError("invalid protected policy digest")
    a, ac = _projection(_read(before))
    b, bc = _projection(_read(after))
    digest = hashlib.sha256(a).hexdigest()
    if a != b or digest != expected_policy_sha256:
        raise ValueError("native policy changed or differs from protected expectation")
    if any(bc[name][0] < ac[name][0] or bc[name][1] < ac[name][1] for name in ac):
        raise ValueError("counter reset or rollback")
    return DiagnosticReadback(digest, bc["output"][0] - ac["output"][0], bc["forward"][0] - ac["forward"][0])
