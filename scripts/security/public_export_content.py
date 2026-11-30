"""Build-time export content gate using the verifier's bounded decoders."""


def failure(path, data, denylist, gate, entries_hit):
    """Return one content-free refusal record, or None for admissible bytes."""
    fleet_findings = gate._fleet_boundary.classes(data, denylist)
    try:
        denied = gate._denylisted_bytes(data, denylist)
    except gate.GateError:
        return {"class": "unreadable-compressed-binary", "path": path}
    if fleet_findings & {
        'zip-unreadable-or-oversized', 'gzip-unreadable-or-oversized',
        'base64-unreadable-or-oversized', 'nested-unreadable-or-oversized',
        'unsupported-nested-container', 'text-unreadable-or-oversized',
    }:
        return {"class": "unreadable-compressed-binary", "path": path}
    if entries_hit or denied or fleet_findings & {
        'private-fleet-value', 'private-pcap-address',
        'private-binary-address', 'private-address-literal',
    }:
        return {"class": "denylist-content-match", "path": path, "entries": entries_hit}
    return None
