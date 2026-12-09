#!/usr/bin/env python3
"""Compare native-probe captures with the Safari profile and URLSession fixtures.

QA only. Usage: python3 -I -B analyze.py <capture dir with one subdir per mode>
Prints, per mode, how each ClientHello and QUIC first flight differs from the
URLSession/Safari 26.3.1 fixtures (field by field, extension order included).
"""
import json
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "scripts/qa/safari-fixtures"))
import wire_quic  # noqa: E402
import wire_tls as tls  # noqa: E402


def fields(hello):
    """Comparable content of one ClientHello; absent extensions are None."""
    e = tls.ext_map(hello)

    def get(code, fn):
        return fn(e[code]) if code in e else None

    return {
        "ciphers": tls.strip_grease(hello["ciphers"]),
        "groups": get(0x000A, lambda b: tls.strip_grease(tls.u16_list(b))),
        "key_shares": get(0x0033, lambda b: [g for g, _ in tls.key_shares(b) if not tls.is_grease(g)]),
        "sigalgs": get(0x000D, tls.u16_list),
        "alpn": get(0x0010, tls.alpn_list),
        "versions": get(0x002B, lambda b: tls.strip_grease(tls.versions_list(b))),
        "cert_compression": get(0x001B, tls.cert_compression),
        "status_request": get(0x0005, lambda b: b.hex()),
        "grease_cipher": tls.is_grease(hello["ciphers"][0]),
        "session_id_len": hello["session_id_len"],
    }


def reference(kind):
    """The same fields from the first URLSession fixture record of `kind`."""
    fix = REPO / "aegis-family-safari/fixtures"
    if kind == "tcp":
        line = next(l for l in (fix / "apple-urlsession-26.3.1-tcp-clienthellos.hex").read_text().splitlines()
                    if l and not l.startswith("#"))
        return tls.parse_client_hello_record(bytes.fromhex(line))
    line = next(l for l in (fix / "apple-urlsession-26.3.1-quic-clienthellos.hex").read_text().splitlines()
                if l and not l.startswith("#"))
    return tls.parse_client_hello_message(bytes.fromhex(line))


def diff_against(hello, ref):
    mine, theirs = fields(hello), fields(ref)
    out = ["%s: %s != urlsession %s" % (k, mine[k], theirs[k]) for k in mine if mine[k] != theirs[k]]
    order = [t for t in tls.order_tokens(hello)]
    ref_order = [t for t in tls.order_tokens(ref)
                 if 0x0000 in tls.ext_map(hello) or t != "0x0000"]
    if order != ref_order:
        out.append("order: %s != urlsession %s" % (order, ref_order))
    return out


def compare_tcp(profile, path):
    hello = tls.parse_client_hello_record(path.read_bytes())
    sni = 0x0000 in tls.ext_map(hello)
    return {"sni": sni, "ja4": tls.ja4(hello), "len": hello["handshake_len"],
            "order": tls.order_tokens(hello), "diffs": diff_against(hello, reference("tcp"))}


def compare_quic(profile, grams):
    opened = [wire_quic.open_datagram(g) for g in grams]
    by_dcid = {}
    for dg in opened:
        for packet in dg["packets"]:
            by_dcid.setdefault(packet["dcid"], []).append(dg)
    results = []
    for dcid, dgs in by_dcid.items():
        try:
            hello = tls.parse_client_hello_message(wire_quic.reassemble_crypto(dgs))
        except ValueError as err:
            results.append({"dcid": dcid, "error": str(err)})
            continue
        sni = 0x0000 in tls.ext_map(hello)
        params = wire_quic.parse_transport_parameters(tls.ext_map(hello)[0x0039])
        packet = dgs[0]["packets"][0]
        results.append({
            "sni": sni, "ja4": tls.ja4(hello, "q"), "dcid_len": len(bytes.fromhex(dcid)),
            "scid_len": packet["scid_len"], "pn": packet["pn"], "datagram": dgs[0]["bytes"],
            "datagrams": len(dgs), "frames": [f["t"] for f in packet["frames"]],
            "tp": [("0x%x" % p, b.hex()) for p, b in params],
            "diffs": diff_against(hello, reference("quic"))})
    return results


def main():
    root = Path(sys.argv[1])
    profile = tomllib.loads((REPO / "aegis-family-safari/profiles/safari-26.3.1.toml").read_text())
    out = {}
    for mode in sorted(p for p in root.iterdir() if p.is_dir()):
        tcp = [compare_tcp(profile, p) for p in sorted(mode.glob("tcp-clienthello-*.bin"))]
        grams = [p.read_bytes() for p in sorted(mode.glob("udp-*.bin"))]
        out[mode.name] = {"tcp": tcp, "quic": compare_quic(profile, grams) if grams else []}
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
