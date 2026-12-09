#!/usr/bin/env python3
"""Write native-probe fixtures (marked "nw_connection, probe") with provenance.

QA only: python3 -I -B fixtures.py <capture dir> <analysis.json> <out dir>
Not Safari measurements; never written into a Safari profile.
"""
import hashlib
import json
import sys
from pathlib import Path

HEADER = [
    "nw_connection / nw_quic PROBE, not Safari: Network.framework client",
    "(tools/qa/apple-native-probe/probe.swift), macOS 26.5.2 host, SDK 26.5, 2026-11-17,",
    "against a loopback listener without a certificate (sim_capture.py).",
    "Certificate check disabled in the probe only. One record per line, hex.",
]
SETS = {
    "tls-alpn": ("tcp-clienthello-*.bin", "nw-tls-alpn-h2-http11-tcp-clienthellos.hex",
                 "TLS over TCP, ALPN h2,http/1.1; 10 with SNI 'localhost', 10 by IPv4 loopback."),
    "tls-default": ("tcp-clienthello-*.bin", "nw-tls-default-tcp-clienthellos.hex",
                    "TLS over TCP, default options (no ALPN); 10 SNI, 10 by IP."),
    "tls-tuned": ("tcp-clienthello-*.bin", "nw-tls-tuned-tcp-clienthellos.hex",
                  "ALPN h2,http/1.1 + OCSP, SCT on, TLS 1.2-1.3, tickets off; 10 SNI, 10 IP."),
    "tls13-only": ("tcp-clienthello-*.bin", "nw-tls13-only-tcp-clienthellos.hex",
                   "Control: TLS 1.3 only plus one appended suite; 5 with SNI."),
    "quic": ("udp-*.bin", "nw-quic-default-initial-datagrams.hex",
             "nw_quic, ALPN h3, default limits; first flight (two Initial datagrams) of each connection."),
    "quic-tuned": ("udp-*.bin", "nw-quic-tuned-initial-datagrams.hex",
                   "nw_quic, ALPN h3, URLSession's limits, idle and bidi set to 0."),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    cap, analysis, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    receipt = {"schema": "aegis_native_probe_provenance_v1", "kind": "nw_connection probe",
               "not_safari": True, "fixtures": []}
    for mode, (pattern, name, about) in SETS.items():
        files = sorted((cap / mode).glob(pattern))
        if pattern.startswith("udp"):
            # First flight only: the first two datagrams of each source port.
            ports = {e["file"]: e.get("src_port") for e in
                     json.loads((cap / mode / "manifest.json").read_text())["events"]}
            seen, kept = {}, []
            for path in files:
                port = ports.get(path.name)
                seen[port] = seen.get(port, 0) + 1
                if seen[port] <= 2:
                    kept.append(path)
            files = kept
        lines = ["# " + l for l in HEADER + [about]]
        sources = []
        for path in files:
            data = path.read_bytes()
            lines += ["# %s/%s" % (mode, path.name), data.hex()]
            sources.append({"file": "%s/%s" % (mode, path.name), "sha256": sha256(data)})
        text = "\n".join(lines) + "\n"
        (out / name).write_text(text, encoding="ascii")
        receipt["fixtures"].append({"fixture": name, "sha256": sha256(text.encode()),
                                    "records": len(files), "sources": sources})
    summary = json.loads(analysis.read_text())
    (out / "analysis.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
    receipt["analysis_sha256"] = sha256((out / "analysis.json").read_bytes())
    (out / "PROVENANCE.json").write_text(json.dumps(receipt, indent=1, sort_keys=True) + "\n")
    for item in receipt["fixtures"]:
        print(item["records"], item["fixture"])


if __name__ == "__main__":
    main()
