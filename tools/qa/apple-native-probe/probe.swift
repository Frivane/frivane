// Apple native-stack fingerprint probe (closed QA, not shipped).
//
// Opens TLS-over-TCP and QUIC connections with Network.framework to a
// loopback capture listener and reports what the app could observe. The
// certificate check is disabled in this probe only (fingerprint probe, not a
// product connection). No trust store, keychain or system setting is touched.
//
// Usage: probe <mode> <host> <port> <count> [alpn,...]
//   mode: tls-default | tls-alpn | tls-tuned | tls13-only | quic | quic-tuned
// Prints one JSON line per connection.
import Foundation
import Network
import Security

func tlsOptions(_ mode: String, alpn: [String]) -> NWProtocolTLS.Options {
    let tls = NWProtocolTLS.Options()
    let sec = tls.securityProtocolOptions
    if mode != "tls-default" {
        for proto in alpn { sec_protocol_options_add_tls_application_protocol(sec, proto) }
    }
    if mode == "tls13-only" {
        // Shows the app can change the hello: TLS 1.3 only, one suite.
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(sec, .TLSv13)
        sec_protocol_options_append_tls_ciphersuite(sec, .AES_128_GCM_SHA256)
    }
    if mode == "tls-tuned" {
        // What CFNetwork might set: OCSP, SCT, TLS 1.2..1.3, no tickets.
        sec_protocol_options_set_tls_ocsp_enabled(sec, true)
        sec_protocol_options_set_tls_sct_enabled(sec, true)
        sec_protocol_options_set_min_tls_protocol_version(sec, .TLSv12)
        sec_protocol_options_set_max_tls_protocol_version(sec, .TLSv13)
        sec_protocol_options_set_tls_tickets_enabled(sec, false)
    }
    // Probe only: accept the listener's self-signed certificate.
    sec_protocol_options_set_verify_block(sec, { _, _, complete in complete(true) },
                                          DispatchQueue.global())
    return tls
}

func report(_ fields: [String: Any]) {
    let data = try! JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys])
    print(String(data: data, encoding: .utf8)!)
    fflush(stdout)
}

func negotiatedAlpn(_ conn: NWConnection, quic: Bool) -> String? {
    let def: NWProtocolDefinition = quic ? NWProtocolQUIC.definition : NWProtocolTLS.definition
    guard let meta = conn.metadata(definition: def) else { return nil }
    let sec: sec_protocol_metadata_t
    if quic, let q = meta as? NWProtocolQUIC.Metadata { sec = q.securityProtocolMetadata }
    else if let t = meta as? NWProtocolTLS.Metadata { sec = t.securityProtocolMetadata }
    else { return nil }
    guard let p = sec_protocol_metadata_copy_negotiated_protocol(sec) else { return nil }
    return String(cString: p)
}

func runOne(mode: String, host: String, port: UInt16, alpn: [String], index: Int) {
    let params: NWParameters
    let quic = mode.hasPrefix("quic")
    if quic {
        let q = NWProtocolQUIC.Options(alpn: alpn.isEmpty ? ["h3"] : alpn)
        if mode == "quic-tuned" {
            // URLSession's measured values; 0 asks the stack to omit a limit.
            q.idleTimeout = 0
            q.initialMaxStreamsBidirectional = 0
            q.initialMaxStreamsUnidirectional = 8
            q.initialMaxData = 16777216
            q.initialMaxStreamDataBidirectionalLocal = 2097152
            q.initialMaxStreamDataBidirectionalRemote = 2097152
            q.initialMaxStreamDataUnidirectional = 2097152
        }
        sec_protocol_options_set_verify_block(q.securityProtocolOptions,
            { _, _, complete in complete(true) }, DispatchQueue.global())
        params = NWParameters(quic: q)
    } else {
        params = NWParameters(tls: tlsOptions(mode, alpn: alpn), tcp: NWProtocolTCP.Options())
    }
    let conn = NWConnection(host: NWEndpoint.Host(host),
                            port: NWEndpoint.Port(rawValue: port)!, using: params)
    let done = DispatchSemaphore(value: 0)
    var finished = false
    conn.stateUpdateHandler = { state in
        switch state {
        case .ready:
            let proto = negotiatedAlpn(conn, quic: quic)
            if quic {
                report(["i": index, "mode": mode, "state": "ready", "alpn": proto ?? ""])
                if !finished { finished = true; conn.cancel(); done.signal() }
                return
            }
            // Our own bytes after TLS: an HTTP/2 client preface.
            let preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".data(using: .ascii)!
            conn.send(content: preface, completion: .contentProcessed({ err in
                conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, rerr in
                    report(["i": index, "mode": mode, "state": "ready", "alpn": proto ?? "",
                            "sent_preface": err == nil,
                            "echo": data.map { String(decoding: $0, as: UTF8.self) } ?? "",
                            "recv_error": rerr.map { "\($0)" } ?? ""])
                    if !finished { finished = true; conn.cancel(); done.signal() }
                }
            }))
        case .failed(let err), .waiting(let err):
            report(["i": index, "mode": mode, "state": "failed", "error": "\(err)"])
            if !finished { finished = true; conn.cancel(); done.signal() }
        default:
            break
        }
    }
    conn.start(queue: DispatchQueue(label: "probe"))
    if done.wait(timeout: .now() + (quic ? 3 : 8)) == .timedOut {
        report(["i": index, "mode": mode, "state": "timeout"])
        conn.cancel()
    }
}

let args = CommandLine.arguments
guard args.count >= 5, let port = UInt16(args[3]), let count = Int(args[4]) else {
    FileHandle.standardError.write("usage: probe <mode> <host> <port> <count> [alpn,...]\n".data(using: .utf8)!)
    exit(2)
}
let alpn = args.count > 5 ? args[5].split(separator: ",").map(String.init) : []
for i in 1...count {
    runOne(mode: args[1], host: args[2], port: port, alpn: alpn, index: i)
}
