//! Every TCP socket the relay dials runs without Nagle. Chrome sets
//! TCP_NODELAY on each socket it opens, and so do common HTTPS servers and
//! reverse proxies. A relay hop that kept Nagle would coalesce small TLS,
//! HTTP/2 and WebSocket writes unlike them, and would hold each such flight
//! for the peer's delayed ACK: a decoy fallback that answers a probe late,
//! or an enrollment or SFU hop whose SETTINGS and WINDOW_UPDATE wait.
use std::io;
use tokio::net::{TcpStream, ToSocketAddrs};

/// Nagle off and Chrome's 45 second TCP keepalive, before the first byte.
/// A socket that refuses either option is not used.
pub(crate) fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    aegis_core::set_chrome_tcp_keepalive(stream)?;
    Ok(())
}

/// `TcpStream::connect` with Nagle off and Chrome's TCP keepalive before the
/// first byte is written. A socket that refuses either option is not used.
pub(crate) async fn connect(address: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let stream = TcpStream::connect(address).await?;
    prepare(&stream)?;
    Ok(stream)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};

    #[tokio::test]
    async fn dialed_socket_disables_nagle() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = super::connect(address).await.unwrap();
        assert!(stream.nodelay().unwrap());
        accepted.await.unwrap();
    }

    /// `source` without comment lines and `#[cfg(test)]` or
    /// `#[cfg(all(test, ...))]` modules. The sources are rustfmt-formatted, so
    /// an inline test module ends at the first line that is its own
    /// indentation followed by `}`.
    pub(crate) fn production(source: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let mut kept = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            let line = lines[index];
            if line.trim_start().starts_with("//") {
                index += 1;
                continue;
            }
            if line.trim() == "#[cfg(test)]" || line.trim().starts_with("#[cfg(all(test, ") {
                let mut next = index + 1;
                while next < lines.len() && lines[next].trim_start().starts_with("#[") {
                    next += 1;
                }
                let item = lines.get(next).copied().unwrap_or_default();
                let indent = &item[..item.len() - item.trim_start().len()];
                let declared = item
                    .trim()
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub ");
                if declared.starts_with("mod ") && declared.ends_with(';') {
                    index = next + 1;
                    continue;
                }
                if declared.starts_with("mod ") && declared.ends_with(" {") {
                    let close = format!("{indent}}}");
                    let end = lines[next + 1..]
                        .iter()
                        .position(|line| *line == close)
                        .expect("unclosed test module");
                    index = next + 1 + end + 1;
                    continue;
                }
            }
            kept.push(line);
            index += 1;
        }
        kept.join("\n")
    }

    pub(crate) fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, found);
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
    }

    /// A relay dial outside this module would keep Nagle unless its author
    /// remembered TCP_NODELAY. The accept loop sets it on every socket.
    #[test]
    fn relay_tcp_dials_and_accepts_disable_nagle() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        assert!(files.len() > 20, "server sources not found");
        let mut dials = Vec::new();
        for path in &files {
            let name = path.file_name().unwrap().to_string_lossy();
            if name == "tcp_nodelay.rs" || name.ends_with("tests.rs") || name.ends_with("_fuzz.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(path).unwrap();
            for pattern in ["TcpStream::connect", "TcpSocket::new"] {
                if production(&text).contains(pattern) {
                    dials.push(format!("{}: {pattern}", path.display()));
                }
            }
        }
        assert!(
            dials.is_empty(),
            "dials without tcp_nodelay::connect: {dials:?}"
        );
        let lib = std::fs::read_to_string(root.join("lib.rs")).unwrap();
        let accept = production(&lib);
        assert!(accept.contains("tcp_nodelay::prepare(&sock)"));
        let helper = std::fs::read_to_string(root.join("tcp_nodelay.rs")).unwrap();
        let body = production(&helper);
        assert!(body.contains("stream.set_nodelay(true)?"));
        assert!(body.contains("aegis_core::set_chrome_tcp_keepalive(stream)?"));
        let enrollment = std::fs::read_to_string(root.join("enrollment_service.rs")).unwrap();
        assert!(
            production(&enrollment).contains("tcp_nodelay::prepare(&socket)"),
            "enrollment accept leaves Nagle on"
        );
    }

    /// Every relay listener, not only the main accept loop and enrollment:
    /// a module that binds a `TcpListener` prepares each socket it accepts.
    /// The WebRTC broker's TLS signaling accept kept Nagle and the OS
    /// keepalive while the client dialed it with both set. The web-carrier
    /// listener in `carrier.rs` is accepted by `aegis_web_carrier::Server`,
    /// which turns Nagle off itself.
    #[test]
    fn every_relay_listener_prepares_accepted_sockets() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        let mut listeners = Vec::new();
        let mut unprepared = Vec::new();
        for path in &files {
            let name = path.file_name().unwrap().to_string_lossy();
            if name == "tcp_nodelay.rs" || name.ends_with("tests.rs") || name.ends_with("_fuzz.rs")
            {
                continue;
            }
            let text = production(&std::fs::read_to_string(path).unwrap());
            if !text.contains("TcpListener::bind(") {
                continue;
            }
            listeners.push(path.strip_prefix(&root).unwrap());
            if name == "carrier.rs" {
                assert!(
                    text.contains(".serve(listener,"),
                    "carrier.rs no longer hands its listener to the web carrier"
                );
                continue;
            }
            let accepts = text.matches("listener.accept()").count()
                + text.matches("self.tcp.accept()").count();
            // Enrollment also accepts HTTP/2 streams after its TCP socket
            // has been prepared. Keep that typed owner separate from TCP.
            let h2_accepts = if name == "enrollment_service.rs" {
                assert!(text.contains("let mut builder = h2::server::Builder::new();"));
                assert!(text.contains("builder.handshake(stream)"));
                text.matches("connection.accept()").count()
            } else {
                0
            };
            assert_eq!(
                text.matches(".accept()").count(),
                accepts + h2_accepts,
                "{name} contains an unclassified accept receiver"
            );
            let prepared = text.matches("tcp_nodelay::prepare(").count();
            if accepts == 0 || prepared < accepts {
                unprepared.push(format!("{name}: {accepts} accept, {prepared} prepare"));
            }
        }
        for expected in [
            "lib.rs",
            "enrollment_service.rs",
            "webrtc/runtime.rs",
            "carrier.rs",
            "first_hop.rs",
        ] {
            assert!(
                listeners.contains(&Path::new(expected)),
                "{expected} no longer binds a listener: {listeners:?}"
            );
        }
        assert!(
            unprepared.is_empty(),
            "accepted sockets without tcp_nodelay::prepare: {unprepared:?}"
        );
        let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../aegis-web-carrier/src/server.rs");
        let web = production(&std::fs::read_to_string(web).unwrap());
        assert!(web.contains("tcp.set_nodelay(true)"));
    }

    /// Chrome's desktop sockets use a 45 second TCP keepalive. A dial or an
    /// accepted relay socket that skipped `prepare` would keep the OS default
    /// (often two hours) and would not match that.
    #[cfg(unix)]
    #[tokio::test]
    async fn dialed_socket_uses_chrome_keepalive() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = super::connect(address).await.unwrap();
        assert!(stream.nodelay().unwrap());
        assert_chrome_keepalive(&stream);
        let (peer, _) = accepted.await.unwrap();
        super::prepare(&peer).unwrap();
        assert_chrome_keepalive(&peer);
    }

    #[cfg(unix)]
    fn assert_chrome_keepalive(stream: &tokio::net::TcpStream) {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let read = |level, name| {
            let mut value: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    name,
                    &mut value as *mut libc::c_int as *mut libc::c_void,
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            value
        };
        assert_ne!(read(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let idle = libc::TCP_KEEPALIVE;
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let idle = libc::TCP_KEEPIDLE;
        assert_eq!(read(libc::IPPROTO_TCP, idle), 45);
        // Chrome sets the probe interval on Linux and Android, not on Apple systems.
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        assert_eq!(read(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 45);
    }

    #[test]
    fn production_text_drops_only_comments_and_test_modules() {
        let source = "fn a() {}\n// TcpStream::connect\n#[cfg(test)]\nstatic X: u8 = 0;\n\
            #[cfg(test)]\n#[path = \"x.rs\"]\nmod x_tests;\n#[cfg(test)]\nmod inner {\n    \
            fn t() {\n    }\n}\nfn b() {}\n    #[cfg(test)]\n    pub(crate) mod nested {\n    }\n\
            fn c() {}\n#[cfg(all(test, unix))]\nmod unix_tests {\n    fn u() {}\n}\n\
            #[cfg(not(test))]\nmod kept {}";
        assert_eq!(
            production(source),
            "fn a() {}\n#[cfg(test)]\nstatic X: u8 = 0;\nfn b() {}\nfn c() {}\n\
             #[cfg(not(test))]\nmod kept {}"
        );
    }
}
