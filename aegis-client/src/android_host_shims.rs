//! The two binary-only modules the shared relay and enrollment files call,
//! reduced to what the Android library needs. The phone has no SOCKS ingress
//! broker and no host renewal service; these keep the host behaviour of the
//! paths the phone does run.

pub(crate) mod device_renewal {
    /// Serialises identity-store reads with the in-session renewer's writes,
    /// like the host `device_renewal::with_protected_reads`.
    static PROTECTED_READS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    pub(crate) fn with_protected_reads<T>(read: impl FnOnce() -> T) -> T {
        let _held = PROTECTED_READS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        read()
    }
}

pub(crate) mod ingress {
    pub(crate) mod broker {
        use tokio::net::TcpStream;

        pub(crate) fn holding_socks_connect() -> bool {
            false
        }

        /// The phone never holds a SOCKS CONNECT reply: the host gate is
        /// absent here, which the host also treats as admitted.
        pub(crate) async fn admit_held_socks_connect(
            _stream: &mut TcpStream,
        ) -> std::io::Result<()> {
            Ok(())
        }

        pub(crate) async fn refuse_held_socks_connect(
            _stream: &mut TcpStream,
        ) -> std::io::Result<()> {
            Ok(())
        }
    }
}
