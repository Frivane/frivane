/// How much longer a direct relay keeps a connection than the client reuse
/// window. A stream opened at the end of that window still has to finish
/// device authentication.
pub const CARRIER_IDLE_MARGIN_MS: u64 = 30_000;
/// Longest client reuse an explicit carrier-idle value may grant. The relay
/// covers it only when `post_auth_idle_ms` is set to [`POST_AUTH_IDLE_MS`].
pub const DIRECT_CARRIER_IDLE_MS: u64 = 120_000;
/// Opt-in direct-relay hold after the last authenticated stream. This is not
/// the serde default: a missing key keeps `read_timeout_ms`.
pub const POST_AUTH_IDLE_MS: u64 = DIRECT_CARRIER_IDLE_MS + CARRIER_IDLE_MARGIN_MS;
