// Modified by AEGIS, 2026-12-05: client-only RFC 8449. Apache-2.0.
// Included inside extensions.cc's namespace, only with AEGIS_FIREFOX_CLIENT.
// No server handler is installed and no TLS record state is used by QUIC.
struct AegisRecordLimit {
  uint16_t offered;
  bool negotiated;
  size_t largest_protected_record;
};

static CRYPTO_once_t aegis_rsl_once = CRYPTO_ONCE_INIT;
static int aegis_rsl_index_value = -1;

static void aegis_rsl_free(void *, void *ptr, CRYPTO_EX_DATA *, int, long, void *) {
  OPENSSL_free(ptr);
}

static void aegis_rsl_init_index() {
  aegis_rsl_index_value = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr,
                                             aegis_rsl_free);
}

static int aegis_rsl_index() {
  CRYPTO_once(&aegis_rsl_once, aegis_rsl_init_index);
  return aegis_rsl_index_value;
}

static AegisRecordLimit *aegis_rsl_state(const SSL *ssl) {
  const int index = aegis_rsl_index();
  return index < 0 ? nullptr : static_cast<AegisRecordLimit *>(
      SSL_get_ex_data(ssl, index));
}

size_t aegis_record_size_limit(SSL *ssl, size_t plaintext_len);
size_t aegis_record_size_limit(SSL *ssl, size_t plaintext_len) {
  AegisRecordLimit *state = aegis_rsl_state(ssl);
  if (state != nullptr) {
    // The record containing EncryptedExtensions is opened before the
    // extension can be parsed. Remember its full size so negotiation cannot
    // hide an oversized first protected record (EE and Certificate coalesced).
    state->largest_protected_record =
        std::max(state->largest_protected_record, plaintext_len);
  }
  return state != nullptr && state->negotiated ? state->offered : 0;
}

static bool aegis_rsl_add_clienthello(const SSL_HANDSHAKE *hs, CBB *out,
                                     CBB *out_compressible, ssl_client_hello_type_t) {
  const AegisRecordLimit *state = aegis_rsl_state(hs->ssl);
  if (state == nullptr) {
    return true;
  }
  CBB body;
  return CBB_add_u16(out, 28) && CBB_add_u16_length_prefixed(out, &body) &&
         CBB_add_u16(&body, state->offered) && CBB_flush(out);
}

static bool aegis_rsl_parse_serverhello(SSL_HANDSHAKE *hs, uint8_t *alert,
                                       CBS *contents) {
  AegisRecordLimit *state = aegis_rsl_state(hs->ssl);
  if (contents == nullptr) {
    return true;
  }
  uint16_t value;
  if (!CBS_get_u16(contents, &value) || CBS_len(contents) != 0) {
    *alert = SSL_AD_DECODE_ERROR;
    return false;
  }
  const bool tls13 = ssl_protocol_version(hs->ssl) >= TLS1_3_VERSION;
  if (state == nullptr || value < 64 || value > (tls13 ? 16385 : 16384)) {
    *alert = SSL_AD_ILLEGAL_PARAMETER;
    return false;
  }
  if (hs->ssl->quic_method != nullptr) {
    // QUIC has no TLS records (RFC 9001 section 8.4).
    return true;
  }
  if (state->largest_protected_record > state->offered) {
    *alert = SSL_AD_RECORD_OVERFLOW;
    return false;
  }
  state->negotiated = true;
  // Includes TLSInnerPlaintext's content-type byte in TLS 1.3. Upstream
  // emits no additional record padding. Bypass SSL_set_max_send_fragment's
  // 512-byte floor: RFC 8449 requires peer limits down to 64 bytes.
  hs->ssl->max_send_fragment = std::min<uint16_t>(
      hs->ssl->max_send_fragment, value - (tls13 ? 1 : 0));
  return true;
}

extern "C" int AEGIS_SSL_set_record_size_limit(SSL *ssl, uint16_t limit);
extern "C" int AEGIS_SSL_set_record_size_limit(SSL *ssl, uint16_t limit) {
  const int index = aegis_rsl_index();
  if (ssl == nullptr || ssl->server || SSL_is_dtls(ssl) || index < 0 ||
      (limit != 0 && (limit < 64 || limit > 16385)) ||
      ssl->s3->hs == nullptr || ssl->s3->hs->extensions.sent != 0) {
    return 0;
  }
  AegisRecordLimit *value = nullptr;
  if (limit != 0) {
    value = static_cast<AegisRecordLimit *>(OPENSSL_zalloc(sizeof(*value)));
    if (value == nullptr) {
      return 0;
    }
    value->offered = limit;
  }
  void *old = SSL_get_ex_data(ssl, index);
  if (!SSL_set_ex_data(ssl, index, value)) {
    OPENSSL_free(value);
    return 0;
  }
  OPENSSL_free(old);
  return 1;
}
