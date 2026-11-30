#ifndef AEGIS_PROVISION_H
#define AEGIS_PROVISION_H

#include <stddef.h>
#include <stdint.h>

/* Pinned owner action: request has host, port, user, fingerprint, action;
 * revoke-device also requires device_id and confirm_revoke:true. No TOFU.
 * Result contains public reply JSON and native-display text. Same secret
 * ownership/runtime rules as install; release outputs with string_free. */
int aegis_provision_owner_action(const char *request_json,
    const char *password, const char *identity_pem, const char *passphrase,
    char **out_result, char **out_error);

/* Do not call aegis_provision_install from a thread that is already inside a
 * Tokio runtime. The library wipes its copies of the password, private key
 * and passphrase before return. The pointers themselves are const and may
 * point at read-only memory, so the caller wipes its own buffers with
 * aegis_provision_secret_wipe. out_result holds the invitation; wipe that
 * string with aegis_provision_string_free. Callbacks may run on a worker
 * thread and must not call this function again. confirm_host_key may block
 * while the person reads the full SHA-256 fingerprint. Stages are
 * 0 connecting, 1 checking, 2 installing, 3 configuring, 4 enrolling.
 * confirm_host_key returns non-zero to accept. choose_existing returns
 * 1 to update, 2 to reuse, and 0 to cancel.
 * request_json may set "invite_only" to install nothing and only issue an
 * invitation for a server that is already there. aegis_provision_remove
 * refuses unless request_json sets "confirm_remove" to true.
 * request_json may set "carriers" to "quic" (enrolled QUIC on UDP at the
 * relay port first, direct H2 on TCP as its fallback) or "tcp-only" (the
 * profile clients older than QUIC admit). Without it a new server offers
 * QUIC and an update keeps what the installed profile offers. out_result
 * names the offer in "carriers".
 *
 * aegis_provision_install takes one package. That package must be the
 * server's architecture (uname -m; amd64 means x86_64, arm64 means aarch64).
 * aegis_provision_install_set takes both packages, or whichever of them the
 * app has. The library chooses after it reads the server's architecture, and
 * it checks the signature and sha256 of the chosen package only. If the app
 * has no package for that architecture, the result is arch_unsupported and
 * no file is written.
 */
typedef struct AegisProvisionPackage {
    const uint8_t *bytes;
    size_t len;
} AegisProvisionPackage;

int aegis_provision_install(
    const char *request_json,
    const uint8_t *package,
    size_t package_len,
    const uint8_t verify_key[32],
    const char *password,
    const char *identity_pem,
    const char *passphrase,
    int (*confirm_host_key)(const char *fingerprint, void *user),
    void (*on_progress)(int stage, const char *code, const char *text, void *user),
    int (*choose_existing)(const char *kind_json, void *user),
    void *user,
    char **out_result,
    char **out_error);

int aegis_provision_install_set(
    const char *request_json,
    const AegisProvisionPackage *packages,
    size_t package_count,
    const uint8_t verify_key[32],
    const char *password,
    const char *identity_pem,
    const char *passphrase,
    int (*confirm_host_key)(const char *fingerprint, void *user),
    void (*on_progress)(int stage, const char *code, const char *text, void *user),
    int (*choose_existing)(const char *kind_json, void *user),
    void *user,
    char **out_result,
    char **out_error);

int aegis_provision_remove(
    const char *request_json,
    const char *password,
    const char *identity_pem,
    const char *passphrase,
    int (*confirm_host_key)(const char *fingerprint, void *user),
    void *user,
    char **out_error);

void aegis_provision_secret_wipe(void *ptr, size_t len);
/* Successful removal returns {"removed":true,"warnings":[...]} in out_result.
 * Show warnings even on success; free either output with string_free.
 * The legacy remove entry point above intentionally has no result parameter. */
int aegis_provision_remove_with_result(
    const char *request_json,
    const char *password,
    const char *identity_pem,
    const char *passphrase,
    int (*confirm_host_key)(const char *fingerprint, void *user),
    void *user,
    char **out_result,
    char **out_error);

void aegis_provision_string_free(char *value);

#endif
