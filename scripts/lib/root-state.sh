#!/usr/bin/env bash
# Administrative state is separate from the daemon's writable runtime state.
# This library executes only a verified, administrator-owned installed client.
aegis_root_trusted_executable() {
  local path="$1" executable="$1" owner mode current="$(id -u)"
  [[ "$path" == /* && "$path" != *'/../'* && "$path" != */.. ]] || return 1
  [[ -f "$path" && -x "$path" && ! -L "$path" ]] || {
    echo 'ERROR: update the verified installed Aegis client before changing network state.' >&2; return 1;
  }
  while [[ "$path" != / ]]; do
    [[ ! -L "$path" ]] || return 1
    if [[ "${OSTYPE:-}" == darwin* ]]; then
      owner="$(stat -f %u "$path")"; mode="$(stat -f %Op "$path")"
    else
      owner="$(stat -c %u "$path")"; mode="$(stat -c %a "$path")"
    fi
    [[ "$owner" == 0 || "$owner" == "$current" ]] || return 1
    if (( (8#$mode & 022) != 0 )); then
      [[ "$owner" == 0 && "$path" != "$executable" ]] && (( (8#$mode & 01000) != 0 )) || return 1
    fi
    path="$(dirname "$path")"
  done
}
aegis_root_state_init() {
  AEGIS_ROOT_STATE_CLIENT="${AEGIS_ROOT_STATE_CLIENT:-/usr/local/bin/aegis-client}"
  aegis_root_trusted_executable "$AEGIS_ROOT_STATE_CLIENT" || return 1
  "${AEGIS_ROOT_STATE_CLIENT}" profile metadata --help >/dev/null || {
    echo 'ERROR: installed client lacks safe rollback metadata support; upgrade it first.' >&2; return 1;
  }
}
aegis_root_state() { "${AEGIS_ROOT_STATE_CLIENT}" profile metadata "$@"; }
aegis_root_validate() { aegis_root_state validate --path "$1"; }
aegis_root_read() { aegis_root_state read --path "$1"; }
aegis_root_write() { aegis_root_state write --path "$1" --mode "${2:-0600}"; }
aegis_root_remove() { aegis_root_state remove --path "$1"; }

aegis_root_sysctl_check() {
  local text key value count=0 seen="|"
  text="$(aegis_root_read "$1")" || return 1
  while IFS='=' read -r key value; do
    [[ -z "$key" || "$key" == \#* ]] && continue
    [[ "$value" == 0 || "$value" == 1 ]] || return 1
    case "$key" in
      net.ipv4.ip_forward|net.ipv4.conf.all.route_localnet) ;;
      *) [[ "$key" =~ ^net\.ipv4\.conf\.[A-Za-z0-9][A-Za-z0-9_@.-]{0,14}\.route_localnet$ ]] || return 1 ;;
    esac
    [[ "$seen" != *"|$key|"* ]] || return 1
    seen+="$key|"
    count=$((count + 1)); (( count <= 3 )) || return 1
  done <<< "$text"
  (( count == 3 )) && [[ "$seen" == *"|net.ipv4.ip_forward|"* && "$seen" == *"|net.ipv4.conf.all.route_localnet|"* ]]
}

aegis_root_network_preflight() {
  aegis_root_state_init || return 1
  AEGIS_WIDE_SYSCTL_FILE="${AEGIS_WIDE_SYSCTL_FILE:-/etc/sysctl.d/99-aegis-wide.conf}"
  AEGIS_WIDE_SYSCTL_SNAPSHOT="${AEGIS_WIDE_SYSCTL_SNAPSHOT:-/var/lib/aegis-install/client/wide-sysctl-original.txt}"
  AEGIS_WIDE_RESOLVER_SNAPSHOT="${AEGIS_WIDE_RESOLVER_SNAPSHOT:-/var/lib/aegis-install/client/resolver-original.json}"
  config_file="${AEGIS_CONFIG_FILE:-/etc/aegis/client/aegis.toml}"
  local path legacy=/var/lib/aegis/wide-sysctl-original.txt
  for path in "$AEGIS_WIDE_SYSCTL_FILE" "$AEGIS_WIDE_SYSCTL_SNAPSHOT" "$config_file" "$config_file.aegis-wide-bak" "$config_file.tmp"; do
    aegis_root_validate "$path" || {
      echo 'ERROR: untrusted administrative state; run the verified installer migration first.' >&2; return 1;
    }
  done
  if [[ -e "$legacy" || -L "$legacy" ]]; then
    # Only a fully trusted old snapshot may migrate. Runtime-owned state fails
    # closed; neither a current service nor a pathname link can supply sysctls.
    aegis_root_sysctl_check "$legacy" || return 1
    if [[ ! -e "$AEGIS_WIDE_SYSCTL_SNAPSHOT" ]]; then
      aegis_root_read "$legacy" | aegis_root_write "$AEGIS_WIDE_SYSCTL_SNAPSHOT" || return 1
    fi
    aegis_root_remove "$legacy" || return 1
  fi
  if [[ -e "$AEGIS_WIDE_SYSCTL_SNAPSHOT" ]]; then
    aegis_root_sysctl_check "$AEGIS_WIDE_SYSCTL_SNAPSHOT" || return 1
  fi
  aegis_root_resolver_preflight
}

aegis_root_resolver_preflight() {
  AEGIS_WIDE_RESOLVER_SNAPSHOT="${AEGIS_WIDE_RESOLVER_SNAPSHOT:-/var/lib/aegis-install/client/resolver-original.json}"
  local legacy=/etc/resolv.conf.aegis-wide-bak
  if [[ -e "$legacy" || -L "$legacy" ]]; then
    # Convert only an administrator-owned regular file or a known resolver
    # manager link in trusted /etc into an authenticated regular JSON record.
    aegis_root_state resolver-save --path "$legacy" --snapshot "$AEGIS_WIDE_RESOLVER_SNAPSHOT" || return 1
    rm -f -- "$legacy" || return 1
  fi
  aegis_root_state resolver-check --path /etc/resolv.conf --snapshot "$AEGIS_WIDE_RESOLVER_SNAPSHOT"
}
aegis_root_resolver_save() {
  aegis_root_state resolver-save --path /etc/resolv.conf --snapshot "$AEGIS_WIDE_RESOLVER_SNAPSHOT"
}
aegis_root_resolver_restore() {
  aegis_root_state resolver-restore --path /etc/resolv.conf --snapshot "$AEGIS_WIDE_RESOLVER_SNAPSHOT"
}

# Private, boot-local custody for guard recover -> PID1 -> existing ExecStop.
# No new installed dependency or unit/environment migration is required. The
# writer alone holds a separate nonblocking lock; readers never acquire it (nor
# the lifecycle lock, which recover drops before entering systemctl).
aegis_guard_recover_intent() {
  python3 -I -B - "$@" <<'PY_RECOVER_INTENT'
import fcntl
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import time

DIRECTORY = '/run/aegis-guard-recover'
UNIT = 'aegis-wide.service'
TTL = 300


def need(value):
    if not value:
        raise ValueError('invalid recover custody')


def process_identity(pid):
    with open('/proc/%d/stat' % pid, encoding='ascii') as source:
        fields = source.read().rsplit(')', 1)[1].split()
    need(fields[0] not in ('Z', 'X', 'x'))
    return int(fields[1]), fields[19], os.stat('/proc/%d' % pid).st_uid


def boot():
    with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as source:
        value = source.read().strip()
    need(re.fullmatch(r'[0-9a-f-]{36}', value))
    return value


def invocation():
    result = subprocess.run(['systemctl', 'show', UNIT, '--property=LoadState',
                             '--property=ActiveState', '--property=InvocationID'],
                            capture_output=True, text=True, timeout=5)
    lines = result.stdout.splitlines()
    need(len(lines) == 3 and all('=' in line for line in lines))
    properties = dict(line.split('=', 1) for line in lines)
    need(set(properties) == {'LoadState', 'ActiveState', 'InvocationID'})
    value = properties['InvocationID']
    # No generic persistence unit is a normal recover case, not a reason to
    # refuse. But an active unit without a readable invocation must refuse
    # before helper launch, rather than silently restart its nested ExecStop.
    if properties['LoadState'] == 'not-found':
        need(result.returncode in (0, 1) and properties['ActiveState'] == 'inactive' and value == '')
        return ''
    need(result.returncode == 0 and properties['LoadState'] in ('loaded', 'masked'))
    need(properties['ActiveState'] in ('active', 'reloading', 'inactive', 'failed',
                                       'activating', 'deactivating', 'maintenance', 'refreshing'))
    if value == '':
        need(properties['ActiveState'] in ('inactive', 'failed'))
    else:
        need(re.fullmatch(r'[0-9a-f]{32}', value))
    return value


def in_wide_unit():
    # Kernel cgroup membership, NOT FROM_UNIT or INVOCATION_ID from environment.
    with open('/proc/self/cgroup', encoding='ascii') as source:
        lines = source.read(16384).splitlines()
    return any(line.split(':', 2)[-1] == '/system.slice/' + UNIT for line in lines)


def directory(create=False):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in DIRECTORY.strip('/').split('/'):
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
            metadata = os.fstat(fd)
            need(metadata.st_uid == 0 and stat.S_IMODE(metadata.st_mode) & 0o022 == 0)
        need(stat.S_IMODE(os.fstat(fd).st_mode) == 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def private_file(fd):
    metadata = os.fstat(fd)
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and
         stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_nlink == 1)


def read_intent(parent):
    fd = os.open('intent.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 dir_fd=parent)
    try:
        private_file(fd)
        raw = os.read(fd, 4097)
        need(len(raw) <= 4096)
        record = json.loads(raw)
    finally:
        os.close(fd)
    need(set(record) == {'schema', 'boot', 'unit', 'invocation', 'pid', 'start',
                         'created', 'expires', 'transaction'})
    need(record['schema'] == 'aegis-guard-recover-v1' and record['unit'] == UNIT)
    need(record['boot'] == boot())
    need(type(record['pid']) is int and record['pid'] > 1)
    need(type(record['created']) is int and type(record['expires']) is int)
    need(record['expires'] - record['created'] == TTL)
    need(record['created'] <= time.monotonic() < record['expires'])
    need(isinstance(record['transaction'], str) and
         re.fullmatch(r'[0-9a-f]{64}', record['transaction']))
    _, start, uid = process_identity(record['pid'])
    need(uid == 0 and start == record['start'])
    need(record['invocation'] == invocation())
    return record


def check():
    parent = directory()
    try:
        record = read_intent(parent)
        # Direct helper must descend from this live transaction. An unrelated
        # manual disconnect during recover must keep its historical restart.
        pid = os.getppid()
        for _ in range(64):
            if pid == record['pid']:
                return
            if pid <= 1:
                break
            pid, _, _ = process_identity(pid)
        # PID1 breaks ancestry. Accept only this unit's current invocation in
        # the kernel-owned cgroup; stale/foreign units are not a stop authority.
        need(bool(record['invocation']) and in_wide_unit())
    finally:
        os.close(parent)


def run(helper):
    need(os.geteuid() == 0)
    parent = directory(create=True)
    published = False
    try:
        # Lock the stable directory inode; never unlink a held lock pathname.
        # No extra file remains in the final administrative byte snapshot.
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # A previous crashed writer cannot remain authority: PID/start/boot and
        # TTL are checked by every reader. Replace only a trusted regular leaf.
        try:
            old = os.open('intent.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=parent)
        except FileNotFoundError:
            pass
        else:
            try:
                private_file(old)
            finally:
                os.close(old)
            os.unlink('intent.json', dir_fd=parent)
        created = int(time.monotonic())
        record = dict(schema='aegis-guard-recover-v1', boot=boot(), unit=UNIT,
                      invocation=invocation(), pid=os.getpid(),
                      start=process_identity(os.getpid())[1], created=created,
                      expires=created + TTL, transaction=secrets.token_hex(32))
        fd = os.open('intent.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        published = True
        with os.fdopen(fd, 'w', encoding='ascii') as output:
            json.dump(record, output, sort_keys=True)
            output.flush()
            os.fsync(output.fileno())
        os.fsync(parent)
        # Environment requests proof, never grants authority. If the outer
        # reader cannot validate the freshly published record it must refuse,
        # not silently restart. PID1's nested helper needs no such request.
        env = dict(os.environ)
        env['AEGIS_WIDE_DISABLE_CLIENT_ACTION'] = 'stop'
        result = subprocess.run([helper], env=env)
        need(time.monotonic() < record['expires'])
        return result.returncode
    finally:
        if published:
            os.unlink('intent.json', dir_fd=parent)
            os.fsync(parent)
        os.close(parent)


try:
    if sys.argv[1:] == ['check']:
        check()
    elif len(sys.argv) == 3 and sys.argv[1] == 'run':
        sys.exit(run(sys.argv[2]))
    else:
        raise ValueError('invalid recover operation')
except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
    # Absence/invalidity is never stop authority; a writer failure propagates
    # before recover's mandatory inactive/residue proof or durable disarm.
    sys.exit(1)
PY_RECOVER_INTENT
}

# install.sh loads this issuer at the call. The public client bundle
# already carries this library. Sourcing defines the function and does not run it.
auto_issue_first_bundle_token() {
  # Run `aegis-server bundle-token issue` once during server install so
  # operators get a private access record without editing TOML by hand.
  # Requires the binary to be present and the token-store path writable
  # (we run as root so default /var/lib/aegis/bundle-tokens.json is fine).
  #
  # The binary derives the printed URL from --public-host / --public-port
  # (passed by install.sh from RELAY_ADDRESS, which choose_bundle_relay_endpoint
  # already resolves to a routable FQDN or public IP). Without these flags
  # the binary would fall back to `cfg.listen` (often 0.0.0.0:8443) and
  # produce a non-routable URL.
  #
  # v0.3.1: also reads `${cert_dir}/server.spki.b64` (written by
  # generate-relay-materials.sh after cert gen) and passes it as
  # --public-cacert-pin so the printed bundle URL contains
  # &pin=sha256//<base64>. Client-side curl uses --pinnedpubkey to
  # validate the relay public key WITHOUT needing the CA, breaking
  # the chicken-and-egg of CA delivery.
  local bin_path="$1"
  local config_path="$2"
  local bundle_archive_out="$3"
  local relay_address="$4"  # "host:port" or "host" (FQDN/IP)
  local cert_dir="$5"       # absolute path to the cert directory

  if [[ "${AUTO_ISSUE_TOKEN}" -ne 1 ]]; then
    return 0
  fi
  if [[ ! -x "${bin_path}" ]]; then
    return 0
  fi
  if [[ ! -f "${bundle_archive_out}" ]]; then
    return 0
  fi

  local public_host="${relay_address%:*}"
  local public_port="${relay_address##*:}"
  if [[ "${public_host}" == "${public_port}" ]] || [[ -z "${public_port}" ]]; then
    # No port suffix → default to 8443 (matches install.sh LISTEN_ADDR default).
    public_port="8443"
  fi
  if [[ -z "${public_host}" ]]; then
    printf '\n[install] auto-issue skipped: no resolvable public host for bundle URL.\n' >&2
    return 0
  fi

  local spki_pin=""
  if [[ -n "${cert_dir}" && -f "${cert_dir}/server.spki.b64" ]]; then
    spki_pin="$(tr -d '\n\r ' < "${cert_dir}/server.spki.b64")"
  fi

  local issue_args=(
    --bundle-path "${bundle_archive_out}"
    --comment "auto-issued by install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    --public-host "${public_host}"
    --public-port "${public_port}"
  )
  if [[ -n "${spki_pin}" ]]; then
    issue_args+=(--public-cacert-pin "${spki_pin}")
  fi

  # v0.3.5: when EUID=0 и aegis user exists, drop privs to aegis для
  # CLI invocation. Это критично потому что service runs as aegis;
  # token-store JSON file должен принадлежать aegis (не root) чтобы
  # service мог прочитать perms-restricted файл (0600 owner-only).
  # Без этого root пишет 0600 root:root → service aegis получает
  # NotFound → 403 на каждом redeem.
  local issue_runner=()
  local service_user="$(current_user_name)" service_group="$(current_group_name)"
  if [[ ${EUID} -eq 0 ]] && id -u aegis >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    issue_runner=(runuser -u aegis -g aegis --)
    service_user=aegis; service_group=aegis
  fi
  [[ "$("$bin_path" installer-secret version)" == installer-secret-v1 ]] || {
    echo "[install] private URL issuer unavailable; no token was requested." >&2; return 0;
  }
  local issue_dir output_dir issued_url private_url
  issue_dir="$(mktemp -d "${config_path%/*}/client-access-transfer.XXXXXXXX")" || return 1
  chmod 0700 "$issue_dir" || return 1
  [[ ${EUID} -ne 0 ]] || chown "$service_user:$service_group" "$issue_dir" || return 1
  output_dir="$(mktemp -d "${config_path%/*}/client-access.XXXXXXXX")" || return 1
  chmod 0700 "$output_dir" || return 1
  issued_url="$issue_dir/access-url.txt"; private_url="$output_dir/access-url.txt"
  issue_args+=(--url-output "$issued_url")
  if ! "${issue_runner[@]+"${issue_runner[@]}"}" "$bin_path" --config "$config_path" bundle-token issue "${issue_args[@]}" >/dev/null 2>&1; then
    echo "[install] access issuance failed; no retry attempted, store may have committed." >&2
    echo "[install] retained private issuance directory: $issue_dir" >&2
    echo "[install] retained destination directory (record not verified): $output_dir" >&2
    return 0
  fi
  # The already established service owner emits its own private record into
  # the root/current-euid Rust writer. No SUDO_UID/path trust promotion occurs.
  if ! "${issue_runner[@]+"${issue_runner[@]}"}" "$bin_path" installer-secret read-url --path "$issued_url" \
      | "$bin_path" installer-secret write-url-stdin --output "$private_url" >/dev/null 2>&1; then
    echo "[install] private access transfer failed; issuance may have committed; no retry attempted." >&2
    echo "[install] retained private issuance directory: $issue_dir" >&2
    echo "[install] retained destination directory (record not verified): $output_dir" >&2
    return 0
  fi
  # The original source is disposable only after the complete Rust writer
  # reports success; an uncertain publication retains both private directories.
  TEMP_PATHS+=("$issue_dir")
  echo "Client access record saved privately: $private_url"
  echo "Transfer this record privately to a client-owned absolute path before installing."
  print_client_bootstrap_command "$private_url" "$bin_path" || echo "Verified client launcher is not configured."

}

# Authenticate the held regular file before sourcing that same inode. Refusal
# keeps a warning-only wait so the caller still assesses and applies its block.
aegis_guard_load_ruleset_settle() {
  settle_boot_ruleset_loaders() {
    echo "WARN: device guard: ruleset settle module refused; assessing it now" >&2
  }
  local module="$1" expected="$2" held info mode digest
  [[ -f "$module" && ! -L "$module" ]] || return 0
  exec {held}<"$module" || return 0
  if [[ -f "/proc/$$/fd/$held" && ! -L "$module" ]] &&
     [[ "$(stat -Lc %d:%i -- "/proc/$$/fd/$held")" == "$(stat -c %d:%i -- "$module")" ]]; then
    info="$(stat -Lc %u:%a -- "/proc/$$/fd/$held")" || info=''
    if [[ "$info" =~ ^0:([0-7]+)$ ]]; then
      mode="${BASH_REMATCH[1]}"
      if (( (8#$mode & 022) == 0 )); then
        digest="$(sha256sum -- "/proc/$$/fd/$held")" || digest=''
        if [[ "${digest%% *}" == "$expected" ]]; then
          source "/proc/$$/fd/$held"
        fi
      fi
    fi
  fi
  exec {held}<&-
}
