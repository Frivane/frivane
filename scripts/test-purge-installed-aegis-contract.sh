#!/usr/bin/env bash
# Contract self-test for installed AEGIS purge helper.
set -euo pipefail
# Fixture directories must be closed to group/other like a real root.
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="${ROOT}/scripts/purge-installed-aegis.sh"
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/aegis-purge-contract.XXXXXX")"
tmpdir="$(cd "${tmpdir}" && pwd -P)"
trap 'rm -rf "${tmpdir}"' EXIT
mkdir -p "${tmpdir}/runtime-tmp"
export AEGIS_PURGE_TMPDIR="${tmpdir}/runtime-tmp"

make_stub_bin() {
  local bindir="$1"
  local log_file="$2"
  mkdir -p "${bindir}"

  cat > "${bindir}/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'systemctl %s\n' "$*" >> "${AEGIS_PURGE_TEST_LOG:?}"
exit 0
EOF
  chmod +x "${bindir}/systemctl"

  for tool in iptables ip6tables nft ip pkill userdel groupdel; do
    cat > "${bindir}/${tool}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' "$(basename "$0")" "$*" >> "${AEGIS_PURGE_TEST_LOG:?}"
exit 0
EOF
    chmod +x "${bindir}/${tool}"
  done
}

seed_fake_install_root() {
  local fake_root="$1"
  mkdir -p \
    "${fake_root}/usr/local/bin" \
    "${fake_root}/usr/local/lib/aegis/helpers/lib" \
    "${fake_root}/etc/systemd/system/aegis-client.service.d" \
    "${fake_root}/usr/lib/systemd/system/aegis-client.service.d" \
    "${fake_root}/usr/lib/systemd/system-preset" \
    "${fake_root}/usr/lib/sysusers.d" \
    "${fake_root}/usr/lib/tmpfiles.d" \
    "${fake_root}/usr/share/aegis" \
    "${fake_root}/etc/default" \
    "${fake_root}/etc/aegis/server" \
    "${fake_root}/etc/aegis/client" \
    "${fake_root}/var/lib/aegis-server" \
    "${fake_root}/var/lib/aegis-client" \
    "${fake_root}/var/lib/aegis-install/auto-client" \
    "${fake_root}/var/log/aegis-client"

  touch \
    "${fake_root}/usr/local/bin/aegis-server" \
    "${fake_root}/usr/local/bin/aegis-client" \
    "${fake_root}/usr/local/bin/aegis-debian13" \
    "${fake_root}/usr/local/bin/aegis-debian13-renamed" \
    "${fake_root}/usr/local/lib/aegis/helpers/lib/aegis-device-guard-ruleset-settle.sh" \
    "${fake_root}/usr/local/lib/aegis/helpers/setup-wide-linux-tproxy.sh" \
    "${fake_root}/etc/systemd/system/aegis-server.service" \
    "${fake_root}/etc/systemd/system/aegis-client.service" \
    "${fake_root}/etc/systemd/system/aegis-client.service.d/10-dedicated-uid.conf" \
    "${fake_root}/usr/lib/systemd/system/aegis-client.service.d/20-ipv6-tun.conf" \
    "${fake_root}/etc/systemd/system/aegis-wide.service" \
    "${fake_root}/etc/systemd/system/aegis-wide-tun-firewall.service" \
    "${fake_root}/usr/lib/systemd/system-preset/90-aegis.preset" \
    "${fake_root}/usr/lib/systemd/system-preset/90-aegis-server.preset" \
    "${fake_root}/usr/lib/systemd/system-preset/90-aegis-client.preset" \
    "${fake_root}/usr/lib/sysusers.d/aegis-server.conf" \
    "${fake_root}/usr/lib/tmpfiles.d/aegis-server.conf" \
    "${fake_root}/usr/lib/tmpfiles.d/aegis-client.conf" \
    "${fake_root}/etc/default/aegis-server" \
    "${fake_root}/etc/default/aegis-client" \
    "${fake_root}/etc/aegis/server/aegis-server.toml" \
    "${fake_root}/etc/aegis/client/aegis.toml" \
    "${fake_root}/var/lib/aegis-server/state" \
    "${fake_root}/var/lib/aegis-client/state" \
    "${fake_root}/var/lib/aegis-install/auto-client/wide-profile.json" \
    "${fake_root}/var/log/aegis-client/runtime-events.jsonl"
  touch "${fake_root}/usr/share/aegis/shared-artifact"
}

require_file_contains() {
  local file="$1"
  local expected="$2"
  if ! grep -Fq -- "${expected}" "${file}"; then
    echo "expected ${file} to contain: ${expected}" >&2
    echo "--- ${file} ---" >&2
    cat "${file}" >&2
    exit 1
  fi
}

require_path_exists() {
  local path="$1"
  if [[ ! -e "${path}" ]]; then
    echo "expected path to exist: ${path}" >&2
    exit 1
  fi
}

reject_path_exists() {
  local path="$1"
  if [[ -e "${path}" ]]; then
    echo "expected path to be removed: ${path}" >&2
    exit 1
  fi
}

run_dry_run_case() {
  local case_dir="${tmpdir}/dry-run"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" all > "${case_dir}/stdout.txt"

  require_file_contains "${case_dir}/stdout.txt" "mode: dry-run"
  require_path_exists "${fake_root}/usr/local/bin/aegis-server"
  require_path_exists "${fake_root}/usr/local/bin/aegis-client"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13-renamed"
  require_path_exists "${fake_root}/usr/local/lib/aegis/helpers/setup-wide-linux-tproxy.sh"
  require_path_exists "${fake_root}/etc/aegis/server/aegis-server.toml"
  require_path_exists "${fake_root}/etc/aegis/client/aegis.toml"
}

run_force_case() {
  local case_dir="${tmpdir}/force"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" all --force > "${case_dir}/stdout.txt"

  require_file_contains "${case_dir}/stdout.txt" "mode: destructive purge"
  reject_path_exists "${fake_root}/usr/local/bin/aegis-server"
  reject_path_exists "${fake_root}/usr/local/bin/aegis-client"
  reject_path_exists "${fake_root}/usr/local/bin/aegis-debian13"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13-renamed"
  reject_path_exists "${fake_root}/usr/local/lib/aegis"
  reject_path_exists "${fake_root}/etc/systemd/system/aegis-client.service.d"
  reject_path_exists "${fake_root}/usr/lib/systemd/system/aegis-client.service.d"
  reject_path_exists "${fake_root}/etc/systemd/system/aegis-wide.service"
  reject_path_exists "${fake_root}/etc/systemd/system/aegis-wide-tun-firewall.service"
  reject_path_exists "${fake_root}/usr/lib/sysusers.d/aegis-server.conf"
  reject_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-server.conf"
  reject_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-client.conf"
  reject_path_exists "${fake_root}/etc/aegis"
  reject_path_exists "${fake_root}/var/lib/aegis-server"
  reject_path_exists "${fake_root}/var/lib/aegis-client"
  reject_path_exists "${fake_root}/var/log/aegis-client"
  require_file_contains "${log_file}" "systemctl stop aegis-server.service"
  require_file_contains "${log_file}" "systemctl stop aegis-client.service"
  require_file_contains "${log_file}" "systemctl stop aegis-wide.service"
  require_file_contains "${log_file}" "systemctl stop aegis-wide-tun-firewall.service"
  require_file_contains "${log_file}" "iptables -t nat -F AEGIS_WIDE_OUTPUT"
  require_file_contains "${log_file}" "ip rule del fwmark 1 lookup 100"
}

run_client_only_case() {
  local case_dir="${tmpdir}/client-only"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" client --force > "${case_dir}/stdout.txt"

  reject_path_exists "${fake_root}/usr/local/bin/aegis-client"
  reject_path_exists "${fake_root}/usr/local/bin/aegis-debian13"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13-renamed"
  reject_path_exists "${fake_root}/var/lib/aegis-install/auto-client"
  reject_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-client.conf"
  require_path_exists "${fake_root}/usr/local/bin/aegis-server"
  require_path_exists "${fake_root}/etc/aegis/server/aegis-server.toml"
  require_path_exists "${fake_root}/usr/lib/sysusers.d/aegis-server.conf"
  require_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-server.conf"
  require_path_exists "${fake_root}/usr/share/aegis/shared-artifact"
}

# A crashed client leaves its IPv6 WAN exclude pins and their private ledgers
# in /run/aegis-client. After uninstall no client start reaps them, so a
# client purge deletes the recorded pins (owned shape only, with the pin
# protocol 242) and the ledgers. A ledger without a proto line is from an
# earlier build: its untagged pin is only looked up, never deleted, and its
# ledger goes once the pin is not listed.
run_exclude_ledger_case() {
  local case_dir="${tmpdir}/exclude-ledger"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"
  local ledger_dir="${fake_root}/run/aegis-client"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"
  mkdir -p "${ledger_dir}"
  chmod 0700 "${ledger_dir}"
  (
    umask 077
    printf '%s\n' 'pid 4242' 'boot 00000000-0000-4000-8000-000000000000' 'start 7' \
      'proto 242' \
      'route 2001:db8:41::10/128 via 2001:db8:1::2 dev wan6' \
      'route ::ffff:0:0/96 via 2001:db8:1::2 dev wan6' \
      'route default via 2001:db8:1::2 dev wan6' \
      'route ::/1 dev aegis-tun0' \
      'route 2001:db8:41::11/128 via 2001:db8:1::2 dev wan6 table 7' \
      > "${ledger_dir}/ipv6-exclude-routes.4242"
    printf '%s\n' 'pid 4243' 'route 2001:db8:41::12/128 via fe80::1 dev eth0' \
      > "${ledger_dir}/ipv6-exclude-routes"
  )

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" client --force > "${case_dir}/stdout.txt"

  require_file_contains "${log_file}" "ip -6 route del 2001:db8:41::10/128 via 2001:db8:1::2 dev wan6 proto 242"
  require_file_contains "${log_file}" "ip -6 route del ::ffff:0:0/96 via 2001:db8:1::2 dev wan6 proto 242"
  require_file_contains "${log_file}" "ip -6 route show exact 2001:db8:41::12/128 proto 3"
  if grep -Eq 'ip -6 route del (default|::/1|2001:db8:41::11/128|2001:db8:41::12/128)' "${log_file}"; then
    echo "purge deleted a route that is not a tagged exclude pin" >&2
    exit 1
  fi
  reject_path_exists "${ledger_dir}"
}

# `ip` over a synthetic IPv6 table, one `<prefix> <gateway> <device> <proto>`
# line per route. A delete removes an exact line (of the named protocol, if
# one is named) and otherwise fails; `show exact <prefix> [proto <n>]` lists
# the matching lines as `ip` prints them.
make_route_table_ip_stub() {
  local bindir="$1"
  cat > "${bindir}/ip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'ip %s\n' "$*" >> "${AEGIS_PURGE_TEST_LOG:?}"
table="${AEGIS_PURGE_TEST_ROUTE_TABLE:?}"
if [[ $# -ge 8 && "$1 $2 $3 $5 $7" == '-6 route del via dev' ]]; then
  want=any
  if [[ $# -eq 10 && "$9" == proto ]]; then
    want="${10}"
  elif [[ $# -ne 8 ]]; then
    exit 2
  fi
  while read -r prefix gateway device proto; do
    if [[ "${prefix} ${gateway} ${device}" == "$4 $6 $8" && ( "${want}" == any || "${want}" == "${proto}" ) ]]; then
      grep -vxF -- "${prefix} ${gateway} ${device} ${proto}" "${table}" > "${table}.new" || true
      mv "${table}.new" "${table}"
      exit 0
    fi
  done < "${table}"
  echo 'RTNETLINK answers: No such process' >&2
  exit 2
fi
if [[ $# -ge 5 && "$1 $2 $3 $4" == '-6 route show exact' ]]; then
  want=any
  if [[ $# -eq 7 && "$6" == proto ]]; then
    want="$7"
  elif [[ $# -ne 5 ]]; then
    exit 2
  fi
  while read -r prefix gateway device proto; do
    if [[ "${prefix}" == "$5" && ( "${want}" == any || "${want}" == "${proto}" ) ]]; then
      printf '%s via %s dev %s proto %s metric 1024 pref medium\n' "${prefix%/128}" "${gateway}" "${device}" "${proto}"
    fi
  done < "${table}"
  exit 0
fi
exit 0
EOF
  chmod +x "${bindir}/ip"
}

run_route_table_purge() {
  local case_dir="$1" fake_root="$2" bindir="$3" log_file="$4" table="$5" tag="$6"
  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    AEGIS_PURGE_TEST_ROUTE_TABLE="${table}" \
    /bin/bash "${SCRIPT}" client --force > "${case_dir}/stdout-${tag}.txt" 2> "${case_dir}/stderr-${tag}.txt"
}

# A recorded pin may survive a failed delete: a renamed WAN device keeps the
# route under its new name and `ip -6 route del ... dev <old>` fails. Such a
# record, its ledger and the directory stay, and the purge does not report a
# finished cleanup. A delete that fails on an absent pin still clears it. Once
# the pin can be deleted, a second purge removes the ledger and the directory.
run_exclude_ledger_failed_delete_case() {
  local case_dir="${tmpdir}/exclude-ledger-failed-delete"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"
  local ledger_dir="${fake_root}/run/aegis-client"
  local ledger="${ledger_dir}/ipv6-exclude-routes.4244"
  local table="${case_dir}/route-table"
  local pin='2001:db8:41::20/128 via 2001:db8:1::2 dev wan6'
  local rc

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  make_route_table_ip_stub "${bindir}"
  seed_fake_install_root "${fake_root}"
  mkdir -p "${ledger_dir}"
  chmod 0700 "${ledger_dir}"
  (
    umask 077
    printf '%s\n' 'pid 4244' 'boot 00000000-0000-4000-8000-000000000000' 'start 7' \
      'proto 242' \
      "route ${pin}" \
      'route ::ffff:0:0/96 via 2001:db8:1::2 dev wan6' \
      > "${ledger}"
  )
  # The WAN device was renamed: the /128 pin is listed on wan6x. The mapped
  # range is not listed at all.
  printf '%s\n' '2001:db8:41::20/128 2001:db8:1::2 wan6x 242' > "${table}"

  if run_route_table_purge "${case_dir}" "${fake_root}" "${bindir}" "${log_file}" "${table}" first; then
    rc=0
  else
    rc=$?
  fi
  if [[ "${rc}" -eq 0 ]]; then
    echo "purge reported success while a recorded pin may remain" >&2
    cat "${case_dir}/stdout-first.txt" "${case_dir}/stderr-first.txt" >&2
    exit 1
  fi
  require_file_contains "${log_file}" "ip -6 route del ${pin} proto 242"
  require_file_contains "${log_file}" "ip -6 route show exact 2001:db8:41::20/128 proto 242"
  require_file_contains "${table}" '2001:db8:41::20/128 2001:db8:1::2 wan6x 242'
  require_path_exists "${ledger}"
  require_file_contains "${ledger}" "route ${pin}"
  require_file_contains "${case_dir}/stdout-first.txt" "AEGIS purge helper incomplete"
  if grep -Fq 'AEGIS purge helper finished' "${case_dir}/stdout-first.txt"; then
    echo "purge declared a finished cleanup with a kept pin record" >&2
    exit 1
  fi

  # The device has its old name again; the next purge deletes the pin.
  printf '%s\n' '2001:db8:41::20/128 2001:db8:1::2 wan6 242' > "${table}"
  if run_route_table_purge "${case_dir}" "${fake_root}" "${bindir}" "${log_file}" "${table}" second; then
    rc=0
  else
    rc=$?
  fi
  if [[ "${rc}" -ne 0 ]]; then
    echo "the repeated purge failed rc=${rc}" >&2
    cat "${case_dir}/stdout-second.txt" "${case_dir}/stderr-second.txt" >&2
    exit 1
  fi
  if [[ -s "${table}" ]]; then
    echo "the repeated purge left the pin: $(cat "${table}")" >&2
    exit 1
  fi
  reject_path_exists "${ledger_dir}"
  require_file_contains "${case_dir}/stdout-second.txt" "AEGIS purge helper finished"
}

# F20 + F43 (composite-5 review P2-C5-2): a SIGKILLed capture owner leaves
# its WAN pins recorded in its own ledger directory. A purge deletes them
# (protocol 242) and then the directory, as it does for the client's.
run_capture_owner_ledger_case() {
  local case_dir="${tmpdir}/capture-owner-ledger"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"
  local ledger_dir="${fake_root}/var/lib/aegis-client-capture"
  local table="${case_dir}/route-table"
  local rc

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  make_route_table_ip_stub "${bindir}"
  seed_fake_install_root "${fake_root}"
  mkdir -p "${ledger_dir}"
  chmod 0700 "${ledger_dir}"
  (
    umask 077
    printf '%s\n' 'pid 5001' 'boot 00000000-0000-4000-8000-000000000000' 'start 9' \
      'proto 242' \
      'route ::ffff:0:0/96 via fe80::1 dev eth0' \
      'route 2001:db8:41::a1/128 via fe80::1 dev eth0' \
      > "${ledger_dir}/ipv6-exclude-routes.5001"
  )
  printf '%s\n' \
    '::ffff:0:0/96 fe80::1 eth0 242' \
    '2001:db8:41::a1/128 fe80::1 eth0 242' > "${table}"

  if run_route_table_purge "${case_dir}" "${fake_root}" "${bindir}" "${log_file}" "${table}" first; then
    rc=0
  else
    rc=$?
  fi
  if [[ "${rc}" -ne 0 ]]; then
    echo "purge of the capture owner's pins failed rc=${rc}" >&2
    cat "${case_dir}/stdout-first.txt" "${case_dir}/stderr-first.txt" >&2
    exit 1
  fi
  require_file_contains "${log_file}" "ip -6 route del 2001:db8:41::a1/128 via fe80::1 dev eth0 proto 242"
  require_file_contains "${log_file}" "ip -6 route del ::ffff:0:0/96 via fe80::1 dev eth0 proto 242"
  if [[ -s "${table}" ]]; then
    echo "the capture owner's pins outlived the purge: $(cat "${table}")" >&2
    exit 1
  fi
  reject_path_exists "${ledger_dir}"
  require_file_contains "${case_dir}/stdout-first.txt" "AEGIS purge helper finished"
}

# T7: the purge never deletes a route of another protocol, nor an untagged
# pin of an earlier build. A tagged record whose tuple now belongs to a
# static route is confirmed absent (no route of protocol 242) and goes; the
# static route stays. An untagged pin still listed keeps its ledger, the
# directory and an incomplete purge until someone removes it by hand.
run_exclude_ledger_untagged_case() {
  local case_dir="${tmpdir}/exclude-ledger-untagged"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"
  local ledger_dir="${fake_root}/run/aegis-client"
  local untagged="${ledger_dir}/ipv6-exclude-routes.4245"
  local tagged="${ledger_dir}/ipv6-exclude-routes.4246"
  local table="${case_dir}/route-table"
  local rc

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  make_route_table_ip_stub "${bindir}"
  seed_fake_install_root "${fake_root}"
  mkdir -p "${ledger_dir}"
  chmod 0700 "${ledger_dir}"
  (
    umask 077
    printf '%s\n' 'pid 4245' 'boot 00000000-0000-4000-8000-000000000000' 'start 7' \
      'route 2001:db8:41::30/128 via 2001:db8:1::2 dev wan6' \
      > "${untagged}"
    printf '%s\n' 'pid 4246' 'boot 00000000-0000-4000-8000-000000000000' 'start 8' \
      'proto 242' \
      'route 2001:db8:41::31/128 via 2001:db8:1::2 dev wan6' \
      > "${tagged}"
  )
  printf '%s\n' \
    '2001:db8:41::30/128 2001:db8:1::2 wan6 3' \
    '2001:db8:41::31/128 2001:db8:1::2 wan6 4' > "${table}"

  if run_route_table_purge "${case_dir}" "${fake_root}" "${bindir}" "${log_file}" "${table}" first; then
    rc=0
  else
    rc=$?
  fi
  if [[ "${rc}" -eq 0 ]]; then
    echo "purge reported success while an untagged pin is listed" >&2
    exit 1
  fi
  require_file_contains "${log_file}" "ip -6 route show exact 2001:db8:41::30/128 proto 3"
  require_file_contains "${log_file}" "ip -6 route del 2001:db8:41::31/128 via 2001:db8:1::2 dev wan6 proto 242"
  if grep -Eq 'ip -6 route del 2001:db8:41::30/128|ip -6 route del 2001:db8:41::31/128 via 2001:db8:1::2 dev wan6$' "${log_file}"; then
    echo "purge deleted an untagged pin or a route of any protocol" >&2
    exit 1
  fi
  require_file_contains "${table}" '2001:db8:41::30/128 2001:db8:1::2 wan6 3'
  require_file_contains "${table}" '2001:db8:41::31/128 2001:db8:1::2 wan6 4'
  require_path_exists "${untagged}"
  reject_path_exists "${tagged}"
  require_file_contains "${case_dir}/stdout-first.txt" "AEGIS purge helper incomplete"

  # Someone removed the untagged pin by hand; the next purge drops its record.
  printf '%s\n' '2001:db8:41::31/128 2001:db8:1::2 wan6 4' > "${table}"
  if run_route_table_purge "${case_dir}" "${fake_root}" "${bindir}" "${log_file}" "${table}" second; then
    rc=0
  else
    rc=$?
  fi
  if [[ "${rc}" -ne 0 ]]; then
    echo "the repeated purge failed rc=${rc}" >&2
    cat "${case_dir}/stdout-second.txt" "${case_dir}/stderr-second.txt" >&2
    exit 1
  fi
  reject_path_exists "${ledger_dir}"
  require_file_contains "${table}" '2001:db8:41::31/128 2001:db8:1::2 wan6 4'
  require_file_contains "${case_dir}/stdout-second.txt" "AEGIS purge helper finished"
}

run_server_only_case() {
  local case_dir="${tmpdir}/server-only"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" server --force > "${case_dir}/stdout.txt"

  reject_path_exists "${fake_root}/usr/local/bin/aegis-server"
  reject_path_exists "${fake_root}/usr/lib/sysusers.d/aegis-server.conf"
  reject_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-server.conf"
  require_path_exists "${fake_root}/usr/local/bin/aegis-client"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13"
  require_path_exists "${fake_root}/usr/local/bin/aegis-debian13-renamed"
  require_path_exists "${fake_root}/etc/aegis/client/aegis.toml"
  require_path_exists "${fake_root}/usr/lib/tmpfiles.d/aegis-client.conf"
  require_path_exists "${fake_root}/usr/share/aegis/shared-artifact"
}

run_last_role_removes_shared_case() {
  local case_dir="${tmpdir}/last-role"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"

  mkdir -p "${case_dir}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"
  rm -rf \
    "${fake_root}/usr/local/bin/aegis-server" \
    "${fake_root}/etc/systemd/system/aegis-server.service" \
    "${fake_root}/etc/aegis/server"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" client --force > "${case_dir}/stdout.txt"

  reject_path_exists "${fake_root}/usr/share/aegis"
  reject_path_exists "${fake_root}/usr/lib/systemd/system-preset/90-aegis.preset"
}

run_preserve_installer_input_case() {
  local case_dir="${tmpdir}/preserve-installer-input"
  local fake_root="${case_dir}/root"
  local bindir="${case_dir}/bin"
  local log_file="${case_dir}/commands.log"
  local runtime_tmp="${case_dir}/runtime-tmp"
  local preserved_parent=""
  local preserved_bundle=""
  local stale_client_tmp=""

  mkdir -p "${case_dir}" "${runtime_tmp}"
  make_stub_bin "${bindir}" "${log_file}"
  seed_fake_install_root "${fake_root}"
  preserved_parent="$(mktemp -d "${runtime_tmp}/aegis-client-bundle.XXXXXX")"
  preserved_bundle="${preserved_parent}/extracted/client-bundle"
  stale_client_tmp="$(mktemp -d "${runtime_tmp}/aegis-client-stale.XXXXXX")"
  mkdir -p "${preserved_bundle}"
  printf '%s\n' 'must-survive-purge' >"${preserved_bundle}/ca.pem"
  printf '%s\n' 'must-be-removed' >"${stale_client_tmp}/stale"

  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_TMPDIR="${runtime_tmp}" \
    AEGIS_PURGE_PRESERVE_PATH="${preserved_bundle}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${log_file}" \
    /bin/bash "${SCRIPT}" client --force >"${case_dir}/stdout.txt"

  require_path_exists "${preserved_bundle}/ca.pem"
  reject_path_exists "${stale_client_tmp}"
  require_file_contains "${case_dir}/stdout.txt" \
    "Preserving validated installer input; skipping client temporary-process sweep."
  require_file_contains "${case_dir}/stdout.txt" \
    "Preserving validated installer input during temporary cleanup."
  if grep -Fq -- "pkill -f ${runtime_tmp}/aegis-client-" "${log_file}"; then
    echo "purge swept the process family containing preserved installer input" >&2
    exit 1
  fi
}

run_device_guard_preservation_case() {
  local case_dir="${tmpdir}/device-guard" fake_root
  fake_root="${case_dir}/root"
  seed_fake_install_root "$fake_root"
  mkdir -p "$fake_root/var/lib/aegis-install/client"
  printf 'armed=1\n' > "$fake_root/var/lib/aegis-install/client/device-guard.conf"
  if AEGIS_PURGE_ROOT="$fake_root" bash "$SCRIPT" client --force > "$case_dir/armed.log" 2>&1; then
    echo 'guarded alternate-root purge unexpectedly succeeded' >&2; exit 1
  fi
  require_path_exists "$fake_root/usr/local/bin/aegis-client"
  require_path_exists "$fake_root/var/lib/aegis-install/client/device-guard.conf"
  require_file_contains "$case_dir/armed.log" 'generic purge refused before mutation'
  rm "$fake_root/var/lib/aegis-install/client/device-guard.conf"
  touch "$fake_root/etc/systemd/system/aegis-device-egress-guard.service"
  if AEGIS_PURGE_ROOT="$fake_root" bash "$SCRIPT" client --force > "$case_dir/orphan.log" 2>&1; then
    echo 'orphan guard purge unexpectedly succeeded' >&2; exit 1
  fi
  require_path_exists "$fake_root/usr/local/bin/aegis-client"
  require_path_exists "$fake_root/etc/systemd/system/aegis-device-egress-guard.service"
  require_file_contains "$case_dir/orphan.log" 'generic purge refused before mutation'
}

run_auto_v2_preservation_case() {
  local case_dir="${tmpdir}/auto-v2" fake_root marker selected count=0
  fake_root="${case_dir}/root"
  seed_fake_install_root "$fake_root"
  for selected in \
    /var/lib/aegis-auto/control \
    /var/lib/aegis-install/client/auto-guardian-install.json \
    /var/lib/aegis-install/client/auto-guard-first-arm.json \
    /var/lib/aegis-install/client/device-guard.conf \
    /var/lib/aegis-auto/fresh-passive-abort-current.json \
    /etc/systemd/system/aegis-auto-guardian.service \
    /etc/systemd/system/aegis-auto-guardian-watchdog.service \
    /etc/systemd/system/aegis-auto-terminal-transition.service \
    /etc/systemd/system/aegis-auto-terminal-observer.service \
    /etc/systemd/system/aegis-auto-terminal-a@.service \
    /etc/systemd/system/aegis-auto-terminal-b@.service \
    /etc/aegis-auto-terminal-source.json \
    /etc/aegis-auto-terminal-store.json \
    /usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook \
    /etc/systemd/system/aegis-auto-capture-topology.service \
    /etc/systemd/system/aegis-auto-trace-rollback-actor.service \
    /etc/systemd/system/aegis-device-egress-guard.service \
    /etc/systemd/system/aegis-foreign-policy-monitor.service \
    /etc/systemd/system/aegis-auto-clean-shutdown.service \
    /etc/systemd/system/aegis-device-dhcp-refresh.service \
    /etc/systemd/system/aegis-device-dhcp-refresh.timer \
    /etc/aegis/client-gateway.toml \
    /etc/aegis/gateway-bundle \
    /etc/aegis/gateway-capability.json \
    /etc/aegis/gateway.json \
    /etc/systemd/system/aegis-auto-gateway-apply.service \
    /etc/systemd/system/aegis-auto-gateway-authority.service \
    /etc/systemd/system/aegis-auto-gateway-boot-fence.service \
    /etc/systemd/system/aegis-auto-gateway-boot-recover.service \
    /etc/systemd/system/aegis-auto-gateway-identity.service \
    /etc/systemd/system/aegis-auto-gateway-identity.timer \
    /etc/systemd/system/aegis-auto-gateway-identity.service.d/40-writepath.conf \
    /etc/systemd/system/aegis-auto-gateway-optout.service \
    /etc/systemd/system/aegis-auto-gateway-recover.service \
    /etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf \
    /etc/systemd/system/aegis-client.service.d/41-gateway-config.conf \
    /etc/systemd/system/multi-user.target.wants/aegis-auto-gateway-boot-recover.service \
    /etc/systemd/system/sysinit.target.requires/aegis-auto-gateway-boot-fence.service \
    /etc/systemd/system/sysinit.target.wants/aegis-auto-gateway-boot-fence.service \
    /run/aegis-gateway-view \
    /usr/lib/sysusers.d/aegis-gateway.conf \
    /usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf \
    /var/lib/aegis-install/client/gateway-b14-private-view \
    /var/lib/aegis-install/client/gateway-b14.boot-recovery.json \
    /var/lib/aegis-install/client/gateway-b14.client-stage.json \
    /var/lib/aegis-install/client/gateway-b14.emergency.json \
    /var/lib/aegis-install/client/gateway-b14.identity-stage.json \
    /var/lib/aegis-install/client/gateway-b14.json \
    /var/lib/aegis-install/client/gateway-b14.optout-actors.json \
    /var/lib/aegis-install/client/gateway-b14.private-view.json \
    /var/lib/aegis-install/client/gateway-enrollment.json; do
    marker="$fake_root$selected"
    mkdir -p "$(dirname "$marker")"
    if [[ "$selected" == /var/lib/aegis-auto/control ]]; then
      mkdir "$marker"
      printf 'pending\n' > "$marker/current.json"
    elif [[ "$selected" == /etc/systemd/system/aegis-foreign-policy-monitor.service ]]; then
      ln -s /missing "$marker"
    else
      printf 'retained owner\n' > "$marker"
    fi
    if AEGIS_PURGE_ROOT="$fake_root" bash "$SCRIPT" client --force > "$case_dir/force-$count.log" 2>&1; then
      echo "AUTO V2 owner $selected unexpectedly allowed purge" >&2; exit 1
    fi
    require_path_exists "$fake_root/usr/local/bin/aegis-client"
    require_file_contains "$case_dir/force-$count.log" 'generic purge refused before mutation'
    if AEGIS_PURGE_ROOT="$fake_root" bash "$SCRIPT" client > "$case_dir/dry-run-$count.log" 2>&1; then
      echo "AUTO V2 owner $selected unexpectedly allowed dry-run" >&2; exit 1
    fi
    require_file_contains "$case_dir/dry-run-$count.log" 'generic purge refused before mutation'
    if [[ "$selected" == /var/lib/aegis-auto/control ]]; then
      rm "$marker/current.json"
      rmdir "$marker"
    else
      rm "$marker"
    fi
    count=$((count + 1))
  done
  [[ "$count" -eq 51 ]] || { echo 'AUTO V2 owner matrix incomplete' >&2; exit 1; }
  echo "PASS: ${count} AUTO V2 owners each refuse force and dry-run before mutation"
}

# Cross-check the actual fresh-admission path sets against actual removal and
# pre-mutation ownership gates. The shared legacy config is an all-role removal;
# client-only purge deliberately preserves it on a combined host.
python3 - "${ROOT}" <<'PY_FRESH_PURGE_COVERAGE'
import ast
from pathlib import Path
import re
import sys
root = Path(sys.argv[1])
module = ast.parse((root/'scripts/lib/aegis_installer_auto_v2.py').read_text())
fresh = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == 'fresh_installed_package')
sets = []
for node in fresh.body:
    if not isinstance(node, ast.For) or not isinstance(node.iter, ast.Call):
        continue
    if not isinstance(node.iter.func, ast.Name) or node.iter.func.id != 'enumerate':
        continue
    if any(isinstance(n, ast.Constant) and n.value in ('absent_path', 'empty_dir') for n in ast.walk(node)):
        sets.extend(ast.literal_eval(node.iter.args[0]))
assert len(sets) == len(set(sets)) == 25
purge = (root/'scripts/purge-installed-aegis.sh').read_text()
removed = re.findall(r'remove_path "\$\(path_in_root "(/[^"$]+)"\)"', purge)
gate = purge[purge.index('for selected in'):purge.index('cleanup_auto_runtime_logs check')]
assert '/var/lib/aegis-auto/control' in gate and 'exit 1' in gate
builder = (root/'scripts/build-split-deb-packages.sh').read_text()
owner_line = re.compile(r'^\s+(/[^\\\s;]+)', re.M)
purge_owners = owner_line.findall(gate.split('for selected in', 1)[1].split('; do', 1)[0])
# The DEB hooks now authenticate source and delegate to the typed coordinator;
# the old inline shell owner loop no longer exists. Generic alternate-root
# purge still refuses every owner above before mutation (executed below).
assert len(purge_owners) == len(set(purge_owners)) == 51
fixture = (root/'scripts/test-purge-installed-aegis-contract.sh').read_text()
owner_case = fixture.split('run_auto_v2_preservation_case() {', 1)[1].split('\n}', 1)[0]
fixture_owners = owner_line.findall(owner_case.split('for selected in', 1)[1].split('; do', 1)[0])
assert len(fixture_owners) == 51 and set(fixture_owners) == set(purge_owners)
prerm = builder[builder.index('write_prerm() {'):builder.index('write_postrm() {')]
assert 'write_client_removal_hook "$path" prerm' in prerm
hook = builder.split("<<'PY_REMOVAL'\n", 1)[1].split('\nPY_REMOVAL', 1)[0]
hook_ast = ast.parse(hook)
calls = {(n.func.value.id, n.func.attr) for n in ast.walk(hook_ast)
         if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
         and isinstance(n.func.value, ast.Name)}
assert {('coordinator', 'passive_package_prerm'),
        ('coordinator', '_passive_removal_no_owner'),
        ('coordinator', '_passive_removal_actors'),
        ('coordinator', '_passive_removal_recheck_payload')} <= calls
passive_prerm = next(n for n in module.body if isinstance(n, ast.FunctionDef)
                    and n.name == 'passive_package_prerm')
assert any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
           and isinstance(n.func.value, ast.Name)
           and n.func.value.id == 'uninstall_journal'
           and n.func.attr == 'verify_package_handoff'
           for n in ast.walk(passive_prerm))
special = '/etc/systemd/system/aegis-device-egress-guard.service'
assert special in purge and 'recover_client_device_guard || {' in purge
for name in sets:
    if name in purge_owners or name.startswith('/var/lib/aegis-auto/control/'):
        continue
    assert any(name == parent or name.startswith(parent+'/') for parent in removed), name
assert '/var/lib/aegis-install/auto-client' in removed
assert '/etc/aegis/aegis.toml' in sets and '/etc/aegis' in removed
print('PASS: all fresh absent/empty paths have purge removal or ownership refusal; shared legacy config requires all-role purge')
PY_FRESH_PURGE_COVERAGE

# CHG-2026-11-14-30: the release purge fails closed like the aegis-server
# postrm (D3): links, other devices and mounts at or below a target refuse
# before the first deletion; the product's own aegis.toml link is unlinked.
fs_purge_run() {
  local case_dir="$1" mode="$2" fake_root="$1/root" bindir="$1/bin"
  shift 2
  make_stub_bin "${bindir}" "${case_dir}/commands.log"
  env \
    AEGIS_PURGE_ROOT="${fake_root}" \
    AEGIS_PURGE_SYSTEMCTL_BIN="${bindir}/systemctl" \
    AEGIS_PURGE_IPTABLES_BIN="${bindir}/iptables" \
    AEGIS_PURGE_IP6TABLES_BIN="${bindir}/ip6tables" \
    AEGIS_PURGE_NFT_BIN="${bindir}/nft" \
    AEGIS_PURGE_IP_BIN="${bindir}/ip" \
    AEGIS_PURGE_PKILL_BIN="${bindir}/pkill" \
    AEGIS_PURGE_USERDEL_BIN="${bindir}/userdel" \
    AEGIS_PURGE_GROUPDEL_BIN="${bindir}/groupdel" \
    AEGIS_PURGE_TEST_LOG="${case_dir}/commands.log" \
    AEGIS_PURGE_MOUNTINFO="${case_dir}/mountinfo" \
    AEGIS_UNINSTALL_SKIP_ROOT_CHECK=1 \
    "$@" /bin/bash "${SCRIPT}" all ${mode} > "${case_dir}/out.txt" 2>&1
}

fs_purge_case() {
  local name="$1" mode="$2" expect="$3" case_dir="${tmpdir}/fs-$1"
  mkdir -p "${case_dir}/outside"
  seed_fake_install_root "${case_dir}/root"
  printf 'outside\n' > "${case_dir}/outside/sentinel"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n' > "${case_dir}/mountinfo"
  "fs_setup_${name}" "${case_dir}/root" "${case_dir}"
  local rc=0
  fs_purge_run "${case_dir}" "${mode}" || rc=$?
  if [[ "${expect}" == refuse ]]; then
    if [[ "${rc}" -eq 0 ]]; then
      echo "fs case ${name} (${mode:-dry-run}) unexpectedly purged" >&2; cat "${case_dir}/out.txt" >&2; exit 1
    fi
    require_file_contains "${case_dir}/out.txt" 'AEGIS purge refused'
    require_path_exists "${case_dir}/root/usr/local/bin/aegis-server"
    require_path_exists "${case_dir}/root/usr/local/bin/aegis-client"
    require_path_exists "${case_dir}/root/usr/lib/sysusers.d/aegis-server.conf"
    require_path_exists "${case_dir}/root/var/lib/aegis-client/state"
  else
    if [[ "${rc}" -ne 0 ]]; then
      echo "fs case ${name} unexpectedly refused" >&2; cat "${case_dir}/out.txt" >&2; exit 1
    fi
    reject_path_exists "${case_dir}/root/etc/aegis"
    reject_path_exists "${case_dir}/root/var/lib/aegis-server"
    reject_path_exists "${case_dir}/root/var/lib/aegis-client"
  fi
  require_path_exists "${case_dir}/outside/sentinel"
}

fs_setup_linked_root() {
  mv "$1/var/lib/aegis-server" "$2/outside/server-state"
  ln -s "$2/outside/server-state" "$1/var/lib/aegis-server"
}
fs_setup_linked_ancestor() {
  mv "$1/etc/aegis" "$2/outside/etc-aegis"
  ln -s "$2/outside/etc-aegis" "$1/etc/aegis"
}
fs_setup_inner_link() { ln -s "$2/outside" "$1/var/lib/aegis-client/escape"; }
fs_setup_client_ledger_link() {
  mkdir -p "$1/run/aegis-client"
  chmod 0700 "$1/run/aegis-client"
  ln -s "$2/outside" "$1/run/aegis-client/escape"
}
fs_setup_owner_ledger_link() {
  mkdir -p "$1/var/lib/aegis-client-capture"
  chmod 0700 "$1/var/lib/aegis-client-capture"
  ln -s "$2/outside" "$1/var/lib/aegis-client-capture/escape"
}
fs_setup_mount_on_target() {
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n97 22 8:1 /srv %s rw - ext4 /dev/sda1 rw\n' \
    "$(cd "$1" && pwd -P)/var/lib/aegis-server" > "$2/mountinfo"
}
fs_setup_mount_below_target() {
  mkdir -p "$1/var/lib/aegis-client/cache"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n98 22 0:44 / %s rw - tmpfs tmpfs rw\n' \
    "$(cd "$1" && pwd -P)/var/lib/aegis-client/cache" > "$2/mountinfo"
}
fs_setup_unrelated_mount() {
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n99 22 8:2 / %s rw - ext4 /dev/sda2 rw\n' \
    "$(cd "$1" && pwd -P)/var" > "$2/mountinfo"
}
fs_setup_product_config_link() {
  rm -f "$1/etc/aegis/client/aegis.toml"
  printf 'bundle\n' > "$1/etc/aegis/client/aegis-client.toml"
  ln -s aegis-client.toml "$1/etc/aegis/client/aegis.toml"
}

# Runtime ledgers must refuse in the common preflight, not only when the
# networking cleanup eventually reaches remove_path (after host mutations).
fs_setup_runtime_dir() {
  mkdir -p "$1/run/aegis-client"
  chmod 0700 "$1/run/aegis-client"
  printf 'route 2001:db8::1/128 via fe80::1 dev eth0\n' > "$1/run/aegis-client/ipv6-exclude-routes.4242"
  chmod 0600 "$1/run/aegis-client/ipv6-exclude-routes.4242"
}
fs_setup_runtime_link() {
  mkdir -p "$1/run"
  ln -s "$2/outside" "$1/run/aegis-client"
}
fs_setup_runtime_ledger_link() {
  fs_setup_runtime_dir "$@"
  ln -s "$2/outside/sentinel" "$1/run/aegis-client/ipv6-exclude-routes"
}
fs_setup_runtime_ledger_hardlink() {
  fs_setup_runtime_dir "$@"
  ln "$1/run/aegis-client/ipv6-exclude-routes.4242" "$2/outside/ledger"
}
fs_setup_runtime_legacy_hardlink() {
  fs_setup_runtime_ledger_hardlink "$@"
  mv "$1/run/aegis-client/ipv6-exclude-routes.4242" "$1/run/aegis-client/ipv6-exclude-routes"
}
fs_setup_runtime_writable() {
  fs_setup_runtime_dir "$@"
  chmod 0770 "$1/run/aegis-client"
}
fs_setup_runtime_mount() {
  fs_setup_runtime_dir "$@"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n98 22 0:44 / %s rw - tmpfs tmpfs rw\n' \
    "$(cd "$1" && pwd -P)/run/aegis-client" > "$2/mountinfo"
}

run_fs_target_coverage() {
  # Include variable-based removals; unknown forms must not silently escape.
  python3 -I -B - "${SCRIPT}" <<'PY_FS_TARGETS'
import re, sys
text = open(sys.argv[1]).read()
body = text.split('\npurge_fs_targets() {\n', 1)[1].split('\n}\n', 1)[0]
called = set(re.findall(r'remove_path "\$\(path_in_root "?([^")]+)"?\)"', text))
# Directories removed through a variable: the WAN pin ledger directories
# (the client's and the F20 capture owner's, review P2-R7-2).
ledger_dirs = set(re.findall(r'^\s*reap_exclude_ledger_dir (/\S+)$', text, re.M))
assert ledger_dirs == {'/run/aegis-client', '/var/lib/aegis-client-capture'}, ledger_dirs
called |= ledger_dirs
for name, function in re.findall(r'^(\w+)\(\) \{\n(.*?)^\}', text, re.M | re.S):
    for variable in re.findall(r'^\s+remove_path "\$\{(\w+)\}"$', function, re.M):
        assigned = re.findall(r'\b' + re.escape(variable) + r'="\$\(path_in_root (/[^\s"$]+)\)"', function)
        if assigned:
            assert len(set(assigned)) == 1, (variable, assigned)
            called.update(assigned)
        elif name == 'reap_exclude_ledger_dir' and variable == 'dir':
            # The ledger directory is the function's argument, one of the
            # ledger_dirs above, and nothing else assigns it.
            assert re.findall(r'^\s+dir=(.*)$', function, re.M) == ['"$(path_in_root "$1")"'], function
        elif name == 'reap_exclude_ledger_dir' and variable == 'file':
            # A confirmed ledger file directly inside that directory, which
            # the directory preflight covers recursively.
            assert re.findall(r'^\s+done < <\(find (.*)\)$', function, re.M) == [
                '"${dir}" -maxdepth 1 -type f -name \'ipv6-exclude-routes*\' ! -name \'.*\' -print0'], function
        else:
            # The one dynamic removal enumerates exactly the same boot backups
            # as preflight; reject new unresolved variable-based removals.
            assert variable == 'entry', variable
            loop = re.search(r'^  for entry in (.*?); do\n(.*?)^  done', function, re.M | re.S)
            assert loop is not None
            assert loop.group(1) in body and loop.group(2).splitlines()[0] in body
missing = sorted(path for path in called if path not in body)
assert called and not missing, missing
# The directory preflight recursively covers both current and legacy ledgers.
assert '/run/aegis-client' in called
assert "-name 'ipv6-exclude-routes*'" in text
main = text[text.index('\ninfo "AEGIS purge scope"'):]
assert main.index('preflight_fs_targets') < main.index('purge_server_role')
assert main.index('preflight_fs_targets') < main.index('purge_client_role')
assert 'fs_purge preflight "${targets[@]}"' in text
assert 'fs_purge remove "$(root_relative "${target}")"' in text
print('PASS: purge_fs_targets preflights all %d remove_path targets, including runtime ledgers and both WAN pin ledger directories' % len(called))
PY_FS_TARGETS
}

# CHG-2026-11-14-32: the secret erase (retained copies, enrollment archives,
# device identity) is preflighted with the role and removed fail-closed.
fs_receipt() { printf '%s/var/lib/aegis-auto-uninstall-completed-%s' "$1" cccccccccccccccccccccccccccccccc; }
fs_setup_mount_under_receipt() {
  mkdir -p "$(fs_receipt "$1")/backup"; chmod 0700 "$(fs_receipt "$1")"
  printf 'event\n' > "$(fs_receipt "$1")/backup/event.log"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n98 22 0:44 / %s rw - tmpfs tmpfs rw\n' \
    "$(cd "$1" && pwd -P)/var/lib/$(basename "$(fs_receipt "$1")")/backup" > "$2/mountinfo"
}
fs_setup_mount_under_identity() {
  mkdir -p "$1/var/lib/aegis-identity/client"; chmod 0700 "$1/var/lib/aegis-identity/client"
  printf 'key\n' > "$1/var/lib/aegis-identity/client/device.key"; chmod 0600 "$1/var/lib/aegis-identity/client/device.key"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n98 22 0:44 / %s rw - tmpfs tmpfs rw\n' \
    "$(cd "$1" && pwd -P)/var/lib/aegis-identity/client" > "$2/mountinfo"
}
fs_setup_link_in_receipt() {
  mkdir -p "$(fs_receipt "$1")/backup"; chmod 0700 "$(fs_receipt "$1")"
  ln -s "$2/outside/sentinel" "$(fs_receipt "$1")/backup/aegis.toml"
}

# The executor 12:49Z: a secret-erase refusal (here a hard-linked key inside a
# retained copy) must come before the role purge deletes anything.
run_secret_erase_preflight_case() {
  local case_dir="${tmpdir}/fs-secret-first" rc=0
  mkdir -p "${case_dir}/outside"
  seed_fake_install_root "${case_dir}/root"
  printf '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n' > "${case_dir}/mountinfo"
  mkdir -p "$(fs_receipt "${case_dir}/root")/backup"; chmod 0700 "$(fs_receipt "${case_dir}/root")"
  printf 'key\n' > "$(fs_receipt "${case_dir}/root")/backup/device.key"
  ln "$(fs_receipt "${case_dir}/root")/backup/device.key" "${case_dir}/outside/key-hard-link"
  fs_purge_run "${case_dir}" --force || rc=$?
  [[ "${rc}" -ne 0 ]] || { echo "secret erase refusal came after the purge" >&2; cat "${case_dir}/out.txt" >&2; exit 1; }
  # The fs preflight (hard link, CHG-2026-11-14-32 P1-a) or the secret-erase
  # check refuses first; either way before the first deletion.
  grep -Eq 'retained secret is not a regular root file|has another hard link' "${case_dir}/out.txt" || {
    echo "secret erase refusal reason missing" >&2; cat "${case_dir}/out.txt" >&2; exit 1; }
  require_path_exists "${case_dir}/root/usr/local/bin/aegis-server"
  require_path_exists "${case_dir}/root/usr/local/bin/aegis-client"
  require_path_exists "${case_dir}/root/var/lib/aegis-client/state"
  echo "PASS: the secret erase refuses before the first deletion"
}

run_fs_fail_closed_cases() {
  local name
  for name in runtime_link runtime_ledger_link runtime_ledger_hardlink runtime_legacy_hardlink runtime_writable runtime_mount; do
    fs_purge_case "${name}" --force refuse
    # No systemd/network command may precede a runtime-tree refusal.
    [[ ! -s "${tmpdir}/fs-${name}/commands.log" ]] || {
      echo "runtime preflight ${name} ran host commands before refusal" >&2; exit 1;
    }
  done
  run_secret_erase_preflight_case
  fs_purge_case mount_under_receipt --force refuse
  require_path_exists "$(fs_receipt "${tmpdir}/fs-mount_under_receipt/root")/backup/event.log"
  fs_purge_case mount_under_identity --force refuse
  require_path_exists "${tmpdir}/fs-mount_under_identity/root/var/lib/aegis-identity/client/device.key"
  fs_purge_case link_in_receipt --force purge
  reject_path_exists "$(fs_receipt "${tmpdir}/fs-link_in_receipt/root")"
  fs_purge_case linked_root --force refuse
  fs_purge_case linked_ancestor --force refuse
  fs_purge_case inner_link --force refuse
  fs_purge_case mount_on_target --force refuse
  fs_purge_case mount_below_target --force refuse
  fs_purge_case linked_root '' refuse
  fs_purge_case unrelated_mount --force purge
  fs_purge_case product_config_link --force purge
  # Review P2-R7-2: the WAN pin ledger directories (the client's and the F20
  # capture owner's) are preflighted too, so a link in either refuses the
  # purge before the first stop, firewall or route change.
  fs_purge_case client_ledger_link --force refuse
  fs_purge_case owner_ledger_link --force refuse
  local name
  for name in client_ledger_link owner_ledger_link; do
    if grep -Eq '^(systemctl (stop|disable|kill)|ip -6 route del|iptables -t|ip6tables -t|nft (delete|flush)|pkill|userdel|groupdel) ' \
      "${tmpdir}/fs-${name}/commands.log"; then
      echo "fs case ${name}: purge changed state before refusing" >&2
      cat "${tmpdir}/fs-${name}/commands.log" >&2
      exit 1
    fi
  done
  echo "PASS: release purge fails closed on links, other devices and mounts"
}

# Both pre-mutation typed purge delegations -- an installed client package and
# an activated V2 owner, each only for a live-root forced client purge -- hand
# the whole transition to run_packaged_client_uninstall. After the read-only
# preflight it passes the coordinator argv to the retained-identity journal,
# whose engine publishes the snapshot intent, runs the coordinator and restores
# the identity under one lock. The running bash parses the helper (bash -n
# first, then a function wrapper that declare -f prints and nothing calls), and
# Python's ast parses the journal engine bash would feed to python3. Comments
# vanish, nesting is structure: the journal, recovery and delegation helpers,
# the pending-journal gate, both delegation branches and their conditions, and
# the engine's snapshot(), restore() and driver must equal the expected parse.
# A commented, no-op, dead, shadowed or reordered step cannot match. Every
# mutant below must be refused.
python3 -I -B - "${ROOT}" "${BASH}" <<'PY_PURGE_DELEGATION'
import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
bash = sys.argv[2]
source = (root / 'scripts/purge-installed-aegis.sh').read_text()

CANON = r'''nl=$'\n'
src=$(<"$1") || exit 3
eval "__aegis_purge_canon() {${nl}${src}${nl}}" || exit 4
declare -f __aegis_purge_canon
'''

# The journal heredoc body, the 51 V2 owners and the rest of both gates are
# placeholders; everything else from the journal function to the end of the
# owner loop must equal bash's parse of the installed helper.
EXPECTED_SHELL = r'''retained_identity_journal() {
  python3 -I -B - "${PURGE_ROOT}" "$@" <<'PY_IDENTITY_JOURNAL'
__AEGIS_JOURNAL_ENGINE__
PY_IDENTITY_JOURNAL
}
recover_retained_client_identity() {
  retained_identity_journal recover
}
run_packaged_client_uninstall() {
  local rc=0
  bash "${BASH_SOURCE[0]}" client --preflight-only || return $?
  retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}" \
    /usr/bin/python3 -I -B \
    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    echo "removal_scope=selected-installation role=${ROLE} full_erasure=not-claimed"
  fi
  return "${rc}"
}
if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then
IDENTITY_JOURNAL_OWNED=0
if [[ -n "${AEGIS_RETAIN_IDENTITY_LOCK_FD:-}" ]]; then
  bash "${BASH_SOURCE[0]}" client --preflight-only
  retained_identity_journal owned
  IDENTITY_JOURNAL_OWNED=1
  RETAIN_DEVICE_IDENTITY=1
fi
if [[ "${ROLE}" == client || "${ROLE}" == all ]]; then
  if [[ "${IDENTITY_JOURNAL_OWNED}" == 0 ]] &&
     [[ -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/active" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/active" ||
        -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/done" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/done" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity" ]]; then
    [[ "${FORCE}" == 1 ]] || {
      echo 'Pending retained identity journal requires --force recovery; purge refused' >&2
      exit 1
    }
    recover_retained_client_identity
    echo 'retained_identity=recovered purge=not-performed rerun-after-review'
    exit 4
  fi
  if [[ "${IDENTITY_JOURNAL_OWNED}" == 0 &&
        -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity" ]]; then
    bash "${BASH_SOURCE[0]}" client --preflight-only
    retained_identity_journal check
  fi
fi
fi
V2_TERMINAL_HANDOFF=0
if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then
if [[ "$ROLE" == client || "$ROLE" == all ]]; then
  if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client && -x /usr/bin/dpkg-query &&
        ! -e /var/lib/aegis-auto-uninstall && ! -L /var/lib/aegis-auto-uninstall ]]; then
    if package_state="$(/usr/bin/dpkg-query --show --showformat='${db:Status-Status}' frivane-client 2>/dev/null)"; then
      if [[ "$package_state" != not-installed ]]; then
        run_packaged_client_uninstall
        exit $?
      fi
    fi
  fi
  for selected in __AEGIS_V2_OWNERS__; do
    selected="$(path_in_root "$selected")"
    if [[ -e "$selected" || -L "$selected" ]]; then
      if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client ]]; then
        run_packaged_client_uninstall
        exit $?
      fi
      echo 'AUTO V2 ownership requires its typed serial stop and guard teardown; generic purge refused before mutation.' >&2
      exit 1
    fi
  done
  __AEGIS_REST_OF_CLIENT_GATE__
fi
__AEGIS_REST_OF_PREFLIGHT_GATE__
fi
'''

EXPECTED_PRELUDE = r'''import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
action = sys.argv[2]
store = root / 'var/lib/aegis-retain-identity'
active = store / 'active'
done = store / 'done'
LIMIT = 4 * 1024 * 1024
'''

ENGINE_FUNCTIONS = ('need', 'exists', 'info', 'parents', 'sync', 'read', 'write', 'live_for',
                    'digest', 'unique', 'load', 'cleanup_done', 'restore', 'snapshot')

# snapshot() publishes intent.json only after every payload is durable; the
# driver runs the coordinator after snapshot() and calls restore() after it
# on every exit status, all under the one journal lock.
EXPECTED_RESTORE = r'''def restore():
    cleanup_done()
    if not exists(active):
        return
    records = load(active)  # Validate the entire snapshot before any mutation.
    temporary = active / 'restore.tmp'
    if exists(temporary):
        temporary.unlink()
        sync(active)
    for index, item in enumerate(records):
        live = live_for(item['path'])
        parents(live.parent, create=True)
        need(live.parent.stat().st_dev == store.stat().st_dev)
        if item['type'] == 'dir':
            if not exists(live):
                live.mkdir(mode=0o700)
                os.chmod(live, 0o700)
                sync(live.parent)
            info(live, directory=True)
            continue
        source = active / ('f%03d' % index)
        if exists(live):
            data = read(live, private=True)
            need(len(data) == item['size'] and digest(data) == item['sha256'])
        if exists(source):
            write(temporary, read(source, private=True))
            os.replace(temporary, live)
            sync(live.parent)
            sync(active)
        fd = os.open(live, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        sync(live.parent)
        data = read(live, private=True)
        need(len(data) == item['size'] and digest(data) == item['sha256'])
    os.rename(active, done)
    sync(store)
    cleanup_done()
'''

EXPECTED_SNAPSHOT = r'''def snapshot():
    need(not exists(active) and not exists(done))
    records = []
    payloads = []

    def add(rel, path):
        need(len(records) < 64)
        parents(path.parent)
        st = path.lstat()
        directory = stat.S_ISDIR(st.st_mode)
        info(path, directory=directory, private=not directory)
        need(st.st_dev == store.stat().st_dev)
        item = {'path': rel, 'origin': str(path), 'type': 'dir' if directory else 'file'}
        index = len(records)
        records.append(item)
        if directory:
            for child in sorted(path.iterdir()):
                add(rel + '/' + child.name, child)
        else:
            need(len(payloads) < 32)
            data = read(path)
            item.update(sha256=digest(data), size=len(data))
            payloads.append((index, data))

    identity = root / 'var/lib/aegis-identity/client'
    parents(identity.parent)
    if exists(identity):
        info(identity, directory=True)
        add('identity', identity)
    recovery = root / 'var/lib/aegis-gateway-recovery'
    if exists(recovery):
        parents(recovery)
        for child in sorted(recovery.iterdir()):
            if re.fullmatch(r'gateway-enrollment\.failed\.[0-9a-f]{24}', child.name):
                info(child, directory=True)
                add('recovery/' + child.name, child)
    active.mkdir(mode=0o700)
    os.chmod(active, 0o700)
    sync(store)
    for index, data in payloads:
        write(active / ('f%03d' % index), data)
    sync(active)
    intent = json.dumps({'version': 1, 'root': str(root), 'records': records},
                        separators=(',', ':')).encode('ascii')
    write(active / 'intent.tmp', intent)
    os.rename(active / 'intent.tmp', active / 'intent.json')
    sync(active)
    sync(store)
    need(load(active) == records)
'''

EXPECTED_DRIVER = r'''try:
    need(root.is_absolute() and (root == Path('/') or os.geteuid() == root.stat().st_uid))
    need('..' not in root.parts and not str(root).startswith('//'))
    if root == Path('/'):
        need(os.geteuid() == 0)
    install_raw = os.environ.get('AEGIS_BOOT_POLICY_INSTALL_FD')
    install_fds = () if install_raw is None else (int(install_raw),)
    if action == 'run' and sys.argv[3] == '0' and not exists(store):
        sys.exit(subprocess.call(sys.argv[4:], pass_fds=install_fds))
    parents(store.parent, create=action == 'run')
    if not exists(store) and action == 'recover':
        sys.exit(0)
    if not exists(store):
        store.mkdir(mode=0o700)
        os.chmod(store, 0o700)
        sync(store.parent)
    info(store, directory=True, private=True)
    need({p.name for p in store.iterdir()} <= {'lock', 'active', 'done'})
    lock = store / 'lock'
    if not exists(lock):
        need(action == 'run')
        write(lock, b'identity-retention-lock-v1\n')
        sync(store)
    info(lock, private=True)
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
    need(os.fstat(fd).st_ino == lock.lstat().st_ino)
    if action == 'owned':
        inherited = int(os.environ['AEGIS_RETAIN_IDENTITY_LOCK_FD'])
        need(64 <= inherited <= 1024)
        held = os.fstat(inherited)
        need((held.st_dev, held.st_ino) == (os.fstat(fd).st_dev, os.fstat(fd).st_ino))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            need(False)  # Merely opening a matching file is not lock custody.
        fcntl.flock(inherited, fcntl.LOCK_EX | fcntl.LOCK_NB)
        load(active)
        sys.exit(0)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    need(not (exists(active) and exists(done)))
    if action == 'check':
        need(not exists(active) and not exists(done))
    elif action == 'recover':
        restore()
    else:
        need(action == 'run' and sys.argv[3] in ('0', '1'))
        need(not exists(active) and not exists(done))
        retain = sys.argv[3] == '1'
        environment = dict(os.environ)
        environment.pop('AEGIS_RETAIN_IDENTITY_LOCK_FD', None)
        inherited = ()
        if retain:
            snapshot()
            child_fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64)
            environment['AEGIS_RETAIN_IDENTITY_LOCK_FD'] = str(child_fd)
            inherited = (child_fd,)
        rc = subprocess.call(sys.argv[4:], pass_fds=(*inherited, *install_fds), env=environment)
        if retain:
            restore()
        sys.exit(rc if rc >= 0 else 128 - rc)
except (OSError, ValueError, KeyError, TypeError, RecursionError):
    sys.exit('retained identity journal refused; private recovery evidence kept')
'''

SHELL_NAMES = ('retained_identity_journal', 'recover_retained_client_identity',
               'run_packaged_client_uninstall')
SHADOWED = {'python3', 'bash', 'exit', 'return', 'echo', 'local'}
RETAIN_ASSIGNMENTS = ['    RETAIN_DEVICE_IDENTITY=0;', '                RETAIN_DEVICE_IDENTITY=1;',
                      '            RETAIN_DEVICE_IDENTITY=1;']
LOOP_HEAD = '            for selected in '


class Mismatch(Exception):
    pass


def environment():
    return {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': 'C'}


def syntax_ok(text, scratch):
    path = Path(scratch) / 'syntax.sh'
    path.write_text(text)
    return subprocess.run([bash, '-n', str(path)], cwd=scratch, capture_output=True,
                          timeout=60, env=environment()).returncode == 0


def parsed(text, scratch):
    # bash -n refuses a stray top-level `}` first, so the wrapper below can
    # only define the function; nothing in the source is executed.
    if not syntax_ok(text, scratch):
        raise Mismatch('bash -n refused the source')
    path = Path(scratch) / 'source.sh'
    path.write_text(text)
    result = subprocess.run([bash, '--norc', '--noprofile', '-c', CANON, 'canon', str(path)],
                            cwd=scratch, capture_output=True, text=True, timeout=60,
                            env=environment())
    lines = result.stdout.splitlines()
    if (result.returncode != 0 or result.stderr or len(lines) < 3
            or lines[0].split() != ['__aegis_purge_canon', '()']
            or lines[1].strip() != '{' or lines[-1].strip() != '}'):
        raise Mismatch('bash did not print the parsed source')
    return lines[2:-1]


def source_owners(text):
    gate = text[text.index('for selected in'):]
    listing = gate.split('for selected in', 1)[1].split('; do', 1)[0]
    return re.findall(r'^\s+(/[^\\\s;]+)', listing, re.M)


def dumps(nodes):
    return [ast.dump(node) for node in nodes]


def engine_mismatch(engine):
    try:
        module = ast.parse(engine)
    except SyntaxError:
        return 'journal engine does not parse'
    prelude = ast.parse(EXPECTED_PRELUDE).body
    body = module.body
    if dumps(body[:len(prelude)]) != dumps(prelude):
        return 'journal engine prelude differs'
    functions = body[len(prelude):-1]
    if [node.name if isinstance(node, ast.FunctionDef) else None
            for node in functions] != list(ENGINE_FUNCTIONS):
        return 'journal engine definitions differ'
    named = {node.name: node for node in functions}
    for name, text in (('restore', EXPECTED_RESTORE), ('snapshot', EXPECTED_SNAPSHOT)):
        if dumps([named[name]]) != dumps(ast.parse(text).body):
            return 'journal %s() differs' % name
    if dumps(body[-1:]) != dumps(ast.parse(EXPECTED_DRIVER).body):
        return 'journal driver differs'
    bindings = {}
    calls = {}
    for node in ast.walk(module):
        names = []
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names = [node.name]
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            names = [node.id]
        elif isinstance(node, ast.alias):
            names = [(node.asname or node.name).split('.')[0]]
        elif isinstance(node, ast.arg):
            names = [node.arg]
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names = list(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names = [node.name]
        elif (isinstance(node, ast.Attribute) and not isinstance(node.ctx, ast.Load)
              and isinstance(node.value, ast.Name)):
            names = [node.value.id + '.' + node.attr]
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                calls[func.id] = calls.get(func.id, 0) + 1
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                key = func.value.id + '.' + func.attr
                calls[key] = calls.get(key, 0) + 1
        for name in names:
            bindings[name] = bindings.get(name, 0) + 1
    protected = set(ENGINE_FUNCTIONS) | {'fcntl', 'hashlib', 'json', 'os', 're', 'stat',
                                         'subprocess', 'sys', 'Path', 'root', 'action',
                                         'store', 'active', 'done', 'LIMIT'}
    rebound = sorted(name for name in protected if bindings.get(name) != 1)
    if rebound or any('.' in name for name in bindings):
        return 'journal engine rebinds %r' % (rebound or sorted(n for n in bindings if '.' in n))
    spawns = {name: count for name, count in calls.items()
              if name.startswith(('subprocess.', 'os.exec', 'os.spawn', 'os.posix_spawn'))
              or name in ('os.system', 'os.popen', 'os.fork')}
    if (spawns != {'subprocess.call': 2} or calls.get('snapshot') != 1
            or calls.get('restore') != 2):
        return 'journal engine runs or restores outside the driver: %r' % spawns
    if calls.get('os.unlink') or calls.get('os.remove'):
        return 'journal engine unlinks a live path instead of replacing it'
    return None


def delegation_mismatch(text, scratch):
    try:
        expected = parsed(EXPECTED_SHELL, scratch)
        actual = parsed(text, scratch)
    except Mismatch as error:
        return str(error)
    expected = expected[:expected.index('            __AEGIS_REST_OF_CLIENT_GATE__;')]
    heredoc = next(index for index, line in enumerate(expected)
                   if line.endswith("<<'PY_IDENTITY_JOURNAL'"))
    if expected[heredoc + 1:heredoc + 3] != ['__AEGIS_JOURNAL_ENGINE__', 'PY_IDENTITY_JOURNAL']:
        return 'expected journal placeholder was not parsed'
    if actual.count(expected[0]) != 1:
        return 'journal function is not one top-level definition'
    start = actual.index(expected[0])
    if actual[start:start + heredoc + 1] != expected[:heredoc + 1]:
        return 'journal function head differs'
    try:
        close = actual.index('PY_IDENTITY_JOURNAL', start + heredoc + 1)
    except ValueError:
        return 'journal engine heredoc is not closed'
    engine = '\n'.join(actual[start + heredoc + 1:close]) + '\n'
    finish = close + len(expected) - heredoc - 2
    window = actual[start:start + heredoc + 1] + ['__AEGIS_JOURNAL_ENGINE__'] + actual[close:finish]
    if len(window) != len(expected):
        return 'parsed delegation is truncated'
    for offset, (want, got) in enumerate(zip(expected, window)):
        if want == LOOP_HEAD + '__AEGIS_V2_OWNERS__;':
            owners = source_owners(text)
            if (not got.startswith(LOOP_HEAD) or not got.endswith(';')
                    or got[len(LOOP_HEAD):-1].split() != owners
                    or len(owners) != len(set(owners)) or len(owners) != 51):
                return 'V2 owner loop differs from its source list'
        elif want != got:
            return 'parsed delegation differs at %d: %r' % (offset, got.strip())
    outside = '\n'.join(actual[:start] + actual[finish:])
    for name in SHELL_NAMES:
        if re.search(r'\b%s\b' % name, outside):
            return '%s appears outside the pinned delegation' % name
    if 'aegis_installer_auto_v2.py uninstall' in outside:
        return 'coordinator invocation outside the journal handoff'
    defined = set(re.findall(r'^\s*function (\S+) \(\) ?$', '\n'.join(actual), re.M))
    if defined & SHADOWED:
        return 'shadows %r' % sorted(defined & SHADOWED)
    if [line for line in actual if re.search(r'\bRETAIN_DEVICE_IDENTITY\+?=', line)] != RETAIN_ASSIGNMENTS:
        return 'retain flag assignments differ'
    return engine_mismatch(engine)


PREFLIGHT = '  bash "${BASH_SOURCE[0]}" client --preflight-only || return $?\n'
JOURNAL_RUN = '  retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}" \\\n'
COORD = ('    /usr/bin/python3 -I -B \\\n'
         '    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall || rc=$?\n')
INVOKE = ('  /usr/bin/python3 -I -B \\\n'
          '    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall\n')
JOURNAL_DEF = 'retained_identity_journal() {\n'
HELPER_DEF = 'run_packaged_client_uninstall() {\n'
STATUS = ('    echo "removal_scope=selected-installation role=${ROLE} full_erasure=not-claimed"\n'
          '  fi\n  return "${rc}"\n')
V2 = 'V2_TERMINAL_HANDOFF=0\n'
GATE_OPEN = V2 + 'if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then\n'
RECOVERY_OPEN = 'if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then\nIDENTITY_JOURNAL_OWNED=0\n'
PENDING_GATE = '  if [[ "${IDENTITY_JOURNAL_OWNED}" == 0 ]] &&\n'
PENDING_EXIT = ("    echo 'retained_identity=recovered purge=not-performed rerun-after-review'\n"
                '    exit 4\n')
OWNED = '  retained_identity_journal owned\n'
ARGS_END = 'PURGE_ROOT="${AEGIS_PURGE_ROOT:-/}"\n'
PKG_GATE = ('  if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client && -x /usr/bin/dpkg-query &&\n'
            '        ! -e /var/lib/aegis-auto-uninstall && ! -L /var/lib/aegis-auto-uninstall ]]; then\n')
CALL = '        run_packaged_client_uninstall\n'
PKG_SITE = '      if [[ "$package_state" != not-installed ]]; then\n' + CALL + '        exit $?\n'
OWN_GUARD = '      if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client ]]; then\n'
OWN_SITE = OWN_GUARD + CALL + '        exit $?\n'
CLEANUP = '\n  cleanup_auto_runtime_logs check\n'
FAST = "    if action == 'run' and sys.argv[3] == '0' and not exists(store):\n"
RUN_SNAPSHOT = '        if retain:\n            snapshot()\n'
RUN_COORD = '        rc = subprocess.call(sys.argv[4:], pass_fds=(*inherited, *install_fds), env=environment)\n'
RUN_RESTORE = '        if retain:\n            restore()\n'
RUN_EXIT = '        sys.exit(rc if rc >= 0 else 128 - rc)\n'
FLOCK = '    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n    need(not (exists(active) and exists(done)))\n'
SNAP_DEF = 'def snapshot():\n    need(not exists(active) and not exists(done))\n'
CAPTURE = "    if exists(identity):\n        info(identity, directory=True)\n        add('identity', identity)\n"
PUBLISH = "    os.rename(active / 'intent.tmp', active / 'intent.json')\n"
RESTORE_DEF = 'def restore():\n    cleanup_done()\n'
TRANSFER = '            os.replace(temporary, live)\n'
DRIVER = '\ntry:\n    need(root.is_absolute()'
# Ports of the 21 snapshot-helper mutants of 3510c651 come first, then the
# journal-specific ones. Each must still pass bash -n and Python parsing.
MUTANTS = [
    ('journal-run-in-comment', [(JOURNAL_RUN, '  # retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}"\n')]),
    ('journal-run-after-colon', [(JOURNAL_RUN, '  : retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}"\n')]),
    ('journal-run-in-dead-branch', [(JOURNAL_RUN + COORD, '  if false; then\n' + JOURNAL_RUN + COORD + '  fi\n')]),
    ('journal-shadowed', [(HELPER_DEF, 'retained_identity_journal() { shift 2; "$@"; }\n' + HELPER_DEF)]),
    ('engine-restore-dropped', [(RUN_RESTORE, '        if retain:\n            pass\n')]),
    ('engine-coordinator-before-snapshot', [(RUN_COORD, ''),
                                            ('        inherited = ()\n', '        inherited = ()\n' + RUN_COORD)]),
    ('coordinator-status-lost', [(STATUS, STATUS.replace('return "${rc}"', 'return 0'))]),
    ('helper-shadowed', [(V2, 'run_packaged_client_uninstall() { return 0; }\n' + V2)]),
    ('package-gate-if-true-with-dead-copy',
     [(PKG_GATE, '  if false; then\n' + PKG_GATE + '    :\n  fi\n  fi\n  if true; then\n')]),
    ('package-gate-ignores-uninstall-journal',
     [(PKG_GATE, '  if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client && '
                 '-x /usr/bin/dpkg-query ]]; then\n')]),
    ('package-call-short-circuited',
     [(PKG_SITE, PKG_SITE.replace(CALL, '        true || run_packaged_client_uninstall\n'))]),
    ('package-call-after-exit', [(PKG_SITE, PKG_SITE.replace(CALL, '        exit 0\n' + CALL))]),
    ('package-call-in-heredoc',
     [(PKG_SITE, PKG_SITE.replace(CALL, "        : <<'AEGIS_NOT_RUN'\n"
                                        "run_packaged_client_uninstall\nAEGIS_NOT_RUN\n"))]),
    ('package-fall-through', [(PKG_SITE, PKG_SITE.replace('        exit $?\n', ''))]),
    ('package-inline-coordinator-skips-journal',
     [(PKG_SITE, PKG_SITE.replace(CALL, '        /usr/bin/python3 -I -B \\\n'
                                        '          /usr/local/lib/aegis/helpers/lib/'
                                        'aegis_installer_auto_v2.py uninstall\n'))]),
    ('owner-guard-if-true-with-dead-copy',
     [(OWN_GUARD, '      if false; then\n' + OWN_GUARD + '        :\n      fi\n      fi\n'
                  '      if true; then\n')]),
    ('owner-guard-any-role', [(OWN_GUARD, OWN_GUARD.replace(' && "$ROLE" == client', ''))]),
    ('owner-call-in-background', [(OWN_SITE, OWN_SITE.replace(CALL, '        run_packaged_client_uninstall &\n'))]),
    ('owner-status-dropped', [(OWN_SITE, OWN_SITE.replace('exit $?', 'exit 0'))]),
    ('client-gate-inside-if-false', [(GATE_OPEN, V2 + 'if [[ "${PREFLIGHT_ONLY}" == 0 ]] && false; then\n')]),
    ('extra-coordinator-after-gate', [(CLEANUP, CLEANUP + INVOKE)]),
    ('journal-shadowed-before-recovery', [(RECOVERY_OPEN, 'retained_identity_journal() { shift 2; "$@"; }\n'
                                                          + RECOVERY_OPEN)]),
    ('journal-interpreter-shadowed', [(JOURNAL_DEF, 'python3() { shift 6; "$@"; }\n' + JOURNAL_DEF)]),
    ('recover-shadowed', [(HELPER_DEF, 'recover_retained_client_identity() { :; }\n' + HELPER_DEF)]),
    ('journal-run-without-retain', [(JOURNAL_RUN, '  retained_identity_journal run 0 \\\n')]),
    ('retain-flag-dropped-before-gate', [(V2, 'RETAIN_DEVICE_IDENTITY=0\n' + V2)]),
    ('retain-flag-dropped-after-arguments', [(ARGS_END, 'RETAIN_DEVICE_IDENTITY=0\n' + ARGS_END)]),
    ('preflight-in-comment', [(PREFLIGHT, '  # ' + PREFLIGHT.lstrip())]),
    ('preflight-after-colon', [(PREFLIGHT, '  : ' + PREFLIGHT.lstrip())]),
    ('preflight-after-journal', [(PREFLIGHT, ''), (COORD, COORD + PREFLIGHT)]),
    ('pending-journal-falls-through', [(PENDING_EXIT, PENDING_EXIT.replace('    exit 4\n', ''))]),
    ('pending-journal-gate-dead', [(PENDING_GATE, PENDING_GATE.replace('if [[', 'if false && [[', 1))]),
    ('owned-journal-unchecked', [(OWNED, '')]),
    ('engine-fast-path-retains-nothing', [(FAST, FAST.replace(" and sys.argv[3] == '0'", ''))]),
    ('engine-install-fd-source-changed', [("    install_raw = os.environ.get('AEGIS_BOOT_POLICY_INSTALL_FD')\n",
                                         "    install_raw = os.environ.get('UNREVIEWED_INSTALL_FD')\n")]),
    ('engine-fast-path-install-fd-dropped', [('        sys.exit(subprocess.call(sys.argv[4:], pass_fds=install_fds))\n',
                                            '        sys.exit(subprocess.call(sys.argv[4:]))\n')]),
    ('engine-install-fd-dropped', [(RUN_COORD, RUN_COORD.replace('(*inherited, *install_fds)', 'inherited'))]),
    ('engine-snapshot-skipped', [(RUN_SNAPSHOT, '        if retain:\n            pass\n')]),
    ('engine-restore-only-on-success', [(RUN_RESTORE, RUN_RESTORE.replace('if retain:', 'if retain and rc == 0:'))]),
    ('engine-status-lost', [(RUN_EXIT, '        sys.exit(0)\n')]),
    ('engine-coordinator-in-dead-branch', [(RUN_COORD, '        rc = 0\n        if False:\n    ' + RUN_COORD)]),
    ('engine-lock-dropped', [(FLOCK, FLOCK.split('\n', 1)[1])]),
    ('engine-snapshot-shadowed', [(DRIVER, '\nsnapshot = lambda: None\n' + DRIVER)]),
    ('engine-snapshot-redefined', [(DRIVER, '\ndef snapshot():\n    pass\n' + DRIVER)]),
    ('engine-coordinator-faked', [(DRIVER, '\nsubprocess.call = lambda *args, **kwargs: 0\n' + DRIVER)]),
    ('engine-snapshot-returns-early', [(SNAP_DEF, 'def snapshot():\n    return\n' + SNAP_DEF.split('\n', 1)[1])]),
    ('engine-snapshot-captures-nothing', [(CAPTURE, CAPTURE.replace('if exists(identity):', 'if False:'))]),
    ('engine-intent-unpublished', [(PUBLISH, '')]),
    ('engine-restore-returns-early', [(RESTORE_DEF, 'def restore():\n    return\n' + RESTORE_DEF.split('\n', 1)[1])]),
    ('engine-restore-skips-transfer', [(TRANSFER, '            pass\n')]),
    ('engine-snapshot-rebound-in-helper', [('def need(ok):\n', 'def need(ok):\n    global snapshot\n'
                                                               '    snapshot = lambda: None\n')]),
    ('engine-coordinator-patched-in-helper', [('def sync(path):\n', 'def sync(path):\n    subprocess.call = '
                                                                    'lambda *args, **kwargs: 0\n')]),
    ('engine-coordinator-run-outside-driver', [('def cleanup_done():\n', 'def cleanup_done():\n'
                                                                        '    subprocess.call(sys.argv[4:])\n')]),
    ('engine-write-unlinks-first', [('def write(path, data):\n', 'def write(path, data):\n'
                                                                 '    if os.path.lexists(path):\n'
                                                                 '        os.unlink(path)\n')]),
    ('engine-snapshot-unverified', [('    need(load(active) == records)  # Verify lengths, hashes and intent before handoff.\n', '')]),
    ('engine-restore-copy-skipped', [('            write(temporary, read(source, private=True))\n', '')]),
    ('engine-restore-moves-only-snapshot', [(TRANSFER, '            os.replace(source, live)\n')]),
    ('engine-restored-bytes-unverified', [('        data = read(live, private=True)\n'
                                         "        need(len(data) == item['size'] and digest(data) == item['sha256'])\n", '')]),
]


def engine_of(text):
    return text.split("<<'PY_IDENTITY_JOURNAL'\n", 1)[1].split('\nPY_IDENTITY_JOURNAL\n', 1)[0]


with tempfile.TemporaryDirectory(prefix='aegis-purge-delegation-') as scratch:
    problem = delegation_mismatch(source, scratch)
    assert problem is None, problem
    refused = []
    for name, edits in MUTANTS:
        mutant = source
        for old, new in edits:
            assert mutant.count(old) == 1, (name, old)
            mutant = mutant.replace(old, new)
        assert mutant != source and syntax_ok(mutant, scratch), name
        ast.parse(engine_of(mutant))
        assert delegation_mismatch(mutant, scratch) is not None, name
        refused.append(name)
    assert len(refused) == len(set(refused)) == len(MUTANTS) == 58
print('PASS: bash and journal-engine parses bind both pre-mutation client delegations to the '
      'journaled coordinator handoff; %d mutants refused' % len(refused))
PY_PURGE_DELEGATION

# The G7 durable journal replaced the former volatile snapshot helpers. Bind
# its preflight + bracketed handoff and both delegations on bash's parse too.
python3 -I -B "${ROOT}/scripts/tests/test_auto_secret_preflight.py" ShellDelegationStructure
python3 -I -B "${ROOT}/scripts/tests/test_b14_purge_private_view.py"

run_fs_target_coverage
run_device_guard_preservation_case
run_auto_v2_preservation_case
run_dry_run_case
run_force_case
run_client_only_case
run_exclude_ledger_case
run_exclude_ledger_failed_delete_case
run_exclude_ledger_untagged_case
run_capture_owner_ledger_case
run_server_only_case
run_last_role_removes_shared_case
run_preserve_installer_input_case
run_fs_fail_closed_cases
echo "PASS: purge helper contract"
