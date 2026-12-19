#!/usr/bin/env bash
# Install-method sweep, manual client purge and owned residue for
# aegis-ubuntu-uninstall.sh.
# That script sources this file once, after it checks the path and the owner.
# The sweep and purge functions are the wrapper's own, moved unchanged; the
# owned residue functions at the end were added here (CHG-2026-11-27-B02-RESIDUE).

# --- detection -------------------------------------------------------------

detect_install_method() {
    # apt-managed if dpkg knows about aegis-client. A co-located server is not
    # evidence of a client install and must never expand this script's scope.
    if [[ -z "${ROOT_PREFIX}" ]] && ! native_rpm_system && command -v dpkg >/dev/null 2>&1; then
        if dpkg -s frivane-client >/dev/null 2>&1; then
            echo "apt"
            return 0
        fi
    fi
    # A native RPM host never falls through to a manual/source sweep just
    # because its database is unavailable or the package was already removed.
    if native_rpm_system; then echo "rpm"; return 0; fi
    if [[ -z "${ROOT_PREFIX}" ]] && /usr/bin/rpm -q frivane-client >/dev/null 2>&1; then echo "rpm"; return 0; fi
    # bootstrap-install.sh leaves an install-manifest.json.
    # /var/lib/aegis/install-manifest.json belongs to the SERVER role.
    if [[ -f "${ROOT_PREFIX}/var/lib/aegis-install/client/install-manifest.json" ||
          -f "${ROOT_PREFIX}/var/lib/aegis-client/install-manifest.json" ]]; then
        echo "bootstrap"
        return 0
    fi
    # Bare binary in /usr/local/bin/ with no manifest is treated as
    # source-build install. Still purgeable via the manual path.
    local path
    for path in "${LEFTOVER_PATHS[@]}" "${RECOVERY_PATHS[@]}"; do
        if [[ -e "${ROOT_PREFIX}${path}" || -L "${ROOT_PREFIX}${path}" ]]; then
            echo "source"
            return 0
        fi
    done
    echo "none"
}

# --- purge actions ---------------------------------------------------------

# The guard recovery has no rollback, so a busy package database refuses first.
package_database_idle() {
    local held
    held="$(lslocks --noheadings --raw --output PATH 2>/dev/null)" || held=/var/lib/dpkg/lock
    if grep -qxE '/var/lib/dpkg/lock(-frontend)?' <<<"${held}"; then
        echo 'ERROR: the dpkg database is held by another package manager or cannot be checked; nothing more was changed and AEGIS protection is kept. Run the purge again when it is free.' >&2; return 1
    fi
}

purge_via_apt() {
    echo "method=apt action=purge"
    package_database_idle || return 1
    # The explicit role's package handoff needs the installed version's
    # verified .deb from a release copy; refuse before any recovery step.
    if [[ "${EXPLICIT_DEVICE_ROLE}" == 1 ]]; then
        if ! explicit_role_release_deb >/dev/null; then
            local payload_dir="${ROOT_PREFIX}/usr/share/aegis/package-payload"
            if [[ ! -d "${payload_dir}" || -L "${payload_dir}" ]]; then
                explicit_role_release_deb || return 1
            fi
        fi
    fi
    # The boot policy goes first, while the guard is still armed: the guard
    # recovery below has no rollback (CHG-2026-11-17-REMOVAL-FAILCLOSED-R2).
    package_boot_policy_end || return 1
    package_database_idle || return 1
    # Package maintainer scripts may remove the recovery helpers themselves.
    # Restore networking while those helpers and the client config still exist.
    teardown_wide_before_purge || return 1
    stop_client_before_log_cleanup || return 1
    cleanup_auto_runtime_logs delete || return 1
    explicit_role_package_handoff || return 1
    if [[ "${EXPLICIT_DEVICE_ROLE}" == 1 ]]; then
        explicit_role_passive_uninstall || return $?
    else
        DEBIAN_FRONTEND=noninteractive apt-get purge -y frivane-client 2>&1 \
            | sed 's/^/  apt: /' || return 1
    fi
    # Never autoremove unrelated packages on a co-located host. Sweep only
    # client-owned residue after the package manager has succeeded.
    purge_manual
}

# The RPM owns the binary, its unit and the carrier. Guard recovery needs that
# installed client, so it comes first; %preun refuses a bare erase while armed.
purge_via_rpm() {
    local dropin=/etc/systemd/system/aegis-auto-gateway-identity.service.d
    echo "method=rpm action=purge"
    if ! /usr/bin/rpm -q frivane-client >/dev/null 2>&1 && ! residue_rpm_client_absent; then
        echo 'ERROR: RPM database state is unmeasured; removal refused.' >&2
        return 1
    fi
    package_boot_policy_end || return 1
    teardown_wide_before_purge || return 1
    stop_client_before_log_cleanup || return 1
    cleanup_auto_runtime_logs delete || return 1
    # DNF owns dependency ordering and scriptlets; keep unrelated dependencies.
    /usr/bin/dnf -y --setopt=clean_requirements_on_remove=False remove frivane-client 2>&1 \
        | sed 's/^/  rpm: /' || return 1
    residue_rpm_client_absent || return 1
    RPM_ERASED=1
    purge_manual && { [[ ! -d "${dropin}" ]] || rmdir -- "${dropin}"; }
}

# Read-only: armed (device or legacy TUN table), held (removal barrier), partial, off, unreadable, or unknown. Never changes the guard.
protection_state() {
    [[ -z "${ROOT_PREFIX}" ]] || { echo unknown; return 0; }
    local tables record=0 unit=0 kept=0
    tables="$(nft list tables 2>/dev/null)" || { echo unreadable; return 0; }
    if [[ "${tables}" == *'table inet aegis_device_guard'* || "${tables}" == *'table inet aegis_legacy_tun_guard'* ]]; then echo armed; return 0; fi
    if [[ "${tables}" == *'table inet aegis_removal_barrier'* ]]; then echo held; return 0; fi
    [[ -e /var/lib/aegis-install/client/device-guard.conf || -L /var/lib/aegis-install/client/device-guard.conf ]] && record=1
    [[ -e /etc/systemd/system/aegis-device-egress-guard.service || -L /etc/systemd/system/aegis-device-egress-guard.service ]] && unit=1
    if [[ -f /var/lib/dpkg/info/frivane-client.prerm && ! -L /var/lib/dpkg/info/frivane-client.prerm ]] ||
       [[ -e /var/lib/aegis-auto-uninstall || -L /var/lib/aegis-auto-uninstall ]]; then kept=1; fi
    if [[ "${record}" == 1 || "${unit}" == 1 ]]; then echo partial; return 0; fi
    if [[ "${kept}" == 1 ]]; then echo off; return 0; fi
    echo unknown
}

# off, partial, armed, or unreadable. Any other state prints nothing.
say_protection_state() {
    case "$1" in
        off) echo "AEGIS protection is OFF: no AEGIS egress guard table is armed and no guard record or unit is present, while the client package or a removal journal is still present. If an earlier purge recovered the guard, this device's traffic is not protected now. Keep the device off untrusted networks, then fix the cause above and run the purge again, or reinstall the client to connect again." ;;
        partial) echo "AEGIS protection is PARTLY REMOVED: the egress guard table is not armed, but its record or unit is still present, so the guard is neither fully armed nor fully gone. This device's traffic is not protected by that table now. Keep the device off untrusted networks, then fix the cause above and run the purge again so the remaining guard state is recovered, or reinstall the client." ;;
        armed) echo "ERROR: the boot policy removal refused before the device guard was touched; AEGIS protection is ON (an AEGIS egress guard table is still armed). Fix the cause above and run the purge again. The client files are kept." ;;
        unreadable) echo "ERROR: the boot policy removal refused, and the AEGIS egress guard state could not be read (nft unavailable), so treat protection as OFF: keep the device off untrusted networks, fix the cause above and run the purge again. The client files are kept." ;;
        unreadable_purge) echo "ERROR: the purge refused, and the AEGIS egress guard state could not be read (nft unavailable), so treat protection as OFF: keep the device off untrusted networks, fix the cause above and run the purge again. The client files are kept." ;;
    esac
}

# The installed package's own boot policy step (prerm boot-policy-end: retained
# helper, preflight, uninstall), run as dpkg runs it. A refusal changes no guard state.
package_boot_policy_end() {
    local prerm=/var/lib/dpkg/info/frivane-client.prerm state
    [[ -z "${ROOT_PREFIX}" ]] || return 0
    if [[ ! -f "${prerm}" || -L "${prerm}" ]]; then
        [[ ! -e /var/lib/aegis-install/boot-backup/manifest.json ]] || {
            echo 'ERROR: retained boot policy requires its trusted removal helper before guard recovery' >&2; return 1; }
        return 0
    fi
    "${prerm}" boot-policy-end || {
        state="$(protection_state 2>/dev/null)" || state=unknown
        if [[ "${state}" == off || "${state}" == partial || "${state}" == armed || "${state}" == held ]]; then
            say_protection_state "${state}" >&2
        else
            say_protection_state unreadable >&2
        fi
        STATE_REPORTED=1; return 1; }
}

teardown_wide_before_purge() {
    local helper
    if [[ -z "${ROOT_PREFIX}" ]]; then
        # An explicit client purge authorizes native-network restoration, but
        # only through the guard's durable recovery-last transaction. Do this
        # before a package manager can delete its helper/state. Automatic wide
        # cleanup never executes this path.
        local guard_state=/var/lib/aegis-install/client/device-guard.conf guard_present=0 guard_tables=""
        if [[ -e "$guard_state" || -L "$guard_state" || -e /etc/systemd/system/aegis-device-egress-guard.service ]]; then
            guard_present=1
        elif command -v nft >/dev/null 2>&1; then
            guard_tables="$(nft list tables 2>/dev/null)" || { echo 'ERROR: cannot inspect device guard; preserving recovery files' >&2; return 1; }
            [[ "$guard_tables" != *'table inet aegis_device_guard'* ]] || guard_present=1
        fi
        if [[ "$guard_present" == 1 ]]; then
            helper=/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh
            if [[ "${EXPLICIT_DEVICE_ROLE:-0}" == 1 ]]; then
                # Explicit role: stop the live monitor first (its stop handler
                # retains the block and a drift record, which the recovery
                # below removes) so it never races the recovery's own
                # transactions. AUTO keeps its typed coordinator.
                stop_foreign_policy_monitor || {
                    echo "ERROR: foreign policy monitor did not stop; preserving client files and block" >&2
                    return 1
                }
            fi
            if [[ ! -x "$helper" ]] || ! "$helper" recover removal; then
                echo "ERROR: device guard recovery failed; preserving client files and block" >&2
                return 1
            fi
            GUARD_RECOVERED=1
            restore_guard_network_manager || {
                echo "ERROR: guard recovered but the network manager did not restart" >&2
                return 1
            }
        fi
        for helper in \
            /usr/local/lib/aegis/helpers/aegis-wide-disable.sh \
            /usr/local/lib/aegis/aegis-wide-disable.sh
        do
            if [[ -x "${helper}" ]]; then
                if ! "${helper}" >/dev/null 2>&1; then
                    echo "ERROR: wide teardown failed; preserving client files for recovery" >&2
                    return 1
                fi
                return 0
            fi
        done
        # A snapshot must be restored, not simply deleted by a file sweep.
        if [[ -e /var/lib/aegis/wide-sysctl-original.txt ]]; then
            echo "ERROR: wide teardown helper missing; preserving sysctl recovery snapshot" >&2
            return 1
        fi
        if ! verify_network_clean; then
            echo "ERROR: no wide teardown helper; preserving network recovery state" >&2
            return 1
        fi
    fi
    return 0
}

list_killed_quarantines() { local entry dir
    for dir in /var/lib/aegis-install /var/lib /usr/local/lib/aegis /etc/aegis /etc/systemd/system /var/lib/aegis-identity /var/lib/aegis-gateway-recovery; do
        for entry in "${ROOT_PREFIX}${dir}/.aegis-quarantine-"[0-9a-f]*; do
            [[ "${entry##*/}" =~ ^\.aegis-quarantine-[0-9a-f]{24}$ ]] || continue
            printf '%s\n' "${entry#"${ROOT_PREFIX}/"}"
        done
    done
}
# CHG-2026-11-14-32 (Reviewer_a P1-b): every leftover and every secret-erase target
# of the sweep, root-relative. The purge preflights them before its first
# deletion, the AUTO runtime log cleanup included.
purge_fs_targets() {
    local p entry
    for p in "${LEFTOVER_PATHS[@]}"; do
        [[ "${p}" == /var/lib/aegis-client-logs ]] && continue
        printf '%s\n' "${p#/}"
    done
    printf '%s\n' var/lib/aegis-identity/client
    for entry in "${ROOT_PREFIX}"/var/lib/aegis-auto-*uninstall-completed-* \
                 "${ROOT_PREFIX}"/var/lib/aegis-gateway-recovery/gateway-enrollment.failed.*; do
        [[ "$(basename "${entry}")" =~ ^(aegis-auto-(passive-)?uninstall-completed-[0-9a-f]{32}|gateway-enrollment\.failed\.[0-9a-f]{24})$ ]] || continue
        printf '%s\n' "${entry#"${ROOT_PREFIX}"/}"
    done
    list_killed_quarantines
    residue_targets
}

preflight_purge_fs_targets() {
    local line targets=()
    while IFS= read -r line; do
        targets+=("${line}")
    done < <(purge_fs_targets)
    fs_purge preflight "${targets[@]}"
}

purge_manual() {
    echo "method=source action=purge (manual sweep)"
    # Before teardown, unit stops and the runtime log cleanup (Reviewer_a P1-b).
    preflight_purge_fs_targets || return 1
    package_boot_policy_end || return 1
    [[ "${RPM_ERASED:-0}" == 1 ]] || teardown_wide_before_purge || return 1
    # Persistence ExecStop and the wide-disable helper may restart the daemon.
    # Stop client LAST, after every operation that can restart it.
    if [[ -z "${ROOT_PREFIX}" ]]; then
        for unit in aegis-wide aegis-wide-tun-firewall aegis-client; do
            systemctl stop "${unit}.service" 2>/dev/null || true
            systemctl disable "${unit}.service" 2>/dev/null || true
        done
        if systemctl is-active --quiet aegis-client.service 2>/dev/null; then
            echo "ERROR: client is still active; preserving its files" >&2
            return 1
        fi
    fi
    stop_client_before_log_cleanup || return 1
    cleanup_auto_runtime_logs delete || return 1
    # CHG-2026-11-14-30: fd-relative removal; fs_purge remove inspects every
    # leftover again before its first deletion.
    local p targets=()
    for p in "${LEFTOVER_PATHS[@]}"; do
        [[ "${p}" == /var/lib/aegis-client-logs ]] && continue
        targets+=("${p#/}")
    done
    while IFS= read -r p; do targets+=("${p}"); done < <(list_killed_quarantines)
    fs_purge remove "${targets[@]}" || return 1
    remove_backup_residue || return 1
    [[ -n "${ROOT_PREFIX}" ]] || systemctl daemon-reload 2>/dev/null || true
}

# --- owned residue (CHG-2026-11-27-B02-RESIDUE) ----------------------------
# Client names outside LEFTOVER_PATHS that a finished purge used to leave: the
# boot-local recovery directory and boot identity in /run, archived cloud
# preparation journals, the AlmaLinux carrier ledger of an erased package and
# empty owned parents. The purge removes only these names; verify names every
# path that is left, retained or not, so it never reports leftovers=0 falsely.

RESIDUE_CLOUD_HISTORY='^cloud-bootstrap-history-[0-9a-f]{32}\.json$'
RESIDUE_CARRIER_ERASED='^\{"schema":1,"generation":[0-9]+,"phase":"(erasing|erased)","intent":"erase","count":0,"name":"aegis-client","epoch":[0-9]+,"version":"[^"]+","release":"[^"]+","arch":"x86_64","deny_generation":null,"services_enabled":false,"lease_at":"(pre|post)","helper_sha256":"[0-9a-f]{64}"\}$'

residue_listed() {
    local p
    for p in "${LEFTOVER_PATHS[@]}" "${RECOVERY_PATHS[@]}"; do
        [[ "${p}" != "$1" ]] || return 0
    done
    return 1
}

# Regular, this euid's, one link, closed to group and others, at most $2 bytes.
residue_private_file() {
    [[ -f "$1" && ! -L "$1" ]] || return 1
    local meta links mode size
    meta="$(stat -c '%u:%h:%a:%s' -- "$1")" || return 1
    [[ "${meta%%:*}" == "$(id -u)" ]] || return 1
    IFS=: read -r _ links mode size <<<"${meta}"
    [[ "${links}" == 1 ]] && (( (8#${mode} & 022) == 0 && size <= $2 ))
}

# The RPM database no longer holds aegis-client. A fake root has no database:
# the contract test states it, and without that the ledger stays.
residue_rpm_client_absent() {
    local out rc
    if [[ -n "${ROOT_PREFIX}" ]]; then
        [[ "${AEGIS_UNINSTALL_FAKE_RPM_CLIENT:-}" == absent ]]
        return
    fi
    [[ -x /usr/bin/rpm ]] || return 1
    out="$(LC_ALL=C /usr/bin/rpm -q frivane-client 2>&1)"
    rc=$?
    [[ ${rc} -eq 1 && "${out}" == 'package frivane-client is not installed' ]]
}

# The carrier keeps its ledger at phase erasing after a complete erase: %postun
# runs after rpm deleted the helper. Only that ledger of an erased package,
# without a stored deny, with nothing but the carrier's own names, is residue.
residue_carrier_erased() {
    local dir="${ROOT_PREFIX}/var/lib/aegis-install/alma-carrier" entry
    [[ -d "${dir}" && ! -L "${dir}" ]] || return 1
    [[ "$(stat -c '%u:%a' -- "${dir}")" == "$(id -u):700" ]] || return 1
    for entry in "${dir}"/* "${dir}"/.[!.]* "${dir}"/..?*; do
        [[ -e "${entry}" || -L "${entry}" ]] || continue
        case "${entry##*/}" in
            lock) residue_private_file "${entry}" 4096 || return 1 ;;
            manifest.json|.next) residue_private_file "${entry}" 65536 || return 1
                [[ "$(grep -c '' -- "${entry}")" == 1 ]] || return 1
                grep -qE "${RESIDUE_CARRIER_ERASED}" -- "${entry}" || return 1 ;;
            *) return 1 ;;
        esac
    done
    [[ -f "${dir}/manifest.json" ]] && residue_rpm_client_absent
}

# Boot identity of the policy that booted: residue once the policy is removed.
residue_boot_policy_gone() {
    local p
    for p in "${LEFTOVER_PATHS[@]}" /usr/lib/aegis/initrd-policy; do
        case "${p}" in
            /etc/dracut.conf.d/*|/usr/lib/dracut/*|/etc/kernel/*|/etc/default/grub.d/*|\
            /etc/initramfs-tools/*|/var/lib/aegis-install/initrd-classic-source.json|\
            /var/lib/aegis-install/boot-backup|/usr/lib/aegis/initrd-policy)
                [[ ! -e "${ROOT_PREFIX}${p}" && ! -L "${ROOT_PREFIX}${p}" ]] || return 1 ;;
        esac
    done
}

# Root-relative purge targets for fs_purge; it inspects each again.
residue_targets() {
    local entry
    for entry in "${ROOT_PREFIX}"/var/lib/aegis-install/cloud-bootstrap-history-*.json; do
        [[ -e "${entry}" || -L "${entry}" ]] || continue
        [[ "${entry##*/}" =~ ${RESIDUE_CLOUD_HISTORY} ]] || continue
        printf '%s\n' "var/lib/aegis-install/${entry##*/}"
    done
    if residue_carrier_erased; then
        printf '%s\n' var/lib/aegis-install/alma-carrier
    fi
    entry="${ROOT_PREFIX}/run/aegis-initrd-id"
    if [[ -e "${entry}" || -L "${entry}" ]] && residue_boot_policy_gone; then
        printf '%s\n' run/aegis-initrd-id
    fi
}

# An empty directory of this euid, not a link, closed to group and others.
residue_drop_empty_parent() {
    local dir="${ROOT_PREFIX}$1" meta
    [[ -d "${dir}" && ! -L "${dir}" ]] || return 0
    [[ -z "$(find "${dir}" -mindepth 1 -maxdepth 1 -print -quit)" ]] || return 0
    meta="$(stat -c '%u:%a' -- "${dir}")" || return 1
    [[ "${meta%%:*}" == "$(id -u)" ]] && (( (8#${meta#*:} & 022) == 0 )) || return 0
    rmdir -- "${dir}" || return 1
    echo "cleanup=owned-residue path=$1"
}

# The recover writer locks this directory inode and never unlinks it. Only an
# empty one whose lock this run takes without waiting is removed, under the lock.
residue_drop_guard_recover() {
    local dir="${ROOT_PREFIX}/run/aegis-guard-recover" fd rc=0
    [[ -d "${dir}" && ! -L "${dir}" ]] || return 0
    [[ -z "$(find "${dir}" -mindepth 1 -maxdepth 1 -print -quit)" ]] || return 0
    command -v flock >/dev/null 2>&1 || return 0
    exec {fd}<"${dir}" || return 0
    if flock -n "${fd}"; then
        fs_purge remove run/aegis-guard-recover || rc=1
        [[ ${rc} -ne 0 ]] || echo "cleanup=owned-residue path=/run/aegis-guard-recover"
    fi
    exec {fd}<&-
    return "${rc}"
}

# After a successful purge and secret erase. A refusal fails the purge.
purge_owned_residue() {
    local p targets=()
    while IFS= read -r p; do targets+=("${p}"); done < <(residue_targets)
    if (( ${#targets[@]} )); then
        fs_purge remove "${targets[@]}" || return 1
        for p in "${targets[@]}"; do echo "cleanup=owned-residue path=/${p}"; done
    fi
    residue_drop_guard_recover || return 1
    residue_drop_empty_parent /etc/aegis || return 1
    residue_drop_empty_parent /var/lib/aegis-install || return 1
}

# Prints a verify line for every path left in /run/aegis*, /var/lib/aegis-install
# and /etc/aegis that LEFTOVER_PATHS does not already name; RESIDUE_LEFTOVERS
# counts the ones that are not documented retained state.
verify_owned_residue() {
    local entry name path phase seen=0
    RESIDUE_LEFTOVERS=0
    for entry in "${ROOT_PREFIX}"/run/aegis*; do
        [[ -e "${entry}" || -L "${entry}" ]] || continue
        name="${entry##*/}"
        path="/run/${name}"
        case "${name}" in
            aegis-auto-install.lock) continue ;;  # verify_clean reports it
            aegis-own.lock) echo "retained_state=other-role path=${path} role=server"; continue ;;
        esac
        residue_listed "${path}" && continue
        echo "verify=leftover path=${path} retention=until-reboot"
        RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
    done
    path=/var/lib/aegis-install
    entry="${ROOT_PREFIX}${path}"
    if [[ -L "${entry}" ]]; then
        echo "verify=leftover path=${path} reason=symlink"
        RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
    elif [[ -d "${entry}" ]]; then
        for entry in "${ROOT_PREFIX}${path}"/* "${ROOT_PREFIX}${path}"/.[!.]* "${ROOT_PREFIX}${path}"/..?*; do
            [[ -e "${entry}" || -L "${entry}" ]] || continue
            seen=1
            name="${entry##*/}"
            case "${name}" in
                releases) continue ;;  # report_retained_state names it
                server) echo "retained_state=other-role path=${path}/${name} role=server"; continue ;;
                classic-overlay-preparation.json|classic-overlay-before.conf)
                    echo "retained_state=classic-overlay-preparation path=${path}/${name} retention=preserve"
                    continue ;;
                cloud-bootstrap-detachment.json)
                    phase="$(grep -oE '"phase":"[a-z]+"' -- "${entry}" 2>/dev/null | head -1)"
                    phase="${phase#'"phase":"'}"; phase="${phase%'"'}"
                    if [[ "${phase}" == restored ]] && residue_private_file "${entry}" 4096; then
                        echo "retained_state=cloud-preparation-journal path=${path}/${name} phase=restored retention=preserve reinstall=prepare-cloud-required"
                        continue
                    fi
                    echo "verify=leftover path=${path}/${name} reason=cloud-dependency-${phase:-unreadable}"
                    RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
                    continue ;;
            esac
            residue_listed "${path}/${name}" && continue
            echo "verify=leftover path=${path}/${name}"
            RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
            if [[ -d "${entry}" && ! -L "${entry}" ]]; then
                find "${entry}" -mindepth 1 -maxdepth 1 -printf "verify=leftover-member path=${path}/${name}/%f\n" 2>/dev/null
            fi
        done
        if [[ ${seen} == 0 ]]; then
            echo "verify=leftover path=${path} reason=empty-directory"
            RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
        fi
    fi
    entry="${ROOT_PREFIX}/etc/aegis"
    if [[ -d "${entry}" && ! -L "${entry}" && -z "$(find "${entry}" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
        echo "verify=leftover path=/etc/aegis reason=empty-directory"
        RESIDUE_LEFTOVERS=$((RESIDUE_LEFTOVERS + 1))
    fi
}
