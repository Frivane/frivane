aegis_alma_on_x64() {
  arch=%{_arch}
  [ "$arch" = x86_64 ]
}

# An erase deletes the helper with the other files, after %preun has recorded it
# and removed the module. Cut short there, it leaves a package without a helper.
aegis_alma_erasing() {
  manifest=/var/lib/aegis-install/alma-carrier/manifest.json
  [ -f "$manifest" ] && [ ! -L "$manifest" ] || return 1
  # The owner, link, mode, length and form the helper demands of its record.
  [ "$(stat -c %u:%g:%h "$manifest")" = 0:0:1 ] || return 1
  [ "$((0$(stat -c %a "$manifest") & 022))" -eq 0 ] || return 1
  [ "$(stat -c %s "$manifest")" -le 65536 ] && [ "$(grep -c "" "$manifest")" -eq 1 ] || return 1
  grep -qxE "\\{\"schema\":1,\"generation\":[0-9]+,\"phase\":\"erasing\",\"intent\":\"erase\",\"count\":0,\"name\":\"aegis-client\",\"epoch\":[0-9]+,\"version\":\"[^\"]+\",\"release\":\"[^\"]+\",\"arch\":\"x86_64\",\"deny_generation\":(null|[0-9]+),\"services_enabled\":false,\"lease_at\":\"(pre|post)\",\"helper_sha256\":\"[0-9a-f]{64}\"\\}" "$manifest"
}

aegis_alma_carrier() {
  helper=/usr/lib/aegis/alma-carrier
  step=$1
  count=$2
  # An erase that leaves another instance changes nothing, and after a downgrade
  # the helper on disk may be one that refuses it.
  case "$step" in preun | postun) [ "$count" -eq 0 ] || return 0 ;; esac
  # Two versions left by an interrupted transaction make this count 3 or more;
  # every helper knows 2, and a ledger with 2 is readable to every helper.
  [ "$count" -le 2 ] || count=2
  if [ -x "$helper" ] && [ ! -L "$helper" ]; then
    "$helper" txn --step "$step" --count "$count" --name aegis-client --epoch 0 --version %{version} --release %{release} --arch %{_arch} --helper "$helper" --prior-deny none
    status=$?
    if [ "$status" -eq 69 ]; then
      return 0
    fi
    return "$status"
  fi
  if [ "$step" = pre ] && [ "$count" -eq 1 ]; then
    return 0
  fi
  if [ "$step" = postun ] && [ "$count" -eq 0 ]; then
    return 0
  fi
  if [ ! -e "$helper" ] && [ ! -L "$helper" ] && aegis_alma_erasing; then
    case "$step:$count" in pre:*|preun:0) return 0 ;; esac
  fi
  if aegis_alma_on_x64; then
    echo aegis_alma_carrier_missing >&2
    return 78
  fi
  return 0
}

aegis_alma_policy() {
  helper=/usr/lib/aegis/alma-carrier
  action=$1
  count=$2
  [ "$action" = install ] || [ "$count" -eq 0 ] || return 0
  [ "$count" -le 2 ] || count=2
  if [ -x "$helper" ] && [ ! -L "$helper" ]; then
    "$helper" policy --action "$action" --count "$count" --name aegis-client --epoch 0 --version %{version} --release %{release} --arch %{_arch}
    status=$?
    if [ "$status" -eq 69 ]; then
      return 0
    fi
    return "$status"
  fi
  if [ "$action" = remove ] && [ "$count" -eq 0 ] && [ ! -e "$helper" ] && [ ! -L "$helper" ] && aegis_alma_erasing; then
    return 0
  fi
  if aegis_alma_on_x64; then
    echo aegis_alma_policy_missing >&2
    return 78
  fi
  return 0
}

# Every state the guard may be armed in, not only the recorded one.
aegis_alma_armed() {
  state=/var/lib/aegis-install/client/device-guard.conf
  if [ -e "$state" ] || [ -L "$state" ]; then
    grep -qx armed=0 "$state" 2>/dev/null || return 0
  fi
  # An unreadable table list is not an absent table. A host that never had the
  # guard may lack nft; with a guard record the list must be readable.
  if tables=$(nft list tables 2>/dev/null); then
    case "$tables" in *"table inet aegis_device_guard"*) return 0 ;; esac
  elif command -v nft >/dev/null 2>&1 || [ -e "$state" ] || [ -L "$state" ]; then
    return 0
  fi
  return 1
}

# An erase under an armed guard would leave the block without the client that
# its recovery needs. The purge disarms the guard before it erases the package.
aegis_alma_guarded() {
  [ "$1" -eq 0 ] && aegis_alma_armed || return 0
  echo "AEGIS removal refused: the device guard is armed or unreadable. Run: bash <release>/scripts/aegis-ubuntu-uninstall.sh purge" >&2
  return 78
}

# What an upgrade finds: a client to stop, one to wait for (still starting; its
# capture is made after the unit has started), one being stopped, or none.
aegis_alma_client() {
  client=$(systemctl show -p SubState --value aegis-client.service) || client=
  case "$client" in
    dead | failed) echo none ;;
    stop* | final*) echo stopping ;;
    condition | start-pre | start | start-post) echo starting ;;
    running)
      since=$(systemctl show -p ActiveEnterTimestampMonotonic --value aegis-client.service) || since=
      case "$since" in "" | *[!0-9]*) since=0 ;; esac
      now=$(cut -d. -f1 /proc/uptime) || now=
      case "$now" in "" | *[!0-9]*) now=0 since=0 ;; esac
      if [ "$since" -gt 0 ] && [ "$((now - since / 1000000))" -lt 20 ]; then echo starting; else echo running; fi
      ;;
    *) echo running ;;
  esac
}

# An upgrade replaces the binary the running client executes, and the monitor of
# an armed guard refuses that process. The client is stopped first (the guard
# keeps the network closed) and started again by %post of the new package. The
# monitor also refuses the half-made bindings and capture of a start cut short,
# so a start under way ends first.
aegis_alma_pause() {
  # A flag left by an interrupted transaction must not start a client that has
  # been stopped since. The removal takes a symlink itself, not its target.
  rm -f /run/aegis-rpm-client-restart || return 78
  [ "$1" -ge 2 ] && aegis_alma_armed || return 0
  [ -d /run/systemd/system ] && [ "$(stat -Lc %d:%i /)" = "$(stat -Lc %d:%i /proc/1/root 2>/dev/null)" ] || return 0
  waited=0
  while phase=$(aegis_alma_client) && [ "$phase" = starting ]; do
    waited=$((waited + 1))
    if [ "$waited" -gt 150 ]; then
      echo "AEGIS upgrade refused: the client is still starting; nothing was replaced" >&2
      return 78
    fi
    sleep 1
  done
  case "$phase" in
    none) return 0 ;;
    stopping) ;;
    *) (set -C && : > /run/aegis-rpm-client-restart) || return 78 ;;
  esac
  systemctl stop aegis-client.service && return 0
  rm -f /run/aegis-rpm-client-restart
  echo "AEGIS upgrade refused: the client did not stop; nothing was replaced" >&2
  return 78
}

aegis_alma_resume() {
  flag=/run/aegis-rpm-client-restart
  [ "$1" -ge 2 ] && [ -f "$flag" ] && [ ! -L "$flag" ] || return 0
  rm -f "$flag"
  state=/var/lib/aegis-install/client/device-guard.conf
  if [ ! -e "$state" ] || [ -L "$state" ] ||
     /bin/bash /usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh refresh-client-dropin; then
    systemctl start aegis-client.service && return 0
  fi
  echo "AEGIS client did not start after the upgrade; the guard keeps the network closed. Run: systemctl start aegis-client" >&2
  return 1
}
