# Run by the client preinst before its first effect on an upgrade.
#
# A window can name only a running client. While the unit starts, stops or
# waits for its automatic restart, the process that a start leaves on the
# replaced inode has no window, and the monitor of an armed guard refuses it.
# So a start or stop under way ends before dpkg replaces anything. The capture
# is made after the unit has started: the first seconds of a run count as start.
# Full-wide only: the other modes have neither the guard nor its monitor.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL

settled() {
  state=$(systemctl show -p SubState --value aegis-client.service) || return 1
  case "$state" in
    dead | failed) return 0 ;;
    running) ;;
    *) return 1 ;;
  esac
  since=$(systemctl show -p ActiveEnterTimestampMonotonic --value aegis-client.service) || return 1
  now=$(cut -d. -f1 /proc/uptime) || return 1
  case "$since$now" in "" | *[!0-9]*) return 1 ;; esac
  [ -n "$since" ] && [ "$((now - since / 1000000))" -ge 20 ]
}

guard=/var/lib/aegis-install/client/device-guard.conf
[ -e "$guard" ] || [ -L "$guard" ] || exit 0
# A chroot with a bind-mounted /run must not ask the host's service manager.
[ -d /run/systemd/system ] && [ "$(stat -Lc %d:%i /)" = "$(stat -Lc %d:%i /proc/1/root 2>/dev/null)" ] || exit 0
waited=0
until settled; do
  waited=$((waited + 1))
  if [ "$waited" -gt 150 ]; then
    echo 'aegis-install: aegis-client.service is still starting or stopping; nothing was replaced. Retry the upgrade when it runs, or run "systemctl stop aegis-client.service" first' >&2
    exit 1
  fi
  sleep 1
done
