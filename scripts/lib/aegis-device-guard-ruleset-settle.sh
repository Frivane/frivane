# The boot block runs before network-pre.target, ordered only after ufw.service.
# On AlmaLinux firewalld starts in the same window and replaces the ruleset
# while the block assesses it, which then refuses (PolicySnapshotChanged).
# Wait, bounded, while a boot loader of the host ruleset still has a start job
# or is activating, and until an active one of them answers running. The
# assessment is unchanged: a ruleset that still changes afterwards refuses.
RULESET_LOADERS='firewalld.service nftables.service iptables.service ip6tables.service netfilter-persistent.service'
settle_boot_ruleset_loaders() {
  local polls=60 unit state busy
  while :; do
    busy=''
    for unit in $RULESET_LOADERS; do
      state="$(systemctl show -p ActiveState --value "$unit" 2>/dev/null)" || state=''
      if [[ "$state" == activating || -n "$(systemctl list-jobs --no-legend "$unit" 2>/dev/null)" ]]; then
        busy="$unit"
      elif [[ "$unit" == firewalld.service && "$state" == active ]] && command -v firewall-cmd >/dev/null &&
           [[ "$(timeout --kill-after=2s 10s firewall-cmd --state 2>/dev/null)" != running ]]; then
        busy="$unit"
      fi
    done
    [[ -n "$busy" ]] || return 0
    if (( polls-- <= 0 )); then
      echo "WARN: device guard: $busy is still loading the host ruleset; assessing it now" >&2
      return 0
    fi
    sleep 1
  done
}
