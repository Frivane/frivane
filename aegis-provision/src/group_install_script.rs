//! Shell run on a group host by `group_install` (as root, script on stdin).
//! Every value put here is either fixed or passed through `shell_quote`.
use super::{GroupError, HostSpec, VerifiedServer, BIN, ETC, UNIT};
use crate::ssh::shell_quote;

/// First step, as the SSH user: a fresh private stage directory made by
/// `mktemp -d` on the host. Prints "<uid> <path>".
pub(super) const MAKE_STAGE: &str = "set -eu
d=$(mktemp -d /tmp/aegis-group-stage.XXXXXXXXXX)
test -d \"$d\" && test ! -L \"$d\"
chmod 0700 \"$d\"
echo \"$(id -u) $d\"
";

/// `mktemp` output is the only path ever used for the stage.
pub(super) fn parse_stage(out: &str) -> Option<(u32, String)> {
    let (uid, path) = out.trim().split_once(' ')?;
    let tail = path.strip_prefix("/tmp/aegis-group-stage.")?;
    if tail.len() < 10 || !tail.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some((uid.parse().ok()?, path.to_owned()))
}

/// As root: the stage is still a real directory of the SSH user, 0700, and
/// every named file in it is a regular file, not a link.
fn stage_guard(stage: &str, uid: u32, files: &[&str]) -> String {
    let mut script = format!(
        "S={stage}
test -d \"$S\" && test ! -L \"$S\" && test \"$(stat -c %u \"$S\")\" = {uid} && test \"$(stat -c %a \"$S\")\" = 700 || {{ echo 'stage directory changed' >&2; exit 1; }}
"
    );
    for file in files {
        script.push_str(&format!(
            "test -f \"$S/{file}\" && test ! -L \"$S/{file}\" || {{ echo 'stage file {file} changed' >&2; exit 1; }}\n"
        ));
    }
    script
}

/// Nothing of an AEGIS install and nothing the install would take over: the
/// directories, the unit (in any unit path) and the `aegis-group` account.
pub(super) const CLEAN_HOST: &str = "for p in /etc/aegis-group /etc/aegis-own /opt/aegis-group /etc/systemd/system/aegis-group.service; do if [ -e \"$p\" ] || [ -L \"$p\" ]; then echo \"$p is already here\" >&2; exit 1; fi; done
if systemctl cat aegis-group.service >/dev/null 2>&1; then echo 'a unit aegis-group.service is already here' >&2; exit 1; fi
if id -u aegis-group >/dev/null 2>&1 || getent group aegis-group >/dev/null 2>&1; then echo 'an aegis-group account is already here' >&2; exit 1; fi
";

/// One group operation at a time on a host; a signal still runs the EXIT
/// trap, so an interrupted step is undone or rolled back.
const HOST_LOCK: &str = "trap 'exit 129' HUP INT TERM
exec 9>/run/aegis-group.lock
flock -n 9 || { echo 'another group operation runs on this host' >&2; exit 1; }
";

/// The install receipt names the group and the server this host holds;
/// every later step checks it before it changes anything.
const RECEIPT: &str = "/opt/aegis-group/install";
/// What the install opened in the firewall, one owned object per line.
const FW_OWN: &str = "/opt/aegis-group/firewall.own";
/// The comment that marks the install's own nftables rules.
const NFT_TAG: &str = "aegis-group";

fn receipt_check(group: &str, server_id: &str) -> Result<String, GroupError> {
    let line = |key: &str, value: &str| shell_quote(&format!("{key}={value}"));
    Ok(format!(
        "test -f {RECEIPT} && test ! -L {RECEIPT} || {{ echo 'no group install here' >&2; exit 1; }}
grep -qxF {group} {RECEIPT} && grep -qxF {server} {RECEIPT} || {{ echo 'this host holds another group or server' >&2; exit 1; }}
",
        group = line("group", group)?,
        server = line("server", server_id)?,
    ))
}

/// Removes exactly what [`FW_OWN`] records: an allow rule that was there
/// before the install is not recorded, so it stays; nftables rules go only
/// when they carry the install's comment and match the recorded port.
fn fw_remove() -> String {
    format!(
        "fw_remove() {{
  [ -f {FW_OWN} ] || return 0
  while read -r kind a b c d; do
    case $kind in
      ufw) ufw --force delete allow \"$a\" >/dev/null 2>&1 || true ;;
      firewalld)
        case $c in
          permanent) firewall-cmd --quiet --permanent --zone=\"$a\" --remove-port=\"$b\" >/dev/null 2>&1 || true ;;
          runtime) firewall-cmd --quiet --zone=\"$a\" --remove-port=\"$b\" >/dev/null 2>&1 || true ;;
          # Earlier installs wrote one line for both halves.
          '') firewall-cmd --quiet --permanent --zone=\"$a\" --remove-port=\"$b\" >/dev/null 2>&1 || true
              firewall-cmd --quiet --zone=\"$a\" --remove-port=\"$b\" >/dev/null 2>&1 || true ;;
        esac ;;
      nft)
        nft -a list chain \"$a\" \"$b\" \"$c\" 2>/dev/null | grep -F \"dport $d accept\" | grep -F 'comment \"{NFT_TAG}\"' | sed -n 's/.*# handle \\([0-9][0-9]*\\)$/\\1/p' | while read -r h; do
          nft delete rule \"$a\" \"$b\" \"$c\" handle \"$h\" || true
        done ;;
    esac
  done < {FW_OWN}
}}
"
    )
}

const UNIT_TEXT: &str = "[Unit]
Description=AEGIS group server
After=network-online.target
Wants=network-online.target

[Service]
User=aegis-group
Group=aegis-group
ExecStart=/opt/aegis-group/bin/aegis-server --config /etc/aegis-group/server.toml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/etc/aegis-group/state
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
";

/// Opens `port` (TCP and UDP) in the firewall that is active: ufw, then
/// firewalld (the zone of the default-route interface, else the default zone;
/// permanent and runtime each checked and recorded on their own, no reload),
/// then a bare
/// nftables input chain whose policy is drop (a rule with the install's
/// comment). An allow rule already there is left alone and not recorded.
/// Every owned object goes to [`FW_OWN`] before it is made, so the undo and
/// the removal take back exactly that. With none active nothing is touched.
/// Prints `FIREWALL=<what was done>`.
fn firewall(port: u16) -> String {
    format!(
        "fw=none
: > {FW_OWN}
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
  fw=ufw-already-open
  added=$(ufw show added 2>/dev/null) || {{ echo 'ufw could not list its rules' >&2; exit 1; }}
  for p in {port}/tcp {port}/udp; do
    if ! printf '%s\\n' \"$added\" | grep -Eq \"^ufw allow $p( |$)\"; then
      echo \"ufw $p\" >> {FW_OWN}
      ufw allow \"$p\" >/dev/null || exit 1
      fw=ufw
    fi
  done
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  zone=
  dev=$(ip -o route show default 2>/dev/null | awk '{{for (i = 1; i < NF; i++) if ($i == \"dev\") {{ print $(i + 1); exit }}}}')
  if [ -n \"$dev\" ]; then zone=$(firewall-cmd --get-zone-of-interface=\"$dev\" 2>/dev/null) || zone=; fi
  [ -n \"$zone\" ] || zone=$(firewall-cmd --get-default-zone) || exit 1
  case $zone in ''|*[!A-Za-z0-9_-]*) echo 'firewalld zone name unexpected' >&2; exit 1;; esac
  fw=firewalld-already-open
  for p in {port}/tcp {port}/udp; do
    for mode in permanent runtime; do
      flag=; [ $mode = permanent ] && flag=--permanent
      # 0: open already, 1: not open; anything else is an error, not \"absent\".
      q=0; firewall-cmd --quiet $flag --zone=\"$zone\" --query-port=\"$p\" >/dev/null 2>&1 || q=$?
      case $q in
        0) ;;
        1)
          echo \"firewalld $zone $p $mode\" >> {FW_OWN}
          firewall-cmd --quiet $flag --zone=\"$zone\" --add-port=\"$p\" || exit 1
          fw=firewalld ;;
        *) echo \"firewalld could not say whether $p is open ($mode, code $q)\" >&2; exit 1 ;;
      esac
    done
  done
elif command -v nft >/dev/null 2>&1; then
  drops=$(nft list ruleset 2>/dev/null | awk '/^table /{{t=$2\" \"$3}} /^[[:space:]]*chain /{{c=$2}} /hook input/ && /policy drop/{{print t\" \"c}}')
  if [ -n \"$drops\" ]; then
    echo \"$drops\" | while read -r family table chain; do
      echo \"nft $family $table $chain {port}\" >> {FW_OWN}
      nft insert rule \"$family\" \"$table\" \"$chain\" tcp dport {port} accept comment '\"{NFT_TAG}\"' || exit 1
      nft insert rule \"$family\" \"$table\" \"$chain\" udp dport {port} accept comment '\"{NFT_TAG}\"' || exit 1
    done || exit 1
    fw=\"nftables-runtime:$(echo \"$drops\" | tr ' \\n' '/,' | sed 's/,$//')\"
  fi
fi
echo \"$fw\" > /opt/aegis-group/firewall
echo \"FIREWALL=$fw\"
"
    )
}

pub(super) fn prepare(
    group: &str,
    spec: &HostSpec,
    server: &VerifiedServer,
    stage: &str,
    uid: u32,
) -> Result<String, GroupError> {
    let q = |value: &str| shell_quote(value).map_err(GroupError::from);
    let advertise = match spec.advertise {
        Some(address) => format!(" --advertise {}", q(&address.to_string())?),
        None => String::new(),
    };
    let alias = match server.arch.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => "-",
    };
    Ok(format!(
        "set -eu
{lock}{guard}case \"$(uname -m)\" in {arch}|{alias}) ;; *) echo \"machine $(uname -m) is not {arch}\" >&2; exit 1;; esac
{clean}
# The host was clean: a failure from here on removes what this script made,
# the firewall rules included, so the same install can be run again.
made=0
{fw_remove}undo() {{
  rc=$?; [ $rc = 0 ] && return 0
  if [ $made = 1 ]; then
    fw_remove
    systemctl disable --now {UNIT} >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/{UNIT}
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf {ETC} /opt/aegis-group
    userdel aegis-group >/dev/null 2>&1 || true
  fi
  rm -rf \"$S\"
  echo 'the install on this host was undone' >&2
  exit $rc
}}
trap undo EXIT
made=1
install -d -o root -g root -m 0755 /opt/aegis-group /opt/aegis-group/bin
printf '%s\\n' {group_line} {server_line} > {RECEIPT}
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin aegis-group
echo user_created=1 >> {RECEIPT}
install -o root -g root -m 0755 \"$S/aegis-server\" {BIN}.new
echo '{sha}  {BIN}.new' | sha256sum -c --status || {{ rm -f {BIN}.new; echo 'binary sha256 differs' >&2; exit 1; }}
mv {BIN}.new {BIN}
echo {build} > /opt/aegis-group/build
{BIN} installer-group prepare --directory {ETC} --server-id {id} --listen {listen}{advertise} --outer-name {outer} --inner-name {inner} --owner-record \"$S/owner.json\" > \"$S/facts.json\"
chown -R aegis-group:aegis-group {ETC}
cat > /etc/systemd/system/{UNIT} <<'AEGIS_UNIT'
{UNIT_TEXT}AEGIS_UNIT
systemctl daemon-reload
systemctl enable --now {UNIT}
{firewall}cat \"$S/facts.json\"
rm -rf \"$S\"
",
        lock = HOST_LOCK,
        fw_remove = fw_remove(),
        group_line = q(&format!("group={group}"))?,
        server_line = q(&format!("server={}", spec.server_id))?,
        guard = stage_guard(stage, uid, &["aegis-server", "owner.json"]),
        clean = CLEAN_HOST,
        arch = q(&server.arch)?,
        sha = server.sha256,
        build = server.build,
        id = q(&spec.server_id)?,
        listen = q(&spec.listen.to_string())?,
        outer = q(&spec.outer_name)?,
        inner = q(&spec.inner_name)?,
        firewall = firewall(spec.listen.port()),
    ))
}

/// Revisions a host must reach for its lists to count as accepted.
#[derive(Clone, Copy, Debug)]
pub struct Expect {
    pub server_list: u64,
    pub device_list: u64,
}

/// CA files, then both lists into `incoming`; then wait until the server has
/// taken both (incoming empty, saved revisions at least the expected ones).
/// Copying alone is not acceptance: the server checks the signatures and may
/// refuse. Prints `ACCEPTED=<server>/<device>`.
pub(super) fn distribute(
    group: &str,
    server_id: &str,
    stage: &str,
    uid: u32,
    ca_names: &[String],
    expect: Expect,
) -> Result<String, GroupError> {
    let mut files: Vec<String> = ca_names.iter().map(|name| format!("ca/{name}")).collect();
    files.push("server-list.json".into());
    files.push("device-list.json".into());
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    Ok(format!(
        "set -eu
{lock}{guard}{receipt}test -d {ETC}/state/incoming || {{ echo 'no group install here' >&2; exit 1; }}
D={ETC}/state
for f in \"$S\"/ca/*; do n=$(basename \"$f\"); [ -e \"$D/ca/$n\" ] || install -o aegis-group -g aegis-group -m 0600 \"$f\" \"$D/ca/$n\"; done
for n in server-list.json device-list.json; do install -o aegis-group -g aegis-group -m 0600 \"$S/$n\" \"$D/.incoming.tmp\" && mv \"$D/.incoming.tmp\" \"$D/incoming/$n\"; done
rm -rf \"$S\"
srv=0; dev=0
for i in $(seq 1 60); do
  sleep 1
  [ -e \"$D/incoming/server-list.json\" ] || [ -e \"$D/incoming/device-list.json\" ] && continue
  srv=$(sed -n 's/.*\"revision\":\\([0-9][0-9]*\\).*/\\1/p' \"$D/server-list.checkpoint.json\" 2>/dev/null | head -n 1)
  dev=$(cat \"$D/device-list.floor\" 2>/dev/null || echo 0)
  case $srv$dev in *[!0-9]*|'') srv=0; dev=0; continue;; esac
  if [ \"$srv\" -ge {srv} ] && [ \"$dev\" -ge {dev} ]; then echo \"ACCEPTED=$srv/$dev\"; exit 0; fi
done
echo \"the server did not take the lists (it holds $srv/$dev, expected {srv}/{dev})\" >&2
exit 1
",
        lock = HOST_LOCK,
        guard = stage_guard(stage, uid, &files),
        receipt = receipt_check(group, server_id)?,
        srv = expect.server_list,
        dev = expect.device_list,
    ))
}

/// Replace the binary: checked in /opt, the old one kept until the new one
/// stays active for 5 s; otherwise the old one is put back and checked to be
/// active again. The step is recorded in /opt/aegis-group/update before the
/// binary changes: an update cut off half way is rolled back by the next one.
/// A missing or unreadable build receipt refuses the update. A lower build is
/// refused unless allowed. Prints `UPDATED=<from>-><to>` or
/// `ROLLED_BACK=<build>`.
pub(crate) fn update(
    group: &str,
    server_id: &str,
    server: &VerifiedServer,
    stage: &str,
    uid: u32,
    allow_downgrade: bool,
) -> Result<String, GroupError> {
    Ok(format!(
        "set -eu
{lock}{guard}{receipt}test -x {BIN} && test -d {ETC}/state || {{ echo 'no group install here' >&2; exit 1; }}
case \"$(uname -m)\" in {arch}|amd64|arm64) ;; *) echo 'machine differs from the package' >&2; exit 1;; esac
U=/opt/aegis-group/update
B=/opt/aegis-group/build
number() {{ case $1 in ''|*[!0-9]*) return 1;; esac; }}
if [ -f $U ]; then
  from=$(sed -n 's/^from=//p' $U)
  number \"$from\" && [ -f {BIN}.prev ] || {{ echo 'an unfinished update left no old binary; reinstall this host' >&2; exit 1; }}
  mv -f {BIN}.prev {BIN}
  echo \"$from\" > $B.new && mv -f $B.new $B
  sync
  rm -f $U
  systemctl restart {UNIT} || true
  echo \"an unfinished update was rolled back to build $from\" >&2
fi
cur=$(cat $B 2>/dev/null) || {{ echo 'build receipt missing; reinstall this host' >&2; exit 1; }}
number \"$cur\" || {{ echo 'build receipt unreadable; reinstall this host' >&2; exit 1; }}
install -o root -g root -m 0755 \"$S/aegis-server\" {BIN}.new
echo '{sha}  {BIN}.new' | sha256sum -c --status || {{ rm -f {BIN}.new; echo 'binary sha256 differs' >&2; exit 1; }}
if [ {build} -lt \"$cur\" ] && [ {allow} != 1 ]; then rm -f {BIN}.new; echo \"build $cur is newer than {build}\" >&2; exit 1; fi
cp -p {BIN} {BIN}.prev
printf 'from=%s\\nto=%s\\n' \"$cur\" {build} > $U
sync
settle() {{ ok=0; for i in $(seq 1 $2); do sleep 1; if systemctl is-active -q {UNIT}; then ok=$((ok+1)); [ $ok -ge $1 ] && return 0; else ok=0; fi; done; return 1; }}
back() {{
  [ -f {BIN}.prev ] || {{ echo 'no old binary to put back' >&2; return 1; }}
  mv -f {BIN}.prev {BIN}
  echo \"$cur\" > $B.new && mv -f $B.new $B
  sync
  rm -f $U
  systemctl restart {UNIT} >/dev/null 2>&1 || true
  rm -rf \"$S\"
  if settle 3 15; then echo \"ROLLED_BACK=$cur\"; return 0; fi
  echo 'the old binary is back but the service does not stay active' >&2
  return 1
}}
cut() {{
  rc=$?; [ $rc = 0 ] && return 0; trap - EXIT
  # No old binary: the new build number is written and synced, the update
  # had finished. Nothing to put back.
  if [ ! -f {BIN}.prev ]; then rm -f $U; rm -rf \"$S\"; echo 'the update was cut off after it finished; build {build} stays' >&2; exit $rc; fi
  back >/dev/null 2>&1 || true; echo 'the update was cut off and rolled back' >&2; exit $rc
}}
trap cut EXIT
mv {BIN}.new {BIN}
systemctl restart {UNIT} || {{ trap - EXIT; back || exit 1; exit 0; }}
if ! settle 5 30; then trap - EXIT; back || exit 1; exit 0; fi
echo {build} > $B.new && mv -f $B.new $B
sync
rm -f $U {BIN}.prev
trap - EXIT
rm -rf \"$S\"
echo \"UPDATED=$cur->{build}\"
",
        lock = HOST_LOCK,
        guard = stage_guard(stage, uid, &["aegis-server"]),
        receipt = receipt_check(group, server_id)?,
        arch = shell_quote(&server.arch)?,
        sha = server.sha256,
        build = server.build,
        allow = u8::from(allow_downgrade),
    ))
}

/// Remove the group server from a host whose receipt names this group and
/// server: the unit, the files, the firewall objects the install recorded and
/// the user it created. Prints `REMOVED=<firewall>`.
pub(crate) fn wipe(group: &str, server_id: &str) -> Result<String, GroupError> {
    Ok(format!(
        "set -eu
{lock}{receipt}{fw_remove}fw=$(cat /opt/aegis-group/firewall 2>/dev/null || echo none)
systemctl disable --now {UNIT} 2>/dev/null || true
rm -f /etc/systemd/system/{UNIT}
systemctl daemon-reload
fw_remove
created=0; grep -qx user_created=1 {RECEIPT} && created=1
rm -rf /etc/aegis-group /opt/aegis-group
if [ $created = 1 ]; then userdel aegis-group 2>/dev/null || true; fi
echo \"REMOVED=$fw\"
",
        lock = HOST_LOCK,
        receipt = receipt_check(group, server_id)?,
        fw_remove = fw_remove(),
    ))
}
