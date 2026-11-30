#!/usr/bin/env bash
# Real dispatcher, inert host/service/capture boundaries, all paths confined to
# one temporary tree. This does not claim native installation acceptance.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
python3 - "$ROOT" <<'PY'
import os,pathlib,re,subprocess,sys,tempfile,time
os.environ['DEADLINE_MODEL']=str(pathlib.Path(sys.argv[1])/'scripts/tests/test_installer_guard_deadlines.py')
root=pathlib.Path(sys.argv[1]);source=(root/'install.sh').read_text()
state_injector=re.search(r'^inject_client_service_state_path\(\) \{\n.*?^PY\n\}',source,re.M|re.S)[0]
validator=re.search(r'^device_validate_config\(\) \{\n.*?^\}',source,re.M|re.S)[0]
renderer=re.search(r'^device_bundle_render\(\) \{\n.*?^\}',source,re.M|re.S)[0]
absence=re.search(r'^device_relay_geneva_absent\(\) \{\n.*?^\}',source,re.M|re.S)[0]
function=re.search(r'^install_device_full_wide_role\(\) \{\n.*?^\}',source,re.M|re.S)[0]
cases=0
with tempfile.TemporaryDirectory(prefix='aegis-device-dispatch-') as raw:
 for failure in ('','assessment','config-validation','preflight','old-block','copy-binary','activation','metadata-missing','metadata-obsolete','executor-first-refusal','executor-hang','executor-slow','executor-overdue'):
  if os.environ.get('AEGIS_TEST_DISPATCH_CASE') and failure!=os.environ['AEGIS_TEST_DISPATCH_CASE']:continue
  for protected in (False,'v2',True):
   cases+=1
   t=pathlib.Path(raw).resolve()/(failure or 'success')/str(protected);t.mkdir(parents=True)
   for part in ('metadata','config','runtime','logs','prefix/bin','prefix/lib/aegis/helpers','systemd','env','root/scripts','bundle','identity'):(t/part).mkdir(parents=True,exist_ok=True)
   state=t/'metadata/device-guard.conf'
   schema='aegis_device_guard_v2' if protected=='v2' else 'aegis_device_guard_v1'
   if protected:state.write_text('schema='+schema+'\narmed=1\nmanager=systemd-networkd.service\n')
   key=t/'identity/device.key';key.write_bytes(b'SYNTHETIC DEVICE KEY RETAINED');inode=key.stat().st_ino
   for name in ('outer-ca.pem','inner-ca.pem'):(t/'bundle'/name).write_text('synthetic public certificate')
   cli=t/'candidate';cli.write_text('''#!/usr/bin/env python3
import os,pathlib,sys
args=sys.argv[1:];root=pathlib.Path(os.environ['FIXTURE']);failure=os.environ['FAILURE']
with (root/'calls').open('a') as f:f.write('cli '+' '.join(args)+'\\n')
if args[:3]==['profile','metadata','read']: print(pathlib.Path(args[args.index('--path')+1]).read_text(),end='')
elif args[:2]==['device','bundle-render']: pathlib.Path(args[args.index('--output')+1]).write_text('validated inner TLS fixture')
elif '--validate-config' in args:
 assert 'state_path = '+chr(34)+str(root/'runtime/state.json')+chr(34) in pathlib.Path(args[args.index('--config')+1]).read_text()
 if failure=='config-validation':sys.exit(1)
''');cli.chmod(0o755)
   installed=t/'prefix/bin/aegis-client'
   if failure=='metadata-obsolete':
    installed.write_text('#!/bin/bash\necho obsolete-metadata-client >&2\nexit 41\n');installed.chmod(0o755)
   library=(root/'scripts/lib/root-state.sh').read_text().replace('/usr/local/bin/aegis-client',str(installed))
   (t/'root-state.sh').write_text(library)
   helper='''#!/bin/bash
set -eu
printf 'guard %s\\n' "$1" >> "$FIXTURE/calls"
case "$1" in
preflight) [[ "$FAILURE" != preflight ]];;
block)
 source "$FIXTURE/root-state.sh"
 aegis_root_state_init || exit 42
 [[ "${FIXTURE_PID1_WRITER:-0}" == 1 ]] || { echo unrecognized_installer_writer >&2; exit 96; }
 [[ "$FAILURE" != old-block ]] || exit 1; touch "$FIXTURE/blocked";;
*) exit 94;;
esac
'''
   for path in (t/'root/scripts/aegis-device-egress-guard.sh',t/'prefix/lib/aegis/helpers/aegis-device-egress-guard.sh'):path.write_text(helper);path.chmod(0o755)
   paths={'/var/lib/aegis-install/client':str(t/'metadata'),'/usr/local/lib/aegis/helpers':str(t/'prefix/lib/aegis/helpers'),'/usr/local/bin/aegis-client':str(t/'prefix/bin/aegis-client'),'/usr/local':str(t/'prefix'),'/etc/aegis/client':str(t/'config'),'/var/lib/aegis-client':str(t/'runtime'),'/var/log/aegis-client':str(t/'logs'),'/etc/systemd/system':str(t/'systemd'),'/etc/default':str(t/'env')}
   body=function.replace('/usr/bin/timeout --signal=KILL', 'fixture_timeout').replace('/usr/bin/systemd-run','fixture_systemd_run')
   for old,new in paths.items():body=body.replace(old,new)
   body=body.replace('${EUID} -eq 0','${EUID} -eq '+str(os.getuid()))
   stubs='''
TEMP_PATHS=()
FORCE=1
DEVICE_PUBLIC_BUNDLE="$FIXTURE/bundle"
DEVICE_IDENTITY_DIR="$FIXTURE/identity"
PREFLIGHT_CLIENT_BINARY="$FIXTURE/candidate"
SYSTEMD_DIR="$FIXTURE/systemd"
ENV_DIR="$FIXTURE/env"
ROOT="$FIXTURE/root"
log() { printf '%s\\n' "$*" >> "$FIXTURE/calls"; }
detect_os_kind() { printf linux; }
systemd_activation_requested() { return 0; }
device_assess_full_wide_host() { log assess; [[ "$FAILURE" != assessment ]] || return 1; printf 'schema=%s\\narmed=1\\nuplink=eth0\\nmanager=systemd-networkd.service\\n' "$GUARD_SCHEMA"; }
install_atomic_write() { [[ "$1" == "$FIXTURE/"* ]] || return 97; log "write $1"; [[ "${4:-}" != validate ]] || return 0; cat > "$1"; }
install_copy_file() { [[ "$2" == "$FIXTURE/"* ]] || return 97; log "copy $2"; [[ "$FAILURE" != copy-binary || "$2" != "$FIXTURE/prefix/bin/aegis-client" ]] || return 1; cp "$1" "$2"; chmod "$3" "$2"; }
prepare_client_config_boundary() { log config-boundary; }
ensure_dir() { [[ "$1" == "$FIXTURE/"* ]] || return 97; mkdir -p "$1"; }
install_client_wide_helpers() { log helpers; }
install_client_service_assets() { log service-assets; }
fixture_systemd_run() {
 log "pid1-block $*"
 [[ "$1 $2 $3 $4 $5 $6" == '--wait --collect --pipe --unit=aegis-device-guard-block --service-type=oneshot -p' ]] || return 92
 [[ "$7" == "Environment=AEGIS_DEVICE_GUARD_STATE=$FIXTURE/metadata/device-guard.conf" ]] || return 92
 shift 7
 local metadata_client=''
 if [[ "$1" == --setenv=AEGIS_ROOT_STATE_CLIENT=* ]]; then
  metadata_client="${1#--setenv=AEGIS_ROOT_STATE_CLIENT=}"
  [[ "$metadata_client" == "$FIXTURE/metadata/".device-preflight.*/aegis-client ]] || return 90
  shift
 fi
 # Decode the bounded invocation, while allowing the real old source in the
 # metadata regression to reach the actual root-state library.
 if [[ "$1" == -p ]]; then
  [[ "$1" == -p && "$2" =~ ^TimeoutStartSec=([0-9]+)s$ && "$3 $4 $5 $6" == '-p TimeoutStartFailureMode=kill -p KillMode=control-group' ]] || return 91
 local service_seconds="${BASH_REMATCH[1]}"
  shift 6
 else
  [[ "$FAILURE" == metadata-missing || "$FAILURE" == metadata-obsolete ]] || return 91
 fi
 [[ "$1 $2 $3 $4" == "-- /bin/bash $FIXTURE/prefix/lib/aegis/helpers/aegis-device-egress-guard.sh block" ]] || return 92
 if [[ "$FAILURE" == executor-first-refusal && ! -e "$FIXTURE/first-refused" ]]; then
  touch "$FIXTURE/first-refused"
  return 70
 fi
 if [[ "$FAILURE" == executor-slow || "$FAILURE" == executor-overdue ]]; then
  python3 "$DEADLINE_MODEL" --model "$service_seconds" "$DEADLINE_CALL_SECONDS" "${FAILURE#executor-}" || return $?
 fi
 if [[ "$FAILURE" == executor-hang ]]; then
  touch "$FIXTURE/executor-hanging"
  sleep 2
 fi
 env -u AEGIS_ROOT_STATE_CLIENT FIXTURE_PID1_WRITER=1 AEGIS_ROOT_STATE_CLIENT="$metadata_client" AEGIS_DEVICE_GUARD_STATE="$FIXTURE/metadata/device-guard.conf" /bin/bash "$FIXTURE/prefix/lib/aegis/helpers/aegis-device-egress-guard.sh" block
}
fixture_timeout() {
 export DEADLINE_CALL_SECONDS="${1%s}"
 shift
 if [[ "$FAILURE" == executor-hang ]]; then
  export -f fixture_systemd_run log
  /usr/bin/timeout --signal=KILL 0.2s /bin/bash -c '"$@"' _ "$@"
 else
  "$@"
 fi
}
systemctl() { log "systemctl $*"; [[ "$1" != is-active ]]; }
activate_device_full_wide_capture() {
 log activate; [[ "$1" == "$FIXTURE/bundle" && "$2" == "$FIXTURE/identity" && "$3" == "$FIXTURE/config/aegis.toml" && "$4" == "$FIXTURE/metadata/device-assessment.conf" ]] || return 93
 touch "$FIXTURE/blocked"; printf 'schema=%s\\narmed=1\\n' "$GUARD_SCHEMA" > "$FIXTURE/metadata/device-guard.conf"
 [[ "$FAILURE" != activation ]]
}
record_product_mode() { log mode-record; }
write_install_manifest() { log manifest; }
apply_existing_install_choice() { log ILLEGAL_LEGACY_PURGE; return 99; }
deactivate_existing_wide_boot_units() { log ILLEGAL_NATIVE_TEARDOWN; return 99; }
inject_client_socks_auth_token() { log ILLEGAL_TOKEN; return 99; }
resolve_auto_profile() { log ILLEGAL_LEGACY_PLANNER; return 99; }
install_device_full_wide_role "$FIXTURE/prefix" "$FIXTURE/config" "$FIXTURE/runtime" "$FIXTURE/logs" /dev/null reinstall
'''
   script=t/'run.sh';script.write_text('set -euo pipefail\n'+state_injector+'\n'+validator+'\n'+renderer+'\n'+absence.replace('/var/lib/aegis-install/client',str(t/'metadata')).replace('/usr/local/lib/aegis',str(t/'prefix/lib/aegis')).replace('/etc/systemd/system',str(t/'systemd')).replace('/run/aegis-relay-geneva',str(t/'native-selected'))+'\n'+body+stubs)
   started=time.monotonic()
   r=subprocess.run(['bash',script],env=dict(os.environ,FIXTURE=str(t),FAILURE=failure,GUARD_SCHEMA=schema),text=True,capture_output=True,timeout=10)
   expected=failure in ('','metadata-missing','metadata-obsolete','executor-slow') or failure in ('old-block','executor-hang','executor-first-refusal','executor-overdue') and not protected
   assert (r.returncode==0)==expected,(failure,protected,r.returncode,r.stdout,r.stderr)
   calls=(t/'calls').read_text();assert 'ILLEGAL_' not in calls
   assert key.stat().st_ino==inode and key.read_bytes()==b'SYNTHETIC DEVICE KEY RETAINED'
   assert not any(p.name=='device.key' for p in t.rglob('*') if p!=key)
   if 'copy '+str(t/'prefix/bin/aegis-client') in calls:
    assert calls.index('guard preflight')<calls.index('config-boundary')<calls.index('copy '+str(t/'prefix/bin/aegis-client'))
    if protected:assert calls.index('guard block')<calls.index('systemctl stop aegis-client.service')<calls.index('config-boundary')
   if expected:assert calls.index('activate')<calls.index('mode-record')<calls.index('manifest')
   if protected:assert 'armed=1' in state.read_text()
   if failure in ('metadata-missing','metadata-obsolete') and protected:
    assert 'guard block' in calls
    assert 'profile metadata --help' in calls
    assert 'obsolete-metadata-client' not in r.stderr
    frozen=list((t/'metadata').glob('.device-preflight.*/aegis-client'))
    assert len(frozen)==1 and frozen[0].read_bytes()==cli.read_bytes()
   if failure in ('executor-hang','executor-first-refusal','executor-overdue') and protected:
    assert calls.count('pid1-block ')==1, calls
    if failure=='executor-hang':assert (t/'executor-hanging').exists()
    assert time.monotonic()-started<4, r.stderr
    assert 'device_guard_block_refused phase=retained' in r.stderr and 'deadline_seconds=380' in r.stderr
    assert state.read_text()=='schema='+schema+'\narmed=1\nmanager=systemd-networkd.service\n'
    assert 'systemctl stop ' not in calls and 'config-boundary' not in calls and 'manifest' not in calls
   if failure=='activation':assert (t/'blocked').exists() and 'manifest' not in calls
   print('PASS dispatcher:',failure or 'success','armed-v2' if protected=='v2' else 'armed-upgrade' if protected else 'fresh')
print(f'PASS: {cases} isolated dispatcher cases; validated mode, preflight ordering, key retention and armed upgrade failure boundaries')
PY
