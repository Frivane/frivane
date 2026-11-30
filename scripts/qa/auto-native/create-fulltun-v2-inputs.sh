#!/usr/bin/env bash
# Create real, offline v2 FullTun inputs for an isolated native installer run.
# The four-member public bundle is separate from the private issuer and device
# identity. All enrollment transitions use the production client/server CLIs.
set -euo pipefail

usage() {
  echo 'usage: create-fulltun-v2-inputs.sh --client ABS --server ABS --out NEW_ABS_DIR --relay-ip IPV4 [--device-id ID]' >&2
  exit 2
}

client='' server='' out='' relay_ip='' device_id='qa-fulltun-device'
while (($#)); do
  case "$1" in
    --client|--server|--out|--relay-ip|--device-id)
      (($# >= 2)) || usage
      case "$1" in
        --client) client="$2";; --server) server="$2";; --out) out="$2";;
        --relay-ip) relay_ip="$2";; --device-id) device_id="$2";;
      esac
      shift 2;;
    *) usage;;
  esac
done
[[ -n "$client" && -n "$server" && -n "$out" && -n "$relay_ip" ]] || usage
[[ "$client" == /* && "$server" == /* && "$out" == /* && "$out" != / ]] || usage
[[ -f "$client" && -x "$client" && ! -L "$client" && -f "$server" && -x "$server" && ! -L "$server" ]] || usage
[[ ! -e "$out" && ! -L "$out" ]] || { echo 'output already exists; use a unique run directory' >&2; exit 1; }
python3 -I - "$relay_ip" "$device_id" "$out" <<'PY'
import ipaddress, pathlib, re, sys
ipaddress.IPv4Address(sys.argv[1])
assert re.fullmatch(r'[a-z][a-z0-9-]{1,62}', sys.argv[2])
path = pathlib.Path(sys.argv[3])
assert path.is_absolute() and '..' not in path.parts and path.name not in ('', '.', '..')
PY

umask 077
mkdir -m 0700 -- "$out"
operator="$out/operator" identity="$out/identity" bundle="$out/bundle"
mkdir -m 0700 -- "$operator"
ca="$operator/issuer-ca.pem" key="$operator/issuer-ca.key"
profile="$operator/public-profile.json" registry="$operator/registry.json"
invitation="$operator/invitation" certificate="$operator/device-response.pem"

# OpenSSL creates a fresh issuer; the server CLI, not OpenSSL, signs the CSR.
openssl req -new -x509 -newkey ed25519 -nodes -keyout "$key" -out "$ca" \
  -days 2 -subj '/CN=AEGIS isolated FullTun QA issuer' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' >/dev/null 2>&1
chmod 0600 "$key" "$ca"
python3 -I - "$profile" "$relay_ip" <<'PY'
import json, os, sys
path, ip = sys.argv[1:]
profile = {
    'schema': 'aegis_device_bundle_v2',
    'product_mode': 'full-wide-tun',
    'relay_server': f'{ip}:443',
    'outer_server_name': 'relay.test',
    'inner_server_name': 'origin.test',
    'udp': True,
}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'w') as stream:
    json.dump(profile, stream, sort_keys=True, separators=(',', ':'))
    stream.write('\n')
    stream.flush()
    os.fsync(stream.fileno())
PY

"$client" device bundle-create --bundle-dir "$bundle" --profile "$profile" \
  --outer-ca "$ca" --inner-ca "$ca" --device-ca "$ca" >/dev/null
"$client" device prepare --device-id "$device_id" --identity-dir "$identity" \
  --device-ca "$bundle/device-ca.pem" >/dev/null
"$client" device bundle-inspect --bundle-dir "$bundle" --identity-dir "$identity" --json \
  > "$operator/inspected.json"
"$server" device --registry "$registry" init >/dev/null
"$server" device --registry "$registry" invite --device-id "$device_id" \
  --token-out "$invitation" --ttl-secs 3600 >/dev/null
"$server" device --registry "$registry" issue --csr "$identity/device.csr" \
  --invitation-file "$invitation" --ca-cert "$ca" --ca-key "$key" \
  --certificate-out "$certificate" --lifetime-secs 86400 > "$operator/issued.json"
"$client" device complete --identity-dir "$identity" --certificate "$certificate" \
  --device-ca "$bundle/device-ca.pem" > "$operator/completed.json"
"$client" device bundle-ready --bundle-dir "$bundle" --identity-dir "$identity" \
  --device-id "$device_id" > "$operator/ready.json"
"$client" device bundle-inspect --bundle-dir "$bundle" --identity-dir "$identity" --json \
  > "$operator/inspected-ready.json"

# A different identity must not be admitted by the completed bundle.
if "$client" device bundle-ready --bundle-dir "$bundle" --identity-dir "$identity" \
    --device-id "${device_id}-wrong" >/dev/null 2>&1; then
  echo 'wrong-device negative admission unexpectedly succeeded' >&2
  exit 1
fi

python3 -I - "$out" "$client" "$server" "$device_id" <<'PY'
import hashlib, json, os, pathlib, stat, sys
root, client, server, device = (pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]),
                                pathlib.Path(sys.argv[3]), sys.argv[4])
bundle, identity, operator = root/'bundle', root/'identity', root/'operator'
members = {'bundle.json', 'outer-ca.pem', 'inner-ca.pem', 'device-ca.pem'}
assert {p.name for p in bundle.iterdir()} == members
for member in bundle.iterdir():
    value = member.lstat()
    assert stat.S_ISREG(value.st_mode) and value.st_nlink == 1 and not value.st_mode & 0o022
    assert b'PRIVATE KEY' not in member.read_bytes()
assert (identity/'device.key').is_file() and (identity/'device.pem').is_file()
inspection = json.loads((operator/'inspected-ready.json').read_text())
resolved = inspection['resolved']
assert inspection['schema'] == 'aegis_device_bundle_v2'
assert inspection['product_mode'] == 'full-wide-tun' and inspection['udp'] is True
for key, expected in {'capture_scope':'local_host', 'tcp_transport':'grpc_stream',
                      'udp_transport':'grpc_datagram', 'inner_tls':True,
                      'native_fallback':False, 'requires_privileged_capture':True,
                      'dns_policy':'preview', 'ipv6_policy':'tun_carried'}.items():
    assert resolved[key] == expected, (key, resolved[key])
assert json.loads((operator/'completed.json').read_text())['phase'] == 'ready'
def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
receipt = {'schema':'aegis_auto_native_fulltun_v2_inputs_v1', 'device_id':device,
           'bundle_dir':str(bundle), 'identity_dir':str(identity),
           'certificate':str(operator/'device-response.pem'),
           'client_sha256':digest(client), 'server_sha256':digest(server),
           'public_members_sha256':{name:digest(bundle/name) for name in sorted(members)},
           'device_certificate_sha256':digest(identity/'device.pem'),
           'wrong_device_refused':True, 'source_issuer_cli':True}
path = root/'receipt.json'
fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'w') as stream:
    json.dump(receipt, stream, sort_keys=True, indent=2)
    stream.write('\n')
    stream.flush(); os.fsync(stream.fileno())
print(path)
PY
