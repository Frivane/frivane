#!/usr/bin/env python3
"""r21 QA guest step: the user-guide cloud-init marker procedure, nothing else.

The host operator (cloud-init-marker-profile-r21.py) pipes these exact
committed bytes over a fresh SSH session into

    sudo -n /usr/bin/env -i PATH=... LC_ALL=C /usr/bin/python3 -I -B -c BOOT PHASE JSON

where BOOT reads stdin, records its SHA-256 as STEP_SHA256 and calls main().
The step writes no file itself. It runs exactly the commands of the
"Cloud images with cloud-init" section of docs/users/linux/install.md
(USER_GUIDE_*; the documented `sudo` is the step's own root context and the
documented installer path is the verified guest checkout) plus read-only
probes (READ_ONLY_PROBES), and prints one JSON receipt per phase:

  phase-a  read-only identity and profile checks, then the documented
           pre-reboot commands up to and including the marker `install`;
  phase-b  a new session: re-checks the marker, prints its receipt, then runs
           the documented `systemctl reboot`;
  attest   after the reboot: the documented post-reboot commands, the boot
           chain, the marker, every profile unit and the bound detector.

The documented explicit prepare-cloud command can detach only the stock
cloud-final→snapd bootstrap dependency, with the product's durable inverse.
No unit fragment, drop-in, mask, kernel option, cloud.cfg, netplan, apt or Lima
file is changed; the strict product detector still decides at the first arm.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

SCHEMA = 'aegis_r21_cloud_init_marker_guest_v1'
MARKER = '/etc/cloud/cloud-init.disabled'
# The installer path placeholder used by docs/users/linux/install.md.
DOC_INSTALLER = '/trusted/aegis-release'
USER_GUIDE_BEFORE = (
    ('timeout', '900', 'cloud-init', 'status', '--wait'),
    ('test', '!', '-e', MARKER),
    ('test', '!', '-L', MARKER),
    ('install', '-o', 'root', '-g', 'root', '-m', '0644', '/dev/null', MARKER),
)
# The documented completion detail after `status --wait`; the same argv is the
# read-only attest probe READ_ONLY_PROBES[2].
USER_GUIDE_STATUS_DETAIL = (('cloud-init', 'status', '--long', '--format', 'json'),)
CLOUD_INIT_STAGES = ('init-local', 'init', 'modules-config', 'modules-final')
USER_GUIDE_NOBLE_PACKAGES = (
    # Guide step D1: no automatic package update before the verified boot.
    ('systemctl', 'disable', '--now', 'apt-daily.timer', 'apt-daily-upgrade.timer'),
    ('timeout', '120', 'apt-get', 'update'),
    ('timeout', '180', 'apt-get', 'install', '--no-install-recommends', '--yes',
     'coreutils=9.4-3ubuntu6.3', 'libssl3t64=3.0.13-0ubuntu3.16',
     'openssl=3.0.13-0ubuntu3.16'),
    ('timeout', '300', 'update-initramfs', '-u', '-k', 'all'),
    ('dpkg-query', '-W', r'-f=${Package}:${Architecture}=${Version}\n',
     'coreutils', 'libssl3t64', 'openssl'),
)
USER_GUIDE_REBOOT = (('systemctl', 'reboot'),)
USER_GUIDE_AFTER = (
    ('cloud-init', 'status', '--long'),
    ('bash', DOC_INSTALLER + '/install.sh', 'initrd-policy', 'prepare-cloud', '--opt-in'),
    ('bash', DOC_INSTALLER + '/install.sh', 'initrd-policy', 'detect'),
)
# Read-only probes: exact argv, or an exact prefix followed by bounded unit
# names and `-p Property` pairs only.
READ_ONLY_PROBES = (
    ('findmnt', '-J', '-o', 'SOURCE,FSTYPE,UUID,TARGET', '/'),
    ('journalctl', '--list-boots', '--no-pager', '-o', 'json'),
    ('cloud-init', 'status', '--long', '--format', 'json'),
    ('dpkg-query', '-W', '-f', '${Version}', 'cloud-init'),
    ('uname', '-r'),
)
READ_ONLY_PREFIXES = (('systemctl', 'show'), ('systemctl', 'is-active'))
UNIT = re.compile(r'[A-Za-z0-9@_.-]{1,96}\.(?:service|socket|target|timer)\Z')
PROPERTY = re.compile(r'[A-Za-z]{1,64}\Z')
APT_UNITS = ('apt-daily.service', 'apt-daily-upgrade.service',
             'apt-daily.timer', 'apt-daily-upgrade.timer', 'unattended-upgrades.service')
UNIT_FIELDS = ('FragmentPath', 'DropInPaths', 'NeedDaemonReload', 'ActiveState',
               'LoadState', 'UnitFileState', 'InactiveExitTimestampMonotonic',
               'ExecMainStartTimestampMonotonic')
GENERATOR_DISABLED = 'cloud-init is disabled by kernel command line or etc_file'
OUTPUT_LIMIT = 1 << 20
STEP_SHA256 = globals().get('STEP_SHA256')


class Refused(Exception):
    pass


# QA package-origin baseline: independently compared official image7df.
NOBLE_APT_SOURCE_IMAGE = '7df0201546f75b8bcc1044594c806c35749421ad3c9bc1be2a3ab806cfae39cc'
NOBLE_APT_FILES = {'/etc/apt/apt.conf.d/01-vendor-ubuntu': (420,
                                          92,
                                          '364d5eeac5475b7dddfd629899ea88b91ed8d8e8e319c29bb9dbd6772e87ed55'),
 '/etc/apt/apt.conf.d/01autoremove': (420,
                                      399,
                                      '35b4360d9126e5e5efc1ce42cea8a957ba42921de749ad8502922d536c9f385c'),
 '/etc/apt/apt.conf.d/10periodic': (420,
                                    129,
                                    '82d9ce0d3f5d2c66945d8a1267445e9955409d1ef3cb9934107adccb46bf5f6a'),
 '/etc/apt/apt.conf.d/15update-stamp': (420,
                                        108,
                                        '174cdb519fd06372847e23c20db869b2ff4b593252c0d2a6274d770eae2d92c9'),
 '/etc/apt/apt.conf.d/20apt-esm-hook.conf': (420,
                                             392,
                                             'f7ab45bab1355711fcd031d78299cc3c7767654e7bf3f66a716ee3f2eae93733'),
 '/etc/apt/apt.conf.d/20archive': (420, 85, '4a569793b6a530904ff0dfd160bbc069c8a5b247d72f5756d62e6aeb31eabfdc'),
 '/etc/apt/apt.conf.d/20auto-upgrades': (420,
                                         80,
                                         'b81a3a01864d5ed7f8d023f3fa86d65087ad6b85706d399dc229a60b1c784807'),
 '/etc/apt/apt.conf.d/20packagekit': (420,
                                      1037,
                                      '549185db9256e57eaa25406d25ff52c339155cba1e5318148f1893bf728463c3'),
 '/etc/apt/apt.conf.d/20snapd.conf': (420,
                                      127,
                                      '4f1a710936d83d53caa575af269db4311d7b461bdb1bb94ced5b1d331b0886ac'),
 '/etc/apt/apt.conf.d/50appstream': (420,
                                     2569,
                                     '8e89df0e4cfa24c7db4a165e776f40af7e0477f0d290bea4334edf6655db72bd'),
 '/etc/apt/apt.conf.d/50command-not-found': (420,
                                             625,
                                             '3a6f9f5244e49bee66ce65101fb73e16ba90f7a6cbd19befeefdf2c63209e2f1'),
 '/etc/apt/apt.conf.d/50unattended-upgrades': (420,
                                               6155,
                                               'ac8eb4fbfeb483815e5a7a224a86d4242f70bdb41ceb84333b05a9a39f5296be'),
 '/etc/apt/apt.conf.d/70debconf': (420,
                                   182,
                                   'db749e19baf3b72ca2c157c70c52522cae23d94bc8b2dc5793fd43d427445367'),
 '/etc/apt/apt.conf.d/99needrestart': (420,
                                       343,
                                       'd453d945957bf2fb33a26cb74eacd38244291919715a1bb1d6179d0290c95c52'),
 '/etc/apt/apt.conf.d/99update-notifier': (420,
                                           305,
                                           'c01bac21ce3df26d6a5ef0bcd6fae53c924d6915121f20f1d412824367bfe930'),
 '/etc/apt/preferences.d/ubuntu-pro-esm-apps': (420,
                                                437,
                                                '9bd3a762177751e58cefe1f96e6fde8b7342e1fa75e642074a674f3ad2c4677b'),
 '/etc/apt/preferences.d/ubuntu-pro-esm-infra': (420,
                                                 429,
                                                 '29da6877bf63ff235fa7e42efd8d24c665e19daea69898bb854bb05062bc93c9'),
 '/etc/apt/sources.list': (420, 270, '8ce6407d5487bed332b5fcb4aab26dacf3f516d811c26792efb0c67f06f1958b'),
 '/etc/apt/trusted.gpg.d/ubuntu-keyring-2012-cdimage.gpg': (420,
                                                            1165,
                                                            '192b3782ba2e00e05b6521371fbe67847efad3fdd1cfb87621882d833c8703fa'),
 '/etc/apt/trusted.gpg.d/ubuntu-keyring-2018-archive.gpg': (420,
                                                            1167,
                                                            '5ebbeeb474034b1fa7e50abbe6f136e177fc826219e01f314b3623f7b3097e96'),
 '/etc/dpkg/dpkg.cfg': (420, 446, 'fead43b89af3ea5691c48f32d7fe1ba0f7ab229fb5d230f612d76fe8e6f5a015'),
 '/etc/dpkg/dpkg.cfg.d/needrestart': (420,
                                      274,
                                      'a906969392a7a72cbe731718792a98c396f8aee414760b8b0c51fbc7477d5ca7'),
 '/usr/share/keyrings/ubuntu-archive-keyring.gpg': (420,
                                                    3607,
                                                    '80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31'),
 '/usr/share/keyrings/ubuntu-archive-removed-keys.gpg': (420,
                                                         1227,
                                                         '5b3e31962f59e859a654af2f01380dcdc24cc6afa37cafb0a00bd03864556347'),
 '/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg': (420,
                                                       2444,
                                                       'c2d40d925557dbe9a0745c12ca0dc98bed593ce9a6652f1b2faa1ff0858dbf2f'),
 '/usr/share/keyrings/ubuntu-cloudimage-removed-keys.gpg': (420,
                                                            0,
                                                            'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
 '/usr/share/keyrings/ubuntu-master-keyring.gpg': (420,
                                                   1191,
                                                   'fa9d37e439dd876628b0a917c2dcd1bda0f333eb436b1de3a5e8113ac1a0a0cd'),
 '/usr/share/keyrings/ubuntu-pro-anbox-cloud.gpg': (420,
                                                    1150,
                                                    'd7164f63a9fd1179a89a889ef3c8f020b84d67161eb37bf90f4b2235e42f6911'),
 '/usr/share/keyrings/ubuntu-pro-cc-eal.gpg': (420,
                                               2247,
                                               'fbcf99333e37c846de132c0e5cfec87ed06e445240f8d27258f2f3a15e66af64'),
 '/usr/share/keyrings/ubuntu-pro-cis.gpg': (420,
                                            2274,
                                            '9600efb6081353ebacafa7619beaa220dbed24cf264bf1011f9560ddb0fa9b56'),
 '/usr/share/keyrings/ubuntu-pro-esm-apps-legacy.gpg': (420,
                                                        2236,
                                                        'ed9df9acf98c9e400e20bc84a44b06f0aac61731c69f347349ed53c6cc4107c9'),
 '/usr/share/keyrings/ubuntu-pro-esm-apps.gpg': (420,
                                                 2236,
                                                 'ed9df9acf98c9e400e20bc84a44b06f0aac61731c69f347349ed53c6cc4107c9'),
 '/usr/share/keyrings/ubuntu-pro-esm-infra-legacy.gpg': (420,
                                                         2264,
                                                         '4f9db26dc8ce2e4a7a367947ac53b51b0aa85fe43af32a523ba4a5bf8f5c2a4c'),
 '/usr/share/keyrings/ubuntu-pro-esm-infra.gpg': (420,
                                                  2264,
                                                  '4f9db26dc8ce2e4a7a367947ac53b51b0aa85fe43af32a523ba4a5bf8f5c2a4c'),
 '/usr/share/keyrings/ubuntu-pro-fips-preview.gpg': (420,
                                                     2275,
                                                     '50b133867839328f9a985a00257e07f7ccb8d5d4360f7a32f70d3dc1df44e695'),
 '/usr/share/keyrings/ubuntu-pro-fips.gpg': (420,
                                             2275,
                                             '3ee3a7316c27932b9578bbf7281f6116e55ac1f02e68e34d588ae64243333b91'),
 '/usr/share/keyrings/ubuntu-pro-realtime-kernel.gpg': (420,
                                                        2250,
                                                        'b1a0429773fec323a16c78028324c81167adb0a3dc2c99a0018571bdf1c3fba7'),
 '/usr/share/keyrings/ubuntu-pro-ros.gpg': (420,
                                            2235,
                                            '6f18555705c82fe9fd6cbfbdf053eb320dbfe6e80c914f0cd357dc8689c74cf7')}
# Independently compared pristine amd64 image 6a81c375 (release 20260926):
# every NOBLE_APT_FILES byte/mode above is identical there; only its two
# deb822 publisher origins name the primary archive instead of ports.
NOBLE_APT_SOURCE_IMAGE_AMD64 = '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2'
NOBLE_APT_SOURCES_AMD64 = [{'Components': 'main universe restricted multiverse',
  'Signed-By': '/usr/share/keyrings/ubuntu-archive-keyring.gpg',
  'Suites': 'noble noble-updates noble-backports',
  'Types': 'deb',
  'URIs': 'http://archive.ubuntu.com/ubuntu'},
 {'Components': 'main universe restricted multiverse',
  'Signed-By': '/usr/share/keyrings/ubuntu-archive-keyring.gpg',
  'Suites': 'noble-security',
  'Types': 'deb',
  'URIs': 'http://security.ubuntu.com/ubuntu'}]
# The documented package step names the same versions on both reviewed
# architectures; the receipt binds the dpkg architecture of this kernel.
NOBLE_PACKAGE_ARCHITECTURES = {'aarch64': 'arm64', 'x86_64': 'amd64'}
NOBLE_APT_DIRECTORIES = ('/etc/apt', '/etc/apt/apt.conf.d', '/etc/apt/auth.conf.d', '/etc/apt/keyrings', '/etc/apt/preferences.d', '/etc/apt/sources.list.d', '/etc/apt/trusted.gpg.d', '/etc/dpkg', '/etc/dpkg/dpkg.cfg.d', '/usr/share/keyrings')
NOBLE_APT_SOURCES = [{'Components': 'main universe restricted multiverse',
  'Signed-By': '/usr/share/keyrings/ubuntu-archive-keyring.gpg',
  'Suites': 'noble noble-updates noble-backports',
  'Types': 'deb',
  'URIs': 'http://ports.ubuntu.com/ubuntu-ports'},
 {'Components': 'main universe restricted multiverse',
  'Signed-By': '/usr/share/keyrings/ubuntu-archive-keyring.gpg',
  'Suites': 'noble-security',
  'Types': 'deb',
  'URIs': 'http://ports.ubuntu.com/ubuntu-ports'}]


def noble_apt_origin(step, policy):
    """Read-only QA guard for the frozen official image, before any APT call.

    Exact config/key files come from independently compared pristine 7df.
    Cloud-init's source comments/URI slash are inert; its complete deb822
    fields must reproduce the same two publisher stanzas. No candidate bytes
    or failed-guest executable digest supplies a grant.
    """
    source = '/etc/apt/sources.list.d/ubuntu.sources'
    machine = os.uname().machine
    need(machine in NOBLE_PACKAGE_ARCHITECTURES, 'noble_apt_architecture_unreviewed')
    source_image, origins = ((NOBLE_APT_SOURCE_IMAGE, NOBLE_APT_SOURCES) if machine == 'aarch64' else
                             (NOBLE_APT_SOURCE_IMAGE_AMD64, NOBLE_APT_SOURCES_AMD64))
    uris = {stanza['URIs'] for stanza in origins}
    files = set(NOBLE_APT_FILES) | {source}
    directories = set(NOBLE_APT_DIRECTORIES)
    directory_generations, directory_members = {}, {}
    def child_names(path):
        names = set()
        for index, child in enumerate(path.iterdir()):
            need(index < 128, 'noble_apt_directory_bound')
            names.add(child.name)
        return names
    def directory_generation(meta):
        return (meta.st_dev,meta.st_ino,meta.st_mode,meta.st_uid,meta.st_gid,
                meta.st_nlink,meta.st_mtime_ns,meta.st_ctime_ns)
    for name in directories:
        path = step.host(name)
        for parent in (path, *path.parents):
            info = parent.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                 not info.st_mode & 0o022, 'untrusted_noble_apt_directory')
        directory_generations[name] = directory_generation(path.lstat())
        # /etc/dpkg also has non-configuration origin data. Only dpkg.cfg and
        # the complete dpkg.cfg.d roster configure dpkg execution.
        if name != '/etc/dpkg':
            expected = {Path(p).name for p in files | directories if str(Path(p).parent) == name}
            directory_members[name] = expected
            need(child_names(path) == expected,
                 'noble_apt_configuration_roster_changed')
    observed, generations = {}, {}
    for name in sorted(files):
        path = step.host(name); info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and
             info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644 and info.st_size <= 1 << 20,
             'untrusted_noble_apt_file')
        def generation(meta):
            return (meta.st_dev,meta.st_ino,meta.st_mode,meta.st_uid,meta.st_gid,
                    meta.st_nlink,meta.st_size,meta.st_mtime_ns,meta.st_ctime_ns)
        generations[name] = generation(info)
        raw = policy.trusted_read(path, 1 << 20)
        digest = sha(raw)
        if name == source:
            need(all(b == 10 or 32 <= b <= 126 for b in raw), 'noble_apt_sources_not_ascii')
            stanzas, fields = [], {}
            for line in raw.decode('ascii').splitlines() + ['']:
                if not line.strip():
                    if fields:stanzas.append(fields);fields={}
                    continue
                if line.lstrip().startswith('#'):continue
                match = re.fullmatch(r'([A-Za-z-]+): +([^ ].*[^ ]|[^ ])', line)
                need(match is not None and match[1] not in fields, 'noble_apt_source_fields_changed')
                value = match[2]
                if match[1] == 'URIs':
                    need(value in uris or value.endswith('/') and value[:-1] in uris,
                         'noble_apt_source_uri_changed')
                    value = value.removesuffix('/')
                fields[match[1]] = value
            need(stanzas == origins, 'noble_apt_source_origin_changed')
        else:
            mode, size, expected = NOBLE_APT_FILES[name]
            need(stat.S_IMODE(info.st_mode) == mode and len(raw) == size and digest == expected,
                 'noble_apt_publisher_configuration_changed')
        observed[name] = digest
    need(all(generation(step.host(name).lstat()) == value for name,value in generations.items()),
         'noble_apt_configuration_generation_changed')
    need(all(directory_generation(step.host(name).lstat()) == value
        for name,value in directory_generations.items()), 'noble_apt_directory_generation_changed')
    need(all(child_names(step.host(name)) == expected
        for name,expected in directory_members.items()), 'noble_apt_configuration_roster_changed')
    return dict(source_image_sha256=source_image, files=len(files),
                config_sha256=sha(json.dumps(observed,sort_keys=True).encode()))

def need(ok, reason):
    if not ok:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Step:
    """One phase: every command and its bounded output are recorded."""

    def __init__(self, phase, checkout=None, root='/'):
        self.phase = phase
        self.checkout = checkout
        self.root = Path(root)
        self.commands = []

    def host(self, path):
        return self.root / path.lstrip('/')

    def _execute(self, kind, argv, timeout, ok_codes):
        started = time.monotonic()
        try:
            result = subprocess.run(list(argv), stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=timeout, check=False,
                                    env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
            code, out, err = result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as error:
            code, out, err = 124, error.stdout or b'', error.stderr or b''
        need(len(out) <= OUTPUT_LIMIT and len(err) <= OUTPUT_LIMIT, 'command_output_bound')
        self.commands.append({'kind': kind, 'argv': list(argv), 'exit': code,
                              'seconds': round(time.monotonic() - started, 3),
                              'stdout_sha256': sha(out), 'stderr_sha256': sha(err),
                              'stdout': out[-4096:].decode('utf-8', 'replace'),
                              'stderr': err[-2048:].decode('utf-8', 'replace')})
        need(code in ok_codes, kind + '_command_failed:' + argv[0] + ':' + str(code))
        return out

    def guide(self, argv, timeout=60):
        """Run one user-guide command exactly as documented."""
        documented = tuple(argv)
        need(documented in USER_GUIDE_BEFORE + USER_GUIDE_STATUS_DETAIL + USER_GUIDE_REBOOT +
             USER_GUIDE_AFTER + USER_GUIDE_NOBLE_PACKAGES, 'undocumented_command')
        if documented in USER_GUIDE_AFTER[1:]:
            need(self.checkout is not None, 'verified_checkout_required')
            argv = (argv[0], self.checkout + '/install.sh') + tuple(argv[2:])
        # `cloud-init status` exits 2 for a degraded (recoverable) result; the
        # caller decides from the JSON detail whether that is deprecation only.
        ok_codes = ((0, 2) if documented in (USER_GUIDE_BEFORE[0], USER_GUIDE_STATUS_DETAIL[0])
                    else (0,))
        return self._execute('user_guide', argv, timeout, ok_codes)

    def probe(self, argv, timeout=20, ok_codes=(0,)):
        argv = tuple(argv)
        prefix = next((p for p in READ_ONLY_PREFIXES if argv[:len(p)] == p), None)
        if prefix is None:
            need(argv in READ_ONLY_PROBES, 'unreviewed_probe')
        else:
            rest = argv[len(prefix):]
            units = [x for x in rest if UNIT.match(x)]
            pairs = [x for x in rest if not UNIT.match(x)]
            need(units and len(pairs) % 2 == 0 and all(
                pairs[i] == '-p' and PROPERTY.match(pairs[i + 1])
                for i in range(0, len(pairs), 2)) and
                (prefix[1] == 'show' or not pairs), 'unreviewed_probe_arguments')
        return self._execute('read_only', argv, timeout, ok_codes)

    def read(self, path, limit=1 << 16):
        with open(self.host(path), 'rb') as stream:
            raw = stream.read(limit + 1)
        need(len(raw) <= limit, 'read_bound:' + path)
        return raw


def identity(step):
    """Read-only guest identity for the boot chain (no secret is read)."""
    boot_id = step.read('/proc/sys/kernel/random/boot_id').decode().strip()
    machine_id = step.read('/etc/machine-id').decode().strip()
    need(re.fullmatch(r'[0-9a-f-]{36}', boot_id) and re.fullmatch(r'[0-9a-f]{32}', machine_id),
         'boot_or_machine_identity_shape')
    roots = json.loads(step.probe(READ_ONLY_PROBES[0]))['filesystems']
    need(len(roots) == 1, 'single_root_filesystem_required')
    keys = {}
    for path in sorted(step.host('/etc/ssh').glob('ssh_host_*_key.pub')):
        text = path.read_bytes()[:16384].decode('ascii').strip()
        need(re.fullmatch(r'ssh-[a-z0-9-]+ [A-Za-z0-9+/=]{16,2048}( [^\n]{0,256})?', text)
             or re.fullmatch(r'ecdsa-sha2-nistp[0-9]{3} [A-Za-z0-9+/=]{16,2048}( [^\n]{0,256})?', text),
             'host_public_key_shape')
        keys[path.name] = ' '.join(text.split()[:2])
    need(keys, 'host_public_keys_required')
    boots = []
    for line in step.probe(READ_ONLY_PROBES[1]).decode().splitlines():
        if line.strip():
            row = json.loads(line)
            boots.append(row)
    if len(boots) == 1 and isinstance(boots[0], list):
        boots = boots[0]
    boot_ids = [str(row.get('boot_id', '')).replace('-', '') for row in sorted(
        boots, key=lambda row: int(row.get('index', 0)))]
    return {'boot_id': boot_id, 'machine_id': machine_id,
            'root_filesystem': {'source': roots[0].get('source'), 'fstype': roots[0].get('fstype'),
                                'uuid': roots[0].get('uuid')},
            'host_public_keys': keys, 'journal_boot_ids': boot_ids,
            'kernel': step.probe(READ_ONLY_PROBES[4]).decode().strip(),
            'cloud_init_version': step.probe(READ_ONLY_PROBES[3]).decode().strip()}


def load_policy(step, expected):
    """Import the checkout's policy only after its bytes match the bound source."""
    need(step.checkout is not None and re.fullmatch(r'/[A-Za-z0-9._/-]{1,200}', step.checkout),
         'verified_checkout_required')
    observed = {}
    for name in ('install.sh', 'scripts/lib/aegis_initrd_policy.py',
                 'scripts/lib/aegis_auto_foreign_policy.py'):
        path = Path(step.checkout) / name
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode), 'checkout_file_not_regular:' + name)
        observed[name] = sha(path.read_bytes())
    need(observed == expected, 'checkout_differs_from_bound_source')
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(step.checkout) / 'scripts/lib'))
    import aegis_initrd_policy  # noqa: E402 - bound by hash above
    return aegis_initrd_policy, observed


def profile_layout(step, policy):
    """The exact reviewed unit set and pinned bytes; no activity claim."""
    host = step.host
    items = policy._cloud_items(host, policy.CLOUD_UNIT_DIRS)
    generators = policy._cloud_items(host, policy.CLOUD_GENERATOR_DIRS)
    units = {path.rsplit('/', 1)[1] for path in items}
    chosen = [(name, pins) for name, pins in (('ubuntu-24.04-cloud-init-26.x', policy.CLOUD_DISABLED_NOBLE_PINS),
                                              ('ubuntu-26.04-cloud-init-26.2', policy.CLOUD_DISABLED_PINS))
              if units == {p.rsplit('/', 1)[1] for p in pins if '/system/' in p}]
    need(len(chosen) == 1 and all(p.startswith('/usr/lib/systemd/system/') for p in items)
         and generators == {'/usr/lib/systemd/system-generators/cloud-init-generator'},
         'unreviewed_cloud_init_unit_layout')
    name, pins = chosen[0]
    hashes = {path: sha(step.read(path, 1 << 20)) for path in pins}
    need(hashes == pins, 'cloud_init_unit_bytes_differ_from_profile')
    return name, sorted(units)


def unit_states(step, units):
    states = {}
    for unit in units:
        argv = ['systemctl', 'show', unit]
        for field in UNIT_FIELDS:
            argv += ['-p', field]
        states[unit] = dict(line.split('=', 1) for line in
                            step.probe(argv).decode().splitlines() if '=' in line)
    return states


def lstat(path):
    return os.lstat(path)


def marker_identity(step):
    meta = lstat(step.host(MARKER))
    root = lstat(step.host('/'))
    return {'regular': stat.S_ISREG(meta.st_mode), 'mode': oct(stat.S_IMODE(meta.st_mode)),
            'uid': meta.st_uid, 'gid': meta.st_gid, 'nlink': meta.st_nlink,
            'size': meta.st_size, 'same_device_as_root': meta.st_dev == root.st_dev,
            'ino': meta.st_ino, 'ctime_ns': meta.st_ctime_ns}


def marker_ok(marker):
    return (marker['regular'] and marker['mode'] == '0o644' and marker['uid'] == 0 and
            marker['gid'] == 0 and marker['nlink'] == 1 and marker['size'] == 0 and
            marker['same_device_as_root'])


def completed_cloud_init(wait_exit, detail_exit, raw):
    """Admit a finished cloud-init boot: clean (exit 0) or deprecations only (exit 2).

    `cloud-init status` exits 2 for every recoverable diagnostic: provider
    cloud-config using retired key spellings (DEPRECATED) but also WARNING and
    ERROR log records, for example a failed rename, resize or network step.
    Only DEPRECATED leaves this boot's configuration as requested; anything
    else, a stage error, an unfinished stage or a non-`done` status refuses.
    """
    need(wait_exit in (0, 2) and detail_exit == wait_exit, 'cloud_init_status_exit_mismatch')
    try:
        detail = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise Refused('cloud_init_status_detail_not_json')
    need(type(detail) is dict and detail.get('status') == 'done' and 'stage' in detail and
         detail['stage'] is None and detail.get('errors') == [], 'cloud_init_status_not_clean_done')
    deprecated = []
    for name in CLOUD_INIT_STAGES:
        stage = detail.get(name)
        need(type(stage) is dict and stage.get('errors') == [] and
             type(stage.get('finished')) in (int, float) and math.isfinite(stage['finished']) and
             type(stage.get('recoverable_errors')) is dict and
             set(stage['recoverable_errors']) <= {'DEPRECATED'} and
             all(type(items) is list and items and all(type(item) is str and item for item in items)
                 for items in stage['recoverable_errors'].values()),
             'cloud_init_stage_not_clean:' + name)
    recoverable = detail.get('recoverable_errors')
    need(type(recoverable) is dict, 'cloud_init_recoverable_shape')
    if wait_exit == 0:
        need(recoverable == {} and detail.get('extended_status') == 'done',
             'cloud_init_exit_zero_with_diagnostics')
    else:
        deprecated = recoverable.get('DEPRECATED')
        need(set(recoverable) == {'DEPRECATED'} and type(deprecated) is list and deprecated and
             all(type(item) is str and item for item in deprecated) and
             detail.get('extended_status') == 'degraded done',
             'cloud_init_recoverable_not_deprecation_only')
    return {'wait_exit': wait_exit, 'recoverable': 'deprecated_only' if deprecated else 'none',
            'deprecated_count': len(deprecated),
            'deprecated_sha256': sha(json.dumps(deprecated, sort_keys=True).encode())}


def phase_a(step, args):
    record = {}
    policy, record['checkout_files'] = load_policy(step, args['expected_files'])
    record['identity'] = identity(step)
    need(record['identity']['journal_boot_ids'] == [record['identity']['boot_id'].replace('-', '')],
         'fresh_vm_single_boot_required')
    need(not os.path.lexists(step.host(MARKER)), 'marker_already_present')
    record['profile'], units = profile_layout(step, policy)
    states = unit_states(step, units)
    need(all(state.get('DropInPaths') == '' and state.get('LoadState') == 'loaded'
             for state in states.values()), 'cloud_init_unit_override_present')
    record['unit_states_before'] = states
    status = step.guide(USER_GUIDE_BEFORE[0], timeout=960)
    wait_exit = step.commands[-1]['exit']
    statuses = [line.strip() for line in status.decode().splitlines()
                if line.strip().startswith('status:')]
    need(statuses == ['status: done'], 'cloud_init_status_not_done')
    detail = step.guide(USER_GUIDE_STATUS_DETAIL[0], timeout=60)
    record['cloud_init_completion'] = completed_cloud_init(
        wait_exit, step.commands[-1]['exit'], detail)
    if (record['profile'] == 'ubuntu-24.04-cloud-init-26.x' and
            os.uname().machine in NOBLE_PACKAGE_ARCHITECTURES):
        record['noble_apt_origin'] = noble_apt_origin(step, policy)
        for argv, bound in zip(USER_GUIDE_NOBLE_PACKAGES, (60, 150, 210, 330, 30), strict=True):
            packages = step.guide(argv, timeout=bound)
        arch = NOBLE_PACKAGE_ARCHITECTURES[os.uname().machine]
        expected = {'coreutils:' + arch + '=9.4-3ubuntu6.3',
                    'libssl3t64:' + arch + '=3.0.13-0ubuntu3.16',
                    'openssl:' + arch + '=3.0.13-0ubuntu3.16'}
        lines = packages.decode('ascii').splitlines()
        need(len(lines) == 3 and set(lines) == expected, 'noble_package_prerequisites_not_installed')
        record['noble_package_prerequisites'] = sorted(expected)
    step.guide(USER_GUIDE_BEFORE[1])
    step.guide(USER_GUIDE_BEFORE[2])
    step.guide(USER_GUIDE_BEFORE[3])
    record['marker'] = marker_identity(step)
    need(marker_ok(record['marker']), 'marker_not_the_documented_regular_file')
    record['status'] = 'marker_created_reboot_pending'
    return record


def phase_b(step, args):
    record = {}
    boot_id = step.read('/proc/sys/kernel/random/boot_id').decode().strip()
    need(boot_id == args['before_boot_id'], 'boot_changed_before_reboot')
    marker = marker_identity(step)
    need(marker_ok(marker) and marker['ino'] == args['marker_ino'] and
         marker['ctime_ns'] == args['marker_ctime_ns'], 'marker_changed_before_reboot')
    record.update(boot_id=boot_id, marker=marker, status='reboot_requested')
    # The receipt reaches the host before the documented reboot runs.
    emit(step, record, final=False)
    step.guide(USER_GUIDE_REBOOT[0], timeout=30)
    record['status'] = 'reboot_command_returned'
    return record


def phase_attest(step, args):
    record = {}
    policy, record['checkout_files'] = load_policy(step, args['expected_files'])
    record['identity'] = identity(step)
    before = args['before_boot_id']
    after = record['identity']['boot_id']
    need(after != before, 'no_reboot_observed')
    need(record['identity']['journal_boot_ids'] == [before.replace('-', ''), after.replace('-', '')],
         'boot_chain_not_exactly_before_and_after')
    long_status = step.guide(USER_GUIDE_AFTER[0]).decode()
    lines = {line.split(':', 1)[0].strip(): line.split(':', 1)[1].strip()
             for line in long_status.splitlines() if ':' in line}
    need(lines.get('status') == 'disabled' and
         lines.get('boot_status_code') == 'disabled-by-marker-file', 'cloud_init_not_disabled_by_marker')
    data = json.loads(step.probe(READ_ONLY_PROBES[2]))
    need(data.get('status') == 'disabled' and data.get('boot_status_code') == 'disabled-by-marker-file',
         'cloud_init_json_status_not_disabled_by_marker')
    record['marker'] = marker_identity(step)
    btime = re.search(rb'^btime ([0-9]{1,12})$', step.read('/proc/stat', 1 << 20), re.M)
    need(marker_ok(record['marker']) and record['marker']['ino'] == args['marker_ino'] and
         btime is not None and record['marker']['ctime_ns'] < int(btime.group(1)) * 10**9,
         'marker_not_the_pre_reboot_documented_file')
    record['profile'], units = profile_layout(step, policy)
    states = unit_states(step, units)
    for unit, state in states.items():
        expected = {'DropInPaths': '', 'NeedDaemonReload': 'no', 'ActiveState': 'inactive',
                    'LoadState': 'loaded', 'InactiveExitTimestampMonotonic': '0',
                    'FragmentPath': '/usr/lib/systemd/system/' + unit}
        if unit.endswith('.service'):
            expected['ExecMainStartTimestampMonotonic'] = '0'
        need(all(state.get(k) == v for k, v in expected.items()) and
             state.get('UnitFileState') in ('enabled', 'static', 'disabled', 'indirect'),
             'cloud_init_unit_ran_or_overridden:' + unit)
    record['unit_states_after'] = states
    for name in ('/run/cloud-init/status.json', '/run/cloud-init/instance-data.json'):
        need(not os.path.lexists(step.host(name)), 'cloud_init_ran_this_boot')
    need(os.path.lexists(step.host('/run/cloud-init/disabled')), 'generator_disabled_state_missing')
    need(GENERATOR_DISABLED in step.read('/run/cloud-init/cloud-init-generator.log').decode('utf-8', 'replace'),
         'generator_not_disabled_by_marker')
    need('cloud-init=' not in step.read('/proc/cmdline').decode(), 'kernel_cloud_init_option_present')
    preparation = json.loads(step.guide(USER_GUIDE_AFTER[1], timeout=120))
    need(type(preparation) is dict and set(preparation) == {'phase', 'changed'} and
         preparation['phase'] in ('prepared', 'not_needed') and type(preparation['changed']) is bool,
         'cloud_dependency_preparation_refused')
    record['cloud_preparation'] = preparation
    detect = json.loads(step.guide(USER_GUIDE_AFTER[2], timeout=120))
    need(detect.get('class') == 'local_provable', 'detector_not_local_provable')
    record['detector'] = detect
    record['verify_cloud_init_boot'] = policy.verify_cloud_init_boot({})
    need(record['verify_cloud_init_boot'] == 'disabled_proved', 'cloud_init_not_disabled_proved')
    # Owner item 7 / review A1: recorded only, never a gate or a bound.
    apt = step.probe(['systemctl', 'is-active', *APT_UNITS], ok_codes=(0, 3)).decode().split()
    record['apt_activity'] = dict(zip(APT_UNITS, apt))
    record['dpkg_lock_held'] = dpkg_lock_held(step)
    record['status'] = 'attested_disabled_by_marker'
    return record


def dpkg_lock_held(step):
    held = {}
    locks = step.read('/proc/locks', 1 << 20).decode()
    for name in ('/var/lib/dpkg/lock-frontend', '/var/lib/dpkg/lock'):
        try:
            info = os.stat(step.host(name))
        except FileNotFoundError:
            held[name] = False
            continue
        key = '%02x:%02x:%d' % (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        held[name] = any(key in line.split() for line in locks.splitlines())
    return held


def emit(step, record, final=True):
    receipt = {'schema': SCHEMA, 'phase': step.phase, 'step_sha256': STEP_SHA256,
               'final': final, 'epoch': int(time.time()), 'commands': step.commands,
               'release_acceptance': False, **record}
    sys.stdout.write(json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n')
    sys.stdout.flush()


PHASES = {'phase-a': phase_a, 'phase-b': phase_b, 'attest': phase_attest}


def main(argv):
    need(len(argv) == 2 and argv[0] in PHASES, 'phase_and_arguments_required')
    args = json.loads(argv[1])
    need(type(args) is dict, 'arguments_object_required')
    step = Step(argv[0], checkout=args.get('checkout'))
    try:
        record = PHASES[argv[0]](step, args)
    except (Refused, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        emit(step, {'status': 'refused', 'reason': str(error)[:300],
                    'error_class': type(error).__name__})
        raise SystemExit(1)
    emit(step, record)


if __name__ == '__main__':
    main(sys.argv[1:])
