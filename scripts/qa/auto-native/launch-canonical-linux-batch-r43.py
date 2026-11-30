
# Standalone laboratory payloads deliberately do not import a repository helper.
def _aegis_fleet(template):
    """Resolve local configuration before any operation; no fleet defaults."""
    import os
    import re
    def required(match):
        name = match.group(1)
        value = (os.environ.get(name) or os.path.expanduser('~') if name == 'AEGIS_OWNER_HOME'
                 else os.environ.get(name, ''))
        # Values can enter quoted Python/shell payloads: forbid metacharacters.
        pattern = r'[A-Za-z0-9_./@:+-]+'
        if not value or not re.fullmatch(pattern, value):
            raise ValueError('fleet configuration required or unsafe: ' + name)
        if name.endswith(('_HOME', '_IDENTITY', '_CONFIG', '_KNOWN_HOSTS')) and not value.startswith('/'):
            raise ValueError('fleet configuration must be absolute: ' + name)
        if name.endswith('_SHA256') and not re.fullmatch(r'[0-9a-f]{64}', value):
            raise ValueError('fleet configuration requires SHA-256: ' + name)
        return value
    binary = isinstance(template, bytes)
    if binary:
        template = template.decode('utf-8')
    value = re.sub(r'\$\{(AEGIS_[A-Z0-9_]+)\}', required, template)
    return value.encode('utf-8') if binary else value


from pathlib import Path, PurePosixPath
import argparse, ast, hashlib, io, json, os, re, shutil, stat, subprocess, sys, tarfile, time

if sys.flags.optimize != 0:
    raise SystemExit('optimized_python_forbidden_before_any_action')
PARSER = argparse.ArgumentParser(description='Source-bound final Linux canonical batch')
PARSER.add_argument('--source-commit', required=True)
PARSER.add_argument('--review-manifest', required=True, type=Path)
PARSER.add_argument('--review-manifest-sha256', required=True)
PARSER.add_argument('--attempt', required=True)
PARSER.add_argument('--debian-revision', required=True, type=int)
ARGS = PARSER.parse_args()
if not re.fullmatch(r'[0-9a-f]{40}', ARGS.source_commit) or not re.fullmatch(r'r[1-9][0-9]{0,2}', ARGS.attempt):
    raise SystemExit('typed_commit_attempt_required')
if not 1 <= ARGS.debian_revision <= 999999:
    raise SystemExit('canonical_debian_revision_required')
if not re.fullmatch(r'[0-9a-f]{64}', ARGS.review_manifest_sha256):
    raise SystemExit('review_manifest_sha_required')
os.umask(0o077)
REPO = Path('/private/tmp/aegis-reviewer_a-guard-20261029')
SHA = ARGS.source_commit
REV = ARGS.debian_revision
NEXT_REV = REV + 1
UPSTREAM = '0.3.50'
PLATFORM = 'ubuntu-noble-arm64-glibc2.39'
CLIENT_FEATURES = ['chrome-like-quic', 'chrome-like-tls', 'raw-socket']
IMAGE = 'sha256:dad47ecf3724325ca3b28bf7acdf8b47e5dd59d54c32c45168251863c6dcc0c5'
D = '/opt/homebrew/bin/docker'
TAG = SHA[:8] + '-' + ARGS.attempt
NAME = 'reviewer_a-linux-release-' + TAG
B = Path('/private/tmp/aegis-linux-delivery-build-' + TAG)
X = Path('/private/tmp/aegis-linux-delivery-input-execution-' + TAG)
OUT = Path('/private/tmp/aegis-linux-delivery-execution-' + TAG)
META = Path('/private/tmp/aegis-linux-lifecycle-metadata-execution-' + TAG)
REPACKER = Path(__file__).with_name('repack-deb-revision-r43.py')
REPACKER_SHA = '9f200c443058431d36edbc5a00faa0f6ea0d86b8bc4570fe179f2fa6039e6df1'
TEMPLATE = Path(__file__).with_name('metadata-worker-template-r11.py')
TEMPLATE_SHA = '10544b0f5d3cb5a67ce7f0dbdd4813e775165cb6d5f15925eff064f7e9927848'
OVERLAY = Path(__file__).with_name('overlay-template-r11.py')
OVERLAY_SHA = '07bd28fceebdb20a187cdcdd3b4cd008b6f96533065b60ab61f481981082745a'

def committed_source_leaf(path, relative):
    expected = REPO / relative
    if path.absolute() != expected:
        raise RuntimeError('producer_source_path_changed')
    for parent in expected.parents:
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise RuntimeError('producer_source_parent_symlink')
    info = expected.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
            info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644):
        raise RuntimeError('producer_source_leaf_untrusted')
    return expected.read_bytes()

PRODUCER_RAW = committed_source_leaf(Path(__file__),
    'scripts/qa/auto-native/launch-canonical-linux-batch-r43.py')
REPACKER_RAW = committed_source_leaf(REPACKER,
    'scripts/qa/auto-native/repack-deb-revision-r43.py')
TEMPLATE_RAW = committed_source_leaf(TEMPLATE,
    'scripts/qa/auto-native/metadata-worker-template-r11.py')
OVERLAY_RAW = committed_source_leaf(OVERLAY,
    'scripts/qa/auto-native/overlay-template-r11.py')

def fixed_private_file(path, limit):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1 or st.st_mode & 0o077 or not 0 < st.st_size <= limit:
        raise RuntimeError('private_review_file_required')
    return path.read_bytes()

review_raw = fixed_private_file(ARGS.review_manifest, 1 << 20)
if hashlib.sha256(review_raw).hexdigest() != ARGS.review_manifest_sha256:
    raise RuntimeError('review_manifest_sha_changed')
review = json.loads(review_raw)
if (set(review) != {'schema','source_commit','source_tree_oid','filtered_git_roster_sha256',
                    'filtered_member_count','package_assets_reviewed','migration_source_reviewed',
                    'rust_source_reviewed','producer_sha256','repacker_sha256','review_status',
                    'terminal_assets_sha256','package_root_assets','platform','client_features',
                    'debian_revision','metadata_template_sha256','overlay_sha256'} or
        review['schema'] != 'aegis_final_linux_source_review_v1' or review['source_commit'] != SHA or
        review['review_status'] != 'source_only_go' or
        review['platform'] != PLATFORM or review['client_features'] != CLIENT_FEATURES or
        review['debian_revision'] != REV or
        review['metadata_template_sha256'] != TEMPLATE_SHA or
        review['overlay_sha256'] != OVERLAY_SHA or
        not re.fullmatch(r'[0-9a-f]{40}', review['source_tree_oid']) or
        not re.fullmatch(r'[0-9a-f]{64}', review['filtered_git_roster_sha256']) or
        type(review['filtered_member_count']) is not int or
        not 2500 <= review['filtered_member_count'] <= 4000 or
        not all(review[k] is True for k in ('package_assets_reviewed','migration_source_reviewed','rust_source_reviewed')) or
        review['repacker_sha256'] != REPACKER_SHA):
    raise RuntimeError('review_manifest_scope_refused')
TERMINAL_ASSETS = {
    'scripts/lib/aegis_auto_boot_transition.py',
    'scripts/lib/aegis_auto_terminal_boot_store.py',
    'scripts/lib/aegis_auto_terminal_register.py',
    'scripts/lib/aegis_auto_terminal_witness.py',
    'packaging/systemd/aegis-auto-terminal-a@.service',
    'packaging/systemd/aegis-auto-terminal-b@.service',
    'packaging/systemd/aegis-auto-terminal-observer.service',
    'packaging/systemd/aegis-auto-terminal-transition.service',
    'packaging/systemd/system-shutdown/aegis-auto-terminal-hook',
}
PACKAGE_DESTINATIONS = {
    **{name: ('usr/local/lib/aegis/helpers/lib/' + Path(name).name, 0o500)
       for name in TERMINAL_ASSETS if name.startswith('scripts/lib/')},
    **{name: ('etc/systemd/system/' + Path(name).name, 0o644)
       for name in TERMINAL_ASSETS if name.startswith('packaging/systemd/') and
       not name.startswith('packaging/systemd/system-shutdown/')},
    'packaging/systemd/system-shutdown/aegis-auto-terminal-hook':
        ('usr/local/lib/aegis/helpers/lib/aegis-auto-terminal-hook', 0o500),
}
if set(PACKAGE_DESTINATIONS) != TERMINAL_ASSETS:
    raise RuntimeError('literal_terminal_package_roster_changed')
if (set(review['terminal_assets_sha256']) != TERMINAL_ASSETS or
        not all(re.fullmatch(r'[0-9a-f]{64}', value)
                for value in review['terminal_assets_sha256'].values())):
    raise RuntimeError('reviewed_terminal_assets_refused')
if set(review['package_root_assets']) != TERMINAL_ASSETS:
    raise RuntimeError('reviewed_package_assets_refused')
for source_name,row in review['package_root_assets'].items():
    if (set(row) != {'path', 'sha256', 'mode'} or
            not re.fullmatch(r'(?:usr|etc)/[A-Za-z0-9_./@-]+', row['path']) or
            '..' in PurePosixPath(row['path']).parts or
            not re.fullmatch(r'[0-9a-f]{64}', row['sha256']) or
            (row['path'],row['mode']) != PACKAGE_DESTINATIONS[source_name] or
            row['sha256'] != review['terminal_assets_sha256'][source_name]):
        raise RuntimeError('reviewed_package_asset_shape')
producer_raw = PRODUCER_RAW
if hashlib.sha256(producer_raw).hexdigest() != review['producer_sha256']:
    raise RuntimeError('producer_not_reviewed')
if hashlib.sha256(REPACKER_RAW).hexdigest() != REPACKER_SHA:
    raise RuntimeError('repacker_not_reviewed')
assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=REPO,timeout=20).decode().strip() == SHA
assert not subprocess.check_output(['git','status','--porcelain'],cwd=REPO,timeout=30)
assert subprocess.check_output(['git','rev-parse',SHA+'^{tree}'],cwd=REPO,timeout=20).decode().strip() == review['source_tree_oid']
for relative, raw in (('scripts/qa/auto-native/launch-canonical-linux-batch-r43.py', producer_raw),
                      ('scripts/qa/auto-native/repack-deb-revision-r43.py', REPACKER_RAW),
                      ('scripts/qa/auto-native/metadata-worker-template-r11.py', TEMPLATE_RAW),
                      ('scripts/qa/auto-native/overlay-template-r11.py', OVERLAY_RAW)):
    entry = subprocess.check_output(
        ['git','ls-tree','-z',SHA,'--',relative],cwd=REPO,timeout=20)
    assert re.fullmatch(
        rb'100644 blob [0-9a-f]{40}\t' + re.escape(relative.encode()) + rb'\x00',
        entry), 'producer_git_mode_changed'
    assert subprocess.check_output(['git','show',SHA+':'+relative],cwd=REPO,timeout=20) == raw
assert not list(Path(_aegis_fleet('${AEGIS_OWNER_HOME}/.aegis-lab/locks')).glob('timing-*'))
assert shutil.disk_usage('/System/Volumes/Data').free >= 35 << 30
assert not any(p.exists() or p.is_symlink() for p in (B,X,OUT,META))
B.mkdir(mode=0o700); X.mkdir(mode=0o700)
steps=[]; created=False; create_attempted=False; error=None; proc=None
previous_hook=sys.excepthook
def durable_json(path,value):
    with path.open('x') as stream:
        json.dump(value,stream,sort_keys=True,indent=2)
        stream.write('\n');stream.flush();os.fsync(stream.fileno())
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try: os.fsync(directory)
    finally: os.close(directory)
def preparation_failure(kind,value,traceback):
    if not (B/'summary.json').exists():
        failure=dict(source_commit=SHA,phase='preparation',error_class=kind.__name__,container_created=created,steps=steps,release_acceptance=False)
        durable_json(B/'preparation-failure.json',failure)
    previous_hook(kind,value,traceback)
sys.excepthook=preparation_failure

def sha(path):
    h=hashlib.sha256(); until=time.monotonic()+240
    with path.open('rb') as f:
        while raw:=f.read(1<<20):
            if time.monotonic()>=until: raise TimeoutError('file_hash_bound')
            if shutil.disk_usage('/System/Volumes/Data').free<30<<30: raise RuntimeError('data_floor')
            h.update(raw)
    return h.hexdigest()

def call(label,args,timeout=30,required=True,monitor_floor=True):
    def terminate_and_reap(child):
        child.terminate()
        try: child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill();child.wait(timeout=5)
    with (B/(label+'.stdout')).open('xb') as o,(B/(label+'.stderr')).open('xb') as e:
        child=subprocess.Popen([D,*args],stdin=subprocess.DEVNULL,stdout=o,stderr=e)
        started=time.monotonic()
        while child.poll() is None:
            if monitor_floor and shutil.disk_usage('/System/Volumes/Data').free<30<<30:
                terminate_and_reap(child)
                raise RuntimeError('data_floor_during_'+label)
            if time.monotonic()-started>timeout:
                terminate_and_reap(child)
                raise TimeoutError(label+'_bound')
            time.sleep(1)
    steps.append(dict(label=label,returncode=child.returncode)); print(label,child.returncode,flush=True)
    if required and child.returncode: raise RuntimeError(label)
    return child

listing=subprocess.check_output(['git','ls-tree','-rlz',SHA],cwd=REPO,timeout=30)
assert len(listing)<=4<<20
filtered=[]
for row in listing.split(b'\0'):
    if not row: continue
    meta, name = row.split(b'\t',1)
    parts=PurePosixPath(name.decode()).parts
    assert parts and not name.startswith(b'/') and '..' not in parts
    if any(part in ('artifacts','target') or part.startswith('.scratch-') for part in parts): continue
    mode,kind,oid,size=meta.split()
    assert kind==b'blob' and mode in (b'100644',b'100755')
    filtered.append(row)
roster_sha=hashlib.sha256(b'\n'.join(filtered)+b'\n').hexdigest()
assert len(filtered)==review['filtered_member_count'] and roster_sha==review['filtered_git_roster_sha256'], 'reviewed_filtered_roster_changed'
tree_bytes=sum(int(row.split(b'\t',1)[0].split()[-1]) for row in filtered)
assert tree_bytes<=128<<20, 'source_tree_size_bound'
source_modes={}
for row in filtered:
    meta,name=row.split(b'\t',1);mode,kind,oid,size=meta.split()
    assert kind==b'blob' and mode in (b'100644',b'100755')
    source_modes[name.decode()]=int(mode,8)&0o777

raw=subprocess.check_output(['git','archive','--format=tar',SHA,'--',
                             *(row.split(b'\t',1)[1].decode() for row in filtered)],
                            cwd=REPO,timeout=120)
assert len(raw)<=192<<20, 'source_archive_size_bound'
files=[]
with tarfile.open(fileobj=io.BytesIO(raw)) as source,tarfile.open(X/'source.tar','w') as target:
    for member in source:
        parts=PurePosixPath(member.name).parts
        assert parts and not member.name.startswith('/') and '..' not in parts
        if any(p in ('artifacts','target') or p.startswith('.scratch-') for p in parts): continue
        assert member.isfile() or member.isdir()
        # Git tar export grants group write by default; source execution
        # uses canonical Git modes, not the archive exporter umask.
        if member.isfile(): member.mode=source_modes[member.name]
        else: member.mode &= ~0o022
        data=source.extractfile(member).read() if member.isfile() else None
        target.addfile(member,io.BytesIO(data) if data is not None else None)
        if data is not None: files.append(dict(path=member.name,bytes=len(data),mode=member.mode&0o777,sha256=hashlib.sha256(data).hexdigest()))
with tarfile.open(X/'source.tar') as check:
    assert all(not any(p in ('artifacts','target') or p.startswith('.scratch-') for p in PurePosixPath(m.name).parts) for m in check)
assert len(files)==len(filtered) and {row['path'] for row in files}==set(source_modes), 'filtered_archive_member_mismatch'
file_hashes={row['path']:row['sha256'] for row in files}
assert all(file_hashes.get(name)==digest for name,digest in review['terminal_assets_sha256'].items()), 'reviewed_terminal_asset_changed'
manifest=dict(schema='aegis_filtered_git_source_manifest_v1',source_commit=SHA,source_tree_oid=review['source_tree_oid'],review_manifest_sha256=ARGS.review_manifest_sha256,filtered_git_roster_sha256=roster_sha,files=files,archive_sha256=sha(X/'source.tar'))
durable_json(B/'source-file-manifest.json',manifest)
# Git object pack is disposable execution metadata, not retained QA evidence.
ids=[SHA,*subprocess.check_output(['git','rev-list','--objects','--no-object-names',SHA+'^{tree}'],cwd=REPO,timeout=60).decode().splitlines()]
with (X/'source.pack').open('xb') as pack:
    subprocess.run(['git','pack-objects','--stdout'],cwd=REPO,input=('\n'.join(ids)+'\n').encode(),stdout=pack,check=True,timeout=120)
assert (X/'source.pack').stat().st_size<=192<<20, 'source_pack_size_bound'
known={r['path'] for r in files}; entries=[]
for entry in subprocess.check_output(['git','ls-tree','-rz',SHA],cwd=REPO,timeout=30).split(b'\0'):
    if not entry: continue
    meta,path=entry.split(b'\t',1); mode,kind,digest=meta.split()
    if path.decode() in known: entries.append(mode+b' '+digest+b'\t'+path+b'\0')
(X/'index-info').write_bytes(b''.join(entries))
# Exact audited no-symlink overlay source is part of this final source commit.
assert sha(OVERLAY)==OVERLAY_SHA
(X/'overlay.py').write_bytes(OVERLAY.read_bytes())
timestamp=subprocess.check_output(['git','show','-s','--format=%cI',SHA],cwd=REPO,timeout=20).decode().strip()
script='''#!/bin/bash
set -euo pipefail
python3 -I -B - <<'FIXED_SOURCE'
from pathlib import Path
import hashlib,json
def sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  while raw:=f.read(1<<20):h.update(raw)
 return h.hexdigest()
p=Path('/source-manifest.json');assert p.stat().st_size<=4<<20
raw=p.read_bytes();assert hashlib.sha256(raw).hexdigest()=='SOURCE_MANIFEST_SHA'
m=json.loads(raw);assert m['source_commit']=='SOURCE_SHA' and m['archive_sha256']=='SOURCE_ARCHIVE_SHA'
p=Path('/source.tar');assert p.stat().st_size<=192<<20 and sha(p)=='SOURCE_ARCHIVE_SHA'
FIXED_SOURCE
python3 -I -B /overlay.py
cd /execution/source
git -c init.templateDir=/dev/null init -q
printf '%s  /source.pack\\n' SOURCE_PACK_SHA | sha256sum -c -
git index-pack --stdin < /source.pack
printf '%s\\n' SOURCE_SHA > .git/shallow
git update-ref HEAD SOURCE_SHA
git update-index -z --index-info < /index-info
test "$(git rev-parse HEAD)" = SOURCE_SHA
python3 -I -B - <<'COMMITTED_SOURCE'
from pathlib import Path,PurePosixPath
import hashlib,json,stat,subprocess
m=json.loads(Path('/source-manifest.json').read_text());rows={r['path']:r for r in m['files']}
raw=subprocess.check_output(['git','ls-tree','-rz','SOURCE_SHA'],timeout=30);expected={}
for entry in raw.split(b'\\0'):
 if not entry:continue
 meta,name=entry.split(b'\\t',1);mode,kind,digest=meta.split();name=name.decode()
 if any(p in ('artifacts','target') or p.startswith('.scratch-') for p in PurePosixPath(name).parts):continue
 assert kind==b'blob' and mode in (b'100644',b'100755')
 expected[name]=(int(mode,8)&0o777,digest.decode())
assert rows.keys()==expected.keys()
for name,(mode,digest) in expected.items():
 p=Path('/execution/source')/name;assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode)==mode
 value=p.read_bytes();assert len(value)==rows[name]['bytes']
 assert hashlib.sha256(value).hexdigest()==rows[name]['sha256']
 assert hashlib.sha1(b'blob '+str(len(value)).encode()+b'\\0'+value).hexdigest()==digest
print('source files match fixed committed tree',len(expected),flush=True)
COMMITTED_SOURCE
timeout -k30s 240s python3 -I -B - <<'EXISTING_HELPER_CONTRACTS'
from pathlib import Path
import importlib,json,os,sys,time,unittest
root=Path('/execution/source')
runtime={'euid':os.geteuid(),'sys_platform':sys.platform,
         'machine':os.uname().machine,
         'libc':os.confstr('CS_GNU_LIBC_VERSION'),
         'run_distinct_from_varlib':os.stat('/run').st_dev!=os.stat('/var/lib').st_dev}
assert runtime=={'euid':0,'sys_platform':'linux','machine':'aarch64',
                 'libc':'glibc 2.39','run_distinct_from_varlib':True}
sys.path[:0]=[str(root),str(root/'scripts'),str(root/'scripts/tests'),
              str(root/'scripts/lib')]
names=(
 'test_installer_auto_v2',
 'test_installer_auto_v2_boot',
 'test_installer_guardian_loader',
 'test_installer_prepare_handoff',
 'test_installer_fresh_prebind_recovery',
 'test_installer_fresh_passive_abort',
 'test_auto_guardian_live_inspection',
 'test_auto_guardian_stop_inverse_fd',
 'test_auto_guardian_launch_identity',
 'test_auto_uninstall_orchestration',
 'test_auto_uninstall_journal',
 'test_auto_passive_package_uninstall',
 'test_auto_guard_policy',
 'test_auto_guard_upgrade',
 'test_terminal_pre_a_custody',
 'test_split_deb_upgrade_hooks',
 'test_admin_research_helper_inventory',
)
path=Path('/helper-contracts.json')
rows=[]
def persist(complete):
 value={'schema':'aegis_linux_existing_helper_contracts_v1',
        'runtime':runtime,
        'source_commit':'SOURCE_SHA','suite_names':names,'suites':rows,
        'suite_count':len(rows),'tests_run':sum(r['tests_run'] for r in rows),
        'skipped':sum(r['skipped'] for r in rows),
        'errors':sum(r['errors'] for r in rows),
        'failures':sum(r['failures'] for r in rows),
        'complete':complete,
        'installed_acceptance':False,'native39_acceptance':False}
 raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\\n').encode()
 tmp=path.with_name('helper-contracts.pending')
 fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_CLOEXEC,0o600)
 with os.fdopen(fd,'wb') as out:
  out.write(raw);out.flush();os.fsync(out.fileno())
 os.replace(tmp,path)
 directory=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(directory)
 finally:os.close(directory)
persist(False)
for name in names:
 started=time.monotonic()
 try:
  module=importlib.import_module(name)
  suite=unittest.defaultTestLoader.loadTestsFromModule(module)
  count=suite.countTestCases()
  if count<=0:raise RuntimeError('empty_existing_helper_suite')
  result=unittest.TextTestRunner(stream=sys.stderr,verbosity=2).run(suite)
  row={'name':name,'tests_run':result.testsRun,
       'skipped':len(result.skipped),'errors':len(result.errors),
       'failures':len(result.failures),'load_error':None,
       'elapsed_seconds':round(time.monotonic()-started,3)}
 except BaseException as exc:
  row={'name':name,'tests_run':0,'skipped':0,'errors':1,'failures':0,
       'load_error':type(exc).__name__,
       'elapsed_seconds':round(time.monotonic()-started,3)}
  print('helper contract load error',name,type(exc).__name__,file=sys.stderr)
 rows.append(row)
 persist(False)
complete=(len(rows)==len(names) and all(r['tests_run']>0 and
          r['skipped']==0 and r['errors']==0 and
          r['failures']==0 and r['load_error'] is None
          for r in rows))
persist(complete)
if not complete:raise SystemExit(1)
print('existing Linux helper contracts passed',len(rows),
      sum(r['tests_run'] for r in rows),'skipped',
      sum(r['skipped'] for r in rows),flush=True)
EXISTING_HELPER_CONTRACTS
export AEGIS_BUILD_GIT_SHA=SOURCE_SHA
export AEGIS_BUILD_TIMESTAMP=SOURCE_TIMESTAMP
export AEGIS_RELEASE_MAX_GLIBC=2.39
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_NET_OFFLINE=true
rustc --version
cargo --version
timeout -k30s 1200s nice -n10 cargo clippy --offline --locked -j2 -p aegis-client --bin aegis-client --all-targets -- -D warnings
export AEGIS_SUCCESSOR_ARCHIVE_TEST_DISPOSABLE=1
timeout -k30s 900s nice -n10 cargo test --offline --locked -j2 -p aegis-client --bin aegis-client profile_auto_transaction::installer_v2_generation::tests::later_successor_does_not_select_archived_boot_ancestry -- --ignored --exact 2>&1 | tee /execution/source-a-ancestry-regression.txt
unset AEGIS_SUCCESSOR_ARCHIVE_TEST_DISPOSABLE
python3 -I -B - <<'ANCESTRY_REGRESSION'
from pathlib import Path
import re
raw=Path('/execution/source-a-ancestry-regression.txt').read_bytes()
assert 0<len(raw)<=1<<20
assert len(re.findall(rb'^test result: ',raw,re.M))==1
assert re.search(rb'test result: ok\\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;',raw)
assert b'test profile_auto_transaction::installer_v2_generation::tests::later_successor_does_not_select_archived_boot_ancestry ... ok' in raw
print('selected boot ancestry regression 1 passed 0 ignored',flush=True)
ANCESTRY_REGRESSION
timeout -k30s 3600s nice -n10 bash scripts/build-release-delivery.sh /execution/delivery-final --debian-revision REVISION
python3 -I -B /metadata-worker.py
'''.replace('REVISION',str(REV)).replace('SOURCE_PACK_SHA',sha(X/'source.pack')).replace('SOURCE_MANIFEST_SHA',sha(B/'source-file-manifest.json')).replace('SOURCE_ARCHIVE_SHA',sha(X/'source.tar')).replace('SOURCE_SHA',SHA).replace('SOURCE_TIMESTAMP',timestamp)
assert sha(TEMPLATE)==TEMPLATE_SHA
worker=TEMPLATE.read_text()
replacements=[
    ('06f752157c2055459556b8bf7245006b243ee758',SHA,1),
    ('/execution/delivery-r11','/execution/delivery-final',1),
    ('/execution/lifecycle-metadata-r8','/execution/lifecycle-metadata-final',1),
    ('revision-101',f'revision-{NEXT_REV}',1),
    ('0.3.50-100',f'{UPSTREAM}-{REV}',5),
    ('0.3.50-101',f'{UPSTREAM}-{NEXT_REV}',7),
    ("'100'",repr(str(REV)),1),
    ("'101'",repr(str(NEXT_REV)),1),
    ('b408a4bf71f677be17c9314a88d68d32319e76b027f0e986f5d22868581268df',REPACKER_SHA,1),
]
verifier_sha=next(row['sha256'] for row in files if row['path']=='scripts/verify-deb-archive-ownership.py')
replacements.append(('eeefd23fe5e67816c02a9bd3564e27caa83962feda4e99d484549cc76194d9f9',verifier_sha,1))
for old,new,count in replacements:
    assert worker.count(old)==count,(old,worker.count(old),count)
    worker=worker.replace(old,new)
assert all(old not in worker for old,new,count in replacements if old!=new)
assert worker.count("'pair43release'+revision+'06f75215'")==1
worker=worker.replace("'pair43release'+revision+'06f75215'", "'pair43release'+revision+'"+SHA[:8]+"'")
ast.parse(worker)
(X/'metadata-worker.py').write_text(worker)
worker_sha=sha(X/'metadata-worker.py')
script=script.replace('python3 -I -B /metadata-worker.py',"printf '%s  /metadata-worker.py\\n' "+worker_sha+" | sha256sum -c -\npython3 -I -B /metadata-worker.py")
(X/'build-final.sh').write_text(script)
assert hashlib.sha256((X/'metadata-worker.py').read_bytes()).hexdigest()==worker_sha
prepared=dict(source_commit=SHA,source_manifest_sha256=sha(B/'source-file-manifest.json'),source_archive_sha256=sha(X/'source.tar'),source_pack_sha256=sha(X/'source.pack'),metadata_template_sha256=TEMPLATE_SHA,metadata_worker_sha256=worker_sha,build_script_sha256=sha(X/'build-final.sh'),overlay_sha256=sha(X/'overlay.py'))
prepared.update(review_manifest_sha256=ARGS.review_manifest_sha256,filtered_git_roster_sha256=roster_sha,debian_revision=REV,metadata_successor_revision=NEXT_REV,metadata_successor_distinct_code=False)
durable_json(B/'prepared-inputs.json',prepared)
repacker=REPACKER
assert sha(repacker)==REPACKER_SHA
try:
    assert call('absent',['inspect',NAME],required=False).returncode!=0
    call('image',['image','inspect',IMAGE])
    image=json.loads((B/'image.stdout').read_text())[0]
    assert image['Id']==IMAGE and image['Os']=='linux' and image['Architecture']=='arm64'
    create_attempted=True
    call('create',['create','--name',NAME,'--label','aegis.source='+SHA,
                   '--label','aegis.attempt='+TAG,'--network','none','--cgroupns','private',
                   '--tmpfs','/run:rw,nosuid,nodev,mode=0755,size=64m',
                   '--tmpfs','/run/lock:rw,nosuid,nodev,mode=1777,size=8m','--cpus','2',
                   '--memory','6g',IMAGE,'timeout','-k','30','5100','bash','/build-final.sh'])
    call('created-object',['inspect',NAME])
    # Read the bounded retained CLI output; call() streams to private receipts.
    created_info=json.loads((B/'created-object.stdout').read_text())[0]
    assert (created_info['Name']=='/'+NAME and created_info['Image']==IMAGE and
            created_info['Config']['Labels']['aegis.source']==SHA and
            created_info['Config']['Labels']['aegis.attempt']==TAG and
            created_info['State']['Status']=='created' and
            created_info['State']['Pid']==0 and
            created_info['HostConfig']['NetworkMode']=='none' and
            created_info['HostConfig']['CgroupnsMode']=='private' and
            created_info['HostConfig'].get('Binds') in (None,[]) and
            not created_info['HostConfig']['Privileged'] and
            created_info['HostConfig']['Tmpfs']=={
                '/run':'rw,nosuid,nodev,mode=0755,size=64m',
                '/run/lock':'rw,nosuid,nodev,mode=1777,size=8m'} and
            all(mount['Type']=='tmpfs' and mount['Destination'] in ('/run','/run/lock')
                for mount in created_info['Mounts']))
    created=True
    for source,dest in [(X/'source.tar','source.tar'),(B/'source-file-manifest.json','source-manifest.json'),(X/'source.pack','source.pack'),(X/'index-info','index-info'),(X/'overlay.py','overlay.py'),(X/'build-final.sh','build-final.sh'),(X/'metadata-worker.py','metadata-worker.py'),(repacker,'repacker.py')]:
        call('copy-'+dest,['cp',str(source),NAME+':/'+dest],timeout=90)
    start=time.monotonic()
    with (B/'run.stdout').open('xb') as o,(B/'run.stderr').open('xb') as e:
        proc=subprocess.Popen([D,'start','-a',NAME],stdout=o,stderr=e)
        while proc.poll() is None:
            if shutil.disk_usage('/System/Volumes/Data').free<30<<30: raise RuntimeError('data_floor')
            if time.monotonic()-start>5140: raise TimeoutError('canonical_batch_bound')
            time.sleep(3)
    steps.append(dict(label='run',returncode=proc.returncode))
    copied=call('copy-helper-contracts',
                ['cp',NAME+':/helper-contracts.json',
                 str(B/'helper-contracts.json')],required=False,
                monitor_floor=False)
    regression_copy=call('copy-ancestry-regression',
                ['cp',NAME+':/execution/source-a-ancestry-regression.txt',
                 str(B/'source-a-ancestry-regression.txt')],required=False,
                monitor_floor=False)
    assert copied.returncode==0,'helper_contract_receipt_missing'
    helper=json.loads((B/'helper-contracts.json').read_bytes())
    helper_names=(
      'test_installer_auto_v2','test_installer_auto_v2_boot',
      'test_installer_guardian_loader','test_installer_prepare_handoff',
      'test_installer_fresh_prebind_recovery','test_installer_fresh_passive_abort',
      'test_auto_guardian_live_inspection','test_auto_guardian_stop_inverse_fd',
      'test_auto_guardian_launch_identity','test_auto_uninstall_orchestration',
      'test_auto_uninstall_journal','test_auto_passive_package_uninstall',
      'test_auto_guard_policy','test_auto_guard_upgrade','test_terminal_pre_a_custody',
      'test_split_deb_upgrade_hooks','test_admin_research_helper_inventory')
    assert (helper['schema']=='aegis_linux_existing_helper_contracts_v1' and
            helper['runtime']=={'euid':0,'sys_platform':'linux',
                                'machine':'aarch64','libc':'glibc 2.39',
                                'run_distinct_from_varlib':True} and
            helper['source_commit']==SHA and
            tuple(helper['suite_names'])==helper_names and
            helper['suite_count']==len(helper_names)==len(helper['suites']) and
            tuple(row['name'] for row in helper['suites'])==helper_names and
            helper['tests_run']==sum(row['tests_run'] for row in helper['suites']) and
            helper['skipped']==sum(row['skipped'] for row in helper['suites'])==0 and
            helper['errors']==sum(row['errors'] for row in helper['suites'])==0 and
            helper['failures']==sum(row['failures'] for row in helper['suites'])==0 and
            all(row['tests_run']>0 and row['errors']==row['failures']==0 and
                row['load_error'] is None for row in helper['suites']) and
            helper['complete'] is True and
            helper['installed_acceptance'] is False and
            helper['native39_acceptance'] is False), 'helper_contract_receipt_refused'
    assert proc.returncode==0,'canonical_batch_failed'
    assert regression_copy.returncode==0,'selected_ancestry_receipt_missing'
    regression=(B/'source-a-ancestry-regression.txt').read_bytes()
    assert (0<len(regression)<=1<<20 and
            len(re.findall(rb'^test result: ',regression,re.M))==1 and
            re.search(rb'test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;',regression) and
            b'test profile_auto_transaction::installer_v2_generation::tests::later_successor_does_not_select_archived_boot_ancestry ... ok' in regression), 'selected_ancestry_regression_refused'
    call('copy-delivery',['cp',NAME+':/execution/delivery-final',str(OUT)],timeout=120)
    call('copy-metadata',['cp',NAME+':/execution/lifecycle-metadata-final',str(META)],timeout=120)
    bundle=OUT/f'aegis-{UPSTREAM}-linux-aarch64'
    pkgroot=OUT/f'aegis-package-root-{UPSTREAM}-linux-aarch64'/'rootfs'
    bundle_meta=json.loads((bundle/'bundle.manifest.json').read_bytes())
    client_record=json.loads((bundle/'client-build-record.json').read_bytes())
    metadata_summary=json.loads((META/'summary.json').read_bytes())
    assert bundle_meta['git_sha']==SHA and bundle_meta['version']==UPSTREAM
    assert bundle_meta['target_triple']=='aarch64-unknown-linux-gnu'
    assert client_record['source_revision']==SHA and client_record['target_triple']=='aarch64-unknown-linux-gnu'
    assert client_record['default_features'] is True and client_record['requested_features']==CLIENT_FEATURES
    assert set(client_record['resolved_root_features'])==set(CLIENT_FEATURES)|{'default'}
    assert metadata_summary['source_sha']==SHA and metadata_summary['compiler_commands']==0
    assert metadata_summary['versions']==[f'{UPSTREAM}-{REV}',f'{UPSTREAM}-{NEXT_REV}']
    assert metadata_summary['roles']==['client','server']
    identities={'source_commit':SHA,'source_review_sha256':ARGS.review_manifest_sha256,
                'platform':PLATFORM,'client_features':CLIENT_FEATURES,
                'client_elf_sha256':sha(bundle/'bin/aegis-client'),
                'server_elf_sha256':sha(bundle/'bin/aegis-server'),
                'admin_elf_sha256':sha(bundle/'bin/aegis-measure'),
                'metadata_successor_distinct_code':False,
                'revisions':{}}
    assert client_record['binary_sha256']==identities['client_elf_sha256']
    assert sha(bundle/'bin/aegis-client')==sha(OUT/f'aegis-client-{UPSTREAM}-linux-aarch64/bin/aegis-client')
    for revision,root in ((REV,OUT),(NEXT_REV,META/f'revision-{NEXT_REV}')):
        hashes={}
        for role in ('client','server'):
            package=root/f'aegis-{role}_{UPSTREAM}-{revision}_arm64.deb'
            hashes[role]=sha(package)
        assert metadata_summary['admission'][str(revision)]['package_sha256']==hashes['client']
        assert metadata_summary['admission'][str(revision)]['production_signed_client_package'] is True
        identities['revisions'][str(revision)]=hashes
    repack_receipts=list((META/f'revision-{NEXT_REV}').glob('repack-*/receipt.json'))
    assert len(repack_receipts)==2
    seen_roles=set()
    for receipt_path in repack_receipts:
        row=json.loads(receipt_path.read_bytes())
        role=row['role']
        assert role in ('client','server') and role not in seen_roles
        assert row['old_version']==f'{UPSTREAM}-{REV}' and row['new_version']==f'{UPSTREAM}-{NEXT_REV}'
        assert row['source_sha256']==identities['revisions'][str(REV)][role]
        assert row['output_sha256']==identities['revisions'][str(NEXT_REV)][role]
        assert row['all_other_members_equal'] is True and row['member_count']>0
        assert row['changed_control_members']==(
            ['DEBIAN/control','DEBIAN/postrm','DEBIAN/prerm'] if role=='client'
            else ['DEBIAN/control'])
        assert row['scriptlet_mutation_scope']==(
            'package_version_literal_only' if role=='client' else 'none')
        seen_roles.add(role)
    assert seen_roles=={'client','server'}
    package_members={}
    for source_name,row in review['package_root_assets'].items():
        path=pkgroot/row['path']
        for parent in (pkgroot,*path.parents):
            if parent==pkgroot.parent: break
            parent_info=parent.lstat()
            assert stat.S_ISDIR(parent_info.st_mode) and not stat.S_ISLNK(parent_info.st_mode)
        info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==1
        assert stat.S_IMODE(info.st_mode)==row['mode'] and sha(path)==row['sha256']
        package_members[source_name]=dict(path=row['path'],sha256=row['sha256'],mode=row['mode'])
    identities['package_root_terminal_assets']=package_members
    durable_json(B/'artifact-identities.json',identities)
except Exception as exc:
    error=dict(kind=type(exc).__name__,reason=str(exc))
finally:
    closure_error=None
    if created and not (B/'helper-contracts.json').exists():
        try:
            call('copy-helper-contracts-partial',
                 ['cp',NAME+':/helper-contracts.json',
                  str(B/'helper-contracts.json')],required=False,
                 monitor_floor=False)
        except Exception as exc:
            steps.append(dict(label='copy-helper-contracts-partial-error',
                              kind=type(exc).__name__))
    if create_attempted:
        try:
            probe=call('closure-object',['inspect',NAME],required=False,monitor_floor=False)
            if probe.returncode:
                # A failed create can be absent; a daemon error is never absence proof.
                reason=(B/'closure-object.stderr').read_text().lower()
                if ('no such object' not in reason or NAME.lower() not in reason or
                        call('closure-daemon',['version','--format','{{.Server.Version}}'],required=False,monitor_floor=False).returncode):
                    raise RuntimeError('ambiguous_container_after_create')
            else:
                info=json.loads((B/'closure-object.stdout').read_text())[0]
                if (info['Name']!='/'+NAME or info['Image']!=IMAGE or
                        info['Config']['Labels'].get('aegis.source')!=SHA or
                        info['Config']['Labels'].get('aegis.attempt')!=TAG):
                    raise RuntimeError('foreign_named_container_refused')
                created=True
                call('stop',['stop','--time','5',NAME],required=False,monitor_floor=False)
                call('state',['inspect','--format','{{json .State}}',NAME],monitor_floor=False)
                state=json.loads((B/'state.stdout').read_text())
                if (state['Running'] or state['Pid'] != 0 or
                        state['Status'] not in ('created','exited','dead')):
                    raise RuntimeError('container_not_stopped_pid0')
        except Exception as exc:
            closure_error=dict(kind=type(exc).__name__,reason=str(exc))
    if proc is not None and proc.poll() is None:
        try: proc.terminate();proc.wait(timeout=20)
        except Exception as exc: closure_error=dict(kind=type(exc).__name__,reason='host_docker_client_not_reaped')
    if closure_error and error is None: error=dict(kind='ClosureError',reason='container_closure_refused')
    summary=dict(schema='aegis_canonical_linux_batch_v2',source_commit=SHA,review_manifest_sha256=ARGS.review_manifest_sha256,platform=PLATFORM,client_features=CLIENT_FEATURES,debian_revision=REV,metadata_successor_revision=NEXT_REV,metadata_successor_distinct_code=False,image=IMAGE,container=NAME,delivery=str(OUT),metadata_successor=str(META),metadata_compiler_commands=0,helper_contracts_sha256=sha(B/'helper-contracts.json') if (B/'helper-contracts.json').is_file() else None,source_manifest_sha256=sha(B/'source-file-manifest.json'),source_archive_sha256=sha(X/'source.tar'),source_pack_sha256=sha(X/'source.pack'),error=error,closure_error=closure_error,container_stopped_pid0=created and closure_error is None,steps=steps,generic_glibc234_acceptance=False,installed_auto_acceptance=False,native39_acceptance=False,release_acceptance=False)
    durable_json(B/'summary.json',summary)
    print(json.dumps(dict(error=error,summary=str(B/'summary.json'))),flush=True)
    if error: raise SystemExit(1)
