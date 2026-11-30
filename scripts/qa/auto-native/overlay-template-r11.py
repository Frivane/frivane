from pathlib import Path
import hashlib,json,os,shutil,tarfile
root=Path('/execution/source'); m=json.loads(Path('/source-manifest.json').read_text())
known={r['path']:r for r in m['files']}
assert root.is_dir() and not root.is_symlink()
for parent in root.parents: assert parent.is_dir() and not parent.is_symlink()
expected_dirs={'.'}
for name in known:
 for parent in Path(name).parents: expected_dirs.add(parent.as_posix())
# Only this new disposable container is mutated. Keep its debug cache, never
# retain cached source as evidence or silently compile untracked source files.
git=root/'.git'
if git.is_symlink() or git.is_file(): git.unlink()
elif git.exists(): shutil.rmtree(git)
for base,dirs,names in os.walk(root,topdown=True,followlinks=False):
 p=Path(base)
 for d in dirs: assert not (p/d).is_symlink(), str(p/d)
 dirs[:]=[d for d in dirs if not (p==root and d=='target')]
 for name in names:
  q=p/name; rel=q.relative_to(root).as_posix()
  assert not q.is_symlink(), rel
  if rel not in known: q.unlink()
for base,dirs,names in os.walk(root,topdown=False,followlinks=False):
 p=Path(base)
 if p==root or 'target'==p.relative_to(root).parts[0]: continue
 if p.relative_to(root).as_posix() not in expected_dirs: p.rmdir()
with tarfile.open('/source.tar') as t:
 for r in m['files']:
  q=root/r['path']; q.parent.mkdir(parents=True,exist_ok=True)
  for p in (q.parent,*q.parent.parents): assert p.is_dir() and not p.is_symlink()
  data=t.extractfile(r['path']).read()
  assert hashlib.sha256(data).hexdigest()==r['sha256']
  if not q.is_file() or q.is_symlink() or hashlib.sha256(q.read_bytes()).hexdigest()!=r['sha256']:
   if q.is_symlink(): q.unlink()
   q.write_bytes(data)
  q.chmod(r['mode'])
for r in m['files']:
 q=root/r['path']; assert q.is_file() and not q.is_symlink() and hashlib.sha256(q.read_bytes()).hexdigest()==r['sha256']
actual=set()
for base,dirs,names in os.walk(root,topdown=True,followlinks=False):
 p=Path(base); dirs[:]=[d for d in dirs if not (p==root and d=='target')]
 for d in dirs: assert not (p/d).is_symlink() and (p/d).relative_to(root).as_posix() in expected_dirs
 for name in names:
  q=p/name; assert q.is_file() and not q.is_symlink(); actual.add(q.relative_to(root).as_posix())
assert actual==set(known), 'source_roster_mismatch'
print('source_files_verified='+str(len(known)),flush=True)
