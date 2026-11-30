import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
r=Path(sys.argv[1]);out=Path(sys.argv[2]);head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=r).decode().strip()
assert not subprocess.check_output(['git','status','--porcelain','--untracked-files=all'],cwd=r)
rows=[];excluded=0;total_bytes=0
for item in subprocess.check_output(['git','ls-tree','-r','-z','HEAD'],cwd=r).split(b'\0'):
 if not item:continue
 header,name=item.split(b'\t',1);mode,kind,oid=header.split();rel=name.decode();parts=Path(rel).parts
 if any(x in ('artifacts','target') or x.startswith('.scratch-') for x in parts):excluded+=1;continue
 assert mode in (b'100644',b'100755') and kind==b'blob',rel
 p=r/rel;s=p.lstat();assert stat.S_ISREG(s.st_mode) and not p.is_symlink(),rel
 raw=p.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest().encode()==oid,rel
 assert bool(s.st_mode&0o111)==(mode==b'100755'),rel
 assert raw[:4] not in (b'\x7fELF',b'MZ\x90\x00',b'\xcf\xfa\xed\xfe',b'\xfe\xed\xfa\xcf'),rel
 rows.append([rel,hashlib.sha256(raw).hexdigest()]);total_bytes+=len(raw)
row={'source_commit':head,'included_count':len(rows),'excluded_count':excluded,'files':sorted(rows),'total_source_bytes':total_bytes,'filter':'Exclude artifacts, target and .scratch-* at every depth; no symlinks or compiled executables; every local file matches Git blob and executable mode.'}
raw=(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode()
with out.open('xb') as f:f.write(raw)
print(json.dumps({'source_commit':head,'manifest':str(out),'sha256':hashlib.sha256(raw).hexdigest(),'included_count':len(rows),'excluded_count':excluded,'total_source_bytes':total_bytes},sort_keys=True))
