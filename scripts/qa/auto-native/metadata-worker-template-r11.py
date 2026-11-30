from pathlib import Path
import subprocess,os,hashlib,json,shutil,sys,runpy,stat
os.umask(0o077)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def call(label,argv):
 q=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,timeout=240)
 (R/(label+'.stdout')).write_bytes(q.stdout);(R/(label+'.stderr')).write_bytes(q.stderr)
 if q.returncode:raise RuntimeError(label+':'+str(q.returncode))
 return q.stdout
R=Path('/execution/lifecycle-metadata-r8');R.mkdir(mode=0o700)
source=Path('/execution/source');A=Path('/execution/delivery-r11');B=R/'revision-101';B.mkdir(mode=0o700)
assert subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()=='06f752157c2055459556b8bf7245006b243ee758'
repacker=Path('/repacker.py');assert sha(repacker)=='b408a4bf71f677be17c9314a88d68d32319e76b027f0e986f5d22868581268df'
verifier=R/'verify-deb-archive-ownership.py';shutil.copyfile(source/'scripts/verify-deb-archive-ownership.py',verifier);verifier.chmod(0o500);assert sha(verifier)=='eeefd23fe5e67816c02a9bd3564e27caa83962feda4e99d484549cc76194d9f9'
for role in('client','server'):
 old=A/('aegis-'+role+'_0.3.50-100_arm64.deb');new=B/('aegis-'+role+'_0.3.50-101_arm64.deb')
 call(role+'-repack',['python3','-I','-B',str(repacker),'--role',role,'--source',str(old),'--source-sha256',sha(old),'--output',str(new),'--old-version','0.3.50-100','--new-version','0.3.50-101','--work',str(B),'--verifier',str(verifier),'--verifier-sha256',sha(verifier)])
 (B/(new.name+'.sha256')).write_text(sha(new)+'  '+new.name+'\n')
measure=A/'aegis-0.3.50-linux-aarch64/bin/aegis-measure'
call('split-manifest',[str(measure),'build-split-deb-manifest','--output-dir',str(B),'--version','0.3.50-101','--deb-arch','arm64'])
call('verify-split',['python3','-I','-B',str(source/'scripts/verify-split-deb-package-set.py'),str(B),'--arch','arm64','--version','0.3.50-101'])
bundle=B/'aegis-0.3.50-linux-aarch64';shutil.copytree(A/bundle.name,bundle)
oldmeta=json.loads((bundle/'bundle.manifest.json').read_text())
for leaf in('aegis-client_0.3.50-100_arm64.deb','aegis-client_0.3.50-100_arm64.deb.sha256','split-deb-packages.manifest.json'):(bundle/'packages'/leaf).unlink()
for leaf in('aegis-client_0.3.50-101_arm64.deb','aegis-client_0.3.50-101_arm64.deb.sha256','split-deb-packages.manifest.json'):shutil.copyfile(B/leaf,bundle/'packages'/leaf)
for leaf in('bundle.manifest.json','SHA256SUMS'):(bundle/leaf).unlink()
os.chdir(source)
call('bundle-manifest',[str(measure),'build-release-bundle-manifest','--bundle-dir',str(bundle),'--version',oldmeta['version'],'--arch',oldmeta['arch'],'--target-triple',oldmeta['target_triple'],'--git-sha',oldmeta['git_sha'],'--build-timestamp',oldmeta['build_timestamp'],'--administrative-measure-sha256',sha(measure)])
# Read the real production package-admission function against sealed copies.
sys.path.insert(0,str(source/'scripts/lib'));mod=runpy.run_path(str(source/'scripts/lib/aegis_installer_auto_v2.py'))
releases=Path('/var/lib/aegis-auto/releases');releases.mkdir(parents=True,mode=0o700)
admitted={}
for revision,original in(('100',A/'aegis-0.3.50-linux-aarch64'),('101',bundle)):
 target=releases/('pair43release'+revision+'06f75215');shutil.copytree(original,target);target.chmod(0o700)
 for p in target.rglob('*'):
  if p.is_file()and not p.is_symlink():p.chmod(0o555 if p.stat().st_mode&0o111 else 0o444)
 retained,digest=mod['signed_client_package'](target)
 assert retained.name=='aegis-client_0.3.50-'+revision+'_arm64.deb'
 admitted[revision]=dict(package_sha256=digest,production_signed_client_package=True)
summary=dict(source_sha=oldmeta['git_sha'],compiler_commands=0,roles=['client','server'],versions=['0.3.50-100','0.3.50-101'],admission=admitted,release_acceptance=False,installed_acceptance=False)
(R/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)
