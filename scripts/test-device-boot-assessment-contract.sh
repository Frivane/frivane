#!/usr/bin/env bash
# Execute the production read-only parser over synthetic cpio archives; no host
# boot inputs, service commands, initrd extraction, or network calls are used.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
python3 -I -B - "$ROOT" <<'PY'
from pathlib import Path
import atexit,ast,contextlib,gzip,hashlib,io,json,os,re,shutil,stat,subprocess,sys,tempfile,textwrap,types
source=(Path(sys.argv[1])/'install.sh').read_text()
function=re.search(r'^device_verify_initramfs\(\) \{\n.*?^\}',source,re.M|re.S)[0]
program=function.split("<<'PY'\n",1)[1].rsplit('\nPY',1)[0]
assert source.count('boot_proof="$(device_verify_initramfs)" || return $?')==3
assert 'auto_v2_first_arm "$candidate" "$planning_config" "$selected_mode" "$helper_dir" || return $?' in source
assert 'auto_v2_first_arm "$candidate" /etc/aegis/client/aegis.toml "$selected_mode" "$helper_dir" stopped-successor || return $?' in source
# Exercise the production module-root gate without the fixture's /tmp or
# runner-UID trust exceptions. Stop exactly where the existing /boot checks
# begin: even a unitless host needs trusted native package/seed proof. Missing
# helpers and untrusted ancestors must refuse before archive admission.
gate=program.split("need(not pathlib.Path('/sys/firmware/ibft')",1)[0]
policy=ast.parse((Path(sys.argv[1])/'scripts/lib/aegis_initrd_policy.py').read_text())
gate_tree=ast.parse(gate)
def indicators(tree):
    return next(ast.literal_eval(node.value) for node in tree.body
                if isinstance(node,ast.Assign) and
                any(isinstance(target,ast.Name) and target.id=='CLOUD_INDICATORS'
                    for target in node.targets))
assert indicators(gate_tree)==indicators(policy),'inline cloud indicators drifted from the policy'
with tempfile.TemporaryDirectory(prefix='aegis-public-boot-gate-',dir='/tmp') as raw:
    fixture=Path(raw)
    public=fixture/'public-v3/scripts/lib';public.mkdir(parents=True)
    untrusted=fixture/'user-tree/scripts/lib';untrusted.mkdir(parents=True)
    for name in ('aegis_initrd_policy.py','aegis_auto_foreign_policy.py'):
        (untrusted/name).write_bytes((Path(sys.argv[1])/'scripts/lib'/name).read_bytes())
    (fixture/'user-tree').chmod(0o777)
    indicator=fixture/'cloud-init-indicator'
    fakebin=fixture/'bin';fakebin.mkdir()
    (fakebin/'systemctl').write_text('#!/bin/sh\nexit 0\n');(fakebin/'systemctl').chmod(0o700)
    fixture_env=dict(os.environ,PATH=str(fakebin)+os.pathsep+os.environ['PATH'])
    chosen=re.sub(r'CLOUD_INDICATORS = \(.*?\)\n',
                  'CLOUD_INDICATORS = ('+repr(str(indicator))+',)\n',gate,flags=re.S)
    for key in ('CLOUD_UNIT_DIRS','CLOUD_GENERATOR_DIRS'):
        chosen=re.sub(key+r' = \(.*?\)\n',key+' = ()\n',chosen,flags=re.S)
    chosen+='\nprint("boot_checks_reached")\n'
    trusted_missing=Path('/usr/lib')
    assert trusted_missing.is_dir() and not any((trusted_missing/name).exists() for name in
        ('aegis_initrd_policy.py','aegis_auto_foreign_policy.py'))
    for root,label in ((public,'public bundle without AUTO helpers'),
                       (trusted_missing,'trusted module root without AUTO helpers'),
                       (untrusted,'untrusted source ancestor')):
        for present in (False,True):
            if present: indicator.touch()
            else: indicator.unlink(missing_ok=True)
            result=subprocess.run([sys.executable,'-I','-B','-c',chosen,'','',str(root)],
                                  text=True,capture_output=True,timeout=10,env=fixture_env)
            assert result.returncode==78,(label,result.returncode,result.stderr)
            assert json.loads(result.stderr)['code']=='cloud_init_early_network_unverified',(label,result.stderr)
            print('PASS: '+label+(' with cloud indicator' if present else ' without cloud indicator'))
def archive(entries):
    out=bytearray()
    for index,(name,data,mode) in enumerate(entries+[('TRAILER!!!',b'',stat.S_IFREG|0o600)]):
        name=name.encode()+b'\0'
        fields=[index+1,mode,0,0,1,0,len(data),0,0,0,0,len(name),0]
        out+=b'070701'+b''.join(f'{x:08x}'.encode() for x in fields)
        out+=name;out+=b'\0'*((-len(out))%4);out+=data;out+=b'\0'*((-len(out))%4)
    return bytes(out)
with tempfile.TemporaryDirectory(prefix='aegis-boot-assessment-',dir='/tmp') as raw:
    work=Path(raw).resolve();boot=work/'boot';boot.mkdir();pkg=work/'pkg';pkg.mkdir();share=work/'share';share.mkdir()
    init=b'#!/bin/sh\n# Synthetic stock local-boot fixture. Never executed.\n'
    hooks={'init':init,'scripts/functions':b'# stock functions\n','scripts/init-top/local-fixture':b'#!/bin/sh\nexit 0\n'}
    md5=[]
    for name,data in hooks.items():
        p=share/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        md5.append(hashlib.md5(data).hexdigest()+'  '+str(p)[1:])
    (pkg/'initramfs-tools-core.md5sums').write_text('\n'.join(md5)+'\n')
    cmdline=work/'cmdline';cmdline.write_text('root=LABEL=fixture ro')
    image=boot/'initrd.img-fixture'
    adapted=re.sub(r'^kernel=.*$',"kernel='fixture'",program,count=1,flags=re.M)
    for old,new in [('/boot/initrd.img-',str(boot)+'/initrd.img-'),('/boot/initrd.img',str(work/'missing-default-initrd')),('/initrd.img',str(work/'missing-root-initrd')),('/proc/cmdline',str(cmdline)),('/sys/firmware/ibft',str(work/'missing-ibft')),('/usr/share/initramfs-tools',str(share)),('/var/lib/dpkg/info',str(pkg)),('/var/lib/dpkg/status',str(pkg/'status'))]:
        # Prefix replacement must not rewrite earlier fixture paths.
        adapted=adapted.replace("'"+old,"'"+new)
    adapted=adapted.replace('s.st_uid==0',f's.st_uid in (0,{os.getuid()})')
    # Never let this synthetic archive test inspect the runner's cloud-init.
    cloud_root=work/'cloud-root';cloud_root.mkdir()
    cloud_binary=cloud_root/'usr/bin/cloud-init';cloud_binary.parent.mkdir(parents=True)
    assert adapted.count('verify_cloud_init_boot(cloud_snapshots,defer_recurring=True)')==1
    # PID1 is the runner's own; the synthetic contract answers list-units
    # with no cloud-init row.
    # This archive-only fixture supplies the no-cloud precondition. Native
    # dpkg/seed/positive receipt admission is exercised by cloud_inert Rust
    # and NativeCloudReceipt tests; no host absence is inferred here.
    adapted=adapted.replace('verify_cloud_init_boot(cloud_snapshots,defer_recurring=True)',
        "('absent' if not pathlib.Path("+repr(str(cloud_binary))+
        ").exists() and not pathlib.Path("+repr(str(cloud_root/'etc/cloud/cloud-init.disabled'))+
        ").exists() else verify_cloud_init_boot(cloud_snapshots,root=pathlib.Path("+repr(str(cloud_root))+
        "),read=lambda path,limit=2097152: path.read_bytes(),run=lambda *args: b''))",1)
    # Model root ownership only inside this synthetic cloud-init tree. The
    # production ancestry/mode/symlink checks remain byte-for-byte intact.
    fixture_lstat = '''\nimport aegis_initrd_policy as _fixture_policy\nimport types as _fixture_types\n_original_cloud_lstat = _fixture_policy.cloud_lstat\ndef _fixture_cloud_lstat(path):\n    info = _original_cloud_lstat(path)\n    if pathlib.Path(path).is_relative_to(pathlib.Path(FIXTURE_CLOUD_ROOT)):\n        return _fixture_types.SimpleNamespace(**{key: (0 if key == 'st_uid' else getattr(info, key)) for key in dir(info) if key.startswith('st_')})\n    return info\n_fixture_policy.cloud_lstat = _fixture_cloud_lstat\n'''.replace('FIXTURE_CLOUD_ROOT',repr(str(cloud_root)))
    cloud_import='from aegis_initrd_policy import verify_cloud_init_boot,CloudInitRefusal,cloud_init_refusal_json,journal_cloud_init_refusal'
    assert adapted.count(cloud_import)==1
    adapted=adapted.replace(cloud_import,cloud_import+textwrap.indent(fixture_lstat,'        '),1)
    # The synthetic temp ancestor has sticky semantics on macOS/Linux; only
    # this test path may use the current fixture UID. Product policy stays strict.
    adapted=adapted.replace('not s.st_mode&0o022',"(not s.st_mode&0o022 or item==pathlib.Path('/private/tmp') or item==pathlib.Path('/tmp'))")
    entries=[(name,data,stat.S_IFREG|0o755) for name,data in hooks.items()]+[
      ('conf/initramfs.conf',b'MODULES=most\nBUSYBOX=auto\nDEVICE=\nNFSROOT=auto\n',stat.S_IFREG|0o644),
      ('conf/conf.d/default_root',b'BOOT=local\n',stat.S_IFREG|0o644),
      ('scripts/init-top/ORDER',b'/scripts/init-top/local-fixture "$@"\n',stat.S_IFREG|0o755),
      ('etc/dropbear/fixture.key',b'SYNTHETIC PRIVATE FIXTURE NEVER EXTRACTED',stat.S_IFREG|0o600)]
    count=0
    def check(label,items=None,ok=False,blob=None,cmd='root=LABEL=fixture ro',reason=None,code=None,early_network=None,refusal_code=None):
        global count
        image.write_bytes(blob if blob is not None else archive(items if items is not None else entries));cmdline.write_text(cmd)
        before={str(p.relative_to(work)) for p in work.rglob('*')}
        r=subprocess.run([sys.executable,'-c',adapted,'','',str(Path(sys.argv[1])/'scripts/lib')],text=True,capture_output=True,timeout=10)
        assert (r.returncode==0)==ok,(label,r.returncode,r.stdout,r.stderr)
        if code is not None: assert r.returncode==code,(label,r.returncode,r.stderr)
        if code==75:
            diagnostic=json.loads(r.stderr.strip())
            assert diagnostic=={'schema':'aegis_install_refusal_v1',
                'code':'reboot_required_kernel_changed','action':'reboot_computer',
                'message':'A newer kernel is selected for the next boot. Reboot the computer, then retry installation.'},(label,diagnostic)
        if code==78:
            diagnostic=json.loads(r.stderr.strip())
            assert diagnostic['schema']=='aegis_install_refusal_v1', (label,diagnostic)
            assert diagnostic['code']==(refusal_code or 'debian_dracut_boot_profile_unreviewed'), (label,diagnostic)
            if early_network is not None:
                assert diagnostic['early_network_services_present'] is early_network, (label,diagnostic)
        if reason is not None: assert reason in r.stderr,(label,r.stderr)
        if ok:
            data=json.loads(r.stdout);assert data['initramfs_network']=='absent_verified' and data['initrd_sha256']==hashlib.sha256(image.read_bytes()).hexdigest()
        assert before=={str(p.relative_to(work)) for p in work.rglob('*')},label+' created/extracted a file'
        count+=1;print('PASS: '+label)
    check('stock uncompressed archive',ok=True)
    cloud_binary.write_text('#!/bin/sh\nexit 0\n')
    check('present cloud-init fails closed',code=78,refusal_code='cloud_init_early_network_unverified')
    datasource=cloud_root/'run/cloud-init/instance-data.json';datasource.parent.mkdir(parents=True)
    # 45bb6522 admitted this invented key as an offline datasource. Real
    # cloud-init never writes it, and every active cloud-init is refused.
    datasource.write_text(json.dumps({'v1':{'datasource':'DataSourceNoCloud [seed=/dev/sr0]'}}))
    check('offline cloud-init datasource refused',code=78,refusal_code='cloud_init_early_network_unverified')
    datasource.write_text(json.dumps({'v1':{'datasource':'DataSourceEc2 [metadata]'}}))
    check('network cloud-init datasource refused',code=78,refusal_code='cloud_init_early_network_unverified')
    sys.path.insert(0,str(Path(sys.argv[1])/'scripts/lib'))
    import aegis_initrd_policy as policy
    # The detector is executed from source in a separate namespace. Give it
    # the same synthetic-root ownership view as the installed parser.
    def fixture_owned_lstat(path):
        info=os.lstat(path)
        if Path(path).is_relative_to(cloud_root):
            return types.SimpleNamespace(**{key:(0 if key=='st_uid' else getattr(info,key))
                                           for key in dir(info) if key.startswith('st_')})
        return info
    policy.cloud_lstat=fixture_owned_lstat
    fixtures=Path(sys.argv[1])/'scripts/tests/fixtures/cloud-init-r21'
    read=lambda path,limit=2097152:path.read_bytes()
    def detector_stderr(run):
        """The detector's own __main__ typing around the same proof."""
        source=(Path(sys.argv[1])/'scripts/lib/aegis_initrd_policy.py').read_text()
        head,tail=source.rsplit("\nif __name__ == '__main__':\n",1)
        namespace={'__file__':str(Path(sys.argv[1])/'scripts/lib/aegis_initrd_policy.py')}
        exec(compile(head,namespace['__file__'],'exec'),namespace)
        namespace['cloud_lstat']=fixture_owned_lstat
        namespace['main']=lambda:namespace['verify_cloud_init_boot']({},root=cloud_root,read=read,run=run)
        namespace['__name__']='__main__'
        stderr=io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try: exec(compile("if __name__ == '__main__':\n"+tail,namespace['__file__'],'exec'),namespace)
            except SystemExit as stop: assert stop.code==78,stop.code
            else: raise AssertionError('detector admitted')
        return stderr.getvalue()
    # F7(f)/R12: the installed gate and the detector print byte-identical
    # typed JSON for each refusal, from real cloud-init status samples.
    for scenario,token in (('noble-s1-nocloud-seeddir','DataSourceNoCloud'),
            ('noble-s4b-nocloudnet-ftp-syscfg','DataSourceNoCloudNet'),
            ('resolute-s5-configdrive-seeddir','DataSourceConfigDrive'),
            ('resolute-s6-none','DataSourceNone')):
        for name in ('status.json','instance-data.json'):
            (cloud_root/'run/cloud-init'/name).write_bytes((fixtures/scenario/name).read_bytes())
        image.write_bytes(archive(entries))
        installed=subprocess.run([sys.executable,'-c',adapted,'','',str(Path(sys.argv[1])/'scripts/lib')],text=True,capture_output=True,timeout=10)
        assert installed.returncode==78,(scenario,installed.returncode,installed.stderr)
        detector=detector_stderr(lambda *args:b'')
        assert installed.stderr==detector,(scenario,installed.stderr,detector)
        refusal=json.loads(detector)
        assert refusal['code']=='cloud_init_early_network_unverified' and refusal['detail']=='network_required: cloud-init present without disable marker: datasource '+token,refusal
        assert 'seed' not in refusal['detail'] and '://' not in detector,refusal
        print('PASS: byte-identical typed refusal for real '+scenario)
    (cloud_root/'run/cloud-init/status.json').unlink()
    datasource.unlink()
    cloud_binary.unlink()
    original_pins=policy.CLOUD_DISABLED_PINS
    original_lstat=policy.cloud_lstat
    try:
        unit_data=b'[Unit]\nConditionPathExists=!/etc/cloud/cloud-init.disabled\n'
        paths={}
        for name in original_pins:
            target=cloud_root/name.lstrip('/');target.parent.mkdir(parents=True,exist_ok=True)
            data=(b'#!/bin/sh\n# synthetic generator\n' if 'generators' in name else
                  b'[Unit]\n# synthetic target\n' if name.endswith('/cloud-config.target') else
                  unit_data+name.encode()+b'\n')
            target.write_bytes(data);paths[name]=hashlib.sha256(data).hexdigest()
        policy.CLOUD_DISABLED_PINS=paths
        marker=cloud_root/'etc/cloud/cloud-init.disabled';marker.parent.mkdir(parents=True)
        marker.write_bytes(b'')
        proc=cloud_root/'proc';(proc/'self').mkdir(parents=True)
        (proc/'self/mountinfo').write_text('22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n')
        (proc/'stat').write_text('cpu  1 2 3 4\nbtime %d\n'%(int(__import__('time').time())+60))
        def root_owned(path):
            info=os.lstat(path)
            return types.SimpleNamespace(st_mode=info.st_mode,st_uid=0,st_gid=0,st_nlink=info.st_nlink,
                st_dev=info.st_dev,st_ino=info.st_ino,st_size=info.st_size,st_ctime_ns=info.st_ctime_ns)
        policy.cloud_lstat=root_owned
        state={}
        def fake_run(*args):
            if args[:2]==('systemctl','list-units'):return b''
            unit=args[2];target=cloud_root/'usr/lib/systemd/system'/unit
            props={'FragmentPath':str(target),'DropInPaths':'','NeedDaemonReload':'no','ActiveState':'inactive',
                   'LoadState':'loaded','UnitFileState':'static','InactiveExitTimestampMonotonic':'0',
                   'ExecMainStartTimestampMonotonic':'0'}
            props.update(state.get(unit,{}))
            wanted=[args[i+1] for i,arg in enumerate(args) if arg=='-p']
            return ''.join(k+'='+props[k]+'\n' for k in wanted if k in props).encode()
        def refused(code,run=fake_run):
            try: policy.verify_cloud_init_boot({},root=cloud_root,read=read,run=run)
            except policy.CloudInitRefusal as error:
                assert error.code==code,(error.code,str(error));return error
            raise AssertionError('cloud-init profile admitted')
        assert policy.verify_cloud_init_boot({},root=cloud_root,read=read,run=fake_run)=='disabled_proved'
        print('PASS: disabled marker with the complete pinned inactive 26.04 profile, even without binary')
        # A complete install-time marker proof cannot replace a switch-root
        # barrier in the actual running image. Exercise the entire production
        # parser in-process so the declared cloud fixture remains isolated from
        # this test runner's PID1 and vendor unit bytes.
        image.write_bytes(archive(entries));cmdline.write_text('root=LABEL=fixture ro')
        barrier_program=adapted.replace("run=lambda *args: b''",'run=fixture_run').replace(
            '/var/lib/aegis-install/boot-backup/manifest.json',str(work/'no-owned-boot-policy'))
        stdout,stderr=io.StringIO(),io.StringIO();old_argv=sys.argv
        try:
            sys.argv=['boot-assessment','','',str(Path(old_argv[1])/'scripts/lib')]
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                try:exec(compile(barrier_program,'production-boot-parser','exec'),{'fixture_run':fake_run})
                except SystemExit as stop:status=stop.code
                else:status=0
        finally:sys.argv=old_argv
        assert status==78,('disabled profile admitted without a running barrier',status,stdout.getvalue(),stderr.getvalue())
        assert json.loads(stderr.getvalue())['code']=='cloud_init_switch_root_unverified',stderr.getvalue()
        print('PASS: disabled cloud profile without owned running switch-root barrier refuses before install')
        unit=cloud_root/'usr/lib/systemd/system/cloud-init-local.service'
        original=unit.read_bytes();unit.write_bytes(original+b'# modified\n')
        assert 'modified disabled cloud-init code' in str(refused('cloud_init_disabled_profile_unproved'))
        unit.write_bytes(original)
        for name,props in (('cloud-init-local.service',{'ActiveState':'active'}),
                           ('cloud-init-main.service',{'DropInPaths':'/etc/systemd/system/cloud-init-main.service.d/z.conf'}),
                           ('cloud-init-main.service',{'InactiveExitTimestampMonotonic':'7'})):
            state={name:props}
            refused('cloud_init_disabled_profile_unproved')
        state={}
        print('PASS: modified, active, drop-in or started disabled-cloud unit refused')
        marker.unlink();(cloud_root/'run/marker').write_bytes(b'');marker.symlink_to(cloud_root/'run/marker')
        refused('cloud_init_disabled_profile_unproved')
        # Both paths load the module afresh (real lstat, reviewed pins), so the
        # unproved-profile refusal must also be byte-identical.
        detector=detector_stderr(fake_run)
        image.write_bytes(archive(entries))
        installed=subprocess.run([sys.executable,'-c',adapted,'','',str(Path(sys.argv[1])/'scripts/lib')],text=True,capture_output=True,timeout=10)
        assert installed.returncode==78 and installed.stderr==detector,(installed.returncode,installed.stderr,detector)
        assert json.loads(detector)['code']=='cloud_init_disabled_profile_unproved',detector
        print('PASS: symlinked marker refused with the typed unproved-profile code')
        marker.unlink()
        refused('cloud_init_early_network_unverified')
        print('PASS: unit-only cloud-init without the marker refused')
    finally:
        policy.CLOUD_DISABLED_PINS=original_pins
        policy.cloud_lstat=original_lstat
        shutil.rmtree(cloud_root)
    # A package update may move the default initrd to a newer kernel while
    # this process still runs the previous one. The guard must remain off,
    # with a typed reboot action. After the reboot the same archive qualifies.
    next_image=boot/'initrd.img-fixture-next';next_image.write_bytes(archive(entries))
    default_alias=work/'missing-default-initrd';default_alias.symlink_to(next_image)
    check('new kernel awaiting reboot',reason='reboot_required_kernel_changed',code=75)
    original_image,original_program=image,adapted
    image=next_image;adapted=adapted.replace("kernel='fixture'","kernel='fixture-next'",1)
    check('new kernel after reboot',ok=True)
    image,adapted=original_image,original_program
    default_alias.unlink()
    arbitrary=work/'not-an-initrd';arbitrary.write_bytes(b'arbitrary')
    default_alias.symlink_to(arbitrary)
    check('arbitrary default mismatch remains generic refusal',reason='default initrd differs from running kernel',code=1)
    default_alias.unlink()
    check('gzip main archive',blob=gzip.compress(archive(entries)),ok=True)
    check('early archive plus compressed main',blob=archive([('early',b'data',stat.S_IFREG|0o600)])+gzip.compress(archive(entries)),ok=True)
    check('network command line',cmd='root=LABEL=fixture ip=dhcp')
    check('iSCSI command line',cmd='root=LABEL=fixture iscsi_auto')
    check('custom init command line',cmd='root=LABEL=fixture init=/bin/custom')
    check('custom boot hook',entries+[('scripts/init-top/custom',b'#!/bin/sh\n',stat.S_IFREG|0o755)])
    check('modified packaged hook',[(n,b'changed' if n=='init' else d,m) for n,d,m in entries])
    growname='scripts/local-bottom/growroot'
    growdata=b'#!/bin/sh\n# Synthetic packaged local disk resize hook. Never executed.\n'
    growpath=share/growname;growpath.parent.mkdir(parents=True,exist_ok=True);growpath.write_bytes(growdata)
    growmeta=pkg/'cloud-initramfs-growroot.md5sums'
    growmeta.write_text(hashlib.md5(growdata).hexdigest()+'  '+str(growpath)[1:]+'\n')
    check('packaged local growroot hook',entries+[(growname,growdata,stat.S_IFREG|0o755)],ok=True)
    check('modified growroot archive hook',entries+[(growname,b'changed',stat.S_IFREG|0o755)])
    growpath.write_bytes(b'changed')
    check('modified installed growroot hook',entries+[(growname,growdata,stat.S_IFREG|0o755)])
    growmeta.unlink()
    check('growroot without package baseline',entries+[(growname,growdata,stat.S_IFREG|0o755)])
    check('network config',entries+[('conf/conf.d/network',b'IP=dhcp\n',stat.S_IFREG|0o644)])
    for value in ('none','UUID=01234567-89ab-cdef-0123-456789abcdef'):
        check('literal local resume policy '+value,entries+[('conf/conf.d/resume',('RESUME='+value+'\n').encode(),stat.S_IFREG|0o644)],ok=True)
    for value in ('auto','/dev/nfs','dhcp','https://fixture.invalid/resume','UUID=../custom'):
        check('unsupported resume policy '+value,entries+[('conf/conf.d/resume',('RESUME='+value+'\n').encode(),stat.S_IFREG|0o644)],reason='unsupported early resume device')
    for value in ('y','n'):
        check('literal keyboard policy '+value,entries+[('conf/conf.d/keymap',('KEYMAP='+value+'\n').encode(),stat.S_IFREG|0o644)],ok=True)
    check('nonboolean keyboard policy',entries+[('conf/conf.d/keymap',b'KEYMAP=/unreviewed\n',stat.S_IFREG|0o644)])
    check('literal no-op modprobe blacklist',entries+[('etc/modprobe.d/blacklist.conf',b'install fixture /bin/false\n',stat.S_IFREG|0o644)],ok=True)
    check('custom executable modprobe command',entries+[('etc/modprobe.d/custom.conf',b'install fixture /bin/custom\n',stat.S_IFREG|0o644)])
    check('custom PATH boot config',entries+[('conf/conf.d/path',b'PATH=/unreviewed\n',stat.S_IFREG|0o644)])
    check('shell expression boot config',entries+[('conf/conf.d/expression',b'BOOT=$(true)\n',stat.S_IFREG|0o644)])
    check('symlinked boot hook',entries+[('scripts/init-top/link',b'/bin/unreviewed',stat.S_IFLNK|0o777)])
    # Ubuntu 26.04 uses the Debian filename with dracut, not initramfs-tools.
    # Neither the stock-looking systemd init alias nor the local root argument
    # proves that early networking is dormant. Do not turn a format fix into
    # an admission bypass for the networkd profile.
    dracut=[('init',b'usr/lib/systemd/systemd',stat.S_IFLNK|0o777),
            ('usr/lib/dracut/modules.txt',b'systemd\nsystemd-networkd\nbase\n',stat.S_IFREG|0o644)]
    check('Debian-named dracut with networkd refused',dracut,
          code=78,early_network=True)
    check('compressed Debian dracut with networkd refused',blob=gzip.compress(archive(dracut)),
          code=78,early_network=True)
    enabled='etc/systemd/system/multi-user.target.wants/systemd-networkd.service'
    hidden=[(n,d.replace(b'systemd-networkd\n',b'') if n.endswith('/modules.txt') else d,m) for n,d,m in dracut]
    check('networkd activation detected independently of module list',hidden+[
          (enabled,b'/usr/lib/systemd/system/systemd-networkd.service',stat.S_IFLNK|0o777)],
          code=78,early_network=True)
    check('Debian dracut cannot borrow RPM admission',hidden,
          code=78,early_network=False)
    check('custom Debian dracut init refused',[(n,b'bin/custom' if n=='init' else d,m) for n,d,m in hidden],
          reason='unsupported Debian dracut init entry')
    check('plain linked init still refused',[(n,b'usr/lib/systemd/systemd' if n=='init' else d,stat.S_IFLNK|0o777 if n=='init' else m) for n,d,m in entries],
          reason='symlinked boot policy entry init')
    check('duplicate Debian dracut marker refused',dracut+[dracut[1]],
          reason='duplicate boot format marker')
    check('duplicate policy entry',entries+[entries[0]])
    check('ORDER traversal',[(n,b'/scripts/../bin/sh "$@"\n' if n.endswith('/ORDER') else d,m) for n,d,m in entries])
    check('truncated archive',blob=archive(entries)[:-90])
    check('unknown compression',blob=b'unsupported image')
    check('large zero padding followed by second archive',blob=gzip.compress(archive(entries)+b'\0'*(1024*1024+1024)+archive([('second',b'not padding',stat.S_IFREG|0o644)])))
    check('large legal zero padding',blob=gzip.compress(archive(entries)+b'\0'*(1024*1024+1024)),ok=True)
    # Owned-manifest verify_profile is a typed boot refusal (exit 78), the same
    # rule as the cloud-init and unreviewed Debian-dracut refusals. A read
    # failure is a separate reason and the same exit: this stage has no other
    # I/O status (exit 65 is bundle acquisition, exit 75 is reboot-and-retry).
    # One JSON line, no traceback; the installer EXIT trap adds the single
    # AEGIS_INSTALL_REFUSED line. AssertionError and TypeError stay untyped.
    package_message=('The installed boot packages are not in the reviewed set. '
        'Nothing was changed. Restore the reviewed dracut or initramfs-tools '
        'versions from the install guide and retry. Do not edit files to pass this check.')
    profile_message=('The owned boot image did not prove the reviewed profile. '
        'Nothing was changed. Restore or re-apply the reviewed boot policy, reboot, '
        'and retry. Do not edit the image or its ownership to pass this check.')
    read_message=('The owned boot image or profile could not be read. Nothing was changed. '
        'This is a read failure, not a profile mismatch. Repair the disk or the file '
        'that could not be read, then retry. Do not edit the image to pass this check.')
    owned_messages={
        'owned_boot_package_unreviewed':('use_reviewed_boot_package_versions',package_message),
        'owned_boot_profile_unproved':('restore_reviewed_owned_boot_profile',profile_message),
        'owned_boot_read_failed':('repair_boot_image_read',read_message),
    }
    owned_details={
        'owned_boot_package_unreviewed':{'unreviewed_package_version'},
        'owned_boot_profile_unproved':{'assessment_timeout','missing_file','unreadable',
            'command_failed','verifier_unavailable','profile_mismatch'},
        'owned_boot_read_failed':{'read_failed'},
    }
    def owned_json(code,detail):
        action,message=owned_messages[code]
        return json.dumps({'schema':'aegis_install_refusal_v1','code':code,'action':action,
            'detail':detail,'message':message},sort_keys=True,separators=(',',':'))
    def tree_snapshot():
        found={}
        for path in work.rglob('*'):
            key=str(path.relative_to(work))
            if path.is_symlink(): found[key]=('link',os.readlink(path))
            elif path.is_file(): found[key]=('file',path.read_bytes())
            else: found[key]=('dir',None)
        return found
    host_manifest=Path('/var/lib/aegis-install/boot-backup/manifest.json')
    def host_manifest_state():
        try: return host_manifest.read_bytes() if host_manifest.is_file() else None
        except OSError: return 'unreadable'
    owned_needle='    from aegis_initrd_policy import verify_profile, assessment_seconds, MANIFEST, trusted_read, decode, owner_profile\n'
    assert adapted.count(owned_needle)==1
    # A write outside the fixture (review substitution M9) must fail this
    # contract. The child records every write open that is not under the
    # fixture. Temporary files of the real call stay inside the fixture via
    # TMPDIR, so a surviving or outside write is the only new failure.
    process_tmp=work/'process-tmp'
    process_tmp.mkdir(exist_ok=True)
    outside_dir=Path(tempfile.mkdtemp(prefix='aegis-owned-writes-'))
    write_log=outside_dir/'writes'
    write_log.write_bytes(b'')
    atexit.register(lambda: shutil.rmtree(outside_dir, ignore_errors=True))
    watch_env=dict(os.environ)
    watch_env['TMPDIR']=watch_env['TEMP']=watch_env['TMP']=str(process_tmp)
    preamble=(
        'import os as _ow_os, sys as _ow_sys\n'
        '_OW_LOG=_ow_os.open('+repr(str(write_log))+', _ow_os.O_WRONLY|_ow_os.O_APPEND)\n'
        '_OW_ALLOW='+repr(str(work))+'\n'
        'def _ow_audit(event, args):\n'
        '    if event!="open":\n'
        '        return\n'
        '    path, mode, flags=args\n'
        '    writing=isinstance(flags, int) and bool(flags & (_ow_os.O_WRONLY|_ow_os.O_RDWR|_ow_os.O_APPEND|_ow_os.O_CREAT|_ow_os.O_TRUNC))\n'
        '    if isinstance(mode, str) and any(ch in mode for ch in "awx+"):\n'
        '        writing=True\n'
        '    if not writing:\n'
        '        return\n'
        '    if isinstance(path, _ow_os.PathLike):\n'
        '        path=_ow_os.fspath(path)\n'
        '    if not isinstance(path, (str, bytes)):\n'
        '        return\n'
        '    text=_ow_os.path.abspath(_ow_os.fsdecode(path))\n'
        '    if text=="/dev/null":\n'
        '        return\n'
        '    allow=_ow_os.path.abspath(_OW_ALLOW)\n'
        '    if text==allow or text.startswith(allow+_ow_os.sep):\n'
        '        return\n'
        '    _ow_os.write(_OW_LOG, text.encode()+b"\\n")\n'
        '_ow_sys.addaudithook(_ow_audit)\n')
    def launch(program):
        write_log.write_bytes(b'')
        return subprocess.run([sys.executable,'-I','-B','-c',preamble+program,'','',
            str(Path(sys.argv[1])/'scripts/lib')],text=True,capture_output=True,timeout=20,env=watch_env)
    def assert_no_outside_write(label):
        leaked=write_log.read_text()
        assert leaked=='',(label,leaked)
    def run_owned(phase,statement,items=None,*,cloud_pending=False):
        manifest=work/'owned-manifest.json'
        manifest.write_bytes(json.dumps({'schema':'aegis_initrd_policy_owner_v1',
            'boot_profile':'dracut-110-deb-local-v1','phase':phase},sort_keys=True).encode())
        image.write_bytes(archive(items if items is not None else entries))
        cmdline.write_text('root=LABEL=fixture ro')
        program=adapted.replace("pathlib.Path('/var/lib/aegis-install/boot-backup/manifest.json')",
            'pathlib.Path('+repr(str(manifest))+')',1)
        if cloud_pending:
            program=program.replace("'absent' if not pathlib.Path(", "'inert_pending' if not pathlib.Path(",1)
        extra=('    MANIFEST = pathlib.Path('+repr(str(manifest))+')\n'
            '    def trusted_read(path, limit=4194304, sync=False):\n'
            '        return MANIFEST.read_bytes()\n')
        if statement is not None:
            extra+='    def verify_profile(*args, **kwargs):\n'
            extra+=''.join('        '+line+'\n' for line in statement.split('\n'))
        program=program.replace(owned_needle,owned_needle+extra,1)
        before,host_before=tree_snapshot(),host_manifest_state()
        result=launch(program)
        assert tree_snapshot()==before,'owned profile check changed the fixture tree'
        assert host_manifest_state()==host_before,'owned profile check changed the host manifest'
        assert_no_outside_write('owned profile check')
        return result
    def assert_owned_refusal(result,code,detail,label):
        assert result.returncode==78,(label,result.returncode,result.stdout,result.stderr)
        assert result.stdout=='',(label,result.stdout)
        assert result.stderr==owned_json(code,detail)+'\n',(label,result.stderr)
        assert 'Traceback' not in result.stderr and detail in owned_details[code]
        body=json.loads(result.stderr)
        assert body['code']==code and body['detail']==detail and '/' not in body['detail']
        assert 'owned-manifest' not in result.stderr and 'initrd file' not in result.stderr
    def foreign(reason):
        return ("import aegis_auto_foreign_policy as _foreign\n"
            "raise _foreign.ForeignPolicyRefused("+repr(reason)+")")
    proof={'initramfs_network':'absent_verified','initrd_sha256':'ab'*32,'kernel':'fixture',
        'checked_policy_files':3,'boot_profile':'dracut-110-deb-local-v1','network_manager':'absent'}
    admitted=run_owned('active','return '+repr(proof))
    assert admitted.returncode==0 and admitted.stderr=='' and json.loads(admitted.stdout)==proof,(
        admitted.returncode,admitted.stdout,admitted.stderr)
    print('PASS: successful owned verify_profile still admits and prints the proof')
    pending=run_owned('active','return '+repr(proof),cloud_pending=True)
    assert_owned_refusal(pending,'owned_boot_profile_unproved','profile_mismatch','pending residue without native boot comparison')
    joined={**proof,'cloud_inert':{'proven_inert':True,'evidence':{'recurring_barrier':True}}}
    accepted=run_owned('active','return '+repr(joined),cloud_pending=True)
    assert accepted.returncode==0 and json.loads(accepted.stdout)['cloud_inert']==joined['cloud_inert'],(accepted.returncode,accepted.stdout,accepted.stderr)
    for phase in ('removed','rolled_back'):
        refused=run_owned(phase,"raise AssertionError('inactive owner cannot qualify residue')",cloud_pending=True)
        assert refused.returncode==78 and json.loads(refused.stderr)['code']=='cloud_init_switch_root_unverified',refused.stderr
    print('PASS: pending residue needs the complete current owned native boot comparison; inactive owners refuse')

    for phase in ('removed','rolled_back'):
        inactive=run_owned(phase,"raise AssertionError('inactive owner must not call verify_profile')")
        assert inactive.returncode==0,(phase,inactive.returncode,inactive.stdout,inactive.stderr)
        assert json.loads(inactive.stdout)['initramfs_network']=='absent_verified'
        print('PASS: owner phase '+phase+' keeps the stock admission')
    real=run_owned('active',None)
    # The real call is classified from the exception verify_profile actually
    # raises here (no dpkg-query, or an unreviewed version if one exists).
    # Either typed code is a refusal; a traceback or exit 0 is not.
    assert real.returncode==78 and real.stdout=='' and 'Traceback' not in real.stderr,(
        real.returncode,real.stdout,real.stderr)
    real_body=json.loads(real.stderr)
    assert real_body['schema']=='aegis_install_refusal_v1'
    assert real_body['code'] in owned_messages and real_body['detail'] in owned_details[real_body['code']]
    assert real.stderr==owned_json(real_body['code'],real_body['detail'])+'\n'
    print('PASS: real verify_profile refusal is one typed line, exit 78, tree unchanged')
    for reason in (
            'unreviewed dracut version: deny-only','unreviewed dracut: deny-only',
            'unreviewed classic framework','unreviewed classic GNU package version',
            'classic package prerequisites required: coreutils 9.4-3ubuntu6.3, libssl3t64/openssl 3.0.13-0ubuntu3.16',
            'classic builder package versions changed'):
        assert_owned_refusal(run_owned('active',foreign(reason)),
            'owned_boot_package_unreviewed','unreviewed_package_version',reason)
        print('PASS: package-version refusal '+reason)
    profile_cases=(
        (foreign('missing initrd file etc/aegis-initrd-id'),'profile_mismatch'),
        (foreign('untrusted image'),'profile_mismatch'),
        (foreign('initrd policy ownership mismatch'),'profile_mismatch'),
        ("raise FileNotFoundError(2, 'No such file')",'missing_file'),
        ("raise TimeoutError('strict initrd assessment exceeded volume budget')",'assessment_timeout'),
        ("raise OSError(13, 'Permission denied')",'unreadable'),
        ("import errno\nraise OSError(errno.EPERM, 'Operation not permitted')",'unreadable'),
        ("raise subprocess.TimeoutExpired(cmd='dpkg-query', timeout=3)",'command_failed'),
        ("raise ImportError('aegis_initrd_classic')",'verifier_unavailable'),
        ("raise ValueError('classic public source refused /usr/bin/stat: unreviewed classic GNU package version')",
         'profile_mismatch'),
    )
    for statement,detail in profile_cases:
        refused=run_owned('active',statement)
        assert_owned_refusal(refused,'owned_boot_profile_unproved',detail,detail)
        assert '/usr/bin/stat' not in refused.stderr and 'etc/aegis-initrd-id' not in refused.stderr
        print('PASS: profile refusal detail '+detail)
    def assert_programmer_error(result, label):
        # Widening the catch to Exception (review substitution M2) turns these
        # into a typed profile refusal. They must stay an unhandled traceback.
        assert result.returncode not in (0, 78),(label,result.returncode,result.stdout,result.stderr)
        assert 'Traceback' in result.stderr,(label,result.stderr)
        assert 'aegis_install_refusal_v1' not in result.stderr,(label,result.stderr)
        assert 'owned_boot_' not in result.stderr,(label,result.stderr)
    for kind in ('AssertionError','TypeError'):
        assert_programmer_error(run_owned('active',"raise "+kind+"('programmer error')"),'manifest '+kind)
        print('PASS: programmer error '+kind+' stays untyped on the owned manifest path')
    identified=dracut+[('etc/aegis-initrd-id',b'ab'*32,stat.S_IFREG|0o644)]
    image_line='            result=verify_profile(kernel,image,boot=not (len(sys.argv)>2 and sys.argv[2]))\n'
    def run_image(statement):
        assert adapted.count(image_line)==1
        stub=('            def verify_profile(*args, **kwargs):\n'
              +''.join('                '+row+'\n' for row in statement.split('\n'))
              +image_line)
        image.write_bytes(archive(identified));cmdline.write_text('root=LABEL=fixture ro')
        before,host_before=tree_snapshot(),host_manifest_state()
        result=launch(adapted.replace(image_line,stub,1))
        assert tree_snapshot()==before and host_manifest_state()==host_before,(statement,tree_snapshot())
        assert_no_outside_write('in-image '+statement)
        return result
    for kind in ('AssertionError','TypeError'):
        assert_programmer_error(run_image("raise "+kind+"('programmer error')"),'image '+kind)
        print('PASS: programmer error '+kind+' stays untyped on the in-image path')
    read_cases=(
        ("import errno\nraise OSError(errno.EIO, 'Input/output error')",),
        ("import errno\nraise OSError(errno.ENOSPC, 'No space left on device')",),
        ("import errno\nraise OSError(errno.ETIMEDOUT, 'timed out')",),
        ("raise OSError('read failed')",),
    )
    for (statement,) in read_cases:
        refused=run_owned('active',statement)
        assert_owned_refusal(refused,'owned_boot_read_failed','read_failed',statement)
        assert 'Input/output error' not in refused.stderr and 'No space left' not in refused.stderr
        print('PASS: read failure stays a read refusal')
    print('PASS: owned profile checks leave no file outside the fixture')
    # In-image aegis id without an active manifest is the other verify_profile
    # call. Failure stays a refusal; success still returns the proof.
    identified=dracut+[('etc/aegis-initrd-id',b'ab'*32,stat.S_IFREG|0o644)]
    image.write_bytes(archive(identified));cmdline.write_text('root=LABEL=fixture ro')
    before,host_before=tree_snapshot(),host_manifest_state()
    identified_run=launch(adapted)
    assert tree_snapshot()==before and host_manifest_state()==host_before
    assert_no_outside_write('in-image owned id')
    assert identified_run.returncode==78 and identified_run.stdout=='' and 'Traceback' not in identified_run.stderr,(
        identified_run.returncode,identified_run.stdout,identified_run.stderr)
    identified_body=json.loads(identified_run.stderr)
    assert identified_body['code'] in owned_messages
    assert identified_run.stderr==owned_json(identified_body['code'],identified_body['detail'])+'\n'
    print('PASS: in-image owned id without a manifest is a typed verify_profile refusal')
    success_line='            result=verify_profile(kernel,image,boot=not (len(sys.argv)>2 and sys.argv[2]))\n'
    assert adapted.count(success_line)==1
    success_program=adapted.replace(success_line,
        '            def verify_profile(*args, **kwargs):\n                return '+repr(proof)+'\n'+success_line,1)
    image.write_bytes(archive(identified));cmdline.write_text('root=LABEL=fixture ro')
    before=tree_snapshot()
    success_run=launch(success_program)
    assert tree_snapshot()==before
    assert_no_outside_write('in-image success')
    assert success_run.returncode==0 and success_run.stderr=='' and json.loads(success_run.stdout)==proof,(
        success_run.returncode,success_run.stdout,success_run.stderr)
    print('PASS: successful in-image verify_profile still admits')
    installer=(Path(sys.argv[1])/'install.sh').read_text()
    recovery=(Path(sys.argv[1])/'docs/users/linux/recovery.md').read_text()
    guide=(Path(sys.argv[1])/'docs/users/linux/install.md').read_text()
    exit_fn=installer.split('install_exit() {',1)[1].split('\n}',1)[0]
    assert exit_fn.count("printf 'AEGIS_INSTALL_REFUSED phase=%s rc=%s\\n'")==1
    assert installer.count('\n            owned_refusal(error)\n')==2
    for code,(action,message) in owned_messages.items():
        assert installer.count("'"+code+"'")>=1
        assert code in recovery and code in guide and '(exit 78)' in recovery
        assert action in recovery and message in recovery
    print('PASS: owned boot refusal codes are listed in the installer, recovery, and install guide')
    print(f'PASS: {count} boot assessment scenarios; no extraction or host effects')
policy=(Path(sys.argv[1])/'scripts/lib/aegis_initrd_policy.py').read_text()
# Keep the early module-registration guard in the definitions, then replace
# main only before executing the final CLI handler.
head,tail=policy.rsplit("\nif __name__ == '__main__':\n",1)
tail="if __name__ == '__main__':\n"+tail
for kind,message,typed in [
    ('cloud_init_early_network_unverified','network_required: cloud-init present without disable marker: datasource DataSourceNone',True),
    ('cloud_init_disabled_profile_unproved','unknown: unreviewed cloud-init unit layout',True),
    (ValueError,'network_required: cloud-init may use ephemeral DHCP',False),
    (ValueError,'unknown: cloud-init datasource not established',False),
    (ValueError,'network_required: mount or unlock policy',False),
    (OSError,'unknown: modified disabled cloud-init code',False),
]:
    namespace={'__file__':str(Path(sys.argv[1])/'scripts/lib/aegis_initrd_policy.py')}
    exec(compile(head,namespace['__file__'],'exec'),namespace)
    def fail(kind=kind,message=message):
        if isinstance(kind,str): raise namespace['CloudInitRefusal'](kind,message)
        raise kind(message)
    namespace['main']=fail
    namespace['__name__']='__main__'
    stderr=io.StringIO()
    with contextlib.redirect_stderr(stderr):
        try: exec(compile(tail,namespace['__file__'],'exec'),namespace)
        except SystemExit as stop: result=stop.code
    if typed:
        refusal=json.loads(stderr.getvalue())
        assert result==78 and refusal['code']==kind and refusal['detail']==message,(message,result,stderr.getvalue())
        assert stderr.getvalue().strip()==namespace['cloud_init_refusal_json'](namespace['CloudInitRefusal'](kind,message))
    else:
        # Only the typed CloudInitRefusal is typed; plain strings never are.
        assert isinstance(result,str) and result.startswith('AEGIS initrd policy refused: '),(message,result)
print('PASS: 6 initrd-policy typed/generic error routes')
PY

# Keep the relocated native projection regressions on this scheduled contract.
(cd "$ROOT/scripts/tests" && python3 -B -m unittest -v \
  test_initrd_classic_predecessor.NativeClassicExtension \
  test_initrd_classic_predecessor.NativeClassicArchiveStreaming)
