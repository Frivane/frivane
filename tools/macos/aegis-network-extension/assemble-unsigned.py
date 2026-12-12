#!/usr/bin/env python3
"""Assemble unsigned app/systemextension from independently built binaries.
Does not compile, sign, install, inspect profiles, alter trust or request approval.
--product assembles only the two product roles (host app + PacketTunnel
system extension) with an explicit CFBundleVersion; diagnostic helper/child
staging is refused there. B-06 macOS LAN gateway: --gateway-helper-binary
(product mode only) adds the root helper daemon as
Contents/MacOS/aegis-gateway-helper and its SMAppService launchd plist
Contents/Library/LaunchDaemons/dev.aegis.macos.Gateway.plist; without it the
bundle is unchanged. --provision-dylib together with both own-server
packages and --own-server-pub (one set, or none) places
Contents/Frameworks/libaegis_provision.dylib and the Resources the Own Server
window loads. Signing inputs for product mode are the committed
packaging/entitlements files, so no review entitlement files are written.
"""
import argparse, pathlib, plistlib, re, hashlib, json, runpy
qa_composition = runpy.run_path(str(pathlib.Path(__file__).resolve().parents[3] / 'scripts/lib/qa_wire_inventory.py'))
LEGAL_PINS = {
    'THIRD-PARTY-NOTICES': 'bc06f103433edd7bf2c0d778f3eac7631475d1ac11fb53c1226730729e9229b4',
    'NOTICE': 'acb0c23d8a21c172bb168005fa805b77d2f66e309f14ea67c33cc9fc3a513589',
    'LICENSE-MIT': 'bdb914c4ba714c6509046bf116dddb9b2ec0073db5b1db68ef1588baf7a3294b',
    'LICENSE-APACHE': 'a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2',
    'LICENSE-LIBVPX': '8267348d5af1262c11d1a08de2f5afc77457755f1ac658627dd9acf71011d615',
    'PATENTS-LIBVPX': 'cc3273e0694ea5896145e0677699b53471b03ea43021ddc50e7923fbb9f5023c',
}
# The product app icon (resources/AppIcon.icns, built from
# assets/branding/frivane-mark.svg with sips + iconutil) at its reviewed bytes.
APP_ICON_SHA256 = '3e4acbd7425b0cc5782e76d7e597f672d0d32456e7f4f8a99dd8b305685137d7'
p=argparse.ArgumentParser()
for n in ('output','host_binary','provider_binary','app_id','provider_id','app_group','team_id'):
    p.add_argument('--'+n.replace('_','-'),required=True)
p.add_argument('--helper-binary')
p.add_argument('--child-binary')
p.add_argument('--gateway-helper-binary')
p.add_argument('--provision-dylib')
p.add_argument('--own-server-x86_64')
p.add_argument('--own-server-aarch64')
p.add_argument('--own-server-pub')
p.add_argument('--product',action='store_true')
p.add_argument('--bundle-version')
p.add_argument('--short-version')
a=p.parse_args()
if a.product and (a.helper_binary or a.child_binary):
    raise SystemExit('product mode packages host and provider only; diagnostic helper/child are excluded')
if a.gateway_helper_binary and not a.product:
    raise SystemExit('the gateway helper is a product role: --product required')
own_server=(a.provision_dylib,a.own_server_x86_64,a.own_server_aarch64,a.own_server_pub)
if any(own_server) and not all(own_server):
    raise SystemExit('provision dylib, both own-server packages and own-server.pub are one set')
if any(own_server) and not a.product:
    raise SystemExit('the own-server bundle is a product role: --product required')
if a.product and not (a.bundle_version and a.short_version):
    raise SystemExit('product mode requires explicit --bundle-version and --short-version')
bundle_version=a.bundle_version or '1'
short_version=a.short_version or '0.1.0'
# CFBundleVersion: one to three period-separated non-negative integers.
if not re.fullmatch(r'[1-9][0-9]{0,8}(\.(0|[1-9][0-9]{0,8})){0,2}',bundle_version):
    raise SystemExit('invalid CFBundleVersion')
if not re.fullmatch(r'(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){0,2}',short_version):
    raise SystemExit('invalid CFBundleShortVersionString')
staged=bool(a.helper_binary or a.child_binary)
if staged and not (a.helper_binary and a.child_binary):
    raise SystemExit('helper and child binaries must be staged together')
helper_id='dev.aegis.macos.ObserveHelper'
child_id='dev.aegis.macos.ObserveChild'
if (staged or a.product) and (a.app_id!='dev.aegis.macos' or
        a.provider_id!='dev.aegis.macos.PacketTunnel' or
        a.app_group!='group.ABCDE12345.dev.aegis.macos' or
        a.team_id!='ABCDE12345'):
    raise SystemExit('staged helper/child and product mode require exact reviewed Aegis identities')
for ident in (a.app_id,a.provider_id,a.app_group):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{2,180}',ident):raise SystemExit('invalid bundle/group identifier')
if not re.fullmatch(r'[A-Z0-9]{10}',a.team_id):raise SystemExit('invalid team identifier')
if a.app_id==a.provider_id or not a.provider_id.startswith(a.app_id+'.'):raise SystemExit('provider must be distinct child bundle ID')
# Apple Developer prefixes App Group identifiers with "group.". Keep the
# namespace bound to the exact supplied signing team for the Mach service.
if not a.app_group.startswith('group.'+a.team_id+'.'):raise SystemExit('macOS systemextension app group must use group.<team-id>. prefix')
# Review the actual signing inputs in product mode, never generated substitutes.
# This supplements (does not replace) the pipeline's exact entitlement/profile
# and signature checks. Review-only assembly still emits unsigned input files.
role_entitlements={}
for role,ident in (('host',a.app_id),('provider',a.provider_id)):
    if a.product:
        source=pathlib.Path(__file__).resolve().parent/'packaging/entitlements'/f'{role}.entitlements'
        if source.is_symlink() or not source.is_file():
            raise SystemExit('Mach service entitlement review: missing or linked '+role)
        d=plistlib.loads(source.read_bytes())
    else:
        d={'com.apple.application-identifier':a.team_id+'.'+ident,
           'com.apple.developer.team-identifier':a.team_id,
           'com.apple.developer.networking.networkextension':['content-filter-provider-systemextension','packet-tunnel-provider-systemextension'],
           'com.apple.security.application-groups':[a.app_group]}
        if role=='host':d['com.apple.developer.system-extension.install']=True
    expected={'com.apple.application-identifier':a.team_id+'.'+ident,
              'com.apple.developer.team-identifier':a.team_id,
              'com.apple.security.application-groups':[a.app_group],
              'com.apple.developer.networking.networkextension':['content-filter-provider-systemextension','packet-tunnel-provider-systemextension']}
    for key,value in expected.items():
        if d.get(key)!=value:
            raise SystemExit('Mach service entitlement review: '+role+' '+key+' mismatch')
    role_entitlements[role]=d

# One name per build: macOS registers the job of a replacing extension before
# the replaced one is gone, and launchd gives a name to only one job.
mach_service=a.app_group+'.packet-tunnel.'+bundle_version

def review_mach_service(info):
    network=info.get('NetworkExtension')
    service=network.get('NEMachServiceName') if isinstance(network,dict) else None
    if (not isinstance(service,str) or service!=mach_service
            or not re.fullmatch(r'group\.[A-Z0-9]{10}(\.[A-Za-z0-9-]+)+',service)
            or 'NEMachServiceName' in info):
        raise SystemExit('NetworkExtension.NEMachServiceName missing, misplaced or invalid')
    for role,d in role_entitlements.items():
        if not any(service.startswith(group+'.') for group in d['com.apple.security.application-groups']):
            raise SystemExit('Mach service entitlement review: '+role+' service outside App Group')

inputs=[]
gateway=bool(a.gateway_helper_binary)
for name in (a.host_binary,a.provider_binary,*(([a.helper_binary,a.child_binary]) if staged else []),
             *([a.gateway_helper_binary] if gateway else [])):
    f=pathlib.Path(name)
    if not f.is_absolute() or f.is_symlink() or not f.is_file():raise SystemExit('absolute regular built binary required')
    if f.stat().st_size > 200*1024*1024:raise SystemExit('binary too large')
    raw=f.read_bytes()
    qa_composition['check_blob'](f.name, raw)
    if len(raw) > 200*1024*1024:raise SystemExit('binary too large')
    if raw[:4] not in (b'\xcf\xfa\xed\xfe',b'\xfe\xed\xfa\xcf',b'\xca\xfe\xba\xbe',b'\xbe\xba\xfe\xca'):
        raise SystemExit('native Mach-O binary required')
    # Hash and copy the same captured bytes; never reopen a path after check.
    inputs.append((hashlib.sha256(raw).hexdigest(),raw))
gateway_bytes=inputs[-1][1] if gateway else None
provision_bytes=None
if a.provision_dylib:
    f=pathlib.Path(a.provision_dylib)
    if not f.is_absolute() or f.is_symlink() or not f.is_file():raise SystemExit('absolute regular built binary required')
    if f.stat().st_size > 200*1024*1024:raise SystemExit('binary too large')
    raw=f.read_bytes()
    qa_composition['check_blob'](f.name, raw)
    if len(raw) > 200*1024*1024:raise SystemExit('binary too large')
    if raw[:4] not in (b'\xcf\xfa\xed\xfe',b'\xfe\xed\xfa\xcf',b'\xca\xfe\xba\xbe',b'\xbe\xba\xfe\xca'):
        raise SystemExit('native Mach-O binary required')
    inputs.append((hashlib.sha256(raw).hexdigest(),raw))
    provision_bytes=raw
def read_sealed(name,label,limit):
    f=pathlib.Path(name)
    if not f.is_absolute() or f.is_symlink() or not f.is_file():
        raise SystemExit('absolute regular file required: '+label)
    raw=f.read_bytes()
    if not raw or len(raw)>limit:raise SystemExit(label+' empty or too large')
    qa_composition['check_blob'](f.name, raw)
    return raw
own_packages=None
if a.own_server_x86_64:
    packages=(read_sealed(a.own_server_x86_64,'own-server-x86_64',64*1024*1024),
              read_sealed(a.own_server_aarch64,'own-server-aarch64',64*1024*1024))
    if any(not raw.startswith(b'AEGISOWN1\n') for raw in packages):
        raise SystemExit('own-server package must start with AEGISOWN1')
    pub=read_sealed(a.own_server_pub,'own-server.pub',80).strip()
    if not re.fullmatch(rb'[0-9a-fA-F]{64}',pub):
        raise SystemExit('own-server.pub must be a 32-byte hex key')
    own_packages=(packages[0],packages[1],pub)
# Read the exact committed legal source bytes before opening the output. The
# notices are a reviewed Cargo graph superset, not a complete native SBOM.
# The pinned libvpx text covers the optional native VP8 dependency; it does
# not prove the native archive was linked into a particular provider binary.
root=pathlib.Path(__file__).resolve().parents[3]
legal=[]
if a.product:
    for name,want in LEGAL_PINS.items():
        source=(pathlib.Path(__file__).resolve().parent/'legal'/name
                if name in ('LICENSE-LIBVPX', 'PATENTS-LIBVPX') else root/name)
        if source.is_symlink() or not source.is_file():
            raise SystemExit('pinned legal source missing or linked')
        raw=source.read_bytes()
        if len(raw)>2*1024*1024 or hashlib.sha256(raw).hexdigest()!=want:
            raise SystemExit('pinned legal source differs from reviewed bytes')
        legal.append((name,want,raw))
app_icon=None
if a.product:
    source=pathlib.Path(__file__).resolve().parent/'resources/AppIcon.icns'
    if source.is_symlink() or not source.is_file():
        raise SystemExit('pinned app icon missing or linked')
    app_icon=source.read_bytes()
    if len(app_icon)>4*1024*1024 or hashlib.sha256(app_icon).hexdigest()!=APP_ICON_SHA256:
        raise SystemExit('pinned app icon differs from reviewed bytes')
out=pathlib.Path(a.output)
if not out.is_absolute():raise SystemExit('absolute fresh output required')
out.mkdir(mode=0o700,exist_ok=False)
app=out/'Frivane.app';ext=app/'Contents/Library/SystemExtensions'/f'{a.provider_id}.systemextension'
for bundle,binary,exe,ident,kind in ((app,inputs[0][1],'aegis-ne-host',a.app_id,'APPL'),(ext,inputs[1][1],'aegis-ne-provider',a.provider_id,'SYSX')):
    (bundle/'Contents/MacOS').mkdir(parents=True,exist_ok=False)
    target=bundle/'Contents/MacOS'/exe;target.write_bytes(binary);target.chmod(0o755)
    info={'CFBundleExecutable':exe,'CFBundleIdentifier':ident,'CFBundleName':'Frivane','CFBundleDisplayName':'Frivane','CFBundleVersion':bundle_version,'CFBundleShortVersionString':short_version,'CFBundlePackageType':kind,'LSMinimumSystemVersion':'14.4'}
    # S20b: the same system extension also serves the packet filter (one
    # process for both providers; NEFilterManager names this bundle id).
    if kind=='SYSX':info['NetworkExtension']={'NEMachServiceName':mach_service,'NEProviderClasses':{
        'com.apple.networkextension.packet-tunnel':'AegisPacketTunnelProvider',
        'com.apple.networkextension.filter-packet':'AegisFilterPacketProvider'}}
    # sysextd refuses a network_extension-category system extension without it.
    if kind=='SYSX':info['NSSystemExtensionUsageDescription']='Frivane uses this network extension to send your traffic through your Frivane relay and, while the tunnel runs, to stop traffic from leaving outside it.'
    # v39: the containing app opened from Finder is a menu-bar app (no Dock
    # icon, no app menu); its CLI verbs are unchanged.
    if kind=='APPL':info['LSUIElement']=True
    # v45: the menu is English (base), Spanish or Russian, chosen in code from
    # the system language; declaring them lets macOS show its own panels (the
    # invitation file picker, alert buttons it adds) in those languages too.
    if kind=='APPL':info['CFBundleDevelopmentRegion']='en';info['CFBundleLocalizations']=['en','es','ru']
    # Finder, Launchpad, Login Items and the system extension approval panels
    # show this icon; the menu-bar item uses the embedded Frivane template.
    if kind=='APPL' and app_icon is not None:info['CFBundleIconFile']='AppIcon'
    (bundle/'Contents/Info.plist').write_bytes(plistlib.dumps(info,sort_keys=True))
    if kind=='SYSX':review_mach_service(plistlib.loads((bundle/'Contents/Info.plist').read_bytes()))
# B-06 macOS LAN gateway: the root helper daemon SMAppService registers
# (BundleProgram relative to the app; MachServices is the helper's XPC
# listener; AssociatedBundleIdentifiers names the app in Login Items).
GATEWAY_LABEL='dev.aegis.macos.Gateway'
GATEWAY_EXE='aegis-gateway-helper'
if gateway:
    target=app/'Contents/MacOS'/GATEWAY_EXE
    target.write_bytes(gateway_bytes);target.chmod(0o755)
    daemons=app/'Contents/Library/LaunchDaemons'
    daemons.mkdir(parents=True,exist_ok=False)
    plist={'Label':GATEWAY_LABEL,
           'BundleProgram':'Contents/MacOS/'+GATEWAY_EXE,
           'MachServices':{GATEWAY_LABEL:True},
           'AssociatedBundleIdentifiers':[a.app_id],
           'RunAtLoad':True,
           'KeepAlive':True,
           'ProcessType':'Interactive'}
    (daemons/(GATEWAY_LABEL+'.plist')).write_bytes(plistlib.dumps(plist,sort_keys=True))
if provision_bytes is not None:
    frameworks=app/'Contents/Frameworks'
    frameworks.mkdir(parents=True,exist_ok=False)
    target=frameworks/'libaegis_provision.dylib'
    target.write_bytes(provision_bytes);target.chmod(0o755)
if own_packages is not None:
    resources=app/'Contents/Resources'
    resources.mkdir(parents=True,exist_ok=True)
    for name,raw,mode in (('own-server-x86_64.aegis',own_packages[0],0o644),
                          ('own-server-aarch64.aegis',own_packages[1],0o644),
                          ('own-server.pub',own_packages[2]+b'\n',0o644)):
        target=resources/name
        target.write_bytes(raw);target.chmod(mode)
if a.product:
    icon=app/'Contents/Resources/AppIcon.icns'
    icon.parent.mkdir(parents=True,exist_ok=True)
    icon.write_bytes(app_icon);icon.chmod(0o644)
    if hashlib.sha256(icon.read_bytes()).hexdigest()!=APP_ICON_SHA256:
        raise SystemExit('app icon readback differs')
    legal_dir=app/'Contents/Resources/Legal'
    legal_dir.mkdir(parents=True,exist_ok=False)
    for name,want,raw in legal:
        target=legal_dir/name
        target.write_bytes(raw)
        if hashlib.sha256(target.read_bytes()).hexdigest()!=want:
            raise SystemExit('legal resource readback differs')
if staged:
    helpers=app/'Contents/Library/Helpers'
    for ident,binary,exe in ((helper_id,inputs[2][1],'aegis-ne-observe-helper'),
                             (child_id,inputs[3][1],'aegis-ne-observe-child')):
        bundle=helpers/f'{ident}.app'
        (bundle/'Contents/MacOS').mkdir(parents=True,exist_ok=False)
        target=bundle/'Contents/MacOS'/exe
        target.write_bytes(binary);target.chmod(0o755)
        info={'CFBundleExecutable':exe,'CFBundleIdentifier':ident,
              'CFBundleName':ident.rsplit('.',1)[-1],
              'CFBundleVersion':'1','CFBundleShortVersionString':'0.1.0',
              'CFBundlePackageType':'APPL','LSMinimumSystemVersion':'14.4',
              'LSBackgroundOnly':True}
        (bundle/'Contents/Info.plist').write_bytes(plistlib.dumps(info,sort_keys=True))
# Review inputs only: these are not applied entitlements or signed profiles.
for name,host in (() if a.product else (('host.entitlements',True),('provider.entitlements',False))):
    d=role_entitlements['host' if host else 'provider']
    (out/name).write_bytes(plistlib.dumps(d,sort_keys=True))
if staged:
    for ident,name in ((helper_id,'helper.entitlements'),(child_id,'child.entitlements')):
        d={'com.apple.application-identifier':a.team_id+'.'+ident,
           'com.apple.developer.team-identifier':a.team_id,
           'com.apple.security.application-groups':[a.app_group]}
        (out/name).write_bytes(plistlib.dumps(d,sort_keys=True))
    profile_paths={
        a.app_id:'Frivane.app/Contents/embedded.provisionprofile',
        a.provider_id:f'Frivane.app/Contents/Library/SystemExtensions/{a.provider_id}.systemextension/Contents/embedded.provisionprofile',
        helper_id:f'Frivane.app/Contents/Library/Helpers/{helper_id}.app/Contents/embedded.provisionprofile',
        child_id:f'Frivane.app/Contents/Library/Helpers/{child_id}.app/Contents/embedded.provisionprofile',
    }
    (out/'profiles-expected.json').write_text(json.dumps({
        'schema':1,'profiles_included':False,'expected_embedded_paths':profile_paths,
    },sort_keys=True,indent=2)+'\n')
manifest={'schema':1,'signed':False,'installed':False,'native_acceptance':False,
          'runtime_observed':False,'inputs_sha256':[h for h,_ in inputs]}
if a.product:
    manifest.update({'product_mode':True,'roles':[a.app_id,a.provider_id],
                     'bundle_version':bundle_version,'short_version':short_version,
                     'profiles_included':False,'entitlements':'committed packaging/entitlements',
                     'legal_resources':{name:sha for name,sha,_ in legal},
                     'legal_scope':'reviewed Cargo graph superset; native/system completeness pending'})
    if gateway:
        manifest.update({'roles':[a.app_id,a.provider_id,'dev.aegis.macos.Gateway'],
                         'gateway_helper':True,'gateway_registered':False})
    if own_packages is not None:
        manifest.update({'own_server':True,
                         'provision_dylib':'Contents/Frameworks/libaegis_provision.dylib',
                         'own_server_pub':own_packages[2].decode()})
if staged:
    manifest.update({'helper_child_staged':True,'profiles_included':False,
                     'xpc_service_registered':False,'child_ready':False})
# No factory claim: the assembler only checks Mach-O magic and hashes inputs,
# so it cannot state whether a provider registers FACTORY (S07+ source does).
(out/'assembly.json').write_text(json.dumps(manifest,indent=2)+'\n')
