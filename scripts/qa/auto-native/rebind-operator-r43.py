#!/usr/bin/env python3
"""Prepare inert R43 candidates from the reviewed r21 operator templates.

The new product and third-boot recipe still require independent review; this
rebinder never grants it or updates a frozen recipe hash.

Only identity, source paths/SHA and dependent file hashes change. This prepares
inert candidates; it never creates/starts a VM, transfers source or admits a run.
"""
import argparse
import pwd
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess

# Operator-site identity is configuration, never a source literal (public
# export D-09). AEGIS_QA_GUEST_USER names the Lima/KVM guest account (Lima
# mirrors the invoking operator account) and AEGIS_QA_OPERATOR_HOME the
# operator's home (default: the sudo invoker's or the caller's home).
def qa_guest_user():
    user = (os.environ.get('AEGIS_QA_GUEST_USER') or os.environ.get('SUDO_USER')
            or pwd.getpwuid(os.getuid()).pw_name)
    # This value enters generated shell scripts and remote account paths.
    if re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user) is None:
        raise ValueError('invalid_qa_guest_user')
    return user


def qa_operator_home():
    if os.environ.get('AEGIS_QA_OPERATOR_HOME'):
        home = os.environ['AEGIS_QA_OPERATOR_HOME']
    else:
        uid, sudo_uid = os.getuid(), os.environ.get('SUDO_UID', '')
        home = pwd.getpwuid(int(sudo_uid) if uid == 0 and sudo_uid.isdigit() else uid).pw_dir
    # The path enters generated Python source and shell-backed QA bindings.
    if len(home) > 512 or re.fullmatch(
        r'/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}){0,7}',
        home,
    ) is None:
        raise ValueError('invalid_qa_operator_home')
    return home


QA_GUEST_USER = qa_guest_user()
QA_GUEST_HOME = '/home/' + QA_GUEST_USER + '.guest'
QA_HOME = qa_operator_home()

PRODUCT = '06f752157c2055459556b8bf7245006b243ee758'
OLD_SHA = '8376e511b44a87ca08509960c75b8e275ad10469'
OLD_ROOT = '/private/tmp/aegis-r21-operator-candidates-8376e511-r1'
OLD_REPO = '/private/tmp/aegis-reviewer_b-r21-8376e511-20261029'
VM = 'aegis-b02-native39-20261031-r43'
QA = 'scripts/qa/auto-native/'
HERE = Path(__file__).resolve().parent
TEMPLATES = HERE / 'operator-templates-r21'
# Template digests re-bound by CHG-2026-11-16-FLEET-SCRUB-R3 only after the
# machine-checked scrub-equivalence proof of each template against 19419c2c
# (docs/operations/fleet-scrub-r3-equivalence-20261116.json).
FILES = {
 'elf-probe.py': 'ece82e7e4191f00684ee4b74ae80e0b66a73ad048ae012557e517a9a706646b9',
 'free-space-watcher.py': '940e365c6a04c31446fb7139827249f2a8bca7969476b41867eebc3e7db39f82',
 'kit.py': 'be0a991a7b60da5f0dd17a79a9317ce012033285249fd7e13028f6b3d488ddb5',
 'readiness.py': '559694ea6f625b2261d7f902d5fba1abddec54f94ee5c4fcb823c51153dd6117',
 'retainer.py': '4f4a103419b9d6b660c921c1ee6151dfd07f82679fa46a8e753fcfaea337cfab',
 'stage-floor-builder.py': 'c2b5fbb992bddcee8fee1b8cc583c8bfca2460c677355f66c4e324539d78b40d',
 'start-prep-builder.py': '9ab855a03364d9fd40030fac7246dccc9ee9a4e72ccf9037eb8190712ff18ae9',
 'vm-create.py': '347152543817c872e7cad20a948923762e6ca9bd3962b1b54fdb4fe4c2b4a25d',
}
ALLOWED = {QA + name for name in ('rebind-operator-r43.py', 'test-rebind-operator-r43.py',
           'prevm-kit-gate-r10.py', 'test-prevm-kit-gate-r10.py',
           'run-local-preadmission-r10.py', 'test_local_preadmission_r10.py')}
ALLOWED.add('scripts/security/run-installer-auto-native-ci-r10.py')
# Only independently approved hash/receipt renewal may follow the product anchor.
ALLOWED |= {QA+name for name in ('renew-pins-r10.py','compiled-list-controls-r10.py',
    'source-composition-r10.json','cohort-source-binding-r10.json','recipe-source-custody-r10.json')}
ALLOWED.add('scripts/security/installer-auto-native-selection-r10.json')
# Source-reviewed passive distinct-code QA; neither file is a native product.
ALLOWED |= {'scripts/qa/linux-passive-distinct-r43.py',
            'scripts/qa/linux-passive-package-cycle-r43.sh'}
# Source-reviewed isolated outage behavior controls; no native product change.
ALLOWED |= {'scripts/qa/test-linux-full-outage-r43.py',
            'scripts/qa/run-linux-full-outage-fixture-r43.py'}
# Independently reviewed isolated PID1 source-format observation only.
ALLOWED |= {'scripts/qa/r43-transient-capture-host.py',
            'scripts/qa/r43-transient-capture-guest.py'}
# These execution-only QA operators do not alter the native product/recipe.
ALLOWED |= {'scripts/qa/fleet-native-cache-reclaim.py',
            'scripts/qa/fleet-native-abi-stop.py',
            'scripts/qa/fleet-cold-disk-archive.py',
            'scripts/qa/test-fleet-cold-disk-archive.py'}
ALLOWED |= {QA + 'operator-templates-r21/' + name for name in FILES}
ALLOWED |= {QA+name for name in ('initrd-normal-boot-guest-r43.py', 'initrd-normal-boot-profile-r43.py', 'rebind-operator-r43.py', 'run-initrd-normal-boot-r43.py', 'test-initrd-normal-boot-guest-r43.py', 'test-initrd-normal-boot-profile-r43.py', 'test-rebind-operator-r43.py', 'test-run-initrd-normal-boot-r43.py', 'test-product-cardinality-r43.py')}
ALLOWED |= {QA+'run-local-batch-observer.py',QA+'test-local-batch-observer.py',
            QA+'cloud-init-marker-profile-r21.py',QA+'test-cloud-init-marker-profile-r21.py',
            QA+'validate-cohort-r10.py'}
ALLOWED |= {'scripts/qa/' + name for name in ('linux-active-full-guest-r43.py', 'linux-active-full-cycle-r43.py', 'linux-active-preparation-r43.py', 'linux-full-active-cycle-r43.py', 'check-installed-full-artifact-pins-r43.py', 'test-installed-full-artifact-pins-r43.py', 'test-installed-full-runtime-actors-r43.py')}
ALLOWED |= {'artifacts/testing/2026-10-31/B02-relative-endpoint-component-r3/independent-review.json', 'artifacts/testing/2026-10-31/B02-relative-endpoint-component-r3/installed-failure.json', 'artifacts/testing/2026-10-31/B02-relative-endpoint-component-r3/root-component-summary.json'}
STABLE = ('cloud-init-marker-profile-r21.py', 'cloud-init-marker-guest-r21.py',
          'marker-profile-r21')


def need(condition, reason):
 if not condition: raise ValueError(reason)


def sha(raw): return hashlib.sha256(raw).hexdigest()


def git(root, *args):
 return subprocess.check_output(['git', '-C', str(root), *args], timeout=30)


def verify_source(head, repo):
 need(re.fullmatch(r'[0-9a-f]{40}', head), 'exact_source_sha_required')
 need(repo == Path('/private/tmp/aegis-reviewer_a-r43-' + head[:8] + '-20261031'),
      'exact_detached_r43_path_required')
 need(git(repo, 'rev-parse', 'HEAD').decode().strip() == head and
      not git(repo, 'status', '--porcelain'), 'clean_exact_r43_source_required')
 need(git(repo, 'rev-parse', '--abbrev-ref', 'HEAD').decode().strip() == 'HEAD',
      'detached_r43_source_required')
 need(subprocess.run(['git', '-C', str(repo), 'merge-base', '--is-ancestor', PRODUCT, head],
                     timeout=30, capture_output=True).returncode == 0,
      'fixed_r43_product_ancestor_required')
 need((repo / (QA+'rebind-operator-r43.py')).read_bytes() == Path(__file__).read_bytes(),
      'committed_rebinder_source_required')
 changed=set(git(repo, 'diff', '--name-only', PRODUCT, head).decode().splitlines())
 need(all(name.startswith('docs/') or name in ALLOWED for name in changed),
      'r43_product_changed_outside_reviewed_operator_batch')
 boundary=(repo / (QA + 'run-local-preadmission-r10.py')).read_text()
 controller=(repo / 'scripts/security/run-installer-auto-native-ci-r10.py').read_text()
 need("EXACT_VM = '" + VM + "'" in boundary and
      "record.get('vm') != '" + VM + "'" in controller and
      'aegis-b02-native39-20261029-r21' not in boundary + controller,
      'fresh_r43_boundary_required')
 return sorted(changed)


def load_templates(directory=TEMPLATES):
 output={}
 for name, digest in FILES.items():
  path=directory/name;info=path.lstat()
  need(stat.S_ISREG(info.st_mode) and not path.is_symlink() and info.st_nlink == 1,
       'regular_template_required:' + name)
  raw=path.read_bytes();need(sha(raw) == digest, 'reviewed_template_changed:' + name)
  output[name]=raw
 return output


def build(head, repo, output, templates=None):
 need(re.fullmatch(r'[0-9a-f]{40}', head) and head != OLD_SHA, 'fresh_source_sha_required')
 texts={}
 for name, raw in (load_templates() if templates is None else templates).items():
  need(name in FILES and sha(raw)==FILES[name], 'reviewed_template_changed:' + name)
  text=raw.decode()
  for index, stable in enumerate(STABLE):
   sentinel='__AEGIS_R43_STABLE_' + str(index) + '__'
   need(sentinel not in text, 'ambiguous_stable_sentinel')
   text=text.replace(stable,sentinel)
  for old,new in ((OLD_ROOT,str(output)),(OLD_REPO,str(repo)),(OLD_SHA,head),
                  (OLD_SHA[:8],head[:8]),('aegis-b02-native39-20261029-r21',VM),('r21','r43')):
   text=text.replace(old,new)
  for index, stable in enumerate(STABLE):text=text.replace('__AEGIS_R43_STABLE_'+str(index)+'__',stable)
  need(not any(old in text for old in (OLD_SHA,OLD_ROOT,OLD_REPO,
       'aegis-b02-native39-20261029-r21')), 'old_attempt_identity_remains:' + name)
  texts[name]=text
 need(set(texts)==set(FILES), 'complete_operator_set_required')
 # The reviewed r10 floor wrapper used the canonical checkout. Bind its
 # generated REPO as well as the builder's own REPO before any stage runs.
 marker='for before, after in ((OLD_ROOT, str(root)),'
 replacement=("for before, after in ((\"REPO = Path('" + QA_HOME + "/Documents/Projects/Aegis')\",\n"
              "                          \"REPO = Path(\" + repr(str(REPO)) + \")\"),\n"
              "                         (OLD_ROOT, str(root)),")
 need(texts['stage-floor-builder.py'].count(marker)==1, 'stage_repo_binding_shape_changed')
 texts['stage-floor-builder.py']=texts['stage-floor-builder.py'].replace(marker,replacement)
 floor_marker='    if OLD_ROOT in text or OLD_SOURCE in text:'
 floor_insert=("    provision_old = \"'provision': 150\"\n"
               "    if text.count(provision_old) != 1:\n"
               "        raise RuntimeError('reviewed_provision_bound_shape_changed')\n"
               "    text = text.replace(provision_old, \"'provision': 480\")\n"
               + floor_marker)
 need(texts['stage-floor-builder.py'].count(floor_marker)==1, 'provision_floor_builder_shape_changed')
 texts['stage-floor-builder.py']=texts['stage-floor-builder.py'].replace(floor_marker,floor_insert)
 builder=sha(texts['start-prep-builder.py'].encode())
 retainer=texts['retainer.py'];old=FILES['start-prep-builder.py']
 need(retainer.count(old)==1,'builder_pin_shape_changed')
 texts['retainer.py']=retainer.replace(old,builder)
 retained=sha(texts['retainer.py'].encode())
 for name in ('readiness.py','elf-probe.py'):
  for old,new in ((FILES['start-prep-builder.py'],builder),(FILES['retainer.py'],retained)):
   need(texts[name].count(old)==1,'dependent_pin_shape_changed:'+name)
   texts[name]=texts[name].replace(old,new)
 for old in FILES.values():need(not any(old in text for text in texts.values()),'stale_template_pin_remains')
 # These exact inherited guards may never disappear during identity rebinding.
 for name, conditions in {
  'vm-create.py': ('MIN_BEFORE = 47185920 * 1024','STOP_DURING = 31 * 1024**3',
                   'HARD_FLOOR = 30 * 1024**3','GATE_MAX_AGE = 12 * 3600','def gate_admission(path):'),
  'kit.py': ('MIN_FREE = 32 * 1024**3','MAX_KIT_BYTES = 128 * 1024**2'),
  'readiness.py': ('def guest_trusted_source_probe(boundary, roster):','def guest_kernel_probe(boundary):',
                   "['require_stage_profile'](ROOT)"),
  'stage-floor-builder.py': ("raise RuntimeError('guest_kernel_probe_required')",
                           "raise RuntimeError('guest_elf_probe_required')", "['require_stage_profile'](ROOT)"),
  'elf-probe.py': ('ELF_TESTS = 8\n',),
 }.items():
  for condition in conditions:need(condition in texts[name],'inherited_guard_missing:'+name)
 tree=ast.parse(texts['stage-floor-builder.py'])
 probe=next(ast.literal_eval(node.value) for node in tree.body if isinstance(node,ast.Assign)
            and any(isinstance(t,ast.Name) and t.id=='PROBE_AFTER' for t in node.targets))
 need(probe.count("['require_stage_profile'](ROOT)")==1 and
      probe.index('require_stage_profile')<probe.index('guest_trusted_source_probe'),
      'marker_proof_must_precede_stage_probes')
 for name,text in texts.items():compile(text,str(output/name),'exec')
 return texts


def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--source-sha',required=True)
 parser.add_argument('--write',action='store_true')
 args=parser.parse_args();head=args.source_sha
 repo=Path('/private/tmp/aegis-reviewer_a-r43-'+head[:8]+'-20261031')
 changed=verify_source(head,repo)
 output=Path('/private/tmp/aegis-r43-operator-candidates-'+head[:8]+'-r1')
 need(not output.exists() and not output.is_symlink(),'unique_r43_output_required')
 texts=build(head,repo,output)
 if args.write:
  output.mkdir(mode=0o700)
  for name,text in texts.items():
   fd=os.open(output/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
   with os.fdopen(fd,'wb') as stream:
    stream.write(text.encode());stream.flush();os.fsync(stream.fileno())
  directory=os.open(output,os.O_RDONLY|os.O_DIRECTORY);os.fsync(directory);os.close(directory)
 print(json.dumps({'schema':'aegis_r43_operator_rebind_v1','status':'candidates_not_executed',
   'source_sha':head,'product_source':PRODUCT,'template_source':OLD_SHA,'vm':VM,
   'repo':str(repo),'output':str(output),'source_diff':changed,
   'input_sha256':FILES,'candidate_sha256':{n:sha(t.encode()) for n,t in texts.items()},
   'native_execution':False,'release_acceptance':False,'independent_review_required':True},sort_keys=True))


if __name__=='__main__':main()
