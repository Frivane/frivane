#!/usr/bin/env python3
"""Pre-VM contract: the AUTO compiler admits exactly the shipped installer guard hooks.

r16 #36: since d0b9bc24 install.sh writes the client guard drop-in with
"After=aegis-device-egress-guard.service ufw.service", but the Rust AUTO
policy compiler recognized only the older hook, so full-wide-tun
BindRuntimeService refused on a fresh install. The Linux-only Rust tests
cannot run on the macOS gate host, so this host suite evaluates the same
sources directly, without building or executing them:

- install.sh: the one client heredoc (selected by its target path) rendered
  with the state and helper paths and the startup timeouts install.sh
  itself sets;
- the Rust installer-hook format! literal (only the \\n escape and the
  {timeout}, {after}, {DEVICE_GUARD_STATE} and {DEVICE_GUARD_HELPER}
  placeholders, each from its exact const) for every INSTALLER_GUARD_AFTER
  value, or the single legacy literal on older sources;
- the controller's native_guard_dropin_expected() and both recognizer
  sites, and the BindRuntimeService step lists in Rust and Python.

It requires install.sh(60) == native_guard_dropin_expected() == the newest
Rust generation, the Rust generation set to be exactly the five actually
shipped old/UFW/late-capture/privileged/pre-NET_RAW/current hooks at 60 and
at 180, exact-byte recognition at both call sites and identical
closed step lists. Option B: the owned AUTO hook keeps the installer's
ufw.service ordering; OWNED_GUARD_AFTER must list exactly the previous owned
After= and the newest (equal to the newest installer value), publication must
render only the newest, and both sites must recognize every owned generation
by exact bytes. Read-only; no Linux, network, root or Rust toolchain.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import runpy
import sys

SCHEMA = 'aegis_auto_bind_runtime_policy_contract_v1'
INSTALLER = 'install.sh'
POLICY = 'aegis-client/src/profile_auto_unit_policy.rs'
BACKEND = 'aegis-client/src/profile_auto_backend.rs'
COORDINATOR = 'scripts/lib/aegis_installer_auto_v2.py'
CONTROLLER = 'scripts/security/run-installer-auto-native-ci-r10.py'
# Exact prior, late-capture, pre-NET_RAW and current privileged-hook templates.
# Only the prior two-hook form predates UFW ordering; later shapes never did.
SHIPPED = {
    60: {'9bc83b8e51b70c7fff7b792f29476946f6e54fc5e4eda9c7395edbda3928c008',
         '0c75e102d2332066176d8ddb0a9443eea95e1080c986df39b1fe2afa09f526a5',
         '794607b6b65db845792780bfa35be2ed291923f3e63c74fa81ef293619892c5c',
         'f3ea88368ebdae2eeb4704edbac72f0f4a2df2090cb72a9e4606110941738d6f',
         'b249b522e8c7492f05d0d957b3e56a1a86e6548c08a3cd99f45765ce9cc99de5'},
    180: {'9a3ce13d900d42a328f16dce26621f055e6258c51b0abce46cf3f8d9407b7b11',
         '96722f423b53e78a22f6fbb5971e00b68cd6f73424a29f8b5c470acbe99f7869',
         '6563b6a6715a9c93437b02dad2fb15a327c58ac90d50c79e893c657e5f8dbfea',
         '42db16bee0c645b87a042d5b0bf168022b11ee900835d4763465c505da982c5b',
         '59c3fdf49ac80a347e992dbf698633c3609dc8ca53dcf023e1fc4fc6c872d5ec'},
}
CURRENT = {60: 'b249b522e8c7492f05d0d957b3e56a1a86e6548c08a3cd99f45765ce9cc99de5',
           180: '59c3fdf49ac80a347e992dbf698633c3609dc8ca53dcf023e1fc4fc6c872d5ec'}
TARGET = '"${SYSTEMD_DIR}/aegis-client.service.d/30-device-egress-guard.conf"'
STEP_COUNT = 43


class Refused(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exactly_one(found, code):
    need(len(found) == 1, code)
    return found[0]


def install_sh_renders(text):
    """{timeout: bytes} exactly as install.sh writes the client guard hook."""
    start = text.find('\ninstall_device_egress_guard_units() {\n')
    need(start >= 0, 'installer_guard_function_missing')
    function = text[start + 1:]
    end = function.find('\n}\n')
    need(end > 0, 'installer_guard_function_end_missing')
    function = function[:end]
    lines = function.split('\n')
    state = exactly_one([line.strip()[len('[[ "$state" == '):-len(' &&')] for line in lines
                         if line.strip().startswith('[[ "$state" == ')
                         and line.strip().endswith(' &&')], 'installer_state_check_refused')
    library = exactly_one([line.strip()[len('"$AEGIS_WIDE_LIB_DIR" == '):-len(' ]] || {')]
                           for line in lines
                           if line.strip().startswith('"$AEGIS_WIDE_LIB_DIR" == ')
                           and line.strip().endswith(' ]] || {')],
                          'installer_helper_directory_check_refused')
    helper = library + '/' + exactly_one(
        re.findall(r'helper="\$\{AEGIS_WIDE_LIB_DIR\}/([^"]+)"', function),
        'installer_helper_assignment_refused')
    assignments = function.split('startup_timeout=')[1:]
    need(assignments and all(re.match(r'[0-9]+', item) for item in assignments),
         'installer_startup_timeout_refused')
    timeouts = sorted({int(re.match(r'[0-9]+', item).group(0)) for item in assignments})
    need(sum(1 for line in text.split('\n') if TARGET in line and '<<EOF' in line) == 1,
         'installer_client_heredoc_not_unique')
    header = exactly_one([index for index, line in enumerate(lines)
                          if TARGET in line and '<<EOF' in line],
                         'installer_client_heredoc_missing')
    need('EOF' in lines[header + 1:], 'installer_client_heredoc_end_missing')
    body = lines[header + 1:lines.index('EOF', header + 1)]
    template = ''.join(line + '\n' for line in body)
    renders = {}
    for timeout in timeouts:
        rendered = (template.replace('${state}', state).replace('${helper}', helper)
                    .replace('${startup_timeout}', str(timeout)))
        need(not any(char in rendered for char in '$\\`'), 'installer_unexpected_expansion')
        renders[timeout] = rendered.encode('ascii')
    return renders


def rust_string(literal, code):
    """A plain Rust string literal: only the \\n escape is admitted."""
    need(literal.startswith('"') and literal.endswith('"'), code)
    inner = literal[1:-1]
    need('"' not in inner and not re.search(r'\\(?!n)', inner), code)
    return inner.replace('\\n', '\n')


def rust_const(text, name):
    found = re.findall(r'\n    const ' + name + r': &str = ("(?:[^"\\]|\\.)*");\n', text)
    return rust_string(exactly_one(found, 'rust_const_refused_' + name.lower()),
                       'rust_const_refused_' + name.lower())


def rust_function(text, signature):
    start = text.find('\n    ' + signature + ' {\n')
    if start < 0:
        return None
    body = text[start:]
    end = body.find('\n    }\n')
    need(end > 0, 'rust_function_end_missing')
    return body[:end + 6]


def evaluate(template, values):
    """Substitute only the admitted placeholders; any other brace refuses."""
    out = template
    for name, value in values.items():
        out = out.replace('{' + name + '}', value)
    need('{' not in out and '}' not in out, 'rust_format_placeholder_refused')
    return out.encode('ascii')


def rust_generations(text):
    """{timeout: [bytes, ...]} for every installer generation the compiler admits."""
    values = {'DEVICE_GUARD_STATE': rust_const(text, 'DEVICE_GUARD_STATE'),
              'DEVICE_GUARD_HELPER': rust_const(text, 'DEVICE_GUARD_HELPER')}
    current = rust_function(text, 'fn installer_device_guard_dropin(timeout: u32, after: &str)'
                                  ' -> String')
    if current is not None:
        literal = exactly_one(re.findall(r'format!\(("(?:[^"\\]|\\.)*")\)', current),
                              'rust_installer_literal_refused')
        template = rust_string(literal, 'rust_installer_literal_refused')
        need(template.count('{timeout}') == 1 and template.count('{after}') == 1,
             'rust_installer_literal_refused')
        array = exactly_one(re.findall(
            r'\n    const INSTALLER_GUARD_AFTER: \[&str; ([0-9]+)\] = \[\n((?:        "[^"\\]*",\n)+)'
            r'    \];\n', text), 'rust_installer_after_list_refused')
        afters = re.findall(r'"([^"\\]*)"', array[1])
        need(len(afters) == int(array[0]) and len(set(afters)) == len(afters),
             'rust_installer_after_list_refused')
        prior = rust_function(text, 'fn prior_installer_device_guard_dropin(timeout: u32, after: &str)'
                                     ' -> String')
        need(prior is not None, 'rust_prior_installer_generation_missing')
        prior_literal = exactly_one(re.findall(r'format!\(("(?:[^"\\]|\\.)*")\)', prior),
                                    'rust_prior_installer_literal_refused')
        prior_template = rust_string(prior_literal, 'rust_prior_installer_literal_refused')
        need(prior_template.count('{timeout}') == 1 and prior_template.count('{after}') == 1,
             'rust_prior_installer_literal_refused')
        previous = rust_function(text, 'fn previous_installer_device_guard_dropin(timeout: u32,'
                                       ' after: &str) -> String')
        need(previous is not None, 'rust_previous_installer_generation_missing')
        previous_literal = exactly_one(re.findall(r'format!\(("(?:[^"\\]|\\.)*")\)', previous),
                                       'rust_previous_installer_literal_refused')
        previous_template = rust_string(previous_literal,
                                        'rust_previous_installer_literal_refused')
        need(previous_template.count('{timeout}') == 1 and
             previous_template.count('{after}') == 1,
             'rust_previous_installer_literal_refused')
        pre_net_raw = rust_function(text, 'fn pre_net_raw_installer_device_guard_dropin(timeout: u32,'
                                          ' after: &str) -> String')
        need(pre_net_raw is not None, 'rust_pre_net_raw_installer_generation_missing')
        pre_net_raw_literal = exactly_one(re.findall(r'format!\(("(?:[^"\\]|\\.)*")\)',
                                                     pre_net_raw),
                                          'rust_pre_net_raw_installer_literal_refused')
        pre_net_raw_template = rust_string(pre_net_raw_literal,
                                           'rust_pre_net_raw_installer_literal_refused')
        need(pre_net_raw_template.count('{timeout}') == 1 and
             pre_net_raw_template.count('{after}') == 1,
             'rust_pre_net_raw_installer_literal_refused')
        need(len(afters) == 2, 'rust_installer_after_list_refused')
        return {timeout: [
                    evaluate(prior_template,
                             dict(values, timeout=str(timeout), after=afters[0])),
                    evaluate(prior_template,
                             dict(values, timeout=str(timeout), after=afters[1])),
                    evaluate(previous_template,
                             dict(values, timeout=str(timeout), after=afters[1])),
                    evaluate(pre_net_raw_template,
                             dict(values, timeout=str(timeout), after=afters[1])),
                    evaluate(template,
                             dict(values, timeout=str(timeout), after=afters[1])),
                ] for timeout in (60, 180)}, afters
    legacy = rust_function(text, 'fn old_device_guard_dropin(timeout: u32) -> String')
    need(legacy is not None, 'rust_installer_generation_missing')
    literal = exactly_one(re.findall(r'format!\(("(?:[^"\\]|\\.)*")\)', legacy),
                          'rust_legacy_literal_refused')
    template = rust_string(literal, 'rust_legacy_literal_refused')
    return {timeout: [evaluate(template, dict(values, timeout=str(timeout)))]
            for timeout in (60, 180)}, None


def rust_steps(text, name):
    body = exactly_one(re.findall(r'const ' + name + r': &\[&str\] = &\[(.*?)\];', text, re.S),
                       'rust_step_list_missing')
    need(not re.sub(r'\s|"[a-z0-9_]+",', '', body), 'rust_step_list_not_plain')
    return re.findall(r'"([a-z0-9_]+)",', body)


def python_steps(text):
    for node in ast.parse(text).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and node.targets[0].id == 'BIND_RUNTIME_STEPS'):
            call = node.value
            need(isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                 and call.func.id == 'frozenset' and len(call.args) == 1
                 and isinstance(call.args[0], ast.Set), 'python_step_list_not_plain')
            items = [item.value for item in call.args[0].elts
                     if isinstance(item, ast.Constant) and type(item.value) is str]
            need(len(items) == len(call.args[0].elts), 'python_step_list_not_plain')
            return items
    raise Refused('python_step_list_missing')


def contract(root):
    checks = []

    def check(name, ok, code):
        need(ok, code)
        checks.append(name)

    installer = (root / INSTALLER).read_text(encoding='utf-8')
    policy = (root / POLICY).read_text(encoding='utf-8')
    backend = (root / BACKEND).read_text(encoding='utf-8')
    coordinator = (root / COORDINATOR).read_text(encoding='utf-8')
    renders = install_sh_renders(installer)
    check('installer_timeouts', sorted(renders) == [60, 180], 'installer_timeouts_changed')
    check('installer_current_hooks', {t: sha(raw) for t, raw in renders.items()} == CURRENT,
          'installer_hook_bytes_changed')
    pinned = exactly_one(re.findall(
        r'const INSTALL_SH_GUARD_SHA256: \[\(u32, &str\); 2\] = \[(.*?)\n        \];',
        policy, re.S), 'rust_installer_test_pins_missing')
    pattern = r'\(\s*(60|180),\s*"([0-9a-f]{64})",\s*\)'
    pairs = re.findall(pattern, pinned)
    check('rust_current_installer_test_pins',
          len(pairs) == 2 and {int(t): digest for t, digest in pairs} == CURRENT
          and not re.sub(pattern, '', pinned).strip(' \t\r\n,'),
          'rust_installer_test_pins_stale')
    expected = runpy.run_path(str(root / CONTROLLER))['native_guard_dropin_expected']()
    check('installer_equals_qa_seed', renders[60] == expected, 'installer_qa_seed_differs')
    generations, afters = rust_generations(policy)
    for timeout in (60, 180):
        check('rust_generations_' + str(timeout),
              {sha(raw) for raw in generations[timeout]} == SHIPPED[timeout]
              and len(generations[timeout]) == len(SHIPPED[timeout]),
              'rust_installer_generations_mismatch')
        check('rust_newest_equals_installer_' + str(timeout),
              generations[timeout][-1] == renders[timeout],
              'rust_newest_generation_differs_from_installer')
    check('rust_after_values', afters == ['aegis-device-egress-guard.service',
                                         'aegis-device-egress-guard.service ufw.service'],
          'rust_installer_after_values_changed')
    hook = rust_function(policy, 'fn installer_guard_hook(original: &[u8], timeout: u32) -> bool')
    check('rust_exact_byte_hook', hook is not None
          and 'matches!(timeout, 60 | 180)' in hook
          and 'let pre_ufw = INSTALLER_GUARD_AFTER[0];' in hook
          and 'let with_ufw = INSTALLER_GUARD_AFTER[1];' in hook
          and hook.count('prior_installer_device_guard_dropin(timeout, pre_ufw)') == 1
          and hook.count('prior_installer_device_guard_dropin(timeout, with_ufw)') == 1
          and hook.count('previous_installer_device_guard_dropin(timeout, with_ufw)') == 1
          and hook.count('pre_net_raw_installer_device_guard_dropin(timeout, with_ufw)') == 1
          and len(re.findall(r'(?<![A-Za-z0-9_])installer_device_guard_dropin\(timeout, with_ufw\)',
                             hook)) == 1
          and 'previous_installer_device_guard_dropin(timeout, pre_ufw)' not in hook
          and 'pre_net_raw_installer_device_guard_dropin(timeout, pre_ufw)' not in hook
          and not re.search(r'(?<![A-Za-z0-9_])installer_device_guard_dropin\(timeout, pre_ufw\)',
                            hook)
          and '.iter()' not in hook and '.any(' not in hook
          and not re.search(r'starts_with|ends_with|contains|find\(|Regex', hook),
          'rust_guard_hook_not_exact')
    publication = rust_function(policy, 'pub(crate) fn verify_owned_guard_transition(\n'
                                        '        compiled: &CompiledPolicy,\n'
                                        '        original: &[u8],\n'
                                        '    ) -> Result<()>')
    check('publication_site', publication is not None
          and publication.count('installer_guard_hook(original, timeout)') == 1
          and 'let timeout = compiled.transient.guard_timeout.ok_or(REFUSED)?;' in publication
          and 'old_device_guard_dropin' not in publication,
          'publication_site_not_bound')
    need(policy.count('\n    #[cfg(test)]\n    mod tests {\n') == 1, 'rust_tests_module_refused')
    tests = policy.index('\n    #[cfg(test)]\n    mod tests {\n')
    check('compile_site', policy.count('installer_guard_hook(original_guard, *seconds)') == 1
          and policy[:tests].count('installer_guard_hook(') == 3,
          'compile_site_not_bound')
    legacy = policy.find('fn old_device_guard_dropin(timeout: u32) -> String {')
    check('legacy_test_only', 0 <= legacy < tests
          and policy[:legacy].endswith('    #[cfg(test)]\n    ')
          and policy.count('old_device_guard_dropin(')
          == 1 + policy[tests:].count('old_device_guard_dropin('),
          'legacy_hook_outside_tests')
    owned_array = exactly_one(re.findall(
        r'\n    const OWNED_GUARD_AFTER: \[&str; ([0-9]+)\] = \[\n((?:        "[^"\\]*",\n)+)'
        r'    \];\n', policy), 'rust_owned_after_list_refused')
    owned_afters = re.findall(r'"([^"\\]*)"', owned_array[1])
    check('owned_after_values', int(owned_array[0]) == len(owned_afters) == 2
          and owned_afters == ['aegis-device-egress-guard.service',
                               'aegis-device-egress-guard.service ufw.service']
          and owned_afters[-1] == afters[-1],
          'rust_owned_after_values_changed')
    newest = rust_function(policy, 'fn owned_device_guard_dropin(timeout: u32, binary: &Path)'
                                    ' -> Result<String>')
    check('owned_newest_only', newest is not None
          and 'OWNED_GUARD_AFTER[OWNED_GUARD_AFTER.len() - 1]' in newest,
          'rust_owned_publication_not_newest')
    owned_hook = rust_function(policy, 'fn owned_guard_hook(original: &[u8], timeout: u32,'
                                       ' binary: &Path) -> Result<bool>')
    check('owned_exact_byte_hook', owned_hook is not None
          and 'matches!(timeout, 60 | 180)' in owned_hook
          and 'original == generation.as_bytes()' in owned_hook
          and not re.search(r'starts_with|ends_with|contains|find\(|Regex', owned_hook),
          'rust_owned_hook_not_exact')
    check('owned_sites', publication.count('owned_guard_hook(original, timeout, binary)?') == 1
          and policy[:tests].count('owned_guard_generations(seconds, &input.binary)') == 1
          and 'original_guard.as_slice() == generation.as_bytes()' in policy[:tests],
          'rust_owned_sites_not_bound')
    rust = rust_steps(backend, 'BIND_RUNTIME_STEPS')
    python = python_steps(coordinator)
    check('step_lists', len(rust) == STEP_COUNT and len(set(rust)) == STEP_COUNT
          and set(rust) == set(python) and len(python) == STEP_COUNT,
          'bind_runtime_step_lists_differ')
    codes = exactly_one(re.findall(
        r'pub\(crate\) const COMPILE_REFUSAL_CODES: \[&str; 13\] = \[(.*?)\];', policy, re.S),
        'compile_refusal_codes_missing')
    check('compile_codes', re.findall(r'"([a-z0-9_]+)",', codes)
          == [step for step in rust if step.startswith('policy_compile_')],
          'compile_refusal_codes_differ')
    opening = '\nfn bind_runtime_step_error(step: &\'static str, error: String) -> String {\n'
    need(backend.count(opening) == 1, 'bind_runtime_rewrite_missing')
    rewrite = backend.split(opening, 1)[1].split('\n}\n', 1)[0]
    check('generic_refusal_only', backend.count('bind_runtime_step_error(') >= 4
          and 'if error == super::refuse() && BIND_RUNTIME_STEPS.contains(&step) {' in rewrite,
          'bind_runtime_rewrite_not_generic_only')
    check('reason_unchanged', backend.count(
        '"status":"error","reason":"phase_refused","bind_runtime_step":step') == 1,
        'bind_runtime_reason_changed')
    check('coordinator_scope', '{"status", "reason", "bind_runtime_step"}' in coordinator
          and 'words[:2] == ["bind-runtime-service", "--service-user"]' in coordinator
          and '''need(isinstance(error, Refused) and
             (phase == "bind_runtime" or
              (phase == "begin_capture" and bind_step in
               ("worker_pin_before", "worker_pin_after"))))''' in coordinator,
          'coordinator_bind_scope_refused')
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', type=Path,
                        default=Path(__file__).resolve().parents[3])
    root = parser.parse_args().source_root.resolve(strict=True)
    try:
        checks = contract(root)
    except Refused as error:
        print(json.dumps({'schema': SCHEMA, 'status': 'refused', 'code': str(error),
                          'native_acceptance': False, 'release_acceptance': False},
                         sort_keys=True))
        raise SystemExit(1)
    print(json.dumps({'schema': SCHEMA, 'status': 'pass', 'checks': len(checks),
                      'passed': len(checks), 'native_acceptance': False,
                      'release_acceptance': False}, sort_keys=True))


if __name__ == '__main__':
    sys.exit(main())
