#!/usr/bin/env python3
"""Enrolled residue left by apt remove is accepted only when every seal matches.

A foreign or substituted config keeps the migration refusal. The seal is the
proof that the leftover is this package's own enrollment, and purge removes it.
"""
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
INSTALL = (ROOT / "install.sh").read_text()
UNINSTALL = (ROOT / "scripts/aegis-ubuntu-uninstall.sh").read_text()
PURGE = (ROOT / "scripts/purge-installed-aegis.sh").read_text()
SPLIT = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
# Exercise real OpenSSL on macOS too: /usr/bin/openssl is LibreSSL there and
# lacks -no_check_time. Production Linux keeps the fixed /usr/bin/openssl path.
OPENSSL = shutil.which('openssl')
INSTALL = INSTALL.replace('"/usr/bin/openssl"', repr(OPENSSL))
SPLIT = SPLIT.replace('"/usr/bin/openssl"', repr(OPENSSL))
KEY = b"SYNTHETIC DEVICE KEY RETAINED\n"
DEVICE_ID = "t54linux1"


def extract_function(text, name):
    marker = "\n%s() {\n" % name
    start = text.find(marker)
    if start < 0:
        raise AssertionError("missing function %s" % name)
    start += 1
    brace = text.find("{", start)
    depth = 0
    state = "code"
    heredoc = None
    i = brace
    limit = len(text)
    while i < limit:
        if state == "code":
            if text.startswith("<<'", i):
                quote = text.find("'", i + 3)
                heredoc = text[i + 3:quote]
                state = "heredoc"
                i = text.find("\n", quote) + 1
                continue
            char = text[i]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
            elif char == "'":
                state = "single"
            elif char == '"':
                state = "double"
            i += 1
        elif state == "single":
            if text[i] == "'":
                state = "code"
            i += 1
        elif state == "double":
            if text[i] == "\\" and i + 1 < limit:
                i += 2
                continue
            if text[i] == '"':
                state = "code"
            i += 1
        else:
            end = text.find("\n", i)
            line = text[i:end if end >= 0 else limit]
            if line == heredoc:
                state = "code"
            i = (end + 1) if end >= 0 else limit
    raise AssertionError("unclosed function %s" % name)


def run_bash(script, env):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)


def write_file(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def certificate_fixture(root):
    def openssl(*args):
        return subprocess.run(["openssl", *map(str, args)], check=True,
                              capture_output=True).stdout
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=Device CA", "-keyout", root / "ca.key", "-out", root / "ca.pem")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=device",
            "-keyout", root / "key", "-out", root / "request")
    certs = [openssl("x509", "-req", "-in", root / "request", "-CA", root / "ca.pem",
                     "-CAkey", root / "ca.key", "-set_serial", serial, "-days", "1")
             for serial in ("1", "2")]
    return (root / "key").read_bytes(), (root / "ca.pem").read_bytes(), certs


class EnrolledResidue(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.identity = self.root / "identity"
        self.config = self.root / "config"
        self.bundle = self.root / "bundle"
        self.installer = self.root / "install.sh"
        self.identity.mkdir(mode=0o700)
        self.identity.chmod(0o700)
        self.config.mkdir(mode=0o755)
        write_file(self.identity / "device.key", KEY, 0o600)
        write_file(self.identity / "device.pem", b"device-pem\n", 0o600)
        write_file(self.config / "aegis.toml", b"client-config\n", 0o600)
        write_file(self.config / "ca.pem", b"outer-ca\n", 0o600)
        write_file(self.config / "inner-ca.pem", b"inner-ca\n", 0o600)
        for name, data in (
            ("bundle.json", b'{"schema":"aegis_device_bundle_v4"}\n'),
            ("outer-ca.pem", b"outer-ca\n"),
            ("inner-ca.pem", b"inner-ca\n"),
            ("device-ca.pem", b"device-ca\n"),
        ):
            write_file(self.bundle / name, data, 0o600)
        write_file(self.installer, b"#!/bin/bash\necho enrolled-installer\n", 0o700)
        self.key, self.ca, self.certs = certificate_fixture(self.root)
        write_file(self.identity / "device.key", self.key, 0o600)
        write_file(self.identity / "device.pem", self.certs[0], 0o600)
        write_file(self.bundle / "device-ca.pem", self.ca, 0o600)
        self.env = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1")

    def functions(self):
        return "\n".join(extract_function(INSTALL, name) for name in (
            "enrolled_package_residue_status", "seal_enrolled_package_residue"))

    def status(self):
        script = "set -euo pipefail\n%s\nenrolled_package_residue_status %s %s\n" % (
            self.functions(), sh_quote(self.identity), sh_quote(self.config))
        done = run_bash(script, self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(KEY.decode(), done.stdout + done.stderr)
        return done.stdout.strip()

    def seal(self):
        script = "set -euo pipefail\n%s\nseal_enrolled_package_residue %s %s %s %s %s\n" % (
            self.functions(), sh_quote(self.identity), sh_quote(self.config),
            sh_quote(self.bundle), sh_quote(self.installer), sh_quote(DEVICE_ID))
        done = run_bash(script, self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(KEY.decode(), done.stdout + done.stderr)

    def test_status_is_absent_without_a_seal_and_refuses_a_substituted_config(self):
        self.assertEqual(self.status(), "absent")
        kept = (self.identity / "device.key").read_bytes()
        self.seal()
        self.assertEqual(self.status(), "match")
        seal_text = (self.identity / "enrolled-residue.json").read_text()
        self.assertIn("aegis_enrolled_package_residue_v1", seal_text)
        self.assertIn(DEVICE_ID, seal_text)
        self.assertNotIn(KEY.decode(), seal_text)
        self.assertEqual((self.identity / "device.key").read_bytes(), kept)
        self.assertEqual(stat.S_IMODE((self.identity / "residue-install.sh").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.identity / "enrolled-residue.json").stat().st_mode), 0o600)
        config = self.config / "aegis.toml"
        config.write_bytes(b"substituted-config\n")
        config.chmod(0o600)
        self.assertEqual(self.status(), "refused")
        config.write_bytes(b"client-config\n")
        config.chmod(0o600)
        self.assertEqual(self.status(), "match")
        config.write_bytes(b'[ingress]\nprimary = "socks5"\nclient-config\n')
        config.chmod(0o600)
        self.assertEqual(self.status(), "match")
        config.write_bytes(b'[ingress]\nprimary = "socks5"\nclient-config\nserver = "other"\n')
        config.chmod(0o600)
        self.assertEqual(self.status(), "refused")
        config.write_bytes(b"client-config\n")
        config.chmod(0o600)
        bundle = self.identity / "residue-bundle.json"
        original_bundle = bundle.read_bytes()
        bundle.write_bytes(b'{"schema":"foreign"}\n')
        bundle.chmod(0o600)
        self.assertEqual(self.status(), "refused")
        bundle.write_bytes(original_bundle)
        bundle.chmod(0o600)
        self.assertEqual(self.status(), "match")
        script = self.identity / "residue-install.sh"
        script.unlink()
        script.symlink_to(self.installer)
        self.assertEqual(self.status(), "refused")

    def test_wide_disable_backup_is_the_accepted_removed_config(self):
        backup = self.config / "aegis.toml.aegis-wide-bak"
        write_file(backup, b'mode = "relay"\n[ingress]\nprimary = "wide"\n', 0o600)
        self.seal()
        self.assertEqual(self.status(), "match")
        config = self.config / "aegis.toml"
        config.write_bytes(b'mode = "relay"\n[ingress]\nprimary = "socks5"\n')
        config.chmod(0o600)
        self.assertEqual(self.status(), "match")
        config.write_bytes(b'mode = "relay"\n[ingress]\nprimary = "socks5"\nserver = "evil"\n')
        config.chmod(0o600)
        self.assertEqual(self.status(), "refused")

    def test_renewed_certificate_with_same_key_and_ca_is_accepted(self):
        self.seal()
        write_file(self.identity / "device.pem", self.certs[1], 0o600)
        self.assertEqual(self.status(), "match")

    def expired_certificate(self):
        (self.root / 'index').write_text('')
        (self.root / 'serial').write_text('03\n')
        cfg = self.root / 'expired-ca.cnf'
        cfg.write_text('[ca]\ndefault_ca=issuer\n[issuer]\n'
                       f'database={self.root}/index\nserial={self.root}/serial\n'
                       f'new_certs_dir={self.root}\ncertificate={self.root}/ca.pem\n'
                       f'private_key={self.root}/ca.key\ndefault_md=sha256\n'
                       'policy=policy\n[policy]\ncommonName=supplied\n')
        return subprocess.run([
            'openssl', 'ca', '-batch', '-notext', '-config', str(cfg),
            '-in', str(self.root / 'request'), '-startdate', '20200101000000Z',
            '-enddate', '20200102000000Z'], check=True, capture_output=True).stdout

    def test_expired_same_key_certificate_is_accepted_by_both_verifiers(self):
        self.seal()
        write_file(self.identity / 'device.pem', self.expired_certificate(), 0o600)
        self.assertEqual(self.status(), 'match')
        with mock.patch.dict(os.environ, self.env):
            self.assertEqual(self.evaluate_verifier(SPLIT), 'match')

    def evaluate_verifier(self, source):
        start = source.index('class Refuse(Exception):', source.index(
            'enrolled_package_residue_status()' if source == INSTALL else '# AEGIS_PACKAGE_PAYLOAD_PY_BEGIN'))
        end = source.index('\ntry:\n', start)
        namespace = dict(base64=__import__('base64'), hashlib=hashlib, os=os, re=__import__('re'), stat=stat,
                         sys=__import__('sys'), subprocess=subprocess, tempfile=tempfile,
                         json=__import__('json'))
        exec(source[start:end], namespace)
        return namespace['evaluate'](str(self.identity), str(self.config))

    def test_temporary_private_key_is_never_group_or_world_readable(self):
        self.seal()
        real_run = subprocess.run
        def inspect_key(argv, **kwargs):
            if argv[1] == 'pkey':
                path = Path(argv[argv.index('-in') + 1])
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            return real_run(argv, **kwargs)
        with mock.patch.dict(os.environ, self.env), \
             mock.patch.object(subprocess, 'run', side_effect=inspect_key):
            for source in (INSTALL, SPLIT):
                with self.subTest(verifier='installer' if source == INSTALL else 'postinst'):
                    self.assertEqual(self.evaluate_verifier(source), 'match')

    def test_certificate_for_another_key_is_refused(self):
        self.seal()
        other = self.root / "other"
        other.mkdir()
        _, _, certs = certificate_fixture(other)
        write_file(self.identity / "device.pem", certs[0], 0o600)
        self.assertEqual(self.status(), "refused")

    def test_key_binding_and_ca_chain_are_independent_requirements(self):
        self.seal()
        other = self.root / "other"
        other.mkdir()
        certificate_fixture(other)
        for request_root, ca_root in ((other, self.root), (self.root, other)):
            cert = subprocess.run(["openssl", "x509", "-req", "-in", str(request_root / "request"),
                                   "-CA", str(ca_root / "ca.pem"), "-CAkey", str(ca_root / "ca.key"),
                                   "-set_serial", "3", "-days", "1"],
                                  check=True, capture_output=True).stdout
            write_file(self.identity / "device.pem", cert, 0o600)
            with self.subTest(request=request_root.name, ca=ca_root.name):
                self.assertEqual(self.status(), "refused")
                with mock.patch.dict(os.environ, self.env), self.assertRaises(Exception):
                    self.evaluate_verifier(SPLIT)

    def test_dispatcher_rearms_a_matching_residue_and_refuses_anything_else(self):
        function = extract_function(INSTALL, "install_device_full_wide_role")
        with tempfile.TemporaryDirectory(prefix="aegis-residue-dispatch-") as raw:
            for residue, expect_ok in (("match", True), ("refused", False), ("absent", False)):
                with self.subTest(residue=residue):
                    rc, out, calls = run_dispatcher(Path(raw), function, residue)
                    if expect_ok:
                        self.assertEqual(rc, 0, out)
                        self.assertIn("reinstalling the guard for the retained identity", out)
                        self.assertLess(calls.index("activate"), calls.index("manifest"))
                        self.assertLess(calls.index("manifest"), calls.index("seal"))
                        self.assertNotIn("device redeem", calls)
                    else:
                        self.assertNotEqual(rc, 0)
                        self.assertIn(
                            "requires explicit migration/recovery before full-wide enrollment", out)
                        self.assertNotIn("activate", calls)
                        self.assertNotIn("seal", calls)

    def test_resume_does_not_redeem_and_seals_only_after_activation(self):
        role = extract_function(INSTALL, "install_device_full_wide_role")
        self.assertLess(role.index("write_install_manifest"), role.index("seal_enrolled_package_residue"))
        self.assertLess(role.index("did not complete"), role.index("seal_enrolled_package_residue"))
        prepare = extract_function(INSTALL, "prepare_device_bundle")
        ready = prepare.index('if [[ "$identity_phase" == prepared ]]; then')
        redeem = prepare.index("device redeem", ready)
        self.assertLess(prepare.index("RESUME_ENROLLED_RESIDUE", ready), redeem)
        parser = INSTALL[INSTALL.index("\n    --device-id)"):INSTALL.index("\n    --device-invitation-file)")]
        self.assertIn("--resume-enrolled-residue", INSTALL)
        self.assertIn("RESUME_ENROLLED_RESIDUE=1", parser)
        self.assertIn("--resume-enrolled-residue", SPLIT)
        check = INSTALL.index("Install root is missing client config template")
        self.assertLess(INSTALL.index("prepare_resume_install_root || exit $?"), check)
        self.assertIn('"${RESUME_PACKAGE_ROOT}" != 1 && ! -f "${ROOT}/bundle.manifest.json"', INSTALL)
        self.assertIn("AEGIS_RESUME_SCRIPTS:-/usr/local/lib/aegis/helpers", INSTALL)
        self.assertIn("AEGIS_RESUME_TMP:-/usr/local/lib/aegis", INSTALL)
        self.assertNotIn("AEGIS_RESUME_TMP:-/run", INSTALL)
        self.assertIn(
            "AEGIS_RESUME_TMP=/usr/local/lib/aegis /usr/share/aegis/install.sh client --profile full-wide-tun --resume-enrolled-residue",
            SPLIT,
        )
        online = INSTALL.index('if [[ "${DEVICE_ONLINE:-0}" == 1 ]];')
        gate = INSTALL.index("Existing online device configuration requires", online)
        self.assertIn('"${RESUME_ENROLLED_RESIDUE:-0}" == 1', INSTALL[online:gate])
        loader = extract_function(INSTALL, "load_enrolled_residue_inputs")
        self.assertNotIn('ROOT="$source"', loader)
        self.assertIn("resume_root_can_run || return 1", loader)

    def test_resume_root_is_the_unpacked_package(self):
        template = (ROOT / "packaging/systemd/aegis-client.service").read_text()
        rendered = template
        for placeholder, concrete in (
            ("__AEGIS_CLIENT_RUNTIME_EVENTS_JSONL__", "/var/log/aegis-client/runtime-events.jsonl"),
            ("__AEGIS_CLIENT_CONFIG__", "/etc/aegis/client/aegis.toml"),
            ("__AEGIS_CLIENT_BIN__", "/usr/local/bin/aegis-client"),
            ("__AEGIS_CLIENT_STATE_DIR__", "/var/lib/aegis-client"),
            ("__AEGIS_CLIENT_ENV_FILE__", "/etc/default/aegis-client"),
        ):
            rendered = rendered.replace(placeholder, concrete)
        package = self.root / "package"
        units = (
            "aegis-auto-gateway-authority.service",
            "aegis-auto-gateway-apply.service",
            "aegis-auto-gateway-optout.service",
            "aegis-auto-gateway-recover.service",
            "aegis-auto-gateway-boot-recover.service",
            "aegis-auto-gateway-boot-fence.service",
            "aegis-auto-gateway-identity.service",
            "aegis-auto-gateway-identity.timer",
            "aegis-auto-gateway-sockets.service",
            "aegisgateway.slice",
        )
        write_file(package / "bin/aegis-client", b"#!/bin/sh\nexit 0\n", 0o755)
        write_file(package / "examples/config.example.toml", b"example\n", 0o644)
        write_file(package / "scripts/setup-wide-linux-redirect.sh", b"#!/bin/sh\n", 0o755)
        write_file(package / "scripts/setup-wide-linux-tproxy.sh", b"#!/bin/sh\n", 0o755)
        write_file(package / "scripts/lib/aegis_gateway_control.py", b"print('gateway')\n", 0o644)
        write_file(package / "unit/aegis-client.service", rendered.encode(), 0o644)
        write_file(package / "env/aegis-client", b"RUST_LOG=info\n", 0o644)
        write_file(package / "helpers/lib/aegis-client-gateway-slice.conf", b"[Slice]\n", 0o644)
        write_file(package / "helpers/lib/aegis-gateway.sysusers.conf", b"u aegis-gateway -\n", 0o644)
        for name in units:
            write_file(package / "systemd" / name, ("unit " + name + "\n").encode(), 0o644)
        script = self.root / "resume-root.sh"
        script.write_text(
            "set -euo pipefail\nTEMP_PATHS=()\nROOT=/not-a-release\nRESUME_PACKAGE_ROOT=0\nRESUME_ENROLLED_RESIDUE=1\n"
            + extract_function(INSTALL, "validate_client_unit_template")
            + "\n" + extract_function(INSTALL, "prepare_resume_install_root")
            + "\nprepare_resume_install_root\nprintf '%s\\n' \"$ROOT\"\n"
        )
        env = dict(self.env)
        env.update({
            "AEGIS_RESUME_TMP": str(self.root / "tmp"),
            "AEGIS_RESUME_CLIENT_BIN": str(package / "bin/aegis-client"),
            "AEGIS_RESUME_CONFIG_TEMPLATE": str(package / "examples/config.example.toml"),
            "AEGIS_RESUME_SCRIPTS": str(package / "scripts"),
            "AEGIS_RESUME_UNIT": str(package / "unit/aegis-client.service"),
            "AEGIS_RESUME_ENV": str(package / "env/aegis-client"),
            "AEGIS_RESUME_SYSTEMD": str(package / "systemd"),
            "AEGIS_RESUME_HELPERS": str(package / "helpers"),
        })
        (self.root / "tmp").mkdir()
        done = run_bash(script.read_text(), env)
        self.assertEqual(done.returncode, 0, done.stderr)
        rebuilt = Path(done.stdout.strip())
        self.assertEqual((rebuilt / "packaging/systemd/aegis-client.service").read_text(), template)
        self.assertEqual((rebuilt / "config.example.toml").read_bytes(), b"example\n")
        self.assertTrue((rebuilt / "bin/aegis-client").stat().st_mode & 0o111)
        runnable = run_bash(
            "set -euo pipefail\nROOT=%s\nRESUME_PACKAGE_ROOT=1\n%s\nresume_root_can_run\n"
            % (shlex.quote(str(rebuilt)), extract_function(INSTALL, "resume_root_can_run")),
            env,
        )
        self.assertEqual(runnable.returncode, 0, runnable.stderr)
        (rebuilt / "bin/aegis-client").chmod(0o644)
        refused_exec = run_bash(
            "set -euo pipefail\nROOT=%s\nRESUME_PACKAGE_ROOT=1\n%s\nresume_root_can_run\n"
            % (shlex.quote(str(rebuilt)), extract_function(INSTALL, "resume_root_can_run")),
            env,
        )
        self.assertNotEqual(refused_exec.returncode, 0)
        self.assertIn("cannot run the packaged client", refused_exec.stderr)
        (rebuilt / "bin/aegis-client").chmod(0o755)
        forged = package / "unit/aegis-client.service"
        forged.write_text(rendered.replace("/usr/local/bin/aegis-client", "/usr/local/bin/other"))
        refused = run_bash(script.read_text(), env)
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("exact unrendered client unit template", refused.stderr)

    def test_purge_deletes_every_regular_identity_file_and_refuses_a_link(self):
        env = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1")
        for name, source in (("uninstall.sh", UNINSTALL), ("purge.sh", PURGE)):
            with self.subTest(script=name):
                tree = self.root / (name + "-root")
                script = self.root / name
                identity = tree / "var/lib/aegis-identity/client"
                write_file(identity / "device.key", KEY, 0o600)
                write_file(identity / "enrolled-residue.json", b'{"schema":"x"}\n', 0o600)
                write_file(identity / "residue-install.sh", b"#!/bin/bash\n", 0o700)
                write_file(identity / "residue-bundle.json", b"{}\n", 0o600)
                write_file(identity / ".tmpABCDEF", KEY, 0o600)
                write_file(identity / "online-ca-transition.json", b"{}\n", 0o600)
                write_file(identity / "hard-link.json", b"{}\n", 0o600)
                write_file(identity / "keep-me", b"unrelated\n", 0o600)
                identity.chmod(0o700)
                script.write_text(extract_function(source, "erase_client_secrets") +
                                  "\nerase_client_secrets %s\n" % sh_quote(tree))
                done = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertFalse(identity.exists())
                # r1203/r1205: purge left the empty 0700 identity parent.
                self.assertFalse(identity.parent.exists())
                # Purge erases AEGIS data (B-14): a completed uninstall copy
                # from an earlier remove, or the one this purge archived,
                # goes whole, with its config, certificate and event copies.
                copies = [tree / "var/lib" / ("aegis-auto-passive-uninstall-completed-" + "ab" * 16),
                          tree / "var/lib" / ("aegis-auto-uninstall-completed-" + "cd" * 16)]
                for copied in copies:
                    write_file(copied / "backup/generic/generic-00/device.key", KEY, 0o600)
                    write_file(copied / "backup/generic/generic-00/aegis.toml",
                               b"client config\n", 0o644)
                    write_file(copied / "recovery/purge-installed-aegis.sh", b"#!/bin/bash\n", 0o600)
                    write_file(copied / "runtime-events.jsonl", b"{}\n", 0o600)
                    copied.chmod(0o700)
                kept = tree / "var/lib" / ("aegis-auto-passive-uninstall-completed-" + "ab" * 15)
                kept.mkdir()
                done = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
                self.assertEqual(done.returncode, 0, done.stderr)
                for copied in copies:
                    self.assertFalse(os.path.lexists(copied), copied)
                self.assertTrue(kept.is_dir())
                hard = tree / "var/lib" / ("aegis-auto-passive-uninstall-completed-" + "ef" * 16)
                write_file(hard / "backup/device.key", KEY, 0o600)
                hard.chmod(0o700)
                os.link(hard / "backup/device.key", tree / "device.key.alias")
                refused = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
                self.assertNotEqual(refused.returncode, 0, refused.stderr)
                self.assertTrue((hard / "backup/device.key").is_file())
                linked = self.root / (name + "-linked")
                link_identity = linked / "var/lib/aegis-identity/client"
                write_file(link_identity / "device.key", KEY, 0o600)
                link_identity.chmod(0o700)
                os.link(link_identity / "device.key", link_identity / "device.key.alias")
                script.write_text(extract_function(source, "erase_client_secrets") +
                                  "\nerase_client_secrets %s\n" % sh_quote(linked))
                refused = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
                self.assertNotEqual(refused.returncode, 0, refused.stderr)
                self.assertTrue((link_identity / "device.key").is_file())
                self.assertIn("regular root file", refused.stderr)
                stuck = self.root / (name + "-stuck")
                stuck_identity = stuck / "var/lib/aegis-identity/client"
                write_file(stuck_identity / "device.key", KEY, 0o600)
                stuck_identity.chmod(0o700)
                stuck_identity.parent.chmod(0o555)
                script.write_text(extract_function(source, "erase_client_secrets") +
                                  "\nerase_client_secrets %s\n" % sh_quote(stuck))
                try:
                    held = subprocess.run(["bash", str(script)], capture_output=True, text=True, env=env)
                    self.assertNotEqual(held.returncode, 0, held.stderr)
                    self.assertTrue(stuck_identity.is_dir())
                finally:
                    stuck_identity.parent.chmod(0o755)
        self.assertIn("IDENTITY.rmdir()", SPLIT)
        self.assertNotIn("except OSError:\n        pass", SPLIT[SPLIT.index("def erase_device_identity"):
                                                                SPLIT.index("def purge_gateway_retained")])


def sh_quote(path):
    return "'" + str(path).replace("'", "'\\''") + "'"


def run_dispatcher(root, function, residue, staged_guard=False):
    fixture = root / residue
    if fixture.exists():
        subprocess.run(["rm", "-rf", str(fixture)], check=True)
    for part in ("metadata", "config", "runtime", "logs", "prefix/bin",
                 "prefix/lib/aegis/helpers", "systemd", "env", "root/scripts",
                 "bundle", "identity"):
        (fixture / part).mkdir(parents=True)
    (fixture / "config/aegis.toml").write_text("existing client config\n")
    if staged_guard:
        (fixture / "systemd/aegis-device-egress-guard.service").write_text(
            "[Unit]\nDescription=staged incomplete arm\n")
    (fixture / "bundle/outer-ca.pem").write_text("outer\n")
    (fixture / "bundle/inner-ca.pem").write_text("inner\n")
    cli = fixture / "candidate"
    cli.write_text(textwrap.dedent("""\
        #!/usr/bin/env python3
        import os, sys
        from pathlib import Path
        args = sys.argv[1:]
        root = Path(os.environ["FIXTURE"])
        with (root / "calls").open("a") as handle:
            handle.write("cli " + " ".join(args) + "\\n")
        if args[:3] == ["profile", "metadata", "read"]:
            print(Path(args[args.index("--path") + 1]).read_text(), end="")
        elif args[:2] == ["device", "bundle-render"]:
            Path(args[args.index("--output") + 1]).write_text("rendered\\n")
        elif "redeem" in args:
            with (root / "calls").open("a") as handle:
                handle.write("device redeem\\n")
            raise SystemExit(99)
    """))
    cli.chmod(0o755)
    guard = textwrap.dedent("""\
        #!/bin/bash
        printf 'guard %s\\n' "$1" >> "$FIXTURE/calls"
        exit 0
    """)
    for path in (fixture / "root/scripts/aegis-device-egress-guard.sh",
                 fixture / "prefix/lib/aegis/helpers/aegis-device-egress-guard.sh"):
        path.write_text(guard)
        path.chmod(0o755)
    paths = {
        "/var/lib/aegis-install/client": str(fixture / "metadata"),
        "/usr/local/lib/aegis/helpers": str(fixture / "prefix/lib/aegis/helpers"),
        "/usr/local/bin/aegis-client": str(fixture / "prefix/bin/aegis-client"),
        "/usr/local": str(fixture / "prefix"),
        "/etc/aegis/client": str(fixture / "config"),
        "/var/lib/aegis-client": str(fixture / "runtime"),
        "/var/log/aegis-client": str(fixture / "logs"),
        "/etc/systemd/system": str(fixture / "systemd"),
        "/etc/default": str(fixture / "env"),
    }
    body = function
    for old, new in sorted(paths.items(), key=lambda item: -len(item[0])):
        body = body.replace(old, new)
    body = body.replace("${EUID} -eq 0", "${EUID} -eq %d" % os.getuid())
    stubs = textwrap.dedent("""\
        TEMP_PATHS=()
        FORCE=1
        DEVICE_PUBLIC_BUNDLE="$FIXTURE/bundle"
        DEVICE_IDENTITY_DIR="$FIXTURE/identity"
        PREFLIGHT_CLIENT_BINARY="$FIXTURE/candidate"
        SYSTEMD_DIR="$FIXTURE/systemd"
        ENV_DIR="$FIXTURE/env"
        ROOT="$FIXTURE/root"
        RESIDUE_STATUS=%(residue)s
        log() { printf '%%s\\n' "$*" >> "$FIXTURE/calls"; }
        detect_os_kind() { printf linux; }
        systemd_activation_requested() { return 0; }
        device_relay_geneva_absent() { return 0; }
        enrolled_package_residue_status() { printf '%%s\\n' "$RESIDUE_STATUS"; }
        device_assess_full_wide_host() { log assess; printf 'schema=aegis_device_guard_v1\\narmed=1\\nuplink=eth0\\nmanager=systemd-networkd.service\\n'; }
        install_atomic_write() { [[ "$1" == "$FIXTURE/"* ]] || return 97; log "write $1"; [[ "${4:-}" != validate ]] || return 0; cat > "$1"; }
        install_copy_file() { [[ "$2" == "$FIXTURE/"* ]] || return 97; log "copy $2"; cp "$1" "$2"; chmod "$3" "$2"; }
        device_bundle_render() { log render; printf 'rendered\\n' > "${@: -1}"; }
        inject_client_service_state_path() { log inject; }
        device_validate_config() { log validate; }
        prepare_client_config_boundary() { log config-boundary; }
        ensure_dir() { [[ "$1" == "$FIXTURE/"* ]] || return 97; mkdir -p "$1"; }
        install_client_wide_helpers() { log helpers; }
        install_client_service_assets() { log service-assets; }
        systemctl() { log "systemctl $*"; [[ "$1" != is-active ]]; }
        activate_device_full_wide_capture() { log activate; return 0; }
        record_product_mode() { log mode-record; }
        write_install_manifest() { log manifest; }
        seal_enrolled_package_residue() { log seal; }
        apply_existing_install_choice() { log ILLEGAL_LEGACY_PURGE; return 99; }
        install_device_full_wide_role "$FIXTURE/prefix" "$FIXTURE/config" "$FIXTURE/runtime" "$FIXTURE/logs" /dev/null upgrade 0
    """) % {"residue": residue}
    script = fixture / "run.sh"
    script.write_text("set -euo pipefail\n" + body + "\n" + stubs)
    done = subprocess.run(["bash", str(script)], env=dict(os.environ, FIXTURE=str(fixture)),
                          capture_output=True, text=True)
    calls = (fixture / "calls").read_text() if (fixture / "calls").exists() else ""
    return done.returncode, done.stdout + done.stderr, calls


class PackagePayloadSnapshot(unittest.TestCase):
    setUp = EnrolledResidue.setUp
    functions = EnrolledResidue.functions
    seal = EnrolledResidue.seal

    def test_armed_upgrade_never_requests_residue_resume(self):
        identity = self.root / "var/lib/aegis-identity/client"
        config = self.root / "etc/aegis/client"
        identity.parent.mkdir(parents=True)
        config.parent.mkdir(parents=True)
        self.identity.rename(identity)
        self.config.rename(config)
        self.identity, self.config = identity, config
        self.seal()
        state = self.root / "var/lib/aegis-install/client/device-guard.conf"
        write_file(state, b"armed=1\n", 0o600)
        unit = self.root / "etc/systemd/system/aegis-foreign-policy-monitor.service"
        write_file(unit, b"unit\n", 0o644)
        sums = self.root / "md5sums"
        sums.write_text(hashlib.md5(unit.read_bytes()).hexdigest() + "  etc/systemd/system/" + unit.name + "\n")
        write_file(self.root / "usr/share/aegis/install.sh", self.installer.read_bytes(), 0o755)
        python = SPLIT.split("# AEGIS_PACKAGE_PAYLOAD_PY_BEGIN", 1)[1].split("# AEGIS_PACKAGE_PAYLOAD_PY_END", 1)[0]
        python = python.replace("AEGIS_RESUME_INSTALL_SHA256", repr(hashlib.sha256(self.installer.read_bytes()).hexdigest()))
        done = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(self.root)],
                              input=python, capture_output=True, text=True, env=self.env)
        self.assertEqual(done.returncode, 0, "an armed configure must not request resume (10)")

    def assert_fresh_auto_admitted(self, root):
        from scripts.tests.test_auto_passive_package_uninstall import coordinator
        def mapped(path):
            path = Path(path)
            return path if str(path).startswith(str(root)) else root / str(path).lstrip("/")
        template = (ROOT / "packaging/systemd/aegis-client.service").read_bytes()
        rendered = template
        for key, value in ((b"ENV_FILE", b"/etc/default/aegis-client"),
                           (b"STATE_DIR", b"/var/lib/aegis-client"),
                           (b"BIN", b"/usr/local/bin/aegis-client"),
                           (b"CONFIG", b"/etc/aegis/client/aegis.toml"),
                           (b"RUNTIME_EVENTS_JSONL", b"/var/log/aegis-client/runtime-events.jsonl")):
            rendered = rendered.replace(b"__AEGIS_CLIENT_" + key + b"__", value)
        def output(argv, **kwargs):
            if argv[:2] == ["/usr/bin/dpkg-deb", "--field"]:
                return b"1\n" if argv[-1] == "Version" else b"amd64\n"
            if argv[:2] == ["/usr/bin/dpkg-query", "--show"]:
                return b"install ok installed\n1\namd64\n"
            if argv[:2] == ["/usr/bin/dpkg-query", "--search"]:
                return ("aegis-client: " + argv[-1] + "\n").encode()
            return b""
        def read(path, *args):
            if str(path).endswith("packaging/systemd/aegis-client.service"):
                return template
            if str(path).endswith("usr/lib/systemd/system/aegis-client.service"):
                return rendered
            return b"environment\n"
        payload = root / "inert-payload"
        write_file(payload, b"same installed and retained payload\n", 0o644)
        with mock.patch.object(coordinator, "Path", side_effect=mapped), \
             mock.patch.object(coordinator.sys, "platform", "linux"), \
             mock.patch.object(coordinator.os, "geteuid", return_value=0), \
             mock.patch.object(coordinator, "fresh_package_lock"), \
             mock.patch.object(coordinator, "signed_client_package", return_value=(root / "client.deb", None)), \
             mock.patch.object(coordinator, "_aborted_package_requires_reapply", return_value=False), \
             mock.patch.object(coordinator, "call_output", side_effect=output), \
             mock.patch.object(coordinator, "held_root_file", side_effect=lambda *a: os.open(payload, os.O_RDONLY)), \
             mock.patch.object(coordinator, "retained_client_helper_source", return_value=(payload, 0o755)), \
             mock.patch.object(coordinator, "bounded_root_bytes", side_effect=read), \
             mock.patch.object(coordinator, "fresh_pid1_unit"):
            self.assertEqual(coordinator.fresh_installed_package(str(root / "public"), 0), "fresh")

    def test_postinst_keeps_fresh_metadata_empty_and_resumes_only_removed_owner(self):
        begin = "# AEGIS_PACKAGE_PAYLOAD_PY_BEGIN"
        end = "# AEGIS_PACKAGE_PAYLOAD_PY_END"
        self.assertIn(begin, SPLIT)
        python = SPLIT.split(begin, 1)[1].split(end, 1)[0]
        python = python.replace("AEGIS_RESUME_INSTALL_SHA256", repr(hashlib.sha256(self.installer.read_bytes()).hexdigest()))
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            unit = root / "etc/systemd/system/aegis-foreign-policy-monitor.service"
            data = b"[Unit]\nDescription=monitor\n"
            write_file(unit, data, 0o644)
            sums = root / "md5sums"
            sums.write_text("%s  etc/systemd/system/aegis-foreign-policy-monitor.service\n" % hashlib.md5(data).hexdigest())
            env = dict(os.environ, AEGIS_UNINSTALL_SKIP_ROOT_CHECK="1")
            done = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                  input=python, capture_output=True, text=True, env=env)
            self.assertEqual(done.returncode, 0, done.stderr)
            stored = root / "var/lib/aegis-install/client/package-payload/etc/systemd/system/aegis-foreign-policy-monitor.service"
            self.assertFalse(stored.exists())
            self.assertFalse((root / "var/lib/aegis-install/client").exists())
            self.assert_fresh_auto_admitted(root)
            identity = root / "var/lib/aegis-identity/client"
            config = root / "etc/aegis/client"
            installer = b"#!/bin/bash\necho enrolled-installer\n"
            members = {
                "bundle.json": b'{"schema":"aegis_device_bundle_v4"}\n',
                "outer-ca.pem": b"outer-ca\n",
                "inner-ca.pem": b"inner-ca\n",
                "device-ca.pem": self.ca,
            }
            live = {
                "config_sha256": b"client-config\n",
                "ca_sha256": b"outer-ca\n",
                "inner_ca_sha256": b"inner-ca\n",
                "device_key_sha256": self.key,
                "device_pem_sha256": self.certs[0],
            }
            write_file(config / "aegis.toml", live["config_sha256"], 0o600)
            write_file(config / "ca.pem", live["ca_sha256"], 0o600)
            write_file(config / "inner-ca.pem", live["inner_ca_sha256"], 0o600)
            write_file(identity / "device.key", live["device_key_sha256"], 0o600)
            write_file(identity / "device.pem", live["device_pem_sha256"], 0o600)
            write_file(identity / "residue-install.sh", installer, 0o700)
            write_file(root / "usr/share/aegis/install.sh", installer, 0o755)
            residue_names = {
                "bundle.json": "residue-bundle.json",
                "outer-ca.pem": "residue-outer-ca.pem",
                "inner-ca.pem": "residue-inner-ca.pem",
                "device-ca.pem": "residue-device-ca.pem",
            }
            for member, leaf in residue_names.items():
                write_file(identity / leaf, members[member], 0o600)
            identity.mkdir(mode=0o700, exist_ok=True)
            identity.chmod(0o700)
            seal = {
                "schema": "aegis_enrolled_package_residue_v1",
                "device_id": DEVICE_ID,
                "installer_sha256": hashlib.sha256(installer).hexdigest(),
                "bundle_sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in members.items()},
            }
            seal.update({name: hashlib.sha256(raw).hexdigest() for name, raw in live.items()})
            seal["config_disarmed_sha256"] = seal["config_sha256"]
            write_file(identity / "enrolled-residue.json",
                       __import__("json").dumps(seal).encode() + b"\n", 0o600)
            done = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                  input=python, capture_output=True, text=True, env=env)
            self.assertEqual(done.returncode, 10, done.stderr)
            # Certificate renewal must not invalidate a pre-renewal v1 seal.
            write_file(identity / "device.pem", self.certs[1], 0o600)
            renewed = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                     input=python, capture_output=True, text=True, env=env)
            self.assertEqual(renewed.returncode, 10, renewed.stderr)
            packaged_installer = root / "usr/share/aegis/install.sh"
            packaged_installer.write_bytes(b"#!/bin/bash\necho substituted\n")
            refused = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                     input=python, capture_output=True, text=True, env=env)
            self.assertEqual(refused.returncode, 1, refused.stderr)
            packaged_installer.write_bytes(installer)
            # An armed (or interrupted) owner is never a residue resume.
            state = root / "var/lib/aegis-install/client/device-guard.conf"
            write_file(state, b"armed=1\n", 0o600)
            write_file(identity / "device.pem", b"changed or invalid certificate", 0o600)
            upgraded = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                      input=python, capture_output=True, text=True, env=env)
            self.assertEqual(upgraded.returncode, 0, upgraded.stderr)
            state.unlink()
            write_file(identity / "device.pem", self.certs[1], 0o600)
            live_config = config / "aegis.toml"
            live_config.write_bytes(b"substituted-config\n")
            live_config.chmod(0o600)
            done = subprocess.run(["python3", "-I", "-B", "-", str(sums), str(root)],
                                  input=python, capture_output=True, text=True, env=env)
            self.assertEqual(done.returncode, 1, done.stderr)


class ExplicitRestorePreflight(unittest.TestCase):
    def test_existing_recover_deleted_units_are_all_staged_before_disarm(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            units = ("aegis-foreign-policy-monitor.service", "aegis-auto-clean-shutdown.service",
                     "aegis-device-dhcp-refresh.service", "aegis-device-dhcp-refresh.timer")
            sums = root / "md5sums"
            sums.write_text("".join("a" * 32 + "  etc/systemd/system/" + name + "\n" for name in units))
            for name in units:
                write_file(root / "etc/systemd/system" / name, b"currently installed\n", 0o644)
            payload = root / "payload"
            payload.mkdir()
            body = extract_function(UNINSTALL, "explicit_role_restore_preflight")
            body = body.replace('"/${rel}"', sh_quote(root) + '/"${rel}"')
            body = body.replace("/usr/share/aegis/package-payload", str(payload))
            body = body.replace("/var/lib/aegis-install/client/package-payload", str(payload))
            script = "set -euo pipefail\n" + body + "\n" + textwrap.dedent("""\
                explicit_role_release_deb() { return 1; }
                dpkg-query() { printf '%s\\n' "$SUMS"; }
                stage_package_unit() { printf '%s\\n' "$2" >> "$CALLS"; [[ "$2" != *"${BAD:-no-such-unit}" ]]; }
                explicit_role_restore_preflight
            """)
            calls = root / "calls"
            calls.touch()
            env = dict(os.environ, SUMS=str(sums), CALLS=str(calls))
            done = run_bash(script, env)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(calls.read_text().splitlines(), ["etc/systemd/system/" + name for name in units])
            for name in units:
                done = run_bash(script, dict(env, BAD=name))
                self.assertNotEqual(done.returncode, 0, name)


if __name__ == "__main__":
    unittest.main()
