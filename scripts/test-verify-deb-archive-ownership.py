#!/usr/bin/env python3
"""Real ar/xz/tar ownership regressions for the DEB publication gate."""

import io
import importlib.util
import lzma
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest


LEGACY = Path(__file__).parent / 'tests/fixtures/deb_ownership_legacy.py'
CHECKER = Path(__file__).with_name('verify-deb-archive-ownership')


def checker_command():
    native = os.environ.get('AEGIS_DEB_OWNERSHIP_BINARY')
    return [native] if native else ['bash', str(CHECKER)]


def archive(owners):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as tar:
        for row in owners:
            name, is_dir, uid, gid = row[:4]
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
            info.uid, info.gid = uid, gid
            info.mode = row[4] if len(row) == 5 else (0o755 if is_dir else 0o644)
            if not is_dir:
                payload = b'test\n'
                info.size = len(payload)
                tar.addfile(info, io.BytesIO(payload))
            else:
                tar.addfile(info)
    return lzma.compress(output.getvalue())


def ar_member(name, payload):
    header = (f'{name}/'.ljust(16) + '0'.ljust(12) + '0'.ljust(6)
              + '0'.ljust(6) + '100644'.ljust(8)
              + str(len(payload)).ljust(10) + '`\n').encode('ascii')
    assert len(header) == 60
    return header + payload + (b'\n' if len(payload) % 2 else b'')


def deb(control, data):
    return deb_archives(archive(control), archive(data))


def deb_archives(control, data):
    return (b'!<arch>\n' + ar_member('debian-binary', b'2.0\n')
            + ar_member('control.tar.xz', control)
            + ar_member('data.tar.xz', data))


class OwnershipContract(unittest.TestCase):
    def test_decoded_stream_cap_includes_hidden_tar_metadata(self):
        spec = importlib.util.spec_from_file_location('deb_owner', LEGACY)
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        bounded = checker.BoundedReader(io.BytesIO(b'metadata'), 4)
        with self.assertRaises(checker.InvalidDeb):
            bounded.read(8)

    def check(self, control, data, expected):
        with tempfile.TemporaryDirectory(prefix='aegis-deb-owner-') as tmp:
            path = Path(tmp) / 'test.deb'
            path.write_bytes(deb(control, data))
            result = subprocess.run([*checker_command(), str(path)],
                                    capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, expected, result.stderr)

    def test_root_control_and_data_pass(self):
        self.check([('./', True, 0, 0), ('./control', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/', True, 0, 0),
                    ('./usr/app', False, 0, 0)], 0)

    def test_nonroot_data_file_refused(self):
        self.check([('./', True, 0, 0), ('./control', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/app', False, 501, 0)], 1)

    def test_nonroot_data_directory_refused(self):
        self.check([('./', True, 0, 0), ('./control', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/', True, 0, 501)], 1)

    def test_group_writable_data_directory_refused(self):
        self.check([('./', True, 0, 0), ('./control', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/', True, 0, 0, 0o775)], 1)

    def test_world_writable_control_directory_refused(self):
        self.check([('./', True, 0, 0, 0o777), ('./control', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/app', False, 0, 0)], 1)

    def test_nonroot_control_file_refused(self):
        self.check([('./', True, 0, 0), ('./postinst', False, 501, 0)],
                   [('./', True, 0, 0), ('./usr/app', False, 0, 0)], 1)

    def test_nonroot_control_directory_refused(self):
        self.check([('./', True, 501, 0), ('./postinst', False, 0, 0)],
                   [('./', True, 0, 0), ('./usr/app', False, 0, 0)], 1)

    def test_expanded_size_refused_before_member_payload(self):
        raw = bytearray(lzma.decompress(archive([('./', True, 0, 0),
                                                 ('./usr/app', False, 0, 0)])))
        header = 512  # The second tar member follows the root directory.
        raw[header + 124:header + 136] = b'10000000001\0'  # More than 1 GiB.
        raw[header + 148:header + 156] = b'        '
        checksum = sum(raw[header:header + 512])
        raw[header + 148:header + 156] = f'{checksum:06o}\0 '.encode()
        with tempfile.TemporaryDirectory(prefix='aegis-deb-owner-') as tmp:
            path = Path(tmp) / 'test.deb'
            path.write_bytes(deb_archives(archive([('./', True, 0, 0),
                                                   ('./control', False, 0, 0)]),
                                          lzma.compress(raw)))
            result = subprocess.run([*checker_command(), str(path)],
                                    capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn('expanded members exceed 1 GiB', result.stderr)


class DifferentialContract(unittest.TestCase):
    def compare(self, body, label):
        with tempfile.TemporaryDirectory(prefix='aegis-deb-diff-') as tmp:
            path = Path(tmp) / 'test.deb'
            path.write_bytes(body)
            commands = ([sys.executable, '-I', '-B', str(LEGACY)], checker_command())
            results = [subprocess.run([*command, str(path)], capture_output=True,
                                      timeout=40, check=False) for command in commands]
            self.assertEqual((results[0].returncode, results[0].stdout, results[0].stderr),
                             (results[1].returncode, results[1].stdout, results[1].stderr), label)

    def test_cli_help_arguments_and_exit_codes(self):
        loader = ("import importlib.util,sys; path=sys.argv.pop(1); "
                  "spec=importlib.util.spec_from_file_location('legacy',path); "
                  "module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); "
                  "sys.argv[0]='verify-deb-archive-ownership'; raise SystemExit(module.main())")
        for args in ([], ['--help'], ['-h'], ['--'], ['--', '-h'], ['-x'],
                     ['dummy', '-x'], ['one', 'two'], ['--help=bad'], ['--h'], ['-hfoo']):
            with self.subTest(arguments=args):
                commands = ([sys.executable, '-I', '-B', '-c', loader, str(LEGACY)], checker_command())
                results = [subprocess.run([*command, *args], capture_output=True,
                                          timeout=40, check=False) for command in commands]
                self.assertEqual((results[0].returncode, results[0].stdout, results[0].stderr),
                                 (results[1].returncode, results[1].stdout, results[1].stderr))

    def test_same_bytes_have_same_output_and_exit(self):
        control = archive([('./', True, 0, 0), ('./control', False, 0, 0)])
        root = archive([('./', True, 0, 0), ('./usr/app', False, 0, 0)])
        cases = {'root': deb_archives(control, root), 'magic': b'not a deb',
                 'header': b'!<arch>\nshort',
                 'missing': b'!<arch>\n' + ar_member('debian-binary', b'2.0\n'),
                 'version': deb_archives(control, root).replace(b'2.0\n', b'1.0\n', 1),
                 'duplicate': deb_archives(control, root) + ar_member('debian-binary', b'2.0\n'),
                 'unexpected': deb_archives(control, root) + ar_member('other', b''),
                 'concatenated': deb_archives(control, root + root),
                 'trailing': deb_archives(control, root + b'junk'),
                 'padding': deb_archives(control, root + b'\0' * 4),
                 'truncated-xz': deb_archives(control, root[:-8]),
                 'corrupt-xz': deb_archives(control, root[:40] + b'broken' + root[46:])}
        for uid, gid in ((501, 0), (0, 501), (-1, 0)):
            cases[f'owner-{uid}-{gid}'] = deb_archives(
                control, archive([('./file', False, uid, gid)]))
        for mode in (0o755, 0o775, 0o777, 0o1777):
            cases[f'dir-{mode:o}'] = deb_archives(
                control, archive([('./dir/', True, 0, 0, mode)]))
        for fmt in (tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            for owner in ('0', '501'):
                output = io.BytesIO()
                with tarfile.open(fileobj=output, mode='w', format=fmt) as tar:
                    info = tarfile.TarInfo('long/' * (30 if fmt != tarfile.USTAR_FORMAT else 1) + 'file')
                    if fmt == tarfile.PAX_FORMAT:
                        info.pax_headers = {'uid': owner, 'gid': '0'}
                    else:
                        info.uid = int(owner)
                    tar.addfile(info)
                cases[f'format-{fmt}-{owner}'] = deb_archives(control, lzma.compress(output.getvalue()))
        for owner in ('0', '501', '9' * 100, '1_0', '0_0', '١', '٠', '--1'):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=tarfile.PAX_FORMAT,
                              pax_headers={'uid': owner}) as tar:
                tar.addfile(tarfile.TarInfo('global-owner'))
            cases[f'global-{owner}'] = deb_archives(control, lzma.compress(output.getvalue()))
        cases['empty-tar'] = deb_archives(control, lzma.compress(b''))
        cases['zero-tar'] = deb_archives(control, lzma.compress(bytes(1024)))
        raw = bytearray(lzma.decompress(root))
        raw[148] = ord('x')
        cases['bad-first-header'] = deb_archives(control, lzma.compress(raw))
        raw = bytearray(lzma.decompress(root))
        raw[512 + 148] = ord('x')
        cases['bad-later-header'] = deb_archives(control, lzma.compress(raw))
        for field in ('size', 'GNU.sparse.size', 'GNU.sparse.realsize'):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode='w', format=tarfile.PAX_FORMAT) as tar:
                info = tarfile.TarInfo('large-logical-file')
                info.pax_headers = {field: str(1024 * 1024 * 1024 + 1)}
                tar.addfile(info)
            cases[f'logical-{field}'] = deb_archives(control, lzma.compress(output.getvalue()))
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode='w') as tar:
            for index in range(10001):
                tar.addfile(tarfile.TarInfo(f'member-{index}'))
        cases['member-count'] = deb_archives(control, lzma.compress(output.getvalue()))
        for label, body in cases.items():
            with self.subTest(case=label):
                self.compare(body, label)


if __name__ == '__main__':
    unittest.main()
