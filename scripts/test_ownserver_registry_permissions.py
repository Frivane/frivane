#!/usr/bin/env python3
"""Real publication/chmod on private fixtures; privileged chown intent is recorded.

No compiler, root, services or host accounts. Metadata consequence checks are
bound to the current Rust guards; actual issuer/cancellation is BUILD_REQUIRED.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ('registry.json', 'registry.json.floor', 'registry.json.lock')
PRIVATE = ('registry.json.issuance.pending',
           'registry.json.enrollment-cancel-fixture-device.json', 'registry.json.pending')
PUBLICATION = 'aegis-core/src/secure_channel/registry_publication.rs'
STORAGE = 'aegis-core/src/secure_channel/registry_storage.rs'


def lex(text):
    """Bounded source-contract tokens; no private QA-module import in public tests."""
    tokens, i = [], 0
    raw = re.compile(r'(?:br|r)(#*)"')
    word = re.compile(r'[A-Za-z_0-9]+')
    char = re.compile(r"'(?:\\.|[^\\'])'")
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        if text.startswith('//', i):
            end = text.find('\n', i)
            i = len(text) if end < 0 else end + 1
            continue
        if text.startswith('/*', i):
            depth, i = 1, i + 2
            while depth and i < len(text):
                if text.startswith('/*', i):
                    depth, i = depth + 1, i + 2
                elif text.startswith('*/', i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth:
                raise AssertionError('unterminated Rust comment')
            continue
        start = i
        match = raw.match(text, i)
        if match:
            closing = '"' + match[1]
            end = text.find(closing, match.end())
            if end < 0:
                raise AssertionError('unterminated Rust raw string')
            i = end + len(closing)
        elif text[i] == '"':
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
            if i >= len(text):
                raise AssertionError('unterminated Rust string')
            i += 1
        else:
            match = char.match(text, i) or word.match(text, i)
            i = match.end() if match else i + 1
        tokens.append(text[start:i])
    return tokens


def group(tokens, start):
    pairs = {'(': ')', '[': ']', '{': '}'}
    if tokens[start] not in pairs:
        raise AssertionError('Rust body group required')
    stack = [pairs[tokens[start]]]
    for end in range(start + 1, len(tokens)):
        token = tokens[end]
        if token in pairs:
            stack.append(pairs[token])
        elif token in (')', ']', '}'):
            if not stack or token != stack.pop():
                raise AssertionError('unbalanced Rust body')
            if not stack:
                return tokens[start + 1:end], end + 1
    raise AssertionError('unterminated Rust body')


def rust_body(text, name):
    tokens = lex(text)
    starts = [i for i in range(len(tokens) - 1) if tokens[i:i + 2] == ['fn', name]]
    if len(starts) != 1:
        raise AssertionError('one Rust guard required: ' + name)
    start = tokens.index('{', starts[0])
    return group(tokens, start)[0]


def assert_body(test, text, name, expected):
    # Whole token body, not presence of a guard that can be bypassed by `|| true`.
    # No evaluation/simulation of Rust; comments/formatting are not policy.
    test.assertEqual(rust_body(text, name), lex(expected), 'Rust custody guard changed: ' + name)


def calls(text, name):
    """Tokenized call arguments, excluding function declarations and comments."""
    tokens = lex(text)
    return [group(tokens, i + 1)[0] for i, token in enumerate(tokens[:-1])
            if token == name and tokens[i + 1] == '(' and (i == 0 or tokens[i - 1] != 'fn')]


class RegistryPermissions(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            'registry_permissions_installer', ROOT / 'aegis-provision/installer/install-own-server.py')
        self.installer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.installer)
        temporary = tempfile.TemporaryDirectory(prefix='ownserver-registry-perms-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        self.state = self.directory / 'state'
        self.etc = self.directory / 'etc'
        self.state.mkdir(mode=0o700)
        self.etc.mkdir(mode=0o700)

    def write(self, name, mode=0o600):
        path = self.state / name
        path.write_text(json.dumps({'synthetic_public_metadata': name}) + '\n')
        path.chmod(mode)
        return path

    def publish(self):
        calls = []
        def record(path, user=None, group=None):
            calls.append((Path(path), user, group))
        with patch.object(self.installer, 'ROOT', self.state), \
                patch.object(self.installer, 'ETC', self.etc), \
                patch.object(self.installer.shutil, 'chown', side_effect=record), \
                patch.object(self.installer, 'run', side_effect=AssertionError('publication must not run commands')):
            # Execute the production function and its real chown wrapper; only
            # shutil's privileged ownership syscall is replaced, not chmod.
            self.installer.publish_service_files()
        return [(path, user, group) for path, user, group in calls if path != self.state]

    @staticmethod
    def fingerprint(path):
        metadata = path.stat()
        return metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode), path.read_bytes()

    def test_publication_changes_only_three_exact_registry_names(self):
        for name in PUBLIC:
            self.write(name)
        before = {name: self.fingerprint(self.write(name)) for name in PRIVATE}
        calls = self.publish()
        for name in PRIVATE:
            self.assertEqual(oct(stat.S_IMODE((self.state / name).stat().st_mode)), '0o600',
                             'private sidecar mode changed: ' + name)
            self.assertEqual(self.fingerprint(self.state / name), before[name])
        self.assertEqual(set(calls), {(self.state / name, 'root', self.installer.SHARE_GROUP)
                                     for name in PUBLIC})
        for name in PUBLIC:
            self.assertEqual(stat.S_IMODE((self.state / name).stat().st_mode), 0o640)

    def test_unknown_prefix_names_and_receipt_directories_are_untouched(self):
        names = ('registry.json.operator-note', 'registry.json.pending.backup', 'registry.jsonx')
        before = {name: self.fingerprint(self.write(name)) for name in names}
        receipts = self.state / ('registry.json.issuance-receipts-' + 'a' * 64)
        receipts.mkdir(mode=0o700)
        receipt = receipts / 'receipt.json'
        receipt.write_text('synthetic public certificate receipt')
        receipt.chmod(0o600)
        receipt_before = self.fingerprint(receipt)
        self.assertEqual(self.publish(), [])
        for name in names:
            self.assertEqual(self.fingerprint(self.state / name), before[name])
        self.assertEqual(stat.S_IMODE(receipts.stat().st_mode), 0o700)
        self.assertEqual(self.fingerprint(receipt), receipt_before)

    def test_unknown_prefix_symlink_does_not_publish_its_target(self):
        target = self.directory / 'private-target'
        target.write_text('synthetic private fixture, not a key')
        target.chmod(0o600)
        alias = self.state / 'registry.json.operator-alias'
        alias.symlink_to(target)
        before = self.fingerprint(target)
        self.assertEqual(self.publish(), [])
        self.assertTrue(alias.is_symlink())
        self.assertEqual(self.fingerprint(target), before)

    def test_absent_public_file_keeps_previous_skip_without_creation_or_error(self):
        for missing in PUBLIC:
            with self.subTest(missing=missing):
                for name in PUBLIC:
                    (self.state / name).unlink(missing_ok=True)
                    if name != missing:
                        self.write(name)
                calls = self.publish()
                self.assertFalse((self.state / missing).exists())
                self.assertEqual(set(calls), {(self.state / name, 'root', self.installer.SHARE_GROUP)
                                             for name in PUBLIC if name != missing})

    def test_private_metadata_passes_current_rust_owner_and_mode_guards(self):
        # Source-bound metadata regression, NOT execution of the Rust reader,
        # certificate proof, recovery or cancellation transaction.
        store = (ROOT / 'aegis-server/src/enrollment_store.rs').read_text()
        store = store[store.index('fn open_file('):store.index('fn read_file(')]
        self.assertIn('metadata.uid()!=unsafe{libc::geteuid()}'
                      '||metadata.mode()&ifprivate{0o077}else{0o022}!=0'
                      '||metadata.nlink()!=1', ''.join(store.split()))
        storage = (ROOT / 'aegis-core/src/secure_channel/registry_storage.rs').read_text()
        guarded = lex('''
            let path = cancellation_path(registry_path, device_id)?;
            let Some((bytes, metadata)) = optional(read_file(&path, 1024))? else { return Ok(None); };
            #[cfg(unix)] {
                use std::os::unix::fs::MetadataExt;
                if !publication::private_owner(&path, metadata.uid())? || metadata.mode() & 0o7777 != 0o600 {
                    return Err(invalid("cancellation intent requires exact owner-private custody",));
                }
            }
        ''')
        self.assertEqual(rust_body(storage, 'load_cancellation_intent')[:len(guarded)], guarded,
                         'cancellation owner/mode gate must run before parsing private bytes')
        for name in PRIVATE:
            self.write(name)
        self.publish()
        for name in PRIVATE:
            path = self.state / name
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                metadata = os.fstat(fd)
                self.assertTrue(stat.S_ISREG(metadata.st_mode))
                self.assertEqual(metadata.st_uid, os.geteuid())
                self.assertEqual(metadata.st_nlink, 1)
                self.assertLess(metadata.st_size, 1024)
                self.assertEqual(metadata.st_mode & 0o077, 0,
                                 'issuer private permission gate would reject: ' + name)
                self.assertEqual(metadata.st_mode & 0o7777, 0o600,
                                 'cancellation exact-0600 gate would reject: ' + name)
                json.loads(os.read(fd, 1024))
            finally:
                os.close(fd)

    def test_private_owner_is_exact_uid_scoped_not_a_reader_role(self):
        source = (ROOT / PUBLICATION).read_text()
        assert_body(self, source, 'private_owner', '''
            let uid = unsafe { libc::geteuid() };
            if !scoped(path) { return Ok(owner == uid); }
            let b = load_binding()?;
            Ok(matches!(kind(path)?, RoleFile::Private)
                && owner == b.writer_uid && (uid == 0 || uid == b.writer_uid))
        ''')
        assert_body(self, source, 'scoped', '''
            path.parent() == Path::new(REGISTRY).parent()
        ''')
        assert_body(self, source, 'kind', '''
            let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(refused)?;
            match name {
                "registry.json" | "registry.json.floor" | "registry.json.lock" => Ok(RoleFile::Delivered),
                "registry.json.pending" => Ok(RoleFile::Private),
                _ => {
                    let id = name.strip_prefix("registry.json.enrollment-cancel-")
                        .and_then(|s| s.strip_suffix(".json")).ok_or_else(refused)?;
                    super::super::validate_device_id(id)?;
                    Ok(RoleFile::Private)
                }
            }
        ''')
        assert_body(self, source, 'allows', '''
            let mode = match kind { RoleFile::Delivered => 0o640, RoleFile::Private => 0o600, };
            let privileged_reader = uid == 0 || uid == self.writer_uid;
            self.valid() && file.regular && file.nlink == 1 && file.uid == self.writer_uid
                && file.gid == self.reader_gid && file.mode == mode
                && (privileged_reader || (matches!(kind, RoleFile::Delivered) && gid == self.reader_gid))
        ''')

    def test_writer_binding_is_root_pinned_not_self_authorized(self):
        source = (ROOT / PUBLICATION).read_text()
        tokens = lex(source)
        for declaration in [
                'const REGISTRY: &str = "/var/lib/aegis-own-registry/registry.json";',
                'const DESCRIPTOR: &str = "/etc/aegis-own/registry-publication.json";',
                '''#[derive(Deserialize)] #[serde(deny_unknown_fields)] struct Binding {
                    schema: String, registry: String, writer_uid: u32, reader_gid: u32,
                }''']:
            expected = lex(declaration)
            self.assertTrue(any(tokens[i:i + len(expected)] == expected for i in range(len(tokens))),
                            'fixed publication namespace/descriptor required')
        assert_body(self, source, 'root_descriptor_file', '''
            file.regular && file.uid == 0 && file.nlink == 1 && matches!(file.mode, 0o600 | 0o640 | 0o644)
        ''')
        assert_body(self, source, 'root_ancestry', '''
            if parent.canonicalize()? != parent { return Err(refused()); }
            for ancestor in parent.ancestors() {
                let m = fs::symlink_metadata(ancestor)?;
                if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 { return Err(refused()); }
            }
            Ok(())
        ''')
        assert_body(self, source, 'valid', '''
            self.schema == "aegis.own-server.registry-publication.v1" && self.registry == REGISTRY
                && self.writer_uid != 0 && self.reader_gid != 0
        ''')
        assert_body(self, source, 'parent', '''
            self.valid() && directory && uid == self.writer_uid && gid == self.reader_gid && mode == 0o2750
        ''')
        assert_body(self, source, 'load_binding', '''
            let path = Path::new(DESCRIPTOR);
            root_ancestry(path.parent().ok_or_else(refused)?)?;
            let mut file = OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
            let before = file.metadata()?;
            if !root_descriptor_file(&facts(&before)) || before.len() > 4096 { return Err(refused()); }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes)?;
            if bytes.len() > 4096 || stamp(&before) != stamp(&file.metadata()?)
                || stamp(&before) != stamp(&fs::symlink_metadata(path)?) { return Err(refused()); }
            let binding: Binding = serde_json::from_slice(&bytes).map_err(|_| refused())?;
            if !binding.valid() { return Err(refused()); }
            let parent = Path::new(REGISTRY).parent().ok_or_else(refused)?;
            root_ancestry(parent.parent().ok_or_else(refused)?)?;
            let m = fs::symlink_metadata(parent)?;
            if parent.canonicalize()? != parent
                || !binding.parent(m.uid(), m.gid(), m.mode() & 0o7777, m.is_dir()) { return Err(refused()); }
            Ok(binding)
        ''')

    def test_publication_open_checks_private_mode_before_returning_bytes(self):
        source = (ROOT / PUBLICATION).read_text()
        assert_body(self, source, 'open', '''
            if !scoped(path) { return Ok(None); }
            let role = kind(path)?;
            let binding = load_binding()?;
            let file = OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path)?;
            let m = file.metadata()?;
            if m.len() > limit || !binding.allows(&facts(&m), role, unsafe { libc::geteuid() },
                unsafe { libc::getegid() }) { return Err(refused()); }
            Ok(Some((file, m)))
        ''')
        assert_body(self, source, 'facts', '''
            Facts { uid: metadata.uid(), gid: metadata.gid(), mode: metadata.mode() & 0o7777,
                nlink: metadata.nlink(), regular: metadata.is_file(), }
        ''')
        assert_body(self, source, 'stamp', '''
            (m.dev(), m.ino(), m.nlink(), m.len(), m.uid(), m.gid(), m.mode(),
                m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(),)
        ''')
        storage = (ROOT / 'aegis-core/src/secure_channel/registry_storage.rs').read_text()
        body = rust_body(storage, 'open_file')
        prefix = lex('#[cfg(unix)] if let Some(file) = publication::open(path, limit)? { return Ok(file); }')
        self.assertEqual(body[:len(prefix)], prefix,
                         'publication open must precede legacy storage admission')

    def test_earlier_0640_damage_is_not_silently_repaired_by_publication(self):
        before = {name: self.fingerprint(self.write(name, 0o640)) for name in PRIVATE}
        self.assertEqual(self.publish(), [])
        for name in PRIVATE:
            self.assertEqual(self.fingerprint(self.state / name), before[name])
            self.assertNotEqual((self.state / name).stat().st_mode & 0o077, 0,
                                'existing damage still needs explicit offline repair')

    def test_prepare_output_selects_exact_mode_by_role_before_publication(self):
        # Pin the WRITE function, not the same match in the read-side `allows`.
        # A removed arm, wildcard fallback, inherited mode or early return refuses.
        source = (ROOT / PUBLICATION).read_text()
        assert_body(self, source, 'output_context', '''
            #[cfg(test)]
            if let Some(context) = tests::fixture_output_context(path, file)? {
                return Ok(Some(context));
            }
            if !scoped(path) { return Ok(None); }
            let binding = load_binding()?;
            let role = kind(path)?;
            let m = file.metadata()?;
            Ok(Some(OutputContext { binding, role, file: facts(&m), caller: unsafe { libc::geteuid() }, }))
        ''')
        assert_body(self, source, 'prepare_output', '''
            let Some(OutputContext { binding: b, role, file: m, caller, }) = output_context(path, file)? else {
                return Ok(());
            };
            if !b.writer(caller)
                || m.uid != b.writer_uid || m.gid != b.reader_gid
                || !m.regular || m.nlink != 1
                || !matches!(m.mode, 0o600 | 0o640) {
                return Err(refused());
            }
            let mode = match role {
                RoleFile::Delivered => 0o640,
                RoleFile::Private => 0o600,
            };
            file.set_permissions(fs::Permissions::from_mode(mode))
        ''')

    def test_write_mode_and_private_callsite_inventory_is_explicit(self):
        publication = (ROOT / PUBLICATION).read_text()
        storage = (ROOT / STORAGE).read_text()
        # Nonempty mode(...) is the sole OpenOptions creation-mode setter.
        # New setters/creation routes require an explicit review of this inventory.
        self.assertEqual([c for c in calls(storage, 'mode') if c], [lex('0o600')])
        self.assertEqual([c for c in calls(publication, 'mode') if c], [])
        for source, expected in [(publication, 'mode'), (storage, 'metadata.mode() & 0o640')]:
            self.assertEqual(calls(source, 'from_mode'), [lex(expected)])
            self.assertEqual(calls(source, 'set_permissions'),
                             [lex('fs::Permissions::from_mode(' + expected + ')')])
        self.assertEqual(calls(storage, 'new_in'), [lex('&self.parent')])
        self.assertEqual(calls(storage, 'atomic_write'), [
            lex('&path, &serde_json::to_vec(&value).map_err(io::Error::other)?, None, true,'),
            lex('&pending_name, &bytes, None, true'),
            lex('&floor_name, &serde_json::to_vec(&incoming).map_err(io::Error::other)?, metadata, floor.is_none(),'),
            lex('&self.path, &bytes, metadata, existing.is_none()'),
        ], 'private sidecars must not inherit delivered-file metadata')

    def test_atomic_write_applies_role_after_inheritance_before_bytes_and_persist(self):
        source = (ROOT / STORAGE).read_text()
        assert_body(self, source, 'atomic_write', '''
            let mut staging = tempfile::NamedTempFile::new_in(&self.parent)?;
            if let Some(metadata) = metadata {
                preserve_permissions(staging.as_file(), metadata)?;
            }
            #[cfg(unix)]
            publication::prepare_output(path, staging.as_file())?;
            staging.write_all(bytes)?;
            staging.as_file().sync_all()?;
            if new {
                staging.persist_noclobber(path).map_err(|error| error.error)?;
            } else {
                staging.persist(path).map_err(|error| error.error)?;
            }
            File::open(&self.parent)?.sync_all()
        ''')
        # This inherited mode is for replacement of existing delivered files;
        # atomic_write's role gate runs AFTER it. Private call sites pass None.
        assert_body(self, source, 'preserve_permissions', '''
            #[cfg(unix)] {
                use std::os::fd::AsRawFd;
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let current = file.metadata()?;
                if (current.uid(), current.gid()) != (metadata.uid(), metadata.gid()) {
                    if unsafe { libc::fchown(file.as_raw_fd(), metadata.uid(), metadata.gid()) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                if current.mode() & 0o777 != metadata.mode() & 0o640 {
                    file.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o640))?;
                }
            }
            #[cfg(not(unix))] let _ = (file, metadata);
            Ok(())
        ''')

    def test_lock_creation_and_final_mode_keep_delivered_role_custody(self):
        # The other creation path: start private, validate/lock, then prepare
        # Delivered output; legacy registry permission preservation stays bounded.
        assert_body(self, (ROOT / STORAGE).read_text(), 'begin_inner', '''
            #[cfg(unix)] publication::require_writer(path)?;
            if !cfg!(unix) {
                return Err(io::Error::new(io::ErrorKind::Unsupported,
                    "server registry publication requires Unix durability support",));
            }
            let parent = crate::secret_file::trusted_parent(path)?;
            let path = parent.join(path.file_name()
                .ok_or_else(|| invalid("registry needs a filename"))?,);
            let mut sidecar = path.as_os_str().to_os_string();
            sidecar.push(".lock");
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).read(true).write(true);
            #[cfg(unix)] {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let lock_path = PathBuf::from(sidecar);
            let file = options.open(&lock_path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() != 0 {
                return Err(invalid("device registry lock must be an empty regular file",));
            }
            #[cfg(unix)] {
                use std::os::unix::fs::MetadataExt;
                let uid = unsafe { libc::geteuid() };
                let forbidden = if uid == 0 { 0o037 } else { 0o077 };
                let pinned = publication::writer_lock(&path, &metadata)?;
                if metadata.uid() != uid || (!pinned && metadata.mode() & forbidden != 0)
                    || metadata.nlink() != 1 {
                    return Err(invalid("device registry lock ownership invalid"));
                }
            }
            let started = Instant::now();
            loop {
                match file.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) if started.elapsed() < Duration::from_secs(5) => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(fs::TryLockError::WouldBlock) => {
                        return Err(io::Error::new(io::ErrorKind::WouldBlock,
                            "device registry transaction busy",));
                    }
                    Err(fs::TryLockError::Error(error)) => return Err(error),
                }
            }
            #[cfg(unix)] publication::prepare_output(&lock_path, &file)?;
            file.sync_all()?;
            if let Some((_, metadata)) = optional(read_file(&path, MAX_REGISTRY_BYTES))? {
                preserve_permissions(&file, &metadata)?;
                file.sync_all()?;
            }
            if !issuance { reject_issuance_barrier(&path)?; }
            Ok(Self { _lock: file, path, parent, issuance, })
        ''')


if __name__ == '__main__':
    unittest.main()
