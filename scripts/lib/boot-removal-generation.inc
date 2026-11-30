# Spliced into the client prerm/postrm where AEGIS_BOOT_REMOVAL_GENERATION is.
# The bytes are the generation the owner manifest records. A manifest with no
# complete four-digest record keeps the package roster. Foreign bytes match
# neither, and removal refuses before it deletes a policy file.
# Dracut publishes the four copies at 0644. Classic publishes them at 0755.
# One publication is one of those modes on all four files. Any other mode,
# including a mix, is not that publisher.
PUBLISHED_HELPER_DIR = 'usr/lib/aegis/initrd-policy'
PUBLISHED_HELPER_MODES = (0o644, 0o755)
PACKAGE_HELPER_DIR = 'usr/local/lib/aegis/helpers/lib/'
HELPER_BYTE_LIMIT = 4 << 20
RETAINED_HELPER_REFUSAL = (
    'AEGIS removal refused: the boot policy remains but its retained helper is missing or changed. '
    "Run the release bundle's install.sh initrd-policy uninstall, then purge again. "
    'The client files were kept.')


def _hex64(value):
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _recorded_helper_digests():
    """The four published helper digests, or None when the record is incomplete."""
    owned = _boot_manifest_phase('owned')
    if not isinstance(owned, dict):
        return None
    recorded = {}
    for name in BOOT_HELPER_FILES:
        digest = owned.get('/' + PUBLISHED_HELPER_DIR + '/' + name)
        if not _hex64(digest):
            return None
        recorded[name] = digest
    return recorded


def _helper_file_bytes(relative, mode):
    """Read one private helper through the nofollow ancestor walk."""
    parent, leaf = _open_relative_parent(relative)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    not _owned_identity(info) or stat.S_IMODE(info.st_mode) != mode or
                    not 0 < info.st_size <= HELPER_BYTE_LIMIT):
                raise ValueError('helper generation is not a private regular file')
            raw = os.read(fd, info.st_size + 1)
            if len(raw) != info.st_size:
                raise ValueError('helper generation changed while it was read')
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _matching_generation(directory, mode, recorded):
    """All four files in directory, or None when any file is absent or foreign."""
    found = {}
    for name in BOOT_HELPER_FILES:
        try:
            raw = _helper_file_bytes(directory + '/' + name, mode)
        except (OSError, ValueError):
            return None
        if hashlib.sha256(raw).hexdigest() != recorded[name]:
            return None
        found[name] = raw
    return found


def _generation_matches(raws, recorded):
    return all(hashlib.sha256(raws[name]).hexdigest() == recorded[name]
               for name in BOOT_HELPER_FILES)


def _published_generation(recorded):
    """The four published copies at one publisher mode, or None."""
    for mode in PUBLISHED_HELPER_MODES:
        found = _matching_generation(PUBLISHED_HELPER_DIR, mode, recorded)
        if found is not None:
            return found
    return None


def _package_helper_bytes():
    found = {}
    for name in BOOT_HELPER_FILES:
        relative = PACKAGE_HELPER_DIR + name
        row = EXPECTED['files'][relative]
        found[name] = source_bytes(PURGE_ROOT / relative, row['mode'], row['sha256'])
    return found


def _applied_helper_bytes():
    """Package bytes only when they are the recorded generation or none is recorded."""
    recorded = _recorded_helper_digests()
    if recorded is None:
        return _package_helper_bytes()
    try:
        package = _package_helper_bytes()
    except (OSError, ValueError, KeyError):
        package = None
    if package is not None and _generation_matches(package, recorded):
        return package
    published = _published_generation(recorded)
    if published is not None:
        return published
    saved = _matching_generation(BOOT_BACKUP + '/' + BOOT_HELPER, 0o600, recorded)
    if saved is not None:
        return saved
    raise ValueError(RETAINED_HELPER_REFUSAL)


def _retained_boot_helper_ok():
    """The saved copy is the recorded generation, or this package when unrecorded."""
    recorded = _recorded_helper_digests()
    directory = BOOT_BACKUP + '/' + BOOT_HELPER
    for name in BOOT_HELPER_FILES:
        try:
            raw = _helper_file_bytes(directory + '/' + name, 0o600)
        except (OSError, ValueError):
            return False
        digest = hashlib.sha256(raw).hexdigest()
        if recorded is None:
            if digest != EXPECTED['files'][PACKAGE_HELPER_DIR + name]['sha256']:
                return False
        elif digest != recorded[name]:
            return False
    return True


def _partial_helper_name(name):
    """True for this removal's private temp, including one a killed retain left."""
    if not name.startswith('.') or name.count('.') < 2:
        return False
    helper, _, suffix = name[1:].rpartition('.')
    if helper not in BOOT_HELPER_FILES:
        return False
    return suffix == 'partial' or (
        len(suffix) == 16 and set(suffix) <= set('0123456789abcdef'))


def _discard_partial_helpers(directory):
    """Unlink only our mode-0600 partial helper copies. Every other name stays."""
    for name in os.listdir(directory):
        if not _partial_helper_name(name):
            continue
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or
                info.st_nlink != 1 or not _owned_identity(info) or
                stat.S_IMODE(info.st_mode) != 0o600):
            continue
        os.unlink(name, dir_fd=directory)


def _drop_empty_owned_parent(relative):
    """Remove one AEGIS parent when it is a real empty directory we own.

    A link, another owner, mode 022, or a remaining name stays. The parent of
    the directory is fsynced after the rmdir. A missing directory is already done.
    """
    try:
        parent, leaf = _open_relative_parent(relative)
    except (OSError, ValueError):
        return False
    try:
        try:
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return True
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or
                not _owned_identity(info) or stat.S_IMODE(info.st_mode) & 0o022):
            return False
        probe = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                        os.O_CLOEXEC, dir_fd=parent)
        try:
            opened = os.fstat(probe)
            if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or
                    os.listdir(probe)):
                return False
        finally:
            os.close(probe)
        os.rmdir(leaf, dir_fd=parent)
        os.fsync(parent)
        return True
    except OSError:
        return False
    finally:
        os.close(parent)


def finish_removal_residue():
    """A retry drops our partial helper copies, then an empty owned parent."""
    try:
        info = _relative_lstat(BOOT_BACKUP + '/' + BOOT_HELPER)
        if info is not None and _boot_private_dir(info):
            fd = _open_relative_dir(BOOT_BACKUP + '/' + BOOT_HELPER)
            try:
                _discard_partial_helpers(fd)
                os.fsync(fd)
            finally:
                os.close(fd)
    except (OSError, ValueError):
        pass
    _drop_empty_owned_parent('usr/lib/aegis')
    _drop_empty_owned_parent('var/lib/aegis-install')


def retain_boot_policy_helper():
    """prerm: copy the helper generation the owner manifest records."""
    if not boot_policy_owner():
        return
    info = _relative_lstat(BOOT_BACKUP)
    if info is None or not _boot_private_dir(info):
        raise ValueError('AEGIS removal refused: /' + BOOT_BACKUP + ' is not a private root '
                         'directory. The client files were kept.')
    raws = _applied_helper_bytes()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = _open_relative_dir(BOOT_BACKUP)
    try:
        try:
            os.mkdir(BOOT_HELPER, 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        row = os.stat(BOOT_HELPER, dir_fd=fd, follow_symlinks=False)
        if not _boot_private_dir(row):
            raise ValueError('AEGIS removal refused: the retained boot policy helper '
                             'directory is not private. The client files were kept.')
        child = os.open(BOOT_HELPER, flags, dir_fd=fd)
        try:
            opened = os.fstat(child)
            if (opened.st_dev, opened.st_ino) != (row.st_dev, row.st_ino):
                raise ValueError('AEGIS removal refused: the retained boot policy helper '
                                 'directory changed. The client files were kept.')
            _discard_partial_helpers(child)
            for name, raw in raws.items():
                temporary = '.' + name + '.partial'
                out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                              os.O_CLOEXEC, 0o600, dir_fd=child)
                try:
                    view = memoryview(raw)
                    while view:
                        view = view[os.write(out, view):]
                    os.fchmod(out, 0o600)
                    os.fsync(out)
                finally:
                    os.close(out)
                os.replace(temporary, name, src_dir_fd=child, dst_dir_fd=child)
            os.fsync(child)
        finally:
            os.close(child)
    finally:
        os.close(fd)
