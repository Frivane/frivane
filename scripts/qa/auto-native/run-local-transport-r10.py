#!/usr/bin/env python3
"""Detach guest stage OS stdout/stderr from SSH before any test can fork."""
import argparse
import pwd
import os
from pathlib import Path
import re
import stat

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

ROOT = Path((QA_GUEST_HOME + '/aegis'))
MODES = ('preflight', 'supervisors', 'build', 'lists', 'provision', 'native')
ROOT_MODES = ('preflight', 'lists', 'provision', 'native')


def redirect_fds(log):
    """An inherited descendant can hold the private file, never SSH pipes."""
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise RuntimeError('private_transport_log_required')
        os.fchmod(fd, 0o600)
        os.dup2(fd, 1, inheritable=True)
        os.dup2(fd, 2, inheritable=True)
    finally:
        if fd not in (1, 2):
            os.close(fd)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('--directory', required=True)
    parser.add_argument('--build-directory')
    args = parser.parse_args()
    os.umask(0o077)
    if Path.cwd().resolve() != ROOT or (os.geteuid() == 0) != (args.mode in ROOT_MODES):
        raise RuntimeError('exact_guest_checkout_and_role_required')
    directory = Path(args.directory)
    expected_suffix = 'build-receipts' if args.mode == 'build' else args.mode
    if (directory.parent != Path('/tmp') or not re.fullmatch(
            r'aegis-auto-[0-9]{1,20}-[0-9]{1,5}-' + expected_suffix,
            directory.name)):
        raise RuntimeError('closed_guest_stage_path_required')
    if args.mode in ('build', 'lists', 'provision', 'native'):
        build = Path(args.build_directory or '')
        prefix = directory.name.removesuffix('-' + expected_suffix)
        if build.parent != Path('/tmp') or build.name != prefix + '-build':
            raise RuntimeError('same_attempt_build_directory_required')
    elif args.build_directory is not None:
        raise RuntimeError('unexpected_build_directory')
    log = Path(str(directory) + '.transport.log')
    redirect_fds(log)
    helper = ROOT / 'scripts/qa/auto-native/run-local-preadmission-r10.py'
    argv = ['/usr/bin/python3', '-I', str(helper), 'guest-stage', args.mode,
            '--directory', str(directory)]
    if args.build_directory is not None:
        argv += ['--build-directory', args.build_directory]
    os.execv('/usr/bin/python3', argv)


if __name__ == '__main__':
    main()
