"""Root-QA recipe only; actual synthetic sleep children, no product/native API."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from unittest import mock


def cleanup_pid(pid):
    # Independent original-baseline cleanup. Signal only an actual still-owned
    # unreaped direct child whose fresh session/group identity remains bound.
    try:
        observed = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return
    if os.getpgid(pid) != pid or os.getsid(pid) != pid:
        raise AssertionError('fixture lost original owned group')
    os.killpg(pid, signal.SIGKILL)
    waited, _ = os.waitpid(pid, 0)
    assert waited == pid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runner', required=True)
    args = parser.parse_args()
    assert sys.platform == 'linux' and Path('/proc').is_dir(), 'actual Linux required; no skip'
    spec = importlib.util.spec_from_file_location('owned_runner_fixture', args.runner)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    with tempfile.TemporaryDirectory(prefix='aegis-auto-supervisor-inert-') as temp:
        root = Path(temp)
        root.chmod(0o700)
        sibling = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        count = 0
        try:
            for case in ('observation-exception', 'keyboard-interrupt', 'sigint', 'output-observation', 'persistent-proc-observation'):
                directory = root / case
                directory.mkdir(mode=0o700)
                pids = []
                old_sigint = signal.getsignal(signal.SIGINT)
                original_stat = Path.stat
                original_iterdir = Path.iterdir
                original_waitid = os.waitid
                original_popen = subprocess.Popen
                fired = False

                def actual_popen(*a, **kw):
                    child = original_popen(*a, **kw)
                    pids.append(child.pid)
                    return child

                def fault_observe(*a, **kw):
                    nonlocal fired
                    # Genuine kernel observation occurs first. Inject only a
                    # verifier observation exception AFTER the actual child
                    # was spawned/owned; cleanup uses real API on later calls.
                    observed = original_waitid(*a, **kw)
                    if pids and not fired and case != 'output-observation':
                        fired = True
                        if case == 'keyboard-interrupt':
                            raise KeyboardInterrupt
                        if case == 'sigint':
                            os.kill(os.getpid(), signal.SIGINT)
                        else:
                            raise OSError('inert observation failure')
                    return observed

                def fault_stat(path, *a, **kw):
                    nonlocal fired
                    if case == 'output-observation' and pids and not fired and path == directory / 'owned.stdout':
                        fired = True
                        raise OSError('inert output stat failure')
                    return original_stat(path, *a, **kw)

                def fault_iterdir(path):
                    if case == 'persistent-proc-observation' and fired and path == Path('/proc'):
                        raise OSError('inert persistent proc observation failure')
                    return original_iterdir(path)

                refused = False
                try:
                    with mock.patch.object(Path, 'stat', fault_stat), mock.patch.object(Path, 'iterdir', fault_iterdir), mock.patch.object(os, 'waitid', fault_observe), mock.patch.object(subprocess, 'Popen', actual_popen):
                        try:
                            runner.owned([sys.executable, '-I', '-c', 'import time; time.sleep(30)'],
                                         directory, 'owned', 2, 8192,
                                         {'PATH': os.environ['PATH']})
                        except BaseException:
                            refused = True
                    assert refused and len(pids) == 1
                    # Genuine parent-kernel child table, not a monkeypatched
                    # observation: exactly this child MUST already be reaped.
                    try:
                        os.waitpid(pids[0], os.WNOHANG)
                    except ChildProcessError:
                        pass
                    else:
                        raise AssertionError('supervisor abandoned original child')
                    assert sibling.poll() is None, 'unrelated owned fixture child was signalled'
                    assert signal.getsignal(signal.SIGINT) == old_sigint
                    count += 1
                finally:
                    for pid in pids:
                        cleanup_pid(pid)
        finally:
            cleanup_pid(sibling.pid)
            sibling.returncode = -signal.SIGKILL
    print(json.dumps({'status': 'inert_supervisor_cases_passed', 'cases': count, 'product_tests_run': 0}))


if __name__ == '__main__':
    main()
