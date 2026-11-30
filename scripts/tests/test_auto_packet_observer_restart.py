"""One-shot observer capture preservation; no systemd, tcpdump, or host changes."""
import importlib.util
import multiprocessing
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'qa' / 'fullwide-endpoints' / 'packet_observer.py'
spec = importlib.util.spec_from_file_location('observer_proposed', SOURCE)
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)


def racing_claim(root, barrier, results):
    barrier.wait()
    try:
        observer.claim_capture_generation(Path(root))
        (Path(root) / 'traffic.pcap').write_bytes(b'pcap-header-and-nonempty-test-frame')
        results.put('claimed')
    except (FileExistsError, RuntimeError) as error:
        results.put(type(error).__name__)


class CaptureRestartGuard(unittest.TestCase):
    def test_preexisting_nonempty_capture_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'capture'
            root.mkdir(mode=0o700)
            capture = root / 'traffic.pcap'
            original = b'pcap-header-and-nonempty-test-frame'
            capture.write_bytes(original)
            with self.assertRaisesRegex(RuntimeError, 'observer_capture_or_receipt_preexisting'):
                observer.claim_capture_generation(root)
            self.assertEqual(capture.read_bytes(), original)

    def test_service_reexecution_cannot_replace_nonempty_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'capture'
            root.mkdir(mode=0o700)
            observer.claim_capture_generation(root)
            capture = root / 'traffic.pcap'
            original = b'pcap-header-and-nonempty-test-frame'
            capture.write_bytes(original)
            with self.assertRaises(FileExistsError):
                observer.claim_capture_generation(root)
            self.assertEqual(capture.read_bytes(), original)

    def test_concurrent_relaunch_admits_one_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'capture'
            root.mkdir(mode=0o700)
            context = multiprocessing.get_context('fork')
            barrier = context.Barrier(2)
            results = context.Queue()
            workers = [context.Process(target=racing_claim, args=(root, barrier, results))
                       for _ in range(2)]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(5)
                self.assertEqual(worker.exitcode, 0)
            self.assertEqual(sorted(results.get(timeout=2) for _ in workers),
                             ['FileExistsError', 'claimed'])
            self.assertTrue((root / 'capture-generation').is_file())
            self.assertEqual((root / 'traffic.pcap').read_bytes(),
                             b'pcap-header-and-nonempty-test-frame')


if __name__ == '__main__':
    unittest.main()
