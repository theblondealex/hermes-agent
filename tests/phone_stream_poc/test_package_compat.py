"""Wheel and independent coordinator compatibility checks, using temporary state only."""
import hashlib
import importlib.util
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

from hermes_cli.phone_capture import coordinator
from hermes_cli import phone_stream

ASSETS = {
    'scrcpy-server': '24c077cb675b72adfa759e9d46a561585201a999fba172e196de85c71aae7e56',
    'LICENSE': '01c12035bf35af37241298dc7ad538eb2a07e5c940437bc6876feeaa9d1951d0',
}


def plugin_path():
    value = os.environ.get('PHONE_CAPTURE_PLUGIN_CORE')
    if not value:
        raise unittest.SkipTest('set PHONE_CAPTURE_PLUGIN_CORE to installed plugin core.py')
    path = Path(value)
    if not path.is_file():
        raise AssertionError(f'plugin core not found: {path}')
    return path


def worker(core_path, state, transport, action, profile, result):
    try:
        spec = importlib.util.spec_from_file_location('isolated_plugin_core', core_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        phone = module.Phone(state_dir=state)
        phone.adb = lambda *args: (f'List of devices attached\nserial device usb:1-1 transport_id:{transport}\n'.encode())
        if action == 'human':
            value = phone.human('serial')
        elif action == 'grant':
            value = phone.grant('serial', profile, 60)
        elif action == 'status':
            value = phone.status('serial')
        elif action == 'quarantine':
            with phone._db() as db:
                db.execute('INSERT INTO input_quarantine VALUES (?)', ('serial',))
            value = True
        result.put(('ok', value))
    except BaseException as exc:
        result.put(('error', repr(exc)))


class CompatibilityTests(unittest.TestCase):
    def test_wheel_archive_assets_and_snapshot(self):
        wheel = os.environ.get('PHONE_CAPTURE_TEST_WHEEL')
        if not wheel:
            self.skipTest('set PHONE_CAPTURE_TEST_WHEEL to a freshly built wheel')
        with zipfile.ZipFile(wheel) as archive:
            for name, digest in ASSETS.items():
                payload = archive.read('hermes_cli/phone_capture/' + name)
                self.assertEqual(hashlib.sha256(payload).hexdigest(), digest, name)
            packaged = archive.read('hermes_cli/phone_capture/coordinator.py')
            self.assertEqual(packaged, Path(coordinator.__file__).read_bytes())

    def test_installed_plugin_snapshot_drift(self):
        self.assertEqual(hashlib.sha256(plugin_path().read_bytes()).hexdigest(),
                         coordinator._PLUGIN_CORE_SHA256, 'installed plugin coordinator drift')

    def test_cross_process_plugin_and_packaged_state(self):
        core = plugin_path()
        ctx = multiprocessing.get_context('spawn')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            profile = root / 'profile'
            profile.mkdir()
            profile = str(profile.resolve())
            phone = coordinator.Phone(state_dir=state)
            transport = [1]
            phone.adb = lambda *args: (f'List of devices attached\nserial device usb:1-1 transport_id:{transport[0]}\n'.encode())
            def call(action, transport_id=1):
                queue = ctx.Queue()
                process = ctx.Process(target=worker, args=(str(core), state, transport_id, action, profile, queue))
                process.start()
                process.join(10)
                if process.is_alive():
                    process.terminate()
                    process.join()
                    self.fail('plugin worker timed out')
                self.assertEqual(process.exitcode, 0)
                try:
                    status, value = queue.get(timeout=2)
                finally:
                    queue.close()
                    queue.join_thread()
                self.assertEqual(status, 'ok', value)
                return value
            call('human')
            generation = call('grant')['generation']
            self.assertEqual(phone_stream._check(phone, profile, 'serial'), generation)
            takeover = call('human')['generation']
            self.assertGreater(takeover, generation)
            with self.assertRaises(PermissionError):
                phone_stream._check(phone, profile, 'serial', generation)
            generation = phone.grant('serial', profile, 60)['generation']
            changed = call('status', 2)
            self.assertIsNone(changed['owner'])
            self.assertGreater(changed['generation'], generation)
            transport[0] = 2
            with self.assertRaises(PermissionError):
                phone_stream._check(phone, profile, 'serial', generation)
            call('human', 2)
            generation = call('grant', 2)['generation']
            call('quarantine', 2)
            self.assertTrue(phone.status('serial')['quarantined'])
            with self.assertRaises(PermissionError):
                phone_stream._check(phone, profile, 'serial', generation)


if __name__ == '__main__':
    unittest.main()
