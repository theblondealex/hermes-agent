"""Packaged source and fail-closed stream lifecycle checks; no device required."""
import tomllib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hermes_cli import phone_stream
from hermes_cli.phone_capture import coordinator, scrcpy_source


class PackagingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        phone = coordinator.Phone(state_dir=directory.name)
        mock = patch.object(coordinator, 'Phone', return_value=phone)
        mock.start()
        self.addCleanup(mock.stop)

    def test_packaged_assets_and_imports(self):
        package = Path(coordinator.__file__).parent
        self.assertEqual(Path(scrcpy_source.__file__).parent, package)
        self.assertEqual(scrcpy_source.SERVER, package / 'scrcpy-server')
        self.assertTrue(scrcpy_source.SERVER.is_file())
        self.assertTrue((package / 'LICENSE').is_file())
        self.assertEqual(scrcpy_source.ADB, 'adb')
        self.assertFalse(phone_stream.TRUSTED_PROFILE_ADMISSION)
        project = Path(__file__).resolve().parents[2] / 'pyproject.toml'
        with project.open('rb') as f:
            data = tomllib.load(f)['tool']['setuptools']['package-data']['hermes_cli']
        self.assertIn('phone_capture/scrcpy-server', data)
        self.assertIn('phone_capture/LICENSE', data)

    async def test_revocation_discards_packet_and_closes_source(self):
        closed = []
        class Source:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): closed.append(True)
            def packets(self):
                yield scrcpy_source.Packet('session', width=1, height=1)
        checks = 0
        async def revalidate(*args):
            nonlocal checks
            checks += 1
            if checks == 2:
                raise PermissionError('revoked')
        with patch.object(scrcpy_source, 'ScrcpySource', Source), patch.object(phone_stream, 'revalidate', revalidate), patch.object(phone_stream, 'revalidate_generation', revalidate):
            with self.assertRaises(PermissionError):
                await anext(phone_stream.packets('/profile', 'serial', 1))
        self.assertEqual(closed, [True])

    async def test_consumer_close_cleans_up_source(self):
        closed = []
        class Source:
            def __init__(self, *args, **kwargs): pass
            def __enter__(self): return self
            def __exit__(self, *args): closed.append(True)
            def packets(self):
                while True:
                    yield scrcpy_source.Packet('session', width=1, height=1)
        async def revalidate(*args): pass
        with patch.object(scrcpy_source, 'ScrcpySource', Source), patch.object(phone_stream, 'revalidate', revalidate), patch.object(phone_stream, 'revalidate_generation', revalidate):
            stream = phone_stream.packets('/profile', 'serial', 1)
            await anext(stream)
            await stream.aclose()
        self.assertEqual(closed, [True])
