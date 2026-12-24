"""Shared SQLite authorization with fake ADB; never accesses a device."""
import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hermes_cli import phone_stream

PNG = b'\x89PNG\r\n\x1a\nsynthetic'


class CoordinatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = str(Path(self.tmp.name) / 'a')
        self.other = str(Path(self.tmp.name) / 'b')
        Path(self.profile).mkdir()
        Path(self.other).mkdir()
        core = phone_stream._core()
        self.phone = core.Phone(state_dir=Path(self.tmp.name) / 'state')
        self.phone.inventory = lambda: {'serial': 'usb:1-1/transport_id:1'}
        self.phone.adb = lambda *args: PNG
        self.core_patch = patch.object(phone_stream, '_core', return_value=SimpleNamespace(Phone=lambda: self.phone))
        self.core_patch.start()
        self.addCleanup(self.core_patch.stop)
        self.selected = patch.object(phone_stream, 'selected_serial', return_value='serial')
        self.selected.start()
        self.addCleanup(self.selected.stop)
        self.phone.human('serial')
        self.phone.grant('serial', self.profile, 60)

    async def test_owner_generation_and_quarantine(self):
        generation = phone_stream.admit(self.profile, 'serial')
        self.assertEqual(await phone_stream.frame(self.profile, 'serial', generation), PNG)
        with self.assertRaises(PermissionError):
            phone_stream.admit(self.other, 'serial')
        with self.assertRaises(PermissionError):
            await phone_stream.frame(self.profile, 'serial', generation + 1)
        db = self.phone._db()
        db.execute('INSERT INTO input_quarantine VALUES (?)', ('serial',))
        db.close()
        with self.assertRaises(PermissionError):
            await phone_stream.frame(self.profile, 'serial', generation)
        with self.assertRaises(PermissionError):
            phone_stream.admit(self.profile, 'serial')

    async def test_takeover_during_blocked_capture_discards_frame(self):
        generation = phone_stream.admit(self.profile, 'serial')
        entered, release = threading.Event(), threading.Event()
        def capture(*args):
            entered.set()
            if not release.wait(3):
                raise TimeoutError('test capture stuck')
            return PNG
        self.phone.adb = capture
        task = asyncio.create_task(phone_stream.frame(self.profile, 'serial', generation))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 2))
            await asyncio.wait_for(asyncio.to_thread(self.phone.human, 'serial'), 2)
        finally:
            release.set()
        with self.assertRaises(PermissionError):
            await task

    async def test_quarantine_during_capture_and_error_cleanup(self):
        generation = phone_stream.admit(self.profile, 'serial')
        def capture(*args):
            db = self.phone._db()
            db.execute('INSERT INTO input_quarantine VALUES (?)', ('serial',))
            db.close()
            return PNG
        self.phone.adb = capture
        with self.assertRaises(PermissionError):
            await phone_stream.frame(self.profile, 'serial', generation)
        db = self.phone._db()
        db.execute('DELETE FROM input_quarantine')
        db.close()
        def broken(*args):
            raise OSError('capture failed')
        self.phone.adb = broken
        with self.assertRaises(OSError):
            await phone_stream.frame(self.profile, 'serial', generation)
        self.assertEqual(phone_stream.admit(self.profile, 'serial'), generation)
        self.phone.human('serial')  # no lock leaked

    async def test_rpc_fails_closed_without_profile_authority(self):
        from tui_gateway import server
        self.assertFalse(phone_stream.TRUSTED_PROFILE_ADMISSION)
        result = server.handle_request({'jsonrpc': '2.0', 'id': 1, 'method': 'phone.observe',
                                        'params': {'serial': 'serial'}})
        self.assertIn('error', result)
