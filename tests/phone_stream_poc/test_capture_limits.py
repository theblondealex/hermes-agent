"""Capture lifetime and host-wide admission without ADB or network services."""
import asyncio
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from hermes_cli import phone_stream
from hermes_cli.phone_capture import coordinator, scrcpy_source


class Source:
    def __init__(self, serial, seconds, **kwargs):
        assert seconds is None
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def packets(self):
        while True:
            time.sleep(.1)
            yield scrcpy_source.Packet('session', width=1, height=1)


class CaptureLimits(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_during_partial_packet_waits_for_worker_cleanup(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        started, cleaning, release = threading.Event(), threading.Event(), threading.Event()

        class Partial(scrcpy_source.ScrcpySource):
            def __enter__(self):
                self.sock = left
                self.proc = Mock()
                self.proc.poll.return_value = None
                return self
            def packets(self):
                started.set()
                yield from super().packets()
            def __exit__(self, *args):
                cleaning.set()
                if not release.wait(5):
                    raise TimeoutError('test cleanup blocked')
                self.sock.close()

        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            async def valid(*args): pass
            right.sendall(b'\x80')  # first byte of an incomplete packet header
            with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(scrcpy_source, 'ScrcpySource', Partial):
                task = asyncio.create_task(anext(phone_stream.packets('/p', 'serial', 1)))
                self.assertTrue(await asyncio.to_thread(started.wait, 5))
                task.cancel()
                self.assertTrue(await asyncio.to_thread(cleaning.wait, 5))
                task.cancel()  # repeated cancellation must not abandon cleanup
                self.assertTrue((Path(directory) / 'capture-active').exists())
                release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertFalse((Path(directory) / 'capture-active').exists())

    async def test_startup_failure_releases_only_after_verified_cleanup(self):
        for cleanup_ok in (True, False):
            class Startup(scrcpy_source.ScrcpySource):
                def adb(self, *args, **kwargs):
                    if args[0] == 'push' or not cleanup_ok:
                        raise RuntimeError('synthetic adb failure')
            with tempfile.TemporaryDirectory() as directory:
                phone = coordinator.Phone(state_dir=directory)
                async def valid(*args): pass
                with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(scrcpy_source, 'ScrcpySource', Startup):
                    with self.assertRaises(RuntimeError):
                        await anext(phone_stream.packets('/p', 'serial', 1))
                    self.assertEqual((Path(directory) / 'capture-active').exists(), not cleanup_ok)

    async def test_partial_packet_checks_child_liveness(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        started = threading.Event()
        source = scrcpy_source.ScrcpySource('serial', seconds=None)
        source.sock = left
        source.proc = Mock()
        source.proc.poll.return_value = None
        right.sendall(b'\x80')
        def read():
            started.set()
            return next(source.packets())
        task = asyncio.create_task(asyncio.to_thread(read))
        self.assertTrue(await asyncio.to_thread(started.wait, 5))
        source.proc.poll.return_value = 1
        with self.assertRaises(EOFError):
            await asyncio.wait_for(task, 5)

    async def test_source_error_releases_marker_only_after_clean_exit(self):
        class Disconnected(Source):
            def packets(self):
                raise EOFError('disconnected')
                yield
        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            async def valid(*args): pass
            with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(scrcpy_source, 'ScrcpySource', Disconnected):
                with self.assertRaises(EOFError):
                    await anext(phone_stream.packets('/p', 'serial', 1))
                self.assertFalse((Path(directory) / 'capture-active').exists())

    async def test_nonzero_child_exit_remains_uncertain_on_retry(self):
        source = scrcpy_source.ScrcpySource('serial', seconds=None)
        source.proc = Mock(returncode=1)
        with patch.object(scrcpy_source.subprocess, 'run') as run:
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    source.close()
                self.assertFalse(source.cleanup_verified)
            run.assert_not_called()  # an empty process snapshot cannot prove safety

    async def test_forced_child_stop_cannot_exclude_delayed_remote_start(self):
        source = scrcpy_source.ScrcpySource('serial', seconds=None)
        source.pushed = True
        source.proc = child = Mock()
        child.wait.side_effect = [subprocess.TimeoutExpired('adb', 3),
                                  subprocess.TimeoutExpired('adb', 1), 0]
        remote = {'started': False}
        def remove(*args, **kwargs):
            self.assertFalse(remote['started'])
            remote['started'] = True  # queued remote launch races with cleanup
        with patch.object(source, 'adb', side_effect=remove) as adb:
            with self.assertRaises(RuntimeError):
                source.close()
            self.assertTrue(remote['started'])
            self.assertFalse(source.cleanup_verified)
            child.terminate.assert_called_once()
            child.kill.assert_called_once()
            self.assertEqual([call.kwargs['timeout'] for call in child.wait.call_args_list], [3, 1, 1])
            adb.assert_called_once_with('shell', 'rm', '-f', source.path, timeout=5)
            with self.assertRaises(RuntimeError):
                source.close()
            self.assertFalse(source.cleanup_verified)

    async def test_socket_close_error_still_stops_child_and_removes_jar(self):
        source = scrcpy_source.ScrcpySource('serial', seconds=None)
        source.sock = Mock()
        source.sock.close.side_effect = OSError('socket close failed')
        source.proc = child = Mock(returncode=0)
        source.pushed = True
        with patch.object(source, 'adb') as adb:
            with self.assertRaisesRegex(OSError, 'socket close failed'):
                source.close()
            child.wait.assert_called_once_with(timeout=3)
            adb.assert_called_once_with('shell', 'rm', '-f', source.path, timeout=5)
            self.assertFalse(source.cleanup_verified)
            with self.assertRaises(OSError):
                source.close()
            self.assertFalse(source.cleanup_verified)

    async def test_idle_source_heartbeat_and_child_exit(self):
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        source = scrcpy_source.ScrcpySource('serial', seconds=None)
        source.sock = left
        class Child:
            dead = False
            def poll(self): return 1 if self.dead else None
        source.proc = Child()
        packets = source.packets()
        self.assertIsNone(await asyncio.to_thread(next, packets))
        source.proc.dead = True
        with self.assertRaises(EOFError):
            next(packets)

    async def test_generation_check_sees_takeover_and_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            phone.inventory = lambda: {'serial': 'usb:1-1/transport_id:1'}
            generation = phone.human('serial')['generation']
            with patch.object(coordinator, 'Phone', return_value=phone):
                await phone_stream.revalidate_generation('/p', 'serial', generation)
                c = phone._db()
                c.execute('INSERT INTO input_quarantine VALUES (?)', ('serial',))
                c.close()
                with self.assertRaises(PermissionError):
                    await phone_stream.revalidate_generation('/p', 'serial', generation)
                c = phone._db()
                c.execute('DELETE FROM input_quarantine')
                c.close()
                phone.human('serial')
                with self.assertRaises(PermissionError):
                    await phone_stream.revalidate_generation('/p', 'serial', generation)

    async def test_stalled_worker_times_out_and_releases_after_cleanup(self):
        class Stall(Source):
            def packets(self):
                time.sleep(.3)
                yield scrcpy_source.Packet('session', width=1, height=1)
        class FastQueue(queue.Queue):
            def get(self, block=True, timeout=None):
                return super().get(block, .1)
        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            async def valid(*args): pass
            with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(scrcpy_source, 'ScrcpySource', Stall), patch.object(phone_stream.queue, 'Queue', FastQueue), patch.object(phone_stream, '_CAPTURE_WATCHDOG_SECONDS', .1):
                with self.assertRaises(TimeoutError):
                    await anext(phone_stream.packets('/p', 'serial', 1))
                self.assertFalse((Path(directory) / 'capture-active').exists())

    async def test_long_viewer_competing_process_and_release(self):
        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            async def valid(*args):
                pass
            with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(phone_stream, 'revalidate_generation', valid), patch.object(scrcpy_source, 'ScrcpySource', Source):
                stream = phone_stream.packets('/profile', 'serial', 1)
                await anext(stream)
                start = time.monotonic()
                other = phone_stream.packets('/profile', 'different-alias', 1)
                with self.assertRaises(FileExistsError):
                    await anext(other)
                script = '''\nimport asyncio, sys\nfrom unittest.mock import patch\nfrom hermes_cli import phone_stream\nfrom hermes_cli.phone_capture import coordinator\nphone = coordinator.Phone(state_dir=sys.argv[1])\nasync def valid(*args): pass\nasync def main():\n    with patch.object(coordinator, "Phone", return_value=phone), patch.object(phone_stream, "revalidate", valid):\n        try: await anext(phone_stream.packets("/p", "alias", 1))\n        except FileExistsError: return\n        raise AssertionError("second process admitted")\nasyncio.run(main())\n'''
                result = await asyncio.to_thread(subprocess.run, [sys.executable, '-c', script, directory], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                while time.monotonic() - start < 12.2:
                    await anext(stream)
                await stream.aclose()
                self.assertFalse((Path(directory) / 'capture-active').exists())
                replacement = phone_stream.packets('/profile', 'serial', 1)
                await anext(replacement)
                await replacement.aclose()
                self.assertFalse((Path(directory) / 'capture-active').exists())

    async def test_uncertain_cleanup_fails_closed(self):
        class Broken(Source):
            def __exit__(self, *args):
                raise RuntimeError('uncertain cleanup')
        with tempfile.TemporaryDirectory() as directory:
            phone = coordinator.Phone(state_dir=directory)
            async def valid(*args): pass
            with patch.object(coordinator, 'Phone', return_value=phone), patch.object(phone_stream, 'revalidate', valid), patch.object(phone_stream, 'revalidate_generation', valid), patch.object(scrcpy_source, 'ScrcpySource', Broken):
                stream = phone_stream.packets('/p', 'serial', 1)
                await anext(stream)
                await stream.aclose()
                self.assertTrue((Path(directory) / 'capture-active').exists())
                with self.assertRaises(FileExistsError):
                    await anext(phone_stream.packets('/p', 'serial', 1))
