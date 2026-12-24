"""Experimental shared-coordinator phone source; RPC admission remains disabled.

An agent lease is bound to its execution profile; a human lease belongs to the owner.
Captures do not hold the coordinator's global SQLite writer lock. A takeover can
therefore proceed while adb is blocked; the result is discarded on revalidation.
"""
import asyncio
import os
import queue
import sqlite3
import struct
import threading
import time
from contextlib import ExitStack
from pathlib import Path

from hermes_cli.phone_capture import coordinator, scrcpy_source
# No independently authenticated profile grant is available at this RPC boundary.
TRUSTED_PROFILE_ADMISSION = False
_SCRCPY_ENCODER = None
_CAPTURE_WATCHDOG_SECONDS = 15


def _core():
    return coordinator


def _check(phone, profile, serial, generation=None):
    def authorized(c, row, transport, boot):
        if row[0] not in ('human', 'agent:' + profile) or (generation is not None and row[4] != generation):
            raise PermissionError('phone lease changed')
        return row[4]
    return phone._locked(serial, authorized)


def selected_serial():
    """Read the host owner's explicit opt-in, never a client-selected profile's config."""
    from hermes_constants import get_default_hermes_root
    from hermes_cli.config_store import ConfigLayer, ConfigStore, OnReadError
    config = ConfigStore.for_home(get_default_hermes_root()).read(ConfigLayer.RAW, on_error=OnReadError.RAISE)
    policy = config.get('phone_stream')
    if not isinstance(policy, dict) or policy.get('enabled') is not True:
        raise PermissionError('phone streaming disabled')
    serial = policy.get('serial')
    if not isinstance(serial, str) or not _core().SERIAL.fullmatch(serial):
        raise PermissionError('phone serial not configured')
    return serial


def require_owner(transport):
    """Only a server-authenticated host owner may mint a viewer ticket."""
    from gateway.owner_identity import host_owner_subject, principal_subject
    from gateway.session_identity import is_authenticated_identity
    identity = getattr(transport, 'auth_identity', None)
    if not is_authenticated_identity(identity) or principal_subject(identity) != host_owner_subject():
        raise PermissionError('authenticated owner required')


def admit(profile: str, serial: str) -> int:
    if not isinstance(profile, str) or not Path(profile).is_absolute() or str(Path(profile).resolve()) != profile:
        raise PermissionError('invalid profile')
    if serial != selected_serial():
        raise PermissionError('wrong phone')
    return _check(_core().Phone(), profile, serial)


def _capture(profile, serial, generation):
    phone = _core().Phone()
    _check(phone, profile, serial, generation)
    data = phone.adb('-s', serial, 'exec-out', 'screencap', '-p')
    if not data.startswith(b'\x89PNG\r\n\x1a\n') or len(data) > 4 * 1024 * 1024:
        raise ValueError('invalid screenshot')
    _check(phone, profile, serial, generation)
    return data


async def frame(profile: str, serial: str, generation: int) -> bytes:
    return await asyncio.to_thread(_capture, profile, serial, generation)


async def revalidate(profile: str, serial: str, generation: int) -> None:
    def validate():
        if serial != selected_serial():
            raise PermissionError('phone streaming disabled or device changed')
        _check(_core().Phone(), profile, serial, generation)
    await asyncio.to_thread(validate)


async def revalidate_generation(profile: str, serial: str, generation: int) -> None:
    """Fence each send against committed lease changes without ADB or writes."""
    def validate():
        phone = _core().Phone()
        db = phone.directory / 'leases.sqlite3'
        if (phone.directory.is_symlink() or db.is_symlink() or
                phone.directory.stat().st_uid != os.getuid() or db.stat().st_uid != os.getuid()):
            raise PermissionError('unsafe phone coordinator authority')
        c = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True, timeout=1)
        try:
            row = c.execute('SELECT owner, deadline, boot, transport, generation, '
                            'EXISTS(SELECT 1 FROM input_quarantine WHERE serial=?) '
                            'FROM devices_v2 WHERE serial=?', (serial, serial)).fetchone()
        finally:
            c.close()
        if (not row or row[0] not in ('human', 'agent:' + profile) or row[4] != generation or
                row[1] is None or row[1] <= coordinator.now() or row[2] != coordinator.boot_id() or
                not row[3] or row[5]):
            raise PermissionError('phone lease changed')
    await asyncio.to_thread(validate)


async def packets(profile: str, serial: str, generation: int):
    """Stream until stopped; globally admit at most one capture on this host."""
    await revalidate(profile, serial, generation)
    output = queue.Queue(maxsize=1)
    stopped = threading.Event()

    def produce():
        try:
            # ponytail: one host-wide slot avoids device aliases; per-device slots
            # require a reliable physical identity across all ADB transports.
            directory = _core().Phone().directory
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if directory.is_symlink() or directory.stat().st_uid != os.getuid():
                raise PermissionError('unsafe shared state directory')
            os.chmod(directory, 0o700)
            marker = directory / 'capture-active'
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
            os.close(fd)
            if stopped.is_set():
                marker.unlink()
                return
            try:
                source = scrcpy_source.ScrcpySource(serial, seconds=None, encoder=_SCRCPY_ENCODER, stop_event=stopped)
            except Exception:
                marker.unlink()  # construction has not started capture
                raise
            with ExitStack() as stack:
                try:
                    stack.enter_context(source)
                except BaseException:
                    if getattr(source, 'cleanup_verified', False):
                        marker.unlink()
                    raise
                source_error = None
                try:
                    for packet in source.packets():
                        if stopped.is_set():
                            break
                        if packet is None:
                            record = None
                        else:
                            record = struct.pack('>4sB3xQIII', b'HPS1',
                                {'session': 1, 'config': 2, 'key': 3, 'delta': 4}[packet.kind],
                                packet.pts_us, packet.width, packet.height, len(packet.data)) + packet.data
                        while not stopped.is_set():
                            try:
                                output.put(record, timeout=.1)
                                break
                            except queue.Full:
                                pass
                except Exception as exc:
                    source_error = exc
            # A crash or uncertain cleanup leaves the marker in place, failing
            # closed rather than overlapping a possibly surviving device process.
            marker.unlink()
            if source_error:
                raise source_error
        except Exception as exc:
            error = exc
        else:
            error = EOFError('capture ended')
        while not stopped.is_set():
            try:
                output.put(error, timeout=.1)
                break
            except queue.Full:
                pass

    thread = threading.Thread(target=produce, daemon=True)
    thread.start()
    next_integrity = time.monotonic() + 2
    last_progress = time.monotonic()
    try:
        while True:
            try:
                remaining = _CAPTURE_WATCHDOG_SECONDS - (time.monotonic() - last_progress)
                if remaining <= 0:
                    raise TimeoutError('capture worker stalled')
                item = await asyncio.to_thread(output.get, True, min(1, remaining))
            except queue.Empty:
                if not thread.is_alive():
                    raise EOFError('capture worker exited without a result')
                continue
            last_progress = time.monotonic()
            if isinstance(item, Exception):
                raise item
            if time.monotonic() >= next_integrity:
                await revalidate(profile, serial, generation)
                next_integrity = time.monotonic() + 2
            if item is None:
                continue
            await revalidate_generation(profile, serial, generation)
            yield item
    finally:
        stopped.set()
        join = asyncio.create_task(asyncio.to_thread(thread.join, 30))
        cancelled = False
        while not join.done():
            try:
                await asyncio.shield(join)
            except asyncio.CancelledError:
                cancelled = True
        await join
        if cancelled:
            raise asyncio.CancelledError
