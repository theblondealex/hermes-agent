"""Cooperative ADB leases shared by local profiles on one Linux host."""
import base64
import hashlib
import hmac
import os
import pwd
from pathlib import Path
import re
import sqlite3
import subprocess
import time

SERIAL = re.compile(r'^[A-Za-z0-9._-]{1,128}$')
USB = re.compile(r'^usb:[0-9]+-[0-9]+(?:\.[0-9]+)*$')
TRANSPORT = re.compile(r'^transport_id:[0-9]+$')


def profile_id():
    from hermes_constants import get_hermes_home
    return str(Path(get_hermes_home()).resolve())


def profile_targets():
    from hermes_constants import get_default_hermes_root, get_hermes_home
    root = Path(get_default_hermes_root(home=get_hermes_home())).resolve()
    candidates = [root]
    profiles = root / 'profiles'
    if profiles.is_dir():
        candidates.extend(p for p in profiles.iterdir() if p.is_dir())
    return sorted({str(p.resolve()) for p in candidates if p.is_dir()})


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def now():
    # BOOTTIME includes suspend; boot_id prevents reuse after a reboot.
    return time.clock_gettime(time.CLOCK_BOOTTIME)


# The read-only plugin currently has no coordinator protocol/version handshake.
# Accept only the reviewed implementation, not a merely similar SQLite schema.
_PLUGIN_CORE_SHA256 = 'b3f33afacdf13a1f5e3c020cc7400dc07ffb84df3cdc6021c47ae3c38659bff7'


def _verify_live_authority(directory):
    from hermes_constants import get_hermes_home
    uid = os.getuid()
    if uid != os.geteuid():
        raise PermissionError('phone coordinator uid mismatch')
    home = Path(pwd.getpwuid(uid).pw_dir).resolve(strict=True)
    if not os.environ.get('HOME') or Path(os.environ['HOME']).resolve() != home:
        raise PermissionError('phone coordinator HOME mismatch')
    if directory.resolve() != home / '.local/state/hermes-phone-use':
        raise PermissionError('phone coordinator authority mismatch')
    plugin = Path(get_hermes_home()) / 'plugins/hermes-phone-use/core.py'
    try:
        digest = hashlib.sha256(plugin.read_bytes()).hexdigest()
        if not hmac.compare_digest(digest, _PLUGIN_CORE_SHA256):
            raise PermissionError('phone coordinator plugin version mismatch')
        db = directory / 'leases.sqlite3'
        if directory.is_symlink() or db.is_symlink() or directory.stat().st_uid != uid or db.stat().st_uid != uid:
            raise PermissionError('unsafe phone coordinator authority')
        connection = sqlite3.connect(db.resolve().as_uri() + '?mode=ro', uri=True)
        try:
            schemas = dict(connection.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name IN ('devices_v2', 'input_quarantine')"))
            if connection.execute('PRAGMA user_version').fetchone()[0] != 0 or schemas != {
                'devices_v2': 'CREATE TABLE devices_v2 (serial TEXT PRIMARY KEY, owner TEXT, deadline REAL, boot TEXT, transport TEXT, generation INTEGER NOT NULL)',
                'input_quarantine': 'CREATE TABLE input_quarantine (serial TEXT PRIMARY KEY)',
            }:
                raise PermissionError('phone coordinator schema mismatch')
        finally:
            connection.close()
    except PermissionError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise PermissionError('phone coordinator authority unavailable') from exc


class Phone:
    def __init__(self, state_dir=None, run=subprocess.run):
        self._live_authority = state_dir is None
        self.directory = Path(state_dir) if state_dir else Path.home() / '.local/state/hermes-phone-use'
        self.run = run

    def adb(self, *args):
        return self.run(['adb', *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=15, check=True).stdout

    def inventory(self):
        lines = self.adb('devices', '-l').decode('utf-8').splitlines()[1:]
        devices = {}
        for line in lines:
            parts = line.split()
            if not parts:
                continue
            # A network/unknown/offline transport may alias a USB phone. Fail all
            # selections closed until it is removed; do not guess physical identity.
            if len(parts) < 2 or parts[1] != 'device' or not SERIAL.fullmatch(parts[0]):
                raise ValueError('ambiguous, offline or non-USB ADB transport')
            usb = [p for p in parts[2:] if USB.fullmatch(p)]
            transport = [p for p in parts[2:] if TRANSPORT.fullmatch(p)]
            if len(usb) != 1 or len(transport) != 1 or parts[0] in devices:
                raise ValueError('ambiguous or non-USB ADB transport')
            devices[parts[0]] = usb[0] + '/' + transport[0]
        return devices

    def devices(self):
        return sorted(self.inventory())

    def _db(self):
        if self._live_authority:
            _verify_live_authority(self.directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_uid != os.getuid():
            raise PermissionError('unsafe shared state directory')
        os.chmod(self.directory, 0o700)
        db = self.directory / 'leases.sqlite3'
        if db.is_symlink():
            raise PermissionError('unsafe state file')
        c = sqlite3.connect(db, timeout=20, isolation_level=None)
        os.chmod(db, 0o600)
        # New table deliberately ignores old wall-clock leases (fail closed on upgrade).
        c.execute('CREATE TABLE IF NOT EXISTS devices_v2 (serial TEXT PRIMARY KEY, owner TEXT, deadline REAL, boot TEXT, transport TEXT, generation INTEGER NOT NULL)')
        c.execute('CREATE TABLE IF NOT EXISTS input_quarantine (serial TEXT PRIMARY KEY)')
        return c

    @staticmethod
    def _invalidate(c, serial):
        c.execute('UPDATE devices_v2 SET owner=NULL, deadline=NULL, boot=NULL, transport=NULL, generation=generation+1 WHERE serial=? AND (owner IS NOT NULL OR transport IS NOT NULL)', (serial,))

    def _locked(self, serial, fn, *, allow_quarantine=False):
        if not isinstance(serial, str) or not SERIAL.fullmatch(serial):
            raise ValueError('invalid serial')
        c = self._db()
        try:
            # ponytail: a single SQLite writer serializes all devices; use per-device
            # locks if throughput matters. Keep it across inventory and ADB I/O.
            c.execute('BEGIN IMMEDIATE')
            c.execute('INSERT OR IGNORE INTO devices_v2 VALUES (?, NULL, NULL, NULL, NULL, 0)', (serial,))
            try:
                devices = self.inventory()
            except Exception:
                # All known transports become suspect if discovery fails/ambiguous.
                c.execute('UPDATE devices_v2 SET owner=NULL, deadline=NULL, boot=NULL, transport=NULL, generation=generation+1 WHERE owner IS NOT NULL OR transport IS NOT NULL')
                c.commit()
                raise
            transport = devices.get(serial)
            row = c.execute('SELECT owner, deadline, boot, transport, generation FROM devices_v2 WHERE serial=?', (serial,)).fetchone()
            current_boot = boot_id()
            if not current_boot:
                raise RuntimeError('boot identity unavailable')
            if row[0] is not None and (row[2] != current_boot or row[1] is None or row[1] <= now() or row[3] != transport):
                self._invalidate(c, serial)
                row = c.execute('SELECT owner, deadline, boot, transport, generation FROM devices_v2 WHERE serial=?', (serial,)).fetchone()
            if not transport:
                self._invalidate(c, serial)
                c.commit()
                raise ValueError('device disconnected or not authorized')
            # Preserve expiry/invalidation even when an operation fails; its own
            # changes are rolled back to this savepoint before committing cleanup.
            c.execute('SAVEPOINT operation')
            try:
                if not allow_quarantine and c.execute('SELECT 1 FROM input_quarantine WHERE serial=?', (serial,)).fetchone():
                    raise PermissionError('device quarantined: an input may still be executing; plugin controls permanently disabled')
                result = fn(c, row, transport, current_boot)
            except BaseException:
                if c.in_transaction:
                    try:
                        c.execute('ROLLBACK TO operation')
                        c.execute('RELEASE operation')
                        c.commit()
                    except sqlite3.Error:
                        c.rollback()
                raise
            c.execute('RELEASE operation')
            c.commit()
            return result
        except BaseException:
            if c.in_transaction:
                c.rollback()
            raise
        finally:
            c.close()

    def status(self, serial):
        return self._locked(serial, lambda c, row, transport, boot: {'owner': row[0], 'generation': row[4], 'remaining': max(0, row[1] - now()) if row[0] else None, 'quarantined': bool(c.execute('SELECT 1 FROM input_quarantine WHERE serial=?', (serial,)).fetchone())}, allow_quarantine=True)

    def human(self, serial):
        def transition(c, row, transport, boot):
            c.execute('UPDATE devices_v2 SET owner=?, deadline=?, boot=?, transport=?, generation=generation+1 WHERE serial=?', ('human', now()+3600, boot, transport, serial))
            return {'owner': 'human', 'generation': row[4]+1}
        return self._locked(serial, transition)

    def grant(self, serial, profile, seconds):
        if not isinstance(profile, str) or not os.path.isabs(profile) or not Path(profile).is_dir() or str(Path(profile).resolve()) != profile:
            raise ValueError('profile must be an existing canonical absolute Hermes home')
        if type(seconds) is not int or not 1 <= seconds <= 900:
            raise ValueError('lease duration must be 1–900 seconds')
        def transition(c, row, transport, boot):
            if row[0] != 'human':
                raise PermissionError('take human control before granting')
            c.execute('UPDATE devices_v2 SET owner=?, deadline=?, boot=?, transport=?, generation=generation+1 WHERE serial=?', ('agent:' + profile, now()+seconds, boot, transport, serial))
            return {'owner': 'agent:' + profile, 'generation': row[4]+1}
        return self._locked(serial, transition)

    def frame(self, serial):
        def capture(c, row, transport, boot):
            if not row[0]:
                raise PermissionError('take human control before viewing')
            output = self.adb('-s', serial, 'exec-out', 'screencap', '-p')
            if not output.startswith(b'\x89PNG\r\n\x1a\n'):
                raise ValueError('invalid screenshot')
            return {'image': base64.b64encode(output).decode('ascii'), 'generation': row[4], 'frame_token': hashlib.sha256(output).hexdigest()}
        return self._locked(serial, capture)

    def perform(self, serial, owner, action, expected_generation=None, expected_frame=None):
        if not isinstance(action, dict):
            raise ValueError('action must be an object')
        kind = action.get('type')
        if expected_frame is not None and (kind not in ('tap', 'swipe') or not isinstance(expected_frame, str) or not re.fullmatch(r'[0-9a-f]{64}', expected_frame)):
            raise ValueError('invalid screenshot reference')
        def coord(key):
            v = action.get(key)
            if type(v) is not int or not 0 <= v <= 10000:
                raise ValueError('coordinates must be integers between 0 and 10000')
            return str(v)
        if kind == 'capture' and set(action) == {'type'}:
            args = ['exec-out', 'screencap', '-p']
        elif kind == 'tap' and set(action) == {'type', 'x', 'y'}:
            args = ['shell', 'input', 'tap', coord('x'), coord('y')]
        elif kind == 'swipe' and set(action) == {'type', 'x1', 'y1', 'x2', 'y2', 'ms'}:
            ms = action['ms']
            if type(ms) is not int or not 50 <= ms <= 5000:
                raise ValueError('swipe duration must be 50–5000 ms')
            args = ['shell', 'input', 'swipe', *(coord(k) for k in ('x1','y1','x2','y2')), str(ms)]
        elif kind == 'key' and set(action) == {'type', 'key'} and action['key'] in ('BACK', 'HOME', 'APP_SWITCH', 'WAKEUP'):
            args = ['shell', 'input', 'keyevent', 'KEYCODE_' + action['key']]
        else:
            raise ValueError('invalid action or fields')
        def do(c, row, transport, boot):
            if row[0] != owner:
                raise PermissionError('no active lease for caller')
            if expected_generation is not None and row[4] != expected_generation:
                raise PermissionError('phone state changed; input not sent')
            if expected_frame is not None:
                screenshot = self.adb('-s', serial, 'exec-out', 'screencap', '-p')
                if not screenshot.startswith(b'\x89PNG\r\n\x1a\n'):
                    raise ValueError('invalid screenshot')
                if not hmac.compare_digest(hashlib.sha256(screenshot).hexdigest(), expected_frame):
                    raise PermissionError('screen changed; input not sent')
            if kind != 'capture':
                # Commit intent BEFORE dispatch. A crash, adb timeout or nonzero
                # exit can leave Android input running after the client exits.
                # No reset exists: every other process fails closed on this row.
                c.execute('INSERT INTO input_quarantine VALUES (?)', (serial,))
                c.execute('UPDATE devices_v2 SET generation=generation+1 WHERE serial=?', (serial,))
                c.execute('RELEASE operation')
                c.commit()
                c.execute('BEGIN IMMEDIATE')
                c.execute('SAVEPOINT operation')
                current = c.execute('SELECT owner, deadline, boot, transport FROM devices_v2 WHERE serial=?', (serial,)).fetchone()
                if (current[0] != owner or current[1] is None or current[1] <= now() or
                        current[2] != boot_id() or current[3] != self.inventory().get(serial)):
                    raise PermissionError('lease or transport changed; device quarantined before input')
            output = self.adb('-s', serial, *args)
            if kind != 'capture':
                c.execute('DELETE FROM input_quarantine WHERE serial=?', (serial,))
                c.execute('UPDATE devices_v2 SET generation=generation+1 WHERE serial=?', (serial,))
            if kind == 'capture':
                if not output.startswith(b'\x89PNG\r\n\x1a\n'):
                    raise ValueError('invalid screenshot')
                return {'image': base64.b64encode(output).decode('ascii')}
            return {'ok': True, 'generation': row[4] + 2} if expected_generation is not None else {'ok': True}
        return self._locked(serial, do)
