"""Cross-process grant ledger. This is not a principal-authentication boundary.

Use only in a private, owner-controlled directory on a local POSIX filesystem.
The configured owner and every subject must come from trusted server-side identity,
never a client-selected field. Filesystem access by the same OS user is trusted.
"""
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import time

from .store import Grant, MAX_GRANTS, MAX_TTL, _target


def _boot_id():
    # Linux's boot ID and CLOCK_BOOTTIME are shared by processes, include suspend,
    # and are independent of wall-clock adjustments. No wall-clock fallback.
    import uuid
    if not hasattr(time, 'CLOCK_BOOTTIME'):
        raise RuntimeError('boot-time clock required')
    try:
        return str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    except (OSError, ValueError) as exc:
        raise RuntimeError('boot identity required') from exc


def _boot_clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


class SQLitePhoneGrants:
    def __init__(self, directory: str, owner: str, *, clock=_boot_clock):
        if not isinstance(owner, str) or not owner or owner.strip() != owner or '\x00' in owner:
            raise ValueError('owner required')
        if os.name != 'posix':
            raise RuntimeError('private POSIX filesystem required')
        path = Path(directory)
        if not path.is_absolute() or str(path.resolve()) != str(path):
            raise ValueError('canonical directory required')
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('grant directory must be owner-only')
        self._path = path / 'phone-grants.sqlite3'
        self._owner = owner
        self._clock = clock
        boot_id = _boot_id()
        try:
            fd = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            os.close(fd)
        info = self._path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PermissionError('grant database must be owner-only')
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS authority (owner TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS grants (profile TEXT NOT NULL, serial TEXT NOT NULL, '
                       'grant_id TEXT NOT NULL, expires_at REAL NOT NULL, PRIMARY KEY(profile, serial))')
            rows = db.execute('SELECT owner FROM authority').fetchall()
            if not rows:
                db.execute('INSERT INTO authority VALUES (?)', (owner,))
            elif rows != [(owner,)]:
                raise PermissionError('authority owner mismatch')
            db.execute('CREATE TABLE IF NOT EXISTS grant_clock (boot_id TEXT NOT NULL)')
            clock_rows = db.execute('SELECT boot_id FROM grant_clock').fetchall()
            if clock_rows != [(boot_id,)]:
                # Legacy wall-clock rows and grants from another boot cannot be translated safely.
                db.execute('DELETE FROM grants')
                db.execute('DELETE FROM grant_clock')
                db.execute('INSERT INTO grant_clock VALUES (?)', (boot_id,))

    def _connect(self):
        # Rollback journals inherit the database's owner-only mode; no WAL required.
        return sqlite3.connect(self._path, timeout=10)

    def _require_owner(self, subject):
        if not isinstance(subject, str) or subject != self._owner:
            raise PermissionError('owner required')

    def grant(self, subject: str, profile: str, serial: str, ttl: int) -> Grant:
        self._require_owner(subject)
        profile, serial = _target(profile, serial)
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise ValueError('invalid grant duration')
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = self._clock()
            db.execute('DELETE FROM grants WHERE expires_at <= ?', (now,))
            exists = db.execute('SELECT 1 FROM grants WHERE profile=? AND serial=?', (profile, serial)).fetchone()
            if not exists and db.execute('SELECT COUNT(*) FROM grants').fetchone()[0] >= MAX_GRANTS:
                raise ValueError('grant capacity reached')
            grant = Grant(self._owner, profile, serial, secrets.token_urlsafe(32), now + ttl)
            db.execute('INSERT OR REPLACE INTO grants VALUES (?, ?, ?, ?)',
                       (profile, serial, grant.grant_id, grant.expires_at))
            return grant

    def revoke(self, subject: str, profile: str, serial: str) -> bool:
        self._require_owner(subject)
        profile, serial = _target(profile, serial)
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = self._clock()
            db.execute('DELETE FROM grants WHERE expires_at <= ?', (now,))
            return db.execute('DELETE FROM grants WHERE profile=? AND serial=?', (profile, serial)).rowcount == 1

    def list(self, subject: str) -> tuple[Grant, ...]:
        self._require_owner(subject)
        with closing(self._connect()) as db, db:
            rows = db.execute('SELECT profile, serial, grant_id, expires_at FROM grants WHERE expires_at > ?',
                              (self._clock(),)).fetchall()
            return tuple(Grant(self._owner, *row) for row in rows)

    def allowed(self, subject: str, profile: str, serial: str, grant_id: str) -> bool:
        self._require_owner(subject)
        profile, serial = _target(profile, serial)
        if not isinstance(grant_id, str) or not grant_id.isascii() or not grant_id:
            return False
        with closing(self._connect()) as db, db:
            row = db.execute('SELECT grant_id FROM grants WHERE profile=? AND serial=? AND expires_at > ?',
                             (profile, serial, self._clock())).fetchone()
            return row is not None and secrets.compare_digest(row[0], grant_id)
