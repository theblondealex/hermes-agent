"""Single-use owner consent, shared by processes; no transport authentication here.

The caller must authenticate the single configured owner, select the server-bound
profile, and obtain the device identity and generation from the coordinator.
A serial alone is not a device identity: boot and ADB transport are also bound.
This component is not wired to a public endpoint or phone admission.
"""
from contextlib import closing
from dataclasses import dataclass, field
import hashlib
import secrets

from .sqlite_store import SQLitePhoneGrants
from .store import MAX_GRANTS, MAX_TTL, _target


@dataclass(frozen=True)
class LeaseIdentity:
    profile: str
    serial: str
    generation: int
    boot: str
    transport: str

    def __post_init__(self):
        _target(self.profile, self.serial)
        if type(self.generation) is not int or self.generation < 0:
            raise ValueError('invalid lease generation')
        for value in (self.boot, self.transport):
            if not isinstance(value, str) or not value or len(value) > 256 or value.strip() != value or '\x00' in value:
                raise ValueError('invalid device identity')


@dataclass(frozen=True)
class ConsentToken:
    value: str = field(repr=False)
    expires_at: float


def _digest(token):
    if not isinstance(token, str) or not token.isascii() or len(token) != 43:
        return None
    return hashlib.sha256(token.encode('ascii')).digest()


class OwnerConsent(SQLitePhoneGrants):
    """Ledger for a single configured owner and one server-selected profile.

    ``current_lease`` must independently read the coordinator and return an exact
    LeaseIdentity only for an active agent lease, or raise on failure. Callers
    must revalidate during streaming and treat all exceptions as denial.
    """
    def __init__(self, directory, owner, profile, current_lease, *, clock=None):
        _target(profile, 'validation')
        self._profile = profile
        self._current_lease = current_lease
        super().__init__(directory, owner, **({'clock': clock} if clock is not None else {}))
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS owner_consent_v1 ('
                       'digest BLOB PRIMARY KEY, profile TEXT NOT NULL, serial TEXT NOT NULL, '
                       'generation INTEGER NOT NULL, boot TEXT NOT NULL, transport TEXT NOT NULL, '
                       'expires_at REAL NOT NULL, consumed INTEGER NOT NULL DEFAULT 0)')
            # No row can safely survive a clock epoch change, including old schema rows.
            db.execute('CREATE TABLE IF NOT EXISTS consent_clock (boot_id TEXT NOT NULL)')
            from .sqlite_store import _boot_id
            boot = _boot_id()
            if db.execute('SELECT boot_id FROM consent_clock').fetchall() != [(boot,)]:
                db.execute('DELETE FROM owner_consent_v1')
                db.execute('DELETE FROM consent_clock')
                db.execute('INSERT INTO consent_clock VALUES (?)', (boot,))

    def _check(self, lease):
        if not isinstance(lease, LeaseIdentity) or lease.profile != self._profile:
            raise PermissionError('profile not authorized')
        if self._current_lease(lease.serial) != lease:
            raise PermissionError('phone lease changed')

    def issue(self, subject, lease, ttl):
        self._require_owner(subject)
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise ValueError('invalid grant duration')
        self._check(lease)
        token = secrets.token_urlsafe(32)
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            now = self._clock()
            db.execute('DELETE FROM owner_consent_v1 WHERE expires_at <= ?', (now,))
            if db.execute('SELECT COUNT(*) FROM owner_consent_v1').fetchone()[0] >= MAX_GRANTS:
                raise ValueError('grant capacity reached')
            db.execute('INSERT INTO owner_consent_v1 VALUES (?, ?, ?, ?, ?, ?, ?, 0)',
                       (_digest(token), lease.profile, lease.serial, lease.generation,
                        lease.boot, lease.transport, now + ttl))
            return ConsentToken(token, now + ttl)

    def consume(self, subject, lease, token):
        self._require_owner(subject)
        digest = _digest(token)
        if digest is None:
            return False
        self._check(lease)
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            changed = db.execute('UPDATE owner_consent_v1 SET consumed=1 WHERE digest=? '
                'AND profile=? AND serial=? AND generation=? AND boot=? AND transport=? '
                'AND expires_at>? AND consumed=0',
                (digest, lease.profile, lease.serial, lease.generation, lease.boot,
                 lease.transport, self._clock())).rowcount
        if changed:
            self._check(lease)
        return changed == 1

    def active(self, subject, lease, token):
        self._require_owner(subject)
        digest = _digest(token)
        if digest is None:
            return False
        self._check(lease)
        with closing(self._connect()) as db:
            return db.execute('SELECT 1 FROM owner_consent_v1 WHERE digest=? AND profile=? '
                'AND serial=? AND generation=? AND boot=? AND transport=? AND expires_at>? AND consumed=1',
                (digest, lease.profile, lease.serial, lease.generation, lease.boot,
                 lease.transport, self._clock())).fetchone() is not None

    def revoke_token(self, subject, token):
        self._require_owner(subject)
        digest = _digest(token)
        if digest is None:
            return False
        with closing(self._connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            return db.execute('DELETE FROM owner_consent_v1 WHERE digest=?', (digest,)).rowcount == 1
