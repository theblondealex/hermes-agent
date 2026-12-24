"""Bounded ephemeral grant store; not connected to any transport or phone source."""
from dataclasses import dataclass
from pathlib import Path
import secrets
import threading
import time

MAX_TTL = 3600
MAX_GRANTS = 64


@dataclass(frozen=True)
class Grant:
    owner: str
    profile: str
    serial: str
    grant_id: str
    expires_at: float  # clock domain is defined by the issuing store


def _target(profile: str, serial: str) -> tuple[str, str]:
    if not isinstance(profile, str) or not profile or not Path(profile).is_absolute():
        raise ValueError("invalid profile")
    home = Path(profile)
    if not home.is_dir() or str(home.resolve()) != profile:
        raise ValueError("profile must be an existing canonical directory")
    if not isinstance(serial, str) or not serial or len(serial) > 256 or serial.strip() != serial or "\x00" in serial:
        raise ValueError("invalid serial")
    return profile, serial


class PhoneGrants:
    """Caller supplies *verified* owner subjects, never raw identity or request parameters.

    This store deliberately cannot propagate grants between the dashboard and gateway.
    Every new grant receives a distinct generation; revocation and regrant cannot
    make an already-issued viewer valid again.
    """
    def __init__(self, owner: str, *, clock=time.monotonic):
        if not isinstance(owner, str) or not owner or owner.strip() != owner:
            raise ValueError("owner required")
        self._owner = owner
        self._clock = clock
        self._lock = threading.Lock()
        self._grants: dict[tuple[str, str], Grant] = {}

    def _require_owner(self, subject: str) -> None:
        if not isinstance(subject, str) or not subject or subject != self._owner:
            raise PermissionError("owner required")

    def _prune(self, now: float) -> None:
        for key, grant in list(self._grants.items()):
            if now >= grant.expires_at:
                del self._grants[key]

    def grant(self, subject: str, profile: str, serial: str, ttl: int) -> Grant:
        self._require_owner(subject)
        target = _target(profile, serial)
        if type(ttl) is not int or not 1 <= ttl <= MAX_TTL:
            raise ValueError("invalid grant duration")
        with self._lock:
            now = self._clock()
            self._prune(now)
            if target not in self._grants and len(self._grants) >= MAX_GRANTS:
                raise ValueError("grant capacity reached")
            grant = Grant(self._owner, *target, secrets.token_urlsafe(32), now + ttl)
            self._grants[target] = grant
            return grant

    def revoke(self, subject: str, profile: str, serial: str) -> bool:
        self._require_owner(subject)
        target = _target(profile, serial)
        with self._lock:
            self._prune(self._clock())
            return self._grants.pop(target, None) is not None

    def list(self, subject: str) -> tuple[Grant, ...]:
        self._require_owner(subject)
        with self._lock:
            self._prune(self._clock())
            return tuple(self._grants.values())

    def allowed(self, subject: str, profile: str, serial: str, grant_id: str) -> bool:
        self._require_owner(subject)
        target = _target(profile, serial)
        if not isinstance(grant_id, str) or not grant_id:
            return False
        with self._lock:
            self._prune(self._clock())
            grant = self._grants.get(target)
            return grant is not None and secrets.compare_digest(grant.grant_id.encode(), grant_id.encode())
