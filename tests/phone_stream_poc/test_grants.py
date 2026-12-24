"""Tests of the isolated grant model, not an authenticated gateway integration."""
import tempfile
import unittest
from pathlib import Path

from hermes_cli.phone_grants.store import MAX_GRANTS, MAX_TTL, PhoneGrants


class GrantTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.a = str(Path(self.tmp.name) / 'a')
        self.b = str(Path(self.tmp.name) / 'b')
        Path(self.a).mkdir()
        Path(self.b).mkdir()
        self.now = 100.0
        self.store = PhoneGrants('uid:owner', clock=lambda: self.now)

    def test_scoped_owner_expiry_and_regrant(self):
        g = self.store.grant('uid:owner', self.a, 'phone-a', 10)
        self.assertTrue(self.store.allowed('uid:owner', self.a, 'phone-a', g.grant_id))
        self.assertFalse(self.store.allowed('uid:owner', self.b, 'phone-a', g.grant_id))
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-b', g.grant_id))
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-a', 'not-the-grant'))
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-a', '☃'))
        self.now = 110
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-a', g.grant_id))
        self.assertEqual(self.store.list('uid:owner'), ())
        replacement = self.store.grant('uid:owner', self.a, 'phone-a', 10)
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-a', g.grant_id))
        self.assertTrue(self.store.allowed('uid:owner', self.a, 'phone-a', replacement.grant_id))
        self.assertTrue(self.store.revoke('uid:owner', self.a, 'phone-a'))
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone-a', replacement.grant_id))
        self.assertFalse(self.store.revoke('uid:owner', self.a, 'phone-a'))

    def test_non_owner_cannot_manage_or_view(self):
        grant = self.store.grant('uid:owner', self.a, 'phone-a', 10)
        for subject in ('uid:other', '', None):
            for action in (
                lambda: self.store.grant(subject, self.a, 'phone-b', 10),
                lambda: self.store.revoke(subject, self.a, 'phone-a'),
                lambda: self.store.list(subject),
                lambda: self.store.allowed(subject, self.a, 'phone-a', grant.grant_id),
            ):
                with self.assertRaises(PermissionError):
                    action()
        self.assertTrue(self.store.allowed('uid:owner', self.a, 'phone-a', grant.grant_id))

    def test_validation_and_capacity(self):
        for ttl in (0, -1, MAX_TTL + 1, True, 1.5):
            with self.assertRaises(ValueError):
                self.store.grant('uid:owner', self.a, 'p', ttl)
        for profile, serial in (('relative', 'p'), (self.a + '/..', 'p'),
                                (self.a, ''), (self.a, ' p'), (self.a, 'a\x00b')):
            with self.assertRaises(ValueError):
                self.store.grant('uid:owner', profile, serial, 1)
        for i in range(MAX_GRANTS):
            self.store.grant('uid:owner', self.a, str(i), 1)
        with self.assertRaises(ValueError):
            self.store.grant('uid:owner', self.a, 'overflow', 1)
        self.now += 1
        self.store.grant('uid:owner', self.a, 'overflow', 1)

    def test_restart_and_replacement_invalidate_old_generation(self):
        old = self.store.grant('uid:owner', self.a, 'phone', 30)
        new = self.store.grant('uid:owner', self.a, 'phone', 30)
        self.assertFalse(self.store.allowed('uid:owner', self.a, 'phone', old.grant_id))
        self.assertTrue(self.store.allowed('uid:owner', self.a, 'phone', new.grant_id))
        restarted = PhoneGrants('uid:owner', clock=lambda: self.now)
        self.assertFalse(restarted.allowed('uid:owner', self.a, 'phone', new.grant_id))
