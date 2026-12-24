"""Cross-process ledger contracts; no gateway or phone is contacted."""
import multiprocessing as mp
import os
import sqlite3
from contextlib import closing
from unittest.mock import patch
from pathlib import Path
import tempfile
import unittest

from hermes_cli.phone_grants.sqlite_store import SQLitePhoneGrants
from hermes_cli.phone_grants.store import MAX_GRANTS


def _race(directory, profile, serial, barrier, output):
    try:
        store = SQLitePhoneGrants(directory, 'owner')
        barrier.wait(20)
        grant = store.grant('owner', profile, serial, 60)
        output.put(('ok', grant.grant_id))
    except Exception as exc:
        output.put((type(exc).__name__, str(exc)))


def _race_revoke(directory, profile, barrier, output):
    store = SQLitePhoneGrants(directory, 'owner')
    barrier.wait(20)
    output.put(('revoke', store.revoke('owner', profile, 'phone')))


def _child_revoke(directory, profile, grant_id, output):
    store = SQLitePhoneGrants(directory, 'owner')
    output.put((store.allowed('owner', profile, 'phone', grant_id),
                store.revoke('owner', profile, 'phone')))


class SQLiteGrantTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.profile = str(self.root / 'profile')
        Path(self.profile).mkdir()
        self.directory = str(self.root / 'authority')
        Path(self.directory).mkdir(mode=0o700)
        self.store = SQLitePhoneGrants(self.directory, 'owner')

    def test_scope_identity_persistence_revoke_and_expiry(self):
        grant = self.store.grant('owner', self.profile, 'phone', 60)
        reopened = SQLitePhoneGrants(self.directory, 'owner')
        self.assertTrue(reopened.allowed('owner', self.profile, 'phone', grant.grant_id))
        self.assertFalse(reopened.allowed('owner', self.profile, 'other', grant.grant_id))
        self.assertFalse(reopened.allowed('owner', self.profile, 'phone', '☃'))
        with self.assertRaises(PermissionError):
            reopened.grant('other', self.profile, 'phone', 5)
        with self.assertRaises(PermissionError):
            SQLitePhoneGrants(self.directory, 'other')
        ctx = mp.get_context('spawn')
        q = ctx.Queue()
        process = ctx.Process(target=_child_revoke, args=(self.directory, self.profile, grant.grant_id, q))
        process.start()
        self.assertEqual(q.get(timeout=20), (True, True))
        process.join(20)
        self.assertEqual(process.exitcode, 0)
        self.assertFalse(self.store.allowed('owner', self.profile, 'phone', grant.grant_id))
        later = SQLitePhoneGrants(self.directory, 'owner', clock=lambda: grant.expires_at + 1)
        replacement = later.grant('owner', self.profile, 'phone', 1)
        self.assertFalse(later.allowed('owner', self.profile, 'phone', grant.grant_id))
        expired = SQLitePhoneGrants(self.directory, 'owner', clock=lambda: replacement.expires_at)
        self.assertFalse(expired.allowed('owner', self.profile, 'phone', replacement.grant_id))

    def test_wall_clock_rollback_never_extends_or_resurrects(self):
        boot_time = [100.0]
        store = SQLitePhoneGrants(self.directory, 'owner', clock=lambda: boot_time[0])
        with patch('time.time', return_value=10000):
            grant = store.grant('owner', self.profile, 'phone', 10)
        boot_time[0] = 109.0
        with patch('time.time', return_value=1):
            self.assertTrue(store.allowed('owner', self.profile, 'phone', grant.grant_id))
            boot_time[0] = 110.0
            self.assertFalse(store.allowed('owner', self.profile, 'phone', grant.grant_id))
            self.assertEqual(store.list('owner'), ())
        with patch('time.time', return_value=0):
            self.assertFalse(SQLitePhoneGrants(self.directory, 'owner', clock=lambda: 111).allowed(
                'owner', self.profile, 'phone', grant.grant_id))

    def test_default_clock_ignores_wall_time(self):
        with patch('time.time', return_value=10**12):
            grant = self.store.grant('owner', self.profile, 'phone', 60)
        self.assertLess(grant.expires_at, 10**12)
        with patch('time.time', return_value=-10**12):
            self.assertTrue(SQLitePhoneGrants(self.directory, 'owner').allowed(
                'owner', self.profile, 'phone', grant.grant_id))

    def test_legacy_and_previous_boot_grants_are_discarded(self):
        old = self.store.grant('owner', self.profile, 'phone', 60)
        db_path = Path(self.directory) / 'phone-grants.sqlite3'
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute('DROP TABLE grant_clock')
        migrated = SQLitePhoneGrants(self.directory, 'owner')
        self.assertFalse(migrated.allowed('owner', self.profile, 'phone', old.grant_id))
        current = migrated.grant('owner', self.profile, 'phone', 60)
        with patch('hermes_cli.phone_grants.sqlite_store._boot_id', return_value='different-boot'):
            rebooted = SQLitePhoneGrants(self.directory, 'owner')
            self.assertFalse(rebooted.allowed('owner', self.profile, 'phone', current.grant_id))

    def test_parallel_capacity_and_replacement(self):
        for i in range(MAX_GRANTS - 1):
            self.store.grant('owner', self.profile, str(i), 60)
        results = self._run_race(['new-a', 'new-b'])
        self.assertEqual(sorted(r[0] for r in results), ['ValueError', 'ok'])
        self.assertEqual(len(self.store.list('owner')), MAX_GRANTS)
        results = self._run_race(['0', '0'])
        self.assertEqual([r[0] for r in results], ['ok', 'ok'])
        self.assertNotEqual(results[0][1], results[1][1])
        self.assertEqual(sum(self.store.allowed('owner', self.profile, '0', r[1]) for r in results), 1)

    def test_revoke_races_regrant(self):
        old = self.store.grant('owner', self.profile, 'phone', 60)
        ctx = mp.get_context('spawn')
        barrier, q = ctx.Barrier(2), ctx.Queue()
        processes = [ctx.Process(target=_race, args=(self.directory, self.profile, 'phone', barrier, q)),
                     ctx.Process(target=_race_revoke, args=(self.directory, self.profile, barrier, q))]
        for p in processes:
            p.start()
        results = [q.get(timeout=30) for p in processes]
        for p in processes:
            p.join(20)
            self.assertEqual(p.exitcode, 0)
        self.assertIn(('revoke', True), results)
        new_id = next(value for kind, value in results if kind == 'ok')
        self.assertFalse(self.store.allowed('owner', self.profile, 'phone', old.grant_id))
        remaining = self.store.list('owner')
        self.assertIn(len(remaining), (0, 1))
        if remaining:
            self.assertEqual(remaining[0].grant_id, new_id)

    def _run_race(self, serials):
        ctx = mp.get_context('spawn')
        barrier, q = ctx.Barrier(len(serials)), ctx.Queue()
        processes = [ctx.Process(target=_race, args=(self.directory, self.profile, serial, barrier, q))
                     for serial in serials]
        for p in processes:
            p.start()
        results = [q.get(timeout=30) for p in processes]
        for p in processes:
            p.join(20)
            self.assertEqual(p.exitcode, 0)
        return results

    def test_permissions_and_symlinks_rejected(self):
        db = Path(self.directory) / 'phone-grants.sqlite3'
        self.assertEqual(db.stat().st_mode & 0o777, 0o600)
        os.chmod(db, 0o644)
        with self.assertRaises(PermissionError):
            SQLitePhoneGrants(self.directory, 'owner')
        os.chmod(db, 0o600)
        os.chmod(self.directory, 0o755)
        with self.assertRaises(PermissionError):
            SQLitePhoneGrants(self.directory, 'owner')
        os.chmod(self.directory, 0o700)
        other = self.root / 'other'
        other.mkdir(mode=0o700)
        (other / 'phone-grants.sqlite3').symlink_to(db)
        with self.assertRaises(PermissionError):
            SQLitePhoneGrants(str(other), 'owner')


if __name__ == '__main__':
    unittest.main()
