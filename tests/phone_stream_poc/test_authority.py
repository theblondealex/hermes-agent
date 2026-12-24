"""Isolated cross-process authority checks; never opens the live lease database."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from hermes_cli.phone_capture import coordinator

PLUGIN = Path(__file__).resolve().parents[4] / 'core.py'

SCRIPT = r'''
import importlib.util, os, pwd, sys
from pathlib import Path
from types import SimpleNamespace
import hermes_constants
from hermes_cli.phone_capture import coordinator
home, profile, operation, plugin_path = sys.argv[1:]
pwd.getpwuid = lambda uid: SimpleNamespace(pw_dir=home)
hermes_constants.get_hermes_home = lambda: profile
if operation == 'uid':
    os.geteuid = lambda: os.getuid() + 1
if operation == 'plugin':
    spec = importlib.util.spec_from_file_location('phone_plugin', plugin_path)
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    phone = core.Phone()
else:
    phone = coordinator.Phone()
phone.inventory = lambda: {'serial': 'usb:1-1/transport_id:1'}
try:
    print(phone.human('serial') if operation == 'plugin' else phone.status('serial'))
except Exception as exc:
    print(type(exc).__name__ + ': ' + str(exc))
    sys.exit(3)
'''


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        if not PLUGIN.is_file():
            self.skipTest('reviewed Phone plugin source not available')
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.profile = self.home / 'profile'
        self.plugin = self.profile / 'plugins/hermes-phone-use/core.py'
        self.plugin.parent.mkdir(parents=True)
        shutil.copyfile(PLUGIN, self.plugin)
        self.state = self.home / '.local/state/hermes-phone-use'

    def run_process(self, operation, *, home=None, extra_env=None):
        env = dict(os.environ, HOME=str(home or self.home), HERMES_HOME=str(self.profile))
        env.update(extra_env or {})
        return subprocess.run([sys.executable, '-c', SCRIPT, str(self.home), str(self.profile), operation, str(self.plugin)],
                              env=env, text=True, capture_output=True, timeout=15)

    def test_shared_lease_and_home_uid_and_schema_fail_closed(self):
        # The unmodified plugin creates and owns the isolated database.
        plugin = self.run_process('plugin')
        self.assertEqual(plugin.returncode, 0, plugin.stderr + plugin.stdout)
        stream = self.run_process('status', extra_env={'HERMES_HOME': str(self.home / 'other'), 'XDG_STATE_HOME': str(self.home / 'elsewhere')})
        self.assertEqual(stream.returncode, 0, stream.stderr + stream.stdout)
        self.assertIn("'owner': 'human'", stream.stdout)
        wrong_home = self.home / 'wrong'
        wrong_home.mkdir()
        denied = self.run_process('status', home=wrong_home)
        self.assertEqual(denied.returncode, 3, denied.stderr + denied.stdout)
        self.assertIn('HOME mismatch', denied.stdout)
        self.assertFalse((wrong_home / '.local/state/hermes-phone-use').exists())
        denied = self.run_process('uid')
        self.assertIn('uid mismatch', denied.stdout)
        self.plugin.write_text(self.plugin.read_text() + '\n# changed version\n')
        denied = self.run_process('status')
        self.assertIn('version mismatch', denied.stdout)
        shutil.copyfile(PLUGIN, self.plugin)
        import sqlite3
        with sqlite3.connect(self.state / 'leases.sqlite3') as db:
            db.execute('PRAGMA user_version=1')
        denied = self.run_process('status')
        self.assertIn('schema mismatch', denied.stdout)

    def test_missing_authority_is_not_created(self):
        result = self.run_process('status')
        self.assertEqual(result.returncode, 3, result.stderr + result.stdout)
        self.assertFalse(self.state.exists())
