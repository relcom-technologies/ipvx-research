"""Installing the forum translator in a temporary root; no systemd, network, key or root rights."""
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'infra'))
import translator_admin as a  # noqa: E402

COMMIT = 'a' * 40
FAKE_KEY = 'sk-ant-' + 'test0' * 6


class TranslatorAdmin(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.umask, os.umask(0o022))
        self.root = Path(tmp.name)
        self.backend = self.root / 'srv/ipvx-research/backends/live'
        for directory in (self.backend, self.root / 'etc/systemd/system', self.root / 'etc/ipvx-research'):
            directory.mkdir(parents=True)
        (self.backend / 'community.py').write_bytes((ROOT / 'infra/community.py').read_bytes())
        self.auth = '/srv/ipvx-research/backends/live/auth.py'
        self.calls, self.lines, self.fail = [], [], None
        self.admin = a.Admin(self.root, self.run_command, self.lines.append)
        self.program = self.root / 'srv/ipvx-research/translator' / COMMIT
        self.env = self.root / 'etc/ipvx-research/forum-translator.env'

    def run_command(self, command, **options):
        self.calls.append(command)
        if self.fail and self.fail in command:
            raise subprocess.CalledProcessError(1, command)
        shown = '{ path=/v/bin/python ; argv[]=/v/bin/python %s ; ignore_errors=no ; }\n' % self.auth
        return subprocess.CompletedProcess(command, 0, stdout=shown)

    def install(self):
        self.admin.install(ROOT / 'infra', COMMIT)

    def tree(self):
        return sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*'))

    def test_install_adds_only_the_translator_and_starts_nothing(self):
        before = self.tree()
        self.install()
        self.assertEqual({p.name for p in self.program.iterdir()}, set(a.FILES))
        self.assertEqual((self.program.parent / 'current').resolve(), self.program.resolve())
        added = {path for path in self.tree() if path not in before}
        self.assertEqual({path for path in added if path.startswith('etc/')},
                         {'etc/systemd/system/ipvx-forum-translator.service',
                          'etc/systemd/system/ipvx-forum-translator.timer'})
        self.assertEqual([call for call in self.calls if call[0] == 'systemctl'],
                         [['systemctl', 'show', '-p', 'ExecStart', '--value', 'ipvx-research-auth.service'],
                          ['systemctl', 'daemon-reload']])
        self.assertIn('not started', self.lines[-1])

    def test_unit_waits_for_the_key_and_shares_only_the_community_state(self):
        self.install()
        unit = (self.root / 'etc/systemd/system/ipvx-forum-translator.service').read_text().splitlines()
        for line in ('ConditionPathExists=/etc/ipvx-research/forum-translator.env', 'Type=oneshot',
                     'User=ipvx-research-auth', 'StateDirectoryMode=0700', 'ProtectSystem=strict',
                     'ExecStart=%s/venv/bin/python %s/forum_translator.py' % (self.program, self.program)):
            self.assertIn(line, unit)

    def test_install_refuses_another_community_schema(self):
        (self.backend / 'community.py').write_text('# another release\n')
        before = self.tree()
        with self.assertRaisesRegex(a.Refused, 'another community.py'):
            self.install()
        self.assertEqual(self.tree(), before)

    def test_install_refuses_unknown_backend_bad_commit_and_reinstall(self):
        self.auth = '--help'
        with self.assertRaisesRegex(a.Refused, 'Cannot tell'):
            self.install()
        self.auth = '/srv/ipvx-research/backends/live/auth.py'
        with self.assertRaisesRegex(a.Refused, '40-character'):
            self.admin.install(ROOT / 'infra', 'main')
        self.install()
        with self.assertRaisesRegex(a.Refused, 'already exists'):
            self.install()

    def test_failed_install_leaves_no_program_or_unit(self):
        self.fail = 'pip'
        with self.assertRaises(subprocess.CalledProcessError):
            self.install()
        self.assertFalse(self.program.exists())
        self.assertEqual(list((self.root / 'etc/systemd/system').iterdir()), [])

    def test_key_is_private_replaced_and_never_printed(self):
        self.env.write_text('IPVX_FORUM_TRANSLATOR_DAILY_CALLS=50\nANTHROPIC_API_KEY=old\n')
        self.env.chmod(0o644)
        self.admin.set_key(lambda prompt: ' ' + FAKE_KEY + '\n')
        self.assertEqual(self.env.read_text(),
                         'IPVX_FORUM_TRANSLATOR_DAILY_CALLS=50\nANTHROPIC_API_KEY=%s\n' % FAKE_KEY)
        self.assertEqual(stat.S_IMODE(self.env.stat().st_mode), 0o600)
        self.assertNotIn(FAKE_KEY, ''.join(self.lines))
        self.assertEqual(self.calls, [])

    def test_wrong_key_saves_nothing_and_is_not_echoed(self):
        for wrong in ('', 'hunter2', FAKE_KEY + '\nEXTRA=1'):
            with self.assertRaises(a.Refused) as refused:
                self.admin.set_key(lambda prompt: wrong)
            self.assertNotIn(wrong or 'sk-ant', str(refused.exception))
        self.assertFalse(self.env.exists())

    def test_trial_uses_the_service_restrictions_and_stores_nothing(self):
        with self.assertRaisesRegex(a.Refused, 'No key'):
            self.admin.trial(3)
        self.env.write_text('ANTHROPIC_API_KEY=%s\n' % FAKE_KEY)
        with self.assertRaisesRegex(a.Refused, 'not installed'):
            self.admin.trial(3)
        self.install()
        self.assertEqual(self.admin.trial(2), 0)
        command = self.calls[-1]
        self.assertEqual(command[0], 'systemd-run')
        for setting in a.RESTRICTIONS:
            self.assertEqual(command[command.index(setting) - 1], '-p')
        self.assertEqual(command[-2:], ['--trial', '2'])
        self.assertNotIn(FAKE_KEY, ' '.join(command))

    def test_command_line_needs_root_and_a_terminal(self):
        with mock.patch.object(a.os, 'geteuid', return_value=501), self.assertRaisesRegex(SystemExit, 'root'):
            a.main(['trial'])
        with mock.patch.object(a.os, 'geteuid', return_value=0), \
                mock.patch.object(a.sys, 'stdin', io.StringIO(FAKE_KEY)), \
                self.assertRaisesRegex(SystemExit, 'terminal'):
            a.main(['set-key'])
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            a.main(['trial', '500'])


if __name__ == '__main__':
    unittest.main()
