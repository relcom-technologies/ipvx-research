"""Install the forum translator beside the running portal, and try it out. Root only.

    python3 infra/translator_admin.py install <commit>   from the extracted source of that commit
    translator_admin.py set-key                          ask for the Anthropic key without showing it
    translator_admin.py trial [N]                        print translations of N texts, store nothing

The translator lives in ``/srv/ipvx-research/translator/<commit>`` with its own virtual
environment. Nothing here restarts or edits the website, sign-in, A2A or moderator services,
and nothing here starts the timer: that is the owner's separate step (docs/forum.md).
"""
import argparse
import getpass
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

UNIT = 'ipvx-forum-translator'
FILES = ('community.py', 'forum_moderator.py', 'forum_translator.py', 'translator_admin.py',
         'forum-moderator-requirements.lock')
ENV_FILE = '/etc/ipvx-research/forum-translator.env'
KEY = re.compile(r'sk-ant-[A-Za-z0-9_-]{20,}')
# The translator opens the community database as the sign-in service's dynamic user.
# The timer's service and the trial run get the same restrictions.
RESTRICTIONS = (
    'DynamicUser=yes', 'User=ipvx-research-auth',
    'StateDirectory=ipvx-research-auth', 'StateDirectoryMode=0700',
    'EnvironmentFile=' + ENV_FILE,
    'Environment=IPVX_COMMUNITY_STATE_DIR=/var/lib/ipvx-research-auth/community',
    'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes',
    'PrivateDevices=yes', 'ProtectKernelTunables=yes', 'ProtectKernelModules=yes',
    'ProtectControlGroups=yes', 'RestrictSUIDSGID=yes',
    'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX',
    'CPUQuota=25%', 'MemoryMax=256M', 'TasksMax=32', 'UMask=0077',
)


class Refused(Exception):
    """The step was not taken; the message says why."""


def service_unit(program):
    return '\n'.join((
        '[Unit]',
        'Description=IPvX forum machine translation (one pass over untranslated published posts)',
        'After=network-online.target ipvx-research-auth.service',
        'Wants=network-online.target',
        'ConditionPathExists=' + ENV_FILE,
        '[Service]',
        'Type=oneshot',
        *RESTRICTIONS,
        'ExecStart=%s/venv/bin/python %s/forum_translator.py' % (program, program),
        'TimeoutStartSec=15min', ''))


TIMER_UNIT = '''[Unit]
Description=Run the IPvX forum machine translation every two minutes
[Timer]
OnBootSec=2min
OnUnitInactiveSec=2min
[Install]
WantedBy=timers.target
'''


class Admin:
    """The three steps. ``root`` and ``run`` are replaced in tests."""

    def __init__(self, root='/', run=subprocess.run, log=print):
        self.root, self.run, self.log = Path(root), run, log
        self.base = self.root / 'srv/ipvx-research/translator'
        self.units = self.root / 'etc/systemd/system'
        self.env_file = self.root / ENV_FILE.lstrip('/')

    def running_community(self):
        """community.py of the sign-in service, which owns the same database."""
        shown = self.run(['systemctl', 'show', '-p', 'ExecStart', '--value', 'ipvx-research-auth.service'],
                         check=True, capture_output=True, text=True).stdout
        found = re.search(r'argv\[\]=\S+ (/\S+)/auth\.py[ ;]', shown)
        if not found:
            raise Refused('Cannot tell which release the sign-in service runs.')
        return self.root / found.group(1).lstrip('/') / 'community.py'

    def install(self, source, revision):
        if not re.fullmatch(r'[0-9a-f]{40}', revision):
            raise Refused('An exact 40-character commit is required.')
        source, target = Path(source), self.base / revision
        if self.running_community().read_bytes() != (source / 'community.py').read_bytes():
            raise Refused('The running site uses another community.py. Deploy the site first, '
                          'then install the translator of the same commit.')
        if target.exists():
            raise Refused('%s already exists.' % target)
        os.umask(0o022)  # the service's dynamic user must be able to read the program
        target.mkdir(mode=0o755, parents=True)
        try:
            for name in FILES:
                shutil.copyfile(source / name, target / name)
                (target / name).chmod(0o644)
            python = str(target / 'venv/bin/python')
            self.run([sys.executable, '-m', 'venv', str(target / 'venv')], check=True)
            self.run([python, '-m', 'pip', 'install', '--quiet', '--only-binary=:all:', '--no-cache-dir',
                      '-r', str(target / 'forum-moderator-requirements.lock')], check=True)
            self.run([python, '-B', '-c', 'import anthropic, forum_translator'], check=True, cwd=target)
        except BaseException:
            shutil.rmtree(target)
            raise
        self.write(self.units / (UNIT + '.service'), service_unit(target), 0o644)
        self.write(self.units / (UNIT + '.timer'), TIMER_UNIT, 0o644)
        link = self.base / 'current.next'
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        link.replace(self.base / 'current')
        self.run(['systemctl', 'daemon-reload'], check=True)
        self.log('Installed %s. The timer was not started.' % target)

    def set_key(self, ask=getpass.getpass):
        """Store the key in the private environment file, keeping its other settings."""
        if self.env_file.is_symlink():
            raise Refused('%s is a symlink.' % self.env_file)
        key = ask('Anthropic API key (not shown): ').strip()
        if not KEY.fullmatch(key):
            raise Refused('This does not look like an Anthropic API key; nothing was saved.')
        lines = self.env_file.read_text().splitlines() if self.env_file.exists() else []
        lines = [line for line in lines if not line.startswith('ANTHROPIC_API_KEY=')]
        self.write(self.env_file, '\n'.join([*lines, 'ANTHROPIC_API_KEY=' + key, '']), 0o600)
        self.log('Saved to %s. The timer was not started.' % self.env_file)

    def trial(self, count):
        if not self.env_file.is_file():
            raise Refused('No key yet: run set-key first.')
        program = self.base / 'current'
        if not program.is_dir():
            raise Refused('The translator is not installed.')
        command = ['systemd-run', '--quiet', '--wait', '--pipe', '--collect']
        for setting in (*RESTRICTIONS, 'RuntimeMaxSec=15min'):
            command += ['-p', setting]
        return self.run([*command, str(program / 'venv/bin/python'), str(program / 'forum_translator.py'),
                         '--trial', str(count)]).returncode

    @staticmethod
    def write(path, text, mode):
        """Replace a file in one step; it never exists with wider permissions than ``mode``."""
        partial = path.with_name(path.name + '.next')
        partial.unlink(missing_ok=True)
        with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), 'w') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(text)
        partial.replace(path)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    steps = parser.add_subparsers(dest='step', required=True)
    steps.add_parser('install', help='install without starting').add_argument('commit')
    steps.add_parser('set-key', help='ask for the Anthropic key and store it privately')
    steps.add_parser('trial', help='print translations, store nothing (paid calls)').add_argument(
        'count', type=int, nargs='?', default=3, choices=range(1, 11), metavar='N')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit('Run this as root.')
    admin = Admin()
    try:
        if args.step == 'install':
            admin.install(Path(__file__).resolve().parent, args.commit)
        elif args.step == 'set-key':
            if not sys.stdin.isatty():
                raise Refused('Type the key in a terminal; it is not read from a pipe.')
            admin.set_key()
        else:
            return admin.trial(args.count)
    except Refused as reason:
        raise SystemExit(str(reason))
    return 0


if __name__ == '__main__':
    sys.exit(main())
