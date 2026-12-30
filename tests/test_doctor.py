import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from coldcleaner import cli, doctor, hosts, reclaim, reclaim_probe

WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
WRITE_EVENTS = {'os.mkdir', 'os.remove', 'os.rename', 'os.rmdir', 'os.symlink', 'os.link', 'os.truncate',
                'os.chmod', 'os.chown', 'os.utime', 'shutil.rmtree', 'shutil.copyfile', 'shutil.move',
                'shutil.copytree', 'tempfile.mkstemp', 'tempfile.mkdtemp', 'subprocess.Popen', 'os.system'}
recorded = None


def audit(event, args):
    if recorded is None:
        return
    if event == 'open' and isinstance(args[2], int) and args[2] & WRITE_FLAGS:
        recorded.append((event, args[0]))
    elif event in WRITE_EVENTS:
        recorded.append((event, args[0] if args else None))


sys.addaudithook(audit)


class FakeFleet:
    def __init__(self, down=(), sudo_refused=(), gh_ok=True, scheduler_errors=(), lsof=''):
        self.down, self.sudo_refused, self.gh_ok = set(down), set(sudo_refused), gh_ok
        self.scheduler_errors, self.lsof = list(scheduler_errors), lsof
        self.scripts, self.operations = [], []

    def run(self, host, script, **kwargs):
        if script.startswith('python3 - '):
            self.operations.append((host.name, 'scheduler'))
            found = dict(home='/work', text='/srv/job', errors=self.scheduler_errors)
            return subprocess.CompletedProcess(['ssh'], 0, json.dumps(found).encode(), b'')
        if script.startswith('python3 -c '):
            self.operations.append((host.name, 'open files'))
            paths, _, open_files = json.loads(kwargs['stdin_bytes'])
            assert open_files == 'only'
            return subprocess.CompletedProcess(['ssh'], 0, json.dumps(dict.fromkeys(paths, self.lsof)).encode(), b'')
        self.scripts.append((host.name, script))
        if script == 'gh auth status':
            if self.gh_ok:
                return subprocess.CompletedProcess(['gh'], 0, b'', b'Logged in to github.com\n')
            return subprocess.CompletedProcess(['gh'], 1, b'', b'You are not logged into any GitHub hosts. To log in, run: gh auth login\n')
        if host.name in self.down:
            raise subprocess.CalledProcessError(255, ['ssh'], b'', f'ssh: Could not resolve hostname {host.ssh}\n'.encode())
        return subprocess.CompletedProcess(['ssh'], 0, b'', b'')

    def probe(self, host, operation, **request):
        self.operations.append((host.name, operation))
        if host.name in self.sudo_refused:
            raise ValueError(reclaim_probe.NEEDS_SUDO)
        return dict(threads=[], references=['/proc/1/cwd', '/usr/bin/bash'])


class DoctorCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        registry = patch.dict(hosts.HOSTS, clear=True)
        registry.start()
        self.addCleanup(registry.stop)

    def rules(self, nas_root, report_dir):
        path = self.directory / 'rules.toml'
        fixture = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        lines = [line for line in fixture.splitlines() if not line.startswith(('nas_root', 'report_dir', 'reclaim_hosts'))]
        top = lines.index(next(line for line in lines if line.startswith('[')))
        lines[top:top] = [f'nas_root = "{nas_root}"', f'report_dir = "{report_dir}"', 'reclaim_hosts = ["box", "nas-box"]']
        lines += ['[hosts.box]', 'kind = "posix"', 'ssh = "box.example.invalid"', 'roots = []', 'archive = []',
                  '[hosts.nas-box]', 'kind = "posix"', 'ssh = "nas-box.example.invalid"', 'roots = []',
                  'archive = []']
        path.write_text('\n'.join(lines) + '\n')
        return path

    def doctor(self, fleet, rules, *argv, missing=()):
        stdout = io.StringIO()
        def which(name):
            return None if name in missing else f'/usr/bin/{name}'
        with patch.object(doctor.hosts, 'run', side_effect=fleet.run), \
                patch.object(doctor.reclaim, 'probe', side_effect=fleet.probe), \
                patch.object(doctor.shutil, 'which', side_effect=which), \
                contextlib.redirect_stdout(stdout):
            code = cli.main(['doctor', '--rules', str(rules), *argv])
        return code, stdout.getvalue().splitlines()

    def test_healthy_fleet_passes_every_check_and_exits_zero(self):
        rules = self.rules(self.directory / 'nas', self.directory / 'reports')
        code, lines = self.doctor(FakeFleet(), rules)
        self.assertEqual(code, 0)
        self.assertEqual([line.split(':')[0] for line in lines[:-1]], [
            'PASS  python', 'PASS  zstd', 'PASS  git', 'PASS  gh auth', 'PASS  nas_root', 'PASS  report_dir',
            'PASS  box reach', 'PASS  box process inventory', 'PASS  box scheduler inventory', 'PASS  box open files',
            'PASS  nas-box reach', 'PASS  nas-box process inventory', 'PASS  nas-box scheduler inventory',
            'PASS  nas-box open files'])
        self.assertIn(f'PASS  nas_root: {self.directory}/nas (will be created in {self.directory})', lines)
        self.assertIn('PASS  box reach: ssh box.example.invalid', lines)
        self.assertIn('PASS  box process inventory: 2 process references readable', lines)
        self.assertEqual(lines[-1], 'doctor: all checks passed')

    def test_local_agent_doctor_requires_an_existing_verified_archive_mount(self):
        nas = self.directory / 'nas'
        path = self.rules(nas, self.directory / 'reports')
        path.write_text(path.read_text().replace('agent_worktree_hosts = []', 'agent_worktree_hosts = ["local"]')
                        .replace('approval = []', 'approval = ["dehydrate", "cold-archive"]'))
        code, lines = self.doctor(FakeFleet(), path, '--host', 'local')
        self.assertEqual(code, 1, lines)
        self.assertTrue(any('FAIL  nas_root' in line and 'mount' in line for line in lines), lines)
        self.assertFalse(nas.exists())
        nas.mkdir()
        with patch.object(doctor.reclaim, 'filesystem_types', return_value={'apfs'}):
            code, lines = self.doctor(FakeFleet(), path, '--host', 'local')
        self.assertEqual(code, 1, lines)
        self.assertIn('not a mounted NAS', '\n'.join(lines))
        with patch.object(doctor.reclaim, 'filesystem_types', return_value={'smbfs'}):
            code, lines = self.doctor(FakeFleet(), path, '--host', 'local')
        self.assertEqual(code, 0, lines)

    def live_rules(self, nas, live, extra=''):
        path = self.rules(nas, self.directory / 'reports')
        text = path.read_text()
        self.assertIn('live = []', text)
        self.assertIn('archive_before_delete = "on"', text)
        text = text.replace('live = []', f'live = {json.dumps(live)}')
        path.write_text(text.replace('archive_before_delete = "on"', extra) if extra else text)
        return path

    def test_live_archiving_tiers_need_the_storage_that_apply_requires(self):
        nas = self.directory / 'nas'
        for tier in ('archive', 'worktree', 'clone', 'rebuild'):
            with self.subTest(tier=tier, storage='missing'):
                path = self.live_rules(nas, [tier])
                code, lines = self.doctor(FakeFleet(), path, '--host', 'local')
                self.assertEqual(code, 1, lines)
                self.assertTrue(any(line.startswith(f'FAIL  nas_root: {nas}') for line in lines), lines)
                refused = io.StringIO()
                with contextlib.redirect_stderr(refused), contextlib.redirect_stdout(refused):
                    applied = cli.main(['reclaim', '--apply', '--no-gh', '--host', 'local', '--rules', str(path)])
                self.assertEqual(applied, 2)
                self.assertIn(f'nas_root {nas} does not exist', refused.getvalue())
        self.assertFalse(nas.exists())
        nas.mkdir()
        for tier, kind, expected in (('archive', 'ext4', 1), ('worktree', 'ext4', 1), ('clone', 'ext4', 1),
                                     ('rebuild', 'ext4', 0), ('archive', 'nfs4', 0), ('worktree', 'nfs4', 0)):
            with self.subTest(tier=tier, storage=kind), \
                    patch.object(doctor.reclaim, 'filesystem_types', return_value={kind}):
                code, lines = self.doctor(FakeFleet(), self.live_rules(nas, [tier]), '--host', 'local')
                self.assertEqual(code, expected, lines)
                self.assertEqual('not a mounted NAS' in '\n'.join(lines), bool(expected))

    def test_local_archive_drive_fails_for_selected_ssh_hosts_that_would_archive(self):
        nas = self.directory / 'nas'
        nas.mkdir()
        problem = 'local_archive_mount only supports data on the controller; the remote host cannot recheck the drive'
        remote = SimpleNamespace(config=dict(local_archive_mount=str(self.directory)), host=hosts.Host('box', 'posix', 'box.example.invalid'))
        with self.assertRaises(RuntimeError) as refused:
            reclaim.Reclaimer.archive_target(remote, '/data')
        self.assertEqual(str(refused.exception), problem)
        def storage(live, *argv, mount=self.directory, extra=''):
            path = self.live_rules(nas, live, extra)
            path.write_text(path.read_text().replace('local_archive_mount = ""', f'local_archive_mount = "{mount}"'))
            with patch.object(reclaim, 'check_nas') as check:
                _, lines = self.doctor(FakeFleet(), path, *argv)
            return next(line for line in lines if 'nas_root: ' in line), check.call_count
        for tier in ('archive', 'worktree', 'clone'):
            with self.subTest(tier=tier):
                self.assertEqual(storage([tier], '--host', 'box'), (f'FAIL  nas_root: box: {problem}', 0))
                self.assertEqual(storage([tier]), (f'FAIL  nas_root: box, nas-box: {problem}', 0))
                self.assertEqual(storage([tier], '--host', 'local'), (f'PASS  nas_root: {nas}', 1))
        for live, mount, extra, checked in ((['rebuild'], self.directory, '', 0), ([], self.directory, '', 0),
                                            (['archive'], self.directory, 'archive_before_delete = "off"', 0),
                                            (['archive'], '', '', 1)):
            with self.subTest(live=live, mount=mount, extra=extra):
                self.assertEqual(storage(live, '--host', 'box', mount=mount, extra=extra),
                                 (f'PASS  nas_root: {nas}', checked))

    def test_storage_that_no_live_tier_uses_does_not_fail(self):
        nas = self.directory / 'nas'
        for live, extra in (([], ''), (['archive'], 'archive_before_delete = "off"')):
            with self.subTest(live=live):
                code, lines = self.doctor(FakeFleet(), self.live_rules(nas, live, extra), '--host', 'local')
                self.assertEqual(code, 0, lines)
        self.assertFalse(nas.exists())

    def test_windows_controller_needs_a_share_for_every_live_tier(self):
        nas = self.directory / 'nas'
        nas.mkdir()
        problem = 'Windows archives require a mounted SMB share addressed by UNC path'
        windows = SimpleNamespace(**dict(vars(os), name='nt'))
        target = SimpleNamespace(anchor='\\\\nas\\backup\\', is_dir=lambda: True, stat=lambda: SimpleNamespace(st_dev=1))
        share = SimpleNamespace(resolve=lambda strict: target)
        def storage(path):
            _, lines = self.doctor(FakeFleet(), path, '--host', 'box')
            return next(line for line in lines if 'nas_root: ' in line)
        for tier in ('rebuild', 'archive', 'worktree', 'clone'):
            with self.subTest(tier=tier), patch.object(cli, 'os', windows), patch.object(doctor, 'os', windows), \
                    patch.object(reclaim, 'os', windows):
                path = self.live_rules(nas, [tier])
                self.assertEqual(storage(path), f'FAIL  nas_root: {problem}')
                refused = io.StringIO()
                with contextlib.redirect_stdout(refused):
                    applied = cli.main(['reclaim', '--apply', '--no-gh', '--host', 'box', '--rules', str(path)])
                self.assertEqual((applied, refused.getvalue()),
                                 (2, f'coldcleaner: reclaim --apply refused: {problem}\n'))
                with patch.object(reclaim, 'Path', return_value=share):
                    self.assertEqual(storage(path), f'PASS  nas_root: {nas}')
        for name, live, extra in (('nt', [], ''), ('nt', ['rebuild'], 'archive_before_delete = "off"'),
                                  ('posix', ['rebuild'], '')):
            with self.subTest(controller=name, live=live, extra=extra), \
                    patch.object(doctor, 'os', windows if name == 'nt' else os), \
                    patch.object(reclaim, 'os', windows if name == 'nt' else os):
                self.assertEqual(storage(self.live_rules(nas, live, extra)), f'PASS  nas_root: {nas}')

    def test_scheduler_and_open_file_failures_are_reported_per_host(self):
        rules = self.rules(self.directory / 'nas', self.directory / 'reports')
        fleet = FakeFleet(scheduler_errors=['user systemd inventory failed: no bus\nand no runtime directory'],
                          lsof='lsof check incomplete')
        code, lines = self.doctor(fleet, rules, '--host', 'nas-box')
        self.assertEqual(code, 1)
        self.assertIn('FAIL  nas-box scheduler inventory: user systemd inventory failed: no bus and no runtime directory',
                      lines)
        self.assertIn('FAIL  nas-box open files: lsof check incomplete', lines)
        self.assertEqual(lines[-1], 'doctor: 2 check(s) failed')

    def test_windows_hosts_have_no_lsof_check(self):
        host = hosts.Host('pc', 'powershell', 'pc.example.invalid')
        config = dict(report_dir=str(self.directory), live=[], hosts={})
        with patch.object(doctor.hosts, 'run', return_value=subprocess.CompletedProcess([], 0, b'', b'')), \
                patch.object(doctor.reclaim, 'probe', return_value=dict(references=[])), \
                patch.object(doctor.protect, 'collect', return_value=doctor.protect.Protection(host, 'C:\\a', set(), [])):
            names = [name for name, _ in doctor.checks(config, [host])]
        self.assertEqual(names[-3:], ['pc reach', 'pc process inventory', 'pc scheduler inventory'])

    @unittest.skipUnless(sys.platform == 'linux', 'fixture replaces the Linux user service manager')
    def test_real_local_checks_find_a_missing_lsof_and_user_service_manager(self):
        tools = self.directory / 'tools'
        tools.mkdir()
        for name in ('bash', 'cat'):
            (tools / name).symlink_to(shutil.which(name))
        (tools / 'python3').symlink_to(sys.executable)
        def shim(name, body):
            (tools / name).write_text('#!/bin/sh\n' + body)
            (tools / name).chmod(0o755)
        shim('crontab', 'echo "no crontab for user" >&2; exit 1\n')
        shim('systemctl', 'echo "Failed to connect to user scope bus" >&2; exit 1\n')
        root = self.directory / 'root'
        units = root / 'etc/systemd/system'
        units.mkdir(parents=True)
        (units / 'job.service').write_text('[Service]\nExecStart=/srv/job\n')
        schedulers = re.sub(r"'(?=/(?:etc|usr/lib|lib)/)", lambda _: f"'{root}", doctor.protect.SCHEDULERS)
        config = dict(report_dir=str(self.directory), live=[], hosts={})
        def run():
            with patch.dict(os.environ, PATH=str(tools)), \
                    patch.object(doctor.protect, 'SCHEDULERS', schedulers), \
                    patch.object(doctor.reclaim, 'probe', return_value=dict(references=[])):
                return dict(doctor.checks(config, [hosts.LOCAL]))
        found = run()
        self.assertEqual(found['local process inventory'][0], True)
        self.assertEqual(found.get('local open files'), (False, 'lsof unavailable'))
        self.assertEqual(found['local scheduler inventory'][0], False)
        self.assertIn('Failed to connect to user scope bus', found['local scheduler inventory'][1])
        shim('lsof', 'exit 0\n')
        shim('systemctl', 'exit 0\n')
        found = run()
        self.assertEqual((found['local open files'][0], found['local scheduler inventory'][0]), (True, True), found)
        self.assertEqual(found['local scheduler inventory'][1], '1 scheduler path references readable')

    def test_failed_auth_status_never_copies_account_details_into_a_report(self):
        failed = subprocess.CompletedProcess([], 1, b'', b'Failed to authenticate\nprivate-value')
        with patch.object(hosts, 'controller', return_value=failed):
            ok, detail = doctor.gh_auth()
        self.assertFalse(ok)
        self.assertIn('gh auth status', detail)
        self.assertNotIn('private-value', detail)

    def test_broken_fixture_names_every_failure_and_exits_one(self):
        blocker = self.directory / 'blocker'
        blocker.write_text('a file where a directory belongs')
        rules = self.rules(self.directory / 'nas', blocker / 'reports')
        fleet = FakeFleet(down={'box'}, sudo_refused={'nas-box'}, gh_ok=False)
        code, lines = self.doctor(fleet, rules, missing={'zstd'})
        self.assertEqual(code, 1)
        self.assertIn('FAIL  zstd: zstd not found on PATH', lines)
        self.assertIn('FAIL  gh auth: You are not logged into any GitHub hosts. To log in, run: gh auth login', lines)
        self.assertIn(f'FAIL  report_dir: {blocker}/reports: {blocker} is not a directory', lines)
        self.assertIn('FAIL  box reach: ssh: Could not resolve hostname box.example.invalid', lines)
        self.assertIn('FAIL  box process inventory: not checked: host unreachable', lines)
        self.assertIn('FAIL  box scheduler inventory: not checked: host unreachable', lines)
        self.assertIn('FAIL  box open files: not checked: host unreachable', lines)
        self.assertIn('PASS  nas-box reach: ssh nas-box.example.invalid', lines)
        self.assertIn('FAIL  nas-box process inventory: ' + reclaim_probe.NEEDS_SUDO, lines)
        self.assertIn('PASS  git: /usr/bin/git', lines)
        self.assertEqual(lines[-1], 'doctor: 8 check(s) failed')
        self.assertEqual(fleet.operations, [('nas-box', 'activity'), ('nas-box', 'scheduler'), ('nas-box', 'open files')])

    def test_json_reports_checks_and_distinguishes_findings(self):
        rules = self.rules(self.directory / 'nas', self.directory / 'reports')
        for missing, expected in (((), (0, 'ok')), (('git',), (1, 'attention'))):
            with self.subTest(missing=missing):
                code, lines = self.doctor(FakeFleet(), rules, '--host', 'nas-box', '--json', missing=missing)
                payload = json.loads('\n'.join(lines))
                self.assertEqual((code, payload['status']), expected)
                self.assertEqual(payload['schema_version'], 1)
                self.assertEqual([check['name'] for check in payload['checks']], [
                    'python', 'zstd', 'git', 'gh auth', 'nas_root', 'report_dir', 'nas-box reach',
                    'nas-box process inventory', 'nas-box scheduler inventory', 'nas-box open files'])
                self.assertEqual([check for check in payload['checks'] if not check['ok']],
                                 [dict(name='git', ok=False, detail='git not found on PATH')] if missing else [])

    def test_host_option_checks_only_that_host(self):
        rules = self.rules(self.directory / 'nas', self.directory / 'reports')
        fleet = FakeFleet()
        code, lines = self.doctor(fleet, rules, '--host', 'nas-box')
        self.assertEqual(code, 0)
        self.assertFalse(any(line.startswith('PASS  box ') for line in lines))
        self.assertEqual(fleet.operations, [('nas-box', 'activity'), ('nas-box', 'scheduler'), ('nas-box', 'open files')])

    def test_python_floor(self):
        self.assertEqual(doctor.python((3, 14, 0)), (True, 'Python 3.14'))
        self.assertEqual(doctor.python((3, 12, 3)), (False, 'Python 3.12; coldcleaner needs Python 3.14+'))

    def test_unwritable_directory_fails_without_writing(self):
        locked = self.directory / 'locked'
        locked.mkdir()
        with patch.object(doctor.os, 'access', return_value=False):
            self.assertEqual(doctor.writable(locked / 'reports'),
                             (False, f'{locked}/reports: {locked} is not writable'))

    def test_doctor_never_writes_the_filesystem_or_starts_a_process(self):
        global recorded
        rules = self.rules(self.directory / 'nas' / 'cold', self.directory / 'reports')
        before = sorted((str(path), path.stat().st_mtime_ns) for path in self.directory.rglob('*'))
        fleet = FakeFleet(down={'box'}, sudo_refused={'nas-box'}, gh_ok=False)
        recorded = []
        try:
            code, lines = self.doctor(fleet, rules, '--report-dir', str(self.directory / 'reports'), missing={'zstd'})
            code_ok, _ = self.doctor(FakeFleet(), rules)
            events = recorded
        finally:
            recorded = None
        self.assertEqual((code, code_ok), (1, 0))
        self.assertEqual(events, [])
        self.assertEqual(sorted((str(path), path.stat().st_mtime_ns) for path in self.directory.rglob('*')), before)
        self.assertFalse((self.directory / 'nas').exists())
        self.assertFalse((self.directory / 'reports').exists())
        self.assertEqual({script for _, script in fleet.scripts}, {'gh auth status', 'exit 0'})
        self.assertEqual({operation for _, operation in fleet.operations}, {'activity', 'scheduler', 'open files'})


if __name__ == '__main__':
    unittest.main()
