"""Exercise both controllers and the installed-style executable without network access."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from coldcleaner.reclaim_probe import NEEDS_SUDO, allocation, measure, tree
from tests import outside_git

BIN = Path(os.environ.get('COLDCLEANER_RS', ROOT / 'rust/target/release/coldcleaner-rs')).resolve()
PYTHON_CLI = [sys.executable, '-B', '-S', '-m', 'coldcleaner']
OLD = time.time() - 60 * 86400
PROVISIONED = os.environ.get('COLDCLEANER_TEST_PROVISIONED') == '1'


def git(folder, *args):
    return subprocess.run(['git', '-c', 'commit.gpgsign=false', '-c', 'user.name=Fixture',
                           '-c', 'user.email=fixture@localhost', '-C', folder, *args],
                          env=dict(os.environ, GIT_AUTHOR_DATE='2020-01-02T01:02:03Z',
                                   GIT_COMMITTER_DATE='2020-01-02T01:02:03Z', GIT_ALLOW_PROTOCOL='file'),
                          check=True, capture_output=True, timeout=15).stdout.strip()


def old_tree(path):
    for item in [*path.rglob('*'), path]:
        os.utime(item, (OLD, OLD), follow_symlinks=False)


def disk_percent():
    path = '/System/Volumes/Data' if sys.platform == 'darwin' else '/'
    stat = os.statvfs(path)
    used = stat.f_blocks - stat.f_bfree
    return -(-100 * used // (used + stat.f_bavail))


class PreviewCase(unittest.TestCase):
    maxDiff = 6000

    def setUp(self):
        base = outside_git.choose(Path.home(), (pwd.getpwuid(os.getuid()).pw_dir,))
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(dir=base)))
        self.home = self.base / 'home'
        self.home.mkdir()
        self.root = self.base / 'files'
        self.root.mkdir()
        self.rules = self.base / 'preview.toml'
        self.env = dict(os.environ, HOME=str(self.home), COLDCLEANER_RS=str(BIN),
                        GIT_ALLOW_PROTOCOL='file', GIT_CONFIG_NOSYSTEM='1',
                        XDG_CONFIG_HOME=str(self.home / '.config'), XDG_DATA_HOME=str(self.home / '.local/share'))
        self.write_rules()

    def write_rules(self, *, archive=None, extra='', host='', alert=100):
        if archive is None:
            archive = [str(self.root / '*')]
        self.rules.write_text(f'''alert_pct = {alert}
worktree_idle_days = 7
archive_idle_days = 0
nas_root = "{self.base}/nas"
report_dir = "{self.base}/reports"
already_compressed_extensions = []
live = []
{extra}
[hosts."local"]
kind = "posix"
archive = {json.dumps(archive)}
{host}
''')

    def run_cli(self, engine, *args):
        command = [str(BIN)] if engine == 'standalone' else PYTHON_CLI
        start = disk_percent()
        run = subprocess.run([*command, *args, '--json'], cwd=ROOT, capture_output=True, timeout=120,
                             env=dict(self.env, COLDCLEANER_ENGINE=engine))
        end = disk_percent()
        self.assertIn(run.returncode, (0, 1, 2), run.stderr[-1500:])
        self.assertTrue(run.stdout, run.stderr[-1500:])
        data = json.loads(run.stdout)
        self.assertEqual(data['schema_version'], 1)
        if args[0] in ('status', 'reclaim') and data['status'] in ('ok', 'attention'):
            fields = ('disk_percent',) if args[0] == 'status' else ('disk_before_percent', 'disk_after_percent')
            for host in data['hosts']:
                for key in fields:
                    value = host.pop(key)
                    self.assertNotIsInstance(value, bool)
                    self.assertIn(value, range(min(start, end), max(start, end) + 1), (key, start, end))
                if 'at or above alert_pct' in host['attention']:
                    pressure = f'disk {value:.2f}% is at or above alert_pct'
                    self.assertIn(pressure, host['attention'])
                    host['attention'] = host['attention'].replace(pressure, 'disk at or above alert_pct')
        return run.returncode, data

    def observe(self, engine, args):
        code, data = self.run_cli(engine, *args)
        if not data.get('report'):
            return code, data, None, None
        report = Path(data.pop('report')).read_text()
        plan = json.loads(Path(data.pop('plan')).read_bytes())
        self.assertEqual(data['mode'], 'dry-run')
        self.assertFalse(any(host['acted_bytes'] for host in data['hosts']))
        if engine == 'standalone':
            self.assertNotIn('\nReclaim dry run complete for:', report)
        holds = report.partition('Largest 20 skipped:')[2].split('\n##')[0].strip().splitlines()[2:]
        self.assertEqual(len(holds), min(data['hosts'][0]['skipped'], 20))
        return code, data, plan, sorted(holds)

    def compare(self, *args):
        expected = self.observe('python', args)
        for engine in ('rust', 'standalone'):
            with self.subTest(engine=engine):
                actual = self.observe(engine, args)
                self.assertEqual(actual[0], expected[0])
                self.assertEqual(actual[3], expected[3])
                self.assertEqual(actual[2], expected[2])
                self.assertEqual(actual[1], expected[1])
        return expected

    def reclaim(self):
        return self.compare('reclaim', '--host', 'local', '--no-gh', '--no-cache', '--rules', self.rules)


class CommandParity(PreviewCase):
    def test_byte_names_and_replacement_characters_have_distinct_matches_and_holds(self):
        active = [self.root / os.fsdecode(name) for name in (b'job-\xff data', b'env-\xfe data')]
        eligible = [self.root / name for name in ('job-\ufffd data', 'env-\ufffd data',
                                                  'idle-\ufffd', os.fsdecode(b'idle-\xff'))]
        for path in [*active, *eligible, self.root / os.fsdecode(b'idle-\xf0\x90')]:
            path.mkdir()
            (path / 'payload').write_bytes(b'original')
        owner = self.base / 'owner'
        waves = ['wave-\ufffd', os.fsdecode(b'wave-\xfe'), 'literal-\ufffd']
        for name in [*waves, os.fsdecode(b'literal-\xff')]:
            (owner / name).mkdir(parents=True)
        patterns = [str(owner / 'wave-*'), str(owner / 'literal-\ufffd*')]
        self.write_rules(archive=[str(self.root / name) for name in ('job-*', 'env-*', 'idle-?')],
                         extra=f'[report_only]\nlocal = {json.dumps(patterns)}')
        args = [sys.executable, '-B', '-c', 'import sys;print(1,flush=True);sys.stdin.read()',
                '--data=' + str(active[0] / 'payload')]
        with subprocess.Popen(args, env={'CACHE': str(active[1] / 'payload')},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                self.assertEqual(proc.stdout.readline(), b'1\n')
                code, data, plan, holds = self.reclaim()
                self.assertIsNone(proc.poll())
            finally:
                proc.communicate(timeout=10)
        self.assertEqual(code, 0, data)
        rows = data['hosts'][0]['actions']
        self.assertEqual([r['path'] for r in rows if r['action'] == 'report only'],
                         sorted(str(owner / name) for name in waves))
        if PROVISIONED:
            self.assertEqual([r['path'] for r in plan['items']], sorted(map(str, eligible)))
            self.assertEqual(len(holds), 2)
            self.assertTrue(all('running process uses ' in row for row in holds))

    def test_default_preview_handles_odd_names_without_cache_activity(self):
        eligible = ['résumé | 📚', os.fsdecode(b'raw-\xff')]
        held = [r'literal\u0000ff', "owner's\nnotes", 'x-\t\x01']
        names = eligible + held
        for name in names:
            path = self.root / name
            path.mkdir()
            (path / 'data').write_bytes(b'original')
        code, data, plan, skips = self.compare('reclaim', '--host', 'local', '--rules', self.rules)
        self.assertEqual(code, 0, data)
        self.assertNotIn('scan_cache', data)
        if PROVISIONED:
            self.assertEqual({Path(row['path']).name for row in plan['items']}, set(eligible))
            self.assertEqual(len(skips), len(held))
            for name in held:
                self.assertTrue(any('unsupported archive member name: ' + repr(name) in row for row in skips))
        self.assertTrue(all((self.root / name / 'data').read_bytes() == b'original' for name in names))

    def test_disk_pressure_sets_attention_json_and_text_exits(self):
        self.write_rules(archive=[], alert=1)
        code, data, _, _ = self.reclaim()
        self.assertEqual((code, data['status']), (1, 'attention'))
        self.assertIn('at or above alert_pct', data['hosts'][0]['attention'])
        for cmd in (PYTHON_CLI, [str(BIN)]):
            proc = subprocess.run([*cmd, 'reclaim', '--host', 'local', '--rules', self.rules, '--no-gh'],
                                  cwd=ROOT, capture_output=True, timeout=120,
                                  env=dict(self.env, COLDCLEANER_ENGINE='python'))
            self.assertEqual(proc.returncode, 3, proc.stderr[-1500:])

    def test_valid_and_invalid_rules_and_real_exit_codes(self):
        code, data, _, _ = self.compare('check-rules', '--rules', self.rules)
        self.assertEqual((code, data['live']), (0, []))
        linked = self.base / 'linked.toml'
        linked.symlink_to(self.rules.name)
        self.assertEqual(self.compare('check-rules', '--rules', linked)[0], 0)
        fifo = self.base / 'nonregular'
        os.mkfifo(fifo)
        self.assertEqual(self.compare('check-rules', '--rules', fifo)[0], 2)
        self.rules.write_text(self.rules.read_text().replace('alert_pct = 100', 'alert_pct = 0'))
        code, data, _, _ = self.compare('check-rules', '--rules', self.rules)
        self.assertEqual((code, data['status']), (1, 'refused'))
        self.assertEqual(self.compare('check-rules', '--rules', self.base / 'missing')[0], 2)

    def test_normalized_roots_and_home_are_refused(self):
        for path in ('/.', '/./.', '~/.', '%userprofile%/.', r'Z:\.\.', str(self.home) + '/./'):
            with self.subTest(path=path):
                self.write_rules(archive=[path])
                self.assertEqual(self.compare('check-rules', '--rules', self.rules)[0], 1)
        for output in ('/.', '~//.', str(self.home) + '/.'):
            with self.subTest(output=output):
                self.write_rules()
                self.rules.write_text(self.rules.read_text().replace(f'{self.base}/reports', output))
                self.assertEqual(self.compare('check-rules', '--rules', self.rules)[0], 1)
        self.write_rules(archive=['~/./work'])
        self.assertEqual(self.compare('check-rules', '--rules', self.rules)[0], 0)

    def test_artifact_provenance_expiry_and_running_owner(self):
        for name, owner, expiry in [('kept', 'fixture-builder', None),
                                    ('busy', 'python3', '2022-01-01T00:00:00Z'),
                                    ('active', 'fixture-builder', '2999-01-01T00:00:00Z'),
                                    ('expired', 'fixture-builder', '2022-01-01T00:00:00Z'),
                                    ('invalid', 'fixture-builder', '1999-01-01T00:00:00Z')]:
            folder = self.root / name
            folder.mkdir()
            retention = dict(owner=owner, policy='keep')
            if expiry:
                retention.update(policy='temporary', expires=expiry)
            metadata = dict(schema_version=1, retention=retention, provenance=dict(
                producer='test', run_id='1234', created_at='2021-01-01T00:00:00Z',
                repo=dict(name='org/builds', commit='b' * 40, snapshot_tree='c' * 64)))
            (folder / '.cold-artifact.json').write_text(json.dumps(metadata))
        code, data, plan, rows = self.reclaim()
        self.assertEqual(code, 0, data)
        if PROVISIONED:
            self.assertEqual([Path(row['path']).name for row in plan['items']], ['expired'])
            self.assertEqual(len(rows), 4)
            self.assertIn('owner python3 is running', str(rows))

    def test_owner_managed_waves_are_inventory_only(self):
        fleet = ROOT / 'fleet/rules.toml'
        patterns = ['~/.local/state/fixture-wave-*', '~/.local/state/fixture-job-*']
        if fleet.is_file():
            staged = tomllib.loads(fleet.read_text())
            self.assertEqual(staged['live'], [])
            self.assertEqual(self.compare('check-rules', '--rules', fleet)[0], 0)
            patterns = [p for group in staged['report_only'].values() for p in group]
        self.assertTrue(patterns)
        self.write_rules(archive=[], extra=f'[report_only]\nlocal = {json.dumps(patterns)}')
        expected = set()
        for pattern in patterns:
            self.assertTrue(pattern.startswith('~/') and pattern.endswith('*'))
            folder = self.home / (pattern[2:-1] + 'current')
            folder.mkdir(parents=True)
            (folder / 'in-progress').write_bytes(b'owner data')
            (folder / 'alias').hardlink_to(folder / 'in-progress')
            expected.add(str(folder))
        code, data, plan, _ = self.reclaim()
        self.assertEqual((code, plan['items']), (0, []), data)
        rows = data['hosts'][0]['actions']
        self.assertEqual({r['path'] for r in rows}, expected)
        self.assertTrue(all(r['action'] == 'report only' and 'id' not in r for r in rows))
        self.assertEqual(data['hosts'][0]['would_free_bytes'], 0)

    def test_expansion_respects_protected_paths_and_leaves_unknown_variables_literal(self):
        self.env.update(CC_TREE=self.root.name, CC_HOLD='hold-$CC_TREE')
        self.env.pop('CC_UNKNOWN', None)
        names = ('hold-$CC_TREE', '$CC_UNKNOWN', 'ordinary')
        for name in names:
            (self.root / name).mkdir()
            (self.root / name / 'payload').write_bytes(b'keep')
        self.write_rules(archive=[str(self.base / '${CC_TREE}/*')],
                         host=f'protected = ["{self.root}/$CC_HOLD", "{self.root}/$CC_UNKNOWN"]')
        code, data, plan, rows = self.reclaim()
        self.assertEqual(code, 0, data)
        if not PROVISIONED and any(NEEDS_SUDO in row for row in rows):
            self.assertEqual(plan['items'], [])
            self.assertEqual(len(rows), len(names))
            for name in names:
                self.assertTrue(any(f'| {self.root / name} |' in row and row.endswith(f'| {NEEDS_SUDO} |')
                                    for row in rows), rows)
        else:
            self.assertEqual(sum('protected location:' in row for row in rows), 2)
            for name in names[:2]:
                self.assertTrue(any(row.endswith(f'| protected location: {self.root / name} |') for row in rows), rows)
        if PROVISIONED:
            self.assertEqual([row['path'] for row in plan['items']], [str(self.root / 'ordinary')])

    def test_local_approval_lease_and_exclusion_rules(self):
        for folder in ['valid', 'hold', 'excluded']:
            (self.root / folder).mkdir()
            (self.root / folder / 'data').write_bytes(b'test')
        (self.root / 'hold/.keep-local').touch()
        self.write_rules(archive=[], host=f'exclude = ["{self.root}/excluded/data"]')
        self.rules.write_text(self.rules.read_text().replace('archive = []',
            f'archive = [{{path = "{self.root}", children = true, days = 0, category = "test-output", approval = true}}]'))
        code, data, plan, holds = self.reclaim()
        self.assertEqual(code, 0, data)
        self.assertNotIn('excluded', str(holds))
        if PROVISIONED:
            self.assertEqual([row['path'] for row in plan['items']], [str(self.root / 'valid')])
            self.assertTrue(plan['items'][0]['approval'])
            self.assertEqual(data['categories']['test-output']['items'], 1)

    def test_installed_binary_matches_package_version_without_a_checkout(self):
        package = tomllib.loads((ROOT / 'pyproject.toml').read_text())['project']
        version = package['version']
        site = self.base / 'site-packages'
        shutil.copytree(ROOT / 'coldcleaner', site / 'coldcleaner', ignore=shutil.ignore_patterns('__pycache__'))
        metadata = site / f'coldcleaner-{version}.dist-info'
        metadata.mkdir()
        (metadata / 'METADATA').write_text(f'Metadata-Version: 2.1\nName: coldcleaner\nVersion: {version}\n')
        installed = self.base / 'coldcleaner-rs'
        shutil.copy2(BIN, installed)
        results = []
        for command in (PYTHON_CLI, [installed]):
            run = subprocess.run([*command, 'status', '--json', '--host', 'local', '--rules', self.rules],
                                 cwd=site, capture_output=True, timeout=30, env=self.env)
            self.assertEqual(run.returncode, 0, run.stderr)
            data = json.loads(run.stdout)
            self.assertEqual(data['code'], f'installed coldcleaner {version} (not a Git checkout; revision unknown)')
            self.assertGreater(data['hosts'][0].pop('disk_used_bytes'), 0)
            results.append(data)
        self.assertEqual(results[0], results[1])

    def test_reports_are_readable_by_both_controllers(self):
        (self.root / 'data').mkdir()
        (self.root / 'data/payload').write_bytes(b'one')
        for producer in ('python', 'standalone'):
            code, preview = self.run_cli(producer, 'reclaim', '--rules', self.rules, '--no-gh', '--no-cache')
            self.assertEqual(code, 0, preview)
            summaries = []
            for engine in ('python', 'rust', 'standalone'):
                code, data = self.run_cli(engine, 'status', '--rules', self.rules, '--host', 'local')
                self.assertEqual(code, 0, data)
                self.assertEqual(data['last_report']['path'], preview['report'])
                self.assertTrue(data['last_report']['readable'])
                self.assertGreater(data['hosts'][0].pop('disk_used_bytes'), 0)
                summaries.append(data)
            self.assertEqual(summaries[0], summaries[1])
            self.assertEqual(summaries[0], summaries[2])

    def test_doctor_reports_runtime_and_equivalent_local_checks(self):
        tools = self.base / 'tools'
        tools.mkdir()
        for name, code in (('gh', 1), ('lsof', 0)):
            (tools / name).write_text(f'#!/bin/sh\nexit {code}\n')
            (tools / name).chmod(0o755)
        self.env['PATH'] = str(tools) + os.pathsep + self.env['PATH']
        storage = self.base / 'nas'
        cases = [([], False, True), (['archive'], False, False), (['rebuild'], False, False),
                 (['archive'], True, False), (['worktree'], True, False), (['clone'], True, False), (['rebuild'], True, True)]
        for live, exists, expected in cases:
            with self.subTest(live=live, exists=exists):
                self.write_rules()
                self.rules.write_text(self.rules.read_text().replace('live = []', f'live = {json.dumps(live)}'))
                if exists:
                    storage.mkdir(exist_ok=True)
                results = []
                for engine in ('python', 'rust', 'standalone'):
                    code, data = self.run_cli(engine, 'doctor', '--rules', self.rules, '--host', 'local')
                    self.assertEqual((code, data['status']), (1, 'attention'))
                    checks = data['checks']
                    self.assertEqual(checks[0]['name'], 'rust' if engine == 'standalone' else 'python')
                    self.assertTrue(checks[0]['ok'])
                    for row in checks:
                        self.assertEqual(set(row), {'name', 'ok', 'detail'})
                        self.assertIsInstance(row['detail'], str)
                        if engine == 'standalone' and sys.platform == 'linux':
                            self.assertNotIn('README#sudo', row['detail'])
                    results.append([(r['name'], r['ok']) for r in checks[1:]])
                self.assertEqual(results[0], results[1])
                native = dict(results[2])
                self.assertEqual([(name, native['local process inventory'] if name == 'local open files' else ok)
                                  for name, ok in results[0]], results[2])
                self.assertEqual(dict(results[0])['nas_root'], expected)
                self.assertIn('local scheduler inventory', dict(results[0]))
                self.assertIn('local open files', dict(results[0]))

    def test_inventory_and_held_candidates_do_not_leak_into_the_plan(self):
        wave = self.base / 'owner/wave-running'
        wave.mkdir(parents=True)
        (wave / 'owner.db').write_bytes(b'keep')
        self.write_rules(extra=f'[report_only]\nlocal = ["{wave.parent}/wave-*"]')
        for d in ('data', 'hold', 'leased', 'linked', 'registered', 'locked', 'expired', 'process'):
            (self.root / d).mkdir()
        (self.root / 'data/asset | 😀').write_bytes(b'one')
        (self.root / 'data/alias').hardlink_to(self.root / 'data/asset | 😀')
        (self.root / 'data' / os.fsdecode(b'sample-\xff')).touch()
        (self.root / 'hold/.keep-local').touch()
        (self.root / 'leased/.coldcleaner-lease').write_text('2099-01-01T00:00:00Z')
        (self.root / 'expired/.coldcleaner-lease').write_text('2001-01-01T00:00:00Z')
        (self.root / 'linked/out').symlink_to(wave)
        (self.root / 'locked/.cursor').mkdir()
        (self.root / 'locked/.cursor/agent.lock').touch()
        registry = self.home / '.local/state/coldcleaner/leases.json'
        registry.parent.mkdir(parents=True)
        path = str(self.root / 'registered')
        registry.write_text(json.dumps(dict(schema_version=1, leases={
            path: dict(path=path, reason='ongoing work', expires_at='2099-03-01T00:00:00Z')})))
        with (self.root / 'process/open-file').open('wb') as stream:
            stream.write(b'held')
            stream.flush()
            code, data, plan, rows = self.reclaim()
        self.assertEqual(code, 0, data)
        self.assertEqual(data['hosts'][0]['actions'][0]['action'], 'report only')
        self.assertFalse(any(str(wave) in row['path'] for row in plan['items']))
        if PROVISIONED:
            self.assertEqual({Path(row['path']).name for row in plan['items']}, {'data', 'expired'})
            self.assertEqual(len(rows), 6)
            self.assertIn('running process uses', str(rows))
        self.assertEqual((wave / 'owner.db').read_bytes(), b'keep')

    def test_totals_count_only_blocks_that_removing_each_proposal_releases(self):
        store = self.base / 'package-store'
        store.write_bytes(b's' * 200_000)
        for name in ('build', 'install'):
            (self.root / name / 'deps').mkdir(parents=True)
        (self.root / 'build/deps/app-1').write_bytes(b'a' * 100_000)
        (self.root / 'build/app').hardlink_to(self.root / 'build/deps/app-1')
        (self.root / 'install/deps/package.js').hardlink_to(store)
        code, data, plan, _ = self.reclaim()
        self.assertEqual(code, 0, data)
        if PROVISIONED:
            once = {name: measure(str(self.root / name), time.monotonic() + 30)['bytes'] for name in ('build', 'install')}
            expected = dict(build=once['build'], install=once['install'] - allocation(store.lstat()))
            self.assertEqual({Path(row['path']).name: row['bytes'] for row in plan['items']}, expected)
            self.assertEqual(data['hosts'][0]['would_free_bytes'], sum(expected.values()))
            self.assertEqual(data['categories']['scratch']['reclaimable_bytes'], sum(expected.values()))
            held = {name: tree(self.root / name)['bytes'] for name in expected}
            self.assertGreater(sum(held.values()), sum(expected.values()))
            self.assertEqual({Path(row['path']).name: row['allocated_bytes'] for row in data['hosts'][0]['actions']}, held)
            self.assertEqual(data['hosts'][0]['managed_artifacts'], dict(bytes=sum(held.values()), coverage='complete'))
        self.assertEqual(store.stat().st_nlink, 2)

    def test_every_engine_reports_the_same_linked_files_that_keep_space(self):
        for name, size in (('small', 50_000), ('large', 200_000)):
            store = self.base / f'store-{name}'
            store.write_bytes(b's' * size)
            (self.root / name).mkdir()
            (self.root / name / 'package.js').hardlink_to(store)
        self.reclaim()
        sections, sizes = [], []
        for engine in ('python', 'rust', 'standalone'):
            _, data = self.run_cli(engine, 'reclaim', '--host', 'local', '--no-gh', '--no-cache', '--rules', self.rules)
            text = Path(data['report']).read_text()
            sections.append(text.partition('### Space kept by links outside a proposal\n')[2].partition('\n###')[0])
            sizes.append([line for line in text.partition('\n## ')[0].splitlines() if line.startswith('Sizes: ')])
        self.assertEqual(sections, sections[:1] * 3)
        self.assertEqual(len(sizes[0]), 1)
        self.assertEqual(sizes, sizes[:1] * 3)
        if PROVISIONED:
            size = {name: allocation((self.base / f'store-{name}').lstat()) for name in ('large', 'small')}
            self.assertEqual([line for line in sections[0].splitlines() if line.startswith('| /')], [
                f'| {self.root / name} | {size[name]} | 1 | {name}/package.js: {size[name]} bytes, 1 other name |'
                for name in ('large', 'small')])

    def test_artifact_without_a_receipt_shows_its_allocated_bytes(self):
        store = self.base / 'package-store'
        store.write_bytes(b's' * 200_000)
        artifact = self.root / 'transcripts'
        artifact.mkdir()
        (artifact / 'one').hardlink_to(store)
        (artifact / 'two').hardlink_to(store)
        self.write_rules(archive=[])
        entry = f'archive = [{{path = "{self.root}/*", category = "artifact"}}]'
        self.rules.write_text(self.rules.read_text().replace('\narchive = []', '\n' + entry))
        code, data, plan, holds = self.reclaim()
        self.assertEqual((code, plan['items']), (0, []), data)
        if PROVISIONED:
            size = tree(artifact)['bytes']
            self.assertGreater(size, measure(str(artifact), time.monotonic() + 30)['bytes'])
            row, = holds
            self.assertIn(f'| {size} | no preservation receipt', row)
            self.assertEqual(data['hosts'][0]['managed_artifacts']['bytes'], size)
            self.assertEqual(data['hosts'][0]['would_free_bytes'], 0)

    def test_registered_sessions_and_live_wal_are_read_only(self):
        for name in ['active', 'inactive', 't3']:
            (self.root / name).mkdir()
        codex = self.home / '.codex/state_8.sqlite'
        codex.parent.mkdir()
        conn = sqlite3.connect(codex)
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute('PRAGMA journal_mode=WAL').fetchone()[0], 'wal')
        conn.execute('CREATE TABLE threads (cwd TEXT, updated_at INTEGER, archived INTEGER)')
        conn.executemany('INSERT INTO threads VALUES (?,?,?)', [
            (str(self.root / 'active'), int(time.time()) + 3600, 0),
            (str(self.root / 'inactive'), int(time.time()) + 3600, 1)])
        conn.commit()
        t3 = self.home / '.t3/userdata/statev2.sqlite'
        t3.parent.mkdir(parents=True)
        db = sqlite3.connect(t3)
        db.execute('CREATE TABLE orchestration_v2_projection_threads(thread_id, payload_json, archived_at, deleted_at)')
        db.execute('CREATE TABLE orchestration_v2_projection_runs(thread_id, status)')
        db.execute('INSERT INTO orchestration_v2_projection_threads VALUES(1,?,1,NULL)',
                   (json.dumps(dict(worktreePath=str(self.root / 't3'), settledOverride='settled')),))
        db.execute("INSERT INTO orchestration_v2_projection_runs VALUES(1,'running')")
        db.commit()
        db.close()
        files = [codex, Path(str(codex) + '-wal'), t3]
        before = [hashlib.sha256(p.read_bytes()).digest() for p in files]
        code, data, plan, rows = self.reclaim()
        self.assertEqual(code, 0, data)
        self.assertEqual(before, [hashlib.sha256(p.read_bytes()).digest() for p in files])
        if PROVISIONED:
            self.assertEqual([Path(r['path']).name for r in plan['items']], ['inactive'])
            self.assertEqual(len(rows), 2)
            self.assertIn('Codex thread uses', str(rows))
            self.assertIn('T3 thread uses', str(rows))

    def test_ide_and_sandbox_holds_exclude_exactly_the_active_directories(self):
        names = ['opened', 'locked', 'recent', 'sandbox', 'unknown', 'idle']
        for name in names:
            (self.root / name).mkdir()
            (self.root / name / 'data').write_bytes(b'keep')
        old_tree(self.root)
        self.rules.write_text(self.rules.read_text().replace('archive_idle_days = 0', 'archive_idle_days = 7'))
        cursor = self.home / '.config/Cursor/User'
        state = cursor / 'globalStorage/storage.json'
        state.parent.mkdir(parents=True)
        project = self.home / 'active.code-workspace'
        project.write_text('{"folders":[{"path":"../files/opened"}]}')
        state.write_text(json.dumps({'windowsState': {'openedWindows': [
            {'workspace': {'configPath': str(project)}}]}}))
        for name in ('idle', 'locked', 'recent'):
            entry = self.home / '.config/Windsurf/User/workspaceStorage' / name
            entry.mkdir(parents=True)
            (entry / 'workspace.json').write_text(json.dumps({'folder': (self.root / name).as_uri()}))
            old_tree(entry)
            if name == 'locked':
                (entry / 'state.vscdb.lock').touch()
            elif name == 'recent':
                (entry / 'state.vscdb-wal').touch()
        for folder, filename, schema, row in [
                ('.opencode', 'opencode.db', 'project(sandboxes, time_updated)',
                 (json.dumps([str(self.root / 'sandbox')]), time.time())),
                ('.antigravity', 'conversation_summaries.db',
                 'conversation_summaries(workspace_uris, last_modified_time, status, not_fully_idle, killed)',
                 (json.dumps([(self.root / 'unknown').as_uri(), (self.root / 'opened').as_uri()]),
                  OLD, 'new-state', 0, 0))]:
            path = self.home / folder / filename
            path.parent.mkdir()
            db = sqlite3.connect(path)
            try:
                db.execute('CREATE TABLE ' + schema)
                db.execute('INSERT INTO ' + schema + ' VALUES (' + ','.join('?' for _ in row) + ')', row)
                db.commit()
            finally:
                db.close()
        code, data, plan, rows = self.reclaim()
        self.assertEqual(code, 0, data)
        if PROVISIONED:
            self.assertEqual([Path(item['path']).name for item in plan['items']], ['idle'])
            self.assertEqual(len(rows), 5)
            for agent in ('Cursor', 'Windsurf', 'OpenCode', 'Antigravity'):
                self.assertIn(agent + ' thread uses', str(rows))
        for name in names:
            self.assertEqual((self.root / name / 'data').read_bytes(), b'keep')


if __name__ == '__main__':
    unittest.main()
