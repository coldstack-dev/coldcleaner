import json
import os
from pathlib import Path
from unittest.mock import patch
import zipfile

from coldcleaner import fleet, protect, reclaim, reclaim_probe as probe, report, store, triage
from tests import test_local_proof_rebuild as fixtures


class DehydrateTests(fixtures.Fixture):
    cache = fixtures.RebuildTests.cache
    idle = fixtures.RebuildTests.idle

    def setUp(self):
        super().setUp()
        self.config.update(live=['dehydrate'], agent_worktree_hosts=['test'], worktree_idle_days=7)
        self.checkout, _ = self.repo()
        self.config['hosts']['test']['roots'] = [str(self.checkout)]
        with (self.checkout / '.gitignore').open('a') as stream:
            stream.write('dist/\n.next/\n__pycache__/\n.ruff_cache/\n')

    def scan(self, apply=False):
        self.entry.actions.clear()
        self.engine.apply = apply
        self.engine.activity = None
        with patch.object(protect, 'collect', return_value=self.protection):
            self.engine.dehydrate()
        return list(self.entry.actions)

    def approve_items(self):
        rows = self.scan()
        self.assertTrue(any(row.get('approval') for row in rows), (rows, self.entry.notes))
        plan = self.root / 'plan.json'
        reclaim.write_plan(plan, [self.entry], self.config['rules_sha256'])
        reclaim.approve(self.config['report_dir'], plan, ['all'])
        return rows

    def test_dirty_unpushed_worktree_preserves_git_and_source_and_can_restore_even_ignored_nested_bytes(self):
        repo = self.checkout
        self.checkout = self.root / 'work'
        self.git(repo, 'worktree', 'add', '-b', 'unpublished', str(self.checkout))
        self.config['hosts']['test']['roots'] = [str(self.checkout)]
        tracked = self.checkout / 'tracked'
        tracked.write_text('new local commit')
        self.git(self.checkout, 'commit', '-am', 'local')
        tracked.write_text('staged')
        self.git(self.checkout, 'add', 'tracked')
        tracked.write_text('dirty')
        (self.checkout / 'important.py').write_text('unfinished')
        artifact = self.cache()
        (artifact / 'pkg/local-patch.js').write_bytes(b'local patch')
        (artifact / 'pkg/shortcut').symlink_to('index.js')
        self.idle()
        index = Path(self.git(self.checkout, 'rev-parse', '--absolute-git-dir')) / 'index'
        before = index.read_bytes()
        head = self.git(self.checkout, 'rev-parse', 'HEAD')
        plan, = self.approve_items()
        self.assertEqual((plan['path'], plan['tier'], plan['approval']), (str(artifact), 'dehydrate', True))
        self.assertTrue(artifact.is_dir())
        self.assertFalse((self.root / 'nas').exists())
        done, = self.scan(True)
        self.assertFalse(artifact.exists(), done)
        self.assertEqual((tracked.read_text(), (self.checkout / 'important.py').read_text()), ('dirty', 'unfinished'))
        self.assertEqual(self.git(self.checkout, 'rev-parse', 'HEAD'), head)
        self.assertEqual(self.git(self.checkout, 'show', ':tracked'), 'staged')
        self.assertEqual(index.read_bytes(), before)
        self.assertIn(str(self.checkout), self.git(repo, 'worktree', 'list', '--porcelain'))
        store.restore(done['restore_id'], self.root / 'nas')
        self.assertEqual((artifact / 'pkg/local-patch.js').read_bytes(), b'local patch')
        self.assertEqual(os.readlink(artifact / 'pkg/shortcut'), 'index.js')

    def test_recognizes_tool_layouts_and_processes_multiple_outputs_in_one_checkout(self):
        self.cache()
        self.cache('target', ('Cargo.toml',))
        self.cache('.venv', ('pyproject.toml',))
        self.cache('.pytest_cache', ('pyproject.toml',))
        (self.checkout / 'package.json').write_text('{"dependencies":{"next":"15"}}')
        for name in ('.next/BUILD_ID', '.next/build-manifest.json', '.next/server/bundle.js',
                     'pkg/source.py', '.ruff_cache/CACHEDIR.TAG', '.ruff_cache/0.11.0/1234'):
            dest = self.checkout / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text('{}')
        cache = self.checkout / 'pkg/__pycache__'
        cache.mkdir()
        (cache / 'source.cpython-314.pyc').write_bytes(b'AB\r\n' + bytes(30))
        dist = self.checkout / 'dist'
        dist.mkdir()
        with zipfile.ZipFile(dist / 'sample-1.0-py3-none-any.whl', 'w') as wheel:
            wheel.writestr('sample-1.0.dist-info/WHEEL', 'Wheel-Version: 1.0')
            wheel.writestr('sample-1.0.dist-info/RECORD', '')
        self.idle()
        rows = self.approve_items()
        self.assertEqual({Path(row['path']).name for row in rows if row.get('approval')},
                         {'node_modules', '.venv', 'target', '.next', 'dist', '__pycache__', '.ruff_cache', '.pytest_cache'})
        done = self.scan(True)
        self.assertEqual(len([row for row in done if row.get('restore_id')]), 8, done)
        self.assertTrue((self.checkout / 'pkg/source.py').is_file())

    def test_holds_ambiguous_dist_pycache_and_nested_repository(self):
        self.cache('target', ('Cargo.toml',))
        (self.checkout / 'target/debug/.git').mkdir()
        (self.checkout / 'pyproject.toml').touch()
        for name in ('dist/local.py', '__pycache__/unrelated.cpython-314.pyc', '.next/index.js'):
            target = self.checkout / name
            target.parent.mkdir()
            target.touch()
        self.idle()
        self.assertFalse(any(row.get('approval') for row in self.scan()))
        self.assertTrue((self.checkout / 'dist/local.py').exists())

    def test_tracked_or_staged_deleted_ignored_paths_are_never_candidates(self):
        folder = self.cache()
        self.git(self.checkout, 'add', '-f', 'node_modules/pkg/index.js')
        self.git(self.checkout, 'commit', '-m', 'vendored')
        self.idle()
        self.assertFalse(any(row.get('approval') for row in self.scan()))
        self.git(self.checkout, 'rm', '--cached', 'node_modules/pkg/index.js')
        self.idle()
        self.assertFalse(any(row.get('approval') for row in self.scan()))
        self.assertTrue((folder / 'pkg/index.js').is_file())

    def test_missing_approval_recent_sibling_open_file_lock_lease_agent_and_broken_keep_guard(self):
        cache = self.cache()
        self.idle()
        self.scan(True)
        self.assertTrue(cache.exists())
        self.approve_items()
        source = self.checkout / 'tracked'
        for attr, value in (('references', [str(source)]), ('threads', [str(source)])):
            with patch.object(probe, attr, return_value=value):
                self.scan(True)
                self.assertTrue(cache.exists(), attr)
        for marker in (self.checkout / '.git/index.lock', self.checkout / '.coldcleaner-lease', cache / '.keep-local'):
            marker.symlink_to('missing')
            self.scan(True)
            self.assertTrue(cache.exists(), marker)
            marker.unlink()
        source.write_text('active')
        self.assertFalse(any(row.get('approval') for row in self.scan()))
        self.assertTrue(cache.exists())

    def test_rechecks_index_and_live_policy_after_approval(self):
        cache = self.cache()
        self.idle()
        self.approve_items()
        self.config.update(live=[], approval=['dehydrate'])
        self.scan(True)
        self.assertTrue(cache.exists())
        self.config['live'] = ['dehydrate']
        self.git(self.checkout, 'add', 'package.json')
        self.idle()
        rows = self.scan(True)
        self.assertTrue(cache.exists(), rows)
        self.assertFalse((self.root / 'nas').exists())
        self.assertTrue(json.loads((self.root / 'reports/approvals.json').read_text()))

    def test_same_size_archive_corruption_after_copy_holds_original(self):
        cache = self.cache()
        self.idle()
        self.approve_items()
        original = self.engine.archive_present

        def corrupt(path, drive, record):
            original(path, drive, record)
            with Path(record.archive_path).open('r+b') as stream:
                stream.write(b'oops')

        with patch.object(self.engine, 'archive_present', side_effect=corrupt):
            rows = self.scan(True)
        self.assertTrue(cache.exists(), rows)
        self.assertEqual((cache / 'pkg/index.js').read_bytes(), fixtures.BIG)
        self.assertFalse(any(row.get('restore_id') for row in rows))

    def test_excluded_content_holds_output_even_after_approval(self):
        cache = self.cache()
        self.idle()
        self.approve_items()
        self.config['hosts']['test']['exclude'] = [str(cache / 'pkg/*.js')]
        row, = self.scan(True)
        self.assertEqual(row['action'], 'skip')
        self.assertIn('excluded by rules', row['reason'])
        self.assertTrue((cache / 'pkg/index.js').exists())
        self.assertFalse((self.root / 'nas').exists())

    def test_nested_actions_remain_visible_but_savings_are_counted_once(self):
        self.cache()
        self.idle()
        row, = self.scan()
        size = row['bytes'] + 5000
        self.entry.actions.append(dict(row, path=str(self.checkout), tier='cold-archive', bytes=size,
                                       action='would archive abandoned worktree'))
        self.assertEqual(self.entry.would_free, size)
        self.assertEqual(sum(group['reclaimable_bytes'] for group in report.categories([self.entry]).values()), size)
        self.assertEqual(len(self.entry.actions), 2)

    def test_preview_reports_storage_requirement_without_approval_command(self):
        self.cache()
        self.idle()
        self.config.update(live=[], approval=['dehydrate'])
        row, = self.scan()
        item = dict(row, host='test')
        with patch.object(triage, 'plan_items', return_value=[item]):
            lines = triage.rebuildable(self.config, {'test'})
        lines += fleet.waiting(self.config['report_dir'], self.config, [item], {}, {})
        text = '\n'.join(lines)
        self.assertEqual(text.count('Preview only'), 2)
        self.assertIn('verified archive', text)
        self.assertNotIn('coldcleaner approve', text)
        self.assertNotIn('without a NAS copy', text)

    def test_invalid_next_package_only_holds_the_next_output(self):
        valid = self.cache('target', ('Cargo.toml',))
        (self.checkout / 'package-lock.json').touch()
        next_build = self.checkout / '.next'
        next_build.mkdir()
        for name in ('BUILD_ID', 'build-manifest.json'):
            (next_build / name).touch()
        for invalid in (b'{"dependencies":', b'\xff'):
            with self.subTest(manifest=invalid):
                (self.checkout / 'package.json').write_bytes(invalid)
                self.idle()
                self.assertEqual([row['path'] for row in self.scan() if row.get('approval')], [str(valid)])
                self.assertTrue(next_build.is_dir())

    def test_external_interpreter_holds_only_its_venv_but_open_files_protect_the_checkout(self):
        valid = self.cache('target', ('Cargo.toml',))
        venv = self.cache('.venv', ('pyproject.toml',))
        interpreter = self.root / 'interpreter'
        interpreter.write_bytes(b'outside')
        (venv / 'bin').mkdir()
        (venv / 'bin/python').symlink_to(interpreter)
        self.protection = self.engine.protection = protect.Protection(self.host, str(self.root), set(), [])
        lsof = self.root / 'lsof'
        lsof.write_text('#!/bin/sh\nexit 1\n')
        lsof.chmod(0o700)
        with patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH']):
            self.idle()
            rows = self.approve_items()
            self.assertEqual([row['path'] for row in rows if row.get('approval')], [str(valid)])
            self.assertTrue(any('symlink escapes' in row['reason'] for row in rows))
            lsof.write_text(f'#!/bin/sh\necho "n{venv}/pyvenv.cfg"\n')
            self.scan(True)
            self.assertTrue(valid.exists())
            lsof.write_text('#!/bin/sh\nexit 1\n')
            (venv / '.keep-local').touch()
            self.scan(True)
            self.assertTrue(valid.exists())
            (venv / '.keep-local').unlink()
            self.scan(True)
            self.assertFalse(valid.exists())
            self.assertTrue((venv / 'bin/python').is_symlink())
            self.assertEqual(interpreter.read_bytes(), b'outside')

    def test_failed_build_and_guard_batches_fall_back_without_approving_an_unreadable_checkout(self):
        first = self.checkout
        self.cache()
        self.checkout = self.root / 'second'
        self.git(first, 'worktree', 'add', '-b', 'second', str(self.checkout))
        output = self.cache()
        self.idle()
        self.config['hosts']['test']['roots'].append(str(self.checkout))
        original = reclaim.probe.side_effect
        def unavailable(host, operation, **request):
            if operation == 'batch':
                raise TimeoutError('batch expired')
            if operation == 'rebuildable' and request['path'] == str(first):
                raise OSError('unreadable checkout')
            return original(host, operation, **request)
        with patch.object(reclaim, 'probe', side_effect=unavailable):
            rows = self.scan()
        self.assertEqual([row['path'] for row in rows if row.get('approval')], [str(output)])
        self.assertTrue(any('unreadable checkout' in note for note in self.entry.notes))
        self.assertTrue((first / 'node_modules').exists())
        self.assertTrue(output.exists())
