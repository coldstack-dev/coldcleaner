import json
import os
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from coldcleaner import reclaim, reclaim_probe as probe, rules, store, triage
from tests import test_reclaim


class ColdArchiveTests(TestCase):
    setUp = test_reclaim.ReclaimTests.setUp
    git = test_reclaim.ReclaimTests.git
    worktree = test_reclaim.ReclaimTests.worktree
    old_git_date = test_reclaim.ReclaimTests.old_git_date
    abandoned_worktree = test_reclaim.ReclaimTests.abandoned_worktree
    agent_worktree = test_reclaim.ReclaimTests.agent_worktree
    age_agent = test_reclaim.ReclaimTests.age_agent
    abandoned_plan = test_reclaim.ReclaimTests.abandoned_plan
    apply_worktrees = test_reclaim.ReclaimTests.apply_worktrees
    restored_copy = test_reclaim.ReclaimTests.restored_copy

    def cold_tree(self, *, staged=True):
        repo, work = self.agent_worktree()
        self.config.update(live=['cold-archive'], abandoned_idle_days=7)
        (work / '.gitignore').write_text('.venv*/\ndist/\n')
        (work / 'dist').mkdir()
        (work / 'dist/ignored.py').write_bytes(b'unique ignored script')
        if staged:
            (work / 'tracked').write_bytes(b'staged\x00bytes')
            (work / 'staged only').write_text('staged but removed from disk')
            self.git(work, 'add', 'tracked', 'staged only')
            (work / 'tracked').write_bytes(b'working\x00bytes')
            (work / 'staged only').unlink()
        self.age_agent(work, 9)
        return repo, work

    def approve_item(self):
        plan, items = self.abandoned_plan()
        self.assertEqual([item['tier'] for item in items], ['cold-archive'], self.entry.actions)
        self.assertTrue(items[0]['approval'])
        ident = items[0]['id']
        reclaim.approve(self.config['report_dir'], plan, [ident])
        return ident

    def test_recover_staged_binary_working_diff_and_ignored_files_without_original_repo(self):
        repo, work = self.cold_tree()
        head = self.git(work, 'rev-parse', 'HEAD')
        staged = self.git(work, 'diff', '--cached', '--binary')
        dirty = self.git(work, 'diff', '--binary')
        self.assertTrue(staged and dirty)
        self.approve_item()
        self.assertTrue(work.exists())
        self.assertFalse((self.root / 'nas').exists())
        row = self.apply_worktrees()
        self.assertFalse(work.exists(), row)
        self.assertEqual(row['tier'], 'cold-archive')
        self.assertEqual(self.git(repo, 'rev-parse', 'done'), head)
        record, = store._read_index(self.root / 'nas')
        self.assertEqual(row['restore_id'], record.id)
        self.assertIn('coldcleaner restore', row['reason'])
        repo.rename(self.root / 'unavailable')
        (self.root / 'remote.git').rename(self.root / 'offline')
        reclaim.check_restore(record, Path(record.archive_path), self.root)
        restored = self.restored_copy(work)
        self.assertEqual(self.git(restored, 'rev-parse', 'HEAD'), head)
        self.assertEqual(self.git(restored, 'branch', '--show-current'), 'done')
        self.assertEqual(self.git(restored, 'diff', '--cached', '--binary'), staged)
        self.assertEqual(self.git(restored, 'diff', '--binary'), dirty)
        self.assertEqual((restored / 'untracked').read_bytes(), b'unique bytes')
        self.assertEqual((restored / 'dist/ignored.py').read_bytes(), b'unique ignored script')
        self.assertEqual((restored / '.venv-test/cache').read_bytes(), b'generated')
        self.assertEqual(os.readlink(restored / 'source-link'), 'untracked')

    def test_cold_policy_requires_a_verified_archive_and_explicit_posix_hosts(self):
        source = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        path = self.root / 'policy.toml'
        live = source.replace('live = []', 'live = ["cold-archive", "dehydrate"]')
        opted = live.replace('agent_worktree_hosts = []', 'agent_worktree_hosts = ["local"]')
        for text in (live, opted.replace('backup_copy_check = "on"', 'backup_copy_check = "off"'),
                     opted.replace('archive_before_delete = "on"', 'archive_before_delete = "off"')):
            path.write_text(text)
            with self.assertRaises(ValueError):
                rules.load(path)
        path.write_text(opted)
        self.assertEqual(rules.load(path)['live'], ['cold-archive', 'dehydrate'])

    def test_exclusion_in_untracked_content_prevents_archiving(self):
        _, work = self.cold_tree()
        self.approve_item()
        self.config['hosts']['test']['exclude'] = [str(work / 'untracked')]
        row = self.apply_worktrees()
        self.assertEqual(row['action'], 'skip')
        self.assertTrue(work.is_dir())
        self.assertFalse((self.root / 'nas').exists())

    def test_cold_waits_for_abandoned_window_even_when_legacy_worktree_is_live(self):
        _, work = self.cold_tree(staged=False)
        self.config['live'].append('worktree')
        self.age_agent(work, 4)
        self.assertEqual(self.abandoned_plan()[1], [])
        self.assertTrue(work.exists())

    def test_preview_does_not_grant_permission(self):
        _, work = self.cold_tree()
        self.config.update(live=[], approval=['cold-archive'])
        self.approve_item()
        self.assertTrue(self.apply_worktrees()['action'].startswith('would '))
        self.assertTrue(work.exists())

    def test_bulk_triage_only_offers_approval_for_live_tiers(self):
        self.config.update(live=['worktree'], approval=['cold-archive'])
        cold = dict(host='test', path='/preview', age=60, bytes=10, plan='p', tier='cold-archive', id='a' * 16)
        live = dict(cold, path='/ready', tier='worktree', id='b' * 16)
        with patch.object(reclaim, 'approve', return_value=[live['id']]) as approve:
            for apply in (False, True):
                lines, count = triage.archive(self.config, [cold], apply)
                self.assertEqual(count, 0)
                self.assertIn('Preview only', '\n'.join(lines))
                self.assertIn(cold['path'], '\n'.join(lines))
                self.assertNotIn('--apply', '\n'.join(lines))
            approve.assert_not_called()
            lines, count = triage.archive(self.config, [cold, live], True)
            self.assertEqual(count, 1)
            self.assertIn('Preview only', '\n'.join(lines))
            self.assertIn('Approved 1', '\n'.join(lines))
            approve.assert_called_once_with(self.config['report_dir'], 'p', [live['id']])

    def test_changing_only_the_index_invalidates_approval(self):
        _, work = self.cold_tree()
        old = self.approve_item()
        self.git(work, 'add', 'tracked')
        self.age_agent(work, 9)
        self.assertEqual(self.apply_worktrees()['action'], 'skip')
        self.assertTrue(work.exists())
        self.assertIn(old, json.loads((self.root / 'reports' / reclaim.APPROVALS).read_text()))

    def test_open_pr_and_unreadable_agent_state_never_qualify(self):
        _, work = self.cold_tree()
        original = self.engine.proof

        def with_pr(path, fresh=False):
            state, _, listing = original(path, fresh)
            return state, [dict(state='OPEN', headRefOid=state['head'])], listing

        with patch.object(self.engine, 'proof', side_effect=with_pr):
            self.assertEqual(self.abandoned_plan()[1], [])
        self.engine.activity = None
        with patch.object(probe, 'claude_threads', side_effect=OSError('unreadable sessions')):
            self.assertEqual(self.abandoned_plan()[1], [])
        self.assertTrue(work.exists())

    def test_same_size_corruption_after_copy_rolls_back(self):
        _, work = self.cold_tree(staged=False)
        self.approve_item()
        original = self.engine.archive_present

        def corrupt(path, drive, record):
            original(path, drive, record)
            with Path(record.archive_path).open('r+b') as packed:
                packed.write(b'nope')

        with patch.object(self.engine, 'archive_present', side_effect=corrupt):
            row = self.apply_worktrees()
        self.assertTrue(work.exists(), row)
        self.assertIn('archive', row['reason'])
        self.assertEqual((work / 'tracked').read_text(), 'dirty edit')
        self.assertEqual((work / 'dist/ignored.py').read_bytes(), b'unique ignored script')

    def test_locked_intent_to_add_or_worktree_config_held_before_preview(self):
        _, work = self.cold_tree()
        admin = Path(self.git(work, 'rev-parse', '--absolute-git-dir'))
        for marker in ('locked', 'config.worktree'):
            (admin / marker).touch()
            self.assertEqual(self.abandoned_plan()[1], [], marker)
            (admin / marker).unlink()
        self.git(work, 'add', '--intent-to-add', 'untracked')
        self.age_agent(work, 9)
        self.assertEqual(self.abandoned_plan()[1], [])
        self.assertTrue(work.exists())

    def test_receipt_index_tree_swap_never_retires_worktree(self):
        _, work = self.cold_tree()
        self.approve_item()
        original = self.engine.archive_present

        def corrupt(path, drive, record):
            original(path, drive, record)
            receipt = Path(record.archive_path).with_suffix('.sha256.json')
            saved = json.loads(receipt.read_text())
            saved['git']['index_tree'] = saved['git']['head']
            receipt.write_text(json.dumps(saved, sort_keys=True))

        with patch.object(self.engine, 'archive_present', side_effect=corrupt):
            row = self.apply_worktrees()
        self.assertTrue(work.exists(), row)
        self.assertIn('receipt changed', row['reason'])
        self.assertEqual(self.git(work, 'show', ':staged only'), 'staged but removed from disk')

    def test_missing_or_incomplete_receipt_cannot_fall_back_to_legacy_restore(self):
        _, work = self.cold_tree()
        self.approve_item()
        item = self.apply_worktrees()
        self.assertFalse(work.exists(), item)
        record, = store._read_index(self.root / 'nas')
        receipt = Path(record.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt.read_text())
        del saved['git']['index_digest']
        receipt.write_text(json.dumps(saved))
        with self.assertRaisesRegex(ValueError, 'index metadata'):
            store.restore(record.id, self.root / 'nas')
        self.assertFalse(work.exists())
        receipt.unlink()
        with self.assertRaisesRegex(ValueError, 'receipt is missing'):
            store.restore(record.id, self.root / 'nas')
        self.assertFalse(work.exists())

    def test_restore_refuses_late_destination_without_stranding_staging_folder(self):
        _, work = self.cold_tree()
        self.approve_item()
        row = self.apply_worktrees()
        self.assertFalse(work.exists(), row)
        original = probe.rename_new

        def published(source, target):
            self.assertEqual(target, work)
            target.mkdir()
            return original(source, target)

        with (patch.object(probe, 'rename_new', side_effect=published) as move,
              self.assertRaisesRegex(RuntimeError, probe.RESTORE_EXISTS)):
            store.restore(row['restore_id'], self.root / 'nas')
        move.assert_called_once()
        self.assertEqual(list(work.iterdir()), [])
        self.assertEqual(list(work.parent.glob('.coldcleaner-restore-*')), [])

    def test_cold_preview_preserves_the_merged_window_and_holds_per_worktree_configuration(self):
        self.old_git_date()
        repo, old = self.worktree()
        work = self.root / 'worktrees' / 'finished'
        work.parent.mkdir()
        self.git(repo, 'worktree', 'move', str(old), str(work))
        self.config['hosts']['test']['roots'] = [str(work)]
        self.config.update(agent_worktree_hosts=['test'], live=['worktree'], approval=['cold-archive'],
                           worktree_idle_days=7, abandoned_idle_days=30)
        self.age_agent(work, 4)
        self.engine.worktrees()
        row, = self.entry.actions
        self.assertEqual((row['action'], row['tier'], row['idle_days']), ('would remove worktree', 'worktree', 3))
        admin = Path(self.git(work, 'rev-parse', '--absolute-git-dir'))
        (admin / 'config.worktree').write_text('[core]\n\tsparseCheckout = false\n')
        self.config['approval'] = []
        self.entry.actions.clear()
        self.engine.worktrees()
        row, = self.entry.actions
        self.assertEqual(row['action'], 'skip')
        self.assertTrue((admin / 'config.worktree').is_file())
