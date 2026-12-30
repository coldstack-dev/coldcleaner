import ctypes
import hashlib
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
import unittest
from unittest.mock import Mock, patch

from coldcleaner import fleet, hosts, metrics, protect, reclaim, reclaim_probe as probe, report, scan_cache, store, triage
from tests import test_reclaim, test_scan_cache


class ScanTests(unittest.TestCase):
    setUp = test_reclaim.ReclaimTests.setUp
    git = test_reclaim.ReclaimTests.git
    worktree = test_reclaim.ReclaimTests.worktree

    def test_preview_reads_claude_activity_without_writing_the_session_cache(self):
        self.config['no_cache'] = True
        work = str(self.root / 'work')
        test_reclaim.ReclaimTests.claude_session(self, 'project/session.jsonl', [work], 60)
        with patch.object(probe, 'claude_threads', self.read_claude):
            self.engine.load_activity()
        self.assertEqual(self.engine.activity['blocked'], [])
        self.assertEqual([row[:2] for row in self.engine.activity['threads']], [['Claude Code', work]])
        self.assertFalse(Path(probe.CLAUDE_SESSION_CACHE).expanduser().exists())

    def codex_wal(self):
        database = self.root / '.codex/state_5.sqlite'
        database.parent.mkdir()
        db = sqlite3.connect(database, isolation_level=None)
        self.addCleanup(db.close)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('CREATE TABLE threads(cwd, updated_at, archived)')
        db.execute("INSERT INTO threads VALUES('/active', 123, 0)")
        return database, db

    def test_preview_reads_closed_codex_database_without_creating_wal_files(self):
        database, db = self.codex_wal()
        db.close()
        self.assertEqual(list(database.parent.iterdir()), [database])
        self.assertEqual(self.read_codex(), [('/active', 123)])
        self.assertEqual(list(database.parent.iterdir()), [database])

    def test_preview_sees_live_codex_wal(self):
        self.codex_wal()
        self.assertEqual(self.read_codex(), [('/active', 123)])

    def test_symlinked_codex_state_cannot_hide_a_live_wal(self):
        database, writer = self.codex_wal()
        writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        writer.execute("INSERT INTO threads VALUES('/new', 456, 0)")
        database.with_name('state_6.sqlite').symlink_to(database)
        with patch.object(probe, 'codex_threads', self.read_codex):
            self.engine.load_activity()
        self.assertTrue(any('Codex state unreadable' in note and 'symlink' in note
                            for note in self.engine.activity['blocked']))

    def test_hardlinked_codex_state_cannot_hide_a_live_wal(self):
        database, writer = self.codex_wal()
        writer.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        writer.execute("INSERT INTO threads VALUES('/new', 456, 0)")
        database.with_name('state_6.sqlite').hardlink_to(database)
        with self.assertRaisesRegex(ValueError, 'hard link'):
            self.read_codex()

    def test_orphaned_wal_fails_closed_without_creating_shared_memory(self):
        database, db = self.codex_wal()
        db.close()
        Path(str(database) + '-wal').touch()
        with self.assertRaisesRegex(ValueError, 'shared memory'):
            self.read_codex()
        self.assertFalse(Path(str(database) + '-shm').exists())

    def test_new_wal_during_idle_read_invalidates_activity(self):
        database, db = self.codex_wal()
        db.close()
        with self.assertRaisesRegex(ValueError, 'changed during inventory'):
            with probe.state_database(database) as reader, closing(sqlite3.connect(database)) as writer:
                reader.execute('SELECT * FROM threads').fetchall()
                writer.execute("INSERT INTO threads VALUES('/new', 456, 0)")
                writer.commit()

    def test_scheduler_batch_matches_single_path_checks_and_indexes_each_reference_once(self):
        scheduled = {'/tmp', '/srv/me', '/jobs/agent', '/jobs/broad', '/jobs/broadcaster',
                     '/jobs/build/../agent', '/jobs/x/1', '/jobs/x/2', '/jobs/x/3', '/jobs/x/4'}
        inventory = protect.Protection(hosts.LOCAL, '/srv/me', scheduled, [], {'/jobs/broad'})
        candidates = ['/', '/tmp/', '/tmp/file', '/srv/me', '/srv/me/src', '/jobs', '/jobs/agents',
                      '/jobs/agent/work', '/jobs/agent', '/jobs/broad/sub', '/jobs/broad', '/jobs/x/./']
        expected = {}
        for path in candidates:
            expected.update(inventory.scheduler_holds([path]))
        with patch.object(protect, 'broad_reference', wraps=protect.broad_reference) as broad:
            self.assertEqual(inventory.scheduler_holds(candidates), expected)
        self.assertEqual(broad.call_count, len(scheduled) - 1)
        self.assertEqual(expected['/jobs/x/./'], 'scheduler references /jobs/x/1, /jobs/x/2, /jobs/x/3')
        self.assertNotIn('/jobs/broad/sub', expected)
        self.assertNotIn('/jobs/agents', expected)
        self.assertNotIn('/srv/me/src', expected)
        self.assertIn('/jobs/agent/work', expected)

    def test_macos_scheduler_aliases_hold_both_individual_and_batched_paths(self):
        folder = '/Profiles/me/Repos/worker'
        scheduled = dict(home='/Profiles/me', text=folder + '/job.py', errors=[], darwin=True)
        with patch.object(protect.disk, 'python', return_value=scheduled):
            inventory = protect.collect(hosts.LOCAL)
        alias = '/Profiles/me/REPOS/Worker'
        expected = {alias: 'scheduler references ' + folder + '/job.py'}
        self.assertEqual(inventory.scheduler_holds([alias]), expected)
        self.assertEqual(inventory.scheduler_holds([alias, alias + '-other']), expected)

    def test_windows_reuses_api_bindings_but_rechecks_every_file(self):
        kernel, ntdll = Mock(), Mock()
        kernel.CreateFileW.return_value = 10
        kernel.FindFirstStreamW.return_value = ctypes.c_void_p(-1).value
        ntdll.NtQueryInformationFile.side_effect = [0, 1]
        with patch.object(ctypes, 'WinDLL', create=True, side_effect=lambda name, **kw: ntdll if name == 'ntdll' else kernel) as load, \
                patch.object(ctypes, 'get_last_error', create=True, return_value=38):
            probe.windows_file_safety(self.root / 'one')
            with self.assertRaisesRegex(ValueError, 'mapped by a running program'):
                probe.windows_file_safety(self.root / 'two')
        self.assertEqual(ntdll.NtQueryInformationFile.call_count, 2)
        self.assertEqual(kernel.CloseHandle.call_count, 3)
        self.assertEqual(load.call_count, 2)

    def test_windows_only_accepts_the_unnamed_default_data_stream(self):
        kernel, ntdll = Mock(), Mock()
        kernel.CreateFileW.return_value = 10
        ntdll.NtQueryInformationFile.return_value = 0
        kernel.FindNextStreamW.return_value = False
        def stream_info(path, level, stream, flags):
            stream._obj.name = name
            return 11
        kernel.FindFirstStreamW.side_effect = stream_info
        with patch.object(ctypes, 'WinDLL', create=True, side_effect=lambda lib, **kw: ntdll if lib == 'ntdll' else kernel), \
                patch.object(ctypes, 'get_last_error', create=True, return_value=38):
            name = ':'.join(('', '', '$DATA'))
            probe.windows_file_safety(self.root / 'file')
            for name in (':preserve:$DATA', ':$DATA', ':other', ''):
                with self.subTest(stream=name), self.assertRaisesRegex(ValueError, 'alternate streams'):
                    probe.windows_file_safety(self.root / 'file')
        self.assertEqual(kernel.FindClose.call_count, 5)

    def test_busy_worktrees_do_not_start_git_proofs_or_protection_walks(self):
        repo, work = self.worktree()
        other = self.root / 'other'
        self.git(repo, 'worktree', 'add', '-b', 'active', str(other))
        probe.threads.return_value = [str(work / 'child')]
        probe.references.return_value = [str(other / 'open')]
        with patch.object(probe, 'repo', side_effect=AssertionError('no Git proof for busy worktrees')):
            self.engine.worktrees()
        self.assertEqual({row['path'] for row in self.entry.actions}, {str(work), str(other)})
        self.assertTrue(all(row['action'] == 'skip' and row['bytes'] for row in self.entry.actions))
        self.protection.batch.assert_not_called()

    def test_recent_session_holds_worktree_before_git_and_protection_walks(self):
        _, work = self.worktree()
        self.config['worktree_idle_days'] = 7
        probe.codex_threads.return_value = [(str(work), time.time() - 3600)]
        with patch.object(probe, 'repo', wraps=probe.repo) as proof:
            self.engine.worktrees()
        [row] = self.entry.actions
        self.assertIn('Codex thread', row['reason'])
        self.assertEqual(row['action'], 'skip')
        proof.assert_not_called()
        self.protection.batch.assert_not_called()

    def test_agent_three_day_hold_short_circuits_only_registered_worktrees(self):
        repo, work = self.worktree()
        linked = self.root / 'worktrees' / 'agent'
        linked.parent.mkdir()
        self.git(repo, 'worktree', 'move', str(work), str(linked))
        self.config.update(worktree_idle_days=7, agent_worktree_hosts=['test'])
        probe.codex_threads.return_value = [(str(linked), time.time() - 2 * 86400)]
        with patch.object(probe, 'repo', wraps=probe.repo) as proof:
            self.engine.worktrees()
        [row] = self.entry.actions
        self.assertIn('Codex thread', row['reason'])
        proof.assert_not_called()
        self.protection.batch.assert_not_called()

    def test_worktree_outside_protected_folder_keeps_its_git_metadata_inside(self):
        repo, work = self.worktree()
        self.config['hosts']['test']['roots'] = [str(work)]
        with patch.object(probe, 'PERSONAL_FOLDERS', (repo.name,)), patch.object(probe, 'git', wraps=probe.git) as run:
            self.engine.worktrees()
            [row] = self.entry.actions
            self.assertEqual(row['action'], 'skip')
            self.assertIn('protected location', row['reason'])
            self.assertFalse(any(c.args[1:3] == ('worktree', 'list') for c in run.call_args_list))
            with self.assertRaisesRegex(ValueError, 'protected location'):
                probe.repo(work)
        self.protection.batch.assert_not_called()

    def test_host_protected_git_metadata_blocks_the_fresh_worktree_guard(self):
        repo, work = self.worktree()
        with self.assertRaisesRegex(ValueError, 'protected location'):
            probe.guard(work, protected=[str(repo)], activity=dict(threads=[], references=[]))

    def test_ineligible_worktrees_skip_recursive_protection(self):
        repo, work = self.worktree()
        other = self.root / 'other'
        self.git(repo, 'worktree', 'add', '-b', 'other', str(other))
        for checkout in (work, other):
            (checkout / '.keep-local').touch()
        self.engine.worktrees()
        self.assertEqual(len(self.entry.actions), 2)
        self.assertTrue(all(row['action'] == 'skip' for row in self.entry.actions))
        self.protection.batch.assert_not_called()

    def test_single_checkout_needs_no_origin_proof_or_recursive_protection(self):
        repo = test_reclaim.ReclaimTests.clones(self, 'tool')[0]
        with patch.object(self.engine, 'proof', wraps=self.engine.proof) as proof:
            self.engine.clones()
        [row] = self.entry.actions
        self.assertEqual((row['path'], row['action']), (str(repo), 'skip'))
        self.assertIn('only checkout', row['reason'])
        proof.assert_not_called()
        self.protection.batch.assert_not_called()

    def test_non_github_clones_skip_full_git_inventory(self):
        repo, _ = self.worktree()
        self.config['hosts']['test']['roots'] = [str(repo)]
        with patch.object(probe, 'repo_state', wraps=probe.repo_state) as proof:
            self.engine.clones()
        [row] = self.entry.actions
        self.assertEqual((row['action'], row['reason']), ('skip', 'origin must be GitHub'))
        proof.assert_not_called()

    def test_archive_enclosing_repositories_are_batched_and_rechecked_fresh(self):
        repo, work = self.worktree()
        self.config['hosts']['test']['archive'] = []
        for root in (repo, work):
            candidate = root / 'scratch'
            candidate.touch()
            os.utime(candidate, (1, 1))
            self.config['hosts']['test']['archive'].append(str(candidate))
        self.engine.archives()
        self.assertEqual(len(self.entry.actions), 2)
        self.assertTrue(any('owns other registered worktrees' in row['reason'] for row in self.entry.actions))
        calls = [c for c in reclaim.probe.call_args_list if c.args[1] == 'repo' and not c.kwargs.get('listing')]
        self.assertFalse(calls)
        self.assertEqual(self.engine.prefetched, {})
        with self.assertRaisesRegex(ValueError, 'owns other registered worktrees'):
            self.engine.safe(str(repo / 'scratch'), fresh=True, archive=True)
        self.assertTrue(any(c.args[1] == 'repo' for c in reclaim.probe.call_args_list))

    def test_dirty_parent_holds_archive_children_without_a_network_proof(self):
        repo = test_reclaim.ReclaimTests.clones(self, 'tool')[0]
        (repo / 'draft').write_text('important')
        scratch = repo / 'evidence'
        scratch.mkdir()
        for name in ('a', 'b'):
            (scratch / name).touch()
            os.utime(scratch / name, (1, 1))
        self.config['hosts']['test']['archive'] = [str(scratch / '*')]
        with patch.object(self.engine, 'proof', wraps=self.engine.proof) as check:
            self.engine.archives()
        self.assertEqual(len(self.entry.actions), 2)
        self.assertTrue(all(row['reason'] == 'IN USE: uncommitted work or stashes' for row in self.entry.actions))
        check.assert_not_called()

    def test_batch_matches_individual_checks_for_aliases_ancestors_and_similar_prefixes(self):
        folders = [self.root / name for name in ('busy', 'busy-other', 'held/child', 'linked', 'recent', 'idle')]
        for folder in folders:
            folder.mkdir(parents=True)
            os.utime(folder, (1, 1))
        alias = self.root / 'alias'
        alias.symlink_to(folders[3])
        activity = dict(threads=[['T3', str(folders[0] / 'src'), None],
                                 ['T3', str(folders[2].parent), None],
                                 ['Codex', str(folders[4]), time.time()],
                                 ['Codex', str(folders[5]), 1]],
                        references=[str(alias / 'file'), str(self.root / 'busy-other-name')])
        requests = [dict(operation='guard', path=str(folder), days=1) for folder in folders]
        batch = probe.main(dict(operation='batch', requests=requests, activity=activity))
        self.assertEqual([row.get('value', False) for row in batch], [True, False, True, True, True, False])
        for request, row in zip(requests, batch):
            with self.subTest(request=request):
                try:
                    expected = probe.main(dict(request, activity=activity))
                except ValueError as error:
                    self.assertEqual(row, dict(error=str(error), value=True))
                else:
                    self.assertEqual(row, dict(result=expected))

    def test_recent_root_skips_descendant_walk(self):
        folder = self.root / 'building'
        child = folder / 'output' / 'descendant'
        child.parent.mkdir(parents=True)
        child.touch()
        with patch.object(probe, 'has_xattrs_beyond_os_stamps', return_value=False) as inspected:
            with self.assertRaisesRegex(ValueError, 'recent activity'):
                probe.guard(folder, days=1, activity=dict(threads=[], references=[]))
        self.assertNotIn(child, [call.args[0] for call in inspected.call_args_list])

    def test_recursive_archive_protection_limits_how_many_trees_can_time_out_together(self):
        for index in range(51):
            item = self.root / f'archive-{index}'
            item.mkdir()
            (item / 'data').touch()
            os.utime(item / 'data', (1, 1))
            os.utime(item, (1, 1))
            single = self.root / f'archive-file-{index}'
            single.touch()
            os.utime(single, (1, 1))
        self.config['hosts']['test']['archive'] = [str(self.root / 'archive-*')]
        self.engine.archives()
        self.assertEqual(len(self.entry.actions), 102)
        self.assertTrue(all(row['action'].startswith('would ') for row in self.entry.actions), self.entry.actions[:1])
        groups = [call.args[0] for call in self.protection.batch.call_args_list]
        self.assertEqual([len(group) for group in groups], [51, 50, 1])
        self.assertTrue(all(Path(path).is_file() for path in groups[0]))
        self.assertTrue(all(Path(path).is_dir() for group in groups[1:] for path in group))

    def test_large_archive_preview_shares_open_file_checks_across_small_tree_walks(self):
        for index in range(6):
            folder = self.root / f'item-{index}'
            folder.mkdir()
            (folder / 'data').touch()
            os.utime(folder / 'data', (1, 1))
            os.utime(folder, (1, 1))
        self.config['hosts']['test']['archive'] = [str(self.root / 'item-*')]
        self.engine.protection = protect.Protection(self.host, str(self.root), set(), [])
        lsof = self.root / 'lsof'
        lsof.write_text('#!/bin/sh\necho call >> "$HOME/calls"\necho "n$HOME/item-2/data"\n')
        lsof.chmod(0o755)
        with patch.dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ['PATH']), \
                patch.object(reclaim, 'BATCH', 4), patch.object(reclaim, 'PROTECTION_BATCH', 2):
            self.engine.archives()
        self.assertEqual((self.root / 'calls').read_text().splitlines(), ['call', 'call'])
        held = [row for row in self.entry.actions if row['action'] == 'skip']
        self.assertEqual([(Path(row['path']).name, row['reason']) for row in held], [('item-2', 'open files')])
        self.assertEqual(sum(row['action'].startswith('would ') for row in self.entry.actions), 5)

    def test_shared_open_file_check_preserves_walk_failures_and_fails_closed(self):
        for index in range(4):
            folder = self.root / f'item-{index}'
            folder.mkdir()
            os.utime(folder, (1, 1))
        self.config['hosts']['test']['archive'] = [str(self.root / 'item-*')]
        def batch(paths, *, open_files=True):
            if open_files == 'only':
                self.assertFalse(any(path.endswith('item-0') for path in paths))
                return dict.fromkeys(paths, 'lsof check incomplete')
            self.assertFalse(open_files)
            return {path: '.keep-local' if path.endswith('item-0') else '' for path in paths}
        self.protection.batch.side_effect = batch
        with patch.object(reclaim, 'BATCH', 3), patch.object(reclaim, 'PROTECTION_BATCH', 2):
            self.engine.archives()
        reasons = [row['reason'] for row in self.entry.actions]
        self.assertCountEqual(reasons, ['.keep-local'] + ['lsof check incomplete'] * 3)
        self.assertFalse(list(report.projected(self.entry.actions)))

    def test_streaming_metadata_digest_preserves_existing_ids(self):
        folder = self.root / 'candidate'
        for name in ('a/a', 'a.b', 'a!/b', 'a/b/c', 'a/b-0', 'a/b.c', 'd/e', 'é', '😂'):
            item = folder / name
            item.parent.mkdir(parents=True, exist_ok=True)
            item.touch()
        entries = []
        for path in (folder, *folder.rglob('*')):
            info = path.lstat()
            entries.append((path.relative_to(folder.parent).as_posix(), stat.S_IFMT(info.st_mode),
                            info.st_size, info.st_mtime_ns, info.st_ctime_ns))
        expected = hashlib.sha256(json.dumps(sorted(entries)).encode()).hexdigest()
        self.assertEqual(probe.tree(folder)['digest'], expected)
        self.assertEqual(probe.tree(folder, hashes=True)['digest'], expected)

    def test_discovery_lists_sibling_registrations_once(self):
        repo, work = self.worktree()
        other = self.root / 'other'
        self.git(repo, 'worktree', 'add', '-b', 'other', str(other))
        with patch.object(probe, 'git', wraps=probe.git) as run:
            found = probe.discover([str(self.root)])
        self.assertEqual(found['paths'], sorted(map(str, (work, other))))
        self.assertEqual(found['clones'], [str(repo)])
        self.assertEqual(sum(c.args[1:3] == ('worktree', 'list') for c in run.call_args_list), 1)

    def test_sibling_previews_batch_git_and_guards_but_never_reuse_them_when_rechecking(self):
        repo, work = self.worktree()
        del self.engine.proof
        self.git(repo, 'remote', 'set-url', 'origin', 'https://github.com/example/app.git')
        other = self.root / 'other'
        self.git(repo, 'worktree', 'add', '-b', 'other', str(other))
        head = self.git(repo, 'rev-parse', 'HEAD')
        listing = head + '\trefs/heads/main\n'
        self.engine.listings['example/app'] = listing
        self.engine.prs.update({('example/app', branch, head): [] for branch in ('done', 'other')})
        self.engine.worktrees()
        self.assertEqual(len(self.entry.actions), 2)
        self.assertTrue(all(row['action'] == 'would remove worktree' for row in self.entry.actions))
        calls = [call.args[1] for call in reclaim.probe.call_args_list]
        self.assertEqual(calls.count('batch'), 3)
        self.assertFalse({'guard', 'context', 'repo', 'repositories'} & set(calls))
        self.assertEqual(self.engine.prefetched, {})
        self.engine.load_activity()
        self.engine.prefetch_worktree_prs([str(work), str(other)], set())
        (work / 'tracked').write_text('dirty edit')
        with patch.object(self.engine, 'origin_listing', return_value=listing), patch.object(self.engine, 'pull_requests', return_value=[]):
            self.assertTrue(self.engine.proof(str(work), fresh=True)[0]['dirty'])
        (other / '.keep-local').touch()
        with self.assertRaisesRegex(ValueError, 'keep-local'):
            self.engine.safe(str(other), fresh=True)

    def test_cached_parent_still_checks_each_file_marker(self):
        free, held = self.root / 'free', self.root / 'held'
        free.touch()
        held.touch()
        (self.root / ('HELD' + probe.MARKER)).write_text('{}')
        requests = [dict(operation='guard', path=str(path)) for path in (free, held)]
        rows = probe.main(dict(operation='batch', requests=requests, activity=dict(threads=[], references=[])))
        self.assertIn('result', rows[0])
        self.assertIn('invalid artifact marker', rows[1]['error'])

    def test_archive_siblings_share_only_the_read_only_git_context_and_hold(self):
        repo, _ = self.worktree()
        for name in ('first', 'second'):
            (repo / name).touch()
            os.utime(repo / name, (1, 1))
        self.config['hosts']['test']['archive'] = [str(repo / name) for name in ('first', 'second')]
        with patch.object(probe, 'repo', wraps=probe.repo) as states:
            self.engine.archives()
            self.assertEqual(states.call_count, 1, self.entry.actions)
            with self.assertRaisesRegex(ValueError, 'owns other registered worktrees'):
                self.engine.safe(str(repo / 'first'), fresh=True, archive=True)
            self.assertEqual(states.call_count, 2)
        self.assertEqual(len(self.entry.actions), 2)
        self.assertTrue(all('owns other registered worktrees' in a['reason'] for a in self.entry.actions))

    def test_skip_log_batches_complete_sizes_without_another_probe(self):
        paths = [str(self.root / str(n)) for n in range(4)]
        for path in paths:
            Path(path).write_bytes(b'data')
            row = self.engine.log('worktree', path, 'skip', reason='held', record=False, rule='test', idle_days=1)
            self.engine.unsized.append(row)
        self.engine.largest_git_paths(paths)
        self.engine.apply = True
        with patch.object(reclaim, 'probe', side_effect=AssertionError('already measured')), patch('os.fsync') as sync:
            self.engine.size_skips()
        sync.assert_called_once()
        lines = (self.root / 'reports/reclaim-actions.jsonl').read_text().splitlines()
        self.assertEqual([json.loads(line)['path'] for line in lines], paths)
        self.assertTrue(all(json.loads(line)['bytes'] > 0 for line in lines))
        self.assertFalse(self.engine.measured)

    def test_history_preserves_late_collections_hold_resets_and_equal_timestamps(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        held = next(iter(report.HELD))
        def row(day, action='skip', reason=held, path='/repo'):
            return dict(host='local', tier='worktree', path=path, action=action, reason=reason,
                        bytes=7, at=start + timedelta(days=day))
        rows = [row(5), row(3, 'remove'), row(1), row(4), row(6, 'error'),
                row(2, 'remove', path='/other'), row(2, path='/other')]
        found = {}
        history = metrics.add_actions(found, iter(rows), start)
        self.assertEqual(history, {('local', '/repo'): rows[3]['at'], ('local', '/other'): rows[-1]['at']})
        self.assertEqual(found['local'].recreated, {'/repo'})
        self.assertEqual(found['local'].acted_bytes, 14)
        acted, latest = fleet.action_summary(iter(rows), start, [(start + timedelta(days=4), {})], {})
        self.assertEqual(acted, {'local': 14})
        self.assertEqual(latest, [rows[-1], rows[0]])

    def test_metrics_and_fleet_consume_history_without_eager_log_loading(self):
        log = self.root / 'reclaim-actions.jsonl'
        row = dict(host='test', tier='dehydrate', path='/repo/target', action='dehydrate',
                   reason='verified', bytes=42, at=datetime.now(timezone.utc).isoformat())
        log.write_text(json.dumps(row) + '\n')
        with patch.object(metrics, 'read_actions', side_effect=AssertionError('do not load full history')):
            self.assertEqual(metrics.compute(self.root, None)['test'].acted_bytes, 42)
            self.assertTrue(fleet.render(dict(self.config, report_dir=self.root, hosts=dict(test=dict(kind='posix')))))

    def test_find_batches_small_manifests_streams_large_ones_and_prunes_only_stale_rows(self):
        nas, db = self.root / 'archives', self.root / 'cache.sqlite'
        records = test_scan_cache._write_archive_store(nas, 6)
        large = store._manifest_path(Path(records[-1].archive_path))
        large.write_text('path/another\r\n' * 100 + 'target/Needle-target.log')
        with patch.object(store, 'MANIFEST_BATCH_BYTES', 256), patch.object(scan_cache, 'SQLITE_CHUNK', 2):
            for warm in (False, True):
                with scan_cache.ArchiveScanCache(db) as cache, patch.object(
                        store, '_read_manifest_file', wraps=store._read_manifest_file) as read:
                    found = store.find('needle-TARGET', nas, cache=cache)
                    self.assertEqual([r.matches for r in found], [('target/Needle-target.log',)])
                    self.assertEqual(read.call_count, 0 if warm else 5)
                    self.assertNotIn(large, [call.args[0] for call in read.call_args_list])
                    self.assertEqual(cache.entry_count(nas, 'manifest'), 5)
                    self.assertEqual(cache.stats.pruned, 0)
            store._manifest_path(Path(records[0].archive_path)).unlink()
            with scan_cache.ArchiveScanCache(db) as cache:
                self.assertEqual(len(store.find('entry01', nas, cache=cache)), 4)
                self.assertEqual(cache.stats.pruned, 1)

    def test_busy_dirty_worktree_keeps_its_hold_reason_and_thread_evidence(self):
        _, work = self.worktree()
        self.config['hosts']['test']['roots'] = [str(work)]
        (work / 'tracked').write_text('reopened dirty edit')
        probe.threads.return_value = [str(work)]
        self.engine.worktrees()
        row, = self.entry.actions
        self.assertEqual(report.held(row), 'IN USE: uncommitted work or stashes')
        self.assertIn('T3 thread uses', row['reason'])
        self.protection.batch.assert_not_called()

    def test_busy_clean_worktree_keeps_its_hold_age_without_guessing_publication(self):
        _, work = self.worktree()
        (work / 'tracked').write_text('unpublished commit')
        self.git(work, 'commit', '-am', 'unpublished')
        probe.threads.return_value = [str(work)]
        with patch.object(self.engine, 'proof', side_effect=AssertionError('busy checkout')):
            self.engine.worktrees()
        row, = self.entry.actions
        self.assertEqual(report.held(row), 'IN USE: active workspace')
        self.assertEqual(triage.hold(row), report.held(row))
        self.assertIn('T3 thread uses', row['reason'])
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        earlier = dict(row, host='test', at=start, reason='UNIQUE: unpushed commits or incomplete origin proof')
        current = dict(row, host='test', at=start + timedelta(days=2))
        self.assertEqual(metrics.add_actions({}, [earlier, current], start), {('test', str(work)): start})

    def test_non_github_checkout_does_not_cancel_neighboring_guard_prefetch(self):
        repo, local = self.worktree()
        other = self.root / 'github'
        self.git(self.root, 'clone', '-q', str(repo), str(other))
        self.git(other, 'remote', 'set-url', 'origin', 'https://github.com/example/app.git')
        head = self.git(other, 'rev-parse', 'HEAD')
        self.engine.listings['example/app'] = head + '\trefs/heads/main\n'
        self.engine.prs['example/app', 'main', head] = []
        self.engine.load_activity()
        with patch.object(hosts, 'controller', side_effect=AssertionError('no network')):
            self.engine.prefetch_worktree_prs([str(local), str(other)], set())
        for operation in ('guard', 'context', 'repositories'):
            self.assertIn((operation, str(other), 0 if operation == 'guard' else None), self.engine.prefetched)
