import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from coldcleaner import hosts, reclaim, reclaim_probe, report


class SizingAccuracyAndSafetyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='coldcleaner-sizing-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write_bytes(self, path, size):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'x' * size)
        return path

    def test_parallel_sizes_matches_measure_and_handles_links_missing_and_dups(self):
        outside = self.write_bytes(self.root / 'outside.bin', 500_000)
        tree = self.root / 'tree'
        self.write_bytes(tree / 'sub' / 'a.bin', 12_345)
        self.write_bytes(tree / 'sub' / 'b.bin', 50)
        (tree / 'file_link').symlink_to(outside)
        (tree / 'dir_link').symlink_to(self.root)
        single = self.write_bytes(self.root / 'single.json', 17)
        link_only = self.root / 'top_link'
        link_only.symlink_to(outside)
        missing = self.root / 'missing'

        paths = [str(tree), str(single), str(link_only), str(missing), str(tree)]
        expected = [reclaim_probe.measure(p, time.monotonic() + 30) for p in paths]
        actual = reclaim_probe.main(dict(operation='sizes', paths=paths, seconds=30, parallel=True))

        self.assertEqual(actual, expected)
        self.assertTrue(all(row['complete'] for row in actual))
        self.assertEqual(actual[1]['bytes'], reclaim_probe.allocation(os.lstat(single)))
        self.assertEqual(actual[2]['bytes'], reclaim_probe.allocation(os.lstat(link_only)))
        self.assertLess(actual[0]['bytes'], 500_000)
        self.assertEqual(actual[3], dict(bytes=0, complete=True))
        self.assertIsNot(actual[0], actual[4])

    def test_hardlinks_deduplicated_within_item_and_independent_across_items(self):
        one = self.root / 'one'
        two = self.root / 'two'
        src = self.write_bytes(one / 'blob.bin', 131_072)
        os.link(src, one / 'alias.bin')
        two.mkdir()
        os.link(src, two / 'shared.bin')

        one_py = reclaim_probe.measure(str(one), time.monotonic() + 30)
        one_par, two_par = reclaim_probe.main(
            dict(operation='sizes', paths=[str(one), str(two)], seconds=30, parallel=True)
        )
        blob_alloc = reclaim_probe.allocation(os.lstat(src))

        self.assertTrue(one_py['complete'])
        self.assertEqual(one_par, one_py)
        self.assertGreaterEqual(one_par['bytes'], blob_alloc)
        self.assertLess(one_par['bytes'], blob_alloc * 2)
        self.assertTrue(two_par['complete'])
        self.assertGreaterEqual(two_par['bytes'], blob_alloc)

    def test_freeable_bytes_follow_the_last_name_while_allocated_bytes_stay_unchanged(self):
        root = self.root / 'target'
        app = self.write_bytes(root / 'deps' / 'app-1', 40_000)
        os.link(app, root / 'app')
        store = self.write_bytes(self.root / 'store', 80_000)
        os.link(store, root / 'shared')
        once = reclaim_probe.measure(str(root), time.monotonic() + 30)['bytes']
        app_blocks, shared_blocks = (reclaim_probe.allocation(path.lstat()) for path in (app, store))

        for options in ({}, dict(rebuild=True), dict(hashes=True)):
            with self.subTest(options=options):
                found = reclaim_probe.tree(root, **options)
                self.assertEqual(found['bytes'], once + app_blocks)
                self.assertEqual(found['freeable'], once - shared_blocks)
        store.unlink()
        self.assertEqual(reclaim_probe.tree(root)['freeable'], once)

    def test_tree_names_the_linked_files_that_keep_blocks_after_removal(self):
        root = self.root / 'target'
        app = self.write_bytes(root / 'deps' / 'app-1', 40_000)
        os.link(app, root / 'app')
        store = self.write_bytes(self.root / 'store', 80_000)
        for path in (root / 'shared', root / 'deps' / 'shared', self.root / 'second'):
            os.link(store, path)
        for number in range(6):
            small = self.write_bytes(self.root / f'small-{number}', 8_192 * (6 - number))
            os.link(small, root / f'small-{number}')
        os.link(self.write_bytes(self.root / 'empty', 0), root / 'empty')
        blocks = [reclaim_probe.allocation(path.lstat())
                  for path in (store, *(self.root / f'small-{number}' for number in range(6)))]
        names = ['target/deps/shared', *(f'target/small-{number}' for number in range(6))]
        largest = [dict(path=name, bytes=size, other_names=2 if name == names[0] else 1) for name, size in zip(names, blocks)]
        expected = dict(files=7, bytes=sum(blocks), largest=largest[:5])

        for options in ({}, dict(rebuild=True), dict(hashes=True)):
            with self.subTest(options=options):
                found = reclaim_probe.tree(root, **options)
                self.assertEqual(found.get('linked_outside'), expected)
                repeated = reclaim_probe.allocation(app.lstat()) + blocks[0]
                self.assertEqual(found['bytes'] - found['freeable'], sum(blocks) + repeated)
        for path in self.root.iterdir():
            if path != root:
                path.unlink()
        self.assertEqual(reclaim_probe.tree(root).get('linked_outside'), dict(files=0, bytes=0, largest=[]))

    def test_newline_in_directory_name_both_gnu_and_posix_du(self):
        self.assertTrue(reclaim_probe.du_available(), 'native sizing tests require du')
        weird = self.root / 'dir\nwith\nnewline'
        normal = self.root / 'normal'
        self.write_bytes(weird / 'data.bin', 16_384)
        self.write_bytes(normal / 'data.bin', 8_192)
        expected_weird = reclaim_probe.measure(str(weird), time.monotonic() + 30)
        expected_both = expected_weird['bytes'] + reclaim_probe.measure(str(normal), time.monotonic() + 30)['bytes']

        # Default (GNU/uutils -0 -B 1 on Linux, POSIX on macOS)
        got = reclaim_probe.du_size(str(weird), (), time.monotonic() + 30)
        self.assertEqual(got, expected_weird)

        # Force POSIX/BSD fallback path (no -0 / -B 1)
        with patch.object(reclaim_probe, '_DU_GNU_STYLE', False):
            got_single = reclaim_probe.du_size(str(weird), (), time.monotonic() + 30)
            got_multi = reclaim_probe.du_total([str(weird), str(normal)], time.monotonic() + 30)
        self.assertEqual(got_single, expected_weird)
        self.assertEqual(got_multi, (expected_both, True))

    def test_du_gnu_flag_fallback_to_posix_512b(self):
        self.assertTrue(reclaim_probe.du_available(), 'native sizing tests require du')
        target = self.root / 'fallback'
        self.write_bytes(target / 'file.bin', 12_288)
        expected = reclaim_probe.measure(str(target), time.monotonic() + 30)['bytes']
        real_run = reclaim_probe._run_du
        seen_commands = []

        def fake_run(command, left, env=None):
            seen_commands.append(command)
            if '-0' in command:
                return (1, b'', b'du: illegal option -- 0\nusage: du [-H | -L | -P]\n')
            return real_run(command, left, env=env)

        with patch.object(reclaim_probe, '_DU_GNU_STYLE', None), \
                patch.object(reclaim_probe, '_run_du', side_effect=fake_run):
            result = reclaim_probe.du_total([str(target)], time.monotonic() + 30)
            self.assertEqual(result, (expected, True))
            self.assertIs(reclaim_probe._DU_GNU_STYLE, False)
            # Second call goes directly to POSIX -sx without retrying -0
            result2 = reclaim_probe.du_total([str(target)], time.monotonic() + 30)
            self.assertEqual(result2, (expected, True))
        self.assertEqual(sum(1 for cmd in seen_commands if '-0' in cmd), 1)

    def test_unreadable_nested_and_root_dirs_fail_closed(self):
        parent = self.root / 'parent'
        locked = parent / 'locked'
        self.write_bytes(parent / 'ok.bin', 8_192)
        self.write_bytes(locked / 'secret.bin', 8_192)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)

        py_nested = reclaim_probe.measure(str(parent), time.monotonic() + 30)
        par_nested, par_root = reclaim_probe.main(
            dict(operation='sizes', paths=[str(parent), str(locked)], seconds=30, parallel=True)
        )
        self.assertFalse(py_nested['complete'])
        self.assertFalse(par_nested['complete'])
        self.assertGreater(par_nested['bytes'], 0)
        self.assertFalse(par_root['complete'])

    def test_du_size_handles_lstat_error_without_raising(self):
        with patch.object(reclaim_probe.os, 'lstat', side_effect=PermissionError('denied')):
            got = reclaim_probe.du_size('/nope', {'/nope/child'}, time.monotonic() + 30)
        self.assertEqual(got, dict(bytes=0, complete=False))

    def test_expired_deadline_fails_closed_for_parallel_sizes(self):
        target = self.root / 'dir'
        self.write_bytes(target / 'f', 4096)
        with patch.object(reclaim_probe, 'du_sizes', side_effect=AssertionError('must not spawn du')):
            for secs in (0, -1):
                got = reclaim_probe.main(dict(operation='sizes', paths=[str(target)], seconds=secs, parallel=True))
                self.assertEqual(got, [dict(bytes=0, complete=False)])

    def test_run_du_timeout_terminates_process_group(self):
        pid_file = self.root / 'grandchild.pid'
        script = (
            'import os, subprocess, sys, time; '
            'child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"]); '
            f'open({str(pid_file)!r}, "w").write(str(child.pid)); '
            'time.sleep(30)'
        )
        result = reclaim_probe._run_du([sys.executable, '-c', script], left=1)
        self.assertIsNone(result)
        self.assertTrue(pid_file.is_file())
        grandchild_pid = int(pid_file.read_text().strip())
        # Give the OS a moment to reap SIGKILLed process group member.
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            except PermissionError:
                alive = False
                break
            time.sleep(0.02)
        self.assertFalse(alive, f'grandchild pid {grandchild_pid} survived timeout')

    def test_du_size_skips_excluded_subtrees_without_walking_them(self):
        self.assertTrue(reclaim_probe.du_available(), 'native sizing tests require du')
        app = self.root / 'app'
        self.write_bytes(app / 'src' / 'main.py', 16_384)
        self.write_bytes(app / 'top.txt', 4_096)
        self.write_bytes(app / '.worktrees' / 'wt1' / 'huge.bin', 200_000)
        self.write_bytes(app / '.worktrees' / 'wt2' / 'kept.bin', 8_192)
        self.write_bytes(app / '.scratch' / 'nested' / 'tmp.bin', 100_000)
        excluded = {
            str(app / '.worktrees' / 'wt1') + os.sep,
            str(app / '.scratch'),
            str(app / '.scratch' / 'nested'),
        }
        expected = reclaim_probe.measure(
            str(app),
            time.monotonic() + 30,
            skip={str(app / '.worktrees' / 'wt1'), str(app / '.scratch')},
        )
        real_du_total = reclaim_probe.du_total
        du_calls = []

        def recording_du_total(paths, deadline):
            du_calls.append(list(paths))
            return real_du_total(paths, deadline)

        with patch.object(reclaim_probe, 'du_total', side_effect=recording_du_total):
            actual = reclaim_probe.du_size(str(app), excluded, time.monotonic() + 30)

        self.assertEqual(actual, expected)
        self.assertEqual(len(du_calls), 1)
        flat = [p for call in du_calls for p in call]
        self.assertNotIn(str(app), flat)
        self.assertNotIn(str(app / '.worktrees' / 'wt1'), flat)
        self.assertNotIn(str(app / '.scratch'), flat)
        self.assertIn(str(app / 'src'), flat)
        self.assertIn(str(app / '.worktrees' / 'wt2'), flat)

    def test_du_size_when_all_children_excluded_spawns_no_du(self):
        app = self.root / 'only_excluded'
        self.write_bytes(app / '.scratch' / 'blob.bin', 64_000)
        with patch.object(reclaim_probe, 'du_total', side_effect=AssertionError('du should not run')):
            actual = reclaim_probe.du_size(str(app), {str(app / '.scratch')}, time.monotonic() + 30)
        self.assertEqual(actual, dict(bytes=reclaim_probe.allocation(os.lstat(app)), complete=True))

    def test_du_total_chunks_large_argument_lists(self):
        self.assertTrue(reclaim_probe.du_available(), 'native sizing tests require du')
        dirs = []
        expected = 0
        for index in range(5):
            d = self.root / f'chunk_{index}'
            self.write_bytes(d / 'f.bin', 8_192)
            dirs.append(str(d))
            expected += reclaim_probe.measure(str(d), time.monotonic() + 30)['bytes']

        real_chunk = reclaim_probe._du_chunk
        chunk_sizes = []

        def counting_chunk(paths, deadline):
            chunk_sizes.append(len(paths))
            return real_chunk(paths, deadline)

        with patch.object(reclaim_probe, 'DU_ARG_CHUNK_COUNT', 2), \
                patch.object(reclaim_probe, '_du_chunk', side_effect=counting_chunk):
            got = reclaim_probe.du_total(dirs, time.monotonic() + 30)
        self.assertEqual(got, (expected, True))
        self.assertEqual(chunk_sizes, [2, 2, 1])

    def test_single_files_and_symlinks_bypass_du_in_parallel_sizes(self):
        files = [str(self.write_bytes(self.root / f'f{i}.json', 64)) for i in range(15)]
        link = self.root / 'sym'
        link.symlink_to(files[0])
        paths = [*files, str(link), str(self.root / 'gone')]
        with patch.object(reclaim_probe, 'du_sizes', side_effect=AssertionError('du_sizes must not run for non-dirs')), \
                patch.object(reclaim_probe, 'python_sizes', side_effect=AssertionError('python_sizes must not run for non-dirs')):
            got = reclaim_probe.main(dict(operation='sizes', paths=paths, seconds=30, parallel=True))
        self.assertEqual(len(got), len(paths))
        self.assertTrue(all(row['complete'] for row in got))
        self.assertEqual(got[-1], dict(bytes=0, complete=True))
        self.assertEqual(got[0]['bytes'], reclaim_probe.allocation(os.lstat(files[0])))

    def test_du_sizes_caps_concurrency_at_du_max_workers(self):
        candidates = [(str(self.root / f'd{i}'),) for i in range(12)]
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_du_size(path, excluded, deadline):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            return dict(bytes=4096, complete=True)

        with patch.object(reclaim_probe, 'DU_MAX_WORKERS', 3), \
                patch.object(reclaim_probe, 'du_size', side_effect=fake_du_size):
            got = reclaim_probe.du_sizes(candidates, time.monotonic() + 30, ())
        self.assertEqual(len(got), 12)
        self.assertLessEqual(peak, 3)

    def test_du_sizes_two_pass_prevents_slow_front_dirs_from_starving_fast_dirs(self):
        slow = [(f'/slow/{i}',) for i in range(5)]
        unreadable = [('/unreadable/0',)]
        fast = [(f'/fast/{i}',) for i in range(10)]
        calls = {}

        def fake_du_size(path, excluded, deadline):
            calls[path] = calls.get(path, 0) + 1
            if path.startswith('/slow/'):
                # First pass times out (returns None); second pass finishes.
                return None if calls[path] == 1 else dict(bytes=999_999, complete=True)
            if path.startswith('/unreadable/'):
                return dict(bytes=1234, complete=False)
            return dict(bytes=4096, complete=True)

        with patch.object(reclaim_probe, 'DU_MAX_WORKERS', 3), \
                patch.object(reclaim_probe, 'du_size', side_effect=fake_du_size):
            got = reclaim_probe.du_sizes(slow + unreadable + fast, time.monotonic() + 30, ())

        for item in fast:
            self.assertEqual(got[item], dict(bytes=4096, complete=True))
            self.assertEqual(calls[item[0]], 1)
        # Unreadable item already completed its walk; must not be retried in pass 2.
        self.assertEqual(got[unreadable[0]], dict(bytes=1234, complete=False))
        self.assertEqual(calls['/unreadable/0'], 1)
        # Timed-out items were retried in pass 2 and completed.
        for item in slow:
            self.assertEqual(got[item], dict(bytes=999_999, complete=True))
            self.assertEqual(calls[item[0]], 2)

    def test_python_sizes_fallback_and_windows_reparse_point_handling(self):
        target = self.root / 'win_tree'
        self.write_bytes(target / 'a.txt', 100)
        reparse = target / 'junction'
        self.write_bytes(reparse / 'hidden.bin', 500_000)

        # python_sizes updates an incomplete entry when a subsequent pass completes with smaller bytes.
        calls = [0]
        def shrinking(path, deadline, skip=frozenset()):
            calls[0] += 1
            return dict(bytes=500, complete=False) if calls[0] == 1 else dict(bytes=400, complete=True)
        with patch.object(reclaim_probe, 'measure', side_effect=shrinking):
            got = reclaim_probe.python_sizes([(str(target),)], time.monotonic() + 30, ())
        self.assertEqual(got[(str(target),)], dict(bytes=400, complete=True))

        # Simulated Windows reparse point (FILE_ATTRIBUTE_REPARSE_POINT = 1024) is not descended into.
        real_lstat = os.lstat
        class FakeStat:
            def __init__(self, inner, attrs):
                self._inner = inner
                self.st_file_attributes = attrs
            def __getattr__(self, name):
                return getattr(self._inner, name)

        def fake_lstat(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            return FakeStat(info, 1024 if str(path).endswith('junction') else 0)

        with patch.object(reclaim_probe.os, 'name', 'nt'), \
                patch.object(reclaim_probe, 'extended', side_effect=lambda p: str(p)), \
                patch.object(reclaim_probe.os, 'lstat', side_effect=fake_lstat):
            measured = reclaim_probe.measure(str(target), time.monotonic() + 30)
        self.assertTrue(measured['complete'])
        self.assertLess(measured['bytes'], 500_000)


class ReclaimerSizingMethodsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='coldcleaner-reclaimer-sizing-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.entry = report.HostReport('local')
        self.config = dict(hosts={'local': {}}, report_dir=str(self.root / 'reports'))
        self.cleaner = reclaim.Reclaimer(hosts.LOCAL, self.config, False, None, self.entry)

    def test_size_skips_uses_parallel_size_batch_and_respects_deadline(self):
        calls = []

        def fake_probe(host, operation, **request):
            calls.append((operation, request))
            return [dict(bytes=4096, complete=True) for _ in request['paths']]

        # Empty unsized list makes no probe calls.
        with patch.object(reclaim, 'probe', side_effect=fake_probe):
            self.cleaner.size_skips()
        self.assertEqual(calls, [])

        # 5 items with SIZE_BATCH=3 splits into 2 parallel batches sharing remaining budget.
        for index in range(5):
            row = self.cleaner.log('archive', f'/tmp/item-{index}', 'skip', reason='recent', record=False,
                                   rule='local.archive:/tmp/*', idle_days=7)
            self.cleaner.unsized.append(row)
        self.cleaner.deadline = time.monotonic() + 20
        with patch.object(reclaim, 'SIZE_BATCH', 3), \
                patch.object(reclaim, 'SIZE_SECONDS', 120), \
                patch.object(reclaim, 'probe', side_effect=fake_probe):
            self.cleaner.size_skips()

        self.assertEqual(len(calls), 2)
        self.assertEqual(len(calls[0][1]['paths']), 3)
        self.assertEqual(len(calls[1][1]['paths']), 2)
        self.assertTrue(calls[0][1]['parallel'])
        self.assertTrue(calls[1][1]['parallel'])
        # Clamped to self.deadline (~20s), and first chunk gets half (~10s) so second chunk cannot be starved.
        self.assertLessEqual(calls[0][1]['seconds'], 10.5)
        self.assertLessEqual(calls[1][1]['seconds'], 20.5)
        self.assertEqual(calls[0][1]['timeout'], calls[0][1]['seconds'] + 30)
        self.assertEqual(self.entry.notes, [])
        self.assertTrue(all(row['bytes'] == 4096 for row in self.entry.actions))

    def test_size_skips_fails_closed_on_truncated_probe_response(self):
        self.cleaner.apply = True
        for index in range(2):
            row = self.cleaner.log('worktree', f'/tmp/wt-{index}', 'skip', reason='UNIQUE: test', record=False,
                                   rule='local.roots:test', idle_days=7)
            self.cleaner.unsized.append(row)
        with patch.object(reclaim, 'probe', return_value=[dict(bytes=100, complete=True)]):
            self.cleaner.size_skips()
        self.assertEqual(self.entry.notes, ['worktree skip sizes unavailable: incomplete size probe response'])
        logged = (self.root / 'reports' / 'reclaim-actions.jsonl').read_text().splitlines()
        self.assertEqual(len(logged), 2)

    def test_largest_git_paths_batches_by_size_batch_and_sorts_largest_first(self):
        paths = [f'/repo/wt-{i}' for i in range(5)]
        calls = []

        def fake_probe(host, operation, **request):
            calls.append((operation, request))
            return [dict(bytes=int(p.rsplit('-', 1)[1]) * 1000, complete=True) for p in request['paths']]

        with patch.object(reclaim, 'SIZE_BATCH', 3), \
                patch.object(reclaim, 'probe', side_effect=fake_probe):
            ordered = self.cleaner.largest_git_paths(paths)
        self.assertEqual(len(calls), 2)
        self.assertEqual(ordered, list(reversed(paths)))

    def test_largest_git_paths_skips_probe_when_size_seconds_is_zero(self):
        paths = ['/repo/wt-a', '/repo/wt-b']
        with patch.object(reclaim, 'SIZE_SECONDS', 0), \
                patch.object(reclaim, 'probe', side_effect=AssertionError('must not probe')):
            ordered = self.cleaner.largest_git_paths(paths)
        self.assertEqual(ordered, paths)


if __name__ == '__main__':
    unittest.main()
