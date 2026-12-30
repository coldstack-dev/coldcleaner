import hashlib
import json
import os
import time
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coldcleaner import hosts, reclaim, reclaim_probe, report, rules


def snapshot(root):
    found = {}
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            path = os.path.join(base, name)
            info = os.lstat(path)
            content = hashlib.sha256(Path(path).read_bytes()).hexdigest() if os.path.isfile(path) and not os.path.islink(path) else None
            found[path] = (info.st_mode, info.st_size, info.st_mtime_ns, content)
    return found


class UnlistedScanCase(unittest.TestCase):
    def setUp(self):
        python_sizing = patch.object(reclaim_probe, 'du_available', return_value=False)
        python_sizing.start()
        self.addCleanup(python_sizing.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name) / 'home'
        self.home.mkdir()
        self.outside = Path(temporary.name) / 'outside'
        (self.outside).mkdir()
        (self.outside / 'blob').write_bytes(b'x' * 900_000)
        self.write('bench-results/run1/out.bin', 400_000)
        self.write('tmp-spike/data', 200_000)
        self.write('.claude/projects/session.jsonl', 300_000)
        self.write('projects/app/src/main.py', 50_000)
        self.write('projects/app/big-data/blob', 500_000)
        self.write('projects/app/.scratch/notes', 700_000)
        self.write('projects/app/.worktrees/feature/file', 800_000)
        (self.home / 'projects/app/.worktrees/feature/.git').write_text('gitdir: elsewhere\n')
        self.write('evidence-old/report', 600_000)
        self.write('.claude/disk.vhdx', 2_000_000)
        (self.home / 'link-outside').symlink_to(self.outside)

    def write(self, relative, size):
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'x' * size)

    def scan(self, seconds=60, skip=()):
        return reclaim_probe.main(dict(
            operation='unlisted', roots=[str(self.home / 'projects'), str(self.home)],
            covered=[str(self.home / 'projects/*/.scratch'), str(self.home / 'evidence-*'), str(self.home / '.claude/*.vhdx')],
            skip=[str(self.home / 'projects/app/.worktrees/feature'), *skip], seconds=seconds))

    def test_lists_uncovered_folders_under_home_and_roots_largest_first(self):
        found = self.scan()
        self.assertTrue(found['complete'])
        paths = [row['path'] for row in found['rows']]
        self.assertEqual(paths, sorted(paths, key=lambda path: -next(row['bytes'] for row in found['rows'] if row['path'] == path)))
        self.assertEqual(set(paths), {str(self.home / name) for name in ('bench-results', 'tmp-spike', '.claude', 'projects/app')})
        app = next(row for row in found['rows'] if row['path'] == str(self.home / 'projects/app'))
        self.assertGreaterEqual(app['bytes'], 550_000)
        self.assertLess(app['bytes'], 550_000 + 700_000)
        claude = next(row for row in found['rows'] if row['path'] == str(self.home / '.claude'))
        self.assertLess(claude['bytes'], 2_000_000)

    def test_scan_roots_covered_by_a_rule_or_worktree_are_not_listed(self):
        self.write('projects/app/.scratch/inner/file', 10)
        self.write('projects/app/.worktrees/feature/sub/deeper/file', 10)
        found = reclaim_probe.main(dict(
            operation='unlisted', roots=[str(self.home / 'projects/app/.scratch'), str(self.home / 'projects/app/.worktrees/feature/sub'),
                                         str(self.home / 'projects/app/.worktrees/feature')],
            covered=[str(self.home / 'projects/*/.scratch')], skip=[str(self.home / 'projects/app/.worktrees/feature')], seconds=60))
        self.assertEqual(found, dict(rows=[], complete=True, notes=[], grew=[]))

    def test_scan_acts_on_nothing(self):
        before = snapshot(self.home)
        outside = snapshot(self.outside)
        self.scan()
        self.scan(seconds=0)
        self.assertEqual(snapshot(self.home), before)
        self.assertEqual(snapshot(self.outside), outside)

    def test_report_only_counts_state_even_when_small_and_never_creates_a_plan_item(self):
        self.write('state/jobs-1/wave/model', 120_000)
        self.write('state/jobs-1/active.lock', 10)
        self.write('state/jobs-2/queue', 1)
        self.write('state/unrelated/other', 200_000)
        (self.home / 'state/jobs-1/link').symlink_to(self.outside)
        state = self.home / 'state'
        config = dict(hosts={'test': dict(report_only=[str(state / 'jobs-*')])}, live=[], rules_sha256='a' * 64)
        entry = report.HostReport('test')
        cleaner = reclaim.Reclaimer(hosts.Host('test', 'posix'), config, False, None, entry)
        before = snapshot(self.home)
        cleaner.inventory()
        self.assertEqual(snapshot(self.home), before)
        self.assertEqual([row['path'] for row in entry.actions], [str(state / 'jobs-1'), str(state / 'jobs-2')])
        self.assertTrue(all(row['action'] == 'report only' and 'id' not in row for row in entry.actions))
        self.assertGreaterEqual(entry.actions[0]['bytes'], 120_000)
        self.assertLess(entry.actions[0]['bytes'], 900_000)
        self.assertEqual(entry.would_free, 0)
        self.assertEqual(entry.acted_bytes, 0)
        plan = self.home / 'test-plan.json'
        reclaim.write_plan(plan, [entry], config['rules_sha256'])
        self.assertEqual(json.loads(plan.read_text())['items'], [])
        (state / 'jobs-*').symlink_to(self.outside)
        for path in (state, state / 'jobs-1', state / 'jobs-1/wave/model', state / 'jobs-new'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'protected location'):
                reclaim_probe.guard(path, protected=cleaner.rules['protected'])
        self.assertIsNone(reclaim_probe.protected_location(state / 'unrelated', cleaner.rules['protected']))

    def test_inventory_does_not_follow_linked_matches_or_parents_and_surfaces_timeouts(self):
        for pattern in ('link-*', 'link-outside/*', 'projects/*'):
            request = dict(operation='inventory', patterns=[str(self.home / pattern)],
                           seconds=0 if pattern == 'projects/*' else 20)
            with self.subTest(pattern=pattern):
                found = reclaim_probe.main(request)
                self.assertFalse(found['complete'])
                self.assertEqual(found['rows'], [])

    def test_report_only_requires_a_literal_parent_and_disjoint_posix_paths(self):
        source = (Path(__file__).parent.parent / 'rules.example.toml').read_text()
        with patch.dict(hosts.HOSTS):
            for bad in ('[]', '{ missing = ["~/state/jobs-*"] }', '{ local = 7 }'):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'report_only'):
                    rules.parse(source.replace('report_only = {}', 'report_only = ' + bad).encode())
            for pattern in ('jobs-*', '~/state/*/jobs-*', '~/state/../jobs-*', '~/state/**',
                            '~/Library/jobs-*', '~/state/jobs-?'):
                with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, 'report_only'):
                    rules.parse(source.replace('report_only = {}', f'report_only = {{ local = ["{pattern}"] }}').encode())
            for scope in ('roots = ["~/state"]', 'archive = ["~/state/jobs-1/result"]',
                          'archive = ["~/state/*"]'):
                with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, 'overlaps protected'):
                    scoped = source.replace('\n' + scope.split()[0] + ' = []', '\n' + scope)
                    rules.parse(scoped.replace('report_only = {}', 'report_only = { local = ["~/state/jobs-*"] }').encode())
            with self.assertRaisesRegex(ValueError, 'report_only'):
                windows = source + '\n[hosts.win]\nkind = "powershell"\nssh = "desktop.example.invalid"\n'
                rules.parse(windows.replace('report_only = {}', 'report_only = { win = ["~/state/jobs-*"] }').encode())

    def test_scan_stops_at_the_time_cap_and_says_sizes_are_lower_bounds(self):
        clock = iter(range(0, 10_000))
        with patch.object(reclaim_probe.time, 'monotonic', side_effect=lambda: next(clock)):
            found = self.scan(seconds=5)
        self.assertFalse(found['complete'])
        self.assertLessEqual(sum(row['bytes'] for row in found['rows']), sum(row['bytes'] for row in self.scan()['rows']))
        self.assertTrue(any(not row['complete'] for row in found['rows']) or len(found['rows']) < 4)

    def test_a_slow_early_folder_cannot_starve_later_folders(self):
        self.write('projects/aaa-huge/' + '/'.join(['deep'] * 40) + '/blob', 10)
        clock = iter(range(0, 100_000))
        with patch.object(reclaim_probe.time, 'monotonic', side_effect=lambda: next(clock)):
            found = self.scan(seconds=60)
        self.assertFalse(found['complete'])
        self.assertIn(str(self.home / 'tmp-spike'), [row['path'] for row in found['rows']])

    def test_cap_also_bounds_listing_the_candidates(self):
        for extra in range(50):
            (self.home / f'extra-{extra}').mkdir()
        clock = iter(range(0, 100_000))
        listed = []
        lstat = os.lstat
        def counting(path, *args, **kwargs):
            listed.append(path)
            return lstat(path, *args, **kwargs)
        with patch.object(reclaim_probe.time, 'monotonic', side_effect=lambda: next(clock)), \
                patch.object(reclaim_probe.os, 'lstat', side_effect=counting):
            found = self.scan(seconds=3)
        self.assertFalse(found['complete'])
        self.assertLess(len(listed), 10)

    def test_cap_stops_glob_expansion_part_way(self):
        import glob
        for extra in range(50):
            (self.home / f'extra-{extra}').mkdir()
        produced = []
        real = glob.iglob
        def counting(pattern, *args, **kwargs):
            for path in real(pattern, *args, **kwargs):
                produced.append(path)
                yield path
        clock = iter(range(0, 100_000))
        with patch.object(reclaim_probe.time, 'monotonic', side_effect=lambda: next(clock)), \
                patch.object(glob, 'iglob', side_effect=counting), patch.object(glob, 'glob', side_effect=lambda *a, **k: list(counting(*a, **k))):
            found = reclaim_probe.main(dict(operation='unlisted', roots=[str(self.home)], covered=[str(self.home / 'extra-*')],
                                            skip=[], seconds=3))
        self.assertFalse(found['complete'])
        self.assertLess(len(produced), 10)

    def test_probe_passes_a_hard_timeout_to_the_host(self):
        with patch.object(reclaim.hosts, 'python_run', return_value=type('R', (), dict(stdout=b'{}'))()) as run:
            reclaim.probe(hosts.Host('one', 'posix'), 'unlisted', timeout=180, seconds=120)
        self.assertEqual(run.call_args.kwargs['timeout'], 180)
        self.assertNotIn('timeout', run.call_args.args[2])

    def test_time_left_by_small_folders_goes_back_to_cut_short_ones(self):
        self.write('aaa-big/' + '/'.join(['d'] * 150) + '/blob', 10)
        clock = iter(range(0, 100_000))
        with patch.object(reclaim_probe.time, 'monotonic', side_effect=lambda: next(clock)):
            found = self.scan(seconds=400)
        big = next(row for row in found['rows'] if row['path'] == str(self.home / 'aaa-big'))
        self.assertTrue(big['complete'])
        self.assertTrue(found['complete'])

    def test_zero_second_cap_measures_nothing(self):
        found = self.scan(seconds=0)
        self.assertFalse(found['complete'])
        self.assertEqual(found['rows'], [])


class DuScanCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name) / 'home'
        self.state = Path(temporary.name) / 'cache/unlisted.json'
        for relative, size in (('app/src/main.py', 50_000), ('app/.scratch/notes', 700_000),
                               ('app/.worktrees/feature/file', 800_000), ('logs/run.log', 300_000), ('quiet/file', 100_000)):
            self.write(relative, size)

    def write(self, relative, size):
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'x' * size)

    def scan(self, seconds=60, save=True):
        return reclaim_probe.main(dict(operation='unlisted', roots=[str(self.home)], covered=[str(self.home / '*/.scratch')],
                                       skip=[str(self.home / 'app/.worktrees/feature')], seconds=seconds, state=str(self.state), save=save))

    def row(self, found, name):
        return next(row for row in found['rows'] if row['path'] == str(self.home / name))

    def test_capped_or_partial_parent_reports_largest_uncovered_child(self):
        self.write('projects/Coldpass/data', 900_000)
        self.write('projects/small/data', 100_000)
        self.write('projects/covered/data', 2_000_000)
        (self.home / 'projects/link').symlink_to(self.home / 'app')
        real = reclaim_probe.du_size
        parent = str(self.home / 'projects')
        child = str(self.home / 'projects/Coldpass')
        for parent_size in (None, dict(bytes=400_000, complete=False)):
            with self.subTest(parent_size=parent_size):
                def size(path, excluded, deadline):
                    if path == parent:
                        return parent_size
                    return real(path, excluded, deadline)

                with patch.object(reclaim_probe, 'du_size', side_effect=size) as measured:
                    found = reclaim_probe.unlisted([str(self.home)], [str(self.home / 'projects/covered')], [], 60)
                paths = [row['path'] for row in found['rows'] if os.path.dirname(row['path']) == parent]
                self.assertEqual(paths, [child])
                deadlines = {call.args[0]: call.args[2] for call in measured.call_args_list}
                self.assertLess(deadlines[parent], deadlines[child])

    def test_du_sizes_leave_out_archive_targets_and_worktrees(self):
        found = self.scan()
        self.assertTrue(found['complete'])
        self.assertGreaterEqual(self.row(found, 'app')['bytes'], 50_000)
        self.assertLess(self.row(found, 'app')['bytes'], 700_000)
        self.assertGreaterEqual(self.row(found, 'logs')['bytes'], 300_000)

    def test_second_scan_names_what_grew_since_the_first(self):
        first = self.scan()
        self.assertEqual(first['grew'], [])
        self.write('logs/deep/er/new.bin', 2_000_000)
        second = self.scan()
        self.assertEqual([row['path'] for row in second['grew']], [str(self.home / 'logs')])
        grew = second['grew'][0]
        self.assertEqual(grew['before'], self.row(first, 'logs')['bytes'])
        self.assertGreaterEqual(grew['bytes'] - grew['before'], 2_000_000)
        self.assertRegex(grew['since'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$')

    def test_a_folder_not_measured_in_time_keeps_its_last_size_with_its_date(self):
        first = self.scan()
        real = reclaim_probe.du_size
        slow = lambda path, excluded, deadline: None if path.endswith('logs') else real(path, excluded, deadline)
        with patch.object(reclaim_probe, 'du_size', side_effect=slow):
            second = self.scan()
        logs = self.row(second, 'logs')
        self.assertEqual(logs['bytes'], self.row(first, 'logs')['bytes'])
        self.assertTrue(logs['complete'])
        self.assertIn('measured', logs)
        self.assertTrue(second['complete'])
        self.assertIn(str(self.home / 'logs'), json.loads(self.state.read_text()))

    def test_without_a_cached_size_an_unmeasured_folder_makes_the_scan_incomplete(self):
        real = reclaim_probe.du_size
        slow = lambda path, excluded, deadline: None if path.endswith('logs') else real(path, excluded, deadline)
        with patch.object(reclaim_probe, 'du_size', side_effect=slow):
            found = self.scan()
        self.assertFalse(found['complete'])
        self.assertNotIn(str(self.home / 'logs'), [row['path'] for row in found['rows']])

    def test_changed_folders_are_measured_first(self):
        self.scan()
        (self.home / 'quiet/added').write_bytes(b'x')
        seen = []
        with patch.object(reclaim_probe, 'du_sizes', side_effect=lambda items, *rest: seen.extend(items) or {}):
            self.scan()
        self.assertEqual(seen[0][1], str(self.home / 'quiet'))

    def test_a_malformed_cache_is_reported_and_the_scan_starts_fresh(self):
        self.state.parent.mkdir(parents=True)
        self.state.write_text('{"x": {"bytes": "big"}}')
        found = self.scan()
        self.assertTrue(found['complete'])
        self.assertEqual(found['notes'], ['Size cache malformed, measured from scratch'])
        self.assertEqual(found['grew'], [])
        self.assertEqual(set(json.loads(self.state.read_text())), {row['path'] for row in found['rows']})

    def test_a_removed_worktree_still_listed_as_skip_does_not_spoil_its_folder(self):
        import shutil
        shutil.rmtree(self.home / 'app/.worktrees/feature')
        found = self.scan()
        self.assertTrue(self.row(found, 'app')['complete'])
        self.assertTrue(found['complete'])

    def test_running_out_of_time_while_listing_shows_the_cached_sizes(self):
        first = self.scan()
        found = self.scan(seconds=0)
        self.assertFalse(found['complete'])
        self.assertEqual({row['path']: row['bytes'] for row in found['rows']}, {row['path']: row['bytes'] for row in first['rows']})
        self.assertTrue(all(row['measured'] for row in found['rows']))

    def test_cut_short_listing_leaves_out_cached_folders_now_excluded(self):
        self.scan()
        found = reclaim_probe.main(dict(operation='unlisted', roots=[str(self.home)], covered=[str(self.home / '*/.scratch')],
                                        skip=[str(self.home / 'logs')], seconds=0, state=str(self.state)))
        self.assertNotIn(str(self.home / 'logs'), [row['path'] for row in found['rows']])
        self.assertIn(str(self.home / 'quiet'), [row['path'] for row in found['rows']])

    def test_an_exclusion_on_another_filesystem_is_not_subtracted(self):
        real = os.lstat
        def lstat(path, *args, **kwargs):
            info = real(path, *args, **kwargs)
            if str(path).endswith('.scratch'):
                return os.stat_result((info.st_mode, info.st_ino, info.st_dev + 1, *tuple(info)[3:]))
            return info
        with patch.object(reclaim_probe.os, 'lstat', side_effect=lstat), \
                patch.object(reclaim_probe, 'du_total', side_effect=lambda paths, deadline: (len(paths) * 1000, True)):
            size = reclaim_probe.du_size(str(self.home / 'app'), {str(self.home / 'app/.scratch')}, time.monotonic() + 60)
        self.assertEqual(size, dict(bytes=1000, complete=True))

    def test_an_unreadable_root_keeps_its_cached_sizes(self):
        other = self.home.parent / 'other'
        (other / 'big').mkdir(parents=True)
        (other / 'big/file').write_bytes(b'x' * 100_000)
        scan = lambda: reclaim_probe.main(dict(operation='unlisted', roots=[str(self.home), str(other)], covered=[],
                                               skip=[], seconds=60, state=str(self.state), save=True))
        scan()
        real = os.scandir
        blocked = lambda path, *rest: (_ for _ in ()).throw(PermissionError(path)) if str(path) == str(other) else real(path, *rest)
        with patch.object(reclaim_probe.os, 'scandir', side_effect=blocked):
            found = scan()
        self.assertFalse(found['complete'])
        self.assertIn(str(other / 'big'), json.loads(self.state.read_text()))
        self.assertIn('measured', next(row for row in found['rows'] if row['path'] == str(other / 'big')))

    def test_a_partial_measurement_shows_the_cached_size_even_when_larger(self):
        first = self.scan()
        partial = lambda path, excluded, deadline: dict(bytes=10**12, complete=False)
        with patch.object(reclaim_probe, 'du_size', side_effect=partial):
            found = self.scan()
        self.assertEqual(self.row(found, 'logs')['bytes'], self.row(first, 'logs')['bytes'])
        self.assertIn('measured', self.row(found, 'logs'))

    def test_a_dry_run_reads_the_cache_but_never_writes_it(self):
        self.scan(save=False)
        self.assertFalse(self.state.parent.exists())
        self.scan()
        saved = self.state.read_text()
        self.write('logs/more.bin', 2_000_000)
        found = self.scan(save=False)
        self.assertEqual([row['path'] for row in found['grew']], [str(self.home / 'logs')])
        self.assertEqual(self.state.read_text(), saved)

    def test_scan_changes_nothing_but_its_cache(self):
        before = snapshot(self.home)
        self.scan()
        self.scan()
        self.assertEqual(snapshot(self.home), before)
        self.assertEqual(sorted(path.name for path in self.state.parent.iterdir()), ['unlisted.json'])


class HintCase(unittest.TestCase):
    def test_hints_name_likely_contents(self):
        cases = {
            '/srv/t/tmp-spike': 'looks like scratch',
            '/srv/t/.scratch': 'looks like scratch',
            'C:\\Profiles\\t\\Temp': 'looks like scratch',
            '/srv/t/bench-results': 'benchmark output',
            '/srv/t/projects/perf-runs': 'benchmark output',
            '/srv/t/.claude': 'agent transcripts',
            '/srv/t/.codex': 'agent transcripts',
            '/srv/t/projects/app': '',
        }
        for path, hint in cases.items():
            self.assertEqual(reclaim.hint(path), hint, path)


class ReclaimerUnlistedCase(unittest.TestCase):
    def test_reclaimer_reports_top_folders_with_hints_and_only_probes_read_only(self):
        operations = []

        def fake_probe(host, operation, **request):
            operations.append((operation, request))
            return dict(complete=False, rows=[dict(path=f'/srv/t/dir{index}', bytes=index, complete=True)
                                              for index in range(30)] + [dict(path='/srv/t/bench', bytes=99, complete=False)])

        entry = report.HostReport('one')
        config = dict(hosts={'one': dict(roots=['~/projects'], archive=['~/projects/*/.scratch'])})
        cleaner = reclaim.Reclaimer(hosts.Host('one', 'posix'), config, True, None, entry)
        cleaner.discovered = ['/srv/t/projects/app/.worktrees/a']
        with patch.object(reclaim, 'probe', side_effect=fake_probe):
            cleaner.unlisted()
        self.assertEqual([operation for operation, _ in operations], ['unlisted'])
        request = operations[0][1]
        self.assertEqual(request['roots'], ['~/projects', '~'])
        self.assertEqual(request['covered'], ['~/projects/*/.scratch'])
        self.assertEqual(request['skip'], ['/srv/t/projects/app/.worktrees/a'])
        self.assertEqual(request['seconds'], reclaim.UNLISTED_SECONDS)
        self.assertEqual(request['timeout'], reclaim.UNLISTED_SECONDS + 60)
        self.assertEqual(request['state'], '~/.cache/coldcleaner/unlisted.json')
        self.assertTrue(request['save'])
        self.assertEqual(len(entry.unlisted), reclaim.UNLISTED_ROWS)
        self.assertEqual(entry.unlisted[0], dict(path='/srv/t/bench', bytes=99, complete=False, hint='benchmark output'))
        self.assertFalse(entry.unlisted_complete)
        self.assertEqual(entry.actions, [])

    def test_scan_time_stays_inside_the_host_deadline_and_passes_grew_and_notes_on(self):
        requests = []
        def fake_probe(host, operation, **request):
            requests.append(request)
            return dict(complete=True, rows=[], notes=['Size cache not saved: denied'],
                        grew=[dict(path=f'/srv/t/d{index}', bytes=9, before=1, since='2026-11-16T04:40:00Z') for index in range(30)])
        entry = report.HostReport('one')
        cleaner = reclaim.Reclaimer(hosts.Host('one', 'posix'), dict(hosts={}), False, None, entry)
        cleaner.deadline = time.monotonic() + 100
        with patch.object(reclaim, 'probe', side_effect=fake_probe):
            cleaner.unlisted()
        self.assertEqual(requests[0]['timeout'], requests[0]['seconds'] + 60)
        self.assertLessEqual(requests[0]['timeout'], 100)
        self.assertFalse(requests[0]['save'])
        self.assertEqual(len(entry.grew), reclaim.UNLISTED_ROWS)
        self.assertEqual(entry.notes, ['Size cache not saved: denied'])
        cleaner.deadline = time.monotonic() + 20
        with patch.object(reclaim, 'probe', side_effect=fake_probe):
            cleaner.unlisted()
        self.assertEqual(requests[1]['seconds'], 0)
        self.assertLessEqual(requests[1]['timeout'], 20)

    def test_scan_failure_is_a_note_not_a_failed_run(self):
        entry = report.HostReport('one')
        cleaner = reclaim.Reclaimer(hosts.Host('one', 'posix'), dict(hosts={}), False, None, entry)
        with patch.object(reclaim, 'probe', side_effect=RuntimeError('host probe failed')):
            cleaner.unlisted()
        self.assertEqual(entry.errors, [])
        self.assertEqual(entry.notes, ['Large unlisted folder scan unavailable: host probe failed'])
        self.assertFalse(entry.unlisted_complete)
        self.assertIn('The scan was incomplete', report.render([entry], reclaim=True))


class UnlistedReportCase(unittest.TestCase):
    def test_report_lists_large_unlisted_folder_as_report_only(self):
        entry = report.HostReport('one')
        entry.unlisted = [dict(path='/srv/t/bench-results', bytes=3 * 1024**3, complete=True, hint='benchmark output'),
                          dict(path='/srv/t/Library', bytes=2 * 1024**3, complete=False, hint='')]
        entry.unlisted_complete = False
        text = report.render([entry], apply=True, reclaim=True)
        self.assertIn('### Large unlisted folders, report only', text)
        self.assertIn('| /srv/t/bench-results | 3.00 | benchmark output |', text)
        self.assertIn('| /srv/t/Library | at least 2.00 |  |', text)
        self.assertIn('time cap', text)
        self.assertIn('archive targets and worktrees inside them are left out', text)
        self.assertEqual(entry.acted_bytes, 0)
        self.assertEqual(entry.would_free, 0)

    def test_report_names_what_grew_and_dates_cached_sizes(self):
        entry = report.HostReport('one')
        entry.unlisted = [dict(path='/srv/t/data', bytes=2 * 1024**3, complete=True, hint='', measured='2026-11-16T04:40:00Z')]
        entry.grew = [dict(path='/srv/t/logs', bytes=5 * 1024**3, before=2 * 1024**3, since='2026-11-16T04:40:00Z')]
        text = report.render([entry], reclaim=True)
        self.assertIn('| /srv/t/data | 2.00 (as of 2026-11-16) |  |', text)
        self.assertIn('### Grew since the last scan, report only', text)
        self.assertIn('| /srv/t/logs | 3.00 | 5.00 | 2026-11-16T04:40:00Z |', text)

    def test_report_without_unlisted_folders_has_no_section(self):
        self.assertNotIn('Large unlisted folders', report.render([report.HostReport('one')]))


if __name__ == '__main__':
    unittest.main()
