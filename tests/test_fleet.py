import contextlib
import fcntl
import gzip
import hashlib
import io
import json
import shlex
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from coldcleaner import cli, disk, fleet, hosts, protect, reclaim, report, rules

FIXTURES = Path(__file__).resolve().parent / 'fixtures'
NOW = datetime(2026, 11, 12, 12, 0, tzinfo=timezone.utc)
GIB = 1024**3
OPEN_PR = 'IN USE: open pull request'
UNPUSHED = 'UNIQUE: unpushed commits or incomplete origin proof'


def usage(used):
    return disk.Usage(100 * GIB, used * GIB, float(used))


def write_report(directory, day, after, apply=True, reclaim=True, name='a', ident='0'):
    entry = report.HostReport(name, before=usage(after + 1), after=usage(after))
    text = report.render([entry], apply, reclaim=reclaim)
    path = directory / f'{datetime(2026, 9, 30) + timedelta(days=day):%Y-%m-%d}-043000-000000-{ident * 32}.md'
    path.write_text(text)
    return path


def row(at, path, action, size, reason='', tier='worktree', host='a'):
    return dict(host=host, at=at, tier=tier, path=path, action=action, bytes=size, reason=reason)


class FleetCase(unittest.TestCase):
    def test_large_snapshot_ranks_matched_proposals_and_bounds_the_waiting_list(self):
        items = [row('', f'/w/held-{i}', 'skip', i, f'running process uses /w/held-{i}') for i in range(300)]
        items += [row('', f'/w/recent-{i}', 'skip', i, 'recent activity within 7 days') for i in range(210)]
        items += [dict(row('', '/w/shared', 'would archive and remove', 11 * GIB, tier='archive'),
                       category='scratch', local_policy='outside'),
                  dict(row('', '/w/work', 'would archive', 4 * GIB, tier='cold-archive'),
                       approval=True, local_policy='matched'),
                  dict(row('', '/w/work/target', 'would dehydrate', 3 * GIB, tier='dehydrate'),
                       approval=True, local_policy='matched'),
                  dict(row('', '/w/other', 'would dehydrate', 7 * GIB, tier='dehydrate'),
                       approval=True, local_policy='matched'),
                  row('', '/w/state', 'report only', 20 * GIB, tier='inventory')]
        entry = report.HostReport('a', actions=items, after=usage(60))
        payload = cli.summary([entry], False, None, 'abc', 'ok', [])['hosts'][0]
        self.assertEqual(payload['skipped'], 510)
        self.assertEqual(payload['would_free_bytes'], 22 * GIB)
        self.assertIn('overview', payload)
        overview = payload['overview']
        self.assertEqual(overview['holds'], {'active or open': 300, 'recent': 210})
        self.assertEqual(overview['outside_local_policy'], dict(items=1, bytes=11 * GIB))
        self.assertEqual(overview['inventory_bytes'], 20 * GIB)
        self.assertEqual(overview['top_categories'], [dict(category='dehydrate', items=1, bytes=7 * GIB),
                                                       dict(category='cold-archive', items=1, bytes=4 * GIB)])
        rendered = report.render([entry], reclaim=True)
        page = fleet.write(self.config, NOW, reports=[entry]).read_text()
        for text in (rendered, page):
            self.assertIn('active or open 300', text)
            self.assertIn('outside local policy', text)
            self.assertIn('dehydrate 7.00 GiB', text)
        self.assertLess(rendered.count('running process uses'), 50)
        self.assertLessEqual(page.count('running process uses'), fleet.TOP)
        self.assertIn('/w/other', page)
        self.assertNotIn('/w/held-0 ', page)
        self.assertEqual(len(fleet.read_snapshot(self.reports)['a']['rows']), len(items))

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        for day in range(1, 33):
            write_report(self.reports, day, 40 + day)
        write_report(self.reports, 31, 99, apply=False, ident='1')
        self.log([
            row('2026-10-02T04:00:00+00:00', '/old', 'archive and remove', 7 * GIB, tier='archive'),
            row('2026-10-02T05:00:00+00:00', '/x', 'archive and remove', GIB, tier='archive'),
            row('2026-10-20T04:00:00+00:00', '/w/big', 'skip', 3 * GIB, UNPUSHED),
            row('2026-10-20T04:00:00+00:00', '/w/pr', 'skip', GIB, OPEN_PR),
            row('2026-10-20T04:00:00+00:00', '/w/small', 'skip', GIB // 2, OPEN_PR),
            row('2026-10-20T04:00:00+00:00', '/w/gone', 'skip', GIB, OPEN_PR),
            row('2026-10-21T04:00:00+00:00', '/w/released', 'skip', GIB, OPEN_PR),
            row('2026-10-22T04:00:00+00:00', '/w/released', 'remove worktree', GIB),
            row('2026-10-23T04:00:00+00:00', '/w/pr', 'error', 0, 'probe timeout'),
            row('2026-10-23T04:00:00+00:00', '/w/b', 'skip', 2 * GIB, OPEN_PR, host='b'),
        ])
        (self.reports / 'held.json').write_text(json.dumps(
            {'a': dict(started='2026-10-30T04:30:00+00:00', paths=['/w/big', '/w/pr', '/w/small'])}))
        self.config = rules.load(FIXTURES / 'rules.toml')
        self.config['report_dir'] = str(self.reports)

    def log(self, rows):
        with (self.reports / 'reclaim-actions.jsonl').open('a') as stream:
            stream.writelines(json.dumps(item) + '\n' for item in rows)

    def render(self):
        return '\n'.join(fleet.render(self.config, NOW))

    def host_row(self, text, name):
        return next(line for line in text.splitlines() if line.startswith(f'| {name} |'))

    def nightly_args(self, remote, reclaim_hosts):
        settings = self.root / 'rules.toml'
        settings.write_text((FIXTURES / 'rules.toml').read_text()
                            .replace('/srv/coldcleaner/archive', str(self.root))
                            .replace('reclaim_hosts = ["server-a", "winhost"]',
                                     f'reclaim_hosts = {json.dumps(reclaim_hosts)}\ncollect_hosts = ["machost"]')
                            .replace('ssh = "machost"', f'ssh = "machost"\nreport_dir = "{remote}"\n'
                                     'archive_before_delete = "off"\nlive = ["worktree"]'))
        return ['reclaim', '--apply', '--rules', str(settings), '--report-dir', str(self.reports)]

    def test_nightly_collects_local_report_and_appends_only_its_visible_actions_once(self):
        remote = self.root / 'local reports'
        remote.mkdir()
        name = 'machost'
        timestamp = '2026-10-31T04:29:00+00:00'
        held = row(timestamp, '/w/current', 'skip', GIB, OPEN_PR, host=name)
        removed = row(timestamp, '/w/removed', 'remove worktree', 2 * GIB, host=name)
        stale = row(timestamp, '/w/stale', 'skip', GIB, OPEN_PR, host=name)
        self.log([stale])
        old_entry = report.HostReport(name, actions=[stale])
        fleet.write(self.config, NOW, reports=[old_entry])
        source = write_report(remote, 31, 61, name=name)
        source.write_text(report.render(
            [report.HostReport(name, before=usage(63), after=usage(61), actions=[held, removed])],
            apply=True, reclaim=True))
        with gzip.open(remote / 'reclaim-actions-20261031T042930000000Z.jsonl.gz', 'wt') as stream:
            stream.write(json.dumps(dict(removed, extra='/transcripts/metadata')) + '\n')
        hidden = row(timestamp, '/transcripts/unlisted', 'skip', GIB, OPEN_PR, host=name)
        (remote / 'reclaim-actions.jsonl').write_text(''.join(
            json.dumps(item) + '\n' for item in (held, hidden, dict(held, host='other-host'))))
        transport = hosts.run
        transfers = []

        def read_only(host, script, **kwargs):
            self.assertEqual(host.name, name)
            self.assertTrue(script.startswith('python3 - '), script)
            result = transport(hosts.LOCAL, script, **kwargs)
            transfers.append(result.stdout)
            return result

        args = self.nightly_args(remote, [name])
        with patch.object(hosts, 'run', side_effect=read_only), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(cli.main(args), 0)
        self.assertEqual(len(transfers), 2)
        self.assertNotIn(b'/transcripts/', b''.join(transfers))
        page = (self.reports / 'fleet' / 'summary.md').read_text()
        self.assertIn(source.name, page)
        self.assertIn('| machost | ▄ (1 runs) | 61.00% | 61.00% | 61.00% | 2.00 | 1 |', page)
        self.assertIn('/w/current', page)
        self.assertNotIn('/w/stale', page)
        imported = [json.loads(line) for line in (self.reports / 'reclaim-actions.jsonl').read_text().splitlines()]
        self.assertEqual([item for item in imported if item['host'] == name], [stale, removed, held])

    def test_a_collection_failure_marks_the_nightly_incomplete_after_other_hosts_scan(self):
        args = self.nightly_args(self.root / 'remote-reports', ['server-a'])
        stderr = io.StringIO()
        cleaner = SimpleNamespace(worktrees=lambda: None, clones=lambda: None,
                                  archives=lambda: None, unlisted=lambda: None)
        with (patch.object(disk, 'measure', return_value=usage(40)) as measure,
              patch.object(protect, 'collect', return_value=SimpleNamespace(paths=[])),
              patch.object(reclaim, 'Reclaimer', return_value=cleaner),
              patch.object(hosts, 'run', side_effect=subprocess.CalledProcessError(255, 'ssh')),
              contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr)):
            self.assertEqual(cli.main(args), 1)
        self.assertEqual([call.args[0].name for call in measure.call_args_list], ['server-a', 'server-a'])
        report_path = report.paths(self.reports)[-1]
        self.assertEqual(report.dry_run_hosts(report_path), {'server-a'})
        self.assertIn('machost: local report collection failed', report_path.read_text())
        self.assertIn('FAILED: machost: local report collection failed', stderr.getvalue())

    def test_local_write_preserves_collected_report_history(self):
        remote = self.root / 'local reports'
        remote.mkdir()
        name = 'machost'
        kept = self.root / 'keep'
        kept.write_bytes(b'untouched')
        removed = row('2026-10-31T04:29:00+00:00', '/w/removed', 'remove worktree', 2 * GIB, host=name)
        stale = row(removed['at'], '/w/stale', 'skip', GIB, OPEN_PR, host=name)
        self.log([stale])
        source = write_report(remote, 31, 61, name=name)
        source.write_text(report.render(
            [report.HostReport(name, before=usage(63), after=usage(61), actions=[removed])],
            apply=True, reclaim=True))
        (remote / 'reclaim-actions.jsonl').write_text(json.dumps(removed) + '\n')
        transport = hosts.run
        args = self.nightly_args(remote, [name])
        summary = self.reports / 'fleet' / 'summary.md'
        copies = summary.parent / 'collected' / name

        def digests():
            return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in copies.glob('*.md')}

        def read_only(host, script, **kwargs):
            self.assertEqual(host.name, name)
            self.assertTrue(script.startswith('python3 - '), script)
            return transport(hosts.LOCAL, script, **kwargs)

        with patch.object(hosts, 'run', side_effect=read_only) as ssh, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(args), 0)
            preview = write_report(remote, 33, 99, name=name, apply=False)
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(ssh.call_count, 2)
        before = summary.read_text()
        self.assertIn(preview.name, before)
        self.assertIn('| machost | ▄ (1 runs) | 61.00% | 61.00% | 61.00% | 2.00 | 0 |', before)
        self.assertNotIn('/w/stale', before)
        self.assertEqual(digests(), {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (source, preview)})
        invalid = write_report(copies, 34, 97, name='other-host')
        saved = digests()
        log = self.reports / 'reclaim-actions.jsonl'
        actions = log.read_bytes()
        cleaner = SimpleNamespace(worktrees=lambda: None, clones=lambda: None,
                                  archives=lambda: None, unlisted=lambda: None)
        with (patch.object(disk, 'measure', return_value=usage(40)),
              patch.object(protect, 'collect', return_value=SimpleNamespace(paths=[])),
              patch.object(reclaim, 'Reclaimer', return_value=cleaner) as scan,
              patch.object(hosts, 'run', side_effect=AssertionError('unexpected host operation')) as ssh,
              contextlib.redirect_stdout(io.StringIO())):
            self.assertEqual(cli.main([arg for arg in args if arg != '--apply'] +
                                      ['--host', 'server-a', '--local']), 0)
        self.assertFalse(scan.call_args.args[2])
        ssh.assert_not_called()
        self.assertEqual(kept.read_bytes(), b'untouched')
        self.assertEqual(log.read_bytes(), actions)
        self.assertEqual(digests(), saved)
        after = summary.read_text()
        self.assertIn(preview.name, after)
        self.assertIn(f'- {name}: {preview.name}', after)
        self.assertIn(f'- {name}: ignored invalid collected report {invalid.name}', after)
        self.assertNotIn('/w/stale', after)
        self.assertEqual(self.host_row(after, name), self.host_row(before, name))

    def test_managed_trend_reports_collected_coverage_without_filling_gaps(self):
        name = 'machost'
        self.config['collect_hosts'] = [name]
        copies = self.reports / 'fleet' / 'collected' / name
        copies.mkdir(parents=True)

        def sample(day, size, notes=(), errors=()):
            path = write_report(copies, day, 63, name=name)
            actions = [row('', '/w/hold', 'skip', size, OPEN_PR, host=name)] if size is not None else []
            value = report.HostReport(name, before=usage(64), after=usage(63), actions=actions,
                                      notes=list(notes), errors=list(errors))
            path.write_text(report.render([value], apply=True, reclaim=True, rules_sha256='a' * 64))
            return path

        sample(1, 99 * GIB)
        sample(19, 4 * GIB)
        sample(20, 3 * GIB)
        sample(21, 2 * GIB, notes=('worktree skip sizes: 1 lower bound',))
        legacy = sample(22, None)
        legacy.write_text('\n'.join(line for line in legacy.read_text().splitlines()
                                    if not line.startswith('Managed agent-artifact bytes: ')))
        latest = sample(23, None, errors=('host unreachable',))
        receipts = {path: path.read_bytes() for path in copies.glob('*.md')}

        text = self.render()
        self.assertIn(latest.name, text)
        self.assertIn('| machost | ▄▄▄▄▄ (5 runs) | 63.00%', text)
        self.assertIn('## Managed agent-artifact bytes (30 days)', text)
        self.assertIn('| machost | 2026-10-23: unavailable | 2026-10-19 → 2026-10-20: 1 day covered, insufficient coverage for trend | 2 / 1 / 2 | no target |', text)
        self.assertEqual({path: path.read_bytes() for path in copies.glob('*.md')}, receipts)

    def managed_sample(self, day, size, *, policy='a', partial=False):
        entry = report.HostReport('server-a', before=usage(64), after=usage(63),
                                  actions=[row('', '/w/hold', 'skip', size, OPEN_PR, host='server-a')],
                                  notes=['worktree skip sizes: lower bound'] if partial else [])
        path = self.reports / f'{NOW - timedelta(days=day):%Y-%m-%d}-120000-000000-{"1" * 32}.md'
        path.write_text(report.render([entry], apply=True, reclaim=True, rules_sha256=policy * 64))

    def test_managed_target_scores_complete_observations(self):
        self.managed_sample(0, 100)
        for target, expected in [(80, '20 bytes over'), (120, '20 bytes under'),
                                 (100, 'at target'), (None, 'no target')]:
            with self.subTest(target=target):
                host = self.config['hosts']['server-a']
                host.pop('managed_bytes_target', None)
                if target is not None:
                    host['managed_bytes_target'] = target
                managed = self.render().split('## Managed agent-artifact bytes', 1)[1]
                self.assertIn(expected, self.host_row(managed, 'server-a'))

    def test_managed_partial_latest_does_not_score_the_target(self):
        self.managed_sample(1, 200)
        self.managed_sample(0, 50, partial=True)
        self.config['hosts']['server-a']['managed_bytes_target'] = 100
        managed = self.render().split('## Managed agent-artifact bytes', 1)[1]
        self.assertIn('100 bytes (latest observation incomplete)', self.host_row(managed, 'server-a'))

    def test_managed_trend_needs_thirty_days_under_the_same_rules(self):
        self.managed_sample(31, 200, policy='b')
        self.managed_sample(4, 150)
        self.managed_sample(0, 100)
        managed = self.render().split('## Managed agent-artifact bytes', 1)[1]
        host = self.host_row(managed, 'server-a')
        self.assertIn('4 days covered', host)
        self.assertNotIn('30-day trend', host)

        self.managed_sample(31, 200)
        managed = self.render().split('## Managed agent-artifact bytes', 1)[1]
        host = self.host_row(managed, 'server-a')
        self.assertIn('30-day trend: -100 bytes', host)
        self.assertIn('31 days covered', host)

    def test_disk_covers_the_last_thirty_apply_runs(self):
        cells = self.host_row(self.render(), 'a').split(' | ')
        self.assertIn('(30 runs)', cells[1])
        self.assertEqual(cells[2:5], ['72.00%', '43.00%', '72.00%'])

    def test_reclaimed_counts_only_rows_inside_those_runs(self):
        self.assertEqual(self.host_row(self.render(), 'a').split(' | ')[5], '2.00')

    def test_an_action_of_the_run_before_the_window_in_its_reports_second_is_not_counted(self):
        boundary = self.reports / f'2026-10-02-043000-000000-{"0" * 32}.md'
        boundary.rename(boundary.with_name(f'2026-10-02-043000-900000-{"0" * 32}.md'))
        self.log([row('2026-10-02T04:30:00.500000+00:00', '/same', 'archive and remove', 5 * GIB, tier='archive'),
                  row('2026-10-02T04:30:00.950000+00:00', '/after', 'archive and remove', GIB, tier='archive')])
        self.assertEqual(self.host_row(self.render(), 'a').split(' | ')[5], '3.00')

    def test_actions_after_the_newest_report_or_without_any_report_are_not_counted(self):
        self.log([row('2026-11-01T04:30:01+00:00', '/unreported', 'archive and remove', 4 * GIB, tier='archive')])
        self.assertEqual(self.host_row(self.render(), 'a').split(' | ')[5], '2.00')
        for path in report.paths(self.reports):
            path.unlink()
        self.assertEqual(self.host_row(self.render(), 'a').split(' | ')[5], '0.00')

    def test_a_window_without_an_earlier_report_says_its_start_is_the_log(self):
        self.assertNotIn('no earlier report', self.render())
        for path in report.paths(self.reports)[:3]:
            path.unlink()
        text = self.render()
        self.assertIn('no earlier report to start from', text)
        self.assertEqual(self.host_row(text, 'a').split(' | ')[5], '9.00')

    def test_pruned_window_excludes_older_actions(self):
        current = write_report(self.reports, 33, 73)
        text = fleet.write(self.config, NOW, run_report=current).read_text()

        self.assertEqual(len(report.paths(self.reports)), 30)
        self.assertIn('Reclaimed counts actions after 2026-10-05 04:30:00 UTC.', text)
        self.assertEqual(self.host_row(text, 'a').split(' | ')[5], '1.00')

    def test_held_is_the_current_state_by_reason_with_top_directories(self):
        text = self.render()
        cells = self.host_row(text, 'a').split(' | ')
        self.assertEqual(cells[6:8], ['3', '4.50'])
        section = text[text.index('### a'):text.index('### b')]
        self.assertIn(f'| {UNPUSHED} | 1 | 3.00 |', section)
        self.assertIn(f'| {OPEN_PR} | 2 | 1.50 |', section)
        top = [line.split(' | ')[0] for line in section.splitlines() if line.startswith('| /w/')]
        self.assertEqual(top, ['| /w/big', '| /w/pr', '| /w/small'])
        self.assertNotIn('/w/gone', text)
        self.assertNotIn('/w/released', text)

    def test_hosts_without_held_json_use_the_latest_log_row(self):
        self.assertIn(f'| /w/b | 2.00 | {OPEN_PR} |', self.render())

    def test_policy_summary_names_live_idle_days_roots_and_archive_counts(self):
        self.config['live'] = ['worktree']
        self.config['hosts']['a'] = dict(kind='posix', roots=['~/p', '~/q'], archive=['~/p/*/.scratch', dict(path='/tmp/*', days=9)])
        text = self.render()
        self.assertIn('Policy: live = worktree; worktree idle 7 days (1 once merged); archive idle 4 days', text)
        self.assertTrue(self.host_row(text, 'a').endswith(' | 2 | 2 | /tmp/* 9 days |'))

    def test_policy_summary_shows_the_wait_that_replaces_every_window(self):
        self.config['wait_period_days'] = 12
        text = self.render()
        self.assertIn('Policy: live = worktree, archive; worktree and archive idle 12 days '
                      '(wait_period_days replaces the tier, merged, archive entry and temp-folder windows).', text)
        self.assertNotIn('archive idle 4 days', text)

    def test_archive_overrides_are_marked_inactive_only_when_one_wait_replaces_them(self):
        self.config['hosts']['a'] = dict(kind='posix', roots=['~/p'], archive=[
            '~/plain', dict(path='/tmp/*', days=9), dict(path='/old/*', age_days=30)])
        self.assertTrue(self.host_row(self.render(), 'a').endswith(' | 1 | 3 | /tmp/* 9 days, /old/* 30 days |'))
        for wait in (12, 0):
            with self.subTest(wait=wait):
                self.config['wait_period_days'] = wait
                self.assertTrue(self.host_row(self.render(), 'a').endswith(
                    ' | 1 | 3 | /tmp/* 9 days (inactive), /old/* 30 days (inactive) |'))

    def test_only_apply_reclaim_reports_count(self):
        write_report(self.reports, 33, 1, reclaim=False)
        write_report(self.reports, 34, 2, apply=False)
        self.assertEqual(self.host_row(self.render(), 'a').split(' | ')[2], '72.00%')

    def test_an_unreadable_log_is_written_into_the_summary(self):
        (self.reports / 'reclaim-actions.jsonl').write_text('{not json\n')
        path = fleet.write(self.config, NOW)
        self.assertIn('Fleet summary unavailable: ', path.read_text())

    def test_write_replaces_one_file_that_is_not_a_run_report(self):
        first = fleet.write(self.config, NOW)
        second = fleet.write(self.config, NOW)
        self.assertEqual((first, second), (self.reports / 'fleet' / 'summary.md',) * 2)
        self.assertEqual(sorted(self.reports.glob('*.md')), report.paths(self.reports))
        self.assertEqual(sorted(path.name for path in (self.reports / 'fleet').iterdir()), ['summary.html', 'summary.md'])

    def test_a_writer_waits_while_another_host_renders_and_replaces(self):
        with (self.reports / 'fleet.lock').open('a') as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            writer = threading.Thread(target=fleet.write, args=(self.config, NOW))
            writer.start()
            writer.join(0.5)
            self.assertTrue(writer.is_alive())
            self.assertFalse((self.reports / 'fleet' / 'summary.md').exists())
        writer.join(10)
        self.assertFalse(writer.is_alive())
        self.assertTrue((self.reports / 'fleet' / 'summary.md').exists())

    def test_html_is_escaped_and_has_no_scripts(self):
        self.log([row('2026-11-01T04:00:00+00:00', '/<script>alert(1)</script>', 'skip', 1, OPEN_PR, host='b')])
        page = fleet.write(self.config, NOW).with_suffix('.html').read_text()
        self.assertIn('&lt;script&gt;', page)
        self.assertNotIn('<script>', page)
        self.assertIn('Waiting list', page)
        self.assertIn('Unassigned', page)
        self.assertIn('approval cannot override this hold', page)

    def test_weekly_runtime_and_approvals(self):
        with patch.object(fleet, 'datetime') as clock:
            clock.now.return_value = NOW
            fleet.event(self.reports, seconds=120)
            fleet.event(self.reports, approvals=3)
        text = self.render()
        self.assertIn('2.0 minutes of reclaim run time; 3 item approvals', text)

    def test_current_snapshot_replaces_old_approval_with_unsized_safety_hold(self):
        item = dict(tier='clone', path='/clone', action='would remove clone', bytes=1,
                    reason='preview', id='a' * 16, approval=True, rule='b.roots:/clone')
        entry = report.HostReport('b')
        entry.actions = [item]
        plan = self.reports / 'current.plan.json'
        reclaim.write_plan(plan, [entry], self.config.get('rules_sha256'))
        first = fleet.write(self.config, NOW, reports=[entry], plan=plan).read_text()
        command = f'python3 -m coldcleaner approve --report-dir {self.reports} {plan} ' + 'a' * 16
        self.assertIn(command, first)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(shlex.split(command)[3:] + ['--rules', str(FIXTURES / 'rules.toml')]), 0)
        approved = json.loads((self.reports / 'approvals.json').read_text())
        self.assertEqual(approved['a' * 16]['path'], '/clone')
        entry.actions = [dict(tier='clone', path='/clone', action='skip', bytes=0, reason='active lease')]
        second = fleet.write(self.config, NOW, reports=[entry]).read_text()
        self.assertIn('active lease', second)
        self.assertNotIn('python3 -m coldcleaner approve', second)
        entry.actions = []
        third = fleet.write(self.config, NOW, reports=[entry]).read_text()
        self.assertNotIn('/clone', third)

    def test_waiting_list_never_offers_approval_for_disabled_or_unverified_candidates(self):
        item = dict(tier='clone', path='/clone', action='would remove clone', bytes=1,
                    reason='preview', id='a' * 16, approval=True, rule='b.roots:/clone')
        plan = self.reports / 'current.plan.json'
        for live, policy in (([], 'matched'), (['clone'], 'outside'), (['clone'], 'unknown')):
            with self.subTest(live=live, policy=policy):
                self.config['live'] = live
                entry = report.HostReport('b', actions=[dict(item, local_policy=policy)])
                reclaim.write_plan(plan, [entry], self.config['rules_sha256'])
                text = fleet.write(self.config, NOW, reports=[entry], plan=plan).read_text()
                self.assertNotIn('coldcleaner approve', text)
                self.assertIn('Preview only' if not live else 'host-local policy', text)

    def test_older_scan_finishing_last_cannot_restore_approval(self):
        entry = report.HostReport('b')
        entry.actions = [dict(tier='clone', path='/clone', action='skip', bytes=0, reason='active lease')]
        fleet.write(self.config, NOW, reports=[entry], scanned={'b': '2026-11-12T11:00:00+00:00'})
        entry.actions = [dict(tier='clone', path='/clone', action='would remove clone', bytes=1,
                              reason='preview', id='a' * 16, approval=True)]
        page = fleet.write(self.config, NOW, reports=[entry], plan=self.reports / 'old.plan.json',
                           scanned={'b': '2026-11-12T10:00:00+00:00'}).read_text()
        self.assertIn('active lease', page)
        self.assertNotIn('python3 -m coldcleaner approve', page)

    def test_bad_history_does_not_hide_disk_trend(self):
        (self.reports / 'old.plan.json').write_text('{broken')
        (self.reports / 'storage-time.jsonl').write_text('{broken\n')
        text = fleet.write(self.config, NOW).read_text()
        self.assertIn('72.00%', text)
        self.assertIn('1 unreadable telemetry lines omitted', text)

    def test_empty_report_dir(self):
        empty = self.root / 'empty'
        empty.mkdir()
        self.config['report_dir'] = str(empty)
        self.assertIn('| server-a | no apply runs | n/a | n/a | n/a | 0.00 | 0 | 0.00 | 3 | 2 | none |', self.render())

    def test_every_configured_host_has_a_row_even_when_it_runs_its_own_nightly(self):
        text = self.render()
        self.assertNotIn('machost', self.config['reclaim_hosts'])
        self.assertIn('| machost | no apply runs |', text)
        self.assertNotIn('| winhost-wsl |', text)


class FleetCliCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.reports = self.root / 'reports'
        self.config = rules.load(FIXTURES / 'rules.toml')
        self.config.update(report_dir=str(self.reports), nas_root=str(self.root / 'nas'), reclaim_hosts=['a'])
        self.config['hosts']['a'] = dict(kind='posix', roots=['~/p'])

    def reclaim(self, apply=False):
        fake = lambda *args: SimpleNamespace(clones=lambda: None, worktrees=lambda: None, archives=lambda: None, unlisted=lambda: None)
        with patch.object(disk, 'measure', return_value=usage(20)), patch.object(protect, 'collect'), \
                patch.object(cli.reclaim, 'Reclaimer', side_effect=fake), patch.object(cli.report, 'announce'), \
                contextlib.redirect_stdout(io.StringIO()):
            return cli.run(self.config, [hosts.Host('a', 'posix')], apply=apply)

    def test_each_reclaim_run_updates_the_fleet_summary(self):
        self.assertEqual(self.reclaim(), 0)
        self.assertIn('| a | no apply runs |', (self.reports / 'fleet' / 'summary.md').read_text())
        self.assertEqual(self.reclaim(apply=True), 0)
        self.assertIn('| a | ▄ (1 runs) | 20.00% | 20.00% | 20.00% |', (self.reports / 'fleet' / 'summary.md').read_text())

    def test_a_fleet_write_failure_is_a_warning_not_a_run_failure(self):
        stderr = io.StringIO()
        with patch.object(cli.fleet, 'write', side_effect=OSError('disk full')), contextlib.redirect_stderr(stderr):
            self.assertEqual(self.reclaim(), 0)
        self.assertIn('coldcleaner: fleet summary not written: disk full', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
