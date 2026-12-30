import contextlib
import io
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from coldcleaner import cli, hosts, reclaim_probe, report, top
from coldcleaner.disk import Usage


class ReportWriteCase(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'requires POSIX filename bytes')
    def test_write_preserves_undecodable_filename_and_unicode_as_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / os.fsdecode(b'scratch-\xff')).touch()
            (root / 'scratch-é').touch()
            entry = report.HostReport('offline-test')
            entry.actions = [dict(tier='archive', path=str(path), action='would archive and verify then remove',
                                  bytes=0, reason='') for path in root.iterdir()]

            saved = report.write([entry], root / 'reports')

            text = saved.read_bytes().decode('utf-8')
            self.assertIn(f'| archive | would archive and verify then remove | {root}/scratch-\\udcff | 0 |  |', text)
            self.assertIn(f'| archive | would archive and verify then remove | {root}/scratch-é | 0 |  |', text)
            self.assertEqual(list(saved.parent.iterdir()), [saved])

    def test_same_day_runs_keep_both_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            first = report.write([report.HostReport('first')], directory, apply=True)
            second = report.write([report.HostReport('second')], directory)
            self.assertNotEqual(first, second)
            self.assertIn('## first', first.read_text())
            self.assertIn('## second', second.read_text())

    def test_failed_write_preserves_previous_report_and_allows_retry(self):
        def partial_write(path, text, **kwargs):
            path.write_bytes(text[:12].encode(**kwargs))
            raise OSError('disk full')

        self.assertNotIn('## Manual fixes', report.render([report.HostReport('offline-test')]))
        for operation, failure in [('write_text', partial_write),
                                   ('replace', OSError('replacement denied'))]:
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                saved = root / '2026-10-29.md'
                saved.write_bytes(b'previous complete report\n')
                entry = report.HostReport('offline-test', errors=['new report marker'])
                with patch.object(report, 'datetime') as clock:
                    clock.now.return_value = datetime(2026, 10, 29, tzinfo=timezone.utc)
                    with patch.object(Path, operation, autospec=True, side_effect=failure):
                        with self.assertRaises(OSError):
                            report.write([entry], root, manual_notes=['Review Mac Messages attachments manually.'])
                    self.assertTrue(saved.is_file())
                    self.assertEqual(saved.read_bytes(), b'previous complete report\n')
                    self.assertEqual(list(root.iterdir()), [saved])

                    result = report.write([entry], root, manual_notes=['Review Mac Messages attachments manually.'])

                self.assertNotEqual(result, saved)
                self.assertEqual(saved.read_bytes(), b'previous complete report\n')
                text = result.read_text()
                self.assertIn('## offline-test', text)
                self.assertIn('- new report marker', text)
                self.assertTrue(text.endswith('- Review Mac Messages attachments manually.\n'))
                self.assertNotIn('previous complete report', text)
                self.assertEqual(set(root.iterdir()), {saved, result})


class NeedsPersonCase(unittest.TestCase):
    def test_held_worktrees_and_full_disks_lead_the_report(self):
        mac = report.HostReport('macos', attention='disk 88.00% is at or above alert_pct 80%')
        gib = 1024**3
        mac.actions = [
            dict(tier='worktree', path='/w/a', action='skip', bytes=3 * gib,
                 reason='UNIQUE: unpushed commits or incomplete origin proof: head abc is not on https://x'),
            dict(tier='worktree', path='/w/b', action='skip', bytes=1 * gib, reason='IN USE: open pull request'),
            dict(tier='worktree', path='/w/c', action='skip', bytes=9 * gib, reason='recent activity within 7 days'),
            dict(tier='archive', path='/w/d', action='skip', bytes=8 * gib, reason='IN USE: open pull request'),
        ]
        ops = report.HostReport('ops')
        ops.actions = [dict(tier='worktree', path='/w/e', action='skip', bytes=2 * gib,
                            reason='IN USE: uncommitted work or stashes')]

        text = report.render([mac, ops], apply=True)

        self.assertIn('## Needs a person', text)
        section = text[text.index('## Needs a person'):text.index('## macos')]
        self.assertIn('- macos: disk 88.00% is at or above alert_pct 80%', section)
        self.assertIn('| UNIQUE: unpushed commits or incomplete origin proof | 1 | 3.00 | push it, or point origin at the repo that has it |', section)
        self.assertIn('| IN USE: uncommitted work or stashes | 1 | 2.00 | commit or discard it |', section)
        self.assertIn('| IN USE: open pull request | 1 | 1.00 | merge or close the PR |', section)
        largest = [line for line in section.splitlines() if line.startswith('| macos |') or line.startswith('| ops |')]
        self.assertEqual([line.split(' | ')[1] for line in largest], ['/w/a', '/w/e', '/w/b'])
        self.assertNotIn('/w/c', section)
        self.assertNotIn('/w/d', section)

    def test_over_alert_host_states_how_much_used_space_is_in_managed_scope(self):
        gib = 1024**3
        mac = report.HostReport('macos', after=Usage(total=100 * gib, used=96 * gib, percent=96.0),
                                attention='disk 96.00% is at or above alert_pct 80%')
        mac.actions = [
            dict(tier='worktree', path='/w/a', action='skip', bytes=3 * gib, reason='IN USE: open pull request'),
            dict(tier='archive', path='/w/b', action='would archive and remove', bytes=1 * gib, reason=''),
            dict(tier='archive', path='/w/c', action='archive and remove', bytes=5 * gib, reason=''),
        ]
        ops = report.HostReport('ops', after=Usage(total=100 * gib, used=10 * gib, percent=10.0))
        ops.actions = [dict(tier='worktree', path='/w/e', action='skip', bytes=2 * gib, reason='IN USE: open pull request')]

        text = report.render([mac, ops], apply=True)

        self.assertIn("- Used 96.00 GiB; 4.00 GiB of it is in Coldcleaner's managed scope (listed archive paths, "
                      "worktrees and clones). The rest is outside Coldcleaner's scope.",
                      text[text.index('## macos'):text.index('## ops')])
        self.assertNotIn('managed scope', text[text.index('## ops'):])

    def test_managed_scope_counts_nested_rows_once_and_flags_partial_sizing(self):
        gib = 1024**3
        mac = report.HostReport('macos', after=Usage(total=100 * gib, used=96 * gib, percent=96.0),
                                attention='disk 96.00% is at or above alert_pct 80%')
        mac.actions = [
            dict(tier='archive', path='/s/old', action='archive and remove', bytes=5 * gib, reason=''),
            dict(tier='worktree', path='/s/old/w', action='skip', bytes=2 * gib, reason='IN USE: open pull request'),
            dict(tier='archive', path='/s/keep', action='skip', bytes=3 * gib, reason='recent activity'),
            dict(tier='worktree', path='/s/keep/w', action='skip', bytes=1 * gib, reason='IN USE: open pull request'),
        ]

        self.assertIn('; 3.00 GiB of it is in', report.render([mac]))

        mac.notes = ['worktree skip sizes: 1 are lower bounds (unreadable entries or the 600s cap)']
        text = report.render([mac])

        self.assertIn('; at least 3.00 GiB of it is in', text)
        self.assertIn('Sizing was incomplete, so part of the rest may also be in scope.', text)
        self.assertNotIn("The rest is outside Coldcleaner's scope.", text)

    def test_managed_scope_subtracts_later_removals_and_flags_unreadable_discovery(self):
        gib = 1024**3
        mac = report.HostReport('macos', after=Usage(total=100 * gib, used=96 * gib, percent=96.0),
                                attention='disk 96.00% is at or above alert_pct 80%')
        mac.actions = [
            dict(tier='clone', path='/r/repo', action='skip', bytes=10 * gib, reason='KEEP: only checkout'),
            dict(tier='archive', path='/r/repo/.scratch', action='archive and remove', bytes=8 * gib, reason=''),
        ]

        self.assertIn("; 2.00 GiB of it is in Coldcleaner's managed scope", report.render([mac], apply=True))

        mac.notes = ['Unreadable, skipped: /r/locked: Permission denied']

        self.assertIn('; at least 2.00 GiB of it is in', report.render([mac], apply=True))

    def test_overlapping_removal_keeps_held_and_freeable_bytes_apart(self):
        gone = dict(tier='archive', path='/w/tree/out', action='archive and remove', bytes=10, allocated_bytes=60, reason='')
        proposal = dict(tier='worktree', path='/w/tree', action='would remove worktree', bytes=50, allocated_bytes=200, reason='')
        limit = dict(proposal, action='skip', bytes=200, reason='deletion limit reached')
        unsized = dict(tier='worktree', path='/w/tree', action='skip', bytes=90, reason='deletion limit reached')
        for parent, held, ranked in ((proposal, 140, 40), (limit, 140, 140), (unsized, 80, 80)):
            with self.subTest(parent=parent):
                entry = report.HostReport('test', actions=[parent, gone])
                self.assertEqual(report.managed(entry), dict(bytes=held, coverage='complete'))
                self.assertEqual([size for _, size in top.candidates(entry.actions)], [ranked])
                self.assertEqual((entry.would_free, entry.acted_bytes), (50 if parent is proposal else 0, 10))

    def test_preview_names_linked_files_that_keep_space_after_removal(self):
        def proposal(path, kept, files, largest):
            return dict(tier='archive', path=path, action='would archive and remove', bytes=10, allocated_bytes=10 + kept, reason='',
                        category='scratch', linked_outside=dict(files=files, bytes=kept, largest=largest))
        usage = Usage(total=100, used=50, percent=50.0)
        entry = report.HostReport('test', before=usage, after=usage, actions=[
            proposal('/w/small', 70, 1, [dict(path='small/a|b', bytes=70, other_names=1)]),
            proposal('/w/large', 900, 7, [dict(path=f'large/{n}', bytes=160 - n, other_names=n + 1) for n in range(5)]),
            dict(tier='archive', path='/w/plain', action='would archive and remove', bytes=5, allocated_bytes=5, reason='')])

        with tempfile.TemporaryDirectory() as directory:
            path = report.write([entry], directory, reclaim=True)
            text = path.read_text()
            found = report.summarize_data(path)

        section = text.partition('### Space kept by links outside a proposal\n')[2].partition('\n###')[0]
        self.assertEqual([line for line in section.splitlines() if line.startswith('| /')], [
            '| /w/large | 900 | 7 | large/0: 160 bytes, 1 other name; large/1: 159 bytes, 2 other names; '
            'large/2: 158 bytes, 3 other names; large/3: 157 bytes, 4 other names; large/4: 156 bytes, 5 other names; 2 more |',
            '| /w/small | 70 | 1 | small/a\\|b: 70 bytes, 1 other name |'])
        self.assertEqual((found['readable'], found['actions'], found['would_free_bytes']), (True, 3, 25))
        entry.actions = entry.actions[2:]
        self.assertNotIn('Space kept by links', report.render([entry], reclaim=True))

    def preview(self, rows):
        def populate(host, config, live, protection, entry):
            return SimpleNamespace(clones=lambda: None, worktrees=lambda: None, unlisted=lambda: None,
                                   archives=lambda: entry.actions.extend(rows))

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(output), \
                patch.object(cli.version, 'describe', return_value='synthetic'), \
                patch.object(cli.disk, 'measure', return_value=Usage(100, 10, 10)), \
                patch.object(cli.protect, 'collect', return_value=SimpleNamespace(paths=[])), \
                patch.object(cli.reclaim, 'Reclaimer', side_effect=populate):
            config = dict(alert_pct=80, live=[], nas_root='/unused', report_dir=directory, no_cache=True)
            code = cli.run(config, [hosts.Host('offline-test', 'posix')])
            saved, = Path(directory).glob('*.plan.json')
            text = saved.with_name(saved.name.replace('.plan.json', '.md')).read_text()
        return code, [line for line in output.getvalue().splitlines() if 'as a precaution' in line], text

    def blocked_reason(self, **failures):
        names = ('t3_threads', 'codex_threads', 'claude_threads', 'cursor_threads', 'opencode_threads', 'antigravity_threads',
                 'windsurf_threads')
        with contextlib.ExitStack() as stack:
            for name in names:
                stack.enter_context(patch.object(reclaim_probe, name, side_effect=failures.get(name), return_value=None))
            return '; '.join(reclaim_probe.workspaces()['blocked'])

    def test_unreadable_agent_state_is_told_apart_from_busy_items_and_an_empty_scan(self):
        def skip(path, reason):
            return dict(tier='archive', path=path, action='skip', bytes=1, reason=reason)
        busy = [skip('/w/thread', 'Codex thread uses /w/thread'), skip('/w/process', 'running process uses /w/process'),
                skip('/w/new', 'recent activity within 7 days')]
        pull = skip('/w/pr', 'IN USE: open pull request')
        codex = ValueError('no state_*.sqlite in /synthetic/.codex')
        reason = self.blocked_reason(codex_threads=codex)
        both = self.blocked_reason(codex_threads=codex, claude_threads=OSError('denied'))
        warning = ('Held as a precaution — {}: {} state unreadable, so active use could not be checked. '
                   'The report gives the error.')
        for label, rows, expected in (
                ('empty', [], None),
                ('busy', [*busy, pull], None),
                ('blocked', [pull, skip('/w/a', reason), skip('/w/b', reason)], warning.format(2, 'Codex')),
                ('two agents', [skip('/w/a', both)], warning.format(1, 'Codex, Claude Code'))):
            with self.subTest(label):
                code, console, text = self.preview(rows)
                self.assertEqual(code, 0)
                self.assertEqual(console, [f'offline-test: {expected}'] if expected else [])
                self.assertEqual(text.count('Held as a precaution'), 1 if expected else 0)
                self.assertIn('Would free: 0.00 GiB (0 bytes)', text)
                for row in rows:
                    self.assertIn(row['reason'], text)

    def test_nothing_held_means_no_section(self):
        self.assertNotIn('## Needs a person', report.render([report.HostReport('ops')]))


class ReportNoiseCase(unittest.TestCase):
    def test_repeated_notes_collapse_to_count_and_first_five_paths(self):
        entry = report.HostReport('controller')
        entry.notes = [f'Not a repository, skipped: /backup/{n}: fatal: not a git repository' for n in range(37)]
        entry.notes += ['Unreadable, skipped: /locked/a: b: Permission denied', 'Unreadable, skipped: /locked/c: Permission denied',
                        'worktree skip sizes: 3 are lower bounds',
                        'IN USE: Codex state unreadable, protecting every candidate: OSError: one',
                        'IN USE: Claude Code state unreadable, protecting every candidate: OSError: two',
                        'T3 not installed', 'T3 not installed']

        lines = [line for line in report.render([entry], reclaim=True).splitlines() if line.startswith('- Note:')]

        self.assertEqual(lines, [
            '- Note: Not a repository, skipped: 37 paths, first 5: /backup/0: fatal: not a git repository; '
            '/backup/1: fatal: not a git repository; /backup/2: fatal: not a git repository; '
            '/backup/3: fatal: not a git repository; /backup/4: fatal: not a git repository',
            '- Note: Unreadable, skipped: 2 paths: /locked/a: b: Permission denied; /locked/c: Permission denied',
            '- Note: worktree skip sizes: 3 are lower bounds',
            '- Note: IN USE: Codex state unreadable, protecting every candidate: OSError: one',
            '- Note: IN USE: Claude Code state unreadable, protecting every candidate: OSError: two',
            '- Note: T3 not installed', '- Note: T3 not installed'])

    def test_header_separates_releasable_space_from_allocated_space(self):
        entry = report.HostReport('local', actions=[
            dict(tier='archive', path='/linked', action='would archive and remove', bytes=4096, allocated_bytes=4198400, reason=''),
            dict(tier='archive', path='/held', action='skip', bytes=8192, reason='recent activity within 7 days')])
        for apply, mode in ((False, 'dry-run'), (True, 'apply')):
            with self.subTest(apply=apply), tempfile.TemporaryDirectory() as directory:
                saved = report.write([entry], directory, apply=apply, reclaim=True)
                text = saved.read_text()
                header = text.partition('\n## ')[0]
                self.assertNotIn('Byte estimates are logical file sizes', header)
                self.assertRegex(header, r'(?m)^Sizes: proposed and completed removals, .* removing each path alone releases\. '
                                         r'Skipped, held, .* count all space allocated to the path\. '
                                         r'Windows sizes are estimated from logical file sizes\. ')
                self.assertIn('Would free: 0.00 GiB (4096 bytes)', text)
                self.assertIn('| recent activity within 7 days | 1 | 8192 |', text)
                summary = report.summarize_data(saved)
                self.assertEqual((summary['readable'], summary['mode']), (True, mode))
                self.assertEqual(report.dry_run_hosts(saved), set() if apply else {'local'})

    def test_reclaim_report_has_no_empty_legacy_github_table(self):
        text = report.render([report.HostReport('controller')], apply=True, reclaim=True)
        self.assertNotIn('Not on GitHub', text)
        self.assertNotIn('| Path | Verdict |', text)
