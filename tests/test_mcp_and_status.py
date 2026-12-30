import contextlib
import csv
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from coldcleaner import cli, disk, fleet, hosts, mcp, reclaim_probe, report, rules, scan_cache, store, version
from tests import outside_git

outside_git.use()

ROOT = Path(__file__).resolve().parents[1]
WHEN = datetime(2026, 10, 30, 4, 30, 5, tzinfo=timezone.utc)
GIB = 1024**3


def _dir_snapshot(root: Path):
    items = {}
    if not root.exists():
        return items
    for path in sorted(root.rglob('*')):
        rel = path.relative_to(root).as_posix()
        st = path.lstat()
        items[rel] = (
            st.st_mode,
            st.st_size,
            st.st_mtime_ns,
            path.read_bytes() if path.is_file() else None,
        )
    return items


def _write_rules(root: Path, *, report_dir: Path, nas_root: Path | None = None, alert_pct: int = 80,
                 extra_hosts: str = '', drop_key: str | None = None) -> Path:
    lines = [
        f'alert_pct = {alert_pct}',
        'worktree_idle_days = 7',
        'archive_idle_days = 4',
        f'report_dir = {json.dumps(str(report_dir))}',
        'live = []',
        'already_compressed_extensions = [".zip"]',
    ]
    if nas_root is not None:
        lines.append(f'nas_root = {json.dumps(str(nas_root))}')
    else:
        lines.append('archive_before_delete = "off"')
    if drop_key is not None:
        lines = [line for line in lines if not line.startswith(drop_key + ' = ')]
    lines.extend([
        '',
        '[hosts."local"]',
        'kind = "posix"',
        'roots = []',
        'archive = []',
    ])
    if extra_hosts:
        lines.append(extra_hosts)
    path = root / 'rules.toml'
    path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return path


class StatusJsonTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.reports = self.root / 'reports'
        self.nas = self.root / 'nas'
        self.rules_path = _write_rules(self.root, report_dir=self.reports, nas_root=self.nas)
        self.enterContext(patch.dict(hosts.HOSTS, clear=True))

    def _run_cli(self, *argv, usage=None, describe='main @ abc1234'):
        out = io.StringIO()
        err = io.StringIO()
        measure_patch = (
            patch.object(disk, 'measure', side_effect=usage)
            if callable(usage) or isinstance(usage, Exception)
            else patch.object(disk, 'measure', return_value=usage or disk.Usage(100 * GIB, 40 * GIB, 40.0))
        )
        with measure_patch, patch.object(version, 'describe', return_value=describe), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_text_mode_backward_compatibility(self):
        code, out, err = self._run_cli('status', '--rules', str(self.rules_path), '--host', 'local',
                                       usage=disk.Usage(100, 80, 80.0), describe=None)
        self.assertEqual(code, 0)
        self.assertEqual(err, '')
        lines = out.splitlines()
        self.assertEqual(lines[0], f'local: {report.usage(disk.Usage(100, 80, 80.0))}  (at or above alert level 80%)')
        self.assertEqual(lines[1], 'Last report: none')

        code, out, _ = self._run_cli('status', '--rules', str(self.rules_path), '--host', 'local',
                                     usage=OSError('host down'), describe=None)
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines()[0], 'local: unavailable (host down)')

    def test_json_ok_local_and_missing_reports_is_strictly_readonly(self):
        before = _dir_snapshot(self.root)
        code, out, err = self._run_cli(
            'status', '--rules', str(self.rules_path), '--host', 'local', '--local', '--json',
            usage=disk.Usage(100 * GIB, 42 * GIB, 42.346),
        )
        self.assertEqual(code, 0, out + err)
        self.assertEqual(err, '')
        payload = json.loads(out)
        self.assertEqual(payload['schema_version'], 1)
        self.assertEqual(payload['status'], 'ok')
        self.assertEqual(payload['code'], 'main @ abc1234')
        self.assertEqual(payload['alert_pct'], 80)
        self.assertEqual(payload['report_dir'], str(self.reports))
        self.assertEqual(payload['report_count'], 0)
        self.assertIsNone(payload['last_report'])
        self.assertEqual(payload['attention'], [])
        self.assertEqual(payload['errors'], [])
        self.assertEqual(payload['hosts'], [{
            'name': 'local',
            'kind': 'posix',
            'local': True,
            'available': True,
            'disk_total_bytes': 100 * GIB,
            'disk_used_bytes': 42 * GIB,
            'disk_percent': 42.35,
            'at_or_above_alert': False,
            'attention': '',
            'error': None,
        }])
        self.assertEqual(_dir_snapshot(self.root), before)
        self.assertFalse(self.reports.exists())

    def test_json_includes_last_report_metadata_and_counts(self):
        sha = rules.load(self.rules_path)['rules_sha256']
        entry = report.HostReport('local', before=disk.Usage(100, 50, 50.0), after=disk.Usage(100, 40, 40.0))
        entry.actions = [
            dict(tier='archive', action='would remove', path='/tmp/a', bytes=100, reason='', category='scratch'),
            dict(tier='archive', action='would remove', path='/tmp/b', bytes=28, reason='', category='scratch'),
            dict(tier='worktree', action='skip', path='/tmp/c', bytes=500, reason='IN USE: open pull request'),
        ]
        with patch.object(report, 'datetime') as clock:
            clock.now.return_value = WHEN
            saved = report.write([entry], self.reports, apply=False, rules_sha256=sha, reclaim=True)
        before = _dir_snapshot(self.root)
        code, out, err = self._run_cli('status', '--rules', str(self.rules_path), '--host', 'local', '--json')
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload['report_count'], 1)
        self.assertEqual(payload['last_report'], {
            'path': str(saved),
            'readable': True,
            'written': '2026-10-30 04:30:05 UTC',
            'mode': 'dry-run',
            'rules_sha256': sha,
            'would_free_bytes': 128,
            'acted_bytes': None,
            'hosts': 1,
            'actions': 2,
            'skipped': 1,
            'attention': 0,
        })
        self.assertEqual(_dir_snapshot(self.root), before)

    def test_json_attention_on_disk_alert_and_incomplete_on_corrupt_reports(self):
        code, out, _ = self._run_cli(
            'status', '--rules', str(self.rules_path), '--host', 'local', '--json',
            usage=disk.Usage(100 * GIB, 85 * GIB, 85.0),
        )
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'attention')
        self.assertTrue(payload['hosts'][0]['at_or_above_alert'])
        self.assertIn('alert_pct 80%', payload['hosts'][0]['attention'])
        self.assertEqual(len(payload['attention']), 1)

        corrupt_cases = [
            ('invalid-utf8', b'# coldcleaner 2026-10-30 04:30:05 UTC\nMode: dry run.\n\xff\xfe\n'),
            ('empty', b''),
            ('headerless', b'not a valid coldcleaner report\n'),
            ('truncated-no-mode', b'# coldcleaner 2026-10-30 04:30:05 UTC\n\n## local\n'),
            ('invalid-timestamp', b'# coldcleaner 2026-99-99 04:30:05 UTC\nMode: dry run.\n'),
            ('unreadable-dir', None),
        ]
        for label, raw in corrupt_cases:
            with self.subTest(case=label):
                case_dir = self.root / f'corrupt-{label}'
                case_dir.mkdir()
                bad_report = case_dir / '2026-10-30.md'
                if raw is None:
                    bad_report.mkdir()
                else:
                    bad_report.write_bytes(raw)
                code, out, _ = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local',
                    '--report-dir', str(case_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 2, out)
                payload = json.loads(out)
                self.assertEqual(payload['status'], 'incomplete')
                self.assertFalse(payload['last_report']['readable'])
                self.assertTrue(payload['last_report']['error'])
                self.assertTrue(any('last report unreadable' in err for err in payload['errors']))

    def test_json_real_report_complete_and_post_mode_or_midline_truncations(self):
        sha = rules.load(self.rules_path)['rules_sha256']
        entry = report.HostReport(
            'local',
            before=disk.Usage(100 * GIB, 30 * GIB, 30.0),
            after=disk.Usage(100 * GIB, 30 * GIB, 30.0),
        )
        entry.actions = [
            dict(tier='archive', action='would remove', path='/tmp/a', bytes=128, reason='', category='scratch'),
        ]
        # 1. Complete report.write(...) output parses cleanly with readable=True, exit 0
        complete_dir = self.root / 'complete-report'
        with patch.object(report, 'datetime') as clock:
            clock.now.return_value = WHEN
            saved = report.write([entry], complete_dir, apply=False, rules_sha256=sha, reclaim=True)
        full_text = saved.read_text(encoding='utf-8')
        self.assertTrue(full_text.endswith('\n'))
        code, out, err = self._run_cli(
            'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
            '--report-dir', str(complete_dir), '--json',
            usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
        )
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'ok')
        self.assertTrue(payload['last_report']['readable'])
        self.assertEqual(payload['last_report']['hosts'], 1)
        self.assertEqual(payload['last_report']['would_free_bytes'], 128)
        self.assertEqual(payload['errors'], [])

        # Also verify clean 0-finding apply & dry-run reports parse with readable=True, exit 0
        for apply_flag in (False, True):
            with self.subTest(clean_apply=apply_flag):
                clean_dir = self.root / f'clean-zero-{apply_flag}'
                zero_entry = report.HostReport(
                    'local',
                    before=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                    after=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                with patch.object(report, 'datetime') as clock:
                    clock.now.return_value = WHEN
                    report.write([zero_entry], clean_dir, apply=apply_flag, rules_sha256=sha, reclaim=True)
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(clean_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 0, out + err)
                clean_payload = json.loads(out)
                self.assertEqual(clean_payload['status'], 'ok')
                self.assertTrue(clean_payload['last_report']['readable'])

        # 2. Truncated immediately after Mode: line -> readable=False, incomplete, exit 2
        mode_idx = full_text.index('Mode: ')
        mode_end = full_text.index('\n', mode_idx) + 1
        after_mode = full_text[:mode_end]
        # 3. Truncated mid-line at "Would fr" (no trailing newline) -> readable=False, incomplete, exit 2
        would_idx = full_text.index('Would free:')
        midline_would_fr = full_text[:would_idx + len('Would fr')]
        # 4. Truncated after "Would fr\n" (with trailing newline) -> readable=False, incomplete, exit 2
        newline_would_fr = midline_would_fr + '\n'
        # 5. Truncated after Would free line before Skipped/Largest tables -> readable=False, incomplete, exit 2
        would_end = full_text.index('\n', would_idx) + 1
        after_would_free = full_text[:would_end]
        # 6. Complete report stripped of trailing newline -> readable=False, incomplete, exit 2
        no_trailing_nl = full_text.rstrip('\n')

        for label, truncated_text in (
            ('after-mode', after_mode),
            ('midline-would-fr', midline_would_fr),
            ('newline-would-fr', newline_would_fr),
            ('after-would-free', after_would_free),
            ('no-trailing-newline', no_trailing_nl),
        ):
            with self.subTest(truncation=label):
                trunc_dir = self.root / f'trunc-{label}'
                trunc_dir.mkdir()
                (trunc_dir / '2099-01-01.md').write_text(truncated_text, encoding='utf-8')
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(trunc_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 2, f'{label}: {out + err}')
                t_payload = json.loads(out)
                self.assertEqual(t_payload['status'], 'incomplete')
                self.assertFalse(t_payload['last_report']['readable'])
                self.assertTrue(t_payload['last_report']['error'])
                self.assertTrue(any('last report unreadable' in e for e in t_payload['errors']))

    def test_json_multihost_apply_and_dry_run_truncated_between_hosts(self):
        config = rules.load(self.rules_path)
        sha = config['rules_sha256']
        for apply_flag in (True, False):
            with self.subTest(apply=apply_flag):
                host1 = report.HostReport(
                    'local',
                    before=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                    after=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                host2 = report.HostReport(
                    'remote',
                    before=disk.Usage(100 * GIB, 30 * GIB, 30.0),
                    after=disk.Usage(100 * GIB, 30 * GIB, 30.0),
                )
                host2.actions = [
                    dict(
                        tier='archive',
                        action='archive and remove' if apply_flag else 'would remove',
                        path='/srv/scratch/old-run',
                        bytes=256,
                        reason='',
                        category='scratch',
                    ),
                ]
                full_dir = self.root / f'multi-full-{apply_flag}'
                footer = cli.metrics_footer(config, [host1, host2] if apply_flag else ())
                with patch.object(report, 'datetime') as clock:
                    clock.now.return_value = WHEN
                    saved = report.write(
                        [host1, host2],
                        full_dir,
                        apply=apply_flag,
                        rules_sha256=sha,
                        reclaim=True,
                        footer=footer,
                    )
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(full_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 0, out + err)
                full_payload = json.loads(out)
                self.assertEqual(full_payload['status'], 'ok')
                self.assertTrue(full_payload['last_report']['readable'])
                self.assertEqual(full_payload['last_report']['hosts'], 2)
                if apply_flag:
                    self.assertEqual(full_payload['last_report']['acted_bytes'], 256)
                else:
                    self.assertEqual(full_payload['last_report']['would_free_bytes'], 256)

                # Truncate cleanly right before the second host's '## remote' heading (keeping trailing \n)
                full_text = saved.read_text(encoding='utf-8')
                cut_idx = full_text.index('## remote\n')
                truncated = full_text[:cut_idx]
                self.assertTrue(truncated.endswith('\n'))

                trunc_dir = self.root / f'multi-trunc-{apply_flag}'
                trunc_dir.mkdir()
                (trunc_dir / '2099-01-01.md').write_text(truncated, encoding='utf-8')
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(trunc_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 2, out + err)
                trunc_payload = json.loads(out)
                self.assertEqual(trunc_payload['status'], 'incomplete')
                self.assertFalse(trunc_payload['last_report']['readable'])
                self.assertTrue(trunc_payload['last_report']['error'])
                self.assertTrue(any('last report unreadable' in e for e in trunc_payload['errors']))

                # Also verify legacy format without Hosts: header is still caught when truncated before host 2
                if apply_flag:
                    legacy_trunc = '\n'.join(
                        line for line in truncated.split('\n') if not line.startswith(report.HOSTS_LINE)
                    )
                    legacy_dir = self.root / 'multi-legacy-trunc'
                    legacy_dir.mkdir()
                    (legacy_dir / '2099-01-01.md').write_text(legacy_trunc, encoding='utf-8')
                    code, out, err = self._run_cli(
                        'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                        '--report-dir', str(legacy_dir), '--json',
                        usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                    )
                    self.assertEqual(code, 2, out + err)
                    legacy_payload = json.loads(out)
                    self.assertEqual(legacy_payload['status'], 'incomplete')
                    self.assertFalse(legacy_payload['last_report']['readable'])
                    self.assertTrue(legacy_payload['errors'])

    def test_json_legacy_zero_finding_apply_without_footer_and_unreachable_host_truncation(self):
        sha = rules.load(self.rules_path)['rules_sha256']
        # 1. Complete legacy (no Hosts:) zero-finding apply report without optional footer -> ok / exit 0
        healthy = report.HostReport(
            'local',
            before=disk.Usage(100 * GIB, 20 * GIB, 20.0),
            after=disk.Usage(100 * GIB, 20 * GIB, 20.0),
        )
        legacy_src = self.root / 'legacy-zero-src'
        with patch.object(report, 'datetime') as clock:
            clock.now.return_value = WHEN
            saved = report.write([healthy], legacy_src, apply=True, rules_sha256=sha, reclaim=True)
        legacy_text = '\n'.join(
            line for line in saved.read_text(encoding='utf-8').split('\n')
            if not line.startswith(report.HOSTS_LINE)
        )
        legacy_dir = self.root / 'legacy-zero-apply'
        legacy_dir.mkdir()
        (legacy_dir / '2099-01-01.md').write_text(legacy_text, encoding='utf-8')
        code, out, err = self._run_cli(
            'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
            '--report-dir', str(legacy_dir), '--json',
            usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
        )
        self.assertEqual(code, 0, out + err)
        legacy_payload = json.loads(out)
        self.assertEqual(legacy_payload['status'], 'ok')
        self.assertTrue(legacy_payload['last_report']['readable'])
        self.assertEqual(legacy_payload['last_report']['mode'], 'apply')
        self.assertEqual(legacy_payload['last_report']['hosts'], 1)
        self.assertEqual(legacy_payload['last_report']['acted_bytes'], 0)
        self.assertEqual(legacy_payload['errors'], [])

        # 2. New-format two-host dry-run report where secondary is unreachable (absent from PREVIEWED):
        #    complete -> ok / exit 0; truncated before ## secondary -> incomplete / exit 2 via Hosts: header
        for with_attention in (True, False):
            with self.subTest(with_attention=with_attention):
                secondary = report.HostReport(
                    'secondary',
                    errors=['Host unreachable or disk measurement unavailable: ssh timed out'],
                    unreachable=True,
                    attention='host unreachable after retry; scan skipped' if with_attention else '',
                )
                unreach_dir = self.root / f'unreach-full-{with_attention}'
                with patch.object(report, 'datetime') as clock:
                    clock.now.return_value = WHEN
                    saved = report.write([healthy, secondary], unreach_dir, apply=False, rules_sha256=sha, reclaim=True)
                full_text = saved.read_text(encoding='utf-8')
                self.assertIn('Hosts: local, secondary\n', full_text)
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(unreach_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 0, out + err)
                full_payload = json.loads(out)
                self.assertEqual(full_payload['status'], 'ok')
                self.assertTrue(full_payload['last_report']['readable'])
                self.assertEqual(full_payload['last_report']['hosts'], 2)

                cut = full_text[:full_text.index('## secondary\n')]
                self.assertTrue(cut.endswith('\n'))
                trunc_dir = self.root / f'unreach-trunc-{with_attention}'
                trunc_dir.mkdir()
                (trunc_dir / '2099-01-01.md').write_text(cut, encoding='utf-8')
                code, out, err = self._run_cli(
                    'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
                    '--report-dir', str(trunc_dir), '--json',
                    usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
                )
                self.assertEqual(code, 2, out + err)
                trunc_payload = json.loads(out)
                self.assertEqual(trunc_payload['status'], 'incomplete')
                self.assertFalse(trunc_payload['last_report']['readable'])
                self.assertIn('secondary', trunc_payload['last_report']['error'])
                self.assertTrue(any('last report unreadable' in e for e in trunc_payload['errors']))

    def test_json_unicode_line_separator_in_filename_parses_cleanly(self):
        sha = rules.load(self.rules_path)['rules_sha256']
        entry = report.HostReport(
            'local',
            before=disk.Usage(100 * GIB, 20 * GIB, 20.0),
            after=disk.Usage(100 * GIB, 20 * GIB, 20.0),
        )
        entry.actions = [
            dict(tier='archive', action='would remove', path='/scratch/line\u2028separator', bytes=64, reason='', category='scratch'),
            dict(tier='archive', action='would remove', path='/scratch/para\u2029separator', bytes=64, reason='', category='scratch'),
        ]
        uni_dir = self.root / 'unicode-sep-report'
        with patch.object(report, 'datetime') as clock:
            clock.now.return_value = WHEN
            report.write([entry], uni_dir, apply=False, rules_sha256=sha, reclaim=True)
        code, out, err = self._run_cli(
            'status', '--rules', str(self.rules_path), '--host', 'local', '--local',
            '--report-dir', str(uni_dir), '--json',
            usage=disk.Usage(100 * GIB, 20 * GIB, 20.0),
        )
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'ok')
        self.assertTrue(payload['last_report']['readable'])
        self.assertEqual(payload['last_report']['actions'], 2)
        self.assertEqual(payload['last_report']['would_free_bytes'], 128)
        self.assertEqual(payload['errors'], [])

    def test_json_partial_and_total_host_outage_exit_codes(self):
        multi_rules = _write_rules(
            self.root / 'multi',
            report_dir=self.reports,
            nas_root=self.nas,
            extra_hosts='\n[hosts.remote]\nkind = "posix"\nssh = "remote.invalid"\nroots = []\narchive = []',
        ) if (self.root / 'multi').mkdir() or True else None

        def partial_measure(host):
            if host.name == 'remote':
                raise OSError('ssh unreachable')
            return disk.Usage(100 * GIB, 30 * GIB, 30.0)

        code, out, _ = self._run_cli('status', '--rules', str(multi_rules), '--json', usage=partial_measure)
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'attention')
        self.assertEqual([h['available'] for h in payload['hosts']], [True, False])
        self.assertEqual(payload['errors'], ['remote: ssh unreachable'])

        code, out, _ = self._run_cli('status', '--rules', str(multi_rules), '--json', usage=OSError('all down'))
        self.assertEqual(code, 2)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'incomplete')
        self.assertEqual(len(payload['errors']), 2)

    def test_json_refused_and_incomplete_errors(self):
        bad_dir = self.root / 'bad'
        bad_dir.mkdir()
        invalid_rules = _write_rules(bad_dir, report_dir=self.reports, nas_root=self.nas, drop_key='alert_pct')
        code, out, _ = self._run_cli('status', '--rules', str(invalid_rules), '--json')
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual((payload['schema_version'], payload['status']), (1, 'refused'))
        self.assertIn('alert_pct', payload['reason'])

        missing_rules = self.root / 'missing.toml'
        code, out, _ = self._run_cli('status', '--rules', str(missing_rules), '--json')
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)['status'], 'incomplete')

        for bad_args in (
            ['status', '--rules', str(self.rules_path), '--local', '--json'],
            ['status', '--rules', str(self.rules_path), '--local', '--host', 'missing', '--json'],
            ['status', '--rules', str(self.rules_path), '--host', 'missing', '--json'],
        ):
            with self.subTest(argv=bad_args):
                code, out, _ = self._run_cli(*bad_args)
                self.assertEqual(code, 2)
                payload = json.loads(out)
                self.assertEqual((payload['schema_version'], payload['status']), (1, 'incomplete'))

        proc = subprocess.run(
            [sys.executable, '-B', '-m', 'coldcleaner', 'status', '--json', '--bogus'],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertEqual(
            json.loads(proc.stdout),
            {'schema_version': 1, 'status': 'incomplete', 'reason': 'invalid arguments; see stderr'},
        )
        self.assertIn('unrecognized arguments: --bogus', proc.stderr)


class McpStdioTests(unittest.TestCase):
    EXPECTED_TOOLS = {
        'cleaner_status',
        'cleaner_top',
        'cleaner_find_archives',
        'cleaner_verify_archives',
        'cleaner_report_diff',
        'cleaner_metrics',
        'cleaner_leases',
        'cleaner_doctor',
        'cleaner_check_rules',
    }

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = self.root / 'home'
        self.home.mkdir()
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        self.nas = self.root / 'nas'
        self.nas.mkdir()
        self.rules_path = _write_rules(
            self.root,
            report_dir=self.reports,
            nas_root=self.nas,
            extra_hosts='\n[hosts.remote]\nkind = "posix"\nssh = "remote.invalid"\nroots = []\narchive = []',
        )
        self.enterContext(patch.dict(hosts.HOSTS, clear=True))
        self._seed_fixtures()

    def _seed_fixtures(self):
        sha = rules.load(self.rules_path)['rules_sha256']
        # 1. Report + fleet snapshot for status and top
        entry = report.HostReport('local', before=disk.Usage(100 * GIB, 50 * GIB, 50.0),
                                  after=disk.Usage(100 * GIB, 48 * GIB, 48.0))
        entry.actions = [
            dict(tier='worktree', action='would remove worktree', path='/srv/projects/demo/wt-big',
                 bytes=2000, reason='', approval=False),
            dict(tier='archive', action='would remove', path='/srv/projects/demo/.scratch',
                 bytes=500, reason='', category='scratch'),
        ]
        with patch.object(report, 'datetime') as clock:
            clock.now.return_value = WHEN
            report.write([entry], self.reports, apply=False, rules_sha256=sha, reclaim=True)
        (self.reports / 'fleet').mkdir(exist_ok=True)
        fleet.snapshot(self.reports, [entry], None, sha, {'local': '2026-10-30T04:30:05+00:00'})

        # 2. Archive index + manifests for find_archives and metrics
        arch_dir = self.nas / 'local' / '2026-10-29'
        arch_dir.mkdir(parents=True)
        arch1 = arch_dir / 'scratch-alpha.tar.zst'
        arch2 = arch_dir / 'scratch-beta.tar.zst'
        arch1.write_bytes(b'fake-archive-1')
        arch2.write_bytes(b'fake-archive-2')
        (arch_dir / 'scratch-alpha.files.txt').write_text('alpha/notes.txt\nalpha/report.csv\n', encoding='utf-8')
        (arch_dir / 'scratch-beta.files.txt').write_text('beta/output.log\n', encoding='utf-8')
        with (self.nas / 'INDEX.csv').open('w', newline='', encoding='utf-8') as stream:
            writer = csv.writer(stream)
            writer.writerow(store._COLUMNS)
            writer.writerow(['id001', '2026-10-29T00:00:00+00:00', 'local', '/srv/alpha', str(arch1), 1024, 512, 2, 'stored'])
            writer.writerow(['id002', '2026-10-29T01:00:00+00:00', 'local', '/srv/beta', str(arch2), 2048, 700, 1, 'restored'])

        # 3. Action log for metrics
        now_iso = datetime.now(timezone.utc).isoformat()
        (self.reports / 'reclaim-actions.jsonl').write_text(
            json.dumps(dict(
                at=now_iso, host='local', tier='archive', path='/srv/old',
                action='archive and remove', bytes=4096, reason='idle',
            )) + '\n',
            encoding='utf-8',
        )

        # 4. Lease registry under isolated HOME (1 active, 1 expired)
        lease_file = self.home / '.local' / 'state' / 'coldcleaner' / 'leases.json'
        lease_file.parent.mkdir(parents=True, exist_ok=True)
        lease_file.write_text(json.dumps({
            'schema_version': 1,
            'leases': {
                '/srv/active-work': {
                    'path': '/srv/active-work',
                    'expires_at': '2099-01-01T00:00:00Z',
                    'created_at': '2026-10-29T00:00:00Z',
                    'updated_at': '2026-10-29T00:00:00Z',
                    'ttl_seconds': 3600,
                    'reason': 'active build',
                },
                '/srv/expired-work': {
                    'path': '/srv/expired-work',
                    'expires_at': '2020-01-01T00:00:00Z',
                    'created_at': '2019-12-31T00:00:00Z',
                    'updated_at': '2019-12-31T00:00:00Z',
                    'ttl_seconds': 3600,
                    'reason': 'old build',
                },
            },
        }), encoding='utf-8')

    def _spawn_env(self, *, home=None, extra_path=None):
        target_home = self.home if home is None else Path(home)
        env = {k: v for k, v in os.environ.items() if k not in ('XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME')}
        env['HOME'] = str(target_home)
        env['XDG_CACHE_HOME'] = str(target_home / '.cache')
        env['XDG_CONFIG_HOME'] = str(target_home / '.config')
        env['XDG_STATE_HOME'] = str(target_home / '.local' / 'state')
        if extra_path is not None:
            env['PATH'] = str(extra_path) + os.pathsep + env.get('PATH', '')
        return env

    def _rpc_session(self, raw_lines, *, home=None, extra_path=None, rules_path=None):
        proc = subprocess.Popen(
            [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(rules_path or self.rules_path)],
            cwd=ROOT,
            env=self._spawn_env(home=home, extra_path=extra_path),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        payload = b''.join(
            line if isinstance(line, bytes) else (json.dumps(line) + '\n').encode('utf-8')
            for line in raw_lines
        )
        stdout, stderr = proc.communicate(payload, timeout=30)
        responses = [json.loads(line) for line in stdout.decode('utf-8').splitlines() if line.strip()]
        return proc.returncode, responses, stderr.decode('utf-8', errors='replace')

    def test_startup_rejects_missing_or_invalid_rules_on_stderr_only(self):
        missing = self.root / 'no-such-rules.toml'
        proc = subprocess.run(
            [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(missing)],
            cwd=ROOT, env=self._spawn_env(), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, '')
        self.assertIn(str(missing), proc.stderr)

        bad_dir = self.root / 'bad-mcp'
        bad_dir.mkdir()
        invalid = _write_rules(bad_dir, report_dir=self.reports, nas_root=self.nas, drop_key='alert_pct')
        proc = subprocess.run(
            [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(invalid)],
            cwd=ROOT, env=self._spawn_env(), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, '')
        self.assertIn('alert_pct', proc.stderr)

    def test_stdio_lifecycle_tools_list_and_all_five_tools_readonly(self):
        before_reports = _dir_snapshot(self.reports)
        before_nas = _dir_snapshot(self.nas)
        before_rules = self.rules_path.read_bytes()
        before_leases = _dir_snapshot(self.home / '.local' / 'state')

        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18'}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list'},
            {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {
                'name': 'cleaner_status', 'arguments': {'host': 'local', 'local': True},
            }},
            {'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {
                'name': 'cleaner_top', 'arguments': {'host': 'local', 'local': True, 'limit': 1},
            }},
            {'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {
                'name': 'cleaner_find_archives', 'arguments': {'query': 'notes.txt', 'limit': 10, 'no_cache': False},
            }},
            {'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {
                'name': 'cleaner_find_archives', 'arguments': {'query': 'notes.txt', 'limit': 10, 'no_cache': False},
            }},
            {'jsonrpc': '2.0', 'id': 8, 'method': 'tools/call', 'params': {
                'name': 'cleaner_find_archives', 'arguments': {'limit': 1, 'no_cache': True},
            }},
            {'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call', 'params': {
                'name': 'cleaner_metrics', 'arguments': {'no_cache': False},
            }},
            {'jsonrpc': '2.0', 'id': 10, 'method': 'tools/call', 'params': {
                'name': 'cleaner_metrics', 'arguments': {'no_cache': True},
            }},
            {'jsonrpc': '2.0', 'id': 11, 'method': 'tools/call', 'params': {
                'name': 'cleaner_leases', 'arguments': {},
            }},
            {'jsonrpc': '2.0', 'id': 12, 'method': 'tools/call', 'params': {
                'name': 'cleaner_leases', 'arguments': {'host': 'local'},
            }},
        ]
        code, responses, stderr = self._rpc_session(requests)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        # Notification produces no response, so 12 ids -> 12 responses
        self.assertEqual([r['id'] for r in responses], list(range(1, 13)))
        by_id = {r['id']: r for r in responses}

        # initialize
        init_res = by_id[1]['result']
        self.assertEqual(init_res['protocolVersion'], '2025-06-18')
        self.assertEqual(init_res['serverInfo']['name'], 'coldcleaner')
        self.assertEqual(init_res['serverInfo']['version'], version.number())
        self.assertIn('tools', init_res['capabilities'])

        # ping
        self.assertEqual(by_id[2]['result'], {})

        listed_tools = by_id[3]['result']['tools']
        names = {t['name'] for t in listed_tools}
        self.assertEqual(names, self.EXPECTED_TOOLS)
        self.assertEqual(len(listed_tools), 9)
        for tool in listed_tools:
            self.assertFalse(tool['inputSchema']['additionalProperties'])
            self.assertTrue(tool['annotations']['readOnlyHint'])
            self.assertFalse(tool['annotations']['destructiveHint'])
            self.assertNotIn('rules', tool['inputSchema']['properties'])
            self.assertNotIn('ssh', tool['inputSchema']['properties'])
            self.assertNotIn('apply', tool['inputSchema']['properties'])

        # 1. cleaner_status
        self.assertFalse(by_id[4]['result']['isError'])
        status_data = json.loads(by_id[4]['result']['content'][0]['text'])
        self.assertEqual(status_data['schema_version'], 1)
        self.assertIn(status_data['status'], ('ok', 'attention'))
        self.assertEqual(len(status_data['hosts']), 1)
        self.assertTrue(status_data['hosts'][0]['available'])
        self.assertTrue(status_data['hosts'][0]['local'])
        self.assertEqual(status_data['last_report']['mode'], 'dry-run')
        self.assertEqual(status_data['last_report']['would_free_bytes'], 2500)

        # 2. cleaner_top with limit=1
        self.assertFalse(by_id[5]['result']['isError'])
        top_data = json.loads(by_id[5]['result']['content'][0]['text'])
        self.assertEqual(top_data['schema_version'], 1)
        self.assertEqual(top_data['status'], 'ok')
        self.assertEqual(len(top_data['items']), 1)
        self.assertEqual(top_data['items'][0]['path'], '/srv/projects/demo/wt-big')
        self.assertEqual(top_data['total_items'], 2)
        self.assertTrue(top_data['truncated'])

        # 3. cleaner_find_archives (fresh home never creates cache; bypassed reports bypassed)
        self.assertFalse(by_id[6]['result']['isError'])
        find1 = json.loads(by_id[6]['result']['content'][0]['text'])
        self.assertEqual(find1['status'], 'ok')
        self.assertEqual(find1['query'], 'notes.txt')
        self.assertEqual([r['id'] for r in find1['records']], ['id001'])
        self.assertEqual(find1['records'][0]['matches'], ['alpha/notes.txt'])
        self.assertEqual(find1['scan_cache']['status'], 'ok')
        self.assertEqual(find1['scan_cache']['hits'], 0)
        self.assertGreater(find1['scan_cache']['misses'], 0)

        find2 = json.loads(by_id[7]['result']['content'][0]['text'])
        self.assertEqual(find2['scan_cache']['status'], 'ok')
        self.assertEqual(find2['scan_cache']['hits'], 0)

        find3 = json.loads(by_id[8]['result']['content'][0]['text'])
        self.assertEqual(find3['query'], '')
        self.assertEqual(len(find3['records']), 1)
        self.assertEqual(find3['total_records'], 2)
        self.assertTrue(find3['truncated'])
        self.assertEqual(find3['scan_cache']['status'], 'bypassed')

        # 4. cleaner_metrics (read-only cache vs bypassed)
        self.assertFalse(by_id[9]['result']['isError'])
        met1 = json.loads(by_id[9]['result']['content'][0]['text'])
        self.assertEqual(met1['status'], 'ok')
        self.assertEqual(met1['hosts']['local']['acted_bytes'], 4096)
        self.assertEqual(met1['hosts']['local']['restored'], 1)
        self.assertEqual(met1['scan_cache']['status'], 'ok')

        met2 = json.loads(by_id[10]['result']['content'][0]['text'])
        self.assertEqual(met2['scan_cache']['status'], 'bypassed')

        # 5. cleaner_leases (omits expired, lists active)
        for rid in (11, 12):
            self.assertFalse(by_id[rid]['result']['isError'])
            lease_data = json.loads(by_id[rid]['result']['content'][0]['text'])
            self.assertEqual(lease_data['status'], 'ok')
            self.assertEqual([item['path'] for item in lease_data['leases']], ['/srv/active-work'])
            self.assertEqual(lease_data['leases'][0]['reason'], 'active build')

        # Strictly read-only: rules, reports, nas_root, leases, AND ~/.cache untouched!
        self.assertEqual(_dir_snapshot(self.reports), before_reports)
        self.assertEqual(_dir_snapshot(self.nas), before_nas)
        self.assertEqual(self.rules_path.read_bytes(), before_rules)
        self.assertEqual(_dir_snapshot(self.home / '.local' / 'state'), before_leases)
        self.assertFalse((self.home / '.cache').exists())
        self.assertFalse((self.reports / 'storage-time.jsonl').exists())
        self.assertFalse((self.nas / '.index.lock').exists())

    def test_fresh_home_all_five_mcp_tools_create_zero_files_and_prewarmed_cache_hits_readonly(self):
        fresh_home = self.root / 'fresh-home'
        fresh_home.mkdir()
        before_reports = _dir_snapshot(self.reports)
        before_nas = _dir_snapshot(self.nas)

        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'cleaner_status', 'arguments': {'host': 'local', 'local': True}}},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'cleaner_top', 'arguments': {'host': 'local', 'local': True}}},
            {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'cleaner_find_archives', 'arguments': {'query': 'notes.txt'}}},
            {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {'name': 'cleaner_find_archives', 'arguments': {}}},
            {'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {'name': 'cleaner_metrics', 'arguments': {}}},
            {'jsonrpc': '2.0', 'id': 6, 'method': 'tools/call', 'params': {'name': 'cleaner_leases', 'arguments': {}}},
        ]
        code, responses, stderr = self._rpc_session(requests, home=fresh_home)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        self.assertEqual(len(responses), 6)
        for resp in responses:
            self.assertFalse(resp['result']['isError'], resp)
        # ZERO files or directories created anywhere in fresh $HOME or archive/report dirs!
        self.assertEqual(_dir_snapshot(fresh_home), {})
        self.assertEqual(_dir_snapshot(self.reports), before_reports)
        self.assertEqual(_dir_snapshot(self.nas), before_nas)

        # Now pre-warm the SQLite scan cache externally and verify MCP reads it strictly read-only with hits!
        cache_path = fresh_home / '.cache' / 'coldcleaner' / scan_cache.CACHE_FILENAME
        with scan_cache.session(path=cache_path, enabled=True) as cache:
            store.find('notes.txt', self.nas, use_cache=True, cache=cache)
        self.assertTrue(cache_path.is_file())
        before_cache_dir = _dir_snapshot(fresh_home / '.cache')

        warm_requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'cleaner_find_archives', 'arguments': {'query': 'notes.txt'}}},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'cleaner_metrics', 'arguments': {}}},
        ]
        code, responses, stderr = self._rpc_session(warm_requests, home=fresh_home)
        self.assertEqual(code, 0, stderr)
        find_payload = json.loads(responses[0]['result']['content'][0]['text'])
        metrics_payload = json.loads(responses[1]['result']['content'][0]['text'])
        self.assertEqual(find_payload['scan_cache']['status'], 'ok')
        self.assertGreater(find_payload['scan_cache']['hits'], 0)
        self.assertEqual(find_payload['scan_cache']['misses'], 0)
        self.assertEqual(metrics_payload['scan_cache']['status'], 'ok')
        self.assertGreater(metrics_payload['scan_cache']['hits'], 0)
        self.assertEqual(metrics_payload['scan_cache']['misses'], 0)
        # Cache file & directory are completely unchanged (no WAL/SHM created or modified)
        self.assertEqual(_dir_snapshot(fresh_home / '.cache'), before_cache_dir)

    def test_remote_ssh_status_probe_cannot_consume_pipelined_mcp_request(self):
        shim_dir = self.root / 'shim-bin'
        shim_dir.mkdir()
        captured_stdin = self.root / 'ssh-stdin.bin'
        captured_argv = self.root / 'ssh-argv.txt'
        ssh_shim = shim_dir / 'ssh'
        ssh_shim.write_text(
            '#!/bin/sh\n'
            f'printf "%s\\n" "$@" > {json.dumps(str(captured_argv))}\n'
            f'cat > {json.dumps(str(captured_stdin))}\n'
            'printf "Filesystem 1024-blocks Used Available Capacity Mounted on\\n"\n'
            'printf "/dev/vda1 100000 40000 60000 40%% /\\n"\n',
            encoding='utf-8',
        )
        ssh_shim.chmod(0o755)

        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
                'name': 'cleaner_status', 'arguments': {'host': 'remote'},
            }},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'},
        ]
        code, responses, stderr = self._rpc_session(requests, extra_path=shim_dir)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        self.assertEqual([r['id'] for r in responses], [1, 2])
        status_payload = json.loads(responses[0]['result']['content'][0]['text'])
        self.assertEqual(status_payload['status'], 'ok')
        self.assertEqual(status_payload['hosts'][0]['name'], 'remote')
        self.assertTrue(status_payload['hosts'][0]['available'])
        self.assertEqual(status_payload['hosts'][0]['disk_percent'], 40.0)
        self.assertEqual(responses[1], {'jsonrpc': '2.0', 'id': 2, 'result': {}})
        # SSH shim received EOF/DEVNULL stdin and -n flag, never consuming the pipelined ping!
        self.assertEqual(captured_stdin.read_bytes(), b'')
        self.assertIn('-n', captured_argv.read_text(encoding='utf-8').splitlines())

    def test_mcp_cleaner_status_flags_corrupt_latest_report(self):
        corrupt = self.reports / ('2099-01-01-000000-000000-' + ('0' * 32) + '.md')
        corrupt.write_bytes(b'# coldcleaner 2099-01-01 00:00:00 UTC\nMode: dry run.\n\xff\xfe\n')
        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
                'name': 'cleaner_status', 'arguments': {'host': 'local', 'local': True},
            }},
        ]
        code, responses, stderr = self._rpc_session(requests)
        self.assertEqual(code, 0, stderr)
        payload = json.loads(responses[0]['result']['content'][0]['text'])
        self.assertEqual(payload['status'], 'incomplete')
        self.assertFalse(payload['last_report']['readable'])
        self.assertTrue(payload['last_report']['error'])
        self.assertTrue(any('last report unreadable' in err for err in payload['errors']))

    def test_store_find_never_sees_provisional_rolled_back_archive_or_creates_lock(self):
        # 1. Missing or read-only archive store creates nothing
        missing_nas = self.root / 'missing-nas'
        self.assertEqual(store.find('sample', missing_nas, use_cache=False), [])
        self.assertEqual(store.list_records(missing_nas, use_cache=False), [])
        self.assertFalse(missing_nas.exists())

        ro_nas = self.root / 'ro-nas'
        ro_nas.mkdir()
        ro_nas.chmod(0o555)
        self.addCleanup(lambda: ro_nas.chmod(0o755))
        self.assertEqual(store.find('sample', ro_nas, use_cache=False), [])
        self.assertEqual(store.list_records(ro_nas, use_cache=False), [])
        self.assertFalse((ro_nas / '.index.lock').exists())

        # 2. Synchronized concurrent first-writer + rollback race
        race_nas = self.root / 'race-nas'
        race_nas.mkdir()
        src = self.root / 'src-item'
        src.mkdir()
        (src / 'sample.txt').write_text('payload\n', encoding='utf-8')

        writer_provisional_written = threading.Event()
        reader_saw_provisional = threading.Event()
        allow_writer_rollback = threading.Event()

        real_hosts_run = hosts.run
        real_read_index = store._read_index
        read_attempts = []

        def synchronized_hosts_run(host, script, *args, **kwargs):
            if 'exit 75' in script and 'rm -rf' in script:
                # Writer now holds LOCK_EX on .index.lock and has written provisional INDEX.csv!
                writer_provisional_written.set()
                self.assertTrue(allow_writer_rollback.wait(timeout=10), 'timed out waiting for reader probe')
                raise subprocess.CalledProcessError(75, ['bash', '-c', script], b'', b'')
            return real_hosts_run(host, script, *args, **kwargs)

        def synchronized_read_index(root, *args, **kwargs):
            # Only intercept the reader thread (which passes cache=active_cache), not writer's use_cache=False
            if kwargs.get('cache') is not None:
                read_attempts.append(len(read_attempts) + 1)
                if len(read_attempts) == 1:
                    # First attempt entered _run_under_read_lock before .index.lock existed;
                    # wait until writer creates .index.lock and writes provisional INDEX.csv!
                    self.assertTrue(writer_provisional_written.wait(timeout=10), 'writer never reached provisional write')
                    provisional = real_read_index(root, *args, **kwargs)
                    self.assertEqual(len(provisional), 1)
                    reader_saw_provisional.set()
                    return provisional
            return real_read_index(root, *args, **kwargs)

        writer_error = []
        reader_result = []

        def run_writer():
            try:
                store.archive(hosts.LOCAL, str(src), apply=True, nas_root=race_nas)
            except Exception as exc:
                writer_error.append(exc)

        def run_reader():
            reader_result.append(store.find('sample', race_nas, use_cache=False))

        with patch.object(hosts, 'run', side_effect=synchronized_hosts_run), \
                patch.object(store, '_read_index', side_effect=synchronized_read_index):
            t_reader = threading.Thread(target=run_reader)
            t_writer = threading.Thread(target=run_writer)
            t_reader.start()
            # Ensure reader enters unlocked attempt before writer starts creating .index.lock
            deadline = time.monotonic() + 5
            while not read_attempts and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(read_attempts, [1])
            t_writer.start()
            self.assertTrue(reader_saw_provisional.wait(timeout=10), 'reader did not read provisional index')
            # Give reader a brief moment to hit lock_path.exists() and block on LOCK_SH
            time.sleep(0.05)
            allow_writer_rollback.set()
            t_writer.join(timeout=15)
            t_reader.join(timeout=15)

        self.assertEqual(len(writer_error), 1)
        self.assertIsInstance(writer_error[0], RuntimeError)
        self.assertEqual(reader_result, [[]])
        self.assertGreaterEqual(len(read_attempts), 2)

    def test_real_subprocess_closed_stdout_pipe_exits_zero_without_traceback(self):
        proc = subprocess.Popen(
            [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(self.rules_path)],
            cwd=ROOT,
            env=self._spawn_env(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Close our read end of stdout BEFORE sending a request so writing hits real EPIPE
        proc.stdout.close()
        req = (json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}) + '\n').encode('utf-8')
        try:
            proc.stdin.write(req)
            proc.stdin.flush()
        except BrokenPipeError:
            pass
        proc.stdin.close()
        stderr = proc.stderr.read().decode('utf-8', errors='replace')
        proc.stderr.close()
        code = proc.wait(timeout=15)
        self.assertEqual(code, 0, f'expected clean exit 0 on broken pipe, got {code}; stderr={stderr!r}')
        self.assertEqual(stderr, '')

    def test_stdio_rejects_unknown_tools_extra_keys_bad_types_and_rules_override(self):
        cases = [
            # Unknown / mutating tool attempts
            (1, 'tools/call', {'name': 'reclaim', 'arguments': {'apply': True}}, -32602),
            (2, 'tools/call', {'name': 'cleaner_reclaim', 'arguments': {}}, -32602),
            (3, 'tools/call', {'name': 'restore', 'arguments': {'id': 'id001'}}, -32602),
            (4, 'tools/call', {'name': 'approve', 'arguments': {}}, -32602),
            (5, 'tools/call', {'name': 'lease_acquire', 'arguments': {'path': '/tmp'}}, -32602),
            # Rules / SSH override attempts
            (6, 'tools/call', {'name': 'cleaner_status', 'arguments': {'rules': '/etc/passwd'}}, -32602),
            (7, 'tools/call', {'name': 'cleaner_top', 'arguments': {'rules_path': '/tmp/evil.toml'}}, -32602),
            (8, 'tools/call', {'name': 'cleaner_leases', 'arguments': {'ssh': 'attacker@localhost'}}, -32602),
            (9, 'tools/call', {'name': 'cleaner_metrics', 'arguments': {'report_dir': '/tmp'}}, -32602),
            (10, 'tools/call', {'name': 'cleaner_find_archives', 'arguments': {'nas_root': '/'}}, -32602),
            # Invalid types & bounds
            (11, 'tools/call', {'name': 'cleaner_top', 'arguments': {'limit': 0}}, -32602),
            (12, 'tools/call', {'name': 'cleaner_top', 'arguments': {'limit': -5}}, -32602),
            (13, 'tools/call', {'name': 'cleaner_top', 'arguments': {'limit': mcp.MAX_LIMIT + 1}}, -32602),
            (14, 'tools/call', {'name': 'cleaner_top', 'arguments': {'limit': True}}, -32602),
            (15, 'tools/call', {'name': 'cleaner_top', 'arguments': {'limit': '10'}}, -32602),
            (16, 'tools/call', {'name': 'cleaner_status', 'arguments': {'local': True}}, -32602),
            (17, 'tools/call', {'name': 'cleaner_status', 'arguments': {'host': 'local', 'local': 'yes'}}, -32602),
            (18, 'tools/call', {'name': 'cleaner_status', 'arguments': {'host': 'user@localhost'}}, -32602),
            (19, 'tools/call', {'name': 'cleaner_status', 'arguments': {'host': '../escape'}}, -32602),
            (20, 'tools/call', {'name': 'cleaner_status', 'arguments': {'host': ''}}, -32602),
            (21, 'tools/call', {'name': 'cleaner_leases', 'arguments': {'host': '-oProxyCommand=id'}}, -32602),
            (22, 'tools/call', {'name': 'cleaner_find_archives', 'arguments': {'query': 123}}, -32602),
            (23, 'tools/call', {'name': 'cleaner_find_archives', 'arguments': {'query': 'bad\nquery'}}, -32602),
            (24, 'tools/call', {'name': 'cleaner_find_archives', 'arguments': {'query': 'x' * (mcp.MAX_QUERY_LENGTH + 1)}}, -32602),
            (25, 'tools/call', {'name': 'cleaner_metrics', 'arguments': {'no_cache': 1}}, -32602),
            (26, 'tools/call', {'name': 'cleaner_metrics', 'arguments': ['not-a-dict']}, -32602),
            # Unknown method
            (27, 'tools/delete', {}, -32601),
            # Non-dict params
            (28, 'tools/call', ['not-a-dict'], -32602),
        ]
        requests = [{'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params}
                    for rid, method, params, _ in cases]
        code, responses, stderr = self._rpc_session(requests)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        by_id = {r['id']: r for r in responses}
        for rid, _, _, expected_code in cases:
            with self.subTest(request_id=rid):
                self.assertIn('error', by_id[rid])
                self.assertEqual(by_id[rid]['error']['code'], expected_code)

    def test_unknown_configured_host_returns_tool_error_without_ssh(self):
        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {
                'name': 'cleaner_status', 'arguments': {'host': 'unconfigured-host'},
            }},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {
                'name': 'cleaner_leases', 'arguments': {'host': 'unconfigured-host'},
            }},
        ]
        code, responses, stderr = self._rpc_session(requests)
        self.assertEqual(code, 0, stderr)
        for resp in responses:
            self.assertTrue(resp['result']['isError'])
            err_body = json.loads(resp['result']['content'][0]['text'])
            self.assertIn('unknown host', err_body['error'])

    def test_malformed_json_invalid_utf8_and_oversized_frames_recover_cleanly(self):
        oversized = b'{"jsonrpc":"2.0","id":99,"method":"ping","pad":"' + (b'x' * (mcp.MAX_REQUEST_BYTES + 128)) + b'"}\n'
        raw_lines = [
            b'{malformed json\n',
            b'\xff\xfe\n',
            b'{"jsonrpc":"1.0","id":1,"method":"ping"}\n',
            b'[1, 2, 3]\n',
            oversized,
            {'jsonrpc': '2.0', 'id': 'ok-after-errors', 'method': 'ping'},
        ]
        code, responses, stderr = self._rpc_session(raw_lines)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(stderr, '')
        self.assertEqual(len(responses), 6)
        self.assertEqual(responses[0]['error']['code'], -32700)
        self.assertEqual(responses[1]['error']['code'], -32700)
        self.assertEqual(responses[2]['error']['code'], -32600)
        self.assertEqual(responses[3]['error']['code'], -32600)
        self.assertEqual(responses[4]['error']['code'], -32600)
        self.assertIn('maximum size', responses[4]['error']['message'])
        self.assertEqual(responses[5], {'jsonrpc': '2.0', 'id': 'ok-after-errors', 'result': {}})

    def test_bounded_output_truncation_keeps_valid_json(self):
        large = {
            'schema_version': 1,
            'status': 'ok',
            'items': [{'path': f'/srv/item-{i}', 'bytes': i * 100} for i in range(100)],
        }
        bounded = mcp._bound_json_text(large, 400)
        self.assertLessEqual(len(bounded.encode('utf-8')), 400)
        parsed = json.loads(bounded)
        self.assertTrue(parsed['truncated'])
        self.assertEqual(parsed['total_count'], 100)
        self.assertLess(len(parsed['items']), 100)

        tiny = mcp._bound_json_text({'blob': 'a' * 5000}, 120)
        self.assertLessEqual(len(tiny.encode('utf-8')), 120)
        parsed_tiny = json.loads(tiny)
        self.assertTrue(parsed_tiny['truncated'])

    def test_broken_pipe_exits_cleanly_without_traceback(self):
        class BrokenStdout:
            def write(self, data):
                raise BrokenPipeError('pipe closed')

            def flush(self):
                pass

        in_buf = io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        code = mcp.serve(self.rules_path, stdin=in_buf, stdout=BrokenStdout())
        self.assertEqual(code, 0)


if __name__ == '__main__':
    unittest.main()
