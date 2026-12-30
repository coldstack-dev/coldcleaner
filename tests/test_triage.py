import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from coldcleaner import cli, fleet, reclaim, reclaim_probe, report, rules

GIB = 1024**3
STALE = 'IN USE: work is neither merged nor closed at this head'
DIRTY = 'IN USE: uncommitted work or stashes'
ABANDONED = f'ABANDONED: {DIRTY}; idle 30 days; approval required; whole tree and Git history go to a verified NAS copy'


class TriageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.reports = self.root / 'reports'
        (self.reports / 'fleet').mkdir(parents=True)
        self.config = self.root / 'rules.toml'
        self.config.write_text(
            f'alert_pct = 80\nworktree_idle_days = 7\narchive_idle_days = 4\n'
            f'nas_root = {json.dumps(str(self.root / "nas"))}\nreport_dir = {json.dumps(str(self.reports))}\n'
            'live = ["worktree", "archive"]\nalready_compressed_extensions = []\n[hosts.example]\nkind = "posix"\n'
        )
        self.sha = rules.load(self.config)['rules_sha256']
        self.stale = '/srv/example/projects/alpha/.worktrees/stale'
        self.old = '/srv/example/.t3/worktrees/beta/old'
        self.young = '/srv/example/.t3/worktrees/beta/young'
        entry = report.HostReport('example')
        entry.actions = [
            dict(tier='worktree', action='skip', path=self.stale, bytes=3 * GIB, reason=STALE, rule='r', idle_days=7),
            dict(tier='worktree', action='would archive abandoned worktree', path=self.old, bytes=GIB, reason=ABANDONED,
                 rule='r', idle_days=30, id='a' * 16, approval=True),
            dict(tier='worktree', action='would archive abandoned worktree', path=self.young, bytes=GIB, reason=ABANDONED,
                 rule='r', idle_days=30, id='b' * 16, approval=True),
            dict(tier='archive', action='would archive and remove', path='/srv/example/scratch', bytes=GIB, reason='',
                 rule='r', idle_days=4),
        ]
        now = datetime.now(timezone.utc)
        fleet.snapshot(self.reports, [entry], None, self.sha, {'example': now.isoformat()})
        stem = self.reports / f'{now:%Y-%m-%d-%H%M%S}-000000-{"0" * 32}'
        stem.with_suffix('.md').write_text(report.render([entry], rules_sha256=self.sha, reclaim=True))
        self.plan = reclaim.write_plan(stem.with_suffix('.plan.json'), [entry], self.sha)
        seen = dict(((self.stale, 100), (self.old, 60), (self.young, 5)))
        (self.reports / 'reclaim-actions.jsonl').write_text(''.join(
            json.dumps(dict(host='example', at=(now - timedelta(days=days)).isoformat(), tier='worktree', action='skip',
                            path=path, bytes=GIB, reason=STALE)) + '\n' for path, days in seen.items()))

    def triage(self, *args):
        result = subprocess.run([sys.executable, '-B', '-m', 'coldcleaner', 'triage', '--rules', str(self.config), *args],
                                capture_output=True, text=True, timeout=30)
        return result.returncode, result.stdout + result.stderr

    def approvals(self):
        path = self.reports / reclaim.APPROVALS
        return json.loads(path.read_text()) if path.exists() else {}

    def test_summary_groups_held_worktrees_by_reason_repo_and_age(self):
        code, output = self.triage()
        self.assertEqual(code, 0, output)
        self.assertIn('Held worktrees: 3 (5.00 GiB)', output)
        self.assertIn(f'      1     3.00 GiB  {STALE} (to release: {report.HELD[STALE]})', output)
        self.assertIn(f'      2     2.00 GiB  {DIRTY}', output)
        self.assertIn('      2     2.00 GiB  beta', output)
        self.assertIn('      1     3.00 GiB  alpha', output)
        self.assertIn('      1     1.00 GiB  under 7 days', output)
        self.assertIn('      1     3.00 GiB  90 days or more', output)
        oldest = output.split('Oldest 10:\n')[1].splitlines()
        self.assertEqual([line.split()[0] for line in oldest], ['100d', '60d', '5d'])
        self.assertNotIn('/srv/example/scratch', output)
        self.assertEqual(self.approvals(), {})

    def test_held_sizes_use_allocated_bytes_and_approval_uses_freeable_bytes(self):
        path = self.reports / fleet.SNAPSHOT
        state = json.loads(path.read_text())
        for row in state['example']['rows']:
            if row['path'] == self.old:
                row['allocated_bytes'] = 4 * GIB
        path.write_text(json.dumps(state))
        code, output = self.triage()
        self.assertEqual(code, 0, output)
        self.assertIn('Held worktrees: 3 (8.00 GiB)', output)
        self.assertIn(f'      2     5.00 GiB  {DIRTY}', output)
        code, output = self.triage('--archive-older-than', '30', '--dry-run')
        self.assertEqual(code, 0, output)
        self.assertIn(f"  {'a' * 16}    60d  1.00 GiB  example  {self.old}", output)

    def test_archive_older_than_lists_then_approves_only_old_abandoned_worktrees(self):
        code, output = self.triage('--archive-older-than', '30', '--dry-run')
        self.assertEqual(code, 0, output)
        self.assertIn('Would approve 1 abandoned worktrees', output)
        self.assertIn(self.old, output)
        self.assertNotIn(self.young, output.split('Would approve')[1])
        self.assertEqual(self.approvals(), {})
        code, output = self.triage('--archive-older-than', '30', '--apply')
        self.assertEqual(code, 0, output)
        self.assertIn('Approved 1 abandoned worktrees', output)
        approved = self.approvals()
        self.assertEqual(list(approved), ['a' * 16])
        self.assertEqual(approved['a' * 16]['path'], self.old)
        self.assertEqual(approved['a' * 16]['plan'], str(Path(self.plan).resolve()))

    def test_plans_under_other_rules_are_ignored_and_apply_needs_a_threshold(self):
        self.config.write_text(self.config.read_text().replace('alert_pct = 80', 'alert_pct = 81'))
        code, output = self.triage('--archive-older-than', '1')
        self.assertEqual(code, 0, output)
        self.assertIn('No abandoned worktrees in the current-rules plans match.', output)
        code, output = self.triage('--apply')
        self.assertNotEqual(code, 0)
        self.assertIn('--archive-older-than', output)
        self.assertEqual(self.approvals(), {})

    def test_interactive_requires_tty_and_previews_share_the_plan(self):
        code, output = self.triage('--interactive', '--apply')
        self.assertEqual(code, 2, output)
        self.assertIn('needs a terminal', output)
        code, output = self.triage('--interactive', '--json')
        self.assertEqual(code, 0, output)
        self.assertEqual([row['id'] for row in json.loads(output)['items']], ['a' * 16, 'b' * 16])
        code, output = self.triage('--interactive', '--dry-run')
        self.assertEqual(code, 0, output)
        self.assertIn('Hold, lease and session checks passed at scan time.', output)
        self.assertIn('Verified NAS copy required before removal', output)
        self.assertEqual(self.approvals(), {})

    def test_interactive_approval_keep_lease_and_quit_affect_only_chosen_items(self):
        data = json.loads(self.plan.read_text())
        folders = [self.root / name for name in ('approve', 'keep', 'lease', 'quit', 'untouched')]
        for path in folders:
            if path.name == 'lease':
                path.write_text('artifact')
            else:
                path.mkdir()
        data['items'] = [dict(data['items'][0], path=str(folder), id=f'{index:016x}')
                         for index, folder in enumerate(folders)]
        data['items'][2].update(tier='archive', reason='Copy to NAS')
        self.plan.write_text(json.dumps(data))
        command = ['triage', '--rules', str(self.config), '--interactive', '--apply']
        output = io.StringIO()
        with patch.object(sys.stdin, 'isatty', return_value=True), \
                patch('builtins.input', side_effect=['a', 'k', 'k', 'l', '4h', 'q']), \
                patch.dict(os.environ, HOME=str(self.root), USERPROFILE=str(self.root)), \
                contextlib.redirect_stdout(output):
            self.assertEqual(cli.main(command), 0, output.getvalue())
            self.assertEqual([lease['path'] for lease in reclaim_probe.lease_list()], [str(folders[2])])
        self.assertEqual([row['path'] for row in self.approvals().values()], [str(folders[0])])
        self.assertEqual([folder for folder in folders if (folder / '.keep-local').exists()], [folders[1]])
        self.assertIn('Use a lease to hold a file.', output.getvalue())
        self.assertTrue(all(path.exists() for path in folders))


if __name__ == '__main__':
    unittest.main()
