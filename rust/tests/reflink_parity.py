"""Differential dry runs on actual Git checkouts on the test filesystem."""
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing

from cli_parity import BIN, OLD, ROOT, git, old_tree


class ReflinkParity(unittest.TestCase):
    maxDiff = 6000

    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.base / 'home'
        self.home.mkdir()
        self.env = dict(os.environ, HOME=str(self.home), XDG_CONFIG_HOME=str(self.home / '.config'),
                        GIT_ALLOW_PROTOCOL='file', GIT_CONFIG_NOSYSTEM='1')
        self.root = self.base / 'work'
        self.one = self.root / 'primary'
        self.two = self.root / 'branch'
        self.one.mkdir(parents=True)
        git(self.one, 'init', '-q', '-b', 'main')
        for name in ['asset.bin', 'sub/deep', 'hard', 'unicode/δ 💾',
                     os.fsdecode(b'\xff-byte'), 'spaces and \nnewlines']:
            path = self.one / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(os.urandom(8192))
        (self.one / 'small').write_bytes(b'small')
        (self.one / 'link').symlink_to('asset.bin')
        git(self.one, 'add', '.')
        git(self.one, 'commit', '-qm', 'fixture')
        git(self.one, 'worktree', 'add', '-qb', 'fixture', str(self.two))
        (self.two / 'hard').unlink()
        (self.two / 'hard').hardlink_to(self.one / 'hard')
        self.rules = self.base / 'preview.toml'
        self.rules.write_text(f'''alert_pct = 95
worktree_idle_days = 7
archive_idle_days = 7
nas_root = "{self.base}/nas"
report_dir = "{self.base}/reports"
already_compressed_extensions = []
live = []
[hosts."local"]
kind = "posix"
roots = ["{self.root}"]
protected = ["{self.two}/sub"]
''')

    def compare(self, *args):
        results = []
        for command in ([sys.executable, '-B', '-m', 'coldcleaner'], [str(BIN)]):
            run = subprocess.run([*command, 'reflink', '--json', *args], cwd=ROOT,
                                 capture_output=True, timeout=45, env=self.env)
            self.assertIn(run.returncode, (0, 1, 2), run.stderr[-1500:])
            value = json.loads(run.stdout)
            self.assertEqual(value['schema_version'], 1)
            if 'mode' in value:
                self.assertEqual(value['mode'], 'dry-run')
                self.assertEqual(value['reclaimed_bytes'], 0)
            results.append((run.returncode, value))
        self.assertEqual(results[1], results[0])
        return results[0][1]

    def test_groups_hardlinks_and_byte_names(self):
        result = self.compare(self.root)
        self.assertEqual(result['worktree_groups'], 1)
        self.assertEqual(result['skipped']['symlink'], 2)
        if result['apply_supported']:
            self.assertEqual(result['skipped']['already_shared'], 1)
            self.assertEqual(result['candidate_files'], 5)
            self.assertEqual(result['reclaimable_bytes'], 40960)
        else:
            self.assertEqual(result['status'], 'unsupported')

    def test_files_with_other_links_are_held_separately_from_shared_inodes(self):
        (self.base / 'outside-one').hardlink_to(self.one / 'asset.bin')
        (self.base / 'outside-two').hardlink_to(self.two / 'sub/deep')
        result = self.compare(self.root)
        if result['apply_supported']:
            self.assertEqual(result['skipped']['already_shared'], 1)
            self.assertEqual(result['skipped']['hardlinked'], 2)
            self.assertEqual(result['candidate_files'], 3)
            self.assertEqual(result['reclaimable_bytes'], 24576)
        else:
            self.assertEqual(result['skipped']['unsupported_filesystem'], 6)

    def test_existing_reflink_or_unsupported_ioctl(self):
        source = self.one / 'asset.bin'
        target = self.two / 'asset.bin'
        if self.compare(self.root)['apply_supported']:
            target.unlink()
            with source.open('rb') as donor, target.open('xb') as clone:
                fcntl.ioctl(clone.fileno(), 0x40049409, donor.fileno())
                os.fsync(clone.fileno())
            result = self.compare(self.root)
            self.assertEqual(result['skipped']['already_shared'], 2)
            self.assertEqual(result['reclaimable_bytes'], 32768)
        else:
            self.assertEqual(self.compare(self.root)['skipped']['unsupported_filesystem'], 6)

    def test_dirty_writer_marker_and_special_file(self):
        (self.two / 'asset.bin').write_bytes(b'changed locally')
        (self.two / 'sub/.keep-local').touch()
        os.mkfifo(self.one / 'pipe')
        with (self.one / 'unicode/δ 💾').open('r+b'):
            result = self.compare(self.root, '--min-bytes=1')
        for category in ('protected', 'dirty', 'open_for_write', 'special_file'):
            self.assertGreater(result['skipped'][category], 0)

    def test_leases_markers_and_other_roots(self):
        marker = self.two / '.COLDcleaner-Lease'
        marker.write_text('2999-01-02T00:00:00Z')
        self.assertEqual(self.compare(self.root)['skipped'], {'leased': 1})
        marker.write_text('2000-01-02T00:00:00Z')
        self.assertEqual(self.compare(self.root)['worktrees_scanned'], 2)
        (self.two / '.cursor').mkdir()
        (self.two / '.cursor/session.lock').touch()
        self.assertEqual(self.compare(self.root)['skipped'], {'active_agent_session': 1})
        self.assertEqual(self.compare(self.one)['skipped'], {'outside_roots': 1})

    def test_registered_lease_and_malformed_registry(self):
        state = self.home / '.local/state/coldcleaner/leases.json'
        state.parent.mkdir(parents=True)
        path = str(self.one / 'sub')
        state.write_text(json.dumps({'schema_version': 1, 'leases': {
            path: {'path': path, 'expires_at': '2999-01-01T00:00:00Z'},
        }}))
        self.assertEqual(self.compare(self.root)['skipped'], {'leased': 1})
        state.write_text('{')
        self.assertEqual(self.compare(self.root)['skipped'], {'leased': 2})

    def test_workspace_activity_uses_database_wal_and_lock_not_extension_state(self):
        folder = self.home / '.config/Windsurf/User/workspaceStorage/entry'
        folder.mkdir(parents=True)
        (folder / 'workspace.json').write_text(json.dumps({'configuration': {'fsPath': str(self.two)}}))
        old_tree(folder)
        for name in ('state.vscdb', 'state.vscdb-wal', 'state.vscdb.lock'):
            with self.subTest(file=name):
                sidecar = folder / name
                sidecar.touch()
                if name.endswith('.lock'):
                    old_tree(folder)
                self.assertEqual(self.compare(self.root)['skipped'], {'active_agent_session': 1})
                sidecar.unlink()
        extension = folder / 'extension'
        extension.mkdir()
        (extension / 'private.json').write_text('unrelated extension data')
        (extension / 'link').symlink_to(self.one)
        self.assertEqual(self.compare(self.root)['worktree_groups'], 1)
        (folder / 'workspace.json').unlink()
        (folder / 'storage.lock').touch()
        self.assertIn('missing workspace.json', str(self.compare(self.root)['errors']))

    def test_open_multi_root_workspace_holds_members_and_rejects_unknown_folders(self):
        storage = self.home / '.config/Cursor/User/globalStorage/storage.json'
        storage.parent.mkdir(parents=True)
        project = self.home / 'project + book.code-workspace'
        project.write_text('\ufeff{ // two local roots\n"folders": [{"path":"../work/primary",},'
                           '{"uri":' + json.dumps(self.two.as_uri()) + '}, /* keep both */],'
                           '"settings":{"message":"// inside a string"},}')
        storage.write_text(json.dumps({'windowsState': {'openedWindows': [
            {'workspaceIdentifier': {'configURIPath': project.as_uri()}}]}}))
        old_tree(self.home)
        self.assertEqual(self.compare(self.root)['skipped'], {'active_agent_session': 2})
        project.write_text('{"folders":[{"name":"missing path"}]}')
        self.assertIn('malformed folder entry', str(self.compare(self.root)['errors']))
        project.write_text('{ /* unterminated')
        self.assertIn('unterminated block comment', str(self.compare(self.root)['errors']))
        project.unlink()
        self.assertIn('unreadable Cursor workspace file', str(self.compare(self.root)['errors']))
        storage.write_text(json.dumps({'windowsState': {'lastActiveWindow': {
            'workspace': {'configPath': str(project)}}}}))
        self.assertEqual(self.compare(self.root)['worktree_groups'], 1)

    def test_opencode_sandboxes_are_validated_and_share_the_project_timestamp(self):
        database = self.home / '.opencode/opencode.db'
        database.parent.mkdir()
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE project (worktree, sandboxes, time_updated, archived_at)')
            paths = json.dumps([str(self.two), self.one.as_uri()])
            db.execute('INSERT INTO project VALUES (?, ?, ?, NULL)', (str(self.home), paths, OLD))
            db.commit()
            self.assertEqual(self.compare(self.root)['worktree_groups'], 1)
            db.execute('UPDATE project SET time_updated=?', (time.time() * 1000,))
            db.commit()
            self.assertEqual(self.compare(self.root)['skipped'], {'active_agent_session': 2})
            db.execute("UPDATE project SET sandboxes='[42]'")
            db.commit()
            self.assertIn('unexpected OpenCode project.sandboxes value', str(self.compare(self.root)['errors']))
            db.execute('UPDATE project SET archived_at=1')
            db.commit()
            self.assertEqual(self.compare(self.root)['worktree_groups'], 1)

    def test_antigravity_unknown_status_remains_active_even_with_an_old_timestamp(self):
        database = self.home / '.gemini/antigravity/conversation_summaries.db'
        database.parent.mkdir(parents=True)
        with closing(sqlite3.connect(database)) as db:
            db.execute('CREATE TABLE conversation_summaries '
                       '(workspace_uris, last_modified_time, status, not_fully_idle, killed)')
            db.executemany('INSERT INTO conversation_summaries VALUES (?,?,?,?,?)', [
                (json.dumps([self.one.as_uri()]), OLD, 'new-state', 0, 0),
                (self.two.as_uri(), OLD, 'CASCADE_RUN_STATUS_DONE', 0, 0),
                (str(self.two), OLD, 'running', 1, 1)])
            db.commit()
        self.assertEqual(self.compare(self.root)['skipped'], {'active_agent_session': 1})

    def test_host_rules_and_positional_protection(self):
        self.assertEqual(self.compare('--rules', self.rules, '--host', 'local')['status'], 'refused')
        original = self.rules.read_text()
        self.rules.write_text(original.replace(f'roots = ["{self.root}"]', 'roots = []'))
        self.assertEqual(self.compare('--rules', self.rules, self.root)['skipped']['protected'], 1)
        self.rules.write_text(original.replace(f'protected = ["{self.two}/sub"]', 'protected = []'))
        result = self.compare('--rules', self.rules, '--host', 'local')
        self.assertEqual(result['host'], 'local')
        self.assertEqual(result['worktree_groups'], 1)
        result.pop('host')
        self.assertEqual(result, self.compare('--rules', self.rules, self.root))

    def test_expanded_roots_and_protected_paths(self):
        self.env.update(CC_TREE=str(self.root), CC_WORKTREE=self.two.name, CC_FOLDER='sub')
        rules = self.rules.read_text().replace(f'roots = ["{self.root}"]', 'roots = []')
        self.rules.write_text(rules.replace(f'{self.two}/sub', f'{self.root}/$CC_WORKTREE/${{CC_FOLDER}}'))
        result = self.compare('--rules', self.rules, '$CC_TREE')
        self.assertEqual(result['worktree_groups'], 1)
        self.assertEqual(result['skipped']['protected'], 1)

    def test_invalid_invocations_and_missing_root(self):
        self.assertEqual(self.compare(self.root / 'missing')['status'], 'incomplete')
        self.assertEqual(self.compare(self.root, '--host', 'local')['status'], 'incomplete')
        self.assertEqual(self.compare(self.root, '--min-bytes=-1')['status'], 'incomplete')


if __name__ == '__main__':
    unittest.main()
