"""Tests for 2026 coding-agent session protection and the coldcleaner lease CLI."""
import contextlib
from contextlib import closing
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from coldcleaner import cli, hosts, locking, protect, reclaim, reclaim_probe, reflink, report, rules
from tests import outside_git

outside_git.use()


def _age_tree(root, days=30):
    old = time.time() - days * 86400
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            os.utime(os.path.join(base, name), (old, old), follow_symlinks=False)
    os.utime(root, (old, old))


class AgentProtectionAndLeaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / 'home'
        self.home.mkdir()
        self.env = patch.dict(
            os.environ,
            {
                'HOME': str(self.home),
                'XDG_CONFIG_HOME': str(self.home / '.config'),
                'XDG_DATA_HOME': str(self.home / '.local' / 'share'),
                'GIT_ALLOW_PROTOCOL': 'file',
                'GIT_CONFIG_NOSYSTEM': '1',
                'GIT_CONFIG_GLOBAL': os.devnull,
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.ref_mock = patch.object(reclaim_probe, 'references', return_value=[])
        self.ref_mock.start()
        self.addCleanup(self.ref_mock.stop)

    def _candidate(self, name='work', days=30):
        folder = self.home / 'projects' / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'data.txt').write_text('payload\n', encoding='utf-8')
        _age_tree(folder, days=days)
        return folder

    def _cli(self, *argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 2
        return code, out.getvalue(), err.getvalue()

    # ------------------------------------------------------------------
    # 1. 2026 Coding-Agent Session Protection
    # ------------------------------------------------------------------

    def test_cursor_open_window_workspace_and_lock_protect_directory(self):
        active = self._candidate('cursor-open')
        recent = self._candidate('cursor-recent')
        stale = self._candidate('cursor-stale')
        locked = self._candidate('cursor-locked')

        user_dir = self.home / '.config' / 'Cursor' / 'User'
        (user_dir / 'globalStorage').mkdir(parents=True)
        (user_dir / 'globalStorage' / 'storage.json').write_text(json.dumps({
            'windowsState': {
                'openedWindows': [{'folder': active.as_uri()}],
                'lastActiveWindow': {'folder': recent.as_uri()},
            },
        }), encoding='utf-8')

        ws_stale = user_dir / 'workspaceStorage' / 'hash-stale'
        ws_stale.mkdir(parents=True)
        ws_stale_json = ws_stale / 'workspace.json'
        ws_stale_json.write_text(json.dumps({'folder': stale.as_uri()}), encoding='utf-8')
        _age_tree(ws_stale, days=14)

        ws_locked = user_dir / 'workspaceStorage' / 'hash-locked'
        ws_locked.mkdir(parents=True)
        (ws_locked / 'workspace.json').write_text(json.dumps({'folder': locked.as_uri()}), encoding='utf-8')
        (ws_locked / 'state.vscdb.lock').write_text('', encoding='utf-8')
        _age_tree(ws_locked, days=14)

        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(active)) + '$'):
                reclaim_probe.guard(active, days=0)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(recent)) + '$'):
                reclaim_probe.guard(recent, days=7)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(locked)) + '$'):
                reclaim_probe.guard(locked, days=0)
            self.assertEqual(reclaim_probe.guard(stale, days=7)['files'], 1)

    def test_cursor_dotdir_sessions_and_malformed_state_fail_closed(self):
        target = self._candidate('cursor-agent')
        sessions = self.home / '.cursor' / 'sessions'
        sessions.mkdir(parents=True)
        session_file = sessions / 'run-1.json'
        session_file.write_text(json.dumps({'cwd': str(target), 'status': 'running'}), encoding='utf-8')

        with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(target)) + '$'):
            reclaim_probe.guard(target, days=0)

        # Malformed JSON must fail closed and protect every candidate.
        session_file.write_text('{broken', encoding='utf-8')
        other = self._candidate('other-dir')
        with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
            reclaim_probe.guard(other, days=7)

        # Symlink in Cursor state must also fail closed.
        session_file.unlink()
        (sessions / 'evil.json').symlink_to(other / 'data.txt')
        with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate: .*symlink'):
            reclaim_probe.guard(other, days=7)

    def test_opencode_sqlite_and_json_sessions_protect_active_workspaces(self):
        active = self._candidate('opencode-recent')
        archived = self._candidate('opencode-archived')
        idle = self._candidate('opencode-idle')
        ws_target = self._candidate('opencode-workspace')
        now_ms = int(time.time() * 1000)

        oc_dir = self.home / '.local' / 'share' / 'opencode'
        oc_dir.mkdir(parents=True)
        with closing(sqlite3.connect(oc_dir / 'opencode.db')) as db:
            db.executescript('''
                CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT NOT NULL, time_updated INTEGER NOT NULL, time_archived INTEGER);
                CREATE TABLE workspace(id TEXT PRIMARY KEY, directory TEXT, time_used INTEGER NOT NULL);
            ''')
            db.executemany(
                'INSERT INTO session VALUES(?,?,?,?)',
                [
                    ('s1', str(active), now_ms - 60_000, None),
                    ('s2', str(archived), now_ms - 60_000, now_ms),
                    ('s3', str(idle), now_ms - 20 * 86400 * 1000, None),
                ],
            )
            db.execute('INSERT INTO workspace VALUES(?,?,?)', ('w1', str(ws_target), now_ms - 60_000))
            db.commit()

        with self.assertRaisesRegex(ValueError, r'^OpenCode thread uses ' + re.escape(str(active)) + '$'):
            reclaim_probe.guard(active, days=7)
        with self.assertRaisesRegex(ValueError, r'^OpenCode thread uses ' + re.escape(str(ws_target)) + '$'):
            reclaim_probe.guard(ws_target, days=7)
        self.assertEqual(reclaim_probe.guard(archived, days=7)['files'], 1)
        self.assertEqual(reclaim_probe.guard(idle, days=7)['files'], 1)

        # Corrupt SQLite schema fails closed.
        (oc_dir / 'opencode.db').write_bytes(b'corrupt-db')
        with self.assertRaisesRegex(ValueError, r'^IN USE: OpenCode state unreadable, protecting every candidate:'):
            reclaim_probe.guard(idle, days=7)

    def test_antigravity_conversation_db_protects_live_and_recent_workspaces(self):
        running = self._candidate('ag running')
        recent = self._candidate('ag-recent')
        standalone = self._candidate('ag-standalone')
        t3_active = self._candidate('t3-active')
        killed = self._candidate('ag-killed')
        stale = self._candidate('ag-stale')

        now_iso = time.strftime('%Y-%m-%d %H:%M:%S.943382533+00:00', time.gmtime(time.time() - 300))
        old_iso = time.strftime('%Y-%m-%d %H:%M:%S+00:00', time.gmtime(time.time() - 20 * 86400))

        # Valid T3 userdata database (with an active T3 thread) alongside T3-hosted antigravity-acp.
        t3_dir = self.home / '.t3' / 'userdata'
        t3_dir.mkdir(parents=True)
        with closing(sqlite3.connect(t3_dir / 'statev2.sqlite')) as db:
            db.executescript('''
                CREATE TABLE orchestration_v2_projection_threads(thread_id, deleted_at, archived_at, payload_json);
                CREATE TABLE orchestration_v2_projection_runs(thread_id, status);
                CREATE TABLE projection_projects(project_id, workspace_root);
            ''')
            db.execute(
                'INSERT INTO orchestration_v2_projection_threads VALUES(?,NULL,NULL,?)',
                ('t1', json.dumps(dict(worktreePath=str(t3_active)))),
            )
            db.execute("INSERT INTO orchestration_v2_projection_runs VALUES('t1','running')")
            db.commit()

        # Standalone ~/.gemini/antigravity database.
        gemini_ag = self.home / '.gemini' / 'antigravity'
        gemini_ag.mkdir(parents=True)
        with closing(sqlite3.connect(gemini_ag / 'conversation_summaries.db')) as db:
            db.execute('''
                CREATE TABLE conversation_summaries(
                    conversation_id TEXT PRIMARY KEY,
                    workspace_uris TEXT NOT NULL,
                    last_modified_time DATETIME NOT NULL,
                    status TEXT NOT NULL,
                    not_fully_idle NUMERIC NOT NULL,
                    killed NUMERIC NOT NULL
                )
            ''')
            db.execute(
                'INSERT INTO conversation_summaries VALUES(?,?,?,?,?,?)',
                ('s0', json.dumps([standalone.as_uri()]), now_iso, 'CASCADE_RUN_STATUS_WAITING_FOR_USER', 1, 0),
            )
            db.commit()

        # T3-hosted antigravity-acp database.
        acp_dir = t3_dir / 'providers' / 'antigravity' / 'profile1' / 'antigravity-acp'
        acp_dir.mkdir(parents=True)
        with closing(sqlite3.connect(acp_dir / 'conversation_summaries.db')) as db:
            db.execute('''
                CREATE TABLE conversation_summaries(
                    conversation_id TEXT PRIMARY KEY,
                    workspace_uris TEXT NOT NULL,
                    last_modified_time DATETIME NOT NULL,
                    status TEXT NOT NULL,
                    not_fully_idle NUMERIC NOT NULL,
                    killed NUMERIC NOT NULL
                )
            ''')
            db.executemany(
                'INSERT INTO conversation_summaries VALUES(?,?,?,?,?,?)',
                [
                    ('c1', json.dumps([running.as_uri()]), old_iso, 'CASCADE_RUN_STATUS_RUNNING', 1, 0),
                    ('c2', json.dumps([recent.as_uri()]), now_iso, 'CASCADE_RUN_STATUS_IDLE', 0, 0),
                    ('c3', json.dumps([killed.as_uri()]), now_iso, 'CASCADE_RUN_STATUS_RUNNING', 1, 1),
                    ('c4', json.dumps([stale.as_uri()]), old_iso, 'CASCADE_RUN_STATUS_IDLE', 0, 0),
                    ('c5', json.dumps([stale.as_uri()]), '0001-01-01 00:00:00+00:00', 'CASCADE_RUN_STATUS_IDLE', 0, 0),
                ],
            )
            db.commit()

        with self.assertRaisesRegex(ValueError, r'^T3 thread uses ' + re.escape(str(t3_active)) + '$'):
            reclaim_probe.guard(t3_active, days=0)
        with self.assertRaisesRegex(ValueError, r'^Antigravity thread uses ' + re.escape(str(standalone)) + '$'):
            reclaim_probe.guard(standalone, days=0)
        with self.assertRaisesRegex(ValueError, r'^Antigravity thread uses ' + re.escape(str(running)) + '$'):
            reclaim_probe.guard(running, days=0)
        with self.assertRaisesRegex(ValueError, r'^Antigravity thread uses ' + re.escape(str(recent)) + '$'):
            reclaim_probe.guard(recent, days=7)
        self.assertEqual(reclaim_probe.guard(killed, days=7)['files'], 1)
        self.assertEqual(reclaim_probe.guard(stale, days=7)['files'], 1)

        # Corrupt DB fails closed.
        (acp_dir / 'conversation_summaries.db').write_bytes(b'not sqlite')
        with self.assertRaisesRegex(ValueError, r'^IN USE: Antigravity state unreadable, protecting every candidate:'):
            reclaim_probe.guard(stale, days=7)

    def test_windsurf_workspace_and_cascade_state_protect_directories(self):
        opened = self._candidate('windsurf-open')
        cascade_dir = self._candidate('windsurf-cascade')
        untouched = self._candidate('windsurf-untouched')

        user_dir = self.home / '.config' / 'Windsurf' / 'User'
        (user_dir / 'globalStorage').mkdir(parents=True)
        (user_dir / 'globalStorage' / 'storage.json').write_text(json.dumps({
            'windowsState': {'openedWindows': [{'folderUri': opened.as_uri()}]},
        }), encoding='utf-8')

        cascade = self.home / '.codeium' / 'windsurf' / 'cascade'
        cascade.mkdir(parents=True)
        (cascade / 'active.json').write_text(json.dumps({
            'workspace_uris': [cascade_dir.as_uri()],
            'status': 'active',
        }), encoding='utf-8')

        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Windsurf thread uses ' + re.escape(str(opened)) + '$'):
                reclaim_probe.guard(opened, days=0)
            with self.assertRaisesRegex(ValueError, r'^Windsurf thread uses ' + re.escape(str(cascade_dir)) + '$'):
                reclaim_probe.guard(cascade_dir, days=0)
            self.assertEqual(reclaim_probe.guard(untouched, days=7)['files'], 1)

    def test_in_directory_agent_lock_and_session_markers_protect_ancestors_and_descendants(self):
        future = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 3600))
        past = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 300))

        for dotdir, label in (
            ('.cursor', 'Cursor'),
            ('.opencode', 'OpenCode'),
            ('.antigravity', 'Antigravity'),
            ('.windsurf', 'Windsurf'),
            ('.t3', 'T3'),
        ):
            with self.subTest(agent=label):
                parent = self._candidate(f'in-dir-{label.lower()}')
                child = parent / 'cache-sub'
                child.mkdir()
                (child / 'item').write_text('v', encoding='utf-8')
                agent_dir = parent / dotdir
                agent_dir.mkdir()
                # Static rules/config inside agent dotdir must NOT falsely block cleanup.
                (agent_dir / 'rules.md').write_text('static\n', encoding='utf-8')
                _age_tree(parent, days=30)
                self.assertGreaterEqual(reclaim_probe.guard(parent, days=7)['files'], 1)

                # Live lock protects folder and descendants.
                lock_file = agent_dir / 'session.lock'
                lock_file.write_text('pid=12345\n', encoding='utf-8')
                _age_tree(parent, days=30)
                with self.assertRaisesRegex(ValueError, rf'^{re.escape(label)} active session lock:'):
                    reclaim_probe.guard(parent, days=7)
                with self.assertRaisesRegex(ValueError, rf'^{re.escape(label)} active session lock:'):
                    reclaim_probe.guard(child, days=7)
                lock_file.unlink()

                # Active JSON session marker protects until expiry, then allows cleanup.
                marker = agent_dir / 'active-session.json'
                marker.write_text(json.dumps({'expires_at': future}), encoding='utf-8')
                _age_tree(parent, days=30)
                with self.assertRaisesRegex(ValueError, rf'^{re.escape(label)} active session marker:'):
                    reclaim_probe.guard(parent, days=7)
                marker.write_text('{bad json', encoding='utf-8')
                _age_tree(parent, days=30)
                with self.assertRaisesRegex(ValueError, rf'^unreadable {re.escape(label)} session marker, protecting:'):
                    reclaim_probe.guard(parent, days=7)
                marker.write_text(json.dumps({'expires_at': past}), encoding='utf-8')
                _age_tree(parent, days=30)
                self.assertGreaterEqual(reclaim_probe.guard(parent, days=7)['files'], 1)

    def test_in_directory_agent_lock_inside_descendant_protects_parent(self):
        outer = self._candidate('outer-parent')
        nested = outer / 'workspace'
        (nested / '.opencode').mkdir(parents=True)
        (nested / '.opencode' / 'agent.lock').write_text('active\n', encoding='utf-8')
        _age_tree(outer, days=30)
        with self.assertRaisesRegex(ValueError, r'^OpenCode active session lock:'):
            reclaim_probe.guard(outer, days=7)

    # ------------------------------------------------------------------
    # 2. coldcleaner lease CLI (acquire, list, renew, release, expiry)
    # ------------------------------------------------------------------

    def test_lease_cli_acquire_list_renew_release_and_protection_hierarchy(self):
        parent = self._candidate('leased-parent')
        target = parent / 'worktree'
        target.mkdir()
        (target / 'file.txt').write_text('keep\n', encoding='utf-8')
        child = target / 'nested'
        child.mkdir()
        (child / 'deep.txt').write_text('keep\n', encoding='utf-8')
        sibling = parent / 'worktree-other'
        sibling.mkdir()
        (sibling / 'sib.txt').write_text('free\n', encoding='utf-8')
        _age_tree(parent, days=30)

        # Acquire via CLI with --json
        code, out, err = self._cli('lease', 'acquire', str(target), '--ttl', '2h30m', '--reason', 'active bench', '--json')
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload['status'], 'ok')
        self.assertEqual(payload['lease']['path'], str(target))
        self.assertEqual(payload['lease']['ttl_seconds'], 2 * 3600 + 30 * 60)
        self.assertEqual(payload['lease']['reason'], 'active bench')
        self.assertFalse(payload['lease']['renewed'])

        # Verify atomic write left no temp files and restricted permissions.
        state_file = self.home / '.local' / 'state' / 'coldcleaner' / 'leases.json'
        self.assertTrue(state_file.is_file())
        self.assertEqual(list(state_file.parent.glob('*.tmp')), [])

        # List shows active lease
        code, out, err = self._cli('lease', 'list', '--json')
        self.assertEqual(code, 0, out + err)
        listed = json.loads(out)
        self.assertEqual(len(listed['leases']), 1)
        self.assertEqual(listed['leases'][0]['path'], str(target))

        # Active lease protects exact path, descendants, and ancestors — NOT prefix-similar siblings!
        for protected_path in (target, child, parent):
            with self.subTest(path=protected_path.name):
                with self.assertRaisesRegex(ValueError, r'^leased until .*active bench'):
                    reclaim_probe.guard(protected_path, days=7)
        self.assertEqual(reclaim_probe.guard(sibling, days=7)['files'], 1)
        self.assertTrue(reflink._has_active_lease_above(str(child)))
        self.assertFalse(reflink._has_active_lease_above(str(sibling)))

        # Renew extends TTL and preserves created_at
        created_at = payload['lease']['created_at']
        code, out, err = self._cli('lease', 'renew', str(target), '--ttl', '6h', '--reason', 'extended bench', '--json')
        self.assertEqual(code, 0, out + err)
        renewed = json.loads(out)
        self.assertEqual(renewed['lease']['created_at'], created_at)
        self.assertEqual(renewed['lease']['ttl_seconds'], 6 * 3600)
        self.assertEqual(renewed['lease']['reason'], 'extended bench')
        self.assertTrue(renewed['lease']['renewed'])

        # Release removes lease and unblocks cleanup
        code, out, err = self._cli('lease', 'release', str(target), '--json')
        self.assertEqual(code, 0, out + err)
        self.assertTrue(json.loads(out)['released'])

        code, out, err = self._cli('lease', 'list', '--json')
        self.assertEqual(code, 0, out + err)
        self.assertEqual(json.loads(out)['leases'], [])

        self.assertGreaterEqual(reclaim_probe.guard(target, days=7)['files'], 1)
        self.assertFalse(reflink._has_active_lease_above(str(child)))

        # Releasing again fails cleanly with exit 1
        code, out, err = self._cli('lease', 'release', str(target))
        self.assertEqual(code, 1, out + err)
        self.assertIn('no lease found', out)

        # Renewing non-existent lease fails closed
        code, out, err = self._cli('lease', 'renew', str(target), '--ttl', '1h')
        self.assertNotEqual(code, 0)

    def test_expired_lease_is_auto_ignored_by_list_guard_and_reflink(self):
        target = self._candidate('expiring')
        now = time.time()
        reclaim_probe.lease_acquire(str(target), '1m', reason='short', now=now - 120)

        self.assertEqual(reclaim_probe.lease_list(now=now), [])
        self.assertEqual(reclaim_probe.guard(target, days=7)['files'], 1)
        self.assertFalse(reflink._has_active_lease_above(str(target), now=now))

        # CLI list reports no active leases
        code, out, err = self._cli('lease', 'list')
        self.assertEqual(code, 0, out + err)
        self.assertIn('no active leases', out)

    def test_lease_cli_rejects_symlinks_traversal_root_home_and_invalid_ttls(self):
        target = self._candidate('real-dir')
        link_target = self.home / 'projects' / 'sym-target'
        link_target.symlink_to(target, target_is_directory=True)
        link_parent = self.home / 'projects' / 'sym-parent'
        link_parent.symlink_to(target.parent, target_is_directory=True)

        bad_paths = [
            str(link_target),
            str(link_parent / 'real-dir'),
            str(target) + '/../real-dir',
            '../escape',
            '/',
            str(self.home),
            str(self.home / 'projects' / 'does-not-exist'),
            str(target) + '\x00hidden',
            '',
        ]
        for bad in bad_paths:
            with self.subTest(bad_path=bad):
                code, out, err = self._cli('lease', 'acquire', bad, '--ttl', '1h', '--json')
                self.assertNotEqual(code, 0, f'expected failure for path {bad!r}: {out} {err}')

        # Release also rejects symlinks and traversal
        for bad in (str(link_target), str(target) + '/../real-dir'):
            with self.subTest(release_bad=bad):
                code, out, err = self._cli('lease', 'release', bad, '--json')
                self.assertNotEqual(code, 0, f'expected release failure for {bad!r}')

        # Invalid TTLs fail closed cleanly
        bad_ttls = ['0', '0s', '0h', '-1h', '1.5h', '3600', '1y', '2mo', '1h2h', '', ' 1h', '1h ', 'abc', '9999999999w']
        for ttl in bad_ttls:
            with self.subTest(bad_ttl=ttl):
                code, out, err = self._cli('lease', 'acquire', str(target), '--ttl', ttl, '--json')
                self.assertNotEqual(code, 0, f'expected failure for ttl {ttl!r}: {out} {err}')

        # Multiline reason fails closed
        code, out, err = self._cli('lease', 'acquire', str(target), '--ttl', '1h', '--reason', 'line1\nline2', '--json')
        self.assertNotEqual(code, 0)

        # Nothing was written by failed calls
        self.assertEqual(reclaim_probe.lease_list(), [])

    def test_corrupt_or_symlinked_lease_registry_fails_closed(self):
        target = self._candidate('protected-on-corrupt')
        state_file = self.home / '.local' / 'state' / 'coldcleaner' / 'leases.json'
        state_file.parent.mkdir(parents=True)

        state_file.write_text('{corrupt json', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting:'):
            reclaim_probe.guard(target, days=7)
        self.assertTrue(reflink._has_active_lease_above(str(target)))

        state_file.unlink()
        decoy = self.root / 'decoy.json'
        decoy.write_text(json.dumps({'schema_version': 1, 'leases': {}}), encoding='utf-8')
        state_file.symlink_to(decoy)
        with self.assertRaisesRegex(ValueError, r'symlink in lease registry path'):
            reclaim_probe.guard(target, days=7)
        self.assertTrue(reflink._has_active_lease_above(str(target)))

    # ------------------------------------------------------------------
    # 3. End-to-End Reclaimer Integration
    # ------------------------------------------------------------------

    def test_reclaim_archive_respects_cli_lease_lifecycle_and_agent_session(self):
        nas = self.root / 'nas'
        nas.mkdir()
        reports = self.root / 'reports'
        scratch_leased = self._candidate('scratch-leased')
        scratch_agent = self._candidate('scratch-agent')

        # Host-local allowlist permits projects/*
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'projects')],
            'archive': [str(self.home / 'projects' / '*')],
        }), encoding='utf-8')

        # Acquire CLI lease on scratch_leased
        code, out, err = self._cli('lease', 'acquire', str(scratch_leased), '--ttl', '4h', '--reason', 'keep me')
        self.assertEqual(code, 0, out + err)

        # Active OpenCode session on scratch_agent
        oc_dir = self.home / '.local' / 'share' / 'opencode'
        oc_dir.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(oc_dir / 'opencode.db')) as db:
            db.execute('CREATE TABLE session(id TEXT PRIMARY KEY, directory TEXT NOT NULL, time_updated INTEGER NOT NULL, time_archived INTEGER)')
            db.execute('INSERT INTO session VALUES(?,?,?,?)', ('s1', str(scratch_agent), int(time.time() * 1000), None))
            db.commit()

        config = rules.load(Path(__file__).parent / 'fixtures' / 'rules.toml')
        host = hosts.Host('test', 'posix')
        config.update(
            nas_root=str(nas),
            report_dir=str(reports),
            worktree_idle_days=0,
            archive_idle_days=7,
            live=['archive'],
        )
        config['hosts']['test'] = dict(roots=[], archive=[str(self.home / 'projects' / '*')])

        def run_archive():
            entry = report.HostReport('test')
            protection = Mock()
            protection.reason.return_value = ''
            protection.batch.side_effect = lambda paths, **kw: dict.fromkeys(paths, '')
            engine = reclaim.Reclaimer(host, config, True, protection, entry)
            with patch.dict(hosts.HOSTS, {'test': host}), \
                 patch.object(reclaim, 'check_nas'), \
                 patch.object(protect, 'collect', return_value=protection), \
                 patch.object(reclaim, 'probe', side_effect=lambda h, op, **req: reclaim_probe.main(dict(operation=op, **req))):
                engine.archives()
            return {row['path']: (row['action'], row['reason']) for row in entry.actions}

        # First run: both leased and OpenCode-active paths are skipped and preserved
        rows = run_archive()
        self.assertEqual(rows[str(scratch_leased)][0], 'skip')
        self.assertIn('leased until', rows[str(scratch_leased)][1])
        self.assertEqual(rows[str(scratch_agent)][0], 'skip')
        self.assertIn('OpenCode thread uses', rows[str(scratch_agent)][1])
        self.assertTrue(scratch_leased.exists())
        self.assertTrue(scratch_agent.exists())

        # Release CLI lease -> scratch_leased is archived and removed, while scratch_agent stays protected
        code, out, err = self._cli('lease', 'release', str(scratch_leased))
        self.assertEqual(code, 0, out + err)

        rows2 = run_archive()
        self.assertEqual(rows2[str(scratch_leased)][0], 'archive and remove')
        self.assertFalse(scratch_leased.exists())
        self.assertEqual(rows2[str(scratch_agent)][0], 'skip')
        self.assertTrue(scratch_agent.exists())

    # ------------------------------------------------------------------
    # 4. Sol-med R1 Data-Safety P1 Regression Tests
    # ------------------------------------------------------------------

    def _make_reflink_worktrees(self, name='rf'):
        base = self.home / 'projects' / name
        base.mkdir(parents=True, exist_ok=True)
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
        }

        def run_git(repo, *args):
            subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True, env=git_env)

        main = base / 'repo-main'
        main.mkdir()
        run_git(main, 'init', '-q', '-b', 'main')
        (main / 'large.bin').write_bytes(b'A' * 8192)
        (main / 'sub').mkdir()
        (main / 'sub' / 'nested.bin').write_bytes(b'B' * 8192)
        run_git(main, 'add', '.')
        run_git(main, 'commit', '-qm', 'init')

        wt1 = base / 'repo-wt1'
        run_git(main, 'worktree', 'add', '-q', '-b', 'feat-1', str(wt1))
        return base, main, wt1

    def _fake_fidedupe(self, calls):
        def handler(src_fd, buf):
            src_off, src_len, _, _, _ = struct.unpack_from('=QQHHI', buf, 0)
            dst_fd, dst_off, _, _, _ = struct.unpack_from('=qQQiI', buf, 24)
            calls.append((src_fd, dst_fd, src_off, dst_off, src_len))
            struct.pack_into('=qQQiI', buf, 24, dst_fd, dst_off, src_len, reflink.FILE_DEDUPE_RANGE_SAME, 0)
        return handler

    def test_lease_1s_ttl_uses_ceiling_and_validates_target_after_lock(self):
        target = self._candidate('ttl-ceil')
        # Sub-second fractional timestamp near next second boundary: 1s TTL must NOT floor-round.
        t0 = 1700000000.95
        acq = reclaim_probe.lease_acquire(str(target), '1s', reason='brief', now=t0)
        self.assertEqual(acq['expires_at'], '2023-11-14T22:13:22Z')
        self.assertEqual(len(reclaim_probe.lease_list(now=t0 + 0.5)), 1)
        self.assertTrue(reflink._has_active_lease_above(str(target), now=t0 + 0.5))

        t1 = 1700000001.95
        ren = reclaim_probe.lease_renew(str(target), '1s', reason='extended', now=t1)
        self.assertEqual(ren['expires_at'], '2023-11-14T22:13:23Z')
        self.assertEqual(len(reclaim_probe.lease_list(now=t1 + 0.5)), 1)

        # Acquire must wait on the shared lock and re-validate existence AFTER lock acquisition.
        race_target = self._candidate('race-delete')
        acquired_holder = threading.Event()
        release_holder = threading.Event()
        errors = []

        def hold_shared_and_delete():
            with reclaim_probe._lease_registry_lock(shared=True):
                acquired_holder.set()
                release_holder.wait(timeout=5)
                for child in list(race_target.iterdir()):
                    child.unlink()
                race_target.rmdir()

        def try_acquire():
            try:
                reclaim_probe.lease_acquire(str(race_target), '1m')
            except Exception as exc:
                errors.append(exc)

        holder = threading.Thread(target=hold_shared_and_delete)
        holder.start()
        self.assertTrue(acquired_holder.wait(timeout=5))
        waiter = threading.Thread(target=try_acquire)
        waiter.start()
        time.sleep(0.05)
        self.assertTrue(waiter.is_alive(), 'lease_acquire should block while shared lock is held')
        release_holder.set()
        holder.join(timeout=5)
        waiter.join(timeout=5)
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn('does not exist', str(errors[0]))

    def test_shared_lease_lock_held_across_final_check_and_mutations(self):
        lock_file = self.home / '.local' / 'state' / 'coldcleaner' / 'leases.json.lock'

        def assert_shared_lock_held():
            self.assertTrue(lock_file.is_file(), 'lease lock file must exist during mutation')
            with lock_file.open('r+b') as stream:
                with self.assertRaises(BlockingIOError):
                    locking.lock(stream, shared=False, blocking=False)

        # 1) Archive/delete mutation holds shared lease lock across final check and delete.
        target_del = self._candidate('lock-del')
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'projects')],
            'archive': [str(self.home / 'projects' / '*')],
        }), encoding='utf-8')
        real_delete = reclaim_probe.delete
        del_checks = []

        def checked_delete(path):
            assert_shared_lock_held()
            del_checks.append(str(path))
            return real_delete(path)

        with patch.object(reclaim_probe, 'delete', side_effect=checked_delete):
            res = reclaim_probe.main(dict(operation='remove', path=str(target_del), days=7))
        self.assertEqual(res['removed'], str(target_del))
        self.assertEqual(len(del_checks), 1)
        self.assertFalse(target_del.exists())

        # 2) rebuild-remove holds shared lease lock across final check, rename, and delete.
        repo_dir = self.home / 'projects' / 'lock-rebuild'
        repo_dir.mkdir(parents=True)
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
        }
        subprocess.run(['git', '-C', str(repo_dir), 'init', '-q'], check=True, env=git_env)
        (repo_dir / 'pyproject.toml').write_text('[project]\nname = "x"\n', encoding='utf-8')
        (repo_dir / '.gitignore').write_text('.pytest_cache/\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(repo_dir), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(repo_dir), 'commit', '-qm', 'init'], check=True, env=git_env)
        cache_dir = repo_dir / '.pytest_cache'
        cache_dir.mkdir()
        (cache_dir / 'CACHEDIR.TAG').write_text('Signature: 8a477f597d28d172789f06886806bc55\n', encoding='utf-8')
        _age_tree(repo_dir, days=30)
        digest = reclaim_probe.guard(cache_dir, days=7, rebuild=str(repo_dir))['digest']
        rebuild_checks = []

        def checked_rebuild_delete(path):
            assert_shared_lock_held()
            rebuild_checks.append(str(path))
            return real_delete(path)

        with patch.object(reclaim_probe, 'delete', side_effect=checked_rebuild_delete):
            rb = reclaim_probe.main(dict(
                operation='rebuild-remove',
                path=str(cache_dir),
                checkout=str(repo_dir),
                days=7,
                digest=digest,
            ))
        self.assertEqual(rb['removed'], str(cache_dir))
        self.assertEqual(len(rebuild_checks), 1)
        self.assertFalse(cache_dir.exists())

        # 3) reflink replacement holds shared lease lock across final check and FIDEDUPERANGE ioctl.
        _, main, wt1 = self._make_reflink_worktrees('lock-reflink')
        donor = main / 'large.bin'
        dst = wt1 / 'large.bin'
        ioctl_checks = []
        base_ioctl = self._fake_fidedupe([])

        def checked_ioctl(src_fd, buf):
            assert_shared_lock_held()
            ioctl_checks.append(True)
            base_ioctl(src_fd, buf)

        with patch.object(reflink, '_fideduperange_ioctl', side_effect=checked_ioctl):
            deduped = reflink.reflink_replace(
                str(donor), str(dst), donor.lstat(), dst.lstat(), 'linux-fideduperange'
            )
        self.assertEqual(deduped, 8192)
        self.assertEqual(ioctl_checks, [True])

    def test_reflink_blocks_active_agent_sessions_markers_and_incomplete_discovery(self):
        base, main, wt1 = self._make_reflink_worktrees('agent-reflink')

        # 1) Active T3 thread on wt1 blocks reflink apply.
        t3_dir = self.home / '.t3' / 'userdata'
        t3_dir.mkdir(parents=True)
        with closing(sqlite3.connect(t3_dir / 'statev2.sqlite')) as db:
            db.executescript('''
                CREATE TABLE orchestration_v2_projection_threads(thread_id, deleted_at, archived_at, payload_json);
                CREATE TABLE orchestration_v2_projection_runs(thread_id, status);
                CREATE TABLE projection_projects(project_id, workspace_root);
            ''')
            db.execute(
                'INSERT INTO orchestration_v2_projection_threads VALUES(?,NULL,NULL,?)',
                ('t1', json.dumps(dict(worktreePath=str(wt1)))),
            )
            db.execute("INSERT INTO orchestration_v2_projection_runs VALUES('t1','running')")
            db.commit()

        calls = []
        with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(res['relinked_files'], 0)
        self.assertEqual(res['skipped'].get('active_agent_session'), 1)
        self.assertEqual(calls, [])

        # Clear T3 state -> Cursor open window on wt1 also blocks reflink.
        (t3_dir / 'statev2.sqlite').unlink()
        t3_dir.rmdir()
        cursor_storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        cursor_storage.parent.mkdir(parents=True)
        cursor_storage.write_text(json.dumps({
            'windowsState': {'openedWindows': [{'folder': wt1.as_uri()}]},
        }), encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_cursor = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res_cursor['relinked_files'], 0)
        self.assertEqual(res_cursor['skipped'].get('active_agent_session'), 1)
        self.assertEqual(calls, [])

        # Corrupt Cursor state -> session discovery incomplete must fail closed and refuse apply.
        cursor_storage.write_text('{corrupt', encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_err = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res_err['status'], 'incomplete')
        self.assertEqual(res_err['relinked_files'], 0)
        self.assertTrue(any('Cursor state unreadable' in err for err in res_err['errors']))
        self.assertEqual(calls, [])

        # Restore valid empty Cursor state, then test in-directory lock marker & streamed late session.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        marker_dir = wt1 / 'sub' / '.opencode'
        marker_dir.mkdir()
        (marker_dir / 'session.lock').write_text('pid=1\n', encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_marker = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res_marker['status'], 'ok')
        self.assertEqual(res_marker['relinked_files'], 1)
        self.assertEqual([c['target'] for c in res_marker['candidates']], [str(wt1 / 'large.bin')])
        self.assertGreaterEqual(res_marker['skipped'].get('active_agent_session', 0), 1)
        (marker_dir / 'session.lock').unlink()
        marker_dir.rmdir()

        # Streamed apply: late discovery failure during hashing aborts remaining apply fail-closed.
        calls.clear()
        real_hash = reflink._hash_file
        injected = []

        def corrupt_during_hash(path, st):
            digest = real_hash(path, st)
            if not injected and Path(path).resolve() == (wt1 / 'large.bin').resolve():
                cursor_storage.write_text('{broken-mid-apply', encoding='utf-8')
                injected.append(path)
            return digest

        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_hash_file', side_effect=corrupt_during_hash), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_late = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(len(injected), 1)
        self.assertEqual(res_late['status'], 'incomplete')
        self.assertEqual(res_late['relinked_files'], 0)
        self.assertEqual(calls, [])
        self.assertTrue(any('Cursor state unreadable' in err for err in res_late['errors']))

        # Standalone remote reflink runner bootstrap executes cleanly without coldcleaner on sys.path.
        cursor_storage.write_text(json.dumps({
            'windowsState': {'openedWindows': [{'folder': wt1.as_uri()}]},
        }), encoding='utf-8')
        remote = hosts.Host('remote-linux', 'posix', ssh='example.invalid')
        captured_source = {}

        def fake_python_run(host, source, payload, timeout=1800):
            captured_source['source'] = source
            captured_source['payload'] = payload
            run = subprocess.run(
                [sys.executable, '-I', '-c', 'import sys,json;exec(json.loads(sys.stdin.buffer.readline()))'],
                input=hosts.python_payload(source, payload),
                capture_output=True,
                env=dict(os.environ, HOME=str(self.home), XDG_CONFIG_HOME=str(self.home / '.config')),
                timeout=30,
            )
            self.assertEqual(run.returncode, 0, run.stderr.decode('utf-8', 'replace'))
            return run

        with patch.object(hosts, 'python_run', side_effect=fake_python_run):
            remote_res = reflink.run_host(remote, [str(base)], apply=False)
        self.assertIn('skipped', remote_res)
        self.assertEqual(remote_res['skipped'].get('active_agent_session'), 1)
        self.assertEqual(remote_res['candidate_files'], 0)

    def test_duplicate_key_json_permission_error_and_symlink_lock_fail_closed(self):
        target = self._candidate('strict-lease-reader')
        state_file = self.home / '.local' / 'state' / 'coldcleaner' / 'leases.json'
        state_file.parent.mkdir(parents=True)

        # Duplicate top-level "leases" key attempting to shadow an active lease with {}.
        future = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 3600))
        dup_payload = (
            '{"schema_version": 1, "leases": {'
            + json.dumps(str(target))
            + ': {"path": '
            + json.dumps(str(target))
            + ', "expires_at": '
            + json.dumps(future)
            + '}}, "leases": {}}'
        )
        state_file.write_text(dup_payload, encoding='utf-8')
        with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting: .*duplicate key'):
            reclaim_probe.guard(target, days=7)
        self.assertTrue(reflink._has_active_lease_above(str(target)))

        # Duplicate nested key inside a lease record also fails closed.
        dup_nested = (
            '{"schema_version": 1, "leases": {'
            + json.dumps(str(target))
            + ': {"path": '
            + json.dumps(str(target))
            + ', "expires_at": '
            + json.dumps(future)
            + ', "expires_at": "2020-01-01T00:00:00Z"}}}'
        )
        state_file.write_text(dup_nested, encoding='utf-8')
        with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting: .*duplicate key'):
            reclaim_probe.guard(target, days=7)
        self.assertTrue(reflink._has_active_lease_above(str(target)))

        # PermissionError on registry or its parent dir MUST fail closed (never treated as absent!).
        state_file.write_text(json.dumps({'schema_version': 1, 'leases': {}}), encoding='utf-8')
        if os.name != 'nt' and os.geteuid() != 0:
            os.chmod(state_file.parent, 0o000)
            try:
                with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting:'):
                    reclaim_probe.guard(target, days=7)
                self.assertTrue(reflink._has_active_lease_above(str(target)))
            finally:
                os.chmod(state_file.parent, 0o700)

            os.chmod(state_file, 0o000)
            try:
                with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting:'):
                    reclaim_probe.guard(target, days=7)
                self.assertTrue(reflink._has_active_lease_above(str(target)))
            finally:
                os.chmod(state_file, 0o600)
        else:
            with patch.object(os, 'open', side_effect=PermissionError(13, 'Permission denied')):
                with self.assertRaisesRegex(ValueError, r'^unreadable lease registry, protecting:'):
                    reclaim_probe.guard(target, days=7)
                self.assertTrue(reflink._has_active_lease_above(str(target)))

        # Symlinked lock file (including dangling symlink) rejected via O_NOFOLLOW.
        state_file.unlink()
        lock_path = state_file.with_name(state_file.name + '.lock')
        lock_path.symlink_to(self.root / 'dangling-target')
        with self.assertRaisesRegex(ValueError, r'unsafe symlink lease lock'):
            reclaim_probe.lease_acquire(str(target), '1h')
        with self.assertRaisesRegex(ValueError, r'unsafe symlink lease lock'):
            with reclaim_probe._lease_registry_lock(shared=True):
                pass
        lock_path.unlink()

    def test_multi_root_code_workspace_jsonc_and_unreadable_fail_closed(self):
        member_rel = self._candidate('ws-member-rel')
        member_uri = self._candidate('ws-member-uri')
        unrelated = self._candidate('ws-unrelated')

        ws_dir = self.home / 'workspaces'
        ws_dir.mkdir()
        ws_file = ws_dir / 'stack.code-workspace'
        ws_file.write_text(
            '// Multi-root workspace https://example.invalid\n'
            '{\n'
            '  /* JSONC block comment with "quotes" */\n'
            '  "folders": [\n'
            '    { "path": "../projects/ws-member-rel", }, // relative member\n'
            f'    {{ "uri": {json.dumps(member_uri.as_uri())}, }},\n'
            '  ],\n'
            '  "settings": { "files.eol": "\\n", },\n'
            '}\n',
            encoding='utf-8',
        )

        user_dir = self.home / '.config' / 'Cursor' / 'User'
        storage = user_dir / 'globalStorage' / 'storage.json'
        storage.parent.mkdir(parents=True)
        storage.write_text(json.dumps({
            'windowsState': {
                'openedWindows': [
                    {'workspaceIdentifier': {'id': 'abc', 'configURIPath': ws_file.as_uri()}},
                ],
            },
        }), encoding='utf-8')

        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(member_rel)) + '$'):
                reclaim_probe.guard(member_rel, days=0)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(member_uri)) + '$'):
                reclaim_probe.guard(member_uri, days=0)
            self.assertEqual(reclaim_probe.guard(unrelated, days=7)['files'], 1)

            # Locked workspaceStorage referencing a .code-workspace also protects member folders.
            storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
            ws_entry = user_dir / 'workspaceStorage' / 'multi-lock'
            ws_entry.mkdir(parents=True)
            (ws_entry / 'workspace.json').write_text(json.dumps({'workspace': ws_file.as_uri()}), encoding='utf-8')
            (ws_entry / 'state.vscdb.lock').write_text('', encoding='utf-8')
            _age_tree(ws_entry, days=14)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(member_rel)) + '$'):
                reclaim_probe.guard(member_rel, days=0)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(member_uri)) + '$'):
                reclaim_probe.guard(member_uri, days=0)

            # Corrupt live .code-workspace fails closed (emits discovery error protecting every candidate).
            ws_file.write_text('{ /* unterminated', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(unrelated, days=7)

            # Missing live .code-workspace also fails closed.
            ws_file.unlink()
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(unrelated, days=7)

            # Symlinked live .code-workspace fails closed.
            decoy = self.root / 'real.code-workspace'
            decoy.write_text('{"folders": []}', encoding='utf-8')
            ws_file.symlink_to(decoy)
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate: .*symlink'):
                reclaim_probe.guard(unrelated, days=7)

    def test_active_session_at_configured_root_protects_descendants(self):
        projects = self.home / 'projects'
        child = self._candidate('root-child')
        _age_tree(projects, days=30)

        # Open Cursor window (positively active: updated=None) at configured cleanup root `projects`.
        storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        storage.parent.mkdir(parents=True)
        storage.write_text(json.dumps({
            'windowsState': {'openedWindows': [{'folder': projects.as_uri()}]},
        }), encoding='utf-8')

        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(projects)) + '$'):
                reclaim_probe.guard(child, days=7, broad=[str(projects)])

        # Direct guard call with active T3 session (updated=None) vs historical session (updated=now).
        active_at_root = dict(threads=[['T3', str(projects), None]], references=[])
        with self.assertRaisesRegex(ValueError, r'^T3 thread uses ' + re.escape(str(projects)) + '$'):
            reclaim_probe.guard(child, days=7, activity=active_at_root, broad=[str(projects)])

        historical_at_root = dict(threads=[['Claude Code', str(projects), time.time()]], references=[])
        self.assertEqual(
            reclaim_probe.guard(child, days=7, activity=historical_at_root, broad=[str(projects)])['files'],
            1,
        )

    # ------------------------------------------------------------------
    # 5. Sol-med R2 Fail-Closed P1 Regression Tests
    # ------------------------------------------------------------------

    def test_agent_session_opened_while_waiting_on_lease_lock_refuses_removal(self):
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'projects')],
            'archive': [str(self.home / 'projects' / '*')],
        }), encoding='utf-8')
        cursor_storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        cursor_storage.parent.mkdir(parents=True, exist_ok=True)

        def run_with_late_session(operation_fn, on_lock_wait):
            real_lock = reclaim_probe._lease_registry_lock
            holder_ready = threading.Event()
            waiter_entering = threading.Event()
            lock_called = []
            holder_errors = []

            def exclusive_holder():
                try:
                    with real_lock(shared=False):
                        holder_ready.set()
                        self.assertTrue(waiter_entering.wait(timeout=60))
                        on_lock_wait()
                except Exception as exc:
                    holder_errors.append(exc)

            @contextlib.contextmanager
            def instrumented_lock(state_path=None, *, shared=False):
                if shared:
                    lock_called.append(True)
                    waiter_entering.set()
                with real_lock(state_path, shared=shared) as target:
                    yield target

            thread = threading.Thread(target=exclusive_holder)
            thread.start()
            self.assertTrue(holder_ready.wait(timeout=60))
            try:
                with patch.object(reclaim_probe, '_lease_registry_lock', side_effect=instrumented_lock):
                    return operation_fn()
            finally:
                waiter_entering.set()
                thread.join(timeout=60)
                self.assertEqual(holder_errors, [])
                self.assertEqual(lock_called, [True])

        # 1) Archive/delete remove: Cursor opens target while remove waits on the shared lease lock.
        target = self._candidate('lock-wait-remove')
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(target)) + '$'):
                run_with_late_session(
                    lambda: reclaim_probe.main(dict(operation='remove', path=str(target), days=7)),
                    lambda: cursor_storage.write_text(
                        json.dumps({'windowsState': {'openedWindows': [{'folder': target.as_uri()}]}}),
                        encoding='utf-8',
                    ),
                )
        self.assertTrue(target.exists())
        self.assertEqual((target / 'data.txt').read_text(encoding='utf-8'), 'payload\n')

        # 2) Archive/delete remove: discovery becomes unreadable/incomplete while waiting on the lock.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                run_with_late_session(
                    lambda: reclaim_probe.main(dict(operation='remove', path=str(target), days=7)),
                    lambda: cursor_storage.write_text('{corrupt-while-waiting', encoding='utf-8'),
                )
        self.assertTrue(target.exists())

        # 3) rebuild-remove: Cursor opens checkout while rebuild-remove waits on the shared lease lock.
        repo_dir = self.home / 'projects' / 'lock-wait-rebuild'
        repo_dir.mkdir(parents=True)
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
        }
        subprocess.run(['git', '-C', str(repo_dir), 'init', '-q'], check=True, env=git_env)
        (repo_dir / 'pyproject.toml').write_text('[project]\nname = "x"\n', encoding='utf-8')
        (repo_dir / '.gitignore').write_text('.pytest_cache/\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(repo_dir), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(repo_dir), 'commit', '-qm', 'init'], check=True, env=git_env)
        cache_dir = repo_dir / '.pytest_cache'
        cache_dir.mkdir()
        (cache_dir / 'CACHEDIR.TAG').write_text('Signature: 8a477f597d28d172789f06886806bc55\n', encoding='utf-8')
        _age_tree(repo_dir, days=30)
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'):
            digest = reclaim_probe.guard(cache_dir, days=7, rebuild=str(repo_dir))['digest']
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(repo_dir)) + '$'):
                run_with_late_session(
                    lambda: reclaim_probe.main(dict(
                        operation='rebuild-remove',
                        path=str(cache_dir),
                        checkout=str(repo_dir),
                        days=7,
                        digest=digest,
                    )),
                    lambda: cursor_storage.write_text(
                        json.dumps({'windowsState': {'openedWindows': [{'folder': repo_dir.as_uri()}]}}),
                        encoding='utf-8',
                    ),
                )
        self.assertTrue(cache_dir.exists())

        # 4) Clean published worktree remove: Cursor opens worktree while waiting on the shared lease lock.
        remote_bare = self.root / 'origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(remote_bare)], check=True, env=git_env)
        main_wt = self.home / 'projects' / 'lock-wait-wt-main'
        main_wt.mkdir(parents=True)
        subprocess.run(['git', '-C', str(main_wt), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'remote', 'add', 'origin', str(remote_bare)], check=True, env=git_env)
        (main_wt / 'file.txt').write_text('hello\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(main_wt), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'commit', '-qm', 'init'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'push', '-q', '-u', 'origin', 'main'], check=True, env=git_env)
        linked_wt = self.home / 'projects' / 'lock-wait-wt-linked'
        subprocess.run(['git', '-C', str(main_wt), 'worktree', 'add', '-q', '-b', 'feat-clean', str(linked_wt)], check=True, env=git_env)
        subprocess.run(['git', '-C', str(linked_wt), 'push', '-q', '-u', 'origin', 'feat-clean'], check=True, env=git_env)
        _age_tree(linked_wt, days=30)
        head = subprocess.run(['git', '-C', str(linked_wt), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, env=git_env).stdout.strip()
        listing = subprocess.run(['git', 'ls-remote', str(remote_bare)], check=True, capture_output=True, text=True, env=git_env).stdout
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(linked_wt)) + '$'):
                run_with_late_session(
                    lambda: reclaim_probe.main(dict(
                        operation='remove',
                        path=str(linked_wt),
                        days=7,
                        head=head,
                        branch='feat-clean',
                        remote=str(remote_bare),
                        listing=listing,
                    )),
                    lambda: cursor_storage.write_text(
                        json.dumps({'windowsState': {'openedWindows': [{'folder': linked_wt.as_uri()}]}}),
                        encoding='utf-8',
                    ),
                )
        self.assertTrue(linked_wt.exists())

    def test_malformed_ide_window_state_marks_discovery_incomplete_and_blocks_cleanup(self):
        target = self._candidate('malformed-window-target')
        base, _, _ = self._make_reflink_worktrees('malformed-window-rf')
        user_dir = self.home / '.config' / 'Cursor' / 'User'
        storage = user_dir / 'globalStorage' / 'storage.json'
        storage.parent.mkdir(parents=True, exist_ok=True)

        # Primary case: non-string folderUri in openedWindows must fail closed everywhere.
        storage.write_text(json.dumps({
            'windowsState': {'openedWindows': [{'folderUri': 12345}]},
        }), encoding='utf-8')
        calls = []
        with patch.object(sys, 'platform', 'linux'):
            activity = reclaim_probe.workspaces(cached=False)
            self.assertTrue(
                any('Cursor state unreadable' in msg and 'folderUri' in msg for msg in activity['blocked']),
                activity,
            )
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(target, days=7)
            with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                    patch.object(reflink, 'extents_shared', return_value=False):
                res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
            self.assertEqual(res['status'], 'incomplete')
            self.assertEqual(res['relinked_files'], 0)
            self.assertEqual(calls, [])

            # Additional malformed windowsState / window entry shapes also fail closed.
            malformed_payloads = [
                ('non-dict-windowsState', {'windowsState': ['bad']}),
                ('non-list-openedWindows', {'windowsState': {'openedWindows': {'folder': target.as_uri()}}}),
                ('non-dict-window-entry', {'windowsState': {'openedWindows': ['not-a-dict']}}),
                ('empty-folderUri', {'windowsState': {'openedWindows': [{'folderUri': '   '}]}}),
                ('non-dict-lastActiveWindow', {'windowsState': {'lastActiveWindow': 'bad'}}),
                ('non-string-lastActiveWindow-folder', {'windowsState': {'lastActiveWindow': {'folder': ['x']}}}),
                ('non-dict-workspaceIdentifier', {'windowsState': {'openedWindows': [{'workspaceIdentifier': 'bad'}]}}),
                ('bad-workspaceIdentifier-configPath', {'windowsState': {'openedWindows': [{'workspaceIdentifier': {'configPath': 42}}]}}),
                ('empty-workspaceIdentifier', {'windowsState': {'openedWindows': [{'workspaceIdentifier': {'id': 'abc'}}]}}),
                ('bad-workspace-dict', {'windowsState': {'openedWindows': [{'workspace': {'configURIPath': 99}}]}}),
                ('bad-workspace-scalar', {'windowsState': {'openedWindows': [{'workspace': 123}]}}),
            ]
            for label, payload in malformed_payloads:
                with self.subTest(case=label):
                    storage.write_text(json.dumps(payload), encoding='utf-8')
                    act = reclaim_probe.workspaces(cached=False)
                    self.assertTrue(
                        any('Cursor state unreadable' in msg for msg in act['blocked']),
                        (label, act),
                    )
                    with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                        reclaim_probe.guard(target, days=7)

            # Malformed workspaceStorage/*/workspace.json field also fails closed.
            storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
            ws_entry = user_dir / 'workspaceStorage' / 'bad-ws'
            ws_entry.mkdir(parents=True)
            (ws_entry / 'workspace.json').write_text(json.dumps({'folder': 123}), encoding='utf-8')
            act_ws = reclaim_probe.workspaces(cached=False)
            self.assertTrue(any('Cursor state unreadable' in msg for msg in act_ws['blocked']), act_ws)
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(target, days=7)

    def test_symlinked_agent_marker_directory_blocks_reclaim_and_reflink(self):
        external_cursor = self.root / 'external-cursor'
        external_cursor.mkdir()
        (external_cursor / 'session.lock').write_text('pid=999\n', encoding='utf-8')

        # 1) Reclaim: symlinked .cursor directory protects target and descendants (even if empty or dangling).
        target = self._candidate('symlink-marker-target')
        child = target / 'nested'
        child.mkdir()
        (child / 'item.txt').write_text('keep\n', encoding='utf-8')
        sym_cursor = target / '.cursor'
        sym_cursor.symlink_to(external_cursor, target_is_directory=True)
        _age_tree(target, days=30)

        with self.assertRaisesRegex(ValueError, r'^unsafe symlink or reparse point in Cursor session marker directory, protecting:'):
            reclaim_probe.guard(target, days=7)
        with self.assertRaisesRegex(ValueError, r'^unsafe symlink or reparse point in Cursor session marker directory, protecting:'):
            reclaim_probe.guard(child, days=7)
        with self.assertRaisesRegex(ValueError, r'^unsafe symlink or reparse point in Cursor session marker directory, protecting:'):
            reclaim_probe.check_agent_dir_markers(sym_cursor)

        # Dangling symlinked .cursor directory also fails closed.
        sym_cursor.unlink()
        sym_cursor.symlink_to(self.root / 'missing-cursor-target', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, r'^unsafe symlink or reparse point in Cursor session marker directory, protecting:'):
            reclaim_probe.guard(target, days=7)

        # OSError while inspecting a recognized marker directory fails closed.
        real_lstat = os.lstat

        def failing_lstat(path, *args, **kwargs):
            if Path(path) == sym_cursor:
                raise PermissionError(13, 'Permission denied', str(path))
            return real_lstat(path, *args, **kwargs)

        with patch.object(os, 'lstat', side_effect=failing_lstat):
            with self.assertRaisesRegex(ValueError, r'^Cursor session marker check incomplete, protecting:'):
                reclaim_probe.check_agent_markers(target)

        # Symlinked marker file inside a real .cursor directory also fails closed.
        sym_cursor.unlink()
        sym_cursor.mkdir()
        (sym_cursor / 'session.lock').symlink_to(external_cursor / 'session.lock')
        _age_tree(target, days=30)
        with self.assertRaisesRegex(ValueError, r'^unreadable Cursor session marker, protecting:'):
            reclaim_probe.guard(target, days=7)

        # 2) Reflink: symlinked .cursor directory skips the workspace and protects sibling files.
        base, _, wt1 = self._make_reflink_worktrees('symlink-marker-rf')
        wt_cursor = wt1 / '.cursor'
        wt_cursor.symlink_to(external_cursor, target_is_directory=True)
        calls = []
        with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(res['relinked_files'], 0)
        self.assertEqual(res['skipped'].get('active_agent_session'), 1)
        self.assertEqual(calls, [])

        # Direct _scan_worktree check: symlinked .cursor aborts directory scan with active_agent_session.
        direct_skipped = reflink.Counter()
        direct_by_rel = {}
        reflink._scan_worktree(str(wt1), set(), set(), reflink.MIN_BYTES, direct_skipped, direct_by_rel, ())
        self.assertEqual(direct_by_rel, {})
        self.assertEqual(direct_skipped.get('active_agent_session'), 1)

        # Nested symlinked .cursor inside a subdirectory skips that subdirectory only.
        wt_cursor.unlink()
        sub_cursor = wt1 / 'sub' / '.cursor'
        sub_cursor.symlink_to(external_cursor, target_is_directory=True)
        with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_sub = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res_sub['status'], 'ok')
        self.assertEqual(res_sub['relinked_files'], 1)
        self.assertEqual([c['target'] for c in res_sub['candidates']], [str(wt1 / 'large.bin')])
        self.assertGreaterEqual(res_sub['skipped'].get('active_agent_session', 0), 1)

    # ------------------------------------------------------------------
    # 6. Sol-med R3 Fail-Closed P1 Regression Tests
    # ------------------------------------------------------------------

    def test_reflink_rechecks_agent_sessions_under_lease_lock(self):
        base, main, wt1 = self._make_reflink_worktrees('lock-wait-rf')
        cursor_storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        cursor_storage.parent.mkdir(parents=True, exist_ok=True)

        def run_with_late_session(operation_fn, on_lock_wait):
            real_lock = reclaim_probe._lease_registry_lock
            holder_ready = threading.Event()
            waiter_entering = threading.Event()
            lock_calls = []
            holder_errors = []

            def exclusive_holder():
                try:
                    with real_lock(shared=False):
                        holder_ready.set()
                        self.assertTrue(waiter_entering.wait(timeout=60))
                        on_lock_wait()
                except Exception as exc:
                    holder_errors.append(exc)

            @contextlib.contextmanager
            def instrumented_lock(state_path=None, *, shared=False):
                if shared:
                    lock_calls.append(True)
                    waiter_entering.set()
                with real_lock(state_path, shared=shared) as target:
                    yield target

            thread = threading.Thread(target=exclusive_holder)
            thread.start()
            self.assertTrue(holder_ready.wait(timeout=60))
            try:
                with patch.object(reclaim_probe, '_lease_registry_lock', side_effect=instrumented_lock):
                    return operation_fn()
            finally:
                waiter_entering.set()
                thread.join(timeout=60)
                self.assertEqual(holder_errors, [])
                self.assertGreaterEqual(len(lock_calls), 1)

        # 1) IDE session opens on target worktree while _dedupe_linux() waits on the lease lock.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        calls = []
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_target = run_with_late_session(
                lambda: reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange'),
                lambda: cursor_storage.write_text(
                    json.dumps({'windowsState': {'openedWindows': [{'folder': wt1.as_uri()}]}}),
                    encoding='utf-8',
                ),
            )
        self.assertEqual(calls, [])
        self.assertEqual(res_target['status'], 'ok')
        self.assertEqual(res_target['relinked_files'], 0)
        self.assertGreaterEqual(res_target['skipped'].get('active_agent_session', 0), 1)

        # 2) IDE session opens on donor (source) worktree while _dedupe_linux() waits on the lease lock.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        calls.clear()
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_donor = run_with_late_session(
                lambda: reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange'),
                lambda: cursor_storage.write_text(
                    json.dumps({'windowsState': {'openedWindows': [{'folder': main.as_uri()}]}}),
                    encoding='utf-8',
                ),
            )
        self.assertEqual(calls, [])
        self.assertEqual(res_donor['status'], 'ok')
        self.assertEqual(res_donor['relinked_files'], 0)
        self.assertGreaterEqual(res_donor['skipped'].get('active_agent_session', 0), 1)

        # 3) Discovery becomes incomplete while _dedupe_linux() waits on the lease lock.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        calls.clear()
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res_blocked = run_with_late_session(
                lambda: reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange'),
                lambda: cursor_storage.write_text('{corrupt-while-reflink-waits', encoding='utf-8'),
            )
        self.assertEqual(calls, [])
        self.assertEqual(res_blocked['status'], 'incomplete')
        self.assertEqual(res_blocked['relinked_files'], 0)
        self.assertTrue(any('Cursor state unreadable' in err for err in res_blocked['errors']), res_blocked)

    def test_permission_error_on_ide_and_agent_state_fails_closed(self):
        target = self._candidate('perm-denied-target')
        base, _, _ = self._make_reflink_worktrees('perm-denied-rf')
        user_dir = self.home / '.config' / 'Cursor' / 'User'
        global_storage = user_dir / 'globalStorage'
        storage = global_storage / 'storage.json'
        global_storage.mkdir(parents=True, exist_ok=True)
        storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')

        # 1) Real chmod 0000 on User/globalStorage when running as non-root on POSIX.
        if os.name != 'nt' and hasattr(os, 'geteuid') and os.geteuid() != 0:
            global_storage.chmod(0o000)
            self.addCleanup(lambda: global_storage.chmod(0o700) if global_storage.exists() else None)
            try:
                calls = []
                with patch.object(sys, 'platform', 'linux'):
                    activity = reclaim_probe.workspaces(cached=False)
                    self.assertTrue(
                        any('Cursor state unreadable' in msg and 'PermissionError' in msg for msg in activity['blocked']),
                        activity,
                    )
                    with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                        reclaim_probe.guard(target, days=7)
                    with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                            patch.object(reflink, 'extents_shared', return_value=False):
                        res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
                    self.assertEqual(res['status'], 'incomplete')
                    self.assertEqual(res['relinked_files'], 0)
                    self.assertEqual(calls, [])
            finally:
                global_storage.chmod(0o700)

        # 2) Mocked EACCES on os.lstat (exercises the exact path even when tests run as root).
        real_lstat = os.lstat

        def lstat_denying(denied_path):
            denied_str = os.fspath(denied_path)

            def wrapped(path, *args, **kwargs):
                if os.fspath(path) == denied_str:
                    raise PermissionError(errno.EACCES, 'Permission denied', denied_str)
                return real_lstat(path, *args, **kwargs)

            return wrapped

        calls = []
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(os, 'lstat', side_effect=lstat_denying(storage)):
            activity = reclaim_probe.workspaces(cached=False)
            self.assertTrue(
                any('Cursor state unreadable' in msg and 'PermissionError' in msg for msg in activity['blocked']),
                activity,
            )
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(target, days=7)
            with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                    patch.object(reflink, 'extents_shared', return_value=False):
                res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
            self.assertEqual(res['status'], 'incomplete')
            self.assertEqual(res['relinked_files'], 0)
            self.assertEqual(calls, [])

        # Sibling/parent IDE & agent state directories denied via EACCES also mark discovery blocked.
        provider_paths = (
            ('Cursor', user_dir),
            ('T3', self.home / '.t3' / 'userdata'),
            ('Codex', self.home / '.codex'),
            ('Claude Code', self.home / '.claude' / 'projects'),
            ('OpenCode', self.home / '.local' / 'share' / 'opencode'),
            ('Antigravity', self.home / '.gemini' / 'antigravity'),
            ('Windsurf', self.home / '.codeium' / 'windsurf'),
        )
        for provider, blocked_path in provider_paths:
            with self.subTest(provider=provider), \
                    patch.object(sys, 'platform', 'linux'), \
                    patch.object(os, 'lstat', side_effect=lstat_denying(blocked_path)):
                act = reclaim_probe.workspaces(cached=False)
                self.assertTrue(
                    any(f'{provider} state unreadable' in msg and 'PermissionError' in msg for msg in act['blocked']),
                    (provider, act),
                )

    def test_locked_workspace_storage_with_null_or_unresolvable_metadata_fails_closed(self):
        target = self._candidate('locked-null-ws-target')
        base, _, _ = self._make_reflink_worktrees('locked-null-ws-rf')
        user_dir = self.home / '.config' / 'Cursor' / 'User'
        ws_entry = user_dir / 'workspaceStorage' / 'locked-null'
        ws_entry.mkdir(parents=True, exist_ok=True)
        ws_file = ws_entry / 'workspace.json'
        lock_file = ws_entry / 'state.vscdb.lock'
        lock_file.write_text('', encoding='utf-8')

        # Primary case: .lock file + workspace.json containing {"folder": null} must fail closed everywhere.
        ws_file.write_text(json.dumps({'folder': None}), encoding='utf-8')
        calls = []
        with patch.object(sys, 'platform', 'linux'):
            activity = reclaim_probe.workspaces(cached=False)
            self.assertTrue(any('Cursor state unreadable' in msg for msg in activity['blocked']), activity)
            with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                reclaim_probe.guard(target, days=7)
            with patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(calls)), \
                    patch.object(reflink, 'extents_shared', return_value=False):
                res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
            self.assertEqual(res['status'], 'incomplete')
            self.assertEqual(res['relinked_files'], 0)
            self.assertEqual(calls, [])

            # Additional locked entries with empty/missing/unresolvable references also fail closed.
            unresolvable_cases = (
                ('empty-object', {}),
                ('all-null-keys', {'folder': None, 'workspace': None, 'configuration': None}),
                ('empty-file-uri', {'folder': 'file://'}),
                ('remote-uri', {'folder': 'vscode-remote://ssh-remote+box/work'}),
                ('missing-workspace-json', None),
            )
            for label, payload in unresolvable_cases:
                with self.subTest(case=label):
                    if payload is None:
                        if ws_file.exists():
                            ws_file.unlink()
                    else:
                        ws_file.write_text(json.dumps(payload), encoding='utf-8')
                    act = reclaim_probe.workspaces(cached=False)
                    self.assertTrue(any('Cursor state unreadable' in msg for msg in act['blocked']), (label, act))
                    with self.assertRaisesRegex(ValueError, r'^IN USE: Cursor state unreadable, protecting every candidate:'):
                        reclaim_probe.guard(target, days=7)

            # Without a .lock file, {"folder": null} does not falsely block unrelated workspaces.
            lock_file.unlink()
            ws_file.write_text(json.dumps({'folder': None}), encoding='utf-8')
            act_unlocked = reclaim_probe.workspaces(cached=False)
            self.assertEqual(act_unlocked['blocked'], [])
            self.assertEqual(reclaim_probe.guard(target, days=7)['files'], 1)

    # ------------------------------------------------------------------
    # 7. Sol-med R4 Edge-Case P1 Regression Tests
    # ------------------------------------------------------------------

    def test_opencode_v2_schema_session_v2_workspace_and_project_tables(self):
        active = self._candidate('demo/subdir')
        archived = self._candidate('opencode-v2-archived')
        idle = self._candidate('opencode-v2-idle')
        unrelated = self._candidate('opencode-v2-unrelated')
        ws_v2 = self._candidate('opencode-v2-workspace')
        proj_wt = self._candidate('opencode-v2-project')
        proj_sb = self._candidate('opencode-v2-sandbox')
        now_ms = int(time.time() * 1000)

        oc_dir = self.home / '.local' / 'share' / 'opencode'
        oc_dir.mkdir(parents=True)
        db_path = oc_dir / 'opencode.db'
        with closing(sqlite3.connect(db_path)) as db:
            # OpenCode v2.2.7-style schema: session_v2 has BOTH absolute `directory` and project-relative `path`.
            db.executescript('''
                CREATE TABLE session_v2(
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    directory TEXT NOT NULL,
                    path TEXT,
                    time_created INTEGER NOT NULL,
                    time_updated INTEGER NOT NULL,
                    time_archived INTEGER
                );
                CREATE TABLE workspace(
                    id TEXT PRIMARY KEY,
                    type TEXT NOT NULL,
                    name TEXT NOT NULL,
                    directory TEXT,
                    project_id TEXT NOT NULL,
                    time_updated INTEGER NOT NULL
                );
                CREATE TABLE project(
                    id TEXT PRIMARY KEY,
                    worktree TEXT NOT NULL,
                    sandboxes TEXT NOT NULL,
                    time_created INTEGER NOT NULL,
                    time_updated INTEGER NOT NULL
                );
            ''')
            db.executemany(
                'INSERT INTO session_v2 VALUES(?,?,?,?,?,?,?)',
                [
                    ('s1', 'p1', str(active), 'subdir', now_ms - 120_000, now_ms - 60_000, None),
                    ('s2', 'p1', str(archived), 'archived-sub', now_ms - 120_000, now_ms - 60_000, now_ms),
                    ('s3', 'p2', str(idle), 'idle-sub', now_ms - 25 * 86400 * 1000, now_ms - 20 * 86400 * 1000, None),
                ],
            )
            db.execute(
                'INSERT INTO workspace VALUES(?,?,?,?,?,?)',
                ('w1', 'local', 'ws', str(ws_v2), 'p1', now_ms - 60_000),
            )
            db.executemany(
                'INSERT INTO project VALUES(?,?,?,?,?)',
                [
                    ('global', '/', '[]', now_ms - 60_000, now_ms - 60_000),
                    ('p1', str(proj_wt), json.dumps([str(proj_sb)]), now_ms - 120_000, now_ms - 60_000),
                ],
            )
            db.commit()

        activity = reclaim_probe.workspaces(cached=False)
        self.assertEqual(activity['blocked'], [], activity)
        for held in (active, ws_v2, proj_wt, proj_sb):
            with self.subTest(held=held.name):
                with self.assertRaisesRegex(ValueError, r'^OpenCode thread uses ' + re.escape(str(held)) + '$'):
                    reclaim_probe.guard(held, days=7)
        self.assertEqual(reclaim_probe.guard(archived, days=7)['files'], 1)
        self.assertEqual(reclaim_probe.guard(idle, days=7)['files'], 1)
        self.assertEqual(reclaim_probe.guard(unrelated, days=7)['files'], 1)

        # Unrecognized non-empty SQLite DB (neither v1 nor v2 tables) must fail closed.
        db_path.unlink()
        with closing(sqlite3.connect(db_path)) as db:
            db.execute('CREATE TABLE mystery_state(id TEXT PRIMARY KEY)')
            db.commit()
        act_unknown = reclaim_probe.workspaces(cached=False)
        self.assertTrue(any('OpenCode state unreadable' in msg for msg in act_unknown['blocked']), act_unknown)
        with self.assertRaisesRegex(ValueError, r'^IN USE: OpenCode state unreadable, protecting every candidate:'):
            reclaim_probe.guard(idle, days=7)

    def test_symlinked_ancestor_lease_blocked_without_o_nofollow(self):
        parent = self.home / 'projects' / 'win-lease-parent'
        target = parent / 'work'
        target.mkdir(parents=True)
        (target / 'data.txt').write_text('payload\n', encoding='utf-8')
        _age_tree(parent, days=30)

        # Expired lease file outside the ancestor, pointed to by a symlinked `.coldcleaner-lease`.
        expired_file = self.root / 'expired-lease.txt'
        expired_file.write_text('2020-01-01T00:00:00Z\n', encoding='utf-8')
        lease_link = parent / '.coldcleaner-lease'
        lease_link.symlink_to(expired_file)

        # Simulate Windows where os.O_NOFOLLOW is absent (flags omits O_NOFOLLOW).
        real_open = os.open
        o_nofollow = getattr(os, 'O_NOFOLLOW', 0)

        def open_without_nofollow(path, flags, *args, **kwargs):
            return real_open(path, flags & ~o_nofollow, *args, **kwargs)

        with patch.object(os, 'O_NOFOLLOW', 0, create=True), \
                patch.object(os, 'open', side_effect=open_without_nofollow):
            with self.assertRaisesRegex(ValueError, r'^unreadable \.coldcleaner-lease, protecting:'):
                reclaim_probe.check_lease(lease_link)
            with self.assertRaisesRegex(ValueError, r'^unreadable \.coldcleaner-lease, protecting:'):
                reclaim_probe.guard(target, days=7)
            self.assertTrue(reflink._lease_active(str(lease_link)))
            self.assertTrue(reflink._has_active_lease_above(str(target)))

        # Also simulate a Windows reparse point attribute (0x400) on a regular-looking lstat result.
        lease_link.unlink()
        lease_link.write_text('2020-01-01T00:00:00Z\n', encoding='utf-8')
        real_lstat = os.lstat

        class _ReparseStat:
            def __init__(self, inner):
                self._inner = inner
                self.st_file_attributes = 0x400

            def __getattr__(self, name):
                return getattr(self._inner, name)

        def lstat_with_reparse(path, *args, **kwargs):
            st = real_lstat(path, *args, **kwargs)
            if Path(path) == lease_link:
                return _ReparseStat(st)
            return st

        with patch.object(os, 'O_NOFOLLOW', 0, create=True), \
                patch.object(os, 'open', side_effect=open_without_nofollow), \
                patch.object(os, 'lstat', side_effect=lstat_with_reparse):
            with self.assertRaisesRegex(ValueError, r'^unreadable \.coldcleaner-lease, protecting:'):
                reclaim_probe.check_lease(lease_link)
            self.assertTrue(reflink._lease_active(str(lease_link)))

    def test_uri_decoded_ide_workspace_preserves_trailing_whitespace(self):
        # Unit check across all platforms: URI-decoded trailing whitespace is preserved in registered keys.
        decoded_found = {}
        self.assertTrue(
            reclaim_probe._register_vscode_reference(
                decoded_found, 'file:///tmp/worktree%20', None, set(), 'Cursor'
            )
        )
        self.assertIn('/tmp/worktree ', decoded_found)
        self.assertNotIn('/tmp/worktree', decoded_found)

        if os.name == 'nt':
            return

        # Real POSIX directory whose name ends with a trailing space.
        spaced = self._candidate('worktree ')
        sibling_unspaced = self._candidate('worktree')
        self.assertTrue(spaced.name.endswith(' '))
        self.assertNotEqual(str(spaced), str(sibling_unspaced))

        user_dir = self.home / '.config' / 'Cursor' / 'User'
        ws_entry = user_dir / 'workspaceStorage' / 'locked-trailing-space'
        ws_entry.mkdir(parents=True)
        uri = spaced.as_uri()
        self.assertTrue(uri.endswith('%20'), uri)
        (ws_entry / 'workspace.json').write_text(json.dumps({'folder': uri}), encoding='utf-8')
        (ws_entry / 'state.vscdb.lock').write_text('', encoding='utf-8')

        with patch.object(sys, 'platform', 'linux'):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(spaced)) + '$'):
                reclaim_probe.guard(spaced, days=0)
            # Sibling without the trailing space is distinct and not falsely matched.
            self.assertEqual(reclaim_probe.guard(sibling_unspaced, days=7)['files'], 1)

            # Also verify a .code-workspace file referencing a trailing-space member via uri and relative path.
            spaced_member_uri = self._candidate('member-uri ')
            spaced_member_rel = self._candidate('member-rel ')
            ws_cfg = self.home / 'projects' / 'spaced.code-workspace'
            ws_cfg.write_text(json.dumps({
                'folders': [
                    {'uri': spaced_member_uri.as_uri()},
                    {'path': './member-rel '},
                ],
            }), encoding='utf-8')
            (ws_entry / 'workspace.json').write_text(json.dumps({'workspace': ws_cfg.as_uri()}), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(spaced_member_uri)) + '$'):
                reclaim_probe.guard(spaced_member_uri, days=0)
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(spaced_member_rel)) + '$'):
                reclaim_probe.guard(spaced_member_rel, days=0)

    # ------------------------------------------------------------------
    # 8. Sol-med R6 Lock-Check Ordering & Reflink Scan Performance Tests
    # ------------------------------------------------------------------

    def test_parent_lease_created_during_agent_session_scan_blocks_worktree_remove_and_reflink(self):
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'projects')],
            'archive': [str(self.home / 'projects' / '*')],
        }), encoding='utf-8')
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
        }

        # 1) Published worktree removal: parent gains `.coldcleaner-lease` DURING agent-session scan.
        remote_bare = self.root / 'r6-origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(remote_bare)], check=True, env=git_env)
        wt_parent = self.home / 'projects' / 'r6-wt-parent'
        main_wt = wt_parent / 'main'
        main_wt.mkdir(parents=True)
        subprocess.run(['git', '-C', str(main_wt), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'remote', 'add', 'origin', str(remote_bare)], check=True, env=git_env)
        (main_wt / 'file.txt').write_text('hello\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(main_wt), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'commit', '-qm', 'init'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_wt), 'push', '-q', '-u', 'origin', 'main'], check=True, env=git_env)
        linked_wt = wt_parent / 'linked'
        subprocess.run(['git', '-C', str(main_wt), 'worktree', 'add', '-q', '-b', 'feat-r6', str(linked_wt)], check=True, env=git_env)
        subprocess.run(['git', '-C', str(linked_wt), 'push', '-q', '-u', 'origin', 'feat-r6'], check=True, env=git_env)
        _age_tree(linked_wt, days=30)
        head = subprocess.run(['git', '-C', str(linked_wt), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, env=git_env).stdout.strip()
        listing = subprocess.run(['git', 'ls-remote', str(remote_bare)], check=True, capture_output=True, text=True, env=git_env).stdout

        real_workspaces = reclaim_probe.workspaces
        lease_file = wt_parent / '.coldcleaner-lease'
        scan_injected = []

        def workspaces_injecting_wt_lease(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            if not scan_injected:
                lease_file.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')
                scan_injected.append(True)
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_injecting_wt_lease):
            with self.assertRaisesRegex(ValueError, r'^leased until 2099-01-01T00:00:00Z:'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(scan_injected, [True])
        self.assertTrue(linked_wt.is_dir())
        lease_file.unlink()

        # 1b) Published worktree removal: parent gains `.coldcleaner-lease` DURING check_git_locks().
        real_check_git_locks = reclaim_probe.check_git_locks
        git_lock_calls = []

        def check_git_locks_injecting_lease(admin, common):
            real_check_git_locks(admin, common)
            git_lock_calls.append(True)
            # Call 1 is inside repo(); call 2 is inside the locked removal block.
            if len(git_lock_calls) == 2:
                lease_file.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')

        with patch.object(reclaim_probe, 'check_git_locks', side_effect=check_git_locks_injecting_lease):
            with self.assertRaisesRegex(ValueError, r'^leased until 2099-01-01T00:00:00Z:'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(len(git_lock_calls), 2)
        self.assertTrue(linked_wt.is_dir())
        lease_file.unlink()

        # 1c) Published worktree removal: IDE session opens DURING the removal-time worktree traversal.
        cursor_storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        cursor_storage.parent.mkdir(parents=True, exist_ok=True)
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        real_tree = reclaim_probe.tree
        tree_calls = []

        def tree_injecting_session(path, *args, **kwargs):
            result = real_tree(path, *args, **kwargs)
            tree_calls.append(str(path))
            # Call 1 is inside guard(); call 2 is the removal-time traversal inside _lease_registry_lock.
            if len(tree_calls) == 2:
                cursor_storage.write_text(
                    json.dumps({'windowsState': {'openedWindows': [{'folder': linked_wt.as_uri()}]}}),
                    encoding='utf-8',
                )
            return result

        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reclaim_probe, 'tree', side_effect=tree_injecting_session):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(linked_wt)) + '$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(len(tree_calls), 2)
        self.assertTrue(linked_wt.is_dir())
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')

        # 1d) Published worktree removal: `.coldcleaner-lease` created INSIDE `Path(path)` during check_agent_sessions().
        in_wt_lease = linked_wt / '.coldcleaner-lease'
        in_wt_injected = []

        def workspaces_injecting_self_lease(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            if not in_wt_injected:
                in_wt_lease.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')
                in_wt_injected.append(True)
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_injecting_self_lease):
            with self.assertRaisesRegex(ValueError, r'^leased until 2099-01-01T00:00:00Z:'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(in_wt_injected, [True])
        self.assertTrue(linked_wt.is_dir())
        in_wt_lease.unlink()
        _age_tree(linked_wt, days=30)

        # 1e) Published worktree removal: Git ref `.lock` created DURING check_agent_sessions().
        ref_lock = main_wt / '.git' / 'refs' / 'heads' / 'main.lock'
        ref_lock_injected = []

        def workspaces_injecting_git_lock(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            if not ref_lock_injected:
                ref_lock.write_text('', encoding='utf-8')
                ref_lock_injected.append(True)
            return result

        try:
            with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_injecting_git_lock):
                with self.assertRaisesRegex(ValueError, r'^Git transaction lock:'):
                    reclaim_probe.main(dict(
                        operation='remove',
                        path=str(linked_wt),
                        days=7,
                        head=head,
                        branch='feat-r6',
                        remote=str(remote_bare),
                        listing=listing,
                    ))
            self.assertEqual(ref_lock_injected, [True])
            self.assertTrue(linked_wt.is_dir())
        finally:
            if ref_lock.exists():
                ref_lock.unlink()

        # 1f) Sol-med R9 P1 #1: `.coldcleaner-lease` written into a git-ignored subdir DURING check_agent_sessions().
        ign_bare = self.root / 'r9-ign-origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(ign_bare)], check=True, env=git_env)
        ign_parent = self.home / 'projects' / 'r9-ign-parent'
        ign_main = ign_parent / 'main'
        ign_main.mkdir(parents=True)
        subprocess.run(['git', '-C', str(ign_main), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(ign_main), 'remote', 'add', 'origin', str(ign_bare)], check=True, env=git_env)
        (ign_main / '.gitignore').write_text('ignored_sub/\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(ign_main), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(ign_main), 'commit', '-qm', 'init'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(ign_main), 'push', '-q', '-u', 'origin', 'main'], check=True, env=git_env)
        ign_wt = ign_parent / 'linked'
        subprocess.run(['git', '-C', str(ign_main), 'worktree', 'add', '-q', '-b', 'feat-ign', str(ign_wt)], check=True, env=git_env)
        subprocess.run(['git', '-C', str(ign_wt), 'push', '-q', '-u', 'origin', 'feat-ign'], check=True, env=git_env)
        (ign_wt / 'ignored_sub').mkdir()
        _age_tree(ign_wt, days=30)
        ign_head = subprocess.run(['git', '-C', str(ign_wt), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, env=git_env).stdout.strip()
        ign_listing = subprocess.run(['git', 'ls-remote', str(ign_bare)], check=True, capture_output=True, text=True, env=git_env).stdout

        ign_lease = ign_wt / 'ignored_sub' / '.coldcleaner-lease'
        ign_injected = []

        def workspaces_injecting_ignored_subdir_lease(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            if not ign_injected:
                ign_lease.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')
                ign_injected.append(True)
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_injecting_ignored_subdir_lease):
            with self.assertRaisesRegex(ValueError, r'^leased until 2099-01-01T00:00:00Z:'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(ign_wt),
                    days=7,
                    head=ign_head,
                    branch='feat-ign',
                    remote=str(ign_bare),
                    listing=ign_listing,
                ))
        self.assertEqual(ign_injected, [True])
        self.assertTrue(ign_wt.is_dir())
        self.assertTrue(ign_lease.is_file())
        self.assertEqual(list(ign_parent.glob('*.coldcleaner-removing-*')), [])

        # 1g) Sol-med R9 P1 #2: Cursor opens worktree DURING post-rename check_git_locks() inside removal.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        git_locks_seen = []

        def check_git_locks_injecting_cursor(admin, common):
            real_check_git_locks(admin, common)
            git_locks_seen.append(True)
            # Call 1: repo(), Call 2: pre-lock check_admin(), Call 3: unchanged() repo(), Call 4: post-rename check_admin().
            if len(git_locks_seen) == 4:
                cursor_storage.write_text(
                    json.dumps({'windowsState': {'openedWindows': [{'folder': linked_wt.as_uri()}]}}),
                    encoding='utf-8',
                )

        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reclaim_probe, 'check_git_locks', side_effect=check_git_locks_injecting_cursor):
            with self.assertRaisesRegex(ValueError, r'^Cursor thread uses ' + re.escape(str(linked_wt)) + '$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertGreaterEqual(len(git_locks_seen), 4)
        self.assertTrue(linked_wt.is_dir())
        self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')

        # 1h) Sol-med R9 P1 #3: Detached worktree gains an unpublished commit DURING check_agent_sessions().
        detached_wt = wt_parent / 'detached'
        subprocess.run(['git', '-C', str(main_wt), 'worktree', 'add', '-q', '--detach', str(detached_wt), head], check=True, env=git_env)
        _age_tree(detached_wt, days=30)
        det_injected = []

        def workspaces_committing_in_detached(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            if not det_injected:
                (detached_wt / 'new-unpublished.txt').write_text('keep me\n', encoding='utf-8')
                subprocess.run(['git', '-C', str(detached_wt), 'add', 'new-unpublished.txt'], check=True, env=git_env)
                subprocess.run(['git', '-C', str(detached_wt), 'commit', '-qm', 'late unpublished'], check=True, env=git_env)
                det_injected.append(True)
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_committing_in_detached):
            with self.assertRaisesRegex(ValueError, r'^Git proof changed before removal$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(detached_wt),
                    days=7,
                    head=head,
                    branch='',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(det_injected, [True])
        self.assertTrue(detached_wt.is_dir())
        self.assertEqual((detached_wt / 'new-unpublished.txt').read_text(encoding='utf-8'), 'keep me\n')
        new_head = subprocess.run(['git', '-C', str(detached_wt), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True, env=git_env).stdout.strip()
        self.assertNotEqual(new_head, head)
        self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])

        # 1i) Sol-med R10 P1 #1: Verified archive disappears DURING post-rename check_agent_sessions() -> full rollback.
        keep_archive = self.root / 'r10-keep.tar.zst'
        keep_payload = b'verified-archive-bytes'
        keep_archive.write_bytes(keep_payload)
        archive_ws_calls = []

        def workspaces_deleting_archive_post_rename(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            archive_ws_calls.append(True)
            # Call 1: pre-rename check_agent_sessions; Call 2: post-rename check_agent_sessions inside rollback block.
            if len(archive_ws_calls) == 2:
                keep_archive.unlink()
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_deleting_archive_post_rename):
            with self.assertRaisesRegex(ValueError, r'^verified archive is no longer present$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                    keep=dict(file=str(keep_archive), bytes=len(keep_payload)),
                ))
        self.assertEqual(len(archive_ws_calls), 2)
        self.assertTrue(linked_wt.is_dir())
        self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])

        # 1j) Sol-med R10 P1 #2: Parent `.keep-local` created DURING post-rename check_agent_sessions() -> full rollback.
        keep_local_marker = wt_parent / '.keep-local'
        kl_ws_calls = []

        def workspaces_creating_keep_local_post_rename(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            kl_ws_calls.append(True)
            if len(kl_ws_calls) == 2:
                keep_local_marker.write_text('', encoding='utf-8')
            return result

        try:
            with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_creating_keep_local_post_rename):
                with self.assertRaisesRegex(ValueError, r'^\.keep-local or symlink ancestor:'):
                    reclaim_probe.main(dict(
                        operation='remove',
                        path=str(linked_wt),
                        days=7,
                        head=head,
                        branch='feat-r6',
                        remote=str(remote_bare),
                        listing=listing,
                    ))
            self.assertEqual(len(kl_ws_calls), 2)
            self.assertTrue(linked_wt.is_dir())
            self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])
        finally:
            if keep_local_marker.exists():
                keep_local_marker.unlink()

        # 1k) Sol-med R11 P1 #1a: Late file write inside quarantine DURING post-rename check_agent_sessions() -> full rollback.
        late_write_calls = []

        def workspaces_writing_quarantine_post_rename(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            late_write_calls.append(True)
            if len(late_write_calls) == 2:
                quarantined = list(wt_parent.glob('.' + linked_wt.name + '.coldcleaner-removing-*'))
                self.assertEqual(len(quarantined), 1)
                (quarantined[0] / 'late-write.txt').write_text('unsaved-work\n', encoding='utf-8')
            return result

        try:
            with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_writing_quarantine_post_rename):
                with self.assertRaisesRegex(ValueError, r'^worktree changed before removal$'):
                    reclaim_probe.main(dict(
                        operation='remove',
                        path=str(linked_wt),
                        days=7,
                        head=head,
                        branch='feat-r6',
                        remote=str(remote_bare),
                        listing=listing,
                    ))
            self.assertEqual(len(late_write_calls), 2)
            self.assertTrue(linked_wt.is_dir())
            self.assertEqual((linked_wt / 'late-write.txt').read_text(encoding='utf-8'), 'unsaved-work\n')
            self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])
        finally:
            if (linked_wt / 'late-write.txt').exists():
                (linked_wt / 'late-write.txt').unlink()
            _age_tree(linked_wt, days=30)

        # 1l) Sol-med R11 P1 #1b: Late `.keep-local` created inside quarantine DURING final check_unused() -> full rollback.
        real_check_unused = reclaim_probe.check_unused
        unused_kl_calls = []

        def check_unused_injecting_keep_local(*paths):
            real_check_unused(*paths)
            unused_kl_calls.append(len(paths))
            # Call 1 has (source, quarantine); call 2 (final) has (source, quarantine, admin, retired).
            if len(unused_kl_calls) == 2:
                (Path(paths[1]) / '.keep-local').write_text('', encoding='utf-8')

        try:
            with patch.object(reclaim_probe, 'check_unused', side_effect=check_unused_injecting_keep_local):
                with self.assertRaisesRegex(ValueError, r'^\.keep-local:'):
                    reclaim_probe.main(dict(
                        operation='remove',
                        path=str(linked_wt),
                        days=7,
                        head=head,
                        branch='feat-r6',
                        remote=str(remote_bare),
                        listing=listing,
                    ))
            self.assertEqual(unused_kl_calls, [2, 4])
            self.assertTrue(linked_wt.is_dir())
            self.assertTrue((linked_wt / '.keep-local').is_file())
            self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])
        finally:
            if (linked_wt / '.keep-local').exists():
                (linked_wt / '.keep-local').unlink()
            _age_tree(linked_wt, days=30)

        # 1m) Sol-med R11 P1 #2: Verified archive disappears DURING final check_unused(source, quarantine, admin, retired) -> full rollback.
        keep_archive_r11 = self.root / 'r11-keep.tar.zst'
        keep_archive_r11.write_bytes(keep_payload)
        unused_arch_calls = []

        def check_unused_deleting_archive(*paths):
            real_check_unused(*paths)
            unused_arch_calls.append(len(paths))
            if len(unused_arch_calls) == 2:
                keep_archive_r11.unlink()

        with patch.object(reclaim_probe, 'check_unused', side_effect=check_unused_deleting_archive):
            with self.assertRaisesRegex(ValueError, r'^verified archive is no longer present$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    head=head,
                    branch='feat-r6',
                    remote=str(remote_bare),
                    listing=listing,
                    keep=dict(file=str(keep_archive_r11), bytes=len(keep_payload)),
                ))
        self.assertEqual(unused_arch_calls, [2, 4])
        self.assertTrue(linked_wt.is_dir())
        self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])

        # 2) Reflink apply: parent gains `.coldcleaner-lease` DURING locked agent-session scan.
        base, _, wt1 = self._make_reflink_worktrees('r6-lease-during-scan')
        rf_lease = wt1 / '.coldcleaner-lease'
        ws_calls = []
        ioctl_calls = []

        def workspaces_injecting_rf_lease(since=None, cached=True):
            result = real_workspaces(since=since, cached=cached)
            ws_calls.append(cached)
            # Call 1 is the initial dedupe() scan; call 2 is inside _dedupe_linux() under the shared lock.
            if len(ws_calls) == 2:
                rf_lease.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')
            return result

        with patch.object(reclaim_probe, 'workspaces', side_effect=workspaces_injecting_rf_lease), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(ioctl_calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res = reflink.dedupe([str(base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(len(ws_calls), 2)
        self.assertEqual(ioctl_calls, [])
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(res['relinked_files'], 0)
        self.assertGreaterEqual(res['skipped'].get('leased', 0), 1)

    def test_reflink_bounds_session_discovery_across_chunks_and_targets_but_rescans_on_contention(self):
        base, main, wt1 = self._make_reflink_worktrees('r6-bounded-scan')
        real_workspaces = reclaim_probe.workspaces

        # (a) Multi-chunk target (4 chunks of 2048 bytes on an 8192-byte file) scans sessions at most ONCE.
        donor = main / 'large.bin'
        target = wt1 / 'large.bin'
        ws_calls = []
        ioctl_calls = []

        def counting_workspaces(since=None, cached=True):
            ws_calls.append(cached)
            return real_workspaces(since=since, cached=cached)

        with patch.object(reflink, 'DEDUPE_MAX_CHUNK', 2048), \
                patch.object(reflink.time, 'monotonic', return_value=1000.0), \
                patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(ioctl_calls)):
            deduped = reflink.reflink_replace(
                str(donor), str(target), donor.lstat(), target.lstat(), 'linux-fideduperange'
            )
        self.assertEqual(deduped, 8192)
        self.assertEqual(len(ioctl_calls), 4)
        self.assertEqual(ws_calls, [False])

        # (b) 20 rapid uncontended targets within TTL invoke discovery cleanly bounded (1 initial + 1 locked).
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
        }
        batch_base = self.home / 'projects' / 'r6-batch-20'
        batch_main = batch_base / 'main'
        batch_main.mkdir(parents=True)
        subprocess.run(['git', '-C', str(batch_main), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        for idx in range(20):
            (batch_main / f'blob-{idx:02d}.bin').write_bytes(bytes([idx % 251]) * 8192)
        subprocess.run(['git', '-C', str(batch_main), 'add', '.'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(batch_main), 'commit', '-qm', 'init'], check=True, env=git_env)
        batch_wt = batch_base / 'wt1'
        subprocess.run(['git', '-C', str(batch_main), 'worktree', 'add', '-q', '-b', 'b1', str(batch_wt)], check=True, env=git_env)

        ws_calls.clear()
        ioctl_calls.clear()
        with patch.object(reflink.time, 'monotonic', return_value=1000.0), \
                patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(ioctl_calls)), \
                patch.object(reflink, 'extents_shared', return_value=False):
            res = reflink.dedupe([str(batch_base)], apply=True, backend_detector=lambda _: 'linux-fideduperange')
        self.assertEqual(res['status'], 'ok')
        self.assertEqual(res['relinked_files'], 20)
        self.assertEqual(len(ioctl_calls), 20)
        # 1 initial scan before hashing + 1 locked apply scan shared across all 20 rapid targets within TTL.
        self.assertEqual(len(ws_calls), 2)
        self.assertEqual(ws_calls, [False, False])

        # (c) Contended lock wait (BlockingIOError on LOCK_NB) ALWAYS forces a fresh uncached scan even within TTL.
        cursor_storage = self.home / '.config' / 'Cursor' / 'User' / 'globalStorage' / 'storage.json'
        cursor_storage.parent.mkdir(parents=True, exist_ok=True)
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')

        warm_cache = reflink._ApplySessionCache(ttl=60.0)
        ws_calls.clear()
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces):
            warm_cache.get()
        self.assertEqual(ws_calls, [False])

        real_lock = reclaim_probe._lease_registry_lock
        real_flock = reclaim_probe.lock
        holder_ready = threading.Event()
        waiter_blocked = threading.Event()
        holder_errors = []

        def exclusive_holder():
            try:
                with real_lock(shared=False):
                    holder_ready.set()
                    self.assertTrue(waiter_blocked.wait(timeout=60))
                    cursor_storage.write_text(
                        json.dumps({'windowsState': {'openedWindows': [{'folder': wt1.as_uri()}]}}),
                        encoding='utf-8',
                    )
            except Exception as exc:
                holder_errors.append(exc)

        def instrumented_flock(stream, *, shared=False, blocking=True):
            try:
                return real_flock(stream, shared=shared, blocking=blocking)
            except BlockingIOError:
                if shared and not blocking:
                    waiter_blocked.set()
                raise

        ws_calls.clear()
        ioctl_calls.clear()
        thread = threading.Thread(target=exclusive_holder)
        thread.start()
        self.assertTrue(holder_ready.wait(timeout=60))
        try:
            with patch.object(sys, 'platform', 'linux'), \
                    patch.object(reclaim_probe, 'lock', side_effect=instrumented_flock), \
                    patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces), \
                    patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(ioctl_calls)):
                with self.assertRaises(reflink.ActiveSessionError):
                    reflink.reflink_replace(
                        str(donor),
                        str(target),
                        donor.lstat(),
                        target.lstat(),
                        'linux-fideduperange',
                        broad_roots=(base,),
                        session_cache=warm_cache,
                    )
        finally:
            waiter_blocked.set()
            thread.join(timeout=60)
        self.assertEqual(holder_errors, [])
        self.assertEqual(ws_calls, [False])
        self.assertEqual(ioctl_calls, [])

        # (d) TTL expiration also forces a fresh uncached scan on the next uncontended target.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        expiring_cache = reflink._ApplySessionCache(ttl=2.0)
        ws_calls.clear()
        ioctl_calls.clear()
        now_t = [100.0]
        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink.time, 'monotonic', side_effect=lambda: now_t[0]), \
                patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=self._fake_fidedupe(ioctl_calls)):
            reflink.reflink_replace(
                str(donor), str(target), donor.lstat(), target.lstat(), 'linux-fideduperange', session_cache=expiring_cache
            )
            now_t[0] = 101.0
            reflink.reflink_replace(
                str(donor), str(target), donor.lstat(), target.lstat(), 'linux-fideduperange', session_cache=expiring_cache
            )
            now_t[0] = 103.5
            reflink.reflink_replace(
                str(donor), str(target), donor.lstat(), target.lstat(), 'linux-fideduperange', session_cache=expiring_cache
            )
        self.assertEqual(ws_calls, [False, False])
        self.assertEqual(len(ioctl_calls), 3)

        # (e) Multi-chunk target crossing the 2.0s TTL between chunk 1 and chunk 2 refreshes and refuses chunk 2.
        cursor_storage.write_text(json.dumps({'windowsState': {'openedWindows': []}}), encoding='utf-8')
        mid_chunk_cache = reflink._ApplySessionCache(ttl=2.0)
        ws_calls.clear()
        ioctl_calls.clear()
        chunk_now = [200.0]
        base_fidedupe = self._fake_fidedupe(ioctl_calls)

        def fidedupe_advancing_clock_after_chunk1(src_fd, buf):
            base_fidedupe(src_fd, buf)
            if len(ioctl_calls) == 1:
                chunk_now[0] = 202.5
                cursor_storage.write_text(
                    json.dumps({'windowsState': {'openedWindows': [{'folder': wt1.as_uri()}]}}),
                    encoding='utf-8',
                )

        with patch.object(sys, 'platform', 'linux'), \
                patch.object(reflink, 'DEDUPE_MAX_CHUNK', 2048), \
                patch.object(reflink.time, 'monotonic', side_effect=lambda: chunk_now[0]), \
                patch.object(reclaim_probe, 'workspaces', side_effect=counting_workspaces), \
                patch.object(reflink, '_fideduperange_ioctl', side_effect=fidedupe_advancing_clock_after_chunk1):
            with self.assertRaises(reflink.ActiveSessionError):
                reflink.reflink_replace(
                    str(donor),
                    str(target),
                    donor.lstat(),
                    target.lstat(),
                    'linux-fideduperange',
                    broad_roots=(base,),
                    session_cache=mid_chunk_cache,
                )
        self.assertEqual(len(ioctl_calls), 1)
        self.assertEqual(ws_calls, [False, False])

    def test_r12_obsidian_worktree_removal_and_archive_read_toctou(self):
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'worktrees'), str(self.home / '.t3' / 'worktrees')],
            'archive': [str(self.home / 'worktrees' / '*'), str(self.home / '.t3' / 'worktrees' / '*')],
        }), encoding='utf-8')
        old_git_date = '2026-01-01T00:00:00Z'
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
            'GIT_AUTHOR_DATE': old_git_date,
            'GIT_COMMITTER_DATE': old_git_date,
        }
        remote_bare = self.root / 'r12-origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(remote_bare)], check=True, env=git_env)
        main_repo = self.home / 'projects' / 'r12-main'
        main_repo.mkdir(parents=True)
        subprocess.run(['git', '-C', str(main_repo), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        (main_repo / 'README.md').write_text('hello\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(main_repo), 'add', 'README.md'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'commit', '-q', '-m', 'init'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'remote', 'add', 'origin', str(remote_bare)], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'push', '-q', '-u', 'origin', 'main'], check=True, env=git_env)

        # 1) Sol-med R12 P1 #1: Eligible linked worktree containing an unconfigured `.obsidian` dir
        #    MUST remove cleanly without triggering post-rename `check_obsidian()` -> `git_dirs()` failure.
        obsidian_parent = self.home / 'worktrees' / 'r12-proj'
        obsidian_parent.mkdir(parents=True)
        obsidian_wt = obsidian_parent / 'obsidian-wt'
        subprocess.run(
            ['git', '-C', str(main_repo), 'worktree', 'add', '-q', '-b', 'feat-obsidian', str(obsidian_wt), 'main'],
            check=True,
            env=git_env,
        )
        (obsidian_wt / '.obsidian').mkdir()
        (obsidian_wt / '.obsidian' / 'workspace.json').write_text('{}\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(obsidian_wt), 'add', '.obsidian/workspace.json'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(obsidian_wt), 'commit', '-q', '-m', 'obsidian fixture'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(obsidian_wt), 'push', '-q', 'origin', 'feat-obsidian'], check=True, env=git_env)
        _age_tree(obsidian_wt, days=30)
        obs_head = subprocess.check_output(['git', '-C', str(obsidian_wt), 'rev-parse', 'HEAD'], text=True).strip()
        obs_listing = subprocess.check_output(['git', 'ls-remote', str(remote_bare)], text=True)

        removed = reclaim_probe.main(dict(
            operation='remove',
            path=str(obsidian_wt),
            days=7,
            head=obs_head,
            branch='feat-obsidian',
            remote=str(remote_bare),
            listing=obs_listing,
        ))
        self.assertEqual(removed['removed'], str(obsidian_wt))
        self.assertTrue(removed['branch_removed'])
        self.assertFalse(obsidian_wt.exists())
        self.assertEqual(list(obsidian_parent.glob('*.coldcleaner-removing-*')), [])

        # 2) Sol-med R12 P1 #2: Slow NAS `head.bundle` read inside `archived()` for an agent worktree:
        #    (a) `keep['file']` disappears DURING `head.bundle` read -> aborts & rolls back intact.
        #    (b) Late file written into `quarantine` DURING `head.bundle` read -> aborts & rolls back intact.
        #    (c) Ancestor `.coldcleaner-lease` created DURING `head.bundle` read -> aborts & rolls back intact.
        #    (d) `keep['file']` disappears DURING final `check_holds_above(source)` -> aborts & rolls back intact.
        #    (e) Clean run succeeds.
        if os.name != 'posix':
            return
        agent_parent = self.home / '.t3' / 'worktrees' / 'r12-proj'
        agent_parent.mkdir(parents=True)
        agent_wt = agent_parent / 'agent-wt'
        subprocess.run(
            ['git', '-C', str(main_repo), 'worktree', 'add', '-q', '-b', 'feat-agent-r12', str(agent_wt), 'main'],
            check=True,
            env=git_env,
        )
        (agent_wt / 'draft.txt').write_text('agent-wip\n', encoding='utf-8')
        _age_tree(agent_wt, days=30)
        _age_tree(main_repo / '.git', days=30)

        nas_dir = self.root / 'r12-nas-archive'
        nas_dir.mkdir(parents=True)
        keep_payload = b'verified-agent-archive-payload'
        keep_file = nas_dir / 'agent-wt.tar.zst'
        bundle_payload = b'git-recovery-bundle-bytes'
        bundle_file = nas_dir / 'head.bundle'
        bundle_file.write_bytes(bundle_payload)
        bundle_sha = hashlib.sha256(bundle_payload).hexdigest()
        receipt_file = keep_file.with_suffix('.sha256.json')

        def build_agent_request():
            _age_tree(agent_wt, days=30)
            _age_tree(main_repo / '.git', days=30)
            keep_file.write_bytes(keep_payload)
            tree_info = reclaim_probe.tree(agent_wt, hashes=True, agent_root=str(agent_wt))
            listing = subprocess.check_output(['git', 'ls-remote', str(remote_bare)], text=True)
            state = reclaim_probe.repo(agent_wt, listing, abandoned=True)
            receipt_file.write_text(json.dumps(dict(
                source=str(agent_wt),
                manifest=tree_info['manifest'],
                security=tree_info['security'],
                git=dict(head=state['head'], reflog=state['reflog'], sha256=bundle_sha),
            )), encoding='utf-8')
            return dict(
                operation='remove',
                path=str(agent_wt),
                days=7,
                agent=True,
                abandoned=True,
                digest=tree_info['digest'],
                manifest=tree_info['manifest'],
                security=tree_info['security'],
                head=state['head'],
                branch=state['branch'],
                remote=state['remote'],
                listing=listing,
                reflog=state['reflog'],
                keep=dict(file=str(keep_file), bytes=len(keep_payload)),
            )

        real_sha256_hex = reclaim_probe.sha256_hex

        # (2a) `keep['file']` disappears DURING `head.bundle` read inside `archived()`.
        req = build_agent_request()
        bundle_reads = []

        def sha_deleting_keep(stream):
            digest = real_sha256_hex(stream)
            if str(getattr(stream, 'name', '')).endswith('head.bundle'):
                bundle_reads.append(True)
                keep_file.unlink()
            return digest

        with patch.object(reclaim_probe, 'sha256_hex', side_effect=sha_deleting_keep):
            with self.assertRaisesRegex(ValueError, r'^verified archive is no longer present$'):
                reclaim_probe.main(req)
        self.assertEqual(len(bundle_reads), 1)
        self.assertTrue(agent_wt.is_dir())
        self.assertEqual(list(agent_parent.glob('*.coldcleaner-removing-*')), [])

        # (2b) Late file written into `quarantine` DURING `head.bundle` read inside `archived()`.
        req = build_agent_request()
        bundle_reads.clear()

        def sha_writing_quarantine(stream):
            digest = real_sha256_hex(stream)
            if str(getattr(stream, 'name', '')).endswith('head.bundle'):
                bundle_reads.append(True)
                quarantined = list(agent_parent.glob('.' + agent_wt.name + '.coldcleaner-removing-*'))
                self.assertEqual(len(quarantined), 1)
                (quarantined[0] / 'late-nas-write.txt').write_text('saved-during-nas\n', encoding='utf-8')
            return digest

        try:
            with patch.object(reclaim_probe, 'sha256_hex', side_effect=sha_writing_quarantine):
                with self.assertRaisesRegex(ValueError, r'^worktree changed before removal$'):
                    reclaim_probe.main(req)
            self.assertEqual(len(bundle_reads), 1)
            self.assertTrue(agent_wt.is_dir())
            self.assertEqual((agent_wt / 'late-nas-write.txt').read_text(encoding='utf-8'), 'saved-during-nas\n')
            self.assertEqual(list(agent_parent.glob('*.coldcleaner-removing-*')), [])
        finally:
            if (agent_wt / 'late-nas-write.txt').exists():
                (agent_wt / 'late-nas-write.txt').unlink()
            _age_tree(agent_wt, days=30)

        # (2c) Ancestor `.coldcleaner-lease` created DURING `head.bundle` read inside `archived()`.
        req = build_agent_request()
        bundle_reads.clear()
        parent_lease = agent_parent / '.coldcleaner-lease'

        def sha_creating_parent_lease(stream):
            digest = real_sha256_hex(stream)
            if str(getattr(stream, 'name', '')).endswith('head.bundle'):
                bundle_reads.append(True)
                parent_lease.write_text('2099-01-01T00:00:00Z\n', encoding='utf-8')
            return digest

        try:
            with patch.object(reclaim_probe, 'sha256_hex', side_effect=sha_creating_parent_lease):
                with self.assertRaisesRegex(ValueError, r'^leased until 2099-01-01T00:00:00Z:'):
                    reclaim_probe.main(req)
            self.assertEqual(len(bundle_reads), 1)
            self.assertTrue(agent_wt.is_dir())
            self.assertEqual(list(agent_parent.glob('*.coldcleaner-removing-*')), [])
        finally:
            if parent_lease.exists():
                parent_lease.unlink()

        # (2d) `keep['file']` disappears DURING final `check_holds_above(source)` after `archived()`.
        req = build_agent_request()
        real_check_holds_above = reclaim_probe.check_holds_above
        holds_calls = []

        def holds_deleting_keep(target, *, include_self=False):
            real_check_holds_above(target, include_self=include_self)
            holds_calls.append(include_self)
            # Call 1: pre-rename (include_self=True); Call 2: pre-retired; Call 3: post-archived final check.
            if len(holds_calls) == 3:
                keep_file.unlink()

        with patch.object(reclaim_probe, 'check_holds_above', side_effect=holds_deleting_keep):
            with self.assertRaisesRegex(ValueError, r'^verified archive is no longer present$'):
                reclaim_probe.main(req)
        self.assertEqual(len(holds_calls), 3)
        self.assertTrue(agent_wt.is_dir())
        self.assertEqual(list(agent_parent.glob('*.coldcleaner-removing-*')), [])

        # (2e) Clean agent worktree removal completes when archive & holds remain intact.
        req = build_agent_request()
        res = reclaim_probe.main(req)
        self.assertEqual(res['removed'], str(agent_wt))
        self.assertFalse(agent_wt.exists())
        self.assertEqual(list(agent_parent.glob('*.coldcleaner-removing-*')), [])

    def test_r13_verify_mutation_and_delete_under_lease_lock(self):
        policy = self.home / '.config' / 'coldcleaner' / 'local.json'
        policy.parent.mkdir(parents=True, exist_ok=True)
        policy.write_text(json.dumps({
            'roots': [str(self.home / 'projects')],
            'archive': [str(self.home / 'projects' / '*')],
        }), encoding='utf-8')
        old_git_date = '2026-01-01T00:00:00Z'
        git_env = {
            **os.environ,
            'GIT_AUTHOR_NAME': 'Test',
            'GIT_AUTHOR_EMAIL': 'test@localhost',
            'GIT_COMMITTER_NAME': 'Test',
            'GIT_COMMITTER_EMAIL': 'test@localhost',
            'GIT_AUTHOR_DATE': old_git_date,
            'GIT_COMMITTER_DATE': old_git_date,
        }
        remote_bare = self.root / 'r13-origin.git'
        subprocess.run(['git', 'init', '-q', '--bare', str(remote_bare)], check=True, env=git_env)
        wt_parent = self.home / 'projects' / 'r13-proj'
        main_repo = wt_parent / 'main'
        main_repo.mkdir(parents=True)
        subprocess.run(['git', '-C', str(main_repo), 'init', '-q', '-b', 'main'], check=True, env=git_env)
        (main_repo / '.gitignore').write_text('ignored.txt\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(main_repo), 'add', '.gitignore'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'commit', '-q', '-m', 'init'], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'remote', 'add', 'origin', str(remote_bare)], check=True, env=git_env)
        subprocess.run(['git', '-C', str(main_repo), 'push', '-q', '-u', 'origin', 'main'], check=True, env=git_env)

        linked_wt = wt_parent / 'linked'
        subprocess.run(
            ['git', '-C', str(main_repo), 'worktree', 'add', '-q', '-b', 'feat-r13', str(linked_wt), 'main'],
            check=True,
            env=git_env,
        )
        subprocess.run(['git', '-C', str(linked_wt), 'push', '-q', '-u', 'origin', 'feat-r13'], check=True, env=git_env)
        (linked_wt / 'ignored.txt').write_text('v1\n', encoding='utf-8')
        _age_tree(linked_wt, days=30)
        _age_tree(main_repo / '.git', days=30)

        head = subprocess.check_output(['git', '-C', str(linked_wt), 'rev-parse', 'HEAD'], text=True).strip()
        listing = subprocess.check_output(['git', 'ls-remote', str(remote_bare)], text=True)
        tree_info = reclaim_probe.tree(linked_wt, hashes=True)

        # 1) Sol-med R13 P1 #1: Git-ignored file modified DURING `verify(quarantine)` (after `tree()` hashed it)
        #    passes `verify(quarantine)` and `unchanged(quarantine)`, and MUST be caught by
        #    `quarantine_snapshot(quarantine) != quarantine_baseline` and rolled back intact.
        real_tree = reclaim_probe.tree
        verify_mutated = []

        def tree_mutating_quarantine(target, hashes=False, *args, **kwargs):
            result = real_tree(target, hashes, *args, **kwargs)
            if hashes and Path(target).name.startswith('.' + linked_wt.name + '.coldcleaner-removing-'):
                verify_mutated.append(True)
                (Path(target) / 'ignored.txt').write_text('saved-during-verify\n', encoding='utf-8')
            return result

        with patch.object(reclaim_probe, 'tree', side_effect=tree_mutating_quarantine):
            with self.assertRaisesRegex(ValueError, r'^worktree changed before removal$'):
                reclaim_probe.main(dict(
                    operation='remove',
                    path=str(linked_wt),
                    days=7,
                    manifest=tree_info['manifest'],
                    security=tree_info['security'],
                    head=head,
                    branch='feat-r13',
                    remote=str(remote_bare),
                    listing=listing,
                ))
        self.assertEqual(verify_mutated, [True])
        self.assertTrue(linked_wt.is_dir())
        self.assertEqual((linked_wt / 'ignored.txt').read_text(encoding='utf-8'), 'saved-during-verify\n')
        self.assertEqual(list(wt_parent.glob('*.coldcleaner-removing-*')), [])

        # 2) Sol-med R13 P1 #2: `_lease_registry_lock(shared=True)` remains held during BOTH
        #    `delete(quarantine)` and `delete(retired)` on the non-agent worktree removal path.
        (linked_wt / 'ignored.txt').unlink()
        _age_tree(linked_wt, days=30)
        _age_tree(main_repo / '.git', days=30)
        real_delete = reclaim_probe.delete
        deleted_with_lock_held = []

        def delete_asserting_shared_lock_held(target):
            lock_held = None
            if os.name == 'posix':
                import fcntl
                state_target = reclaim_probe._lease_state_file()
                lock_path = state_target.with_name(state_target.name + '.lock')
                with open(lock_path, 'a+', encoding='utf-8') as probe:
                    try:
                        fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        lock_held = True
                    else:
                        fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
                        lock_held = False
            deleted_with_lock_held.append((str(target), lock_held))
            return real_delete(target)

        with patch.object(reclaim_probe, 'delete', side_effect=delete_asserting_shared_lock_held):
            res = reclaim_probe.main(dict(
                operation='remove',
                path=str(linked_wt),
                days=7,
                head=head,
                branch='feat-r13',
                remote=str(remote_bare),
                listing=listing,
            ))
        self.assertEqual(res['removed'], str(linked_wt))
        self.assertTrue(res['branch_removed'])
        self.assertFalse(linked_wt.exists())
        self.assertEqual(len(deleted_with_lock_held), 2)
        if os.name == 'posix':
            self.assertEqual([held for _, held in deleted_with_lock_held], [True, True])
            import fcntl
            state_target = reclaim_probe._lease_state_file()
            lock_path = state_target.with_name(state_target.name + '.lock')
            with open(lock_path, 'a+', encoding='utf-8') as probe:
                fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe.fileno(), fcntl.LOCK_UN)


if __name__ == '__main__':
    unittest.main()
