"""Compare scheduler holds, cold archives and disposable agent outputs on Git worktrees."""
import json
import os
from pathlib import Path
import shutil
import unittest
import zipfile

from cli_parity import PROVISIONED, PreviewCase, git, old_tree, tree


def build_outputs(path):
    for name, data in {
        'package.json': '{"dependencies":{"next":"15"}}',
        'package-lock.json': '{}',
        'node_modules/.package-lock.json': '{}',
        'node_modules/pkg/package.json': '{}',
        'node_modules/pkg/index.js': 'hello',
        'Cargo.toml': '[package]',
        'target/CACHEDIR.TAG': 'signature',
        'target/debug/application': 'program',
        '.next/BUILD_ID': 'fixture',
        '.next/build-manifest.json': '{}',
        'pyproject.toml': '[project]',
        'pkg/source.py': 'pass',
        '.venv/pyvenv.cfg': 'home = /bin',
        '.pytest_cache/CACHEDIR.TAG': 'marker',
        '.pytest_cache/v/cache/stepwise': '[]',
        '.ruff_cache/CACHEDIR.TAG': '',
        '.ruff_cache/0.11.0/1234': 'cache',
    }.items():
        member = path / name
        member.parent.mkdir(parents=True, exist_ok=True)
        member.write_text(data)
    (path / 'node_modules/pkg/alias').symlink_to('index.js')
    (path / 'pkg/__pycache__').mkdir()
    (path / 'pkg/__pycache__/source.cpython-314.pyc').write_bytes(b'AB\r\n' + bytes(30))
    (path / 'dist').mkdir()
    with zipfile.ZipFile(path / 'dist/example-1-py3-none-any.whl', 'w') as wheel:
        wheel.writestr('example-1.dist-info/WHEEL', 'Wheel-Version: 1.0')
        wheel.writestr('example-1.dist-info/RECORD', '')


class WorktreeParity(PreviewCase):
    def repository(self, path):
        path.mkdir(parents=True)
        git(path, 'init', '-q', '-b', 'main')
        (path / 'tracked').write_text('clean\n')
        (path / '.gitignore').write_text('node_modules/\ntarget/\n.next/\ndist/\n.venv/\n__pycache__/\n.pytest_cache/\n.ruff_cache/\n')
        git(path, 'add', '.')
        git(path, 'commit', '-qm', 'initial')

    def test_unavailable_scheduler_is_incomplete_for_eligible_candidates(self):
        systemctl = self.base / 'systemctl'
        systemctl.write_text('#!/bin/sh\necho "user bus unavailable" >&2\nexit 1\n')
        systemctl.chmod(0o755)
        self.env['PATH'] = str(self.base) + os.pathsep + self.env['PATH']
        target = self.root / 'cache'
        target.mkdir()
        (target / 'data').write_bytes(b'kept')
        for tier in ('archive', 'cold-archive'):
            if tier == 'cold-archive':
                target = self.cold_tree(False)
            with self.subTest(tier=tier):
                code, data, plan, _ = self.compare('reclaim', '--host', 'local', '--no-cache', '--rules', self.rules)
                self.assertEqual(plan['items'], [])
                self.assertTrue(target.exists())
                if PROVISIONED:
                    self.assertEqual((code, data['status']), (2, 'incomplete'))
                    action, = data['hosts'][0]['actions']
                    self.assertEqual((action['action'], action['tier'], action['bytes']), ('error', tier, 0))
                    self.assertIn('installed user systemd inventory failed: user bus unavailable', action['reason'])

    def test_vanished_units_require_confirmation_and_preserve_partial_references(self):
        root = self.home / 'jobs'
        for name in ('active', 'partial', 'remaining', 'free'):
            (root / name).mkdir(parents=True)
            (root / name / 'data').write_bytes(b'untouched')
        self.write_rules(archive=[str(root / '*')])
        tool = self.base / 'systemctl'
        tool.write_text('''#!/bin/sh
case "$1 $2" in
    "show --property=LoadState") echo not-found ;;
    "--user show") echo "$UNIT_STATE" ;;
    "--user list-units") exit 0 ;;
    "--user list-unit-files")
        if [ -s "$HOME/first" ]; then
            echo "gone.scope transient"
            echo "gone@.service disabled"
            : > "$HOME/first"
        fi
        echo "kept.service enabled" ;;
    "--user cat")
        case "$3" in
            '*') echo start > "$HOME/first"
                 echo "WorkingDirectory=$HOME/jobs/active" ;;
            --) if [ "$4" = gone.scope ]; then
                    echo "WorkingDirectory=$HOME/jobs/partial"
                    echo "No files found for gone.scope." >&2
                    echo "No files found for gone@.service." >&2
                    exit 1
                fi
                echo "WorkingDirectory=$HOME/jobs/remaining" ;;
        esac ;;
esac
''')
        tool.chmod(0o755)
        self.env['PATH'] = str(self.base) + os.pathsep + self.env['PATH']
        for state in ('not-found', 'loaded'):
            with self.subTest(state=state):
                self.env['UNIT_STATE'] = state
                code, data, plan, _ = self.reclaim()
                if state == 'loaded':
                    self.assertEqual(plan['items'], [])
                if PROVISIONED:
                    self.assertEqual(code, 0 if state == 'not-found' else 2, data)
                    if state == 'not-found':
                        self.assertEqual([row['path'] for row in plan['items']], [str(root / 'free')])
                        self.assertEqual(data['hosts'][0]['skipped'], 3)

    def offline_origin(self, repo, head, opened=False):
        tools = self.base / 'provider'
        tools.mkdir(exist_ok=True)
        git(repo, 'remote', 'add', 'origin', 'https://github.com/fixture/repo.git')
        (tools / 'git').write_text(f'''#!/bin/sh
case " $* " in
    *" ls-remote --get-url "*) echo "https://github.com/fixture/repo.git" ;;
    *" ls-remote "*) printf '{head} HEAD\\n{head} refs/heads/main\\n' ;;
    *) exec "{shutil.which('git')}" "$@" ;;
esac
''')
        pr = dict(state='OPEN', url='https://github.com/fixture/repo/pull/1', headRefOid=head,
                  headRepository=dict(nameWithOwner='fixture/repo'))
        page = dict(nodes=[pr] if opened else [], pageInfo=dict(hasNextPage=False, endCursor=None))
        repository = dict(nameWithOwner='fixture/repo', parent=None, pullRequests=page,
                          object=dict(associatedPullRequests=page))
        response = json.dumps(dict(data=dict(repository=repository, r0=repository)))
        (tools / 'gh').write_text(f"#!/bin/sh\nprintf '%s\\n' '{response}'\n")
        for tool in tools.iterdir():
            tool.chmod(0o755)
        self.env['PATH'] = str(tools) + os.pathsep + self.env['PATH']

    def cold_tree(self, opened):
        repo = self.base / 'repo'
        self.repository(repo)
        work = self.home / 'worktrees/feature'
        work.parent.mkdir()
        git(repo, 'worktree', 'add', '-qb', 'feature', str(work))
        self.offline_origin(repo, os.fsdecode(git(repo, 'rev-parse', 'HEAD')), opened)
        (work / 'tracked').write_bytes(b'staged\0data')
        git(work, 'add', 'tracked')
        (work / 'tracked').write_bytes(b'unstaged\0data')
        (work / 'untracked').write_bytes(b'important')
        (work / 'dist').mkdir()
        (work / 'dist/project.py').write_bytes(b'ignored')
        (work / 'ref').symlink_to('tracked')
        self.write_rules(archive=[], extra='approval = ["cold-archive"]\nagent_worktree_hosts = ["local"]',
                         host=f'roots = ["{work}"]')
        old_tree(self.base)
        return work

    def test_unfinished_worktree_needs_approval_and_keeps_ignored_and_staged_data(self):
        work = self.cold_tree(False)
        before = git(work, 'ls-files', '--stage', '-z')
        code, data, plan, _ = self.compare('reclaim', '--host', 'local', '--no-cache', '--rules', self.rules)
        self.assertEqual(code, 0, data)
        if PROVISIONED:
            item, = plan['items']
            self.assertEqual((item['path'], item['tier'], item['approval']), (str(work), 'cold-archive', True))
            self.assertIn('including ignored files, staged index', item['reason'])
        self.assertEqual(git(work, 'ls-files', '--stage', '-z'), before)
        self.assertEqual((work / 'dist/project.py').read_bytes(), b'ignored')
        self.assertEqual((work / 'tracked').read_bytes(), b'unstaged\0data')
        self.assertFalse((self.base / 'nas').exists())

    def test_scheduled_build_cache_shows_its_allocated_bytes(self):
        repo = self.base / 'projects/sample'
        self.repository(repo)
        (repo / 'Cargo.toml').write_text('[package]')
        git(repo, 'add', '.')
        git(repo, 'commit', '-qm', 'manifest')
        target = repo / 'target'
        (target / 'debug/deps').mkdir(parents=True)
        (target / 'CACHEDIR.TAG').write_text('Signature: 8a477f597d28d172789f06886806bc55')
        (target / 'debug/app').write_bytes(b'a' * 100_000)
        (target / 'debug/deps/app-1').hardlink_to(target / 'debug/app')
        self.offline_origin(repo, os.fsdecode(git(repo, 'rev-parse', 'HEAD')))
        systemctl = self.base / 'provider/systemctl'
        systemctl.write_text(f'''#!/bin/sh
case "$1 $2" in
    "--user cat") echo "WorkingDirectory={target}/debug" ;;
    "--user "*) ;;
    *) exec "{shutil.which('systemctl')}" "$@" ;;
esac
''')
        systemctl.chmod(0o755)
        self.write_rules(archive=[], host=f'roots = ["{repo.parent}"]')
        self.rules.write_text(self.rules.read_text().replace('\nlive = []', '\nlive = ["rebuild"]'))
        old_tree(self.base)
        code, data, plan, holds = self.reclaim()
        self.assertEqual((code, plan['items']), (0, []), data)
        if PROVISIONED:
            row, = (row for row in holds if row.startswith('| rebuild '))
            self.assertIn(f"| {tree(target, rebuild=True)['bytes']} | scheduler references {target}/debug", row)

    def test_open_pull_request_prevents_cold_archive(self):
        self.cold_tree(True)
        code, data, plan, _ = self.compare('reclaim', '--host', 'local', '--no-cache', '--rules', self.rules)
        self.assertEqual((code, plan['items']), (0, []), data)

    def test_cold_archive_preserves_dangling_internal_links_and_holds_escapes(self):
        work = self.cold_tree(False)
        (work / 'ref-to-later').symlink_to('future/data')
        (work / 'indirect').symlink_to('ref-to-later')
        for external in (False, True):
            if external:
                (work / 'future').symlink_to('../outside')
            old_tree(self.base)
            code, data, plan, _ = self.compare('reclaim', '--host', 'local', '--no-cache', '--rules', self.rules)
            self.assertEqual(code, 0, data)
            if PROVISIONED:
                self.assertEqual([row['tier'] for row in plan['items']], [] if external else ['cold-archive'])
            self.assertEqual(os.readlink(work / 'ref-to-later'), 'future/data')
            self.assertEqual(os.readlink(work / 'indirect'), 'ref-to-later')

    def test_agent_preset_qualifies_only_ignored_outputs_and_preserves_index(self):
        repo = self.base / 'repo'
        self.repository(repo)
        work = self.home / '.t3/worktrees/sample/feature'
        work.parent.mkdir(parents=True)
        git(repo, 'worktree', 'add', '-qb', 'task', str(work))
        (work / 'tracked').write_text('staged')
        git(work, 'add', 'tracked')
        (work / 'tracked').write_text('unstaged')
        build_outputs(work)
        old_tree(self.base)
        admin = Path(os.fsdecode(git(work, 'rev-parse', '--absolute-git-dir')))
        index = (admin / 'index').read_bytes()
        code, data, plan, _ = self.compare('reclaim', '--agents')
        self.assertEqual(code, 0, data)
        if PROVISIONED:
            self.assertEqual(len(plan['items']), 8)
            self.assertTrue(all(item['tier'] == 'dehydrate' and item['approval'] for item in plan['items']))
        self.assertEqual((admin / 'index').read_bytes(), index)
        self.assertEqual((work / 'tracked').read_text(), 'unstaged')
        self.assertEqual(git(work, 'show', ':tracked'), b'staged')
        self.assertTrue((work / 'target/debug/application').exists())
        self.assertFalse((self.home / '.local/share/coldcleaner/archive').exists())

    def test_agent_preset_holds_ambiguous_build_or_pending_git_transaction(self):
        repo = self.home / '.t3/worktrees/demo'
        self.repository(repo)
        build_outputs(repo)
        (repo / 'dist/note').touch()
        (repo / 'target/debug/.git').mkdir()
        (repo / '.git/index.lock').touch()
        old_tree(self.base)
        code, data, plan, _ = self.compare('reclaim', '--agents')
        self.assertEqual((code, plan['items']), (0, []), data)
        self.assertIn('Git transaction lock', str(data['hosts'][0]['notes']))


if __name__ == '__main__':
    unittest.main()
