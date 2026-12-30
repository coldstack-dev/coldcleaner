import argparse
import contextlib
import ctypes
import errno
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from coldcleaner import cli, reflink, worktree
from tests.test_reflink import run_git


class FakeDarwinLibc:
    error = 0

    def clonefile(self, source, target, flags):
        if flags != worktree.CLONE_NOFOLLOW:
            raise AssertionError(flags)
        if self.error:
            ctypes.set_errno(self.error)
            return -1
        try:
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, 'rb') as reader, open(target, 'xb') as writer:
                shutil.copyfileobj(reader, writer)
            shutil.copystat(source, target)
        except OSError as exc:
            ctypes.set_errno(exc.errno)
            return -1
        return 0


def fake_ficlone(target_fd, source_fd):
    os.write(target_fd, os.pread(source_fd, os.fstat(source_fd).st_size, 0))


class WorktreeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(os.path.realpath(temporary.name))
        self.repo = self.root / 'repo'
        self.dest = self.root / 'new'
        (self.repo / 'app').mkdir(parents=True)
        run_git(self.repo, 'init', '-q', '-b', 'main')
        (self.repo / '.gitignore').write_text('node_modules/\ntarget/\ncustom/\n', encoding='utf-8')
        (self.repo / 'app' / 'main.py').write_text('print()\n', encoding='utf-8')
        run_git(self.repo, 'add', '.')
        run_git(self.repo, 'commit', '-qm', 'initial')
        self.add('node_modules/pkg/index.js', b'D' * 8192)
        self.add('node_modules/pkg/empty', b'')
        self.add('app/node_modules/tool', b'T' * 4096)
        (self.repo / 'app/node_modules/tool').chmod(0o755)
        self.add('custom/data', b'C' * 100)

    def add(self, rel, content):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def create(self, dest=None, backend='linux-fideduperange', **options):
        return worktree.create(str(dest or self.dest), repo=str(self.repo),
                               backend_detector=lambda _: backend, **options)

    def snapshot(self):
        return sorted(str(path) for path in self.root.rglob('*'))

    def worktree_count(self):
        result = subprocess.run(['git', '-C', str(self.repo), 'worktree', 'list'], capture_output=True, check=True)
        return len(result.stdout.splitlines())

    def assert_nothing_created(self):
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.worktree_count(), 1)
        self.assertEqual(list(self.root.rglob('.coldcleaner-worktree-*')), [])

    def test_dry_run_reports_savings_and_writes_nothing(self):
        before = self.snapshot()
        with patch.object(worktree, '_clone_new_file') as clone:
            result = self.create(branch='feat')
        clone.assert_not_called()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual((result['status'], result['mode'], result['backend']), ('ok', 'dry-run', 'linux-ficlone'))
        self.assertEqual({item['path']: (item['files'], item['bytes']) for item in result['directories']},
                         {'node_modules': (2, 8192), 'app/node_modules': (1, 4096)})
        self.assertEqual(result['estimated_saved_bytes'], 12288)
        self.assertFalse(result['created'])
        self.assertIn('Rerun with --apply', worktree.render_text(result))

    def test_apply_creates_worktree_on_both_backends(self):
        for backend, branch in (('linux-fideduperange', 'feat'), ('apfs-no-atomic-inplace', None)):
            with self.subTest(backend=backend):
                dest = self.root / backend
                with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone), \
                        patch.object(worktree, '_darwin_libc', return_value=FakeDarwinLibc()):
                    result = self.create(dest, backend, branch=branch, apply=True)
                self.assertEqual(result['status'], 'ok', result)
                self.assertEqual(result['backend'], worktree.CLONE_BACKENDS[backend])
                self.assertTrue(result['created'])
                self.assertEqual((result['cloned_files'], result['cloned_bytes']), (3, 12288))
                self.assertEqual((dest / 'node_modules/pkg/index.js').read_bytes(), b'D' * 8192)
                self.assertEqual((dest / 'node_modules/pkg/empty').read_bytes(), b'')
                source, made = self.repo / 'app/node_modules/tool', dest / 'app/node_modules/tool'
                self.assertEqual((made.stat().st_mode, made.stat().st_mtime_ns),
                                 (source.stat().st_mode, source.stat().st_mtime_ns))
                self.assertFalse((dest / 'custom').exists())
                status = subprocess.run(['git', '-C', str(dest), 'status', '--porcelain'],
                                        capture_output=True, check=True)
                self.assertEqual(status.stdout, b'')
                head = subprocess.run(['git', '-C', str(dest), 'branch', '--show-current'],
                                      capture_output=True, text=True, check=True)
                self.assertEqual(head.stdout.strip(), branch or '')
        self.assertEqual(list(self.root.rglob('.coldcleaner-worktree-*')), [])

    def test_unsupported_filesystem_creates_and_copies_nothing(self):
        result = self.create(backend='unsupported', apply=True)
        self.assertEqual((result['status'], result['apply_supported'], result['estimated_saved_bytes']),
                         ('unsupported', False, 0))
        self.assert_nothing_created()

    def test_failed_clone_check_creates_nothing_on_both_backends(self):
        libc = FakeDarwinLibc()
        for backend in ('linux-fideduperange', 'apfs-no-atomic-inplace'):
            for code, status in ((errno.EXDEV, 'unsupported'), (errno.ENOTSUP, 'unsupported'),
                                 (errno.EPERM, 'incomplete'), (errno.EACCES, 'incomplete')):
                with self.subTest(backend=backend, code=errno.errorcode[code]):
                    libc.error = code
                    with patch.object(worktree, '_ficlone_ioctl', side_effect=OSError(code, 'failed')), \
                            patch.object(worktree, '_darwin_libc', return_value=libc):
                        result = self.create(backend=backend, branch='feat', apply=True)
                    self.assertEqual((result['status'], result['created']), (status, False))
                    self.assert_nothing_created()
        with patch.object(worktree, '_darwin_libc', return_value=SimpleNamespace()):
            result = self.create(backend='apfs-no-atomic-inplace', apply=True)
        self.assertEqual(result['status'], 'unsupported')
        self.assert_nothing_created()

    def test_different_devices_are_unsupported(self):
        real_stat = os.stat

        def moved(path, *args, **kwargs):
            found = real_stat(path, *args, **kwargs)
            if str(path) != str(self.root):
                return found
            values = list(found)
            values[2] = found.st_dev + 1
            return os.stat_result(values)

        with patch.object(worktree.os, 'stat', side_effect=moved):
            result = self.create(apply=True)
        self.assertEqual(result['status'], 'unsupported')
        self.assert_nothing_created()

    def test_git_data_symlinks_and_guarded_folders_are_never_cloned(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'secret').write_bytes(b'secret')
        os.symlink(outside, self.repo / 'node_modules' / 'linked-dir')
        os.symlink(outside / 'secret', self.repo / 'node_modules' / 'linked-file')
        os.symlink(outside, self.repo / 'target')
        (self.repo / 'node_modules' / 'nested').mkdir()
        run_git(self.repo / 'node_modules' / 'nested', 'init', '-q')
        self.add('node_modules/nested/code', b'nested')
        self.add('node_modules/kept/.keep-local', b'')
        self.add('node_modules/kept/data', b'kept')
        self.add('node_modules/leased/.coldcleaner-lease', b'2999-01-01T00:00:00Z')
        self.add('node_modules/leased/data', b'leased')
        self.add('node_modules/private/data', b'private')
        with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone):
            result = self.create(apply=True, protected=[str(self.repo / 'node_modules' / 'private')])
        self.assertEqual(result['status'], 'ok', result)
        self.assertEqual([path.name for path in (self.dest / 'node_modules').iterdir()], ['pkg'])
        self.assertFalse(os.path.lexists(self.dest / 'target'))
        self.assertEqual(result['skipped']['nested_git_repo'], 1)
        self.assertGreaterEqual(result['skipped']['symlink'], 2)

    def test_guarded_top_level_folder_is_skipped(self):
        cases = [('.keep-local', b'', 'protected'), ('.coldcleaner-lease', b'2999-01-01T00:00:00Z', 'leased')]
        for name, content, reason in cases:
            with self.subTest(name=name):
                marker = self.add(f'node_modules/{name}', content)
                result = self.create()
                self.assertEqual([item['path'] for item in result['directories']], ['app/node_modules'])
                self.assertEqual(result['skipped'][reason], 1)
                marker.unlink()

    def test_include_replaces_defaults_and_rejects_unsafe_names(self):
        result = self.create(includes=['custom'])
        self.assertEqual([item['path'] for item in result['directories']], ['custom'])
        for name in ('', '.', '..', '.git', '.GIT', 'a/b', 'a\\b', '/abs', '.cursor'):
            with self.subTest(name=name), self.assertRaises(argparse.ArgumentTypeError):
                worktree.include_name(name)

    def test_bad_destination_branch_and_base_are_refused(self):
        run_git(self.repo, 'branch', 'taken')
        cases = [
            (dict(dest=self.repo), 'already exists'),
            (dict(dest=self.repo / '.git' / 'new'), 'Git metadata'),
            (dict(dest=self.repo / 'node_modules' / 'new'), 'inside a directory to clone'),
            (dict(dest=self.repo / 'app' / 'main.py' / 'new'), 'not a directory'),
            (dict(protected=[str(self.root)]), 'protected'),
            (dict(protected=[str(self.dest)]), 'protected'),
            (dict(branch='taken'), 'already exists'),
            (dict(branch='-f'), 'invalid branch'),
            (dict(branch='bad..name'), 'invalid branch'),
            (dict(base='missing'), ''),
            (dict(base='--all'), ''),
        ]
        for options, message in cases:
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, message):
                self.create(apply=True, **options)
        self.assert_nothing_created()

    def test_destination_symlink_is_refused(self):
        self.dest.symlink_to(self.root / 'elsewhere')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            self.create(apply=True)

    def test_base_commit_decides_what_can_be_cloned(self):
        (self.repo / 'late').mkdir()
        (self.repo / 'late' / 'file').write_bytes(b'x')
        (self.repo / '.gitignore').write_text('node_modules/\ntarget/\ncustom/\nvenv/\n', encoding='utf-8')
        run_git(self.repo, 'add', '.')
        run_git(self.repo, 'commit', '-qm', 'later')
        self.add('late/node_modules/x', b'x')
        self.add('venv/lib', b'v')
        with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone):
            result = self.create(base='HEAD~1', apply=True)
        self.assertEqual(result['status'], 'ok', result)
        self.assertEqual(result['skipped']['parent_missing_at_base'], 1)
        self.assertEqual(result['skipped']['not_ignored_at_base'], 1)
        self.assertEqual({item['path']: item['action'] for item in result['directories']},
                         {'node_modules': 'cloned', 'app/node_modules': 'cloned', 'venv': 'skipped'})
        self.assertFalse((self.dest / 'venv').exists())

    def test_folder_tracked_now_or_at_base_is_not_cloned(self):
        self.add('target/kept', b'tracked')
        run_git(self.repo, 'add', '-f', 'target/kept')
        run_git(self.repo, 'commit', '-qm', 'track target')
        self.add('target/built', b'built')
        self.assertNotIn('target', [item['path'] for item in self.create()['directories']])
        run_git(self.repo, 'rm', '-q', '--cached', 'target/kept')
        run_git(self.repo, 'commit', '-qm', 'untrack target')
        result = self.create(base='HEAD~1')
        self.assertNotIn('target', [item['path'] for item in result['directories']])
        self.assertEqual(result['skipped']['tracked_at_base'], 1)

    def test_virtual_environment_that_ignores_itself_is_cloned(self):
        self.add('.venv/.gitignore', b'*\n')
        self.add('.venv/lib/module.py', b'module')
        with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone):
            result = self.create(apply=True)
        self.assertEqual(result['status'], 'ok', result)
        self.assertEqual((self.dest / '.venv/lib/module.py').read_bytes(), b'module')
        status = subprocess.run(['git', '-C', str(self.dest), 'status', '--porcelain'], capture_output=True, check=True)
        self.assertEqual(status.stdout, b'')

    def test_failed_folder_is_cleaned_up_and_the_rest_continue(self):
        real_clone = worktree._clone_new_file

        def clone(source, target, st, backend):
            if source.endswith('index.js') and not target.endswith('probe'):
                raise reflink.UnsupportedReflinkError(errno.EXDEV, 'cross-device')
            real_clone(source, target, st, backend)

        with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone), \
                patch.object(worktree, '_clone_new_file', side_effect=clone):
            result = self.create(apply=True)
        self.assertEqual((result['status'], result['created']), ('incomplete', True))
        self.assertEqual({item['path']: item['action'] for item in result['directories']},
                         {'node_modules': 'failed', 'app/node_modules': 'cloned'})
        self.assertEqual(result['cloned_bytes'], 4096)
        self.assertFalse((self.dest / 'node_modules').exists())
        self.assertTrue((self.repo / 'node_modules/pkg/index.js').exists())
        self.assertEqual(list(self.root.rglob('.coldcleaner-worktree-*')), [])

    def test_git_worktree_add_failure_is_incomplete(self):
        run_git(self.repo, 'branch', 'feat/one')
        with patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone):
            result = self.create(branch='feat/one/two', apply=True)
        self.assertEqual((result['status'], result['created'], result['cloned_files']), ('incomplete', False, 0))
        self.assertTrue(result['errors'])
        self.assert_nothing_created()

    def test_clone_refuses_symlinked_changed_and_existing_paths(self):
        source = self.repo / 'node_modules/pkg/index.js'
        st = source.lstat()
        made = self.root / 'made'
        link = self.root / 'link'
        link.symlink_to(source)
        for backend in ('linux-ficlone', 'apfs-clonefile'):
            with self.subTest(backend=backend), \
                    patch.object(worktree, '_ficlone_ioctl', side_effect=fake_ficlone), \
                    patch.object(worktree, '_darwin_libc', return_value=FakeDarwinLibc()):
                with self.assertRaises(OSError):
                    worktree._clone_new_file(str(link), str(made), st, backend)
                self.assertFalse(made.exists())
                made.write_bytes(b'existing')
                with self.assertRaises(FileExistsError):
                    worktree._clone_new_file(str(source), str(made), st, backend)
                self.assertEqual(made.read_bytes(), b'existing')
                made.unlink()
                made.symlink_to(self.root / 'elsewhere')
                with self.assertRaises(FileExistsError):
                    worktree._clone_new_file(str(source), str(made), st, backend)
                self.assertFalse((self.root / 'elsewhere').exists())
                made.unlink()
        source.write_bytes(b'changed')
        with self.assertRaises(reflink.FileChangedError):
            worktree._clone_new_file(str(source), str(made), st, 'linux-ficlone')
        self.assertFalse(made.exists())

    def run_cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()), \
                patch.object(cli.rules, 'DEFAULT_PATH', self.root / 'no-rules.toml'):
            try:
                code = cli.main(['worktree', *args])
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue()

    def test_cli_json_text_help_and_exit_codes(self):
        repo = ('--repo', str(self.repo))
        with patch.object(reflink, 'detect_backend', return_value='linux-fideduperange'):
            for flag in ((), ('--dry-run',)):
                code, output = self.run_cli(str(self.dest), *repo, *flag, '--json')
                result = json.loads(output)
                self.assertEqual((code, result['schema_version'], result['status'], result['mode']),
                                 (0, 1, 'ok', 'dry-run'))
            code, output = self.run_cli(str(self.dest), *repo)
            self.assertEqual(code, 0)
            self.assertIn('Estimated savings: 12.0 KiB', output)
            code, output = self.run_cli(str(self.repo), *repo, '--json')
            self.assertEqual((code, json.loads(output)['status']), (1, 'refused'))
            self.assertEqual(self.run_cli(str(self.repo), *repo)[0], 2)
            for bad in (('--include', '.git'), ('--dry-run', '--apply')):
                code, output = self.run_cli(str(self.dest), *repo, *bad, '--json')
                self.assertEqual((code, json.loads(output)['status']), (2, 'incomplete'))
            for missing in ((), ('',)):
                code, output = self.run_cli(*missing, *repo, '--apply', '--json')
                self.assertEqual((code, json.loads(output)['status']), (2, 'incomplete'))
                self.assertEqual(self.run_cli(*missing, *repo, '--apply')[0], 2)
        with patch.object(reflink, 'detect_backend', return_value='unsupported'):
            code, output = self.run_cli(str(self.dest), *repo, '--apply', '--json')
            self.assertEqual((code, json.loads(output)['status']), (1, 'unsupported'))
        code, output = self.run_cli('--help')
        self.assertEqual(code, 0)
        self.assertIn('Never falls back to a full copy', ' '.join(output.split()))
        self.assert_nothing_created()

    def test_cli_honors_protected_paths_and_refuses_bad_rules(self):
        path = self.root / 'rules.toml'
        path.write_text('not valid', encoding='utf-8')
        code, output = self.run_cli(str(self.dest), '--repo', str(self.repo), '--rules', str(path), '--json')
        self.assertEqual((code, json.loads(output)['status']), (1, 'refused'))
        with patch.object(cli, '_reflink_rules_protected', return_value=[str(self.repo)]):
            code, output = self.run_cli(str(self.dest), '--repo', str(self.repo), '--apply', '--json')
        self.assertEqual((code, json.loads(output)['status']), (1, 'refused'))
        self.assertIn('protected location', json.loads(output)['reason'])
        self.assert_nothing_created()


if __name__ == '__main__':
    unittest.main()
