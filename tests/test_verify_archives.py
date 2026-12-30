import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from compression import zstd
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from coldcleaner import hosts, mcp, reclaim, scan_cache, store, verify_archives
from tests import outside_git
from tests.test_mcp_and_status import _dir_snapshot, _write_rules

DAY = '2026-01-01'
DATA = b'original data'
MEMBER = 'project/info.txt'


@unittest.skipUnless(os.open in os.supports_dir_fd, 'requires descriptor-relative filesystem operations')
class VerifyArchivesTests(unittest.TestCase):
    def setUp(self):
        base = outside_git.choose(tempfile.gettempdir(), ('/var/tmp', '/tmp'))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=base))).resolve()
        self.nas = self.root / 'nas'
        self.nas.mkdir()
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        (self.reports / 'existing.json').write_text('{}')
        self.scratch = self.root / 'scratch'
        self.scratch.mkdir()
        self.enterContext(patch.dict(os.environ, HOME=str(self.root), TMPDIR=str(self.scratch)))
        cache = scan_cache.default_cache_path()
        self.cache = cache.parent.parent
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b'existing cache')
        self.enterContext(patch.dict(hosts.HOSTS, clear=True))
        self.rules = _write_rules(self.root, report_dir=self.reports, nas_root=self.nas)
        self.records = []

    def tar(self, target, content=DATA, *, extra=None):
        mode = 'w:gz' if target.name.endswith('.gz') else 'w'
        with io.BytesIO() as output:
            with tarfile.open(fileobj=output, mode=mode) as archive:
                directory = tarfile.TarInfo('project')
                directory.type = tarfile.DIRTYPE
                archive.addfile(directory)
                item = tarfile.TarInfo(MEMBER)
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
                if extra is not None:
                    archive.addfile(extra)
            data = output.getvalue()
        target.write_bytes(zstd.compress(data) if target.name.endswith('.zst') else data)

    def bundle(self, host='local', name='bundle', suffix='.tar.zst', *, legacy=False):
        folder = self.nas / host / DAY
        if not legacy:
            folder /= name
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / (name + suffix)
        self.tar(target)
        listing = folder / (name + '.files.txt')
        listing.write_text(f'project/\n{MEMBER}\n')
        receipt = target.with_suffix('.sha256.json')
        if not legacy:
            receipt.write_text(json.dumps(dict(host=host, source='/data/project', git=None,
                                               manifest={'project': None, MEMBER: hashlib.sha256(DATA).hexdigest()})))
        self.records.append(store.Record(name, DAY, host, '/data/project', str(target),
                                         len(DATA), target.stat().st_size, 2, 'stored'))
        store._write_index(self.nas, self.records)
        return target, listing, receipt

    def cli(self, *args, structured=True, timeout=15):
        return subprocess.run(
            [sys.executable, '-B', '-m', 'coldcleaner', 'verify-archives', '--rules', str(self.rules),
             *(['--json'] if structured else []), *args],
            capture_output=True, text=True, timeout=timeout,
        )

    def preserve(self, source, *, agent=False):
        record, _, _ = reclaim.preserve(hosts.LOCAL, str(source), self.nas, lambda: None, agent=agent)
        return record

    def preserve_worktree_with_links(self):
        repo = self.root / 'repo'
        worktree = self.root / 'project'

        def git(*args):
            subprocess.run(['git', *args], capture_output=True, check=True)

        git('init', '-q', str(repo))
        (repo / 'AGENTS.md').write_text('original')
        git('-C', str(repo), 'add', 'AGENTS.md')
        git('-C', str(repo), '-c', 'user.name=Test', '-c', 'user.email=test@localhost',
            'commit', '-qm', 'initial')
        git('-C', str(repo), 'worktree', 'add', '-q', '--detach', str(worktree))
        (worktree / 'CLAUDE.md').symlink_to('AGENTS.md')
        (worktree / 'sub').mkdir()
        (worktree / 'sub' / 'alias').symlink_to('..')
        (worktree / 'chain').symlink_to('sub/alias/AGENTS.md')
        return self.preserve(worktree, agent=True)

    def rewrite_members(self, record, changes):
        target = Path(record.archive_path)
        with io.BytesIO() as output:
            with tarfile.open(target, 'r:zst') as original, tarfile.open(fileobj=output, mode='w:zst') as updated:
                for member in original:
                    if member.issym() and member.name in changes:
                        member.linkname = changes[member.name]
                    content = original.extractfile(member) if member.isfile() else None
                    if member.isfile() and member.name in changes:
                        value = changes[member.name]
                        member.size = len(value)
                        content = io.BytesIO(value)
                    updated.addfile(member, content)
            target.write_bytes(output.getvalue())
        store._write_index(self.nas, [replace(record, archive_bytes=target.stat().st_size)])

    def rpc(self, arguments, *, budget=mcp.MAX_OUTPUT_BYTES):
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                   'params': {'name': 'cleaner_verify_archives', 'arguments': arguments}}
        return mcp.handle_request(request, self.rules, max_output_bytes=budget)

    def snapshot(self):
        return [(path.stat().st_mtime_ns, _dir_snapshot(path))
                for path in (self.nas, self.reports, self.cache, self.scratch)]

    def test_cli_deep_checks_selected_archives_without_writes(self):
        self.bundle('retired', 'z-last', '.tar.gz')
        self.bundle('retired', 'a-first')
        self.bundle('local', 'broken')[1].unlink()
        before = self.snapshot()
        result = self.cli('--host', 'retired', '--deep', '--limit', '1', '--no-cache')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual((payload['schema_version'], payload['checked'], payload['healthy'], payload['total_archives'],
                          payload['hashed_archives'], payload['deep'], payload['issues']),
                         (1, 1, 1, 2, 1, True, []))
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.cli('--host', 'retired', structured=False).stdout.strip(),
                         '2 archives checked, 2 healthy, 0 issues')
        result = self.cli('--host', 'local')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'], 'attention')

    def test_limit_selects_first_archive_in_path_order(self):
        self.bundle(name='z-last')
        self.bundle(name='a-first')[0].unlink()
        result = verify_archives.verify(self.nas, limit=1)
        self.assertEqual((result['checked'], result['total_archives'], result['incomplete']), (1, 2, 1))
        self.assertTrue(result['issues'][0]['archive'].endswith('a-first/a-first.tar.zst'))

    def test_legacy_file_list_has_no_hash_coverage(self):
        self.bundle(legacy=True)
        result = verify_archives.verify(self.nas, deep=True)
        self.assertEqual((result['checked'], result['healthy'], result['hashed_archives']), (1, 1, 0))

    def test_missing_payload_listing_or_receipt(self):
        for index, name in enumerate(('payload', 'listing', 'receipt')):
            self.bundle(name=name)[index].unlink()
        result = verify_archives.verify(self.nas)
        self.assertEqual((result['checked'], result['incomplete'], result['healthy']), (3, 3, 0))
        self.assertEqual([issue['code'] for issue in result['issues']], ['missing_file'] * 3)

    def test_strict_and_bounded_receipts(self):
        for name, value in [('malformed', '{'), ('nan', '{"value": NaN}'), ('infinity', '{"value": Infinity}'),
                            ('overflow', '{"value": 1e999}'), ('oversized', ' ' * 4097),
                            ('duplicate', '{"value": 0, "value": 1}')]:
            self.bundle(name=name)[2].write_text(value)
        with patch.object(verify_archives, 'MAX_METADATA_BYTES', 4096):
            result = verify_archives.verify(self.nas)
        self.assertEqual((result['corrupt'], result['total_issues']), (6, 6))
        self.assertEqual({issue['code'] for issue in result['issues']}, {'invalid_bundle'})

    def test_nonfinite_numbers_in_otherwise_valid_metadata(self):
        _, _, receipt = self.bundle()
        value = receipt.read_text()
        for number in ('NaN', 'Infinity', '-Infinity', '1e999'):
            with self.subTest(number=number):
                receipt.write_text(value[:-1] + ', "value": ' + number + '}')
                self.assertEqual(verify_archives.verify(self.nas)['corrupt'], 1)

    def test_deep_finds_same_size_payload_tampering(self):
        target, _, _ = self.bundle(suffix='.tar')
        self.tar(target, b'altered bytes')
        self.assertEqual(verify_archives.verify(self.nas)['healthy'], 1)
        result = self.cli('--deep')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)['issues'][0]['code'], 'sha256_mismatch')

    def test_deep_checks_large_receipt_and_many_tar_path_headers(self):
        source = self.root / 'project'
        folder = source.joinpath(*(['d' * 150] * 5))
        folder.mkdir(parents=True)
        for number in range(22000):
            (folder / f'entry-{number:05}').touch()
        record = self.preserve(source)
        target = Path(record.archive_path)
        self.assertGreater(target.with_suffix('.sha256.json').stat().st_size, 16 * 1024 * 1024)
        with tarfile.open(target, 'r:zst', stream=True) as archive:
            path_bytes = sum(len(member.pax_headers.get('path', '').encode('utf-8')) for member in archive)
        self.assertGreater(path_bytes, 16 * 1024 * 1024)
        result = self.cli('--deep', timeout=90)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual((payload['healthy'], payload['hashed_archives']), (1, 1))

    def test_deep_checks_files_in_real_worktree_archive_with_internal_links(self):
        record = self.preserve_worktree_with_links()
        result = self.cli('--deep')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual((payload['healthy'], payload['hashed_archives']), (1, 1))

        self.rewrite_members(record, {'project/AGENTS.md': b'tampered'})
        result = self.cli('--deep')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload['corrupt'], 1)
        self.assertEqual(payload['issues'][0]['code'], 'sha256_mismatch')

    def test_real_worktree_archive_rejects_mismatched_and_unsafe_links(self):
        record = self.preserve_worktree_with_links()
        target = Path(record.archive_path)
        receipt = target.with_suffix('.sha256.json')
        original_tar = target.read_bytes()
        original_receipt = receipt.read_text()
        for scenario, changes in (
            ('mismatch', {'project/CLAUDE.md': 'chain'}),
            ('escape', {'project/CLAUDE.md': '../outside'}),
            ('absolute', {'project/CLAUDE.md': '/outside'}),
            ('chained escape', {'project/chain': 'sub/alias/../outside'}),
            ('cycle', {'project/CLAUDE.md': 'chain', 'project/chain': 'CLAUDE.md'}),
        ):
            with self.subTest(scenario=scenario):
                target.write_bytes(original_tar)
                self.rewrite_members(record, changes)
                saved = json.loads(original_receipt)
                if scenario != 'mismatch':
                    for name, link in changes.items():
                        saved['manifest'][name] = {'link': link}
                receipt.write_text(json.dumps(saved))
                result = self.cli('--deep')
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual(payload['issues'][0]['code'], 'unsafe_member')

    def test_real_archive_accepts_posix_colons_in_member_paths(self):
        source = self.root / 'project'
        (source / 'src').mkdir(parents=True)
        (source / 'src' / 'run-2026-11-29T12:00:00.log').write_text('completed')
        self.preserve(source)
        for flags in ((), ('--deep',)):
            with self.subTest(flags=flags):
                result = self.cli(*flags)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                payload = json.loads(result.stdout)
                self.assertEqual((payload['healthy'], payload['hashed_archives']), (1, int(bool(flags))))

    def test_truncated_tar_and_damaged_compressed_trailer(self):
        target, _, _ = self.bundle(name='compressed', suffix='.tar.gz')
        data = target.read_bytes()
        target.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        target, _, _ = self.bundle(name='short', suffix='.tar')
        target.write_bytes(target.read_bytes()[:3 * tarfile.BLOCKSIZE + 1])
        self.records[-1] = store.Record('short', DAY, 'local', '/data/project', str(target),
                                        len(DATA), target.stat().st_size, 2, 'stored')
        store._write_index(self.nas, self.records)
        self.assertEqual(verify_archives.verify(self.nas)['corrupt'], 2)

    def test_unsafe_tar_members_and_manifest_mismatch(self):
        for name, member_type in (('../escape', tarfile.REGTYPE), ('/escape', tarfile.REGTYPE),
                                  ('project/link', tarfile.SYMTYPE), ('project/pipe', tarfile.FIFOTYPE)):
            with self.subTest(name=name):
                target, _, _ = self.bundle(suffix='.tar')
                member = tarfile.TarInfo(name)
                member.type = member_type
                member.linkname = 'info.txt'
                self.tar(target, extra=member)
                self.assertEqual(verify_archives.verify(self.nas)['issues'][0]['code'], 'unsafe_member')
                self.records.clear()
        self.tar(target, extra=tarfile.TarInfo('project/unlisted'))
        self.assertEqual(verify_archives.verify(self.nas)['corrupt'], 1)

    def test_store_links_and_fifos_are_rejected(self):
        target, _, receipt = self.bundle()
        outside = self.root / 'outside'
        outside.mkdir()
        outside_target = outside / 'copy.tar.zst'
        target.rename(outside_target)
        target.symlink_to(outside_target)
        receipt.unlink()
        os.mkfifo(receipt)
        (self.nas / 'linked').symlink_to(outside, target_is_directory=True)
        os.mkfifo(self.nas / 'pipe')
        result = self.cli('--deep')
        self.assertEqual(result.returncode, 1, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload['unsafe_entries'], 3)
        self.assertNotIn(str(outside), result.stdout)
        target.unlink()
        os.link(outside_target, target)
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['unsafe_entries'], 3)

    def test_staging_and_orphaned_bundles(self):
        target, _, _ = self.bundle()
        target.with_suffix('.partial').touch()
        (target.parent / 'attempt.creating').touch()
        (self.nas / '.attempts').mkdir()
        (self.nas / '.attempts' / f'local+{DAY}+bundle').touch()
        (self.nas / 'INDEX.csv').unlink()
        result = verify_archives.verify(self.nas, host='local')
        self.assertEqual(result['incomplete'], 4)
        self.assertEqual({row['code'] for row in result['issues']}, {'staging_artifact', 'unindexed_bundle'})

    def test_invalid_input_and_missing_or_linked_store_exit_two(self):
        for args in (('--limit', '0'), ('--limit', 'many'), ('--host', '../bad'), ('--unknown',)):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)['status'], 'incomplete')
        self.nas.rmdir()
        self.assertEqual(self.cli().returncode, 2)
        self.nas.symlink_to(self.reports, target_is_directory=True)
        self.assertEqual(self.cli().returncode, 2)
        self.rules.write_text('alert_pct = false')
        self.assertEqual(self.cli().returncode, 2)

    def test_index_never_opens_fifo_or_follows_symlink(self):
        self.bundle()
        index = self.nas / 'INDEX.csv'
        index.unlink()
        os.mkfifo(index)
        result = self.cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)['issues'][0]['archive'], 'INDEX.csv')
        index.unlink()
        index.symlink_to(self.rules)
        self.assertEqual(json.loads(self.cli().stdout)['unsafe_entries'], 1)

    def test_mcp_validation_and_zero_writes(self):
        tool = mcp.TOOL_MAP['cleaner_verify_archives']
        self.assertEqual(tool['annotations'], mcp.READ_ONLY_ANNOTATIONS)
        self.assertEqual(set(tool['inputSchema']['properties']), {'deep', 'host', 'limit', 'no_cache'})
        for arguments in (None, [], {'rules': '/secret'}, {'host': ''}, {'host': 'a\0b'}, {'host': 1},
                          {'deep': 'false'}, {'no_cache': 1}, {'limit': True}, {'limit': 1.0},
                          {'limit': 0}, {'limit': mcp.MAX_LIMIT + 1}):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.rpc(arguments)['error']['code'], -32602)
        self.bundle()
        before = self.snapshot()
        response = self.rpc({'host': 'local', 'deep': True, 'no_cache': True, 'limit': 1})
        self.assertFalse(response['result']['isError'])
        payload = json.loads(response['result']['content'][0]['text'])
        self.assertEqual((payload['schema_version'], payload['healthy'], payload['hashed_archives']), (1, 1, 1))
        self.assertEqual(before, self.snapshot())

    def test_mcp_wire_budget_preserves_counts_and_redacts_paths(self):
        for number in range(12):
            (self.nas / (f'{number:02}' + '雪' * 70 + '.partial')).touch()
        wire = self.rpc({}, budget=1024)
        self.assertLessEqual(len(json.dumps(wire, separators=(',', ':')).encode('utf-8')), 1024)
        payload = json.loads(wire['result']['content'][0]['text'])
        self.assertTrue(payload['truncated'])
        self.assertEqual((payload['incomplete'], payload['total_issues']), (12, 12))
        self.assertGreater(len(payload['issues']), 0)
        self.assertLess(len(payload['issues']), payload['total_issues'])
        self.rules.unlink()
        wire = self.rpc({})
        self.assertTrue(wire['result']['isError'])
        self.assertNotIn(str(self.root), json.dumps(wire))
