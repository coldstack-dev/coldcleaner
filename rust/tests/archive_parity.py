"""Compare recovery coverage and diagnostics on the same real archives."""
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

from cli_parity import BIN, ROOT

sys.path.insert(0, str(ROOT))
from coldcleaner import store
from tests import test_verify_archives as fixtures


class StoreParity(unittest.TestCase):
    setUp = fixtures.VerifyArchivesTests.setUp
    snapshot = fixtures.VerifyArchivesTests.snapshot
    bundle = fixtures.VerifyArchivesTests.bundle
    tar = fixtures.VerifyArchivesTests.tar
    preserve = fixtures.VerifyArchivesTests.preserve
    preserve_worktree_with_links = fixtures.VerifyArchivesTests.preserve_worktree_with_links
    rewrite_members = fixtures.VerifyArchivesTests.rewrite_members

    def compare(self, *flags):
        args = ['verify-archives', '--rules', self.rules, '--json', *flags]
        before = self.snapshot()
        expected = None
        for engine in ['python', 'rust', 'standalone']:
            command = [BIN] if engine == 'standalone' else [sys.executable, '-B', '-m', 'coldcleaner']
            result = subprocess.run([*command, *args], cwd=ROOT, timeout=45, capture_output=True,
                                    env=dict(os.environ, COLDCLEANER_RS=str(BIN), COLDCLEANER_ENGINE=engine))
            self.assertIn(result.returncode, (0, 1, 2), result.stderr[-500:])
            observed = (result.returncode, json.loads(result.stdout))
            if expected is None:
                expected = observed
            self.assertEqual(observed, expected, engine)
            self.assertEqual(self.snapshot(), before)
        return expected

    def test_three_formats_legacy_and_host_filter(self):
        for name, suffix in [('a', '.tar'), ('b', '.tar.gz'), ('c', '.tar.zst')]:
            self.bundle(name=name, suffix=suffix)
        self.bundle(name='legacy', legacy=True)
        self.bundle('retired', 'retired')
        code, data = self.compare('--deep', '--no-cache')
        self.assertEqual((code, data['healthy'], data['hashed_archives']), (0, 5, 4))
        _, data = self.compare('--host', 'retired', '--limit', '1')
        self.assertEqual((data['healthy'], data['total_archives']), (1, 1))

    def test_corrupt_receipts_tampered_files_and_missing_data(self):
        for i in range(3):
            self.bundle(name='missing-' + str(i))[i].unlink()
        for i, invalid in enumerate(['{', '{"manifest":{},"manifest":{}}', '{"value": 1e999}']):
            self.bundle(name='invalid-' + str(i))[2].write_text(invalid)
        target, _, _ = self.bundle(name='tampered', suffix='.tar')
        self.tar(target, b'altered bytes')
        code, data = self.compare('--deep')
        self.assertEqual((code, data['incomplete'], data['corrupt']), (1, 3, 4))
        self.assertIn('sha256_mismatch', {i['code'] for i in data['issues']})

    def test_tar_end_blocks_and_compressed_trailers(self):
        for i, suffix in enumerate(['.tar', '.tar.gz', '.tar.zst']):
            target, _, _ = self.bundle(name='bad-trailer-' + str(i), suffix=suffix)
            buf = target.read_bytes()
            target.write_bytes(buf[:3*512+1] if not i else buf[:-1])
            self.records[-1] = replace(self.records[-1], archive_bytes=target.stat().st_size)
        store._write_index(self.nas, self.records)
        self.assertEqual(self.compare()[1]['corrupt'], 3)

    def test_index_and_payload_fifos_and_linked_directories(self):
        target, _, receipt = self.bundle()
        target.unlink()
        target.symlink_to(self.rules)
        receipt.unlink()
        os.mkfifo(receipt)
        (self.nas / 'bad').symlink_to(self.reports)
        os.mkfifo(self.nas / 'pipe')
        self.assertEqual(self.compare('--deep')[1]['unsafe_entries'], 3)
        index = self.nas / 'INDEX.csv'
        index.unlink()
        os.mkfifo(index)
        self.assertEqual(self.compare()[1]['unsafe_entries'], 4)

    def test_malformed_index_and_staging_artifacts(self):
        target, _, _ = self.bundle()
        (self.nas / 'INDEX.csv').write_text('not an index\n')
        target.with_suffix('.partial').touch()
        (target.parent / 'attempt.creating').touch()
        (self.nas / '.attempts').mkdir()
        (self.nas / '.attempts' / 'local+sample').touch()
        _, data = self.compare()
        self.assertEqual((data['corrupt'], data['incomplete']), (1, 3))
        (self.nas / 'INDEX.csv').unlink()
        self.assertEqual(self.compare()[1]['incomplete'], 4)

    def test_unsafe_members_are_never_extracted(self):
        for i, (path, kind) in enumerate([('../escape', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE),
                                           ('project/pipe', tarfile.FIFOTYPE), ('project/link', tarfile.SYMTYPE)]):
            target, _, _ = self.bundle(name='unsafe-' + str(i), suffix='.tar')
            member = tarfile.TarInfo(path)
            member.type = kind
            member.linkname = 'info.txt'
            self.tar(target, extra=member)
        self.assertEqual(self.compare()[1]['unsafe_entries'], 4)
        self.assertFalse((self.root / 'escape').exists())

    def test_live_git_recovery_receipt_and_chained_links(self):
        record = self.preserve_worktree_with_links()
        code, data = self.compare('--deep')
        self.assertEqual((code, data['hashed_archives']), (0, 1))
        target = Path(record.archive_path)
        receipt = target.with_suffix('.sha256.json')
        links = {'project/chain': 'sub/alias/../escape'}
        self.rewrite_members(record, links)
        metadata = json.loads(receipt.read_text())
        metadata['manifest']['project/chain'] = dict(link=links['project/chain'])
        receipt.write_text(json.dumps(metadata))
        self.assertEqual(self.compare('--deep')[1]['unsafe_entries'], 1)

    def test_legacy_requires_ordered_safe_members_and_full_path_headers(self):
        source = self.root / 'workspace'
        directory = source / ('x' * 180)
        directory.mkdir(parents=True)
        (directory / 'report:done').write_text('done')
        self.preserve(source)
        self.assertEqual(self.compare('--deep')[1]['healthy'], 1)

    def test_bad_filter_and_missing_store_are_incomplete(self):
        for options in [('--limit', '0'), ('--host', '../bad')]:
            self.assertEqual(self.compare(*options)[0], 2)
        self.nas.rmdir()
        self.nas.symlink_to(self.reports)
        self.assertEqual(self.compare()[0], 2)


if __name__ == '__main__':
    unittest.main()
