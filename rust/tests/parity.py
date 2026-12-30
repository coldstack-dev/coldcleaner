"""Differential tests against the shipped Python scanner. Run from a checkout."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from coldcleaner import hosts, reclaim, reclaim_probe as probe
from tests import outside_git

BIN = str(Path(os.environ.get('COLDCLEANER_RS', ROOT / 'rust/target/release/coldcleaner-rs')).resolve())


class ScannerParity(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory(dir=outside_git.choose(Path.home())))
        self.path = Path(self.temp) / 'case'
        self.path.mkdir()
        self.enterContext(patch.dict(os.environ, COLDCLEANER_RS=BIN, COLDCLEANER_ENGINE='rust', HOME=self.temp))

    def native(self, op, **params):
        result = subprocess.run([BIN, '_scan-v1'], input=json.dumps(dict(op=op, **params)).encode(),
                                capture_output=True, timeout=30, check=True)
        return json.loads(result.stdout)['result']

    def test_direct_digest_includes_file_types_times_unicode_and_hardlinks(self):
        (self.path / 'dir').mkdir()
        (self.path / 'dir/🐟').write_bytes(b'x')
        (self.path / 'dir-out').write_bytes(b'abc')
        (self.path / 'rené').hardlink_to(self.path / 'dir/🐟')
        if os.name == 'posix':
            (self.path / os.fsdecode(b'x-\xff')).touch()
            (self.path / 'x-💾').touch()
            (self.path / 'x-\ue000').touch()
        for rebuild in (True, False):
            actual = self.native('tree', path=os.fsencode(self.path).hex(), rebuild=rebuild)
            self.assertEqual(actual, probe.tree(self.path, rebuild=rebuild))
            for engine in ('python', 'rust'):
                with patch.dict(os.environ, COLDCLEANER_ENGINE=engine), reclaim.preview_engine(True):
                    guarded = reclaim.probe(hosts.LOCAL, 'guard', path=str(self.path),
                                            activity=dict(threads=[], blocked=[], references=[]))
                self.assertEqual(guarded, probe.tree(self.path))

    def test_freeable_bytes_exclude_blocks_kept_by_outside_names(self):
        (self.path / 'deps').mkdir()
        app = self.path / 'deps/app-1'
        app.write_bytes(b'a' * 40_000)
        (self.path / 'app').hardlink_to(app)
        store = self.path.parent / 'store'
        store.write_bytes(b's' * 80_000)
        (self.path / 'shared').hardlink_to(store)
        for rebuild in (True, False):
            with self.subTest(rebuild=rebuild):
                actual = self.native('tree', path=os.fsencode(self.path).hex(), rebuild=rebuild)
                self.assertEqual(actual, probe.tree(self.path, rebuild=rebuild))
                once = probe.measure(str(self.path), time.monotonic() + 30)['bytes']
                self.assertEqual(actual['freeable'], once - probe.allocation(store.lstat()))
                self.assertEqual(actual['bytes'], once + probe.allocation(app.lstat()))

    def test_linked_files_that_keep_space_match_in_order_names_and_counts(self):
        outside = self.path.parent
        names = [os.fsencode('é'), b'x-\xff', 'x-💾'.encode(), 'x-\ue000'.encode(), b'a', b'b', b'c'] if os.name == 'posix' else [
            name.encode() for name in 'abcdefg']
        for number, name in enumerate(names):
            source = outside / f'store-{number}'
            source.write_bytes(b's' * (80_000 if number == 6 else 40_000))
            (self.path / os.fsdecode(name)).hardlink_to(source)
        (self.path / 'again').hardlink_to(outside / 'store-6')
        (outside / 'extra').hardlink_to(outside / 'store-6')
        for rebuild in (True, False):
            with self.subTest(rebuild=rebuild):
                actual = self.native('tree', path=os.fsencode(self.path).hex(), rebuild=rebuild)
                self.assertEqual(actual, probe.tree(self.path, rebuild=rebuild))
                kept = actual.get('linked_outside', {})
                self.assertEqual((kept.get('files'), len(kept.get('largest', []))), (7, 5))
                self.assertEqual((kept['largest'][0]['path'], kept['largest'][0]['other_names']), ('case/again', 2))
                self.assertEqual(kept['bytes'], sum(probe.allocation((outside / f'store-{n}').lstat()) for n in range(7)))

    def test_parallel_size_duplicates_exclusions_sparse_links_and_broken_links(self):
        folder = self.path / 'multi\nline'
        folder.mkdir()
        (folder / 'block').write_bytes(b'y' * 12345)
        (self.path / 'alias').hardlink_to(folder / 'block')
        (self.path / 'link').symlink_to(self.path.parent)
        (self.path / 'broken').symlink_to(self.path / 'not-found')
        with (folder / 'sparse').open('wb') as f:
            f.truncate(1024 ** 3)
        paths = [self.path, folder, folder / 'sparse', self.path / 'broken', self.path / 'missing', self.path]
        for excluded in ([], [folder]):
            result = self.native('sizes', paths=[os.fsencode(p).hex() for p in paths],
                                 skip=[os.fsencode(p).hex() for p in excluded], seconds=30)
            self.assertEqual(result, [probe.measure(str(p), time.monotonic()+30, set(map(str, excluded))) for p in paths])

    def test_descendant_fast_path_requires_a_complete_clear_walk(self):
        sub = self.path / 'sub'
        sub.mkdir()
        def check(git=False):
            return self.native('descendants', paths=[os.fsencode(self.path).hex(),
                                                      os.fsencode(sub / 'missing').hex()], allow_git=git)
        self.assertEqual(check(), [True, False])
        (sub / '.git').touch()
        self.assertEqual(check(), [False, False])
        self.assertEqual(check(True), [True, False])
        (sub / '.keep-local').touch()
        self.assertEqual(check(True), [False, False])
        (sub / '.keep-local').unlink()
        (sub / 'indirect').symlink_to(self.path)
        self.assertEqual(check(True), [False, False])

    def test_missing_targets_must_stay_inside_the_worktree_through_every_link(self):
        sub = self.path / 'sub'
        sub.mkdir()
        (sub / 'link').symlink_to('../future/data')
        (self.path / 'via').symlink_to(sub / 'link')
        path = os.fsencode(self.path).hex()
        self.assertEqual(self.native('tree', path=path, agent=True), probe.tree(self.path, agent_root=self.path))
        (self.path / 'future').symlink_to('../outside')
        with self.assertRaisesRegex(ValueError, 'symlink escapes worktree'):
            probe.tree(self.path, agent_root=self.path)
        self.assertIsNone(self.native('tree', path=path, agent=True))

    def test_unsupported_entries_return_to_the_python_guard(self):
        for name in ['.keep-local', '.coldcleaner-lease', 'x.cold-artifact.json', 'disk.qcow2', 'bad\nname', 'linked']:
            marker = self.path / name
            if name == 'linked':
                marker.symlink_to(self.path.parent)
            else:
                marker.write_bytes(b'unsafe')
            self.assertIsNone(self.native('tree', path=os.fsencode(self.path).hex()))
            with self.assertRaises(ValueError) as expected:
                probe.tree(self.path)
            with patch.object(probe, '_scanner', (BIN, True)), self.assertRaises(ValueError) as found:
                probe.tree(self.path)
            self.assertEqual(str(expected.exception), str(found.exception))
            marker.unlink()

    def test_report_only_inventory_and_process_holds(self):
        wave = self.path / 'wave-1'
        wave.mkdir()
        (wave / 'payload').write_bytes(b'abc')
        (self.path / 'wave-2').symlink_to(wave)
        for op, params in [('inventory', dict(patterns=[str(self.path / 'wave-*')], seconds=30)),
                           ('sizes', dict(paths=[str(wave), str(wave)], seconds=30, parallel=True)),
                           ('batch', dict(requests=[dict(operation='guard', path=str(wave))],
                                          activity=dict(threads=[], references=[str(wave / 'payload')], blocked=[])))]:
            with patch.dict(os.environ, COLDCLEANER_ENGINE='python'), reclaim.preview_engine(True):
                expected = reclaim.probe(hosts.LOCAL, op, **params)
            with reclaim.preview_engine(True):
                self.assertEqual(reclaim.probe(hosts.LOCAL, op, **params), expected)


if __name__ == '__main__':
    unittest.main(verbosity=2)
