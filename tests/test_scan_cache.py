import contextlib
import csv
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from coldcleaner import cli, disk, hosts, metrics, protect, reclaim, rules, scan_cache, store
from tests import outside_git

outside_git.use()


def _write_archive_store(nas_root, count, *, members_per_archive=5, restored_every=5):
    """Create a synthetic archive store with INDEX.csv, .files.txt, .sha256.json and .tar.zst."""
    nas_root.mkdir(parents=True, exist_ok=True)
    records = []
    for idx in range(count):
        ident = f'arc{idx:05d}'
        archive_dir = nas_root / 'host-a' / '2026-11-01' / ident
        archive_dir.mkdir(parents=True, exist_ok=True)
        archive_file = archive_dir / f'{ident}.tar.zst'
        archive_file.write_bytes(b'stub-archive-' + str(idx).encode())
        manifest_file = store._manifest_path(archive_file)
        members = [f'item-{idx}/entry{m:02d}.txt' for m in range(members_per_archive)]
        if idx == count - 1:
            members.append('item-last/needle-target.log')
        manifest_file.write_text('\n'.join(members) + '\n', encoding='utf-8')
        receipt_file = archive_file.with_suffix('.sha256.json')
        receipt_payload = {
            'host': 'host-a',
            'distro': None,
            'source': f'/srv/work/item-{idx}',
            'manifest': {member: hashlib.sha256(member.encode()).hexdigest() for member in members},
            'security': {},
            'git': None,
        }
        receipt_file.write_text(json.dumps(receipt_payload, sort_keys=True), encoding='utf-8')
        status = 'restored' if (restored_every and idx % restored_every == 0) else 'stored'
        records.append(store.Record(
            id=ident,
            archived_at='2026-11-01T00:00:00+00:00',
            host='host-a',
            source_path=f'/srv/work/item-{idx}',
            archive_path=str(archive_file),
            original_bytes=1024 * (idx + 1),
            archive_bytes=archive_file.stat().st_size,
            file_count=len(members),
            status=status,
        ))
    store._write_index(nas_root, records)
    return records


class ScanCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.nas = self.root / 'nas'
        self.cache_dir = self.root / 'cache'
        self.cache_db = self.cache_dir / 'archive-scan-cache.sqlite3'
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        self.memory = self.root / 'memory'
        self.memory.mkdir()

    def test_cold_and_warm_find_hits_cache_and_skips_disk_reads(self):
        _write_archive_store(self.nas, 12)
        real_parse_index = store._parse_index
        real_read_manifest = store._read_manifest_file
        counts = {'index': 0, 'manifest': 0}

        def spy_index(path):
            counts['index'] += 1
            return real_parse_index(path)

        def spy_manifest(path):
            counts['manifest'] += 1
            return real_read_manifest(path)

        with patch.object(store, '_parse_index', side_effect=spy_index), \
                patch.object(store, '_read_manifest_file', side_effect=spy_manifest):
            with scan_cache.ArchiveScanCache(self.cache_db) as cold:
                cold_found = store.find('needle-target', self.nas, cache=cold)
            self.assertEqual(counts, {'index': 1, 'manifest': 12})
            self.assertEqual(cold.stats.status, 'ok')
            self.assertEqual(cold.stats.hits, 0)
            self.assertEqual(cold.stats.misses, 13)
            self.assertEqual(cold.stats.pruned, 0)
            self.assertEqual([r.id for r in cold_found], ['arc00011'])
            self.assertEqual(cold_found[0].matches, ('item-last/needle-target.log',))

            counts['index'] = 0
            counts['manifest'] = 0
            with scan_cache.ArchiveScanCache(self.cache_db) as warm:
                warm_found = store.find('needle-target', self.nas, cache=warm)
                warm_other = store.find('entry02.txt', self.nas, cache=warm)
            self.assertEqual(counts, {'index': 0, 'manifest': 0})
            self.assertEqual(warm.stats.status, 'ok')
            self.assertEqual(warm.stats.hits, 26)
            self.assertEqual(warm.stats.misses, 0)
            self.assertEqual(warm_found, cold_found)
            self.assertEqual(warm_found[0].matches, cold_found[0].matches)
            self.assertEqual(len(warm_other), 12)

            uncached = store.find('entry02.txt', self.nas, use_cache=False)
            self.assertEqual(warm_other, uncached)
            self.assertEqual([r.matches for r in warm_other], [r.matches for r in uncached])

    def test_invalidation_on_same_size_mtime_different_size_replaced_inode_and_delete(self):
        records = _write_archive_store(self.nas, 4)
        with scan_cache.ArchiveScanCache(self.cache_db) as cold:
            store.find('entry00', self.nas, cache=cold)
            self.assertEqual(cold.stats.misses, 5)

        m0 = store._manifest_path(Path(records[0].archive_path))
        m1 = store._manifest_path(Path(records[1].archive_path))
        m2 = store._manifest_path(Path(records[2].archive_path))
        m3 = store._manifest_path(Path(records[3].archive_path))

        # 1) Same size + different mtime_ns on m0
        old_text = m0.read_text(encoding='utf-8')
        new_text = old_text.replace('entry00', 'same-sz')
        self.assertEqual(len(new_text.encode('utf-8')), len(old_text.encode('utf-8')))
        old_stat = m0.lstat()
        m0.write_text(new_text, encoding='utf-8')
        os.utime(m0, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns + 5_000_000_000))

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('same-sz', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], [records[0].id])
        self.assertEqual(cache.stats.hits, 4)  # INDEX + m1 + m2 + m3
        self.assertEqual(cache.stats.misses, 1)  # m0

        # 2) Different size on m1
        m1.write_text(m1.read_text(encoding='utf-8') + 'item-1/brand-new-file.bin\n', encoding='utf-8')
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('brand-new-file', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], [records[1].id])
        self.assertEqual(cache.stats.hits, 4)
        self.assertEqual(cache.stats.misses, 1)

        # 3) Replaced inode on m2 (exact same size AND backdated identical mtime_ns!)
        m2_text = m2.read_text(encoding='utf-8')
        m2_new = m2_text.replace('entry01', 'new-ino')
        self.assertEqual(len(m2_new.encode('utf-8')), len(m2_text.encode('utf-8')))
        m2_stat = m2.lstat()
        staged = m2.with_name(m2.name + '.tmp')
        staged.write_text(m2_new, encoding='utf-8')
        os.utime(staged, ns=(m2_stat.st_atime_ns, m2_stat.st_mtime_ns))
        os.replace(staged, m2)
        self.assertNotEqual(m2.lstat().st_ino, m2_stat.st_ino)

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('new-ino', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], [records[2].id])
        self.assertEqual(cache.stats.hits, 4)
        self.assertEqual(cache.stats.misses, 1)

        # 4) Deleted manifest m3 (while still in INDEX.csv)
        m3.unlink()
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('item-last/needle-target', self.nas, cache=cache)
        self.assertEqual(found, [])
        self.assertEqual(cache.stats.pruned, 1)

    def test_pruning_deleted_archives_keeps_sqlite_bounded(self):
        records = _write_archive_store(self.nas, 20)
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            store.find('item-', self.nas, cache=cache)
            # Also populate receipts for all 20 archives
            for rec in records:
                receipt = Path(rec.archive_path).with_suffix('.sha256.json')
                cache.read_receipt(self.nas, receipt, reclaim._load_archive_receipt)
            self.assertEqual(cache.entry_count(self.nas, 'manifest'), 20)
            self.assertEqual(cache.entry_count(self.nas, 'receipt'), 20)

        # Delete 8 archives from INDEX.csv and disk
        kept = records[:12]
        for rec in records[12:]:
            Path(rec.archive_path).unlink()
            store._manifest_path(Path(rec.archive_path)).unlink()
            Path(rec.archive_path).with_suffix('.sha256.json').unlink()
        store._write_index(self.nas, kept)

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('item-', self.nas, cache=cache)
            self.assertEqual(len(found), 12)
            # INDEX.csv missed (rewritten), all 12 surviving manifests hit
            self.assertEqual(cache.stats.misses, 1)
            self.assertEqual(cache.stats.hits, 12)
            # 8 manifests + 8 receipts pruned
            self.assertEqual(cache.stats.pruned, 16)
            self.assertEqual(cache.entry_count(self.nas, 'manifest'), 12)
            self.assertEqual(cache.entry_count(self.nas, 'receipt'), 12)

        # prune_missing cleans up entries whose backing files vanish directly
        store._manifest_path(Path(kept[0].archive_path)).unlink()
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            removed = cache.prune_missing(self.nas)
            self.assertEqual(removed, 1)
            self.assertEqual(cache.entry_count(self.nas, 'manifest'), 11)

    def test_schema_and_code_version_change_invalidates_entries(self):
        _write_archive_store(self.nas, 3)
        with scan_cache.ArchiveScanCache(self.cache_db) as cold:
            store.find('entry00', self.nas, cache=cold)
            self.assertEqual(cold.stats.misses, 4)

        with patch.object(scan_cache, '_code_version', return_value='9.9.9:schema-1'):
            with scan_cache.ArchiveScanCache(self.cache_db) as upgraded:
                store.find('entry00', self.nas, cache=upgraded)
                self.assertEqual(upgraded.stats.hits, 0)
                self.assertEqual(upgraded.stats.misses, 4)

        # Bump PRAGMA user_version in SQLite directly -> table rebuilds cleanly
        conn = sqlite3.connect(str(self.cache_db))
        conn.execute('PRAGMA user_version = 999')
        conn.close()
        with scan_cache.ArchiveScanCache(self.cache_db) as rebuilt:
            found = store.find('entry00', self.nas, cache=rebuilt)
            self.assertEqual(len(found), 3)
            self.assertEqual(rebuilt.stats.hits, 0)
            self.assertEqual(rebuilt.stats.misses, 4)

    def test_stored_copy_and_preservation_receipt_and_bundle_caching(self):
        records = _write_archive_store(self.nas, 3)
        target_rec = records[1]
        self.assertEqual(target_rec.status, 'stored')
        receipt_path = Path(target_rec.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt_path.read_text(encoding='utf-8'))
        host = hosts.Host('host-a', 'posix')
        initial = {'manifest': saved['manifest'], 'security': saved['security']}

        real_loader = reclaim._load_archive_receipt
        calls = 0

        def spy_receipt(path):
            nonlocal calls
            calls += 1
            return real_loader(path)

        with patch.object(reclaim, '_load_archive_receipt', side_effect=spy_receipt):
            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                first = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                            verify_copy=False, cache=cache)
                second = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                             verify_copy=False, cache=cache)
        self.assertEqual(first, target_rec)
        self.assertEqual(second, target_rec)
        self.assertEqual(calls, 1)
        self.assertEqual(cache.stats.misses, 1)
        self.assertEqual(cache.stats.hits, 1)

        # Preservation receipt caching + use_cache=False bypass
        candidate = '/srv/work/transcripts'
        digest = hashlib.sha256(f'host-a:{candidate}'.encode()).hexdigest() + '.json'
        pres_file = self.memory / digest
        pres_data = {
            'schema_version': 2,
            'host': 'host-a',
            'path': candidate,
            'sha256': 'a' * 64,
            'destination': '/vault/originals/' + 'a' * 64,
            'verified_at': '2026-11-20T00:00:00Z',
        }
        pres_file.write_text(json.dumps(pres_data), encoding='utf-8')
        config = {'memory_store': str(self.memory)}
        real_pres_loader = rules._load_preservation_receipt
        pres_calls = 0

        def spy_pres(*args):
            nonlocal pres_calls
            pres_calls += 1
            return real_pres_loader(*args)

        with patch.object(rules, '_load_preservation_receipt', side_effect=spy_pres):
            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                r1 = rules.preservation_receipt(config, 'host-a', candidate, 'sha256', cache=cache)
                r2 = rules.preservation_receipt(config, 'host-a', candidate, 'sha256', cache=cache)
                r3 = rules.preservation_receipt(config, 'host-a', candidate, 'sha256', use_cache=False, cache=cache)
        self.assertEqual(r1, pres_data)
        self.assertEqual(r2, pres_data)
        self.assertEqual(r3, pres_data)
        self.assertEqual(pres_calls, 2)  # 1 cold + 1 explicit bypass; warm hit skipped disk read
        self.assertEqual(cache.stats.hits, 1)

        # Bundle metadata caching
        bundle = Path(target_rec.archive_path).parent / 'head.bundle'
        bundle.write_bytes(b'bundle-v1')
        bundle_calls = 0

        def load_bundle(path):
            nonlocal bundle_calls
            bundle_calls += 1
            return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'heads': ['abc HEAD']}

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            b1 = cache.read_bundle_meta(self.nas, bundle, load_bundle)
            b2 = cache.read_bundle_meta(self.nas, bundle, load_bundle)
            self.assertEqual(b1, b2)
            self.assertEqual(bundle_calls, 1)
            bundle.write_bytes(b'bundle-v2-updated')
            b3 = cache.read_bundle_meta(self.nas, bundle, load_bundle)
            self.assertNotEqual(b3['sha256'], b1['sha256'])
            self.assertEqual(bundle_calls, 2)

    def test_metrics_and_find_share_cached_index_without_reparsing(self):
        _write_archive_store(self.nas, 10, restored_every=2)
        real_parse = store._parse_index
        parse_calls = 0

        def spy_parse(path):
            nonlocal parse_calls
            parse_calls += 1
            return real_parse(path)

        with patch.object(store, '_parse_index', side_effect=spy_parse):
            with scan_cache.session(path=self.cache_db) as cache:
                found_metrics = metrics.compute(self.reports, self.nas)
                self.assertEqual(found_metrics['host-a'].restored, 5)
                self.assertEqual(parse_calls, 1)
                self.assertEqual(cache.stats.misses, 1)
                self.assertEqual(cache.stats.hits, 0)

                # Warm metrics reuses cached index without re-parsing INDEX.csv
                warm_metrics = metrics.compute(self.reports, self.nas)
                self.assertEqual(warm_metrics['host-a'].restored, 5)
                self.assertEqual(parse_calls, 1)
                self.assertEqual(cache.stats.hits, 1)

                # store.find also hits the exact same cached INDEX.csv entry!
                records = store.find('needle-target', self.nas)
                self.assertEqual(len(records), 1)
                self.assertEqual(parse_calls, 1)

    def test_cli_json_telemetry_and_no_cache_bypass(self):
        _write_archive_store(self.nas, 6, restored_every=3)
        config = {
            'alert_pct': 80,
            'worktree_idle_days': 7,
            'archive_idle_days': 4,
            'abandoned_idle_days': 30,
            'live': [],
            'approval': [],
            'nas_root': str(self.nas),
            'report_dir': str(self.reports),
            'already_compressed_extensions': [],
            'hosts': {'local': {'kind': 'posix', 'roots': [], 'archive': [], 'exclude': [], 'protected': []}},
            'reclaim_hosts': ['local'],
            'collect_hosts': [],
            'rules_sha256': '0' * 64,
        }

        def invoke(*argv, use_custom_db=True):
            out = io.StringIO()
            err = io.StringIO()
            cm = scan_cache.session(path=self.cache_db) if use_custom_db else contextlib.nullcontext()
            with patch.object(rules, 'load', return_value=dict(config)), \
                    patch.dict(hosts.HOSTS, {'local': hosts.Host('local', 'posix')}, clear=True), \
                    patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                    patch.object(protect, 'collect', return_value=protect.Protection(hosts.Host('local', 'posix'), str(self.root), set(), [])), \
                    patch.object(reclaim.Reclaimer, 'worktrees'), \
                    patch.object(reclaim.Reclaimer, 'clones'), \
                    patch.object(reclaim.Reclaimer, 'archives'), \
                    patch.object(reclaim.Reclaimer, 'unlisted'), \
                    cm, contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(list(argv))
            return code, out.getvalue(), err.getvalue()

        # Cold find --json
        code, out, _ = invoke('find', '--json', 'needle-target')
        self.assertEqual(code, 0)
        cold_find = json.loads(out)
        self.assertEqual(cold_find['schema_version'], 1)
        self.assertEqual(cold_find['status'], 'ok')
        self.assertEqual(len(cold_find['records']), 1)
        self.assertEqual(cold_find['scan_cache'], {'status': 'ok', 'hits': 0, 'misses': 7, 'pruned': 0})

        # Warm find --json
        code, out, _ = invoke('find', '--json', 'needle-target')
        self.assertEqual(code, 0)
        warm_find = json.loads(out)
        self.assertEqual(warm_find['records'], cold_find['records'])
        self.assertEqual(warm_find['scan_cache'], {'status': 'ok', 'hits': 7, 'misses': 0, 'pruned': 0})

        # Bypass find --no-cache --json
        code, out, _ = invoke('find', '--no-cache', '--json', 'needle-target')
        self.assertEqual(code, 0)
        bypass_find = json.loads(out)
        self.assertEqual(bypass_find['records'], cold_find['records'])
        self.assertEqual(bypass_find['scan_cache'], {'status': 'bypassed', 'hits': 0, 'misses': 7, 'pruned': 0})

        # Warm metrics --json hits the index cached by find
        code, out, _ = invoke('metrics', '--json')
        self.assertEqual(code, 0)
        warm_metrics = json.loads(out)
        self.assertEqual(warm_metrics['schema_version'], 1)
        self.assertEqual(warm_metrics['hosts']['host-a']['restored'], 2)
        self.assertEqual(warm_metrics['scan_cache'], {'status': 'ok', 'hits': 1, 'misses': 0, 'pruned': 0})

        # Bypass metrics --no-cache --json
        code, out, _ = invoke('metrics', '--no-cache', '--json')
        self.assertEqual(code, 0)
        bypass_metrics = json.loads(out)
        self.assertEqual(bypass_metrics['hosts']['host-a']['restored'], 2)
        self.assertEqual(bypass_metrics['scan_cache'], {'status': 'bypassed', 'hits': 0, 'misses': 1, 'pruned': 0})

        # Warm reclaim --json includes scan_cache telemetry (from metrics footer reading INDEX.csv)
        code, out, err = invoke('reclaim', '--host', 'local', '--json')
        self.assertEqual(code, 0)
        warm_reclaim = json.loads(out)
        self.assertEqual(warm_reclaim['scan_cache'], {'status': 'ok', 'hits': 1, 'misses': 0, 'pruned': 0})
        self.assertIn('scan-cache: ok (hits=1, misses=0, pruned=0)', err)

        # Bypass reclaim --no-cache --json
        code, out, err = invoke('reclaim', '--host', 'local', '--no-cache', '--json')
        self.assertEqual(code, 0)
        bypass_reclaim = json.loads(out)
        self.assertEqual(bypass_reclaim['scan_cache'], {'status': 'bypassed', 'hits': 0, 'misses': 1, 'pruned': 0})
        self.assertIn('scan-cache: bypassed', err)

    def test_corrupt_sqlite_db_gracefully_falls_back(self):
        _write_archive_store(self.nas, 4)
        self.cache_dir.mkdir(parents=True)
        self.cache_db.write_bytes(b'corrupt garbage not a sqlite database header' * 10)
        original_bytes = self.cache_db.read_bytes()

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00003'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertTrue(cache.stats.fallback_reason)
        self.assertEqual(cache.stats.hits, 0)
        self.assertEqual(cache.stats.misses, 5)
        self.assertEqual(self.cache_db.read_bytes(), original_bytes)

    def test_corrupt_cache_never_breaks_reclaim_find_metrics_top_or_status(self):
        _write_archive_store(self.nas, 4, restored_every=2)
        self.cache_dir.mkdir(parents=True)
        self.cache_db.write_bytes(b'corrupt-sqlite-bytes' * 20)
        host = hosts.Host('local', 'posix')
        config = {
            'alert_pct': 80,
            'worktree_idle_days': 7,
            'archive_idle_days': 4,
            'abandoned_idle_days': 30,
            'live': [],
            'approval': [],
            'nas_root': str(self.nas),
            'report_dir': str(self.reports),
            'already_compressed_extensions': [],
            'hosts': {'local': {'kind': 'posix', 'roots': [], 'archive': [], 'exclude': [], 'protected': []}},
            'reclaim_hosts': ['local'],
            'collect_hosts': [],
            'rules_sha256': '2' * 64,
        }

        def run_cli(*argv):
            out = io.StringIO()
            err = io.StringIO()
            with patch.object(rules, 'load', return_value=dict(config)), \
                    patch.dict(hosts.HOSTS, {'local': host}, clear=True), \
                    patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                    patch.object(protect, 'collect', return_value=protect.Protection(host, str(self.root), set(), [])), \
                    patch.object(reclaim.Reclaimer, 'worktrees'), \
                    patch.object(reclaim.Reclaimer, 'clones'), \
                    patch.object(reclaim.Reclaimer, 'archives'), \
                    patch.object(reclaim.Reclaimer, 'unlisted'), \
                    scan_cache.session(path=self.cache_db), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(list(argv))
            return code, out.getvalue(), err.getvalue()

        # reclaim --json succeeds with fallback telemetry (and creates fleet snapshot for top)
        code, out, _ = run_cli('reclaim', '--host', 'local', '--json')
        self.assertEqual(code, 0)
        rec_payload = json.loads(out)
        self.assertEqual(rec_payload['status'], 'ok')
        self.assertEqual(rec_payload['scan_cache']['status'], 'fallback')
        self.assertTrue(rec_payload['scan_cache'].get('fallback_reason'))

        # find --json succeeds with fallback telemetry
        code, out, _ = run_cli('find', '--json', 'needle-target')
        self.assertEqual(code, 0)
        find_payload = json.loads(out)
        self.assertEqual([r['id'] for r in find_payload['records']], ['arc00003'])
        self.assertEqual(find_payload['scan_cache']['status'], 'fallback')

        # metrics --json succeeds with fallback telemetry
        code, out, _ = run_cli('metrics', '--json')
        self.assertEqual(code, 0)
        met_payload = json.loads(out)
        self.assertEqual(met_payload['hosts']['host-a']['restored'], 2)
        self.assertEqual(met_payload['scan_cache']['status'], 'fallback')

        # top --json and status both succeed cleanly
        code, out, _ = run_cli('top', '--host', 'local', '--json')
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)['status'], 'ok')

        code, out, _ = run_cli('status', '--host', 'local')
        self.assertEqual(code, 0)
        self.assertIn('local:', out)

    def test_symlinked_cache_file_dir_and_sidecar_never_write_through_symlinks(self):
        _write_archive_store(self.nas, 3)
        victim = self.root / 'victim.txt'
        victim.write_bytes(b'do-not-overwrite')

        # 1) Symlinked cache DB file
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        sym_db = self.cache_dir / 'symlink.sqlite3'
        sym_db.symlink_to(victim)
        with scan_cache.ArchiveScanCache(sym_db) as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00002'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertIn('symlink', cache.stats.fallback_reason.lower())
        self.assertEqual(victim.read_bytes(), b'do-not-overwrite')

        # 2) Symlinked cache directory
        outside_dir = self.root / 'outside-dir'
        outside_dir.mkdir()
        sym_dir = self.root / 'sym-cache-dir'
        sym_dir.symlink_to(outside_dir)
        with scan_cache.ArchiveScanCache(sym_dir / 'sub' / 'cache.sqlite3') as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00002'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertIn('symlink', cache.stats.fallback_reason.lower())
        self.assertEqual(list(outside_dir.iterdir()), [])

        # 3) Symlinked SQLite -wal sidecar
        real_db = self.cache_dir / 'with-sym-wal.sqlite3'
        wal_sym = Path(str(real_db) + '-wal')
        wal_sym.symlink_to(victim)
        with scan_cache.ArchiveScanCache(real_db) as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00002'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertIn('symlink', cache.stats.fallback_reason.lower())
        self.assertEqual(victim.read_bytes(), b'do-not-overwrite')
        self.assertFalse(real_db.exists())

        # 4) Cache path inside archive root is rejected cleanly
        inside_nas = self.nas / '.cache' / 'bad.sqlite3'
        with scan_cache.ArchiveScanCache(inside_nas, forbidden_roots=(self.nas,)) as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00002'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertFalse(inside_nas.exists())

    def test_unwritable_cache_dir_and_readonly_db_gracefully_fall_back(self):
        if os.name == 'nt' or (hasattr(os, 'geteuid') and os.geteuid() == 0):
            self.skipTest('POSIX non-root chmod permission enforcement required')
        _write_archive_store(self.nas, 3)

        # Unwritable directory
        locked_dir = self.root / 'readonly-dir'
        locked_dir.mkdir(mode=0o500)
        self.addCleanup(lambda: locked_dir.chmod(0o700))
        with scan_cache.ArchiveScanCache(locked_dir / 'cache.sqlite3') as cache:
            found = store.find('needle-target', self.nas, cache=cache)
        self.assertEqual([r.id for r in found], ['arc00002'])
        self.assertEqual(cache.stats.status, 'fallback')
        self.assertTrue(cache.stats.fallback_reason)

        # Read-only existing SQLite file
        ro_db = self.root / 'ro.sqlite3'
        with scan_cache.ArchiveScanCache(ro_db) as init_cache:
            store.find('needle-target', self.nas, cache=init_cache)
        # Modify one manifest so a write is required
        m0 = next(self.nas.rglob('*.files.txt'))
        m0.write_text(m0.read_text(encoding='utf-8') + 'extra-ro-line\n', encoding='utf-8')
        ro_db.chmod(0o400)
        for suffix in scan_cache.SIDECAR_SUFFIXES:
            sidecar = Path(str(ro_db) + suffix)
            if sidecar.exists():
                sidecar.unlink()
        self.addCleanup(lambda: ro_db.chmod(0o600))
        with scan_cache.ArchiveScanCache(ro_db) as cache:
            found = store.find('extra-ro-line', self.nas, cache=cache)
        self.assertEqual(len(found), 1)
        self.assertEqual(cache.stats.status, 'fallback')

    def test_symlinked_manifest_is_not_cached_but_still_searched(self):
        records = _write_archive_store(self.nas, 2)
        manifest = store._manifest_path(Path(records[0].archive_path))
        target = self.root / 'external-manifest.txt'
        target.write_text('item-0/from-symlink-v1.txt\n', encoding='utf-8')
        manifest.unlink()
        manifest.symlink_to(target)

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            first = store.find('from-symlink-v1', self.nas, cache=cache)
            self.assertEqual([r.id for r in first], [records[0].id])
            # Only the regular manifest (records[1]) is stored in SQLite
            self.assertEqual(cache.entry_count(self.nas, 'manifest'), 1)

        target.write_text('item-0/from-symlink-v2.txt\n', encoding='utf-8')
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            second = store.find('from-symlink-v2', self.nas, cache=cache)
            self.assertEqual([r.id for r in second], [records[0].id])

    def _find_with_path_calls(self, term, nas, cache):
        resolved, suffixed = [], []
        real_resolve, real_with_suffix = Path.resolve, Path.with_suffix

        def resolve(path, *args, **kwargs):
            resolved.append(path)
            return real_resolve(path, *args, **kwargs)

        def with_suffix(path, suffix):
            suffixed.append(path)
            return real_with_suffix(path, suffix)

        with patch.object(Path, 'resolve', resolve), patch.object(Path, 'with_suffix', with_suffix):
            found = store.find(term, nas, cache=cache)
        return found, resolved, suffixed

    def test_find_resolves_the_root_a_fixed_number_of_times_and_every_archive_once(self):
        root_calls = {}
        for count in (3, 12):
            nas = self.root / f'nas-{count}'
            records = _write_archive_store(nas, count)
            archives = {Path(record.archive_path) for record in records}
            for run in ('cold', 'warm'):
                with self.subTest(count=count, run=run), \
                        scan_cache.ArchiveScanCache(self.root / f'cache-{count}' / 'cache.sqlite3') as cache:
                    found, resolved, suffixed = self._find_with_path_calls('needle-target', nas, cache)
                    self.assertEqual([record.id for record in found], [records[-1].id])
                    self.assertEqual(cache.stats.hits, count + 1 if run == 'warm' else 0)
                    self.assertEqual(sorted(path for path in resolved if path in archives), sorted(archives))
                    self.assertEqual(suffixed, [])
                    root_calls[count, run] = resolved.count(nas)
        self.assertEqual(root_calls[3, 'cold'], root_calls[12, 'cold'])
        self.assertEqual(root_calls[3, 'warm'], root_calls[12, 'warm'])

    def test_load_many_keeps_given_paths_and_normalizes_text_paths(self):
        folder = self.root / 'manifests'
        folder.mkdir()
        first, second = folder / 'first.files.txt', folder / 'second.files.txt'
        first.write_text('one\n', encoding='utf-8')
        second.write_text('two\n', encoding='utf-8')
        loaded = []

        def load(path):
            loaded.append(path)
            return store._read_manifest_file(path)

        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            found = cache.read_manifests(folder, [first, f'{folder}/./first.files.txt', f'{folder}//second.files.txt'], load)
            self.assertEqual(found, {str(first): ['one'], str(second): ['two']})
            self.assertEqual(loaded, [first, second])
            self.assertIs(loaded[0], first)
            self.assertEqual(cache.prune_scope(folder, 'manifest', [first, f'{folder}//second.files.txt']), 0)
            self.assertEqual(cache.entry_count(folder, 'manifest'), 2)

    def test_warm_find_rejects_archives_that_now_escape_through_a_symlink(self):
        records = _write_archive_store(self.nas, 3)
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            self.assertEqual(len(store.find('needle-target', self.nas, cache=cache)), 1)
        directory = Path(records[1].archive_path).parent
        outside = self.root / 'nas-outside'
        directory.rename(outside)
        directory.symlink_to(outside)
        for use_cache in (True, False):
            with self.subTest(use_cache=use_cache), scan_cache.ArchiveScanCache(self.cache_db) as cache, \
                    self.assertRaisesRegex(ValueError, 'archive path escapes NAS root'):
                store.find('needle-target', self.nas, use_cache=use_cache, cache=cache if use_cache else None)

    def test_find_rejects_sibling_and_parent_paths_and_accepts_paths_inside_a_symlinked_root(self):
        records = _write_archive_store(self.nas, 2)
        alias = self.root / 'alias'
        alias.symlink_to(self.nas)
        inside = str(Path(records[0].archive_path).relative_to(self.nas))
        for given in (inside, records[0].archive_path, str(alias / inside), f'host-a/../{inside}'):
            store._write_index(self.nas, [replace(records[0], archive_path=given)])
            for root in (self.nas, alias):
                with self.subTest(given=given, root=root):
                    found = store.find('entry00', root, use_cache=False)
                    self.assertEqual([record.archive_path for record in found], [given])
                    self.assertEqual(len(found[0].matches), 1)
        for given in (f'{self.nas}-sibling/a.tar.zst', '../outside.tar.zst', str(self.root / 'outside.tar.zst')):
            store._write_index(self.nas, [replace(records[0], archive_path=given)])
            for root in (self.nas, alias):
                with self.subTest(given=given, root=root), \
                        self.assertRaisesRegex(ValueError, 'archive path escapes NAS root'):
                    store.find('entry00', root, use_cache=False)

    def test_archive_paths_are_rechecked_when_the_root_moves_during_the_scan(self):
        records = _write_archive_store(self.nas, 3)
        other = self.root / 'other'
        other.mkdir()
        alias = self.root / 'alias'
        alias.symlink_to(self.nas)
        real_archive_path = store._archive_path
        checked = []

        def move_root(root, record, *args):
            path = real_archive_path(root, record, *args)
            checked.append(record.id)
            if len(checked) == len(records):
                alias.unlink()
                alias.symlink_to(other)
            return path

        with patch.object(store, '_archive_path', side_effect=move_root), \
                self.assertRaisesRegex(ValueError, 'archive path escapes NAS root'):
            store._archive_paths(alias, records)
        self.assertEqual(checked, [record.id for record in records])

    def test_find_prunes_stale_rows_after_another_command_refreshed_the_index(self):
        records = _write_archive_store(self.nas, 3)
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            store.find('entry00', self.nas, cache=cache)
            for record in records:
                archive = Path(record.archive_path)
                bundle = archive.parent / 'head.bundle'
                bundle.write_bytes(b'bundle')
                cache.read_receipt(self.nas, archive.with_suffix('.sha256.json'), reclaim._load_archive_receipt)
                cache.read_bundle_meta(self.nas, bundle, lambda path: {'sha256': 'a' * 64, 'heads': []})
        store._write_index(self.nas, records[1:])
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            metrics.compute(self.reports, self.nas, cache=cache)
            self.assertEqual(cache.stats.misses, 1)
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            self.assertEqual(len(store.find('entry00', self.nas, cache=cache)), 2)
            self.assertEqual((cache.stats.hits, cache.stats.misses, cache.stats.pruned), (3, 0, 3))
            for kind in ('manifest', 'receipt', 'bundle'):
                self.assertEqual(cache.entry_count(self.nas, kind), 2, kind)

    def test_performance_sanity_warm_scan_on_large_synthetic_archive_store(self):
        count = 400
        _write_archive_store(self.nas, count, members_per_archive=40)
        real_read = store._read_manifest_file
        disk_reads = 0

        def counting_read(path):
            nonlocal disk_reads
            disk_reads += 1
            return real_read(path)

        with patch.object(store, '_read_manifest_file', side_effect=counting_read):
            t0 = time.perf_counter()
            with scan_cache.ArchiveScanCache(self.cache_db) as cold:
                cold_res = store.find('needle-target', self.nas, cache=cold)
            cold_elapsed = time.perf_counter() - t0
            self.assertEqual(disk_reads, count)
            self.assertEqual(cold.stats.hits, 0)
            self.assertEqual(cold.stats.misses, count + 1)

            disk_reads = 0
            t1 = time.perf_counter()
            with scan_cache.ArchiveScanCache(self.cache_db) as warm:
                warm_res = store.find('needle-target', self.nas, cache=warm)
            warm_elapsed = time.perf_counter() - t1

        self.assertEqual(disk_reads, 0)
        self.assertEqual(warm.stats.hits, count + 1)
        self.assertEqual(warm.stats.misses, 0)
        self.assertEqual(warm_res, cold_res)
        self.assertEqual([r.matches for r in warm_res], [r.matches for r in cold_res])
        self.assertLess(warm_elapsed, cold_elapsed)

    def test_live_mutable_workspace_idle_days_is_never_bypassed_by_cache(self):
        """CRITICAL SAFETY INVARIANT: in-place file edits inside a live mutable folder
        with unchanged parent directory mtime MUST still trigger idle_days protection."""
        _write_archive_store(self.nas, 5)
        workspace = self.root / 'workspace'
        candidate = workspace / 'active-folder'
        nested = candidate / 'sub'
        nested.mkdir(parents=True)
        tracked = nested / 'notes.txt'
        tracked.write_text('old content\n', encoding='utf-8')

        old_ts = time.time() - 30 * 86400
        for item in (tracked, nested, candidate):
            os.utime(item, (old_ts, old_ts))

        host = hosts.Host('local', 'posix')
        config = {
            'alert_pct': 80,
            'worktree_idle_days': 7,
            'archive_idle_days': 4,
            'abandoned_idle_days': 30,
            'live': [],
            'approval': [],
            'nas_root': str(self.nas),
            'report_dir': str(self.reports),
            'already_compressed_extensions': [],
            'hosts': {
                'local': {
                    'kind': 'posix',
                    'roots': [],
                    'archive': [str(workspace / '*')],
                    'exclude': [],
                    'protected': [],
                }
            },
            'reclaim_hosts': ['local'],
            'collect_hosts': [],
            'rules_sha256': '1' * 64,
        }

        def fake_activity(engine):
            engine.activity = dict(threads=[], references=[], notes=[], blocked=[])

        def run_reclaim():
            out = io.StringIO()
            with patch.dict(hosts.HOSTS, {'local': host}, clear=True), \
                    patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                    patch.object(protect, 'collect', return_value=protect.Protection(host, str(self.root), set(), [])), \
                    patch.object(protect.Protection, 'batch', lambda self, paths, **kw: {p: '' for p in paths}), \
                    patch.object(reclaim.Reclaimer, 'load_activity', fake_activity), \
                    patch.object(reclaim.Reclaimer, 'worktrees'), \
                    patch.object(reclaim.Reclaimer, 'clones'), \
                    patch.object(reclaim.Reclaimer, 'unlisted'), \
                    scan_cache.session(path=self.cache_db), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = cli.run(config, [host], apply=False, as_json=True)
            return code, json.loads(out.getvalue())

        # Pass 1 (cold cache): folder is 30 days idle -> proposed for archive
        code1, payload1 = run_reclaim()
        self.assertEqual(code1, 0)
        actions1 = payload1['hosts'][0]['actions']
        self.assertEqual(len(actions1), 1)
        self.assertEqual(actions1[0]['action'], 'would archive and remove')
        self.assertEqual(payload1['scan_cache']['misses'], 1)

        # In-place edit to nested file while keeping parent directories' mtimes old!
        parent_mtime_before = candidate.lstat().st_mtime_ns
        nested_mtime_before = nested.lstat().st_mtime_ns
        tracked.write_text('freshly edited in place!\n', encoding='utf-8')
        os.utime(nested, ns=(nested_mtime_before, nested_mtime_before))
        os.utime(candidate, ns=(parent_mtime_before, parent_mtime_before))
        self.assertEqual(candidate.lstat().st_mtime_ns, parent_mtime_before)
        self.assertEqual(nested.lstat().st_mtime_ns, nested_mtime_before)

        # Pass 2 (warm archive scan cache): archive index hits cache,
        # BUT live mutable workspace MUST still be detected as recently active and skipped!
        code2, payload2 = run_reclaim()
        self.assertEqual(code2, 0)
        self.assertEqual(payload2['scan_cache']['hits'], 1)
        self.assertEqual(payload2['hosts'][0]['actions'], [])
        self.assertEqual(payload2['hosts'][0]['skipped'], 1)
        report_text = Path(payload2['report']).read_text(encoding='utf-8')
        expected_days = reclaim.retention(str(candidate), config['archive_idle_days'])
        self.assertIn(f'recent activity within {expected_days} days', report_text)

    def test_p1_1_verified_stored_copy_and_preserve_bypass_cache_every_time(self):
        records = _write_archive_store(self.nas, 3)
        target_rec = records[1]
        self.assertEqual(target_rec.status, 'stored')
        receipt_path = Path(target_rec.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt_path.read_text(encoding='utf-8'))
        host = hosts.Host('host-a', 'posix')
        initial = {'manifest': saved['manifest'], 'security': saved['security'], 'bytes': 1024, 'logical_bytes': 1024}

        real_receipt_loader = reclaim._load_archive_receipt
        real_parse_index = store._parse_index
        counts = {'receipt': 0, 'index': 0, 'archive': 0}

        def spy_receipt(path):
            counts['receipt'] += 1
            return real_receipt_loader(path)

        def spy_index(path):
            counts['index'] += 1
            return real_parse_index(path)

        def spy_archive(path):
            counts['archive'] += 1
            return saved['manifest']

        # Pre-warm the SQLite cache with INDEX.csv and the receipt
        with scan_cache.ArchiveScanCache(self.cache_db) as warm_init:
            store.find('item-1', self.nas, cache=warm_init)
            warm_init.read_receipt(self.nas, receipt_path, real_receipt_loader)

        # Two consecutive verified stored_copy() calls inside an active session MUST read receipt + archive live
        with patch.object(reclaim, '_load_archive_receipt', side_effect=spy_receipt), \
                patch.object(reclaim, 'read_archive', side_effect=spy_archive), \
                scan_cache.session(path=self.cache_db) as active:
            r1 = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None, verify_copy=True)
            r2 = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None, verify_copy=True)
            self.assertEqual(r1, target_rec)
            self.assertEqual(r2, target_rec)
            self.assertEqual(counts['receipt'], 2)
            self.assertEqual(counts['archive'], 2)
            self.assertEqual(active.stats.hits, 0)

        # Two consecutive verified preserve() calls MUST read INDEX.csv, receipt, AND archive live every time
        counts = {'receipt': 0, 'index': 0, 'archive': 0}
        with patch.object(store, '_parse_index', side_effect=spy_index), \
                patch.object(reclaim, '_load_archive_receipt', side_effect=spy_receipt), \
                patch.object(reclaim, 'read_archive', side_effect=spy_archive), \
                patch.object(reclaim, 'probe', return_value=dict(initial)), \
                patch.object(reclaim, 'git_state', return_value=None), \
                scan_cache.session(path=self.cache_db) as active:
            p1, _, _ = reclaim.preserve(host, target_rec.source_path, self.nas, lambda: None, verify_copy=True)
            p2, _, _ = reclaim.preserve(host, target_rec.source_path, self.nas, lambda: None, verify_copy=True)
            self.assertEqual(p1, target_rec)
            self.assertEqual(p2, target_rec)
            self.assertEqual(counts, {'receipt': 2, 'index': 2, 'archive': 2})
            self.assertEqual(active.stats.hits, 0)

    def test_p1_2_configured_workspace_roots_and_archive_patterns_exclude_cache_location(self):
        _write_archive_store(self.nas, 4, restored_every=2)
        fake_home = self.root / 'fake-home'
        fake_home.mkdir()
        host = hosts.Host('local', 'posix')

        for label, host_overrides in (
            ('roots_tilde_cache', {'roots': ['~/.cache'], 'archive': []}),
            ('archive_glob_cache', {'roots': [], 'archive': ['~/.cache/*']}),
        ):
            with self.subTest(label=label):
                cache_root = fake_home / '.cache'
                if cache_root.exists():
                    for item in sorted(cache_root.rglob('*'), reverse=True):
                        item.unlink() if item.is_file() or item.is_symlink() else item.rmdir()
                    cache_root.rmdir()
                config = {
                    'alert_pct': 80,
                    'worktree_idle_days': 7,
                    'archive_idle_days': 4,
                    'abandoned_idle_days': 30,
                    'live': [],
                    'approval': [],
                    'nas_root': str(self.nas),
                    'report_dir': str(self.reports),
                    'already_compressed_extensions': [],
                    'hosts': {
                        'local': {
                            'kind': 'posix',
                            'exclude': [],
                            'protected': [],
                            **host_overrides,
                        }
                    },
                    'reclaim_hosts': ['local'],
                    'collect_hosts': [],
                    'rules_sha256': '3' * 64,
                }
                for argv in (
                    ['find', '--json', 'needle-target'],
                    ['metrics', '--json'],
                    ['reclaim', '--host', 'local', '--json'],
                ):
                    out = io.StringIO()
                    with patch.dict(os.environ, {'HOME': str(fake_home)}), \
                            patch.object(Path, 'home', return_value=fake_home), \
                            patch.object(rules, 'load', return_value=dict(config)), \
                            patch.dict(hosts.HOSTS, {'local': host}, clear=True), \
                            patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                            patch.object(protect, 'collect', return_value=protect.Protection(host, str(fake_home), set(), [])), \
                            patch.object(reclaim.Reclaimer, 'worktrees'), \
                            patch.object(reclaim.Reclaimer, 'clones'), \
                            patch.object(reclaim.Reclaimer, 'archives'), \
                            patch.object(reclaim.Reclaimer, 'unlisted'), \
                            contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                        code = cli.main(argv)
                    self.assertEqual(code, 0, argv)
                    payload = json.loads(out.getvalue())
                    self.assertEqual(payload['scan_cache']['status'], 'fallback', argv)
                    self.assertFalse(list(fake_home.rglob('*.sqlite3*')))

    def test_p1_3_malformed_and_null_cached_json_payloads_miss_and_recover(self):
        records = _write_archive_store(self.nas, 3, restored_every=3)
        target_rec = records[1]
        receipt_path = Path(target_rec.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt_path.read_text(encoding='utf-8'))
        host = hosts.Host('host-a', 'posix')
        initial = {'manifest': saved['manifest'], 'security': saved['security']}

        candidate = '/srv/work/transcript-corrupt-test'
        digest = hashlib.sha256(f'host-a:{candidate}'.encode()).hexdigest() + '.json'
        pres_file = self.memory / digest
        pres_data = {
            'schema_version': 2,
            'host': 'host-a',
            'path': candidate,
            'sha256': 'b' * 64,
            'destination': '/vault/originals/' + 'b' * 64,
            'verified_at': '2026-11-20T00:00:00Z',
        }
        pres_file.write_text(json.dumps(pres_data), encoding='utf-8')
        pres_config = {'memory_store': str(self.memory)}

        # Populate valid rows first
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            store.find('needle-target', self.nas, cache=cache)
            reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                verify_copy=False, cache=cache)
            rules.preservation_receipt(pres_config, 'host-a', candidate, 'sha256', cache=cache)

        # Inject JSON null and wrong-type shapes for every kind
        for bad_payloads in (
            {'index': 'null', 'manifest': 'null', 'receipt': 'null', 'preservation_receipt': 'null'},
            {
                'index': '{"records": "not-a-list", "restored_by_host": null}',
                'manifest': '["ok", 42]',
                'receipt': '{"manifest": "not-a-dict"}',
                'preservation_receipt': '{"schema_version": 1}',
            },
        ):
            conn = sqlite3.connect(str(self.cache_db))
            for kind, payload_str in bad_payloads.items():
                conn.execute('UPDATE archive_entries SET payload = ? WHERE kind = ?', (payload_str, kind))
            conn.commit()
            conn.close()

            with self.subTest(bad_payloads=bad_payloads):
                # metrics.compute must not crash with TypeError; misses and repairs index row
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    found_metrics = metrics.compute(self.reports, self.nas, cache=cache)
                    self.assertEqual(found_metrics['host-a'].restored, 1)
                    self.assertEqual(cache.stats.hits, 0)
                    self.assertEqual(cache.stats.misses, 1)

                # find recovers all corrupted manifest rows (and hits repaired index row)
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    found = store.find('needle-target', self.nas, cache=cache)
                    self.assertEqual([r.id for r in found], ['arc00002'])
                    self.assertEqual(cache.stats.hits, 1)    # repaired index
                    self.assertEqual(cache.stats.misses, 3)  # 3 corrupted manifests re-read & repaired

                # stored_copy (verify_copy=False) recovers corrupted receipt row
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                                  verify_copy=False, cache=cache)
                    self.assertEqual(matched, target_rec)
                    self.assertEqual(cache.stats.hits, 0)
                    self.assertEqual(cache.stats.misses, 1)

                # preservation_receipt recovers corrupted preservation row
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    got = rules.preservation_receipt(pres_config, 'host-a', candidate, 'sha256', cache=cache)
                    self.assertEqual(got, pres_data)
                    self.assertEqual(cache.stats.hits, 0)
                    self.assertEqual(cache.stats.misses, 1)

                # Subsequent warm pass hits the repaired rows cleanly
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    self.assertEqual(len(store.find('needle-target', self.nas, cache=cache)), 1)
                    self.assertEqual(cache.stats.hits, 4)
                    self.assertEqual(cache.stats.misses, 0)

    def test_p1_4_windows_disables_persistent_cache_preventing_stale_same_size_edit(self):
        records = _write_archive_store(self.nas, 2)
        manifest = store._manifest_path(Path(records[0].archive_path))
        manifest.write_text('item-0/alpha-token.txt\n', encoding='utf-8')
        orig_stat = manifest.lstat()

        with patch.object(scan_cache.sys, 'platform', 'win32'):
            with scan_cache.ArchiveScanCache(self.cache_db) as first_cache:
                first = store.find('alpha-token', self.nas, cache=first_cache)
                self.assertEqual([r.id for r in first], [records[0].id])
                self.assertEqual(first_cache.stats.status, 'unsupported')
                self.assertEqual(first_cache.stats.hits, 0)
                self.assertFalse(self.cache_db.exists())

            # Same-size in-place edit with restored mtime (on Windows st_ctime_ns stays creation time!)
            manifest.write_text('item-0/bravo-token.txt\n', encoding='utf-8')
            os.utime(manifest, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))

            with scan_cache.ArchiveScanCache(self.cache_db) as second_cache:
                stale = store.find('alpha-token', self.nas, cache=second_cache)
                fresh = store.find('bravo-token', self.nas, cache=second_cache)
                self.assertEqual(stale, [])
                self.assertEqual([r.id for r in fresh], [records[0].id])
                self.assertEqual(second_cache.stats.status, 'unsupported')
                self.assertEqual(second_cache.stats.hits, 0)
                self.assertFalse(self.cache_db.exists())

    def test_p1_5_wide_128bit_inodes_do_not_overflow_sqlite(self):
        _write_archive_store(self.nas, 3)
        real_file_stamp = scan_cache.file_stamp

        for wide_ino in (2**64, 2**127):
            db = self.cache_dir / f'wide-{wide_ino.bit_length()}.sqlite3'

            def wide_stamp(path):
                stamp = real_file_stamp(path)
                if stamp is None:
                    return None
                return (2**64 + stamp[0], wide_ino + stamp[1], stamp[2], stamp[3], stamp[4])

            with self.subTest(wide_ino=wide_ino), patch.object(scan_cache, 'file_stamp', side_effect=wide_stamp):
                with scan_cache.ArchiveScanCache(db) as cold:
                    cold_found = store.find('needle-target', self.nas, cache=cold)
                    self.assertEqual([r.id for r in cold_found], ['arc00002'])
                    self.assertEqual(cold.stats.status, 'ok')
                    self.assertEqual(cold.stats.hits, 0)
                    self.assertEqual(cold.stats.misses, 4)

                with scan_cache.ArchiveScanCache(db) as warm:
                    warm_found = store.find('needle-target', self.nas, cache=warm)
                    self.assertEqual(warm_found, cold_found)
                    self.assertEqual(warm.stats.status, 'ok')
                    self.assertEqual(warm.stats.hits, 4)
                    self.assertEqual(warm.stats.misses, 0)

    def test_r2_roots_glob_and_local_override_of_ssh_host_exclude_cache_location(self):
        _write_archive_store(self.nas, 3, restored_every=3)
        fake_home = self.root / 'r2-home'
        fake_home.mkdir()

        # Case 1: glob in workspace roots (`roots = ["~/.cac*"]`)
        rules_glob = self.root / 'rules-glob.toml'
        rules_glob.write_text(
            f'alert_pct = 80\n'
            f'worktree_idle_days = 7\n'
            f'archive_idle_days = 4\n'
            f'live = []\n'
            f'nas_root = "{self.nas}"\n'
            f'report_dir = "{self.reports}"\n'
            f'already_compressed_extensions = []\n'
            f'[hosts."local"]\n'
            f'kind = "posix"\n'
            f'roots = ["~/.cac*"]\n'
            f'archive = []\n',
            encoding='utf-8',
        )
        # Ensure ~/.cache exists so glob.glob also exercises existing-dir expansion
        (fake_home / '.cache').mkdir(exist_ok=True)
        for argv in (
            ['find', '--rules', str(rules_glob), '--json', 'needle-target'],
            ['metrics', '--rules', str(rules_glob), '--json'],
            ['reclaim', '--rules', str(rules_glob), '--host', 'local', '--json'],
        ):
            out = io.StringIO()
            with patch.dict(os.environ, {'HOME': str(fake_home)}), \
                    patch.object(Path, 'home', return_value=fake_home), \
                    patch.dict(hosts.HOSTS, clear=True), \
                    patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                    patch.object(protect, 'collect', return_value=protect.Protection(hosts.Host('local', 'posix'), str(fake_home), set(), [])), \
                    patch.object(reclaim.Reclaimer, 'worktrees'), \
                    patch.object(reclaim.Reclaimer, 'clones'), \
                    patch.object(reclaim.Reclaimer, 'archives'), \
                    patch.object(reclaim.Reclaimer, 'unlisted'), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(argv)
            self.assertEqual(code, 0, argv)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload['scan_cache']['status'], 'fallback', argv)
            self.assertFalse(list(fake_home.rglob('*.sqlite3*')), argv)

        # Case 2: SSH-configured host with archive = ["~/.cache/*"] run via --local
        rules_ssh = self.root / 'rules-ssh-local.toml'
        rules_ssh.write_text(
            f'alert_pct = 80\n'
            f'worktree_idle_days = 7\n'
            f'archive_idle_days = 4\n'
            f'live = []\n'
            f'nas_root = "{self.nas}"\n'
            f'report_dir = "{self.reports}"\n'
            f'already_compressed_extensions = []\n'
            f'[hosts.remote-box]\n'
            f'kind = "posix"\n'
            f'ssh = "remote.example.invalid"\n'
            f'roots = []\n'
            f'archive = ["~/.cache/*"]\n',
            encoding='utf-8',
        )
        out = io.StringIO()
        with patch.dict(os.environ, {'HOME': str(fake_home)}), \
                patch.object(Path, 'home', return_value=fake_home), \
                patch.dict(hosts.HOSTS, clear=True), \
                patch.object(disk, 'measure', return_value=disk.Usage(100, 20, 20.0)), \
                patch.object(protect, 'collect', return_value=protect.Protection(hosts.Host('remote-box', 'posix'), str(fake_home), set(), [])), \
                patch.object(reclaim.Reclaimer, 'worktrees'), \
                patch.object(reclaim.Reclaimer, 'clones'), \
                patch.object(reclaim.Reclaimer, 'archives'), \
                patch.object(reclaim.Reclaimer, 'unlisted'), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(['reclaim', '--rules', str(rules_ssh), '--host', 'remote-box', '--local', '--json'])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload['status'], 'ok')
        self.assertEqual(payload['scan_cache']['status'], 'fallback')
        self.assertFalse(list(fake_home.rglob('*.sqlite3*')))

    def test_r2_nested_receipt_and_bundle_payload_validation_misses_and_repairs(self):
        records = _write_archive_store(self.nas, 3)
        target_rec = records[1]
        self.assertEqual(target_rec.status, 'stored')
        receipt_path = Path(target_rec.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt_path.read_text(encoding='utf-8'))
        host = hosts.Host('host-a', 'posix')
        initial = {'manifest': saved['manifest'], 'security': saved['security']}

        bundle_path = Path(target_rec.archive_path).parent / 'head.bundle'
        bundle_path.write_bytes(b'real-bundle-content')
        live_bundle = {'sha256': hashlib.sha256(b'real-bundle-content').hexdigest(), 'heads': ['deadbeef HEAD']}
        bundle_loads = 0

        def load_bundle(path):
            nonlocal bundle_loads
            bundle_loads += 1
            return dict(live_bundle)

        # Populate valid receipt and bundle entries
        with scan_cache.ArchiveScanCache(self.cache_db) as cache:
            self.assertEqual(
                reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                    verify_copy=False, cache=cache),
                target_rec,
            )
            self.assertEqual(cache.read_bundle_meta(self.nas, bundle_path, load_bundle), live_bundle)
            self.assertEqual(bundle_loads, 1)

        # Corrupt nested fields in receipt (e.g. git=42, missing git.branch key, bad nested git dict, bad manifest entry)
        bad_receipts = [
            json.dumps({**saved, 'git': 42}),
            json.dumps({**saved, 'git': {'head': 'a' * 40, 'remote': 'https://github.com/a/b'}}),
            json.dumps({**saved, 'git': {'head': 123, 'branch': 'main', 'remote': 'https://github.com/a/b'}}),
            json.dumps({**saved, 'manifest': {'bad-entry': 123}}),
        ]
        for raw_bad in bad_receipts:
            with self.subTest(bad_receipt=raw_bad):
                conn = sqlite3.connect(str(self.cache_db))
                conn.execute("UPDATE archive_entries SET payload = ? WHERE kind = 'receipt'", (raw_bad,))
                conn.commit()
                conn.close()

                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                                  verify_copy=False, cache=cache)
                    self.assertEqual(matched, target_rec)
                    self.assertEqual(cache.stats.hits, 0)
                    self.assertEqual(cache.stats.misses, 1)

                # Repaired entry now hits cleanly
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, None,
                                                  verify_copy=False, cache=cache)
                    self.assertEqual(matched, target_rec)
                    self.assertEqual(cache.stats.hits, 1)
                    self.assertEqual(cache.stats.misses, 0)

        # Corrupt nested fields in bundle metadata (sha256=None, heads=42, empty sha256, non-str heads)
        bad_bundles = [
            json.dumps({'sha256': None, 'heads': 42}),
            json.dumps({'sha256': '', 'heads': ['deadbeef HEAD']}),
            json.dumps({'sha256': 'abcd', 'heads': [123]}),
            json.dumps({'sha256': 'abcd', 'heads': {'HEAD': 99}}),
        ]
        for raw_bad in bad_bundles:
            with self.subTest(bad_bundle=raw_bad):
                conn = sqlite3.connect(str(self.cache_db))
                conn.execute("UPDATE archive_entries SET payload = ? WHERE kind = 'bundle'", (raw_bad,))
                conn.commit()
                conn.close()

                before = bundle_loads
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    got = cache.read_bundle_meta(self.nas, bundle_path, load_bundle)
                    self.assertEqual(got, live_bundle)
                    self.assertEqual(bundle_loads, before + 1)
                    self.assertEqual(cache.stats.hits, 0)
                    self.assertEqual(cache.stats.misses, 1)

                # Repaired entry now hits cleanly without calling load_bundle
                with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                    got = cache.read_bundle_meta(self.nas, bundle_path, load_bundle)
                    self.assertEqual(got, live_bundle)
                    self.assertEqual(bundle_loads, before + 1)
                    self.assertEqual(cache.stats.hits, 1)
                    self.assertEqual(cache.stats.misses, 0)

    def test_r3_receipt_git_detached_head_branch_null_hits_while_missing_branch_misses(self):
        records = _write_archive_store(self.nas, 2)
        target_rec = records[1]
        self.assertEqual(target_rec.status, 'stored')
        receipt_path = Path(target_rec.archive_path).with_suffix('.sha256.json')
        saved = json.loads(receipt_path.read_text(encoding='utf-8'))
        bundle_path = Path(target_rec.archive_path).parent / 'head.bundle'
        bundle_path.write_bytes(b'detached-bundle')
        bundle_sha = hashlib.sha256(b'detached-bundle').hexdigest()
        detached_git = {
            'head': 'a' * 40,
            'branch': None,
            'remote': 'https://github.com/example/repo',
            'reflog': [],
            'sha256': bundle_sha,
        }
        receipt_path.write_text(json.dumps({**saved, 'git': detached_git}, sort_keys=True), encoding='utf-8')
        host = hosts.Host('host-a', 'posix')
        initial = {'manifest': saved['manifest'], 'security': saved['security']}

        with patch.object(reclaim, 'check_bundle'):
            # Cold populates valid detached-HEAD receipt (`branch: None`)
            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, detached_git,
                                              verify_copy=False, cache=cache)
                self.assertEqual(matched, target_rec)
                self.assertEqual(cache.stats.hits, 0)
                self.assertEqual(cache.stats.misses, 1)

            # Warm hit with explicit `"branch": null` succeeds cleanly
            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, detached_git,
                                              verify_copy=False, cache=cache)
                self.assertEqual(matched, target_rec)
                self.assertEqual(cache.stats.hits, 1)
                self.assertEqual(cache.stats.misses, 0)

            # Inject cached git dict missing the `"branch"` key -> must miss, reload live, and repair
            missing_branch_git = {k: v for k, v in detached_git.items() if k != 'branch'}
            conn = sqlite3.connect(str(self.cache_db))
            conn.execute(
                "UPDATE archive_entries SET payload = ? WHERE kind = 'receipt'",
                (json.dumps({**saved, 'git': missing_branch_git}),),
            )
            conn.commit()
            conn.close()

            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, detached_git,
                                              verify_copy=False, cache=cache)
                self.assertEqual(matched, target_rec)
                self.assertEqual(cache.stats.hits, 0)
                self.assertEqual(cache.stats.misses, 1)

            # Repaired row hits cleanly on next pass
            with scan_cache.ArchiveScanCache(self.cache_db) as cache:
                matched = reclaim.stored_copy(host, target_rec.source_path, self.nas, records, initial, detached_git,
                                              verify_copy=False, cache=cache)
                self.assertEqual(matched, target_rec)
                self.assertEqual(cache.stats.hits, 1)
                self.assertEqual(cache.stats.misses, 0)


if __name__ == '__main__':
    unittest.main()
