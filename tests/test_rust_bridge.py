import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coldcleaner import hosts, protect, reclaim, reclaim_probe


class LocalPreviewTests(unittest.TestCase):
    def test_automatic_sizes_can_return_partial_results_before_the_process_timeout(self):
        candidates = [('first',), ('second',)]
        sizes = [dict(bytes=4096, complete=True), dict(bytes=128, complete=False)]
        reply = json.dumps(dict(schema_version=1, result=sizes)).encode()
        for required in (False, True):
            with (self.subTest(required=required), patch.object(reclaim_probe, '_scanner', ('binary', required)),
                  patch('time.monotonic', return_value=100),
                  patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, reply)) as run):
                actual = reclaim_probe.preview_sizes(candidates, 130, ())
                self.assertEqual(actual, dict(zip(candidates, sizes, strict=True)))
                request = json.loads(run.call_args.kwargs['input'])
                self.assertLess(request['seconds'], run.call_args.kwargs['timeout'])
                self.assertEqual(request['seconds'], 30 if required else 15)

    def test_stalled_protection_scanner_shares_the_deadline_and_is_not_retried(self):
        guard = protect.Protection(hosts.LOCAL, '/home', set(), [])

        def stall(*args, **kwargs):
            clock.return_value += kwargs['timeout']
            raise subprocess.TimeoutExpired('scan', kwargs['timeout'])

        with (protect.PREVIEW_SCANNER.set(('binary', False)), patch('time.monotonic', return_value=100) as clock,
              patch.object(subprocess, 'run', side_effect=stall) as run,
              patch.object(protect.disk, 'python', return_value={'/path': '.keep-local'}) as probe):
            self.assertEqual(guard.reason('/path'), '.keep-local')
            first = probe.call_args.kwargs
            self.assertEqual(guard.reason('/path'), '.keep-local')
            run.assert_called_once()
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(first['timeout'], 900 - run.call_args.kwargs['timeout'])
            self.assertEqual(json.loads(first['stdin_bytes'])[5:], [[], 940])
            self.assertEqual(json.loads(probe.call_args.kwargs['stdin_bytes']), [['/path'], False, True])

    def test_protection_holds_on_exhaustion_even_after_a_clear_scan(self):
        guard = protect.Protection(hosts.LOCAL, '/home', set(), [])
        with (protect.PREVIEW_SCANNER.set(('binary', True)), patch('time.monotonic', side_effect=[100, 940]),
              patch.object(reclaim_probe, 'native_scan', return_value=[True]),
              patch.object(protect.disk, 'python', return_value={'/path': ''}) as probe):
            self.assertEqual(guard.reason('/path'), 'protection check timed out')
            probe.assert_not_called()

    def test_protection_child_uses_the_deadline_passed_by_the_local_scanner(self):
        with tempfile.TemporaryDirectory() as folder:
            request = [[folder], False, False, [], False, [folder], 0]
            result = subprocess.run([sys.executable, '-B', '-c', protect.POSIX_BATCH], check=True,
                                    input=json.dumps(request), text=True, capture_output=True, timeout=10)
            self.assertEqual(json.loads(result.stdout), {folder: 'protection check timed out'})

    def test_auto_recovers_from_an_unavailable_or_failed_process_but_rust_requires_it(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / 'inputs'
            folder.mkdir()
            (folder / 'data').write_bytes(b'contents')
            (folder / 'alias').hardlink_to(folder / 'data')

            def size(engine, binary):
                with (patch.dict(os.environ, COLDCLEANER_ENGINE=engine, COLDCLEANER_RS=binary),
                      reclaim.preview_engine(True)):
                    return reclaim.probe(hosts.LOCAL, 'sizes', paths=[str(folder)], seconds=30, parallel=True)

            missing = str(Path(directory) / 'unavailable')
            failed = Path(directory) / 'failed'
            failed.write_text('#!/bin/sh\necho "$1" >> "$0.calls"\nexit 1\n')
            failed.chmod(0o700)
            calls = failed.with_suffix('.calls')
            expected = size('python', missing)
            self.assertTrue(expected[0]['complete'])
            self.assertEqual(size('auto', missing), expected)
            self.assertEqual(size('auto', str(failed)), expected)
            self.assertEqual(calls.read_text().splitlines(), ['_scan-v1'])
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                size('rust', missing)
            with self.assertRaisesRegex(RuntimeError, 'Rust scan failed'):
                size('rust', str(failed))
            self.assertEqual(calls.read_text().splitlines(), ['_scan-v1', '_scan-v1'])

    def test_auto_and_forced_rust_exclude_scanner_from_ssh_and_mutation_payloads(self):
        def payload(host, operation):
            with patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'[]')) as run:
                reclaim.probe(host, operation, paths=[])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], hosts.python_argv(host))
            request = json.loads(run.call_args.kwargs['input'].splitlines()[1])
            self.assertEqual(request['operation'], operation)
            return request

        remote = hosts.Host('server', 'posix', 'server')
        executable = shutil.which('false')
        self.assertIsNotNone(executable)
        for engine in ('auto', 'rust'):
            with (patch.dict(os.environ, COLDCLEANER_ENGINE=engine, COLDCLEANER_RS=executable),
                  reclaim.preview_engine(True), self.subTest(engine=engine)):
                self.assertEqual(payload(hosts.LOCAL, 'sizes')['_scanner'], [executable, engine == 'rust'])
                self.assertNotIn('_scanner', payload(remote, 'sizes'))
                for op in ('remove', 'rebuild-remove', 'quarantine-purge', 'quarantine-restore', 'lease-acquire'):
                    self.assertNotIn('_scanner', payload(hosts.LOCAL, op))
                with reclaim.preview_engine(False):
                    self.assertNotIn('_scanner', payload(hosts.LOCAL, 'sizes'))


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, COLDCLEANER_ENGINE='auto', COLDCLEANER_RS='coldcleaner-rs'))
        self.which = self.enterContext(patch.object(reclaim.shutil, 'which', return_value='/bin/coldcleaner-rs'))
        self.run = self.enterContext(patch.object(hosts, 'python_run', return_value=subprocess.CompletedProcess([], 0, b'[]')))

    def scan(self, host=hosts.LOCAL, op='sizes'):
        reclaim.probe(host, op, paths=[], seconds=1)
        return self.run.call_args.args[2].get('_scanner')

    def test_auto_only_activates_during_local_preview(self):
        with reclaim.preview_engine(True):
            self.assertEqual(self.scan(), ('/bin/coldcleaner-rs', False))
            self.assertIsNone(self.scan(hosts.Host('server', 'posix', 'server')))
            self.assertIsNone(self.scan(hosts.Host('local', 'powershell')))
            for op in ('remove', 'manifest', 'rebuild-remove', 'quarantine-purge', 'lease-acquire'):
                self.assertIsNone(self.scan(op=op))
            with reclaim.preview_engine(False):
                self.assertIsNone(self.scan())
            self.assertIsNotNone(self.scan())
        self.assertIsNone(self.scan())

    def test_missing_auto_or_relative_binary_falls_back(self):
        for binary in (None, './coldcleaner-rs'):
            self.which.return_value = binary
            with reclaim.preview_engine(True):
                self.assertIsNone(self.scan())

    def test_python_never_starts_native_process(self):
        os.environ['COLDCLEANER_ENGINE'] = 'python'
        with reclaim.preview_engine(True):
            self.assertIsNone(self.scan())
        self.which.assert_not_called()

    def test_requested_rust_cannot_silently_become_python(self):
        os.environ['COLDCLEANER_ENGINE'] = 'rust'
        with reclaim.preview_engine(True):
            self.assertEqual(self.scan(), ('/bin/coldcleaner-rs', True))
        self.which.return_value = None
        with self.assertRaisesRegex(ValueError, 'unavailable'), reclaim.preview_engine(True):
            self.fail('unavailable engine selected')

    def test_never_accept_partial_or_malformed_subprocess_output(self):
        with patch.object(reclaim_probe.subprocess, 'run') as run:
            for data in ([], {}, {'schema_version': 2, 'result': []},
                         {'schema_version': 1, 'result': [{'bytes': -1, 'complete': True}]},
                         {'schema_version': 1, 'result': [{'bytes': 0, 'complete': 'no'}]},
                         {'schema_version': 1, 'result': []}):
                run.return_value = subprocess.CompletedProcess([], 0, json.dumps(data).encode())
                with patch.object(reclaim_probe, '_scanner', ('binary', False)):
                    self.assertIsNone(reclaim_probe.native_scan('sizes', paths=['2f']))
                with patch.object(reclaim_probe, '_scanner', ('binary', True)):
                    with self.assertRaisesRegex(RuntimeError, 'Rust scan failed'):
                        reclaim_probe.native_scan('sizes', paths=['2f'])

    def test_tree_without_valid_freeable_bytes_is_not_accepted(self):
        tree = dict(bytes=4096, freeable=0, logical_bytes=1, files=1, newest=1.5, digest='0' * 64,
                    directory=True, manifest={}, security={}, linked_outside=dict(files=0, bytes=0, largest=[]))
        stale = {key: value for key, value in tree.items() if key != 'freeable'}
        with patch.object(reclaim_probe.subprocess, 'run') as run:
            def scan(result, required):
                reply = json.dumps(dict(schema_version=1, result=result)).encode()
                run.return_value = subprocess.CompletedProcess([], 0, reply)
                return reclaim_probe.native_scan('tree', scanner=('binary', required))
            self.assertEqual(scan(tree, True), tree)
            for result in (stale, dict(tree, freeable=-1), dict(tree, freeable=4097), dict(tree, freeable=True)):
                with self.subTest(result=result):
                    self.assertIsNone(scan(result, False))
                    with self.assertRaisesRegex(RuntimeError, 'invalid tree metadata'):
                        scan(result, True)

    def test_tree_without_valid_link_details_is_not_accepted(self):
        item = dict(path='case/shared', bytes=4096, other_names=1)
        links = dict(files=1, bytes=4096, largest=[item])
        tree = dict(bytes=8192, freeable=4096, logical_bytes=1, files=1, newest=1.5, digest='0' * 64,
                    directory=True, manifest={}, security={}, linked_outside=links)
        broken = [None, [], dict(links, files=-1), dict(links, bytes=True), dict(links, largest=None), dict(links, largest=['x']),
                  dict(links, largest=[dict(item, path=1)]), dict(links, largest=[dict(item, bytes='1')]),
                  dict(links, largest=[dict(item, other_names=None)])]
        with patch.object(reclaim_probe.subprocess, 'run') as run:
            def scan(result):
                reply = json.dumps(dict(schema_version=1, result=result)).encode()
                run.return_value = subprocess.CompletedProcess([], 0, reply)
                return reclaim_probe.native_scan('tree', scanner=('binary', False))
            self.assertEqual(scan(tree), tree)
            self.assertIsNone(scan({key: value for key, value in tree.items() if key != 'linked_outside'}))
            for value in broken:
                with self.subTest(value=value):
                    self.assertIsNone(scan(dict(tree, linked_outside=value)))

    def test_auto_reserves_time_for_a_python_retry(self):
        with patch.object(reclaim_probe.subprocess, 'run', side_effect=subprocess.TimeoutExpired('scan', 840)) as run:
            for operation in ('tree', 'descendants', 'sizes'):
                with self.subTest(operation=operation):
                    self.assertIsNone(reclaim_probe.native_scan(operation, scanner=('binary', False)))
                    self.assertLessEqual(run.call_args.kwargs['timeout'], 420)
                    with self.assertRaisesRegex(RuntimeError, 'Rust scan failed'):
                        reclaim_probe.native_scan(operation, scanner=('binary', True))
                    self.assertEqual(run.call_args.kwargs['timeout'], 840)
            with patch.object(reclaim_probe, '_scanner', ('binary', False)):
                self.assertIsNone(reclaim_probe.native_scan('tree', timeout=20))
                self.assertEqual(run.call_args.kwargs['timeout'], 10)
                self.assertIsNone(reclaim_probe._scanner)

    def test_forced_failure_includes_only_a_bounded_printable_diagnostic(self):
        error = subprocess.CalledProcessError(2, ['scanner'], stderr=b'bad input\n\x1b[31m\xff' + b'x' * 2000 + b'end')
        with patch.object(reclaim_probe.subprocess, 'run', side_effect=error):
            self.assertIsNone(reclaim_probe.native_scan('tree', scanner=('binary', False)))
            with self.assertRaisesRegex(RuntimeError, 'bad input') as failure:
                reclaim_probe.native_scan('tree', scanner=('binary', True))
        message = str(failure.exception)
        self.assertTrue(message.isprintable())
        self.assertLess(len(message), 700)
        self.assertNotIn('end', message)

    def test_failed_auto_scan_uses_the_original_sizer(self):
        with (patch.object(reclaim_probe, '_scanner', ('binary', False)),
              patch.object(reclaim_probe.subprocess, 'run', side_effect=OSError('unavailable')),
              patch.object(reclaim_probe, 'du_available', return_value=False),
              patch.object(reclaim_probe, 'python_sizes', return_value={'done': True}) as fallback):
            self.assertEqual(reclaim_probe.preview_sizes([('folder',)], 12, ()), {'done': True})
            fallback.assert_called_once_with([('folder',)], 12, ())

    def test_repository_guard_only_shortcuts_a_proven_clean_subtree(self):
        with (tempfile.TemporaryDirectory() as directory,
              patch.object(reclaim_probe, '_scanner', ('binary', False)),
              patch.object(reclaim_probe, 'native_scan', return_value=[True]) as scan):
            request = dict(operation='repositories', path=directory)
            with patch.object(reclaim_probe.os, 'walk', side_effect=AssertionError('rescanned')):
                self.assertEqual(reclaim_probe.main(request), [])
            scan.assert_called_once_with('descendants', paths=[os.fsencode(directory).hex()], allow_git=False)
            nested = Path(directory) / 'inner'
            (nested / '.git').mkdir(parents=True)
            for incomplete in ([False], None):
                scan.return_value = incomplete
                self.assertEqual(reclaim_probe.main(request), [str(nested)])
            (nested / 'objects').mkdir()
            (nested / 'HEAD').touch()
            scan.reset_mock()
            scan.return_value = [True]
            with self.assertRaisesRegex(ValueError, 'Git repositories require'):
                reclaim_probe.main(dict(request, reject_bare=True))
            scan.assert_not_called()
