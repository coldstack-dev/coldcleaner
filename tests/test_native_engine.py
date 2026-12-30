"""Build the local binary and compare it with the Python controller on the same inputs."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from coldcleaner import hosts, reclaim, reclaim_probe

ROOT = Path(__file__).resolve().parents[1]


class NativeEngineTests(unittest.TestCase):
    def test_locked_build_standalone_rules_and_preview_parity(self):
        target = ROOT / 'rust/target'
        env = dict(os.environ, GIT_ALLOW_PROTOCOL='file', CARGO_TARGET_DIR=str(target),
                   CARGO_PROFILE_TEST_DEBUG='0')
        cargo = subprocess.run(['cargo', 'test', '--locked', '--manifest-path', 'rust/Cargo.toml'],
                               env=env, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(cargo.returncode, 0, cargo.stdout + cargo.stderr)
        passed = re.findall(r'^test result: ok\. (\d+) passed;', cargo.stdout, re.M)
        self.assertGreaterEqual(len(passed), 2, cargo.stdout)
        self.assertTrue(all(int(n) > 0 for n in passed), cargo.stdout)
        print(f'Cargo passed {sum(map(int, passed))} tests across {len(passed)} suites', flush=True)
        binary = target / 'debug/coldcleaner-rs'
        preview = subprocess.run([binary, 'check-rules', '--rules', ROOT / 'rules.example.toml', '--json'],
                                 cwd=ROOT, env=dict(env, PATH=''), capture_output=True)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        self.assertEqual(json.loads(preview.stdout), dict(schema_version=1, status='ok', live=[], alert_pct=80))
        with tempfile.TemporaryDirectory(dir=Path.home()) as temp:
            folder = Path(temp)
            (folder / 'data').write_bytes(b'one')
            (folder / 'duplicate').hardlink_to(folder / 'data')
            (folder / 'link').symlink_to('data')
            counts = reclaim_probe.native_scan('sizes', scanner=(str(binary), True),
                                               paths=[os.fsencode(folder).hex()], skip=[], seconds=30)
            self.assertEqual(counts, [reclaim_probe.measure(temp, time.monotonic() + 30, set())])
            for engine in ('auto', 'rust'):
                with (patch.dict(os.environ, COLDCLEANER_ENGINE=engine, COLDCLEANER_RS=str(binary)),
                      reclaim.preview_engine(True), patch.object(hosts, 'python_run', wraps=hosts.python_run) as run):
                    result = reclaim.probe(hosts.LOCAL, 'sizes', paths=[temp], seconds=30, parallel=True)
                    self.assertEqual(result, counts)
                    self.assertEqual(run.call_args.args[2]['_scanner'], (str(binary), engine == 'rust'))

        def compare(suite):
            return subprocess.run([sys.executable, '-B', ROOT / f'rust/tests/{suite}.py', '-v'],
                                  env=dict(env, COLDCLEANER_RS=str(binary)), cwd=ROOT,
                                  text=True, capture_output=True)

        suites = ('parity', 'cli_parity', 'worktree_parity', 'archive_parity', 'reflink_parity')
        if (ROOT / 'fleet/rules.toml').is_file():
            suites += ('rules_parity',)
        with ThreadPoolExecutor(max_workers=len(suites)) as pool:
            for suite, result in zip(suites, pool.map(compare, suites), strict=True):
                with self.subTest(suite=suite):
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    count = re.search(r'(?m)^Ran ([1-9]\d*) tests? in ', result.stderr)
                    self.assertIsNotNone(count, result.stderr)
                    self.assertRegex(result.stderr, r'(?m)^OK$')
                    print(f'{suite} passed {count[1]} differential tests', flush=True)
                    if result.stdout:
                        print(result.stdout.strip(), flush=True)
