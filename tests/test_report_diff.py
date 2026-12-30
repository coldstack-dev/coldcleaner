import contextlib
import io
import itertools
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coldcleaner import cli, hosts, mcp, reclaim, regular_file, report, report_diff
from tests import outside_git
from tests.test_mcp_and_status import _dir_snapshot, _write_rules

SLASH = '/'
BACKSLASH = '\\'
USER = 'private-user'
TOKEN = 'ghp' + '_' + 'a1B2' * 9
UNSAFE_LABELS = (
    f'{SLASH}srv/{USER}/My Project', f'C:{BACKSLASH}Users{BACKSLASH}{USER}', f'D:{USER}/cache', f'd:/{USER}',
    f'{BACKSLASH * 2}server{BACKSLASH}{USER}', f'{BACKSLASH}Users{BACKSLASH}{USER}', '~', f'~/{USER}', f'~{USER}/cache',
    f'file:{USER}', f'file:///srv/{USER}', f'-I/srv/{USER}', f'--root=/srv/{USER}', f'.../srv/{USER}', f'../{USER}',
    f'./{USER}', f'v1:/srv/{USER}', f'team-a//srv/{USER}', f'home/{USER}/x', f'Users/{USER}/x',
    f'token=hunter2 /srv/{USER}/My Project', f'team-a/{TOKEN}', TOKEN, f'line\n/srv/{USER}', f'\x1b[31m{USER}',
    f'{USER}\n', '', 'x' * 64, '\udcff',
)


def plan_name(day):
    return f'2026-01-{day:02}-000000-000000-' + f'{day:032x}' + '.plan.json'


def item(number, size, *, path=None, host='local', tier='worktree'):
    return dict(id=f'{number:016x}', host=host, tier=tier, path=f'/srv/{USER}/project {number}' if path is None else path,
                bytes=size, approval=True, rule=f'local.roots:/srv/{USER}', reason=f'token=hunter2 /srv/{USER}')


def plan(*items):
    return dict(rules_sha256='0' * 64, items=list(items))


def dry_run(*actions, apply=False, status='ok'):
    entry = report.HostReport('local', actions=list(actions))
    return cli.summary([entry], apply, None, None, status, [])


def action(path, size, *, category='scratch', verb='would remove', **fields):
    return dict(tier='archive', action=verb, path=path, bytes=size, reason='idle', category=category, **fields)


AUDIT = """
import os, sys
BANNED = ('subprocess.', 'socket.', 'os.mkdir', 'os.rename', 'os.remove', 'os.rmdir', 'os.symlink', 'os.link',
          'os.truncate', 'os.utime', 'os.chmod', 'os.fork', 'os.exec', 'os.posix_spawn', 'os.system', 'tempfile.', 'sqlite3.')
def audit(event, args):
    writes = event == 'open' and isinstance(args[2], int) and args[2] & (
        os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
    if writes or event.startswith(BANNED):
        os.write(2, ('forbidden ' + event).encode())
        os._exit(99)
from coldcleaner import cli
sys.addaudithook(audit)
raise SystemExit(cli.main(sys.argv[1:]))
"""


@unittest.skipUnless(os.open in os.supports_dir_fd, 'requires descriptor-relative filesystem operations')
class ReportDiffTests(unittest.TestCase):
    def setUp(self):
        base = outside_git.choose(tempfile.gettempdir(), ('/var/tmp', '/tmp'))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=base))).resolve()
        self.reports = self.root / 'reports'
        self.reports.mkdir()
        self.enterContext(patch.dict(os.environ, HOME=str(self.root), TMPDIR=str(self.reports)))
        self.enterContext(patch.dict(hosts.HOSTS, clear=True))
        self.rules = _write_rules(self.root, report_dir=self.reports)

    def save(self, name, data):
        path = self.reports / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return path

    def pair(self, before, after):
        return self.save('base.json', before), self.save('target.json', after)

    def compare(self, before, after, **options):
        return report_diff.compare(*map(str, self.pair(before, after)), **options)

    def cli(self, *args, program=('-m', 'coldcleaner')):
        return subprocess.run([sys.executable, '-B', *program, 'report-diff', *map(str, args)],
                              capture_output=True, text=True, timeout=30)

    def main(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = cli.main(['report-diff', *map(str, args)])
            except SystemExit as exc:
                code = exc.code
        return subprocess.CompletedProcess(args, code, stdout.getvalue(), stderr.getvalue())

    def rpc(self, arguments, *, request_id=1, budget=mcp.MAX_OUTPUT_BYTES):
        request = {'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/call',
                   'params': {'name': 'cleaner_report_diff', 'arguments': arguments}}
        return mcp.handle_request(request, self.rules, max_output_bytes=budget)

    def payload(self, response):
        self.assertFalse(response['result']['isError'], response)
        return json.loads(response['result']['content'][0]['text'])

    def assert_private(self, text):
        for value in (USER, TOKEN, 'hunter2', str(self.root), 'Traceback'):
            self.assertNotIn(value, text)

    def test_diff_reports_exact_sorted_totals(self):
        before = plan(item(1, 10), item(2, 100), item(3, 50, tier='clone'), item(4, 7), item(5, 5), item(6, 5))
        after = plan(item(8, 30, tier='archive'), item(7, 30), item(9, 40), item(1, 15), item(2, 160), item(4, 3), item(6, 5))
        result = self.compare(before, after)
        self.assertEqual({key: value for key, value in result.items() if type(value) is int}, dict(
            base_total_bytes=177, target_total_bytes=283, delta_bytes=106,
            base_item_count=6, target_item_count=7, delta_item_count=1,
            added_count=3, added_bytes=100, removed_count=2, removed_bytes=55, grown_count=2, grown_bytes=65))
        self.assertEqual(result['categories'], {
            'archive': dict(base_bytes=0, target_bytes=30, delta_bytes=30),
            'clone': dict(base_bytes=50, target_bytes=0, delta_bytes=-50),
            'worktree': dict(base_bytes=127, target_bytes=253, delta_bytes=126)})
        self.assertEqual([int(row['id'], 16) for row in result['added']], [9, 8, 7])
        self.assertEqual([int(row['id'], 16) for row in result['removed']], [3, 5])
        self.assertEqual([(row['base_bytes'], row['target_bytes'], row['delta_bytes']) for row in result['grown']],
                         [(100, 160, 60), (10, 15, 5)])
        self.assertFalse(result['truncated'])
        for data in (before, after):
            data['items'].reverse()
        self.assertEqual(self.compare(before, after), result)

    def test_content_change_keeps_item_identity_and_limit_keeps_totals(self):
        before = plan(item(1, 10, path='cache/a'), item(2, 10, path='cache/b'), item(3, 10, path='cache/c'))
        after = plan(item(11, 20, path='cache/a'), item(12, 40, path='cache/b'), item(13, 12, path='cache/c'))
        result = self.compare(before, after, limit=1, min_growth_bytes=10)
        self.assertEqual((result['added_count'], result['removed_count'], result['grown_count'], result['grown_bytes'],
                          result['delta_bytes'], result['truncated']), (0, 0, 2, 40, 42, True))
        self.assertEqual([(row['id'], row['path']) for row in result['grown']], [(f'{12:016x}', 'cache/b')])

    def test_category_filters_every_total_and_rejects_unknown_names(self):
        before, after = plan(item(1, 10), item(2, 20, tier='clone')), plan(item(1, 15), item(2, 70, tier='clone'))
        result = self.compare(before, after, category='worktree')
        self.assertEqual((result['delta_bytes'], result['grown_count'], set(result['categories'])), (5, 1, {'worktree'}))
        for name in ('wroktree', 'scratch', f'/srv/{USER}'):
            with self.subTest(name=name), self.assertRaises(report_diff.SelectionError) as caught:
                self.compare(before, after, category=name)
            self.assert_private(str(caught.exception))

    def test_real_plan_and_summary_writers_are_accepted(self):
        rows = [dict(action('cache/a', size), id='a' * 16, approval=True, rule='local.archive:cache/*') for size in (5, 9)]
        paths = [reclaim.write_plan(self.reports / plan_name(day), [report.HostReport('local', actions=[row])], None)
                 for day, row in enumerate(rows, 1)]
        result = report_diff.compare(report_dir=self.reports)
        self.assertEqual((result['base'], result['target'], result['delta_bytes']), (paths[0].name, paths[1].name, 4))
        self.assertEqual(set(result['categories']), {'archive'})

        result = self.compare(dry_run(action('cache/a', 5), action('cache/skip', 99, verb='error')),
                              dry_run(action('cache/a', 5), action('cache/a', 4), action('cache/q', 3, category=None),
                                      action('cache/held', 99, quarantine_days=7)))
        self.assertEqual((result['base_total_bytes'], result['target_total_bytes'], result['target_item_count']), (5, 12, 2))
        self.assertEqual(set(result['categories']), {'scratch', 'archive'})
        self.assertEqual(self.compare(dry_run(), dry_run())['delta_bytes'], 0)
        with self.assertRaisesRegex(report_diff.SelectionError, 'not one of each'):
            self.compare(plan(), dry_run())

    def test_invalid_contents_are_rejected_without_leaks_or_open_descriptors(self):
        good = plan(item(1, 1))
        changed = [dict(good, items=[dict(good['items'][0], **change)]) for change in (
            dict(bytes=-1), dict(bytes=True), dict(bytes=1.0), dict(bytes=2**63), dict(bytes=None), dict(host=f'/{USER}'),
            dict(tier='other'), dict(tier=[]), dict(path=None), dict(id='x'), dict(extra=USER), dict(rule=None))]
        summaries = [dict(dry_run(), **{field: None}) for field in ('errors', 'categories', 'hosts', 'status', 'mode')]
        summaries += [dict(dry_run(), hosts=[dict(dry_run()['hosts'][0], **{field: None})])
                      for field in ('name', 'managed_artifacts', 'errors', 'notes', 'actions', 'unlisted', 'grew')]
        summaries += [dict(dry_run(), schema_version=version) for version in (True, 2, 1.0, None)]
        summaries += [dict(dry_run(), hosts=[None]), dry_run(apply=True), dry_run(status='incomplete'),
                      dry_run(action('a', -1)), self.with_action(action('a', 1, category=[])), dry_run(action('a', 1, id='bad')),
                      dry_run(action('a', 1, category=USER)), dict(dry_run(), hosts=[dict(dry_run()['hosts'][0], actions=[None])])]
        raw = [b'', b'{', b'\xff', b'\xef\xbb\xbf{}', b'[' * 200_000, b'{"a":' * 200_000, b'null', b'[]', b'{}', b'1' * 5000,
               b'{"items":null}', b'{"items":[],"items":[]}', *(
                   b'{"rules_sha256":null,"items":[' + number + b']}' for number in (b'NaN', b'Infinity', b'-Infinity', b'1e999'))]
        invalid = [*raw, *changed, *summaries, dict(good, items=good['items'] * 2), dict(good, rules_sha256=1),
                   dict(good, extra=None), dict(good, items={}), dict(good, items=[None])]
        target = self.save('target.json', good)
        base = self.reports / 'base.json'
        before = self.descriptors()
        for number, data in enumerate(invalid):
            self.save('base.json', data)
            for names in ((base, target), (target, base)):
                with self.subTest(number=number, names=names), self.assertRaises(report_diff.ReportDiffError) as caught:
                    report_diff.compare(*map(str, names))
                self.assert_private(str(caught.exception))
        with patch.object(report_diff, 'MAX_REPORT_BYTES', 10), self.assertRaisesRegex(report_diff.ReportDiffError, 'larger'):
            report_diff.compare(str(target), str(target))
        self.assertEqual(self.descriptors(), before)

    def with_action(self, row):
        data = dry_run()
        data['hosts'][0]['actions'] = [row]
        return data

    def descriptors(self):
        found = set()
        for fd in range(256):
            with contextlib.suppress(OSError):
                os.fstat(fd)
                found.add(fd)
        return found

    def test_unsafe_files_and_directories_are_refused_everywhere(self):
        good = self.save('real/good.json', plan(item(1, 1)))
        (self.reports / 'link').symlink_to(good)
        (self.reports / 'dirlink').symlink_to(good.parent)
        (self.reports / 'loop').symlink_to('loop')
        os.mkfifo(self.reports / 'fifo')
        before = self.descriptors()
        names = ('link', 'link/', 'link/.', 'link/./', 'dirlink/good.json', 'dirlink/./good.json', 'loop', 'fifo', 'real',
                 'real/', 'real/good.json/', 'real/good.json/.', 'missing', 'real/good.json/x', 'a\0b', '\ud800', '')
        for name in names:
            with self.subTest(name=name):
                for arguments in ((f'{self.reports}/{name}', str(good)), (str(good), f'{self.reports}/{name}')):
                    with self.assertRaises(report_diff.SelectionError) as caught:
                        report_diff.compare(*arguments)
                    self.assert_private(str(caught.exception))
                if name:
                    for pair in (('real/good.json', name), (name, 'real/good.json')):
                        response = self.rpc(dict(zip(('base', 'target'), pair)))
                        self.assertEqual(response['error']['code'], -32602)
                        self.assert_private(json.dumps(response))
        for name in ('link/', 'dirlink/good.json', 'fifo', 'missing'):
            result = self.cli(self.reports / 'real' / 'good.json', f'{self.reports}/{name}')
            self.assertEqual(result.returncode, 2)
            self.assert_private(result.stdout + result.stderr)
        self.assertEqual(self.descriptors(), before)

    def test_file_swaps_while_opening_are_refused_and_closed(self):
        good = self.save('good.json', plan())
        other = self.save('other.json', plan())
        fifo = self.reports / 'fifo'
        os.mkfifo(fifo)
        before = self.descriptors()
        real_open = os.open
        for replacement in (other, fifo):
            def swap(path, flags, *args, **kwargs):
                if path == 'good.json':
                    good.unlink()
                    os.link(replacement, good)
                return real_open(path, flags, *args, **kwargs)

            with self.subTest(replacement=replacement.name), patch.object(regular_file.os, 'open', swap), \
                    self.assertRaises(report_diff.SelectionError):
                with patch.object(report_diff.os, 'supports_dir_fd', {swap}):
                    report_diff.compare('good.json', 'other.json', report_dir=self.reports)
            good.unlink()
            self.save('good.json', plan())
        self.assertEqual(self.descriptors(), before)

    def test_latest_uses_plan_names_and_refuses_unsafe_choices(self):
        with self.assertRaisesRegex(report_diff.ReportDiffError, 'at least two'):
            report_diff.compare(report_dir=self.reports)
        for day in (3, 1, 2):
            self.save(plan_name(day), plan(item(1, day)))
        for name in ('9999.plan.json', plan_name(9) + '.partial', '2026-01-09.md', 'z.json'):
            self.save(name, b'bad')
        result = report_diff.compare(report_dir=self.reports)
        self.assertEqual((result['base'], result['target'], result['delta_bytes']), (plan_name(2), plan_name(3), 1))
        self.assertEqual({**self.payload(self.rpc({})), 'schema_version': 1},
                         {**result, 'status': 'ok', 'schema_version': 1})
        for arguments in ({'latest': True}, {'latest': False}):
            self.assertEqual(self.payload(self.rpc(arguments))['target'], plan_name(3))
        (self.reports / plan_name(4)).symlink_to(self.reports / plan_name(3))
        with self.assertRaises(report_diff.SelectionError):
            report_diff.compare(report_dir=self.reports)
        link = self.root / 'reports-link'
        link.symlink_to(self.reports)
        for path in (link, f'{link}/', f'{link}/./', self.root / 'missing', self.rules):
            with self.subTest(path=path), self.assertRaisesRegex(report_diff.SelectionError, 'could not be opened'):
                report_diff.compare(report_dir=path)

    def test_symlinks_anywhere_in_report_directory_are_refused(self):
        names = plan_name(1), plan_name(2)
        for name in names:
            self.save(name, plan(item(1, 1)))
        actual = self.root / 'actual'
        (actual / 'deep').mkdir(parents=True)
        self.reports.rename(actual / 'reports')
        (self.root / 'ancestor').symlink_to('actual')
        (actual / 'deep' / 'up').symlink_to('..')
        (self.root / 'link').symlink_to(actual / 'reports')
        before = self.descriptors()
        self.assertEqual(self.main('--latest', '--report-dir', actual / 'reports').returncode, 0)
        for tail in ('ancestor/reports', 'ancestor/reports/', 'ancestor/./reports/.', 'actual/deep/up/reports',
                     'ancestor/deep/up/reports', 'link', 'link/', 'link/.', 'link/./'):
            path = f'{self.root}/{tail}'
            self.rules = _write_rules(self.root, report_dir=path)
            results = [self.main('--latest', '--report-dir', path), self.main('--rules', self.rules),
                       self.main(f'{path}/{names[0]}', actual / 'reports' / names[1]),
                       self.main(actual / 'reports' / names[0], f'{path}/{names[1]}')]
            with contextlib.chdir(self.root):
                results.append(self.main('--latest', '--report-dir', tail))
            for number, result in enumerate(results):
                with self.subTest(tail=tail, number=number):
                    self.assertEqual(result.returncode, 2, result.stdout)
                    self.assert_private(result.stdout + result.stderr)
            for arguments in ({}, {'latest': True}, dict(zip(('base', 'target'), names))):
                with self.subTest(tail=tail, arguments=arguments):
                    response = self.rpc(arguments)
                    self.assertEqual(response.get('error', {}).get('code'), -32602, response)
                    self.assert_private(json.dumps(response))
        self.assertEqual(self.descriptors(), before)

    def test_only_root_owned_links_directly_under_root_are_followed(self):
        names = plan_name(1), plan_name(2)
        for name in names:
            self.save(name, plan(item(1, 1)))
        target = str(self.reports)
        (self.root / 'link').symlink_to(self.reports)
        (self.root / 'ancestor').symlink_to(self.root)
        real_lstat, real_readlink = os.lstat, os.readlink

        def system_link(uid, destination):
            def lstat(path, *args, **kwargs):
                if path == '/system-link':
                    return os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, uid, 0, 1, 0, 0, 0))
                return real_lstat(path, *args, **kwargs)

            def readlink(path, *args, **kwargs):
                return destination if path == '/system-link' else real_readlink(path, *args, **kwargs)

            return patch.multiple(report_diff.os, lstat=lstat, readlink=readlink)

        before = self.descriptors()
        for destination in (target, target.lstrip('/'), target + '/'):
            with self.subTest(destination=destination), system_link(0, destination):
                for suffix in ('', '/', '/.'):
                    self.assertEqual(report_diff.compare(report_dir='/system-link' + suffix)['target'], names[1])
                self.assertEqual(report_diff.compare(*(f'/system-link/{name}' for name in names))['target_item_count'], 1)
        for uid, destination in ((1000, target), (0, f'{self.root}/link'), (0, f'{self.root}/ancestor/reports'),
                                 (0, '/system-link')):
            with self.subTest(uid=uid, destination=destination), system_link(uid, destination):
                with self.assertRaises(report_diff.SelectionError):
                    report_diff.compare(report_dir='/system-link')
                with self.assertRaises(report_diff.SelectionError):
                    report_diff.compare(*(f'/system-link/{name}' for name in names))
        with system_link(0, f'{target}/{names[0]}'), self.assertRaises(report_diff.SelectionError):
            report_diff.compare('/system-link', f'{target}/{names[1]}')
        self.assertEqual(self.descriptors(), before)

    def test_real_system_links_follow_the_same_rule(self):
        for link in (Path('/bin'), Path('/tmp'), Path('/var')):
            if link.is_symlink() and link.lstat().st_uid == 0:
                with self.subTest(link=link), self.assertRaisesRegex(report_diff.ReportDiffError, 'at least two'):
                    report_diff.compare(report_dir=link)
        nested = Path('/var/run')
        if nested.is_symlink():
            with self.assertRaisesRegex(report_diff.SelectionError, 'could not be opened'):
                report_diff.compare(report_dir=nested)

    @unittest.skipUnless(hasattr(os, 'O_PATH') and os.geteuid(), 'requires O_PATH and an unprivileged user')
    def test_search_only_directories_can_be_traversed(self):
        names = plan_name(1), plan_name(2)
        for number, name in enumerate(names, 1):
            self.save(name, plan(item(1, number)))
        gate = self.root / 'gate'
        gate.mkdir()
        reports = self.reports.rename(gate / 'reports')
        (gate / 'link').symlink_to('reports')
        self.rules = _write_rules(self.root, report_dir=reports)
        explicit = tuple(reports / name for name in names)
        latest = ('--latest', '--report-dir', reports), ('--rules', self.rules)
        pair = dict(zip(('base', 'target'), names))
        before = self.descriptors()
        for directory in (gate, reports):
            self.addCleanup(directory.chmod, 0o700)
        gate.chmod(0o100)
        with self.assertRaises(PermissionError):
            os.listdir(gate)
        for args in (*latest, explicit):
            with self.subTest(args=args):
                result = self.main(*args, '--json')
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)['delta_bytes'], 1)
        for arguments in ({}, {'latest': True}, pair):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.payload(self.rpc(arguments))['delta_bytes'], 1)
        for args in (('--latest', '--report-dir', gate / 'link'), (gate / 'link' / names[0], explicit[1])):
            with self.subTest(args=args):
                self.assertEqual(self.main(*args).returncode, 2)

        reports.chmod(0o100)
        self.assertEqual(self.main(*explicit).returncode, 0)
        self.assertEqual(self.payload(self.rpc(pair))['delta_bytes'], 1)
        for args in latest:
            result = self.main(*args)
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assert_private(result.stdout + result.stderr)
        response = self.rpc({})
        self.assertEqual(response.get('error', {}).get('code'), -32602, response)
        self.assert_private(json.dumps(response))
        self.assertEqual(self.descriptors(), before)

    def test_mixed_category_duplicates_do_not_depend_on_input_order(self):
        rows = [action('cache/a', 10), action('cache/a', 20, category='artifact')]
        results = [self.compare(dry_run(), dry_run(*order)) for order in (rows, tuple(reversed(rows)))]
        self.assertEqual(*map(json.dumps, results))
        self.assertEqual((results[0]['target_total_bytes'], results[0]['added_count']), (30, 2))
        self.assertEqual([(row['category'], row['bytes']) for row in results[0]['added']],
                         [('artifact', 20), ('scratch', 10)])
        for category, size in (('scratch', 10), ('artifact', 20)):
            for order in (rows, tuple(reversed(rows))):
                with self.subTest(category=category, order=order):
                    result = self.compare(dry_run(), dry_run(*order), category=category)
                    self.assertEqual((result['target_total_bytes'], result['added_bytes'], set(result['categories'])),
                                     (size, size, {category}))

    def test_duplicate_ids_do_not_depend_on_input_order(self):
        rows = [item(number, number, path='cache/a') for number in (3, 1, 2)]
        for kind, before, after in (('added', [], rows), ('removed', rows, []),
                                    ('grown', [item(9, 1, path='cache/a')], rows)):
            with self.subTest(kind=kind):
                found = {json.dumps(self.compare(plan(*old), plan(*new)))
                         for old in itertools.permutations(before) for new in itertools.permutations(after)}
                self.assertEqual(len(found), 1)
                self.assertEqual([row['id'] for row in json.loads(found.pop())[kind]], [f'{1:016x}'])
        rows = [action('cache/a', 1), action('cache/a', 2, id='b' * 16), action('cache/a', 3, id='a' * 16)]
        found = {json.dumps(self.compare(dry_run(), dry_run(*order))) for order in itertools.permutations(rows)}
        self.assertEqual(len(found), 1)
        self.assertEqual([(row['id'], row['bytes']) for row in json.loads(found.pop())['added']], [('a' * 16, 6)])

    def test_labels_hide_paths_and_secrets_but_keep_safe_names(self):
        for value in UNSAFE_LABELS:
            with self.subTest(value=value):
                self.assertEqual(report_diff.label(value), report_diff.REDACTED)
        for value in ('team-a/service/cache', 'v1./build', 'node_modules', '.cache/pip', 'task-a/disk-cache', plan_name(1)):
            with self.subTest(value=value):
                self.assertEqual(report_diff.label(value), value)

    def test_label_patterns_have_no_possessive_groups_and_handle_long_input(self):
        for pattern in (report_diff.LABEL_PART, report_diff.SECRET):
            self.assertNotRegex(pattern.pattern, r'\)[*+?]\+|\}\+')
        for value in ('a' * 2_000_000, 'a-' * 1_000_000 + '!', 'a/' * 1_000_000, 'sk-' * 600_000, '.' * 2_000_000):
            self.assertEqual(report_diff.label(value), report_diff.REDACTED)

    def test_output_redacts_items_and_names(self):
        rows = [item(number, 10 + number, path=path) for number, path in enumerate(UNSAFE_LABELS)]
        base, target = self.pair(plan(), plan(*rows, item(99, 1, path='team-a/cache'), item(100, 1, path='v1./cache')))
        for flags in ((), ('--json',)):
            result = self.cli(base, target, *flags)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_private(result.stdout + result.stderr)
            self.assertNotIn('\x1b', result.stdout)
            for safe in ('team-a/cache', 'v1./cache', f'{99:016x}', report_diff.REDACTED):
                self.assertIn(safe, result.stdout)
        response = json.dumps(self.rpc({'base': 'base.json', 'target': 'target.json'}))
        self.assert_private(response)
        self.assertIn('team-a/cache', response)
        for response in (self.rpc({'base': f'{USER}.json', 'target': 'target.json'}), self.rpc({f'/srv/{USER}': 1})):
            self.assertEqual(response['error']['code'], -32602)
            self.assert_private(json.dumps(response))

    def test_cli_exit_codes_and_growth_threshold(self):
        base, target = self.pair(plan(item(1, 10)), plan(item(1, 25)))
        for flags, code in (((), 0), (('--fail-on-growth',), 1), (('--fail-on-growth', '14'), 1),
                            (('--fail-on-growth=15',), 0), (('--fail-on-growth', '--category', 'clone'), 0)):
            for output in ((), ('--json',)):
                with self.subTest(flags=flags, output=output):
                    result = self.main(base, target, *flags, *output)
                    self.assertEqual(result.returncode, code, result.stderr)
                    if output:
                        payload = json.loads(result.stdout)
                        self.assertEqual((payload['schema_version'], payload['status']), (1, ('ok', 'attention')[code]))
        self.assertEqual(self.main(target, base, '--fail-on-growth').returncode, 0)
        self.assertEqual(self.main(base, base, '--fail-on-growth').returncode, 0)

    def test_cli_rejects_conflicts_and_bad_arguments_without_echoing_them(self):
        base, target = self.pair(plan(), plan())
        secret = f'/srv/{USER}/My Project'
        for args in ((base,), (base, target, base), ('--latest', base, target), ('--latest', base), (base, target, '--report-dir', secret),
                     (base, target, '--limit', '0'), (base, target, '--limit', '-1'), (base, target, '--limit', secret),
                     (base, target, '--min-growth-bytes=-1'), (base, target, f'--min-growth-bytes={secret}'),
                     (base, target, '--min-growth-bytes', '\u00b2'), (base, target, '--fail-on-growth', secret),
                     (base, target, f'-I{secret}'), (base, target, f'--bogus={secret}'), (base, target, '--re', secret),
                     (base, target, f'--json={secret}'), (base, target, '--category', secret),
                     (f'~{USER}/base.json', f'C:{BACKSLASH}{USER}'), ('--latest', '--rules', secret),
                     ('--latest', '--report-dir', secret), (f'token=hunter2 {secret}', target)):
            for output in ((), ('--json',)):
                with self.subTest(args=args, output=output):
                    result = self.main(*args, *output)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assert_private(result.stdout + result.stderr)
                    if output:
                        self.assertEqual(json.loads(result.stdout)['status'], 'incomplete')
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            cli.main([f'--bogus={secret}', 'report-diff', secret])
        self.assertEqual(caught.exception.code, 2)
        self.assert_private(stderr.getvalue())

    def test_unknown_home_and_invalid_rules_stay_private(self):
        self.rules.write_text(self.rules.read_text().replace(json.dumps(str(self.reports)), f'"~{USER}/reports"'))
        for text in (self.rules.read_text(), f'unknown = "/srv/{USER}"', '['):
            self.rules.write_text(text)
            result = self.cli('--latest', '--rules', self.rules)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assert_private(result.stdout + result.stderr)
            response = self.rpc({})
            self.assertTrue(response['result']['isError'])
            self.assert_private(json.dumps(response))

    def test_cli_is_offline_and_changes_nothing(self):
        for day in (1, 2):
            self.save(plan_name(day), plan(item(1, day)))
        before = _dir_snapshot(self.root), self.root.stat().st_mtime_ns, self.reports.stat().st_mtime_ns
        for args in (('--rules', self.rules), ('--latest', '--report-dir', self.reports, '--json'),
                     (self.reports / plan_name(1), self.reports / plan_name(2)), (self.reports / 'missing', self.rules)):
            with self.subTest(args=args):
                result = self.cli(*args, program=('-c', AUDIT))
                self.assertEqual(result.returncode, 2 if self.reports / 'missing' in args else 0, result.stdout + result.stderr)
                self.assertNotIn('forbidden', result.stderr)
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('subprocess')), \
                patch.object(tempfile, 'mkstemp', side_effect=AssertionError('temporary file')):
            self.payload(self.rpc({}))
        self.assertEqual((_dir_snapshot(self.root), self.root.stat().st_mtime_ns, self.reports.stat().st_mtime_ns), before)

    def test_relative_paths_and_parent_segments_work(self):
        self.save('a/base.json', plan(item(1, 1)))
        self.save('b/target.json', plan(item(1, 3)))
        with contextlib.chdir(self.reports / 'a'):
            result = report_diff.compare('./base.json', '..//b/./target.json')
        self.assertEqual((result['delta_bytes'], result['base'], result['target']),
                         (2, report_diff.REDACTED, report_diff.REDACTED))
        self.assertEqual(self.payload(self.rpc({'base': 'a/base.json', 'target': 'b/target.json'}))['base'], 'a/base.json')

    def test_mcp_arguments_are_strict(self):
        self.pair(plan(), plan())
        tool = mcp.TOOL_MAP['cleaner_report_diff']
        self.assertEqual(tool['annotations'], mcp.READ_ONLY_ANNOTATIONS)
        self.assertFalse(tool['inputSchema']['additionalProperties'])
        self.assertEqual(set(tool['inputSchema']['properties']),
                         {'base', 'target', 'latest', 'category', 'min_growth_bytes', 'limit'})
        pair = {'base': 'base.json', 'target': 'target.json'}
        self.assertEqual(self.payload(self.rpc(dict(pair, latest=False)))['delta_bytes'], 0)
        for arguments in (None, [], {'base': 'base.json'}, {'target': 'target.json'}, dict(pair, latest=True),
                          {'latest': True, 'base': 'base.json'}, {'latest': 1}, {'latest': None}, {'rules': f'/srv/{USER}'},
                          *(dict(pair, **change) for change in (
                              dict(category=1), dict(category=None), dict(category=''), dict(category=USER),
                              dict(min_growth_bytes=True), dict(min_growth_bytes=-1), dict(min_growth_bytes=1.0),
                              dict(limit=True), dict(limit=0), dict(limit=1.0), dict(limit=mcp.MAX_LIMIT + 1),
                              dict(report_dir=f'/srv/{USER}'))),
                          *({'base': name, 'target': 'target.json'} for name in (
                              None, 1, '', '.', '..', '../base.json', 'a/../base.json', './base.json', 'base.json/',
                              str(self.reports / 'base.json'), f'~{USER}/x', f'C:{BACKSLASH}{USER}', f'C:{USER}',
                              f'{BACKSLASH}{USER}', f'..{BACKSLASH}{USER}', f'file:{USER}', 'a' * 513))):
            with self.subTest(arguments=arguments):
                response = self.rpc(arguments)
                self.assertEqual(response['error']['code'], -32602)
                self.assert_private(json.dumps(response))

    def test_mcp_corrupt_contents_return_tool_error(self):
        self.pair(plan(), b'{')
        response = self.rpc({'base': 'base.json', 'target': 'target.json'})
        self.assertTrue(response['result']['isError'])
        self.assert_private(json.dumps(response))

    def wire(self, response):
        output = io.BytesIO()
        mcp._write_message(output, response, True)
        return len(output.getvalue())

    def test_mcp_full_response_stays_within_every_budget(self):
        before = plan(*(item(n, 10, path=f'grown/{n}') for n in range(40)),
                      *(item(n, 10, path=f'removed/{n}') for n in range(40, 80)))
        after = plan(*(item(n, 30, path=f'grown/{n}') for n in range(40)),
                     *(item(n, 10, path=f'added/{n}') for n in range(80, 120)))
        self.pair(before, after)
        arguments = {'base': 'base.json', 'target': 'target.json', 'limit': 40}
        full = self.payload(self.rpc(arguments))
        totals = {key: value for key, value in full.items() if type(value) is int}
        self.assertFalse(full['truncated'])
        outcomes = set()
        for budget in (*range(120, 1600, 7), *range(1600, 30_000, 997), *(self.wire(self.rpc(arguments)) + n for n in (-1, 0, 1))):
            response = self.rpc(arguments, budget=budget)
            self.assertLessEqual(self.wire(response), budget)
            if 'error' in response:
                self.assertEqual((response['id'], response['error']['code']), (None, -32600))
                outcomes.add('error')
                continue
            found = self.payload(response)
            self.assertEqual({key: value for key, value in found.items() if type(value) is int}, totals)
            shown = [len(found[name]) for name in report_diff.ITEM_LISTS] if 'added' in found else None
            self.assertEqual(found['truncated'], shown != [40, 40, 40])
            outcomes.add('totals' if shown is None else 'full' if shown == [40, 40, 40] else 'lists')
        self.assertEqual(outcomes, {'error', 'totals', 'lists', 'full'})

    def test_mcp_worst_case_request_ids_and_framing_stay_within_the_real_cap(self):
        rows = [item(n, n + 1, path='/'.join(['team-a'] * 40 + [str(n)])) for n in range(600)]
        self.pair(plan(), plan(*rows))
        arguments = {'base': 'base.json', 'target': 'target.json', 'limit': mcp.MAX_LIMIT}
        near_cap = mcp.MAX_OUTPUT_BYTES - 1000
        for request_id in (1, 'x' * near_cap, 'x' * (mcp.MAX_OUTPUT_BYTES - 400), '\u96ea' * 80_000, '"' * 125_000, '\x00' * 40_000):
            for args in (arguments, {'base': '..', 'target': 'target.json'}, {'unknown': 1}):
                with self.subTest(size=len(request_id) if isinstance(request_id, str) else 1, args=args):
                    response = self.rpc(args, request_id=request_id)
                    self.assertLessEqual(self.wire(response), mcp.MAX_OUTPUT_BYTES)
                    if args is arguments and request_id in (1, 'x' * near_cap):
                        found = self.payload(response)
                        self.assertEqual((found['added_count'], found['delta_bytes'], found['truncated']),
                                         (600, 180300, True))
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                   'params': {'name': 'cleaner_report_diff', 'arguments': arguments}}
        body = json.dumps(request).encode()
        output = io.BytesIO()
        mcp.serve(self.rules, stdin=io.BytesIO(b'Content-Length: %d\r\n\r\n' % len(body) + body), stdout=output)
        self.assertTrue(output.getvalue().startswith(b'Content-Length: '))
        self.assertLessEqual(len(output.getvalue()), mcp.MAX_OUTPUT_BYTES)
        found = self.payload(json.loads(output.getvalue().partition(b'\r\n\r\n')[2]))
        self.assertTrue(found['truncated'] and found['added'])


if __name__ == '__main__':
    unittest.main()
