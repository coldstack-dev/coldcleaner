import contextlib
import io
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from coldcleaner import doctor, hosts, mcp, reclaim, reclaim_probe, rules
from tests import outside_git

outside_git.use()

ROOT = Path(__file__).resolve().parents[1]
MAX = mcp.MAX_REQUEST_BYTES
HEADER_LIMIT = 8 * 1024
ABANDONED = b'{"abandoned":true}'
RULES = '''alert_pct = 80
worktree_idle_days = 7
archive_idle_days = 4
report_dir = %s
live = []
already_compressed_extensions = [".zip"]
archive_before_delete = "off"
reclaim_hosts = ["local"]

[hosts."local"]
kind = "posix"
roots = []
archive = []

[hosts.box]
kind = "posix"
ssh = "box.example.invalid"
roots = []
archive = []
'''


def ping(request_id):
    return {'jsonrpc': '2.0', 'id': request_id, 'method': 'ping'}


def pong(request_id):
    return {'jsonrpc': '2.0', 'id': request_id, 'result': {}}


def call(request_id, name, arguments=None):
    return {'jsonrpc': '2.0', 'id': request_id, 'method': 'tools/call',
            'params': {'name': name, 'arguments': {} if arguments is None else arguments}}


def line(message):
    return json.dumps(message).encode() + b'\n'


def frame(message, header=b'Content-Length: %d\r\n\r\n'):
    body = json.dumps(message).encode()
    return header % len(body) + body


def padded(message, spaces):
    return frame(message, b'Content-Length:' + b' ' * spaces + b'%d\r\n\r\n')


def sized_header(message, size):
    digits = str(len(json.dumps(message))).encode()
    return padded(message, size - len(b'Content-Length:') - len(digits) - 2)


def read_reply(stream):
    first = stream.readline()
    if not first.lower().startswith(b'content-length:'):
        return ('line', json.loads(first)) if first else None
    length = int(first.split(b':')[1])
    if stream.readline() != b'\r\n':
        raise ValueError('reply header has no blank line')
    return 'framed', json.loads(stream.read(length))


def read_replies(data):
    stream = io.BytesIO(data)
    return list(iter(lambda: read_reply(stream), None))


def summary(reply):
    framing, message = reply
    return framing, message.get('id'), message.get('error', {}).get('code')


BAD_FRAMES = {
    'truncated oversized': (b'Content-Length: %d\r\n\r\n' % (MAX + 1) + ABANDONED, -32600),
    'full oversized': (b'Content-Length: %d\r\n\r\n' % (MAX + 1) + b'x' * (MAX + 1), -32600),
    '20 digits': (b'Content-Length: ' + b'9' * 20 + b'\r\n\r\n' + ABANDONED, -32600),
    '21 digits': (b'Content-Length: ' + b'9' * 21 + b'\r\n\r\n' + ABANDONED, -32600),
    '5000 digits': (b'Content-Length: ' + b'9' * 5000 + b'\r\n\r\n' + ABANDONED, -32600),
    'negative': (b'Content-Length: -1\r\n\r\n' + ABANDONED, -32600),
    'letters': (b'Content-Length: abc\r\n\r\n' + ABANDONED, -32600),
    'content type only': (b'Content-Type: application/json\r\n\r\n' + ABANDONED, -32600),
    'conflicting': (b'Content-Length: 5\r\nContent-Length: 18\r\n\r\n' + ABANDONED, -32600),
    'missing blank line': (b'Content-Length: 18\r\n' + ABANDONED, -32600),
    'space before the body': (b'Content-Length: 19\r\n ' + ABANDONED, -32600),
    'tab before the body': (b'Content-Length: 19\r\n\t' + ABANDONED, -32600),
    'string body without a blank line': (b'Content-Length: 11\r\n"abandoned"', -32600),
    'number body without a blank line': (b'Content-Length: 2\r\n-1', -32600),
    'not a number': (b'Content-Length: 3\r\n\r\nNaN', -32700),
    'vertical tab in value': (b'Content-Length:\v18\r\n\r\n' + ABANDONED, -32600),
    'form feed in value': (b'Content-Length: 18\f\r\n\r\n' + ABANDONED, -32600),
    'vertical tab in name': (b'Content-Length\v: 18\r\n\r\n' + ABANDONED, -32600),
    'too short': (b'Content-Length: 5\r\n\r\n' + ABANDONED, -32700),
    'zero length': (b'Content-Length: 0\r\n\r\n' + ABANDONED, -32700),
    'deeply nested': (b'Content-Length: 200000\r\n\r\n' + b'[' * 200000, -32700),
    'header over the limit': (b'Content-Length:' + b' ' * HEADER_LIMIT + b'18\r\n\r\n' + ABANDONED, -32600),
}


class Server:
    """A real MCP server process whose stdin stays open between messages."""

    def __init__(self, test, rules_path, env):
        self.process = subprocess.Popen(
            [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(rules_path)],
            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        test.addCleanup(self.stop)
        self.replies = queue.Queue()
        self.reader = threading.Thread(target=self._collect, daemon=True)
        self.reader.start()

    def _collect(self):
        while reply := read_reply(self.process.stdout):
            self.replies.put(reply)

    def send(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def reply(self):
        try:
            return self.replies.get(timeout=20)
        except queue.Empty:
            return 'no reply', {}

    def finish(self):
        self.process.stdin.close()
        stderr = self.process.stderr.read().decode(errors='replace')
        code = self.process.wait(timeout=20)
        self.reader.join(timeout=20)
        return code, stderr

    def stop(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        self.reader.join(timeout=20)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            with contextlib.suppress(OSError):
                stream.close()


class McpCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = self.root / 'home'
        self.home.mkdir()
        self.reports = self.root / 'reports'
        self.rules_path = self.root / 'rules.toml'
        self.rules_path.write_text(RULES % json.dumps(str(self.reports)), encoding='utf-8')
        self.enterContext(patch.dict(hosts.HOSTS, clear=True))

    def env(self, extra_path=None):
        env = {key: value for key, value in os.environ.items()
               if not key.startswith('XDG_') and key not in ('GH_TELEMETRY', 'DO_NOT_TRACK')}
        env['HOME'] = str(self.home)
        if extra_path is not None:
            env['PATH'] = str(extra_path) + os.pathsep + env.get('PATH', '')
        return env

    def server(self, extra_path=None):
        return Server(self, self.rules_path, self.env(extra_path))

    def serve(self, data, **options):
        output = io.BytesIO()
        try:
            code = mcp.serve(self.rules_path, stdin=io.BytesIO(data), stdout=output, **options)
        except (RecursionError, KeyboardInterrupt) as exc:
            self.fail(f'server stopped with {type(exc).__name__}')
        self.assertEqual(code, 0)
        return read_replies(output.getvalue())

    def handle(self, name, arguments=None):
        return mcp.handle_request(call(1, name, arguments), self.rules_path)

    def payload(self, response, *, error=False):
        result = response.get('result', {})
        self.assertIs(result.get('isError'), error, response)
        return json.loads(result['content'][0]['text'])

    def shim(self, name, body):
        folder = self.root / 'shims'
        folder.mkdir(exist_ok=True)
        path = folder / name
        path.write_text('#!/bin/sh\n' + body, encoding='utf-8')
        path.chmod(0o755)
        return folder


class FramingTests(McpCase):
    def test_each_reply_uses_the_framing_of_its_request(self):
        replies = self.serve(
            line(ping(1)) + frame(ping(2)) + b'\r\n' + line(ping(3))
            + frame(ping(4), b'content-type: application/json\r\nCONTENT-LENGTH \t:\t%d \t\n\n') + line(ping(5)))
        self.assertEqual(replies, [('line', pong(1)), ('framed', pong(2)), ('line', pong(3)),
                                   ('framed', pong(4)), ('line', pong(5))])

    def test_bad_frames_recover_at_the_next_header(self):
        for name, (bad, code) in BAD_FRAMES.items():
            with self.subTest(name):
                replies = self.serve(bad + frame(ping('a')) + frame(ping('b')))
                self.assertEqual([summary(reply) for reply in replies],
                                 [('framed', None, code), ('framed', 'a', None), ('framed', 'b', None)])

    def test_recovery_works_when_input_arrives_one_byte_at_a_time(self):
        class Trickle(io.BytesIO):
            def read1(self, size=-1):
                return super().read1(1)

        for name in ('truncated oversized', 'missing blank line', 'too short', 'vertical tab in name'):
            with self.subTest(name):
                bad, code = BAD_FRAMES[name]
                output = io.BytesIO()
                mcp.serve(self.rules_path, stdin=Trickle(bad + padded(ping('a'), 100)), stdout=output)
                self.assertEqual([summary(reply) for reply in read_replies(output.getvalue())],
                                 [('framed', None, code), ('framed', 'a', None)])

    def test_padded_headers_recover_across_read_boundaries(self):
        oversized = b'Content-Length: %d\r\n\r\n' % (MAX + 1)
        for spaces in (17, 100):
            for offset in (1, 16, spaces, spaces + 16):
                with self.subTest(spaces=spaces, offset=offset):
                    filler = b'x' * (2 * 64 * 1024 - len(oversized) - offset)
                    replies = self.serve(oversized + filler + padded(ping('a'), spaces))
                    self.assertEqual([summary(reply) for reply in replies],
                                     [('framed', None, -32600), ('framed', 'a', None)])

    def test_parser_and_recovery_share_the_header_limit(self):
        oversized = b'Content-Length: %d\r\n\r\n' % (MAX + 1)
        at_limit = sized_header(ping('a'), HEADER_LIMIT)
        over_limit = sized_header(ping('a'), HEADER_LIMIT + 1)
        self.assertEqual([summary(reply) for reply in self.serve(at_limit)], [('framed', 'a', None)])
        self.assertEqual([summary(reply) for reply in self.serve(oversized + at_limit)],
                         [('framed', None, -32600), ('framed', 'a', None)])
        for prefix in (b'', oversized):
            with self.subTest(prefix=prefix):
                replies = self.serve(prefix + over_limit + frame(ping('b')))
                self.assertEqual([summary(reply) for reply in replies],
                                 [('framed', None, -32600), ('framed', 'b', None)])

    def test_header_over_the_limit_inside_a_line_keeps_line_mode(self):
        for start, code in ((b'junk', -32700), (b'x' * (MAX + 1), -32600)):
            with self.subTest(size=len(start)):
                over_limit = sized_header(ping('a'), HEADER_LIMIT + 1).partition(b'\n')[0] + b'\n'
                data = start + over_limit + line(ping('line-ok'))
                expected = [('line', None, code), ('line', 'line-ok', None)]
                self.assertEqual([summary(reply) for reply in self.serve(data)], expected)
                server = self.server()
                server.send(data)
                self.assertEqual([summary(server.reply()) for _ in expected], expected)
                self.assertEqual(server.finish(), (0, ''))
                self.assertEqual(
                    [summary(reply) for reply in self.serve(start + sized_header(ping('a'), HEADER_LIMIT))],
                    [('framed', None, -32600), ('framed', 'a', None)])

    def test_leading_padding_counts_toward_the_header_limit(self):
        header, _, body = frame(ping('a')).partition(b'\r\n\r\n')
        room = HEADER_LIMIT - len(header) - 2
        for pad in (b' ', b'\t'):
            with self.subTest(pad=pad):
                at_limit = pad * room + header + b'\r\n\r\n' + body
                self.assertEqual([summary(reply) for reply in self.serve(at_limit)], [('framed', 'a', None)])
                for data in (pad + at_limit, pad * 8185 + frame(ping('a')),
                             pad * room + header + b'\r\nX: 1\r\n\r\n' + body):
                    expected = [('framed', None, -32600), ('framed', 'b', None)]
                    self.assertEqual([summary(reply) for reply in self.serve(data + frame(ping('b')))], expected)
                server = self.server()
                server.send(pad * 8185 + frame(ping('a')))
                self.assertEqual(summary(server.reply()), expected[0])
                server.send(frame(ping('b')))
                self.assertEqual(summary(server.reply()), expected[1])
                self.assertEqual(server.finish(), (0, ''))

    def test_frame_after_unfinished_headers_is_recovered(self):
        following = frame(ping('a'))
        unfinished = b'Content-Type: ' + b'a' * (HEADER_LIMIT - 20) + b'\r\n'
        self.assertEqual([summary(reply) for reply in self.serve(unfinished + following)],
                         [('framed', None, -32600), ('framed', 'a', None)])

    def test_non_json_constants_are_parse_errors(self):
        for constant in (b'NaN', b'Infinity', b'-Infinity'):
            for body in (constant, b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":' + constant + b'}}'):
                for name, data, following in (
                        ('line', body + b'\n', line(ping('a'))),
                        ('framed', b'Content-Length: %d\r\n\r\n' % len(body) + body, frame(ping('a')))):
                    with self.subTest(name, body=body):
                        self.assertEqual([summary(reply) for reply in self.serve(data + following)],
                                         [(name, None, -32700), (name, 'a', None)])

    def test_replies_never_contain_non_json_constants(self):
        replies = self.serve(b'{"jsonrpc":"2.0","id":1e999,"method":"ping"}\n' + line(ping('a')))
        self.assertEqual([summary(reply) for reply in replies], [('line', None, -32600), ('line', 'a', None)])
        with self.assertRaises(ValueError):
            mcp._write_message(io.BytesIO(), {'value': float('nan')}, True)
        for value in (float('nan'), float('inf')):
            for result in ({'value': value}, {'value': value, 'items': ['x' * MAX]}):
                with self.subTest(value=value, keys=list(result)), \
                        patch.dict(mcp.TOOL_HANDLERS, cleaner_metrics=lambda *args, result=result: result):
                    replies = self.serve(frame(call(1, 'cleaner_metrics')) + frame(ping('a')))
                    self.assertIn('error', self.payload(replies[0][1], error=True))
                    self.assertEqual(replies[1:], [('framed', pong('a'))])

    def test_total_header_size_is_limited(self):
        headers = b'Content-Type: a\r\n' * (HEADER_LIMIT // 17 + 1)
        replies = self.serve(headers + frame(ping('lost'), b'X-Length: %d\r\n\r\n') + frame(ping('a')))
        self.assertEqual([summary(reply) for reply in replies],
                         [('framed', None, -32600), ('framed', 'a', None)])

    def test_header_after_an_unfinished_line_is_found(self):
        for size in (20, MAX - 5, MAX + 1, MAX + HEADER_LIMIT - 3, 2 * MAX):
            with self.subTest(size=size):
                replies = self.serve(b'x' * size + frame(ping('a')))
                self.assertEqual([summary(reply) for reply in replies],
                                 [('framed', None, -32600), ('framed', 'a', None)])

    def test_length_that_swallows_the_next_frame_is_recovered(self):
        following = frame(ping('a'))
        replies = self.serve(b'Content-Length: %d\r\n\r\n' % (len(ABANDONED) + 10) + ABANDONED
                             + following + frame(ping('b')))
        self.assertEqual([summary(reply) for reply in replies],
                         [('framed', None, -32700), ('framed', 'a', None), ('framed', 'b', None)])

    def test_truncated_input_reports_one_framed_error(self):
        for data in (b'Content-Length: 50\r\n\r\n{', b'Content-Length: 50\r\n', b'Content-Length: 5'):
            with self.subTest(data=data):
                self.assertEqual([summary(reply) for reply in self.serve(data)], [('framed', None, -32600)])

    def test_line_mode_keeps_its_limits_and_survives_deep_nesting(self):
        replies = self.serve(b'\n  \r\n' + b'x' * (MAX + 1) + b'\n' + b'[' * 200000 + b'\n' + line(ping(1)))
        self.assertEqual([summary(reply) for reply in replies],
                         [('line', None, -32600), ('line', None, -32700), ('line', 1, None)])
        self.assertIn('maximum size', replies[0][1]['error']['message'])

    def test_request_of_exactly_the_maximum_size_is_accepted(self):
        message = ping('a')
        message['pad'] = 'x' * (MAX - len(json.dumps(dict(message, pad=''))))
        self.assertEqual(len(json.dumps(message)), MAX)
        self.assertEqual(self.serve(frame(message)), [('framed', pong('a'))])

    def test_broken_pipe_ends_both_framings_cleanly(self):
        class BrokenStdout(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError('pipe closed')

        for data in (line(ping(1)), frame(ping(1))):
            with self.subTest(data=data):
                self.assertEqual(mcp.serve(self.rules_path, stdin=io.BytesIO(data), stdout=BrokenStdout()), 0)

    def test_open_stdin_never_stalls_recovery(self):
        for name, (bad, code) in BAD_FRAMES.items():
            with self.subTest(name):
                server = self.server()
                server.send(bad)
                self.assertEqual(summary(server.reply()), ('framed', None, code))
                for request_id, data in (('a', padded(ping('a'), 17)), ('b', padded(ping('b'), 100)),
                                         ('c', frame(ping('c')))):
                    server.send(data)
                    self.assertEqual(summary(server.reply()), ('framed', request_id, None))
                self.assertEqual(server.finish(), (0, ''))

    def test_closed_stdout_pipe_exits_zero_in_both_framings(self):
        for name, data in (('line', line(ping(1))), ('framed', frame(ping(1)))):
            with self.subTest(name):
                process = subprocess.Popen(
                    [sys.executable, '-B', '-m', 'coldcleaner', 'mcp', '--rules', str(self.rules_path)],
                    cwd=ROOT, env=self.env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
                process.stdout.close()
                with contextlib.suppress(BrokenPipeError):
                    process.stdin.write(data)
                    process.stdin.flush()
                with contextlib.suppress(BrokenPipeError):
                    process.stdin.close()
                stderr = process.stderr.read()
                process.stderr.close()
                self.assertEqual((process.wait(timeout=20), stderr), (0, b''))


class ToolTests(McpCase):
    def fake_fleet(self, *, down=False):
        def run(host, script, **options):
            if down and script == 'exit 0':
                raise subprocess.CalledProcessError(255, ['ssh'], b'', b'ssh: no route to host\n')
            output = b''
            if script.startswith('python3 - '):
                output = json.dumps(dict(home='/work', text='', errors=[])).encode()
            elif script.startswith('python3 -c '):
                output = json.dumps(dict.fromkeys(json.loads(options['stdin_bytes'])[0], '')).encode()
            return subprocess.CompletedProcess([], 0, output, b'')

        self.enterContext(patch.object(hosts, 'run', side_effect=run))
        self.enterContext(patch.object(doctor.shutil, 'which', side_effect=lambda name: f'/usr/bin/{name}'))
        return self.enterContext(patch.object(reclaim, 'probe', return_value=dict(references=['/usr/bin/a'])))

    def test_tools_list_has_seven_read_only_tools(self):
        response = mcp.handle_request({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, self.rules_path)
        tools = {tool['name']: tool for tool in response['result']['tools']}
        self.assertEqual(set(tools), {
            'cleaner_status', 'cleaner_top', 'cleaner_find_archives', 'cleaner_metrics', 'cleaner_leases',
            'cleaner_doctor', 'cleaner_check_rules', 'cleaner_verify_archives', 'cleaner_report_diff'})
        self.assertEqual(set(tools), set(mcp.TOOL_HANDLERS))
        self.assertEqual(set(tools['cleaner_doctor']['inputSchema']['properties']), {'host', 'local'})
        self.assertEqual(tools['cleaner_check_rules']['inputSchema']['properties'], {})
        for tool in tools.values():
            self.assertIs(tool['inputSchema']['additionalProperties'], False)
            self.assertIs(tool['annotations']['readOnlyHint'], True)

    def test_doctor_reports_checks_for_the_selected_hosts(self):
        probe = self.fake_fleet()
        for arguments, name, ssh in (({}, 'local', None), ({'host': 'box'}, 'box', 'box.example.invalid'),
                                     ({'host': 'box', 'local': True}, 'box', None)):
            with self.subTest(arguments=arguments):
                probe.reset_mock()
                payload = self.payload(self.handle('cleaner_doctor', arguments))
                self.assertEqual((payload['schema_version'], payload['ok'], payload['status']), (1, True, 'ok'))
                self.assertEqual([check['name'] for check in payload['checks']],
                                 ['python', 'git', 'gh auth', 'report_dir', f'{name} reach',
                                  f'{name} process inventory', f'{name} scheduler inventory', f'{name} open files'])
                self.assertTrue(all(set(check) == {'name', 'ok', 'detail'} for check in payload['checks']))
                self.assertEqual([(entry.args[0].name, entry.args[0].ssh) for entry in probe.call_args_list],
                                 [(name, ssh)])
        self.assertFalse(self.reports.exists())

    def test_doctor_reports_failed_checks_without_a_tool_error(self):
        self.fake_fleet(down=True)
        payload = self.payload(self.handle('cleaner_doctor', {'host': 'box'}))
        self.assertEqual((payload['ok'], payload['status']), (False, 'attention'))
        self.assertIn({'name': 'box reach', 'ok': False, 'detail': 'ssh: no route to host'}, payload['checks'])

    def test_new_tools_reject_bad_arguments(self):
        cases = [('cleaner_doctor', arguments) for arguments in (
            {'extra': 1}, {'rules': 'other.toml'}, {'host': True}, {'host': 1}, {'host': None}, {'host': ''},
            {'host': '-oProxyCommand=id'}, {'host': 'missing'}, {'host': 'missing', 'local': True},
            {'local': True}, {'host': 'local', 'local': 'yes'}, {'host': 'local', 'local': 1}, [])]
        cases += [('cleaner_check_rules', arguments) for arguments in ({'host': 'local'}, {'rules': 'x'}, [])]
        with patch.object(doctor, 'checks', side_effect=AssertionError('checks must not run')):
            for name, arguments in cases:
                with self.subTest(name=name, arguments=arguments):
                    response = self.handle(name, arguments)
                    self.assertEqual(response.get('error', {}).get('code'), -32602, response)
                    self.assertNotIn('Unknown tool', response['error']['message'])

    def test_check_rules_matches_the_cli_and_adds_hosts(self):
        payload = self.payload(self.handle('cleaner_check_rules'))
        self.assertEqual(payload, {'schema_version': 1, 'ok': True, 'status': 'ok', 'live': [],
                                   'alert_pct': 80, 'hosts': ['box', 'local']})
        cli_result = subprocess.run(
            [sys.executable, '-B', '-m', 'coldcleaner', 'check-rules', '--rules', str(self.rules_path), '--json'],
            cwd=ROOT, env=self.env(), capture_output=True, timeout=20)
        self.assertEqual(cli_result.returncode, 0, cli_result.stderr)
        for key, value in json.loads(cli_result.stdout).items():
            self.assertEqual(payload[key], value)

    def test_bad_rules_return_a_safe_error_and_the_server_keeps_running(self):
        server = self.server()
        server.send(frame(call(0, 'cleaner_check_rules')))
        self.assertIs(self.payload(server.reply()[1]).get('ok'), True)
        valid = self.rules_path.read_bytes()
        cases = {
            'missing key': valid.replace(b'alert_pct = 80\n', b''),
            'bad toml': b'[[[',
            'not utf-8': b'\xff\xfe',
            'nul': valid + b'\x00',
            'encoded surrogate': valid + b'# \xed\xa0\x80\n',
            'surrogate escape': b'bad = "\\ud800"\n' + valid,
            'private path': valid.replace(b'roots = []', b'roots = ["/"]'),
            'missing file': None,
        }
        for name, content in cases.items():
            with self.subTest(name):
                if content is None:
                    self.rules_path.unlink()
                else:
                    self.rules_path.write_bytes(content)
                for response in (self.handle('cleaner_check_rules'), self.handle('cleaner_doctor')):
                    self.assertNotIn(str(self.root), self.payload(response, error=True)['error'])
                server.send(frame(call(name, 'cleaner_check_rules')) + frame(ping('alive')))
                framing, response = server.reply()
                self.assertEqual((framing, response.get('id')), ('framed', name))
                error = self.payload(response, error=True)['error']
                self.assertTrue(error and error.isprintable(), error)
                self.assertNotIn(str(self.root), error)
                self.assertNotIn('Traceback', error)
                self.assertEqual(server.reply(), ('framed', pong('alive')))
        self.assertEqual(server.finish(), (0, ''))

    def test_rules_must_be_a_bounded_regular_file(self):
        valid = self.rules_path.read_bytes()
        limit = 1024 * 1024
        self.rules_path.write_bytes(valid + b'#' * (limit - len(valid)))
        self.assertEqual(rules.load(self.rules_path)['alert_pct'], 80)
        self.rules_path.write_bytes(valid + b'#' * (limit + 1 - len(valid)))
        for path, message in ((self.rules_path, 'larger than 1048576 bytes'), (Path(os.devnull), 'Not a regular file'),
                              (self.root, 'Is a directory')):
            with self.subTest(message):
                error = self.payload(mcp.handle_request(call(1, 'cleaner_check_rules'), path), error=True)['error']
                self.assertIn(message, error)
                self.assertNotIn(str(path), error)

    def test_fifo_rules_are_refused_at_startup(self):
        fifo = self.root / 'fifo.toml'
        os.mkfifo(fifo)
        link = self.root / 'link.toml'
        link.symlink_to(fifo)
        for command, path, code in ((['mcp'], fifo, 2), (['mcp'], link, 2), (['check-rules'], fifo, 2),
                                    (['init', '--yes'], fifo, 2)):
            with self.subTest(command=command, path=path.name):
                try:
                    result = subprocess.run(
                        [sys.executable, '-B', '-m', 'coldcleaner', *command, '--rules', str(path)],
                        cwd=ROOT, env=self.env(), stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
                except subprocess.TimeoutExpired:
                    self.fail('startup blocked on the FIFO')
                self.assertEqual(result.returncode, code, result)
                self.assertIn(b'Not a regular file', result.stdout + result.stderr)
                self.assertNotIn(b'Traceback', result.stderr)

    def test_rules_replaced_by_a_fifo_do_not_block_a_running_server(self):
        target = self.rules_path
        link = self.root / 'link.toml'
        link.symlink_to(target)
        valid = target.read_bytes()
        self.rules_path = link
        for name, encode in (('line', line), ('framed', frame)):
            with self.subTest(name):
                server = self.server()
                server.send(encode(call(0, 'cleaner_check_rules')))
                self.payload(server.reply()[1])
                target.unlink()
                os.mkfifo(target)
                for tool in ('cleaner_check_rules', 'cleaner_doctor'):
                    server.send(encode(call(tool, tool)) + encode(ping('alive')))
                    framing, response = server.reply()
                    self.assertEqual((framing, response.get('id')), (name, tool))
                    error = self.payload(response, error=True)['error']
                    self.assertIn('Not a regular file', error)
                    self.assertIn('<path>', error)
                    self.assertNotIn(str(self.root), error)
                    self.assertEqual(server.reply(), (name, pong('alive')))
                target.unlink()
                target.write_bytes(valid)
                server.send(encode(call(1, 'cleaner_check_rules')))
                self.assertIs(self.payload(server.reply()[1])['ok'], True)
                self.assertEqual(server.finish(), (0, ''))

    def test_unexpected_errors_are_redacted_and_output_is_captured(self):
        errors = {
            'bare /srv/user/data.txt failed': 'bare <path> failed',
            "open '/srv/user/my files/a': denied": 'open <path>: denied',
            'at:/srv/user/a and ~/b': 'at:<path> and <path>',
            'drive C:\\data\\a failed': 'drive <path> failed',
            f'cannot read {self.rules_path}': 'cannot read <path>',
            'Traceback (most recent call last):\n  File "/srv/user/a.py"\nOSError: bad': 'OSError: bad',
            'nul \x00 and surrogate \udcff': 'nul ? and surrogate ?',
            '': 'RuntimeError',
        }
        for message, expected in errors.items():
            def fail(rules_path, arguments, message=message):
                print('stray stdout')
                print('stray stderr', file=sys.stderr)
                raise RuntimeError(message)

            with self.subTest(message=message), patch.dict(mcp.TOOL_HANDLERS, cleaner_metrics=fail), \
                    contextlib.redirect_stdout(io.StringIO()) as stdout, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                replies = self.serve(frame(call(1, 'cleaner_metrics')) + frame(ping(2)))
                self.assertEqual(self.payload(replies[0][1], error=True)['error'], expected)
                self.assertEqual(replies[1:], [('framed', pong(2))])
                self.assertEqual((stdout.getvalue(), stderr.getvalue()), ('', ''))

    def test_pipe_and_exit_signals_are_not_turned_into_tool_errors(self):
        for error in (BrokenPipeError, KeyboardInterrupt, SystemExit):
            with self.subTest(error=error.__name__), \
                    patch.dict(mcp.TOOL_HANDLERS, cleaner_metrics=lambda *args, error=error: (_ for _ in ()).throw(error())):
                with self.assertRaises(error):
                    self.handle('cleaner_metrics')
                if error is not SystemExit:
                    self.assertEqual(self.serve(line(call(1, 'cleaner_metrics')) + line(ping(2))), [])

    def test_long_check_lists_are_shortened_to_valid_json(self):
        checks = [{'name': f'host-{index} reach', 'ok': True, 'detail': 'local shell'} for index in range(100)]
        text = mcp._bound_json_text({'schema_version': 1, 'ok': True, 'checks': checks}, 500)
        payload = json.loads(text)
        self.assertLessEqual(len(text), 500)
        self.assertEqual((payload.get('ok'), payload['truncated'], payload.get('total_count')), (True, True, 100))


class DoctorIsolationTests(McpCase):
    def files(self):
        return {path.relative_to(self.home).as_posix(): path.read_bytes() if path.is_file() else None
                for path in self.home.rglob('*')}

    def test_references_only_activity_skips_session_detectors(self):
        with patch.object(reclaim_probe, 'references', return_value=['/usr/bin/a', '/usr/bin/a']), \
                patch.object(reclaim_probe, 'workspaces', return_value=dict(threads=[])) as workspaces:
            found = reclaim_probe.main(dict(operation='activity', references_only=True))
            self.assertEqual(found, dict(references=['/usr/bin/a']))
            workspaces.assert_not_called()
            self.assertEqual(reclaim_probe.main(dict(operation='activity')),
                             dict(threads=[], references=['/usr/bin/a']))

    def test_gh_check_disables_telemetry_and_keeps_stdin_closed(self):
        completed = subprocess.CompletedProcess([], 0, b'', b'')
        fake_os = type('FakeOs', (), dict(name='nt', environ=os.environ))
        for name, patched in (('posix', contextlib.nullcontext()), ('windows', patch.object(hosts, 'os', fake_os))):
            with self.subTest(name), patched, patch.object(subprocess, 'run', return_value=completed) as run:
                self.assertEqual(doctor.gh_auth()[0], True)
                options = run.call_args.kwargs
                self.assertEqual((options.get('env') or {}).get('GH_TELEMETRY'), 'false')
                self.assertIs(options['stdin'], subprocess.DEVNULL)
                if name == 'windows':
                    hosts.controller(['git'], git_noninteractive=True, env=dict(KEEP='1'))
                    self.assertEqual(run.call_args.kwargs['env'], dict(
                        KEEP='1', GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='Never'))

    def test_multiline_errors_become_one_line(self):
        self.assertEqual(doctor.reason(RuntimeError('Traceback:\n  detail\nOSError: bad\n')), 'OSError: bad')
        self.assertEqual(doctor.reason(RuntimeError()), 'RuntimeError')

    def test_doctor_writes_nothing_to_a_fresh_home(self):
        server = self.server()
        server.send(line(call(1, 'cleaner_doctor', {'host': 'local', 'local': True}))
                    + line(call(2, 'cleaner_check_rules')) + line(ping(3)))
        replies = [server.reply() for _ in range(3)]
        self.assertEqual([summary(reply) for reply in replies],
                         [('line', 1, None), ('line', 2, None), ('line', 3, None)])
        checks = {check['name']: check for check in self.payload(replies[0][1])['checks']}
        self.assertEqual(checks.get('local reach', {}).get('ok'), True)
        self.assertEqual(server.finish(), (0, ''))
        self.assertEqual(self.files(), {})
        self.assertFalse(self.reports.exists())

    def test_doctor_does_not_touch_existing_agent_sessions(self):
        session = self.home / '.claude' / 'projects' / '-demo' / 'a.jsonl'
        session.parent.mkdir(parents=True)
        session.write_text(json.dumps(dict(type='user', cwd=str(self.home / 'demo'))) + '\n')
        database = self.home / '.codex' / 'state_5.sqlite'
        database.parent.mkdir()
        with contextlib.closing(sqlite3.connect(database)) as connection:
            connection.execute('pragma journal_mode=wal')
            connection.execute('create table threads (id text, cwd text, updated_at integer)')
            connection.commit()
        before = self.files()
        server = self.server()
        server.send(frame(call(1, 'cleaner_doctor')) + frame(ping(2)))
        self.payload(server.reply()[1])
        self.assertEqual(server.reply(), ('framed', pong(2)))
        self.assertEqual(server.finish(), (0, ''))
        self.assertEqual(self.files(), before)

    def test_child_processes_cannot_read_the_next_request(self):
        log = self.root / 'calls'
        log.mkdir()
        folder = self.shim('gh', f'cat > "{log}/gh-stdin"\nprintf %s "$GH_TELEMETRY" > "{log}/gh-telemetry"\n'
                                 'echo stray output\n')
        self.shim('ssh', f'for last; do :; done\ncase "$last" in\n'
                         f'  *python3*) cat >> "{log}/probe-stdin"; echo \'{{"references": []}}\' ;;\n'
                         f'  *) printf "%s\\n" "$@" > "{log}/reach-argv"; cat > "{log}/reach-stdin" ;;\n'
                         'esac\n')
        for name, encode in (('line', line), ('framed', frame)):
            with self.subTest(name):
                server = self.server(folder)
                server.send(encode(call(1, 'cleaner_doctor', {'host': 'box'})) + encode(ping('next')))
                framing, response = server.reply()
                self.assertEqual((framing, response.get('id')), (name, 1))
                checks = {check['name']: check['ok'] for check in self.payload(response)['checks']}
                self.assertEqual([checks.get(key) for key in ('gh auth', 'box reach', 'box process inventory')],
                                 [True, True, True])
                self.assertEqual(server.reply(), (name, pong('next')))
                self.assertEqual(server.finish(), (0, ''))
                self.assertEqual((log / 'gh-stdin').read_bytes(), b'')
                self.assertEqual((log / 'gh-telemetry').read_text(), 'false')
                self.assertEqual((log / 'reach-stdin').read_bytes(), b'')
                self.assertIn('-n', (log / 'reach-argv').read_text().splitlines())
                self.assertNotIn(b'"next"', (log / 'probe-stdin').read_bytes())
                self.assertIn(b'"references_only": true', (log / 'probe-stdin').read_bytes())


if __name__ == '__main__':
    unittest.main()
