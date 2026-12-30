"""Read-only stdio MCP (Model Context Protocol) server for Coldcleaner.

Security boundary:
- Strictly read-only: exposes only inspection/query tools (cleaner_status,
  cleaner_top, cleaner_find_archives, cleaner_verify_archives, cleaner_report_diff, cleaner_metrics,
  cleaner_leases, cleaner_doctor, cleaner_check_rules).
- Never exposes mutating operations (reclaim --apply, reflink --apply, restore,
  approve, triage, init, or lease acquire/renew/release).
- Binds the rules file path exclusively from CLI startup arguments; MCP tool
  arguments can never override the rules path or inject arbitrary SSH targets.
- Enforces strict argument validation, bounded request frame sizes, and bounded
  JSON output sizes using Python's standard library only.
- Accepts newline-delimited JSON and Content-Length frames, and replies to each
  message in the framing it arrived in.
"""

import bisect
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import re
import sys

from . import cli, doctor, hosts, metrics, reclaim, reclaim_probe, report_diff, rules, store, top, verify_archives, version

SUPPORTED_PROTOCOL_VERSIONS = ('2024-11-05', '2025-03-26', '2025-06-18')
MAX_REQUEST_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 256 * 1024
MAX_HEADER_BYTES = 8 * 1024
MAX_LENGTH_DIGITS = 19
READ_BYTES = 64 * 1024
DEFAULT_LIMIT = 50
MAX_LIMIT = 500
MAX_QUERY_LENGTH = 512

HOST_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
HOST_PATH_RE = re.compile(
    r"""'[^'\n]*[\\/][^'\n]*'|"[^"\n]*[\\/][^"\n]*"|~?(?<!\w)/\S+|\b[A-Za-z]:[\\/]\S*|\\\\\S+"""
)
FRAME_START = re.compile(rb'\s*content-(?:length|type)\s*:', re.IGNORECASE)
LENGTH_HEADER = re.compile(rb'content-length[ \t]*:[ \t]*([0-9]+)[ \t]*\r?\n', re.IGNORECASE)
HEADER_START = re.compile(rb'[\r\na-z]', re.IGNORECASE)
OTHER_HEADER = re.compile(rb'(?!content-length[ \t]*:)[a-z][a-z0-9-]*[ \t]*:[^\r\n]*\r?\n', re.IGNORECASE)

READ_ONLY_ANNOTATIONS = {
    'readOnlyHint': True,
    'destructiveHint': False,
    'idempotentHint': True,
    'openWorldHint': False,
}

TOOLS = (
    {
        'name': 'cleaner_status',
        'description': 'Show read-only per-host disk usage and last cleanup report summary.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'host': {
                    'type': 'string',
                    'description': 'Optional configured host name.',
                },
                'local': {
                    'type': 'boolean',
                    'description': 'Inspect the named host locally without SSH (requires host).',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_top',
        'description': 'Rank reclaimable clutter from recent cleanup scans without modifying files.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'host': {
                    'type': 'string',
                    'description': 'Optional configured host name.',
                },
                'local': {
                    'type': 'boolean',
                    'description': 'Read the named host local policy and report directory (requires host).',
                },
                'limit': {
                    'type': 'integer',
                    'minimum': 1,
                    'maximum': MAX_LIMIT,
                    'description': f'Maximum ranked items to return (default {DEFAULT_LIMIT}, max {MAX_LIMIT}).',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_find_archives',
        'description': 'Search archived backups and their file lists (read-only).',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'query': {
                    'type': 'string',
                    'description': 'Optional case-insensitive substring to match archive paths or member file paths.',
                },
                'limit': {
                    'type': 'integer',
                    'minimum': 1,
                    'maximum': MAX_LIMIT,
                    'description': f'Maximum archive records to return (default {DEFAULT_LIMIT}, max {MAX_LIMIT}).',
                },
                'no_cache': {
                    'type': 'boolean',
                    'description': 'Bypass the SQLite archive scan cache and read archive metadata directly from disk.',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_verify_archives',
        'description': 'Check archive store integrity. Reads the store directly and writes nothing.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'host': {'type': 'string', 'pattern': HOST_NAME_RE.pattern},
                'deep': {'type': 'boolean', 'default': False, 'description': 'Verify recorded SHA-256 checksums.'},
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_LIMIT, 'default': DEFAULT_LIMIT,
                          'description': 'Maximum archives to check in path order.'},
                'no_cache': {'type': 'boolean', 'default': False, 'description': 'Always reads the store directly.'},
            },
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_report_diff',
        'description': 'Compare two saved plans or dry-run summaries offline. Reads only the report directory and writes nothing.',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'base': {'type': 'string', 'maxLength': MAX_QUERY_LENGTH,
                         'description': 'Older report, relative to the report directory (requires target).'},
                'target': {'type': 'string', 'maxLength': MAX_QUERY_LENGTH,
                           'description': 'Newer report, relative to the report directory (requires base).'},
                'latest': {'type': 'boolean',
                           'description': 'Compare the latest two plans (the default without base and target).'},
                'category': {'type': 'string', 'maxLength': MAX_QUERY_LENGTH,
                             'description': 'Compare only this category.'},
                'min_growth_bytes': {'type': 'integer', 'minimum': 0, 'default': 0,
                                     'description': 'Count and list only grown items that grew by at least this many bytes.'},
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_LIMIT, 'default': DEFAULT_LIMIT,
                          'description': 'Maximum items in each list.'},
            },
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_metrics',
        'description': 'Return per-host cleanup metrics and archive scan cache telemetry (read-only).',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'no_cache': {
                    'type': 'boolean',
                    'description': 'Bypass the SQLite archive scan cache and read archive metadata directly from disk.',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_leases',
        'description': 'List active time-bounded cleanup leases without modifying them (read-only).',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'host': {
                    'type': 'string',
                    'description': 'Optional configured host name. Omit to list active leases on this machine.',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_doctor',
        'description': 'Check cleanup prerequisites and host access without changing anything (read-only).',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'host': {
                    'type': 'string',
                    'description': 'Optional configured host name. Omit to check every reclaim host.',
                },
                'local': {
                    'type': 'boolean',
                    'description': 'Check the named host locally without SSH (requires host).',
                },
            },
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
    {
        'name': 'cleaner_check_rules',
        'description': 'Validate the rules file bound at startup without contacting hosts (read-only).',
        'inputSchema': {
            'type': 'object',
            'properties': {},
            'required': [],
            'additionalProperties': False,
        },
        'annotations': READ_ONLY_ANNOTATIONS,
    },
)

TOOL_MAP = {tool['name']: tool for tool in TOOLS}


class InvalidParamsError(ValueError):
    """Raised when MCP tool or JSON-RPC params fail strict boundary validation."""


class FrameError(ValueError):
    """Raised when the next message on the stream cannot be framed."""


def error_response(request_id, code, message):
    return {'jsonrpc': '2.0', 'id': request_id, 'error': {'code': code, 'message': message}}


def _server_version():
    try:
        return str(version.number())
    except Exception:
        return '0.0.0'


def _valid_request_id(value):
    return value is None or isinstance(value, str) or type(value) is int


def _validate_host_arg(value):
    if not isinstance(value, str) or not HOST_NAME_RE.fullmatch(value):
        raise InvalidParamsError(
            'host must be a configured host name matching [A-Za-z0-9][A-Za-z0-9._-]{0,127}'
        )
    return value


def _validate_bool_arg(name, value):
    if type(value) is not bool:
        raise InvalidParamsError(f'{name} must be a boolean')
    return value


def _validate_limit_arg(value):
    if type(value) is not int or not 1 <= value <= MAX_LIMIT:
        raise InvalidParamsError(f'limit must be an integer between 1 and {MAX_LIMIT}')
    return value


def _validate_query_arg(value):
    if not isinstance(value, str):
        raise InvalidParamsError('query must be a string')
    if len(value) > MAX_QUERY_LENGTH:
        raise InvalidParamsError(f'query exceeds maximum length of {MAX_QUERY_LENGTH} characters')
    if any(ord(ch) < 32 or ch == '\x7f' for ch in value):
        raise InvalidParamsError('query must not contain control characters')
    return value


def _validate_arguments(tool_name, arguments):
    if arguments is None:
        raise InvalidParamsError('arguments must be an object')
    if not isinstance(arguments, dict):
        raise InvalidParamsError('arguments must be an object')
    allowed = set(TOOL_MAP[tool_name]['inputSchema']['properties'])
    extra = sorted(set(arguments) - allowed)
    if extra:
        if tool_name in ('cleaner_verify_archives', 'cleaner_report_diff'):
            raise InvalidParamsError('unexpected argument')
        raise InvalidParamsError(f'unexpected argument(s): {", ".join(extra)}')

    cleaned = {}
    if 'host' in arguments:
        cleaned['host'] = _validate_host_arg(arguments['host'])
    if 'local' in arguments:
        cleaned['local'] = _validate_bool_arg('local', arguments['local'])
    if cleaned.get('local') and 'host' not in cleaned:
        raise InvalidParamsError('local=true requires host')
    if 'limit' in arguments:
        cleaned['limit'] = _validate_limit_arg(arguments['limit'])
    if 'query' in arguments:
        cleaned['query'] = _validate_query_arg(arguments['query'])
    for name in ('base', 'target', 'category'):
        if name in arguments:
            if not isinstance(arguments[name], str) or not 0 < len(arguments[name]) <= MAX_QUERY_LENGTH:
                raise InvalidParamsError(f'{name} must be a string of 1 to {MAX_QUERY_LENGTH} characters')
            cleaned[name] = arguments[name]
    if 'min_growth_bytes' in arguments:
        cleaned['min_growth_bytes'] = arguments['min_growth_bytes']
        if type(cleaned['min_growth_bytes']) is not int or cleaned['min_growth_bytes'] < 0:
            raise InvalidParamsError('min_growth_bytes must be a non-negative integer')
    for name in ('no_cache', 'deep', 'latest'):
        if name in arguments:
            cleaned[name] = _validate_bool_arg(name, arguments[name])
    if ('base' in cleaned) != ('target' in cleaned) or cleaned.get('latest') and 'base' in cleaned:
        raise InvalidParamsError('use both base and target, or latest without either')
    return cleaned


def _load_bound_config(rules_path, *, local_host=None):
    overrides = {'local': local_host} if local_host is not None else {}
    return rules.load(rules_path, **overrides)


def _select_configured_host(name):
    if name not in hosts.HOSTS:
        known = ', '.join(sorted(hosts.HOSTS))
        raise ValueError(f'unknown host: {name}; known hosts: {known}')
    return hosts.HOSTS[name]


def _serialize_record(record):
    return {
        'id': record.id,
        'archived_at': record.archived_at,
        'host': record.host,
        'source_path': record.source_path,
        'archive_path': record.archive_path,
        'original_bytes': record.original_bytes,
        'archive_bytes': record.archive_bytes,
        'file_count': record.file_count,
        'status': record.status,
        'matches': list(record.matches),
    }


def _run_cleaner_status(rules_path, arguments):
    host_name = arguments.get('host')
    local = arguments.get('local', False)
    config = _load_bound_config(rules_path, local_host=host_name if local else None)
    selected = [_select_configured_host(host_name)] if host_name is not None else list(hosts.HOSTS.values())
    payload, _ = cli.status_summary(config, selected)
    return payload


def _run_cleaner_top(rules_path, arguments):
    host_name = arguments.get('host')
    local = arguments.get('local', False)
    limit = arguments.get('limit', DEFAULT_LIMIT)
    config = _load_bound_config(rules_path, local_host=host_name if local else None)
    if host_name is not None:
        selected = [_select_configured_host(host_name)]
    else:
        selected = [
            host for host in hosts.HOSTS.values()
            if host.kind != 'wsl' and host.name not in config['collect_hosts']
        ]
    result = top.breakdown(config, selected)
    all_items = result['items']
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        **result,
        'items': all_items[:limit],
        'total_items': len(all_items),
        'truncated': len(all_items) > limit,
    }


def _run_cleaner_find_archives(rules_path, arguments):
    query = arguments.get('query', '')
    limit = arguments.get('limit', DEFAULT_LIMIT)
    no_cache = arguments.get('no_cache', False)
    config = _load_bound_config(rules_path)
    if 'nas_root' not in config:
        raise ValueError('this archive command requires nas_root')
    root = Path(config['nas_root'])
    with cli._cache_session(config, no_cache=no_cache, read_only=True) as cache:
        if query:
            records = store.find(query, root, use_cache=not no_cache, cache=cache)
        else:
            records = store.list_records(root, use_cache=not no_cache, cache=cache)
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        'status': 'ok',
        'query': query,
        'records': [_serialize_record(record) for record in records[:limit]],
        'total_records': len(records),
        'truncated': len(records) > limit,
        'scan_cache': cache.stats.to_dict(),
    }


def _run_cleaner_verify_archives(rules_path, arguments):
    try:
        config = _load_bound_config(rules_path)
    except (ValueError, OSError):
        raise ValueError('archive verification could not load the bound rules') from None
    result = verify_archives.verify(config.get('nas_root'), host=arguments.get('host'),
                                    deep=arguments.get('deep', False), limit=arguments.get('limit', DEFAULT_LIMIT))
    return {'schema_version': cli.JSON_SCHEMA_VERSION, **result}


def _run_cleaner_report_diff(rules_path, arguments):
    selection = {name: value for name, value in arguments.items() if name != 'latest'}
    try:
        for name in ('base', 'target'):
            if name in selection:
                report_diff.confined_parts(selection[name])
        try:
            report_dir = _load_bound_config(rules_path)['report_dir']
        except (OSError, ValueError, RuntimeError):
            raise report_diff.ReportDiffError('report comparison could not load the bound rules') from None
        result = report_diff.compare(report_dir=report_dir, **selection)
    except report_diff.SelectionError as exc:
        raise InvalidParamsError(str(exc)) from None
    return {'schema_version': cli.JSON_SCHEMA_VERSION, 'status': 'ok', **result}


def _run_cleaner_metrics(rules_path, arguments):
    no_cache = arguments.get('no_cache', False)
    config = _load_bound_config(rules_path)
    with cli._cache_session(config, no_cache=no_cache, read_only=True) as cache:
        found = metrics.compute(config['report_dir'], config.get('nas_root'), metrics.DAYS)
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        'status': 'ok',
        **metrics.as_json_dict(found, metrics.DAYS, scan_cache_stats=cache.stats),
    }


def _run_cleaner_leases(rules_path, arguments):
    host_name = arguments.get('host')
    if host_name is None:
        leases = reclaim_probe.lease_list()
    else:
        _load_bound_config(rules_path)
        target = _select_configured_host(host_name)
        if target.ssh is None and target.kind == 'posix':
            leases = reclaim_probe.lease_list()
        else:
            leases = reclaim.probe(target, 'lease-list')
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        'status': 'ok',
        'host': host_name,
        'leases': leases,
    }


def _run_cleaner_doctor(rules_path, arguments):
    host_name = arguments.get('host')
    local = arguments.get('local', False)
    try:
        config = _load_bound_config(rules_path, local_host=host_name if local else None)
    except rules.LocalHostError as exc:
        raise InvalidParamsError(str(exc)) from None
    if host_name is None:
        selected = [hosts.HOSTS[name] for name in config['reclaim_hosts']]
    else:
        try:
            selected = [_select_configured_host(host_name)]
        except ValueError as exc:
            raise InvalidParamsError(str(exc)) from None
    checks = [{'name': name, 'ok': ok, 'detail': detail}
              for name, (ok, detail) in doctor.checks(config, selected)]
    ok = all(check['ok'] for check in checks)
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        'ok': ok,
        'status': 'ok' if ok else 'attention',
        'checks': checks,
    }


def _run_cleaner_check_rules(rules_path, arguments):
    config = _load_bound_config(rules_path)
    return {
        'schema_version': cli.JSON_SCHEMA_VERSION,
        'ok': True,
        'status': 'ok',
        'live': config['live'],
        'alert_pct': config['alert_pct'],
        'hosts': sorted(config['hosts']),
    }


TOOL_HANDLERS = {
    'cleaner_status': _run_cleaner_status,
    'cleaner_top': _run_cleaner_top,
    'cleaner_find_archives': _run_cleaner_find_archives,
    'cleaner_verify_archives': _run_cleaner_verify_archives,
    'cleaner_report_diff': _run_cleaner_report_diff,
    'cleaner_metrics': _run_cleaner_metrics,
    'cleaner_leases': _run_cleaner_leases,
    'cleaner_doctor': _run_cleaner_doctor,
    'cleaner_check_rules': _run_cleaner_check_rules,
}


def _safe_error(exc, rules_path):
    lines = str(exc).replace(str(rules_path), '<path>').strip().splitlines()
    text = HOST_PATH_RE.sub('<path>', lines[-1]) if lines else type(exc).__name__
    return ''.join(ch if ch.isprintable() else '?' for ch in text)


def _bound_json_text(value, max_bytes, *, escaped=False):
    def fits(text):
        return len((json.dumps(text) if escaped else text).encode('utf-8')) <= max_bytes

    encoded = json.dumps(value, sort_keys=True, default=str, allow_nan=False)
    if fits(encoded):
        return encoded
    if isinstance(value, dict):
        for list_key in ('items', 'records', 'leases', 'checks', 'hosts', 'issues'):
            entries = value.get(list_key)
            if not isinstance(entries, list) or not entries:
                continue
            lo, hi = 0, len(entries)
            best = None
            while lo <= hi:
                mid = (lo + hi) // 2
                candidate = dict(value)
                candidate[list_key] = entries[:mid]
                candidate['truncated'] = True
                if list_key != 'issues':
                    candidate.setdefault('total_count', len(entries))
                text = json.dumps(candidate, sort_keys=True, default=str, allow_nan=False)
                if fits(text):
                    best = text
                    lo = mid + 1
                else:
                    hi = mid - 1
            if best is not None:
                return best
    fallback = json.dumps(
        {'truncated': True, 'error': 'output exceeded maximum size', 'max_output_bytes': max_bytes},
        sort_keys=True,
    )
    if fits(fallback):
        return fallback
    return '{}' if escaped else '{"truncated":true}'[:max_bytes]


def _tool_response(request_id, value, *, is_error=False):
    text = json.dumps(value, sort_keys=True, allow_nan=False)
    return {'jsonrpc': '2.0', 'id': request_id,
            'result': {'content': [{'type': 'text', 'text': text}], 'isError': is_error}}


def _report_diff_response(request_id, arguments, rules_path, max_bytes):
    def fits(response):
        return len(_encode_message(response, True)) <= max_bytes

    try:
        value = _run_cleaner_report_diff(rules_path, _validate_arguments('cleaner_report_diff', arguments))
    except InvalidParamsError as exc:
        response = error_response(request_id, -32602, str(exc))
    except report_diff.ReportDiffError as exc:
        response = _tool_response(request_id, {'error': str(exc)}, is_error=True)
    except Exception:
        response = _tool_response(request_id, {'error': 'report comparison failed'}, is_error=True)
    else:
        response = _tool_response(request_id, value)
        if not fits(response):
            def trimmed(size):
                lists = {name: value[name][:size] for name in report_diff.ITEM_LISTS}
                return _tool_response(request_id, {**value, **lists, 'truncated': True})

            longest = max(len(value[name]) for name in report_diff.ITEM_LISTS)
            size = bisect.bisect_left(range(longest - 1), True, key=lambda size: not fits(trimmed(size + 1)))
            response = trimmed(size)
        if not fits(response):
            totals = {name: item for name, item in value.items() if type(item) is int}
            response = _tool_response(request_id, {**totals, 'truncated': True})
    return response if fits(response) else error_response(None, -32600, 'request ID exceeds response budget')


def handle_request(request, rules_path, *, max_output_bytes=MAX_OUTPUT_BYTES):
    if not isinstance(request, dict):
        return error_response(None, -32600, 'Invalid Request')
    request_id = request.get('id')
    if (
        request.get('jsonrpc') != '2.0'
        or not isinstance(request.get('method'), str)
        or not request['method']
        or not _valid_request_id(request_id)
    ):
        return error_response(None, -32600, 'Invalid Request')

    # JSON-RPC 2.0 notifications omit "id" and receive no response.
    if 'id' not in request:
        return None

    method = request['method']
    params = request.get('params', {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return error_response(request_id, -32602, 'params must be an object')

    if method == 'initialize':
        requested_version = params.get('protocolVersion')
        protocol_version = (
            requested_version
            if isinstance(requested_version, str) and requested_version in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[-1]
        )
        result = {
            'protocolVersion': protocol_version,
            'capabilities': {'tools': {}},
            'serverInfo': {'name': 'coldcleaner', 'version': _server_version()},
        }
        return {'jsonrpc': '2.0', 'id': request_id, 'result': result}

    if method == 'ping':
        return {'jsonrpc': '2.0', 'id': request_id, 'result': {}}

    if method == 'tools/list':
        return {'jsonrpc': '2.0', 'id': request_id, 'result': {'tools': list(TOOLS)}}

    if method == 'tools/call':
        tool_name = params.get('name')
        if not isinstance(tool_name, str) or tool_name not in TOOL_HANDLERS:
            return error_response(request_id, -32602, f'Unknown tool: {tool_name!r}')
        raw_arguments = params.get('arguments', {})
        if tool_name == 'cleaner_report_diff':
            return _report_diff_response(request_id, raw_arguments, rules_path, max_output_bytes)
        try:
            cleaned = _validate_arguments(tool_name, raw_arguments)
        except InvalidParamsError as exc:
            return error_response(request_id, -32602, str(exc))
        escaped = tool_name == 'cleaner_verify_archives'
        if escaped:
            empty = {'jsonrpc': '2.0', 'id': request_id, 'result': {
                'content': [{'type': 'text', 'text': ''}], 'isError': False,
            }}
            overhead = len(json.dumps(empty, separators=(',', ':')).encode('utf-8'))
            max_output_bytes -= overhead
            if max_output_bytes < 4:
                return error_response(None, -32600, 'request ID exceeds response budget')
        try:
            sink = io.StringIO()
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                value = TOOL_HANDLERS[tool_name](Path(rules_path), cleaned)
            text = _bound_json_text(value, max_output_bytes, escaped=escaped)
            result = {'content': [{'type': 'text', 'text': text}], 'isError': False}
        except BrokenPipeError:
            raise
        except InvalidParamsError as exc:
            return error_response(request_id, -32602, str(exc))
        except Exception as exc:
            text = _bound_json_text({'error': _safe_error(exc, rules_path)}, max_output_bytes, escaped=escaped)
            result = {'content': [{'type': 'text', 'text': text}], 'isError': True}
        return {'jsonrpc': '2.0', 'id': request_id, 'result': result}

    return error_response(request_id, -32601, f'Method not found: {method}')


def _reject_constant(name):
    raise ValueError(f'{name} is not valid JSON')


class MessageReader:
    """Read newline-delimited or Content-Length messages without over-reading an open stream."""

    def __init__(self, stream, limit):
        self.stream = stream
        self.limit = limit
        self.framed = False
        self._buffer = bytearray()
        self._lost = False

    def read(self):
        if self._lost and not self._resync():
            return None
        self.framed = False
        while line := self._line(self.limit + 1):
            if FRAME_START.match(line):
                self.framed = True
                header = line.lstrip(b' \t')
                if len(line) > MAX_HEADER_BYTES and LENGTH_HEADER.fullmatch(header):
                    raise self._malformed()
                self._unread(header)
                return self._read_frame(len(line) - len(header))
            if len(line) > self.limit:
                while line and not line.endswith(b'\n'):
                    line = self._line(MAX_HEADER_BYTES, line[-MAX_HEADER_BYTES:])
                raise self._too_large()
            if line.strip():
                return line.strip()
        return None

    def reject(self, body):
        """Rescan a framed body that was not JSON, because its declared length may be wrong."""
        self._unread(body)
        self._lost = True

    def _too_large(self):
        return FrameError(f'Request exceeds maximum size of {self.limit} bytes')

    def _malformed(self):
        self.framed = self._lost = True
        return FrameError('Malformed Content-Length frame')

    def _read_frame(self, padding):
        lengths = self._read_headers(padding)
        if len(lengths) != 1:
            raise self._malformed()
        digits = lengths.pop()
        if len(digits) > MAX_LENGTH_DIGITS or int(digits) > self.limit:
            self._lost = True
            raise self._too_large()
        length = int(digits)
        while len(self._buffer) < length:
            if not self._fill():
                raise self._malformed()
        return self._take(length)

    def _read_headers(self, size):
        lengths = set()
        while (self._buffer or self._fill()) and HEADER_START.match(self._buffer):
            line = self._line(MAX_HEADER_BYTES)
            if line in (b'\r\n', b'\n'):
                return lengths
            size += len(line)
            header = LENGTH_HEADER.fullmatch(line)
            if size > MAX_HEADER_BYTES or not (header or OTHER_HEADER.fullmatch(line)):
                self._unread(line)
                break
            if header:
                lengths.add(header[1])
        raise self._malformed()

    def _line(self, limit, discarded=b''):
        line = self._take_line(limit)
        text = discarded + line
        header = LENGTH_HEADER.search(text)
        if (header and header.end() - header.start() <= MAX_HEADER_BYTES
                and (discarded or text[:header.start()].strip(b' \t'))):
            self._unread(text[header.start():])
            raise self._malformed()
        return line

    def _resync(self):
        while True:
            header = LENGTH_HEADER.search(self._buffer)
            if header is None:
                del self._buffer[:-MAX_HEADER_BYTES]
                if not self._fill():
                    return False
            elif header.end() - header.start() > MAX_HEADER_BYTES:
                del self._buffer[:header.end()]
            else:
                del self._buffer[:header.start()]
                self._lost = False
                return True

    def _take_line(self, limit):
        searched = 0
        while (end := self._buffer.find(b'\n', searched)) < 0 and len(self._buffer) < limit:
            searched = len(self._buffer)
            if not self._fill():
                break
        return self._take(min(end + 1 if end >= 0 else len(self._buffer), limit))

    def _take(self, size):
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def _unread(self, data):
        self._buffer[:0] = data

    def _fill(self):
        data = self.stream.read1(READ_BYTES)
        self._buffer += data
        return bool(data)


def _encode_message(payload, framed):
    data = json.dumps(payload, separators=(',', ':'), sort_keys=True, allow_nan=False).encode('utf-8')
    return b'Content-Length: %d\r\n\r\n' % len(data) + data if framed else data + b'\n'


def _write_message(stream, payload, framed):
    stream.write(_encode_message(payload, framed))
    stream.flush()


def _silence_broken_stdout():
    """Redirect fd 1 to /dev/null so Python interpreter teardown does not exit 120."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, sys.stdout.fileno())
    except (AttributeError, io.UnsupportedOperation, OSError, ValueError):
        pass
    finally:
        with contextlib.suppress(OSError):
            os.close(devnull)
    with contextlib.suppress(Exception):
        sys.stdout.buffer.flush()
    with contextlib.suppress(Exception):
        sys.stdout.flush()


def serve(
    rules_path,
    *,
    stdin=None,
    stdout=None,
    max_request_bytes=MAX_REQUEST_BYTES,
    max_output_bytes=MAX_OUTPUT_BYTES,
):
    bound_rules = Path(rules_path)
    using_real_stdout = stdout is None
    in_stream = sys.stdin.buffer if stdin is None else stdin
    out_stream = sys.stdout.buffer if using_real_stdout else stdout
    reader = MessageReader(in_stream, max_request_bytes)

    while True:
        try:
            message = reader.read()
            if message is None:
                return 0
            try:
                request = json.loads(message.decode('utf-8'), parse_constant=_reject_constant)
            except (ValueError, RecursionError):
                if reader.framed:
                    reader.reject(message)
                response = error_response(None, -32700, 'Parse error')
            else:
                response = handle_request(
                    request,
                    bound_rules,
                    max_output_bytes=max_output_bytes,
                )
        except FrameError as exc:
            response = error_response(None, -32600, str(exc))
        except (BrokenPipeError, KeyboardInterrupt):
            if using_real_stdout:
                _silence_broken_stdout()
            return 0
        if response is not None:
            try:
                _write_message(out_stream, response, reader.framed)
            except BrokenPipeError:
                if using_real_stdout:
                    _silence_broken_stdout()
                return 0
            except OSError as exc:
                if exc.errno in (errno.EPIPE, errno.EINVAL):
                    if using_real_stdout:
                        _silence_broken_stdout()
                    return 0
                raise
