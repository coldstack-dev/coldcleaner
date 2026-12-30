import json
import os
import re
import stat
from contextlib import ExitStack
from typing import NamedTuple

from . import reclaim, regular_file, report, report_files, rules
from .verify_archives import HOST_NAME, _directory, _finite_float, _invalid_json, _json_object

MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_ITEM_BYTES = 2**63 - 1
DEFAULT_LIMIT = 50
ITEM_LISTS = ('added', 'grown', 'removed')
REDACTED = '<redacted>'
PLAN_CATEGORIES = rules.ALL_TIERS
SUMMARY_CATEGORIES = (*report.CATEGORIES, 'archive')
SUMMARY_FIELDS = dict(errors=list, categories=dict, hosts=list)
HOST_FIELDS = dict(name=str, managed_artifacts=dict, errors=list, notes=list, actions=list, unlisted=list, grew=list)
LABEL_PART = re.compile(r'\.?[A-Za-z0-9_][A-Za-z0-9_.+-]*')
SECRET = re.compile(r'(?<![A-Za-z0-9])(?:gh[opsur]_|github_pat_|glpat-|sk-|xox[a-z]-|npm_|pypi-|AKIA|ASIA|AIza|eyJ)'
                    r'[A-Za-z0-9_-]{8}|[A-Za-z0-9]{32}')


class ReportDiffError(ValueError):
    pass


class SelectionError(ReportDiffError):
    pass


class Key(NamedTuple):
    host: str
    tier: str
    category: str
    path: str


class Item(NamedTuple):
    id: str | None
    bytes: int


def label(value):
    parts = value.split('/')
    if any(not LABEL_PART.fullmatch(part) or part.lower() in ('home', 'users')
           or SECRET.search(part) and not re.fullmatch(report_files.PLAN_FILENAME, part) for part in parts):
        return REDACTED
    return value


def confined_parts(name):
    parts = name.split('/')
    if name.startswith('~') or any(char in name for char in '\\:\0') or any(part in ('', '.', '..') for part in parts):
        raise SelectionError('base and target must be relative paths inside the report directory')
    return parts


def _path_parts(name):
    return ['/' if name.startswith('/') else '.', *(part for part in name.split('/') if part not in ('', '.'))]


def _file_parts(name):
    if name.split('/')[-1] in ('', '.', '..'):
        raise SelectionError('BASE and TARGET must name regular files')
    return _path_parts(name)


def _walk(stack, parts, directory=None):
    if parts[:1] == ['/'] and len(parts) > 1:
        top = '/' + parts[1]
        info = os.lstat(top)
        if stat.S_ISLNK(info.st_mode) and info.st_uid == 0:
            parts = _path_parts('/' + os.readlink(top)) + parts[2:]
    for part in parts:
        directory = stack.enter_context(_directory(part, directory, getattr(os, 'O_PATH', os.O_RDONLY)))
    return directory


def _read(parts, directory, which):
    with ExitStack() as stack:
        try:
            directory = _walk(stack, parts[:-1], directory)
            stream = stack.enter_context(regular_file.open_at(parts[-1], directory))
        except (OSError, ValueError):
            raise SelectionError(f'{which} report must be a readable regular file with no symlinks in its path') from None
        try:
            return json.loads(regular_file.read_bounded(stream, MAX_REPORT_BYTES).decode('utf-8'),
                              parse_constant=_invalid_json, parse_float=_finite_float, object_pairs_hook=_json_object)
        except (OSError, ValueError, RecursionError):
            raise ReportDiffError(f'{which} report is unreadable, invalid JSON or larger than {MAX_REPORT_BYTES} bytes') from None


def _has_fields(value, fields):
    return isinstance(value, dict) and all(isinstance(value.get(key), kind) for key, kind in fields.items())


def _plan_rows(data):
    items = data['items']
    if (data.keys() <= {'rules_sha256', 'items'} and isinstance(data.get('rules_sha256'), str | None)
            and reclaim.valid_plan_items(items) and len({item['id'] for item in items}) == len(items)):
        return [(item['host'], item['tier'], item) for item in items]


def _summary_rows(data):
    if (type(data.get('schema_version')) is not int or data['schema_version'] != 1
            or data.get('mode') != 'dry-run' or data.get('status') not in ('ok', 'attention')
            or not _has_fields(data, SUMMARY_FIELDS)
            or not all(_has_fields(host, HOST_FIELDS) for host in data['hosts'])):
        return None
    actions = [(host['name'], row) for host in data['hosts'] for row in host['actions']]
    if not all(_has_fields(row, dict(action=str, tier=str, path=str)) for _, row in actions):
        return None
    rows = [(name, row) for name, row in actions if report.would_free(row)]
    return [(name, report.category(row) or row['tier'], row) for name, row in rows]


def _parse(data, which):
    if isinstance(data, dict) and 'items' in data:
        rows, categories = _plan_rows(data), PLAN_CATEGORIES
    else:
        rows, categories = _summary_rows(data) if isinstance(data, dict) else None, SUMMARY_CATEGORIES
    invalid = ReportDiffError(f'{which} report is not a valid Coldcleaner plan or dry-run summary')
    if rows is None:
        raise invalid
    items = {}
    for host, category, row in rows:
        ident, size = row.get('id'), row.get('bytes')
        if (not HOST_NAME.fullmatch(host) or row['tier'] not in rules.ALL_TIERS or category not in categories
                or type(size) is not int or not 0 <= size <= MAX_ITEM_BYTES
                or ident is not None and not (isinstance(ident, str) and reclaim.ITEM_ID.fullmatch(ident))):
            raise invalid
        key = Key(host, row['tier'], category, row['path'])
        known = items.get(key, Item(None, 0))
        items[key] = Item(min(filter(None, (known.id, ident)), default=None), known.bytes + size)
    return categories, items


def _latest(directory):
    try:
        with _directory('.', directory) as listing:
            names = sorted(name for name in os.listdir(listing) if re.fullmatch(report_files.PLAN_FILENAME, name))
    except OSError:
        raise SelectionError('report directory could not be read') from None
    if len(names) < 2:
        raise ReportDiffError('report directory needs at least two saved plans')
    return names[-2:]


def _diff(base, target, min_growth_bytes, limit):
    def size(items, key):
        return items[key].bytes if key in items else 0

    def growth(key):
        return size(target, key) - size(base, key)

    def ranked(keys):
        return sorted(keys, key=lambda key: (-abs(growth(key)), key))

    def rows(keys, sizes):
        return [dict(id=(target.get(key) or base[key]).id, host=label(key.host), category=key.category,
                     path=label(key.path), **sizes(key)) for key in keys[:limit]]

    added = ranked(target.keys() - base.keys())
    removed = ranked(base.keys() - target.keys())
    grown = ranked(key for key in base.keys() & target.keys() if growth(key) >= max(1, min_growth_bytes))
    totals = [sum(item.bytes for item in items.values()) for items in (base, target)]
    categories = {}
    for field, items in (('base_bytes', base), ('target_bytes', target)):
        for key, item in items.items():
            categories.setdefault(key.category, dict(base_bytes=0, target_bytes=0))[field] += item.bytes
    return dict(
        base_total_bytes=totals[0], target_total_bytes=totals[1], delta_bytes=totals[1] - totals[0],
        base_item_count=len(base), target_item_count=len(target), delta_item_count=len(target) - len(base),
        categories={name: dict(sizes, delta_bytes=sizes['target_bytes'] - sizes['base_bytes'])
                    for name, sizes in sorted(categories.items())},
        added_count=len(added), added_bytes=sum(map(growth, added)),
        removed_count=len(removed), removed_bytes=-sum(map(growth, removed)),
        grown_count=len(grown), grown_bytes=sum(map(growth, grown)),
        added=rows(added, lambda key: dict(bytes=target[key].bytes)),
        removed=rows(removed, lambda key: dict(bytes=base[key].bytes)),
        grown=rows(grown, lambda key: dict(base_bytes=base[key].bytes, target_bytes=target[key].bytes,
                                           delta_bytes=growth(key))),
        truncated=max(len(added), len(removed), len(grown)) > limit)


def compare(base=None, target=None, *, report_dir=None, category=None, min_growth_bytes=0, limit=DEFAULT_LIMIT):
    if limit < 1:
        raise SelectionError('limit must be a positive integer')
    if os.open not in os.supports_dir_fd or not hasattr(os, 'O_NOFOLLOW'):
        raise ReportDiffError('report comparison requires a POSIX controller')
    with ExitStack() as stack:
        directory = None
        if report_dir is not None:
            try:
                directory = _walk(stack, _path_parts(os.fspath(report_dir)))
            except (OSError, ValueError):
                raise SelectionError('report directory could not be opened as a directory '
                                     'with no symlinks in its path') from None
        names = (base, target) if base is not None else _latest(directory)
        split = _file_parts if directory is None else confined_parts
        loaded = [_parse(_read(split(name), directory, which), which)
                  for which, name in zip(('base', 'target'), names)]
    (categories, before), (target_categories, after) = loaded
    if categories != target_categories:
        raise SelectionError('compare two plans or two dry-run summaries, not one of each')
    if category is not None:
        if category not in categories:
            raise SelectionError('category for these reports must be one of: ' + ', '.join(categories))
        before, after = ({key: item for key, item in items.items() if key.category == category}
                         for items in (before, after))
    return dict(base=label(names[0]), target=label(names[1]), **_diff(before, after, min_growth_bytes, limit))


def render(result):
    lines = [f"{result['base']} -> {result['target']}",
             f"Reclaimable: {result['base_total_bytes']} -> {result['target_total_bytes']} bytes ({result['delta_bytes']:+})",
             f"Items: {result['base_item_count']} -> {result['target_item_count']} ({result['delta_item_count']:+})"]
    lines += [f"{name}: {sizes['base_bytes']} -> {sizes['target_bytes']} bytes ({sizes['delta_bytes']:+})"
              for name, sizes in result['categories'].items()]
    for kind in ITEM_LISTS:
        rows = result[kind]
        lines.append(f"{kind.capitalize()}: {result[kind + '_count']} items, {result[kind + '_bytes']} bytes")
        lines += [f"  {row['id'] or '-'} {row['host']} {row['category']} {row['path']}: "
                  f"{row['delta_bytes'] if kind == 'grown' else row['bytes']} bytes" for row in rows]
        if len(rows) < result[kind + '_count']:
            lines.append(f"  {result[kind + '_count'] - len(rows)} more omitted")
    return '\n'.join(lines)
