import itertools
import json
import os
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import locking
from .disk import Usage
from .report_files import RECLAIM, action_line, cell, paths, reported_action

SKIP_ROWS = 20
NOTE_PATHS = 5
PREVIEWED = 'Reclaim dry run complete for: '
HOSTS_LINE = 'Hosts: '
MANAGED = 'Managed agent-artifact bytes: '
GITHUB_AUTH_HOLD = 'UNIQUE: GitHub access denied. Check gh auth status and Git read access on the controller.'
HELD = {
    GITHUB_AUTH_HOLD: 'verify repository access for the job account and preview again',
    'UNIQUE: unpushed commits or incomplete origin proof': 'push it, or point origin at the repo that has it',
    'IN USE: uncommitted work or stashes': 'commit or discard it',
    'IN USE: work is neither merged nor closed at this head': 'open, merge or close a PR',
    'IN USE: open pull request': 'merge or close the PR',
    'IN USE: active workspace': 'wait for the agent or program to finish',
}


def size(value):
    return f'{value / 1024**3:.2f} GiB ({value} bytes)'


def usage(value):
    return 'unavailable' if value is None else f'{value.percent:.2f}% ({size(value.used)} of {size(value.total)})'


@dataclass
class HostReport:
    name: str
    before: Usage | None = None
    after: Usage | None = None
    actions: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    broad_references: list = field(default_factory=list)
    attention: str = ''
    unlisted: list = field(default_factory=list)
    unlisted_complete: bool = True
    grew: list = field(default_factory=list)
    unreachable: bool = False

    @property
    def would_free(self):
        return sum(row['bytes'] for row in projected(self.actions))

    @property
    def acted_bytes(self):
        return sum(row['bytes'] for row in self.actions if acted(row))


CATEGORIES = {'worktree': 'Completed worktrees', 'clone': 'Redundant clones', 'scratch': 'Scratch and temp',
              'test-output': 'Test and benchmark outputs', 'artifact': 'Archived agent artifacts',
              'rebuild': 'Rebuildable caches', 'dehydrate': 'Archived build artifacts',
              'cold-archive': 'Archived unfinished worktrees'}


def category(row):
    tier = row['tier']
    if tier in ('worktree', 'clone', 'rebuild', 'cold-archive', 'dehydrate'):
        return tier
    if tier == 'archive':
        return row.get('category')


def categories(reports):
    totals = {key: dict(items=0, reclaimable_bytes=0, acted_bytes=0) for key in CATEGORIES}
    for row in (row for report in reports for row in projected(report.actions, include_acted=True)):
        key = category(row)
        if key in totals:
            totals[key]['items'] += 1
            totals[key]['reclaimable_bytes'] += row['bytes']
            totals[key]['acted_bytes'] += row['bytes'] if acted(row) else 0
    for tier in ('rebuild', 'cold-archive', 'dehydrate'):
        if not totals[tier]['items']:
            del totals[tier]
    return totals


def category_table(reports):
    lines = ['## Totals by category', '', '| Category | Items | Reclaimable bytes | Acted bytes |', '| --- | ---: | ---: | ---: |']
    for key, values in sorted(categories(reports).items(), key=lambda pair: -pair[1]['reclaimable_bytes']):
        lines.append(f"| {CATEGORIES[key]} | {values['items']} | {values['reclaimable_bytes']} | {values['acted_bytes']} |")
    return lines + ['']


def would_free(row):
    action = reported_action(row)
    return action.startswith('would ') and action not in ('would quarantine', 'would purge')


def acted(row):
    action = reported_action(row)
    return not action.startswith('would ') and action not in ('skip', 'error', 'report only', 'unreadable',
                                                             'quarantine', 'held in quarantine')


def action_table(lines, rows):
    lines.extend(['', '| Tier | Action | Path | Bytes | Reason |', '| --- | --- | --- | ---: | --- |'])
    lines.extend(map(action_line, rows))


def kept_by_links(rows):
    rows = sorted((row for row in rows if 'linked_outside' in row), key=lambda row: -row['linked_outside']['bytes'])
    if not rows:
        return []
    lines = ['', '### Space kept by links outside a proposal', '',
             'These files also have names outside the proposed path, so removing that path alone keeps their blocks in use. '
             'The scan counted the other names but did not look for them.', '',
             '| Path | Bytes kept | Files | Largest files |', '| --- | ---: | ---: | --- |']
    for row in rows:
        kept = row['linked_outside']
        files = [f"{item['path']}: {item['bytes']} bytes, {item['other_names']} other name{'' if item['other_names'] == 1 else 's'}"
                 for item in kept['largest']]
        if more := kept['files'] - len(files):
            files.append(f'{more} more')
        lines.append(f"| {cell(row['path'])} | {kept['bytes']} | {kept['files']} | {cell('; '.join(files))} |")
    return lines


def note_lines(notes):
    groups = {}
    for note in notes:
        kind = note.split(': ', 1)[0]
        groups.setdefault(kind if kind.endswith(', skipped') else note, []).append(note)
    for kind, group in groups.items():
        if len(group) == 1 or not kind.endswith(', skipped'):
            yield from (f'- Note: {cell(note)}' for note in group)
            continue
        paths = '; '.join(note.partition(': ')[2] for note in group[:NOTE_PATHS])
        first = f', first {NOTE_PATHS}' if len(group) > NOTE_PATHS else ''
        yield f'- Note: {cell(kind)}: {len(group)} paths{first}: {cell(paths)}'


def held(row):
    if row['tier'] in ('worktree', 'cold-archive') and row['action'] == 'skip':
        return next((reason for reason in HELD if row['reason'].startswith(reason)), None)


def needs_person(reports):
    rows = [(report.name, row, reason) for report in reports for row in report.actions if (reason := held(row))]
    full = [f'- {report.name}: {cell(report.attention)}' for report in reports if report.attention]
    if not rows and not full:
        return []
    lines = ['## Needs a person', '', *full]
    if rows:
        lines.extend(['', '| Held because | Worktrees | GiB | To release |', '| --- | ---: | ---: | --- |'])
        for reason, todo in HELD.items():
            matched = [row for _, row, found in rows if found == reason]
            if matched:
                lines.append(f"| {reason} | {len(matched)} | {sum(row['bytes'] for row in matched) / 1024**3:.2f} | {todo} |")
        lines.extend(['', f'Largest {SKIP_ROWS} held:', '', '| Host | Path | GiB | Reason |', '| --- | --- | ---: | --- |'])
        for name, row, _ in sorted(rows, key=lambda item: item[1]['bytes'], reverse=True)[:SKIP_ROWS]:
            lines.append(f"| {cell(name)} | {cell(row['path'])} | {row['bytes'] / 1024**3:.2f} | {cell(row['reason'])} |")
    return lines + ['']


def inside(path, parent):
    parent = parent.rstrip('/\\')
    return path == parent or path.startswith((parent + '/', parent + '\\'))


def outermost(rows, removed=()):
    covered = {row['path'].rstrip('/\\') for _, row in removed}
    for index, row in sorted(rows, key=lambda item: (len(item[1]['path']), -item[0])):
        path = row['path']
        if path in covered or any(path[:separator.start()] in covered for separator in re.finditer(r'[/\\]', path)):
            continue
        covered.add(path.rstrip('/\\'))
        yield index, row


def projected(actions, *, include_acted=False):
    planned = [(index, row) for index, row in enumerate(actions) if would_free(row)]
    if any(row.get('tier') == 'dehydrate' for _, row in planned):
        planned = outermost(planned)
    yield from (row for _, row in planned)
    if include_acted:
        yield from (row for row in actions if acted(row))


HOLD_GROUPS = {
    'recent': ('recent ', 'recently '),
    'active or open': ('in use: active workspace', 'running process', 'open file', 'windows path is open', 'windows file is mapped'),
    'marker or lease': ('.keep-local', 'active lease', 'lease ', 'leased until', 'unreadable .coldcleaner-lease'),
    'GitHub or origin': ('origin ', 'unique: github', 'unique: unpushed', 'invalid github'),
    'repository owner': ('in use: repository owns',),
    'Git state': ('git ', 'unique:', 'in use: uncommitted', 'in use: open pull request', 'in use: work is neither'),
    'links or metadata': ('symlink', 'hard link', 'extended attribute', 'ntfs '),
    'scheduler': ('scheduler ',),
    'package cache': ('package cache',),
    'vanished': ('no longer exists',),
    'protected': ('protected location',),
}


def hold_group(reason):
    text = reason.casefold()
    if ' thread uses ' in text:
        return 'active or open'
    if ' active session lock:' in text or ' active session marker:' in text:
        return 'marker or lease'
    return next((group for group, prefixes in HOLD_GROUPS.items() if text.startswith(prefixes)), 'other')


def overview(actions):
    holds = Counter(hold_group(row['reason']) for row in actions if row['action'] == 'skip')
    inventory = sum(row['bytes'] for row in actions if row['tier'] == 'inventory')
    totals, outside, unknown = {}, dict(items=0, bytes=0), dict(items=0, bytes=0)
    for row in projected(actions):
        key = category(row) or row['tier']
        if row.get('local_policy') == 'outside':
            group = outside
        elif row.get('local_policy') == 'unknown':
            group = unknown
        else:
            group = totals.setdefault(key, dict(category=key, items=0, bytes=0))
        group['items'] += 1
        group['bytes'] += row['bytes']
    top = sorted(totals.values(), key=lambda group: (-group['bytes'], group['category']))[:3]
    return dict(top_categories=top, holds=dict(holds.most_common()), inventory_bytes=inventory,
                outside_local_policy=outside, local_policy_unknown=unknown)


UNREADABLE_STATE = re.compile(r'(?:^|; )IN USE: ([\w ]+) state unreadable, protecting every candidate: ')


def highlights(actions):
    summary = overview(actions)
    if top := summary['top_categories']:
        yield 'Top proposals before approvals and limits — ' + ', '.join(
            f"{group['category']} {group['bytes'] / 1024**3:.2f} GiB ({group['items']})" for group in top)
    for key, label in (('outside_local_policy', 'outside local policy'), ('local_policy_unknown', 'local policy unverified')):
        group = summary[key]
        if group['items']:
            yield f"Excluded from ranking — {group['items']} {label} ({size(group['bytes'])})"
    if holds := summary['holds']:
        yield f"Held {sum(holds.values())} — " + ', '.join(f'{kind} {count}' for kind, count in list(holds.items())[:3])
    if unread := [agents for row in actions if (agents := UNREADABLE_STATE.findall(row.get('reason') or ''))]:
        yield (f"Held as a precaution — {len(unread)}: {', '.join(dict.fromkeys(itertools.chain(*unread)))} state unreadable, "
               'so active use could not be checked. The report gives the error.')
    if summary['inventory_bytes']:
        yield f"Owner-managed state, report only — {size(summary['inventory_bytes'])}"


def remaining(rows, removed, *, held=False):
    for index, row in outermost(rows, removed):
        key = 'allocated_bytes' if 'allocated_bytes' in row and (held or row['action'] == 'skip') else 'bytes'
        gone = sum(item.get(key, item['bytes']) for later, item in removed if later > index and inside(item['path'], row['path']))
        yield row, max(0, row[key] - gone)


def coverage_note(note):
    return 'skip sizes' in note or note.startswith('Unreadable, skipped')


def managed_partial(entry):
    return incomplete(entry) or any(map(coverage_note, entry.notes))


def managed(report):
    rows = [(index, row) for index, row in enumerate(report.actions)
            if row['tier'] in ('worktree', 'clone', 'archive', 'cold-archive', 'dehydrate') and row['reason'] != 'package caches are excluded']
    if not rows and (incomplete(report) or report.after is None or any(row['tier'] == 'execution' for row in report.actions)):
        return dict(bytes=None, coverage='unavailable')
    removed = [(index, row) for index, row in rows if acted(row)]
    pending = ((index, row) for index, row in rows if not acted(row))
    managed = sum(size for _, size in remaining(pending, removed, held=True))
    return dict(bytes=managed, coverage='partial' if managed_partial(report) else 'complete')


def scope(report):
    if report.after is None or 'alert_pct' not in report.attention:
        return []
    sample = managed(report)
    if sample['bytes'] is None:
        return []
    partial = sample['coverage'] == 'partial'
    tail = 'Sizing was incomplete, so part of the rest may also be in scope.' if partial else "The rest is outside Coldcleaner's scope."
    return [f"- Used {report.after.used / 1024**3:.2f} GiB; {'at least ' if partial else ''}{sample['bytes'] / 1024**3:.2f} GiB of it "
            f"is in Coldcleaner's managed scope (listed archive paths, worktrees and clones). {tail}"]


def unlisted(report):
    if not report.unlisted and report.unlisted_complete:
        return []
    lines = ['', '### Large unlisted folders, report only', '',
             'Folders under home or the configured roots that no rule covers. coldcleaner never acts on them; '
             'archive targets and worktrees inside them are left out of these sizes and follow their own rules.']
    if not report.unlisted_complete:
        lines.append('The scan was incomplete (time cap, unreadable folders or a failed probe), so folders may be missing and some sizes are lower bounds.')
    lines.extend(['', '| Path | GiB | Hint |', '| --- | ---: | --- |'])
    for row in report.unlisted:
        gib = f"{'' if row['complete'] else 'at least '}{row['bytes'] / 1024**3:.2f}"
        if row.get('measured'):
            gib += f" (as of {row['measured'][:10]})"
        lines.append(f"| {cell(row['path'])} | {gib} | {cell(row['hint'])} |")
    if report.grew:
        lines.extend(['', '### Grew since the last scan, report only', '',
                      '| Path | Grew GiB | Now GiB | Last measured |', '| --- | ---: | ---: | --- |'])
        for row in report.grew:
            lines.append(f"| {cell(row['path'])} | {(row['bytes'] - row['before']) / 1024**3:.2f} | "
                         f"{row['bytes'] / 1024**3:.2f} | {row['since']} |")
    return lines


def held_state(path):
    state = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(state, dict):
        raise ValueError(f'{path} is malformed')
    result = {}
    for name, value in state.items():
        if not (isinstance(value, dict) and isinstance(value.get('started'), str) and isinstance(value.get('paths'), list)
                and all(isinstance(item, str) for item in value['paths'])):
            raise ValueError(f'{path} is malformed')
        started = datetime.fromisoformat(value['started'])
        if started.tzinfo is None:
            raise ValueError(f'{path} is malformed')
        result[name] = started, set(value['paths'])
    return result


def incomplete(entry):
    return bool(entry.errors) or any(row['action'] == 'error' or row.get('reason') == GITHUB_AUTH_HOLD for row in entry.actions)


def append_attention(note, report_path, parts):
    now = datetime.now(timezone.utc)
    Path(note).parent.mkdir(parents=True, exist_ok=True)
    with Path(note).open('a', encoding='utf-8') as stream:
        stream.write(f"\n### {now:%Y-%m-%d} · coldcleaner\nATTENTION coldcleaner at {now:%Y-%m-%dT%H:%MZ}: "
                     f"{'; '.join(parts)}. Report: {report_path}\n")


def announce(reports, directory, note, report_path, started, *, preview=False):
    directory = Path(directory)
    parts = [f'{entry.name}: {entry.attention}' for entry in reports if entry.attention]
    if preview and not parts:
        return
    with (directory / 'reclaim-actions.lock').open('a') as lock:
        locking.lock(lock)
        if preview:
            append_attention(note, report_path, parts)
            return
        current = {entry.name: {row['path'] for row in entry.actions if held(row)} for entry in reports}
        state = directory / 'held.json'
        previous = held_state(state)
        fresh = [entry for entry in reports if entry.name not in previous or previous[entry.name][0] <= started]
        new = sum(len(current[entry.name] - previous.get(entry.name, (started, set()))[1]) for entry in fresh)
        if new:
            parts.append(f'{new} new held worktrees ({sum(map(len, current.values()))} held)')
        if parts:
            append_attention(note, report_path, parts)
        for entry in fresh:
            kept = previous.get(entry.name, (started, set()))[1] if incomplete(entry) else set()
            previous[entry.name] = started, current[entry.name] | kept
        temporary = state.with_suffix(f'.{os.getpid()}.tmp')
        temporary.write_text(json.dumps({name: dict(started=at.isoformat(), paths=sorted(paths))
                                         for name, (at, paths) in previous.items()}), encoding='utf-8')
        temporary.replace(state)


SIZES = ('Sizes: proposed and completed removals, and their totals, count the disk space that removing each path alone releases. '
         'Skipped, held, quarantined and report-only items, and managed bytes, count all space allocated to the path. '
         'Windows sizes are estimated from logical file sizes. Snapshots and shared extents can still keep space in use.')


def render(reports, apply=False, code=None, manual_notes=(), rules_sha256=None, reclaim=False, footer=()):
    now = datetime.now(timezone.utc)
    lines = [f'# coldcleaner {now:%Y-%m-%d %H:%M:%S} UTC', '',
             f'Mode: {"apply, limited to live tiers" if apply else "dry run"}.', '', SIZES, '']
    previewed = [entry.name for entry in reports if not managed_partial(entry)]
    if reports and (reclaim or len(reports) > 1):
        lines[2:2] = [f"{HOSTS_LINE}{', '.join(entry.name for entry in reports)}", '']
    if reclaim and not apply and previewed:
        lines[2:2] = [f"{PREVIEWED}{', '.join(previewed)}", '']
    if reclaim:
        lines[2:2] = [RECLAIM, '']
    if rules_sha256:
        lines[2:2] = [f'Rules: sha256 {rules_sha256}', '']
    if code:
        lines[2:2] = [f'Code: {code}', '']
    if reclaim:
        lines.extend(category_table(reports))
    lines.extend(needs_person(reports))
    for report in reports:
        lines.extend([f'## {report.name}', '', f'Before: {usage(report.before)}', '',
                      f'After: {usage(report.after)}', '', f'Would free: {size(report.would_free)}', ''])
        if apply:
            lines.extend([f'Acted on: {size(report.acted_bytes)}', ''])
        if report.attention:
            lines.append(f'- ATTENTION: {cell(report.attention)}')
        if reclaim:
            sample = managed(report)
            observed = 'unavailable' if sample['bytes'] is None else f"{size(sample['bytes'])}; coverage {sample['coverage']}"
            lines.extend([MANAGED + observed, ''])
            lines.extend('- ' + cell(line) for line in highlights(report.actions))
        else:
            lines.extend(scope(report))
        lines.extend(f'- {cell(error)}' for error in report.errors)
        lines.extend(note_lines(report.notes))
        if report.broad_references:
            lines.extend(['', 'Broad scheduler references, equality only: '
                          + ', '.join(map(cell, report.broad_references)), ''])
        skips = [row for row in report.actions if row['action'] == 'skip']
        action_table(lines, [row for row in report.actions if row['action'] != 'skip'])
        lines.extend(kept_by_links(report.actions))
        lines.extend(['', f'### Skipped: {len(skips)}', '', '| Reason | Count | Bytes |', '| --- | ---: | ---: |'])
        reasons, sizes = Counter(), Counter()
        for row in skips:
            reasons[row['reason']] += 1
            sizes[row['reason']] += row['bytes']
        for reason, count in reasons.most_common(SKIP_ROWS):
            lines.append(f"| {cell(reason)} | {count} | {sizes[reason]} |")
        if len(reasons) > SKIP_ROWS:
            rest = reasons.most_common()[SKIP_ROWS:]
            lines.append(f"| Other reasons | {sum(count for _, count in rest)} | {sum(sizes[key] for key, _ in rest)} |")
        lines.extend(['', f'Largest {SKIP_ROWS} skipped:'])
        action_table(lines, sorted(skips, key=lambda row: row['bytes'], reverse=True)[:SKIP_ROWS])
        lines.extend(unlisted(report))
        lines.append('')
    lines.extend(footer)
    if manual_notes:
        lines.extend(['## Manual fixes, report only', '', *(f'- {note}' for note in manual_notes), ''])
    return '\n'.join(lines)


def write(reports, directory, apply=False, code=None, manual_notes=(), rules_sha256=None, reclaim=False, footer=()):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f'{datetime.now(timezone.utc):%Y-%m-%d-%H%M%S-%f}-{uuid.uuid4().hex}.md'
    temporary = path.with_suffix(f'.{os.getpid()}.tmp')
    try:
        temporary.write_text(render(reports, apply, code, manual_notes, rules_sha256, reclaim, footer), encoding='utf-8', errors='backslashreplace')
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def dry_run_hosts(path, rules_sha256=None, *, strict=False):
    try:
        text = Path(path).read_text(encoding='utf-8', errors='replace')
    except OSError:
        if strict:
            raise
        return set()
    lines = list(itertools.takewhile(lambda line: not line.startswith('## '), text.split('\n')))
    if not any(line.startswith('Mode: dry run.') for line in lines):
        return set()
    if rules_sha256 is not None and f'Rules: sha256 {rules_sha256}' not in lines:
        return set()
    return {name for line in lines if line.startswith(PREVIEWED) for name in line.removeprefix(PREVIEWED).split(', ')}


def total_bytes(lines, label):
    found = [int(match.group(1)) for line in lines if (match := re.fullmatch(rf'{label}: .*\((\d+) bytes\)', line))]
    return sum(found) if found else None


def total(lines, label):
    found = total_bytes(lines, label)
    return size(found) if found is not None else None


def _unreadable_summary(path, error):
    return dict(
        path=str(path),
        readable=False,
        error=str(error),
        written=None,
        mode=None,
        rules_sha256=None,
        would_free_bytes=None,
        acted_bytes=None,
        hosts=0,
        actions=0,
        skipped=0,
        attention=0,
    )


def _split_lines(text):
    normalized = text.replace('\r\n', '\n')
    if normalized.endswith('\n'):
        normalized = normalized[:-1]
    return normalized.split('\n') if normalized else []


def summarize_data(path):
    try:
        text = Path(path).read_text(encoding='utf-8')
    except (OSError, UnicodeDecodeError) as exc:
        return _unreadable_summary(path, exc)
    if not text:
        return _unreadable_summary(path, 'report file is empty')
    if not text.endswith('\n'):
        return _unreadable_summary(path, 'report file is truncated (missing trailing newline)')
    lines = _split_lines(text)
    if not lines:
        return _unreadable_summary(path, 'report file is empty')
    written_match = re.fullmatch(r'# coldcleaner (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC)', lines[0])
    if not written_match:
        return _unreadable_summary(path, 'missing or invalid coldcleaner report header')
    written_str = written_match.group(1)
    try:
        datetime.strptime(written_str, '%Y-%m-%d %H:%M:%S UTC')
    except ValueError:
        return _unreadable_summary(path, 'invalid coldcleaner report timestamp')
    header = list(itertools.takewhile(lambda line: not line.startswith('## '), lines))
    raw_mode = next(
        (m.group(1) for line in header if (m := re.fullmatch(r'Mode: (apply(?:, limited to live tiers)?|dry run)\.(?: .*\.)?', line))),
        None,
    )
    if raw_mode is None:
        return _unreadable_summary(path, 'missing or truncated coldcleaner report mode')
    mode = 'apply' if raw_mode.startswith('apply') else 'dry-run'
    rules_sha256 = next((m.group(1) for line in header if (m := re.fullmatch(r'Rules: sha256 ([0-9a-f]{64})', line))), None)
    declared_hosts = [
        name for line in header if line.startswith(HOSTS_LINE)
        for name in line.removeprefix(HOSTS_LINE).split(', ') if name
    ]
    previewed_hosts = {
        name for line in header if line.startswith(PREVIEWED)
        for name in line.removeprefix(PREVIEWED).split(', ') if name
    }

    special_headings = {
        'Totals by category', 'Needs a person', 'Metrics',
        'Collection failures', 'Manual fixes, report only',
    }
    host_names = []
    referenced_hosts = set()
    action_count = 0
    skipped_count = 0
    attention_count = 0
    current_host = None
    in_action_table = False
    section = None
    metrics_seen = False
    metrics_has_sep = False
    metrics_has_row = False
    metrics_unavailable = False
    category_seen = False
    category_has_sep = False
    category_has_row = False
    cat_items = 0
    cat_reclaimable_bytes = 0
    cat_acted_bytes = 0
    in_largest_held = False
    in_largest_held_table = False

    def _finish_host(state):
        if state is None:
            return None
        if not (state['before'] and state['after'] and state['would_free']
                and state['skipped'] and state['largest_table']):
            return f"report file is truncated (incomplete host section: {state['name']})"
        return None

    for line in lines:
        if line.startswith('|') and not line.endswith('|'):
            return _unreadable_summary(path, 'report file is truncated (incomplete table row)')
        if line.startswith('## '):
            if problem := _finish_host(current_host):
                return _unreadable_summary(path, problem)
            current_host = None
            in_action_table = False
            in_largest_held = False
            in_largest_held_table = False
            heading = line[3:]
            if not heading:
                return _unreadable_summary(path, 'report file is truncated (empty section heading)')
            if heading in special_headings:
                section = heading
                if heading == 'Metrics':
                    metrics_seen = True
                elif heading == 'Totals by category':
                    category_seen = True
            else:
                section = 'host'
                host_names.append(heading)
                current_host = dict(
                    name=heading,
                    before=False,
                    after=False,
                    would_free=False,
                    skipped=False,
                    largest_header=False,
                    largest_table=False,
                )
            continue
        if section == 'Metrics':
            if line.startswith('Metrics unavailable: '):
                metrics_unavailable = True
            elif line.startswith('| --- |'):
                metrics_has_sep = True
            elif metrics_has_sep and line.startswith('| '):
                metrics_has_row = True
            continue
        if section == 'Totals by category':
            if line.startswith('| --- |'):
                category_has_sep = True
            elif category_has_sep and line.startswith('| '):
                match = re.fullmatch(r'\| [^|]+ \| (\d+) \| (\d+) \| (\d+) \|', line)
                if not match:
                    return _unreadable_summary(path, 'report file is truncated (invalid category totals row)')
                category_has_row = True
                cat_items += int(match.group(1))
                cat_reclaimable_bytes += int(match.group(2))
                cat_acted_bytes += int(match.group(3))
            continue
        if section == 'Needs a person':
            if match := re.match(r'- ([^:]+): ', line):
                referenced_hosts.add(match.group(1))
            elif re.fullmatch(r'Largest \d+ held:', line):
                in_largest_held = True
                in_largest_held_table = False
            elif in_largest_held and line.startswith('| --- |'):
                in_largest_held_table = True
            elif in_largest_held_table and line.startswith('| '):
                parts = line.split(' | ')
                if len(parts) >= 4 and parts[0].startswith('| '):
                    referenced_hosts.add(parts[0][2:])
            continue
        if current_host is None:
            continue
        if line.startswith('Before: '):
            if line == 'Before: unavailable' or re.fullmatch(r'Before: [\d.]+% \(.*\d+ bytes\)\)', line):
                current_host['before'] = True
            else:
                return _unreadable_summary(path, 'report file is truncated (invalid Before line)')
        elif line.startswith('After: '):
            if line == 'After: unavailable' or re.fullmatch(r'After: [\d.]+% \(.*\d+ bytes\)\)', line):
                current_host['after'] = True
            else:
                return _unreadable_summary(path, 'report file is truncated (invalid After line)')
        elif line.startswith('Would free: '):
            if re.fullmatch(r'Would free: .*\((\d+) bytes\)', line):
                current_host['would_free'] = True
            else:
                return _unreadable_summary(path, 'report file is truncated (invalid Would free line)')
        elif line.startswith('Acted on: '):
            if not re.fullmatch(r'Acted on: .*\((\d+) bytes\)', line):
                return _unreadable_summary(path, 'report file is truncated (invalid Acted on line)')
        elif line.startswith('- ATTENTION: '):
            attention_count += 1
        elif line == '| --- | --- | --- | ---: | --- |':
            if current_host['largest_header']:
                current_host['largest_table'] = True
            elif not current_host['skipped']:
                in_action_table = True
        elif match := re.fullmatch(r'### Skipped: (\d+)', line):
            skipped_count += int(match.group(1))
            current_host['skipped'] = True
            in_action_table = False
        elif re.fullmatch(r'Largest \d+ skipped:', line):
            current_host['largest_header'] = True
            in_action_table = False
        elif line.startswith('### '):
            in_action_table = False
        elif in_action_table:
            if line.startswith('| '):
                action_count += 1
            else:
                in_action_table = False

    if problem := _finish_host(current_host):
        return _unreadable_summary(path, problem)
    would_free_total = total_bytes(lines, 'Would free')
    acted_total = total_bytes(lines, 'Acted on')
    if category_seen:
        if not (category_has_sep and category_has_row):
            return _unreadable_summary(path, 'report file is truncated (incomplete category totals table)')
        if (
            cat_items > action_count
            or cat_acted_bytes > (acted_total or 0)
            or cat_reclaimable_bytes > (would_free_total or 0) + (acted_total or 0)
        ):
            return _unreadable_summary(path, 'report file is truncated (category totals exceed host sections)')
    if metrics_seen and not (metrics_unavailable or (metrics_has_sep and metrics_has_row)):
        return _unreadable_summary(path, 'report file is truncated (incomplete metrics table)')
    if not host_names and not metrics_seen:
        return _unreadable_summary(path, 'report file is truncated (missing report body)')
    expected_hosts = set(declared_hosts) | previewed_hosts | referenced_hosts
    missing_hosts = sorted(expected_hosts - set(host_names))
    if missing_hosts:
        return _unreadable_summary(
            path,
            f"report file is truncated (missing host section(s): {', '.join(missing_hosts)})",
        )
    # Note: legacy reports written before the `Hosts:` header existed and without an
    # optional `footer=` cannot distinguish a clean inter-host boundary cut of a
    # zero-finding trailing host from a valid single-host legacy report; all other
    # structural checks (header, mode, host sections, category totals, previewed/
    # referenced hosts, and trailing newline) remain strictly enforced.

    return dict(
        path=str(path),
        readable=True,
        written=written_str,
        mode=mode,
        rules_sha256=rules_sha256,
        would_free_bytes=would_free_total,
        acted_bytes=acted_total,
        hosts=len(host_names),
        actions=action_count,
        skipped=skipped_count,
        attention=attention_count,
    )


def summarize(path):
    try:
        lines = _split_lines(Path(path).read_text(encoding='utf-8', errors='replace'))
    except OSError:
        return ['  Could not read this report.']
    written = re.fullmatch(r'# coldcleaner (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC)', lines[0]) if lines else None
    mode = next((m.group(1) for line in lines if (m := re.match(r'Mode: (apply|dry run)\b', line))), None)
    parts = [('Written', written and written.group(1)), ('Mode', mode),
             ('Would free', total(lines, 'Would free')), ('Acted on', total(lines, 'Acted on'))]
    return [f'  {label}: {value}' for label, value in parts if value]
