import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import fleet, metrics, reclaim, report, report_files, top

AGES = ((7, 'under 7 days'), (30, '7 to 29 days'), (90, '30 to 89 days'), (None, '90 days or more'))
SHOWN = 10
NO_ITEMS = 'No candidates in complete dry-run plans for the selected hosts and rules.'


def hold(row):
    if row['tier'] not in ('worktree', 'cold-archive') or row['action'] not in ('skip', 'would archive abandoned worktree'):
        return None
    text = row['reason'].removeprefix('ABANDONED: ')
    return next((reason for reason in report.HELD if text.startswith(reason)), None)


def held(config, hosts, now=None):
    now = now or datetime.now(timezone.utc)
    first = {}
    for row in metrics.actions(config['report_dir']):
        key = row['host'], row['path']
        first[key] = min(row['at'], first.get(key, row['at']))
    items = []
    for host, entry in fleet.read_snapshot(config['report_dir']).items():
        if host not in hosts:
            continue
        scanned = metrics.timestamp(entry['scanned'], fleet.SNAPSHOT)
        for row in entry['rows']:
            if reason := hold(row):
                since = min(first.get((host, row['path']), scanned), scanned)
                items.append(dict(host=host, path=row['path'], bytes=row.get('allocated_bytes', row['bytes']), reason=reason,
                                  repo=top.attribution(row)[0], age=(now - since).days))
    return sorted(items, key=lambda item: (-item['age'], -item['bytes'], item['host'], item['path']))


def bucket(age):
    return next(label for limit, label in AGES if limit is None or age < limit)


def group(items, key):
    found = defaultdict(lambda: [0, 0])
    for item in items:
        found[key(item)][0] += 1
        found[key(item)][1] += item['bytes']
    return found


def summary(items):
    if not items:
        return ['No held worktrees in the latest scans.']
    gib = lambda value: f'{value / 1024**3:.2f} GiB'
    lines = [f"Held worktrees: {len(items)} ({gib(sum(item['bytes'] for item in items))}); "
             'age is days since coldcleaner first logged the path', '', 'By reason:']
    reasons = group(items, lambda item: item['reason'])
    lines += [f'  {count:>5}  {gib(size):>11}  {reason} (to release: {report.HELD[reason]})'
              for reason, (count, size) in sorted(reasons.items(), key=lambda pair: -pair[1][1])]
    lines += ['', f'By repo (largest {SHOWN}):']
    repos = sorted(group(items, lambda item: item['repo']).items(), key=lambda pair: -pair[1][1])
    lines += [f'  {count:>5}  {gib(size):>11}  {repo}' for repo, (count, size) in repos[:SHOWN]]
    lines += ['', 'By age:']
    ages = group(items, lambda item: bucket(item['age']))
    lines += [f'  {ages[label][0]:>5}  {gib(ages[label][1]):>11}  {label}' for _, label in AGES if label in ages]
    lines += ['', f'Oldest {SHOWN}:']
    lines += [f"  {item['age']:>4}d  {gib(item['bytes']):>11}  {item['host']}  {report.cell(item['path'])}  {item['reason']}"
              for item in items[:SHOWN]]
    return lines


def plan_items(config, hosts=None):
    directory = Path(config['report_dir'])
    plans = sorted((path for path in directory.glob('*.plan.json') if re.fullmatch(report_files.PLAN_FILENAME, path.name)),
                   reverse=True)
    covered = set()
    for plan in plans:
        found = report.dry_run_hosts(Path(str(plan).removesuffix('.plan.json') + '.md'), config['rules_sha256']) - covered
        if hosts is not None:
            found &= hosts
        if not found:
            continue
        covered |= found
        for item in reclaim.read_plan(plan, config['rules_sha256']):
            if item['host'] in found:
                yield dict(item, plan=plan)


def abandoned(config, items, days):
    ages = {(item['host'], item['path']): item['age'] for item in items}
    return [dict(item, age=ages[item['host'], item['path']]) for item in plan_items(config)
            if item['tier'] in ('worktree', 'cold-archive') and item['approval'] and item['reason'].startswith('ABANDONED: ')
            and ages.get((item['host'], item['path']), -1) >= days]


def rebuildable(config, hosts):
    items = sorted((item for item in plan_items(config, hosts) if item['tier'] in ('rebuild', 'dehydrate')),
                   key=lambda item: -item['bytes'])
    if not items:
        return []
    lines = []
    for tier in ('rebuild', 'dehydrate'):
        group = [item for item in items if item['tier'] == tier]
        if not group:
            continue
        policy = ('deleted without a NAS copy once approved' if tier == 'rebuild'
                  else 'dehydrate requires a verified archive and approval')
        lines.append(f"Rebuildable caches awaiting approval: {len(group)} ({sum(item['bytes'] for item in group) / 1024**3:.2f} GiB), "
                     f'{policy}; largest {SHOWN}:')
        lines.extend(f"  {item['id']}  {item['bytes'] / 1024**3:>8.2f} GiB  {item['host']}  {report.cell(item['path'])}"
                     for item in group[:SHOWN])
        if tier == 'dehydrate' and tier not in config['live']:
            lines.append('Preview only. Enable dehydrate with verified storage and run a fresh preview before approval.')
        else:
            lines.append('Approve with: coldcleaner approve PLAN <ids>; the next reclaim --apply rechecks and deletes each one.')
    return lines


def archive(config, chosen, apply):
    if not chosen:
        return ['No abandoned worktrees in the current-rules plans match.'], 0
    preview, lines = [], []
    plans = defaultdict(list)
    for item in chosen:
        line = f"  {item['id']}  {item['age']:>4}d  {item['bytes'] / 1024**3:.2f} GiB  {item['host']}  {report.cell(item['path'])}"
        if item['tier'] not in config['live']:
            preview.append(f"{line}  ({item['tier']} disabled)")
        else:
            lines.append(line)
            plans[item['plan']].append(item['id'])
    if preview:
        preview.insert(0, 'Preview only. Enable the tier with verified storage and run a fresh preview before approval.')
    if not lines:
        return preview, 0
    if not apply:
        return [*preview, f'Would approve {len(lines)} abandoned worktrees for a verified NAS bundle:', *lines,
                'Dry run. Rerun with --apply to approve them.'], 0
    approved = [ident for plan, ids in plans.items() for ident in reclaim.approve(config['report_dir'], plan, ids)]
    return [*preview, f'Approved {len(approved)} abandoned worktrees:', *lines,
            'The next reclaim --apply rechecks each one, copies its whole tree and head.bundle to the NAS, '
            'verifies the copy, then removes it.'], len(approved)


def review_items(config, hosts, days):
    names = {host.name for host in hosts}
    items = plan_items(config, names) if days is None else (
        item for item in abandoned(config, held(config, names), days) if item['host'] in names)
    rows = []
    for item in items:
        tier, reason = item['tier'], item['reason']
        abandoned_work = tier in ('worktree', 'cold-archive') and reason.startswith('ABANDONED: ')
        git_proof = 'See the abandonment reason' if abandoned_work else (
            'Head published and merged or closed' if tier in ('worktree', 'clone') else 'See scan reason')
        if tier == 'rebuild':
            archive_status = 'Rebuildable cache. No NAS copy planned.'
        elif tier == 'archive' and config.get('archive_before_delete', 'on') == 'off':
            archive_status = 'Local quarantine planned'
        elif config.get('archive_before_delete', 'on') == 'off':
            archive_status = 'Archive disabled by the rules'
        elif config.get('backup_copy_check', 'on') == 'off':
            archive_status = 'Copy checks disabled by the rules'
        elif tier == 'worktree' and not abandoned_work:
            archive_status = 'Verified copy required for ignored files, agent worktrees or unique reflog history'
        else:
            archive_status = 'Verified NAS copy required before removal'
        live = tier in config['live']
        rows.append(dict(item, live=live, can_approve=item['approval'] and live, git_proof=git_proof,
                         archive_status=archive_status, protection='Hold, lease and session checks passed at scan time.'))
    return rows


def review_summary(row):
    approval = ('Approval required' if row['can_approve'] else
                'This tier is disabled' if not row['live'] else 'Approval is optional under the current rules')
    return '\n'.join((
        f"{ascii(row['host'])} {row['tier']} {ascii(row['path'])} ({report.size(row['bytes'])}) [{row['id']}]",
        f"Git proof: {row['git_proof']}",
        f"Archive: {row['archive_status']}",
        row['protection'],
        f"{approval}. Scan reason: {ascii(row['reason'])}",
    ))


def review(config, selected, rows, apply):
    hosts = {host.name: host for host in selected}
    if not rows:
        print(NO_ITEMS)
    if not apply and rows:
        print('Preview only. Add --apply to save individual approvals and holds.')
    for row in rows:
        print(review_summary(row))
        try:
            actions = 'skip [s] / quit [q]'
            if apply:
                actions = ('approve [a] / ' if row['can_approve'] else '') + 'keep [k] / lease [l] / ' + actions
            while True:
                answer = input(actions + ' [s] ').strip().lower()
                if answer in ('q', 'quit'):
                    return
                if answer in ('', 's', 'skip'):
                    break
                if apply and row['can_approve'] and answer in ('a', 'approve'):
                    expected = {key: row[key] for key in reclaim.PLAN_KEYS}
                    reclaim.approve(config['report_dir'], row['plan'], [row['id']],
                                    expected=expected, rules_sha256=config['rules_sha256'])
                    print('Approved for the next reclaim --apply after safety rechecks.')
                    break
                if apply and answer in ('k', 'keep', 'l', 'lease'):
                    try:
                        hold_item(hosts[row['host']], row['path'], answer)
                    except (ValueError, RuntimeError) as exc:
                        print(f'Could not save hold. {ascii(str(exc))}')
                        continue
                    break
                print('Choose one of the displayed actions.')
        except (EOFError, KeyboardInterrupt):
            print()
            return


def hold_item(host, path, answer):
    if answer in ('k', 'keep'):
        result = reclaim.probe(host, 'keep-local', path=path)
        print(f"Keep marker recorded at {ascii(result['path'])}.")
    else:
        ttl = input('Lease duration (for example 4h or 2d, blank to skip) ').strip()
        if ttl:
            result = reclaim.probe(host, 'lease-acquire', path=path, ttl=ttl)
            print(f"Lease expires at {result['expires_at']}.")
