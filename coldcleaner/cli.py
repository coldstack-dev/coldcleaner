import argparse
import contextlib
import glob
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import collect, disk, doctor, fleet, hosts, metrics, protect, reclaim, reclaim_probe, reflink, report, report_diff, rules, scan_cache, store, verify_archives, version, worktree

RETRY_SECONDS = 30
JSON_SCHEMA_VERSION = 1
STANDARD_JSON_COMMANDS = ('reclaim', 'doctor', 'check-rules', 'status', 'verify-archives', 'report-diff')
JSON_RUN_EXIT = {0: 0, 1: 2, 3: 1}
APPLY_SKIPPED = ('apply skipped: no complete reclaim dry-run report with the current rules. '
                 'A dry run follows. Resolve any coverage gaps before the next cleanup.')
APPLY_PREVIEWED = ('apply skipped: no complete reclaim dry-run report with the current rules. '
                   'This run was a dry run and cleaned nothing. Review its report and resolve any coverage gaps before the next cleanup.')


def measure(host, progress):
    try:
        return disk.measure(host)
    except Exception as exc:
        print(f'{host.name}: unreachable ({exc}); retrying in {RETRY_SECONDS}s', **progress)
        time.sleep(RETRY_SECONDS)
        return disk.measure(host)


def summary(reports, apply, path, code, status, errors, plan=None, *, cache_stats=None):
    def percent(usage):
        return None if usage is None else round(usage.percent, 2)
    payload = dict(schema_version=JSON_SCHEMA_VERSION, status=status, mode='apply' if apply else 'dry-run',
                   code=code, report=path and str(path),
                   plan=plan and str(plan), errors=list(errors),
                   categories=report.categories(reports),
                   hosts=[dict(name=entry.name, disk_before_percent=percent(entry.before), disk_after_percent=percent(entry.after),
                               unreachable=entry.unreachable, attention=entry.attention, managed_artifacts=report.managed(entry),
                               would_free_bytes=entry.would_free, acted_bytes=entry.acted_bytes, errors=entry.errors, notes=entry.notes,
                               skipped=sum(row['action'] == 'skip' for row in entry.actions),
                               actions=[row for row in entry.actions if row['action'] != 'skip'],
                               unlisted=entry.unlisted, unlisted_complete=entry.unlisted_complete, grew=entry.grew,
                               **({'overview': report.overview(entry.actions)} if entry.actions else {}))
                          for entry in reports])
    if cache_stats is not None and cache_stats.active:
        payload['scan_cache'] = cache_stats.to_dict()
    return payload


def _forbidden_cache_locations(config, *, chosen_hosts=(), local_host=None):
    roots = []
    patterns = []

    def _add_location(raw):
        if not isinstance(raw, str) or not raw:
            return
        expanded = os.path.expandvars(os.path.expanduser(raw))
        if not expanded:
            return
        if any(ch in expanded for ch in '*?['):
            patterns.append(expanded)
            for matched in glob.glob(expanded):
                if os.path.isabs(matched):
                    roots.append(matched)
        elif os.path.isabs(expanded):
            roots.append(expanded)

    for key in ('nas_root', 'memory_store'):
        value = config.get(key)
        if value:
            _add_location(str(value))
    chosen_local = {host.name for host in chosen_hosts if host.ssh is None}
    for host_name, host_cfg in (config.get('hosts') or {}).items():
        if not isinstance(host_cfg, dict):
            continue
        host_obj = hosts.HOSTS.get(host_name)
        is_local = (
            host_name in chosen_local
            or (local_host is not None and host_name == local_host)
            or (host_obj is not None and host_obj.ssh is None)
            or (host_obj is None and not host_cfg.get('ssh'))
        )
        for key in ('roots', 'shared_roots'):
            for raw in host_cfg.get(key) or ():
                _add_location(raw)
        if is_local:
            for raw in rules.archive_patterns(host_cfg):
                _add_location(raw)
    return tuple(dict.fromkeys(roots)), tuple(dict.fromkeys(patterns))


def _cache_session(config, *, no_cache=False, read_only=False, chosen_hosts=(), local_host=None):
    forbidden_roots, forbidden_patterns = _forbidden_cache_locations(
        config,
        chosen_hosts=chosen_hosts,
        local_host=local_host,
    )
    if no_cache or config.get('no_cache', False):
        return scan_cache.session(
            enabled=False,
            read_only=read_only,
            forbidden_roots=forbidden_roots,
            forbidden_patterns=forbidden_patterns,
        )
    if read_only:
        return scan_cache.session(
            enabled=True,
            read_only=True,
            forbidden_roots=forbidden_roots,
            forbidden_patterns=forbidden_patterns,
        )
    ambient = scan_cache.current()
    if ambient is not None:
        ambient.add_forbidden(roots=forbidden_roots, patterns=forbidden_patterns)
        return contextlib.nullcontext(ambient)
    return scan_cache.session(
        enabled=True,
        forbidden_roots=forbidden_roots,
        forbidden_patterns=forbidden_patterns,
    )


def failure_reasons(reports, errors):
    reasons = list(errors)
    for entry in reports:
        reasons += [f'{entry.name}: {problem}' for problem in entry.errors]
        failed_rows = [row for row in entry.actions if row['action'] == 'error']
        if failed_rows:
            first = failed_rows[0]
            reasons.append(f"{entry.name}: {len(failed_rows)} error action(s), first {first['path']}: {first['reason']}")
    return reasons


def outage_without_completion(reports):
    return any(entry.unreachable for entry in reports) and not any(
        entry.after is not None and not report.incomplete(entry) for entry in reports)


def run(config, chosen_hosts, apply=False, *, as_json=False, deadline=None, skipped=(), automatic_preview=False,
        collect_reports=False, fleet_reports=None):
    run_started = datetime.now(timezone.utc)
    code = version.describe()
    progress = dict(file=sys.stderr if as_json else sys.stdout, flush=True)
    reports = []
    scanned = {}
    errors = []
    failed = False
    deadline = deadline or time.monotonic() + reclaim.RUN_SECONDS
    with reclaim.preview_engine(not apply), _cache_session(config, chosen_hosts=chosen_hosts) as cache:
        for index, host in enumerate(chosen_hosts):
            scanned[host.name] = datetime.now(timezone.utc).isoformat()
            entry = report.HostReport(host.name)
            reports.append(entry)
            if time.monotonic() >= deadline:
                entry.errors.append('not started: ' + reclaim.DEADLINE)
                failed = True
                continue
            print(f'{host.name}: inspect', **progress)
            try:
                entry.before = measure(host, progress)
            except Exception as exc:
                entry.errors.append('Host unreachable or disk measurement unavailable: ' + str(exc))
                entry.unreachable = bool(host.ssh and isinstance(exc, subprocess.CalledProcessError) and exc.returncode == 255)
                if entry.unreachable:
                    entry.attention = 'host unreachable after retry; scan skipped'
                else:
                    failed = True
                continue
            try:
                if host.kind == 'wsl':
                    entry.notes.append('Disk gating uses the Windows bridge C:, which contains the WSL virtual disk.')
                    reclaim.Reclaimer(host, config, apply, None, entry).log('execution', '', 'skip', 0,
                        'Windows WSL execution is retired', rule=f'{host.name}.kind:wsl', idle_days=None)
                else:
                    try:
                        protection = protect.collect(host)
                    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                        if not config.get('agent_preview') or apply:
                            raise
                        protection = protect.Protection(host, str(Path.home()), set(), [reclaim.describe(exc)])
                    entry.broad_references = sorted(path for path in protection.paths
                        if protect.broad_reference(path, protection.home, host.kind == 'powershell'))
                    cleaner = reclaim.Reclaimer(host, config, apply, protection, entry)
                    later = len(chosen_hosts) - index - 1 + len(skipped)
                    now = time.monotonic()
                    cleaner.deadline = max(deadline - reclaim.HOST_RESERVE_SECONDS * later, now + (deadline - now) / (later + 1))
                    outputs = ('dehydrate',) if rules.agent_tier(config, host, 'dehydrate') else ('rebuilds',) if 'rebuild' in config['live'] else ()
                    stages = outputs if config.get('agent_preview') else ('worktrees', 'clones', *outputs, 'archives', 'unlisted')
                    if config.get('hosts', {}).get(host.name, {}).get('report_only'):
                        stages = ('inventory', *stages)
                    if config.get('agent_worktree_hosts') and host.kind == 'powershell':
                        entry.notes.append('Windows uses ordinary rules only. Agent presets, dehydrate and cold-archive are unavailable.')
                    elif host.ssh and host.name in config.get('agent_worktree_hosts', ()):
                        entry.notes.append('Run a separate local preview on this host for dehydrate and cold-archive.')
                    for tier in stages:
                        if time.monotonic() >= cleaner.deadline:
                            entry.errors.append(f'{tier} not started: {reclaim.DEADLINE}')
                            failed = True
                            continue
                        started = time.monotonic()
                        print(f'{host.name}: {tier} start', **progress)
                        try:
                            getattr(cleaner, tier)()
                        except Exception as exc:
                            entry.errors.append(f'{tier} incomplete: {reclaim.describe(exc)}')
                            failed = True
                        items = sum(action['tier'] == tier.removesuffix('s') for action in entry.actions)
                        print(f'{host.name}: {tier} done, {items} items, {time.monotonic() - started:.0f}s', **progress)
                    if not apply and not config.get('agent_preview') and any('id' in row for row in entry.actions):
                        cleaner.preview_policy()
            except Exception as exc:
                entry.errors.append('Protection inventory unavailable; cleanup skipped: ' + str(exc))
                failed = True
            finally:
                try:
                    entry.after = disk.measure(host)
                except Exception as exc:
                    entry.errors.append('Final disk measurement unavailable: ' + str(exc))
                    failed = True
            if entry.errors or any(action['action'] == 'error' for action in entry.actions):
                failed = True
            alerts = []
            if any(row.get('reason') == report.GITHUB_AUTH_HOLD for row in entry.actions):
                alerts.append(report.GITHUB_AUTH_HOLD)
            if any(map(report.coverage_note, entry.notes)):
                alerts.append('managed coverage partial. Check unreadable paths and sizing notes before cleanup.')
            if entry.after and entry.after.percent >= config['alert_pct']:
                alerts.append(f"disk {entry.after.percent:.2f}% is at or above alert_pct {config['alert_pct']}%")
            waiting_bytes = sum(row['bytes'] for row in entry.actions
                                if row['action'] == 'skip' and row['reason'] == reclaim.LIMIT_REACHED)
            if waiting_bytes >= 1024**3:
                alerts.append('deletion limit reached (max_items_per_run or max_gib_per_run); the rest waits for the next run')
            entry.attention = '; '.join(alerts)
        scanned_reports = list(reports)
        if fleet_reports is None:
            failed |= outage_without_completion(scanned_reports)
        else:
            fleet_reports.extend(scanned_reports)
        reports += [report.HostReport(name, attention=APPLY_SKIPPED) for name in skipped]
        if collect_reports:
            errors.extend(collect.run(config))
            failed |= bool(errors)
        footer = [] if config.get('agent_preview') else metrics_footer(config, scanned_reports if apply else ())
        cache_stats = cache.stats
    if cache_stats.active:
        cache_line = (f'scan-cache: {cache_stats.status} '
                      f'(hits={cache_stats.hits}, misses={cache_stats.misses}, pruned={cache_stats.pruned})')
        if cache_stats.fallback_reason:
            cache_line += f' [{cache_stats.fallback_reason}]'
        print(cache_line, **progress)
    if errors:
        footer.extend(['## Collection failures', '', *(f'- {report.cell(error)}' for error in errors), ''])
    try:
        path = report.write(reports, config['report_dir'], apply, code, config.get('manual_notes', ()),
                            config.get('rules_sha256'), True, footer)
    except OSError as exc:
        path, failed = None, True
        problem = 'Report not written: ' + str(exc)
        (reports[0].errors if reports else errors).append(problem)
    plan = None
    if path and not apply:
        try:
            plan = reclaim.write_plan(path.with_suffix('.plan.json'), reports, config.get('rules_sha256'))
        except OSError as exc:
            failed = True
            (reports[0].errors if reports else errors).append('Plan not written: ' + str(exc))
    if path and (apply or automatic_preview) and config.get('attention_note'):
        try:
            report.announce(scanned_reports, config['report_dir'], config['attention_note'], path, run_started,
                            preview=automatic_preview)
        except (OSError, ValueError) as exc:
            failed = True
            (reports[0].errors if reports else errors).append('Attention note not written: ' + str(exc))
    if path:
        try:
            fleet.write(config, seconds=(datetime.now(timezone.utc) - run_started).total_seconds(),
                        reports=scanned_reports, plan=plan, scanned=scanned, run_report=path)
        except OSError as exc:
            print(f'coldcleaner: fleet summary not written: {exc}', file=sys.stderr, flush=True)
    if automatic_preview and fleet_reports is None:
        for entry in reports:
            entry.attention = '; '.join(filter(None, (APPLY_PREVIEWED, entry.attention)))
    if failed:
        for reason in failure_reasons(reports, errors):
            print('coldcleaner: FAILED: ' + reason, file=sys.stderr, flush=True)
    for entry in reports:
        if entry.attention:
            print(f'coldcleaner: ATTENTION: {entry.name}: {entry.attention}', file=sys.stderr, flush=True)
    if as_json:
        result = exit_code(failed, reports)
        status = {0: 'ok', 1: 'incomplete', 3: 'attention'}[result]
        print(json.dumps(summary(reports, apply, path, code, status, errors, plan, cache_stats=cache_stats), default=str))
        return result
    print(path or problem)
    if plan:
        print(f'Plan: {plan}')
    for entry in reports:
        acted = f'; acted on {report.size(entry.acted_bytes)}' if apply else ''
        for line in report.highlights(entry.actions):
            print(f'{entry.name}: {line}')
        print(f'{entry.name}: {report.usage(entry.before)} -> {report.usage(entry.after)}; would free {report.size(entry.would_free)}{acted}')
        if config.get('agent_preview'):
            outputs = [row for row in entry.actions if row['action'] in ('would dehydrate', 'report only')]
            for row in sorted(outputs, key=lambda row: -row['bytes'])[:fleet.TOP]:
                print(f"{row['action']}  {report.size(row['bytes'])}  {report.cell(row['path'])}")
            if len(outputs) > fleet.TOP:
                print(f'{len(outputs) - fleet.TOP} more outputs in the full report.')
            print('Preview only. Configure local agent tiers and verified storage before approving any cleanup.')
    return exit_code(failed, reports)


def metrics_footer(config, current):
    try:
        rows = metrics.render(metrics.compute(config['report_dir'], config.get('nas_root'), current=current))
    except Exception as exc:
        rows = ['Metrics unavailable: ' + report.cell(exc)]
    return ['## Metrics', '', *rows, '']


def record_human_action(config, command, items):
    directory = Path(config['report_dir'])
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fleet.event(directory, host=socket.gethostname(), command=command, items=items)
    except OSError as exc:
        print(f'coldcleaner: {command} completed; storage time not recorded: {exc}', file=sys.stderr)


def exit_code(failed, reports):
    return 1 if failed else 3 if any(entry.attention for entry in reports) else 0


class PrintVersion(argparse.Action):
    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, default=argparse.SUPPRESS, help='Print the coldcleaner version and exit.')

    def __call__(self, parser, namespace, values, option_string=None):
        try:
            number = version.number()
        except (OSError, ValueError, KeyError, ImportError) as exc:
            parser.exit(1, f'coldcleaner: version unknown: {exc}\n')
        print(f'coldcleaner {number}')
        parser.exit()


def positive(text):
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f'must be a positive whole number of days, got {text!r}')
    return int(text)


def nonnegative(text):
    if not text.isdigit():
        raise argparse.ArgumentTypeError(f'must be a non-negative whole number of bytes, got {text!r}')
    return int(text)


def parser():
    result = argparse.ArgumentParser(prog='coldcleaner', description='Free disk space from finished Git worktrees and idle listed folders. '
                                     'Cleanup is a dry run unless you pass --apply.')
    result.add_argument('--version', action=PrintVersion)
    commands = result.add_subparsers(dest='command', required=True)
    descriptions = {
        'init': 'Configure cleanup policy in the existing rules file with six questions.',
        'reclaim': 'Remove finished Git worktrees and idle listed folders, after checking GitHub, running programs and coding agents and verifying an archive copy.',
        'status': 'Show disk usage per host and the last report.',
        'find': 'Search archives and their file lists.',
        'verify-archives': 'Check archive store integrity without extracting files or writing reports.',
        'report-diff': 'Compare two saved plans or dry-run summaries offline without scanning or changing files.',
        'restore': 'Restore an archive to its original host or recover a legacy archive on a POSIX host.',
        'check-rules': 'Validate a rules file offline.',
        'doctor': 'Check prerequisites read-only and print PASS or FAIL for each.',
        'top': 'Rank reclaimable clutter from recent reclaim scans without changing files.',
        'metrics': 'Print per-host cleanup metrics from the action log, reports and archive index.',
        'restore-drill': 'Restore one random archive into a scratch folder on this machine, check it against its file list and SHA-256s, '
                         'delete the copy and log pass or fail. Exit 1 on fail.',
        'approve': 'Approve items from a reclaim dry-run plan so reclaim --apply may act on them.',
        'triage': 'Summarize held worktrees by reason, repo and age, and optionally approve old abandoned ones for a verified archive copy.',
        'reflink': 'Deduplicate identical clean files across Git worktrees using copy-on-write reflinks. Dry run unless --apply is passed.',
        'worktree': 'Create a Git worktree and clone its heavy ignored folders with copy-on-write. Dry run unless --apply is passed.',
        'lease': 'Acquire, renew, list or release time-bounded cleanup leases that protect paths from cleanup.',
        'mcp': 'Run a read-only Model Context Protocol (MCP) server over stdio.',
    }
    for name, description in descriptions.items():
        command = commands.add_parser(name, help=description, description=description)
        rules_default = None if name in ('reflink', 'worktree', 'lease', 'reclaim') else rules.DEFAULT_PATH
        command.add_argument('--rules', type=Path, default=rules_default, metavar='RULES',
                             help='Read configuration from this rules file.')
        if name in ('reclaim', 'status', 'doctor', 'top', 'triage', 'reflink', 'lease', 'verify-archives'):
            command.add_argument('--host', help='Select one host instead of all hosts.')
        if name in ('reclaim', 'status', 'doctor', 'top', 'reflink'):
            command.add_argument('--local', action='store_true', help='Run --host on this machine without ssh (its own nightly).')
        if name == 'init':
            command.add_argument('--yes', action='store_true', help='Retain current settings without prompting.')
        if name in STANDARD_JSON_COMMANDS:
            command.add_argument('--json', action='store_true', help='Print one versioned JSON result. '
                                 'Exit 0 on success, 1 for findings or refusal, or 2 for usage or runtime errors.')
        if name in ('reclaim', 'find', 'metrics', 'restore-drill'):
            command.add_argument('--no-cache', action='store_true',
                                 help='Bypass the SQLite archive scan cache and read archive metadata directly from disk.')
        if name == 'verify-archives':
            command.add_argument('--deep', action='store_true', help='Verify recorded SHA-256 checksums.')
            command.add_argument('--limit', type=int, metavar='N', help='Check at most N archives in path order.')
            command.add_argument('--no-cache', action='store_true', help='Read the store directly (always used by this command).')
        if name == 'report-diff':
            command.add_argument('reports', nargs='*', metavar='BASE TARGET',
                                 help='Older and newer .plan.json or saved reclaim --json files. Omit both to use the latest two plans.')
            command.add_argument('--latest', action='store_true', help='Compare the latest two plans in the report directory (default).')
            command.add_argument('--category', metavar='NAME', help='Compare only this category, such as worktree.')
            command.add_argument('--min-growth-bytes', type=nonnegative, default=0, metavar='N',
                                 help='Count and list only grown items that grew by at least N bytes (default 0).')
            command.add_argument('--limit', type=nonnegative, default=report_diff.DEFAULT_LIMIT, metavar='N',
                                 help=f'Show at most N items in each list (default {report_diff.DEFAULT_LIMIT}).')
            command.add_argument('--fail-on-growth', type=nonnegative, nargs='?', const=0, metavar='BYTES',
                                 help='Exit 1 when total reclaimable bytes grow by more than BYTES (default 0). '
                                      'Put this after BASE and TARGET when omitting BYTES.')
        if name in ('find', 'metrics'):
            command.add_argument('--json', action='store_true',
                                 help='Print one versioned JSON result including archive scan cache telemetry.')
        if name == 'reclaim':
            command.add_argument('--agents', action='store_true',
                                 help='Preview local coding-agent build outputs on Linux or macOS without rules or network queries.')
            command.add_argument('--apply', action='store_true', help='Perform actions enabled by the rules instead of a dry run.')
            command.add_argument('--no-gh', action='store_true',
                                 help='Skip GitHub pull request checks; only heads merged into the published default branch qualify.')
            command.add_argument('--i-reviewed', type=Path, metavar='REPORT',
                                 help='Require this complete dry-run report to cover the selected hosts and current rules.')
        if name in ('reclaim', 'triage'):
            command.add_argument('--push-remote', metavar='NAME',
                                 help='Verify Git reachability against this named GitHub remote. The default uses origin.')
            command.add_argument('--approved-only', action='store_true',
                                 help='Use a reclaim plan that requires approval for every item.')
        if name == 'top':
            command.add_argument('--json', action='store_true', help='Print one JSON breakdown.')
        if name == 'reflink':
            command.add_argument('--apply', action='store_true',
                                 help='Replace duplicate clean files with copy-on-write reflinks instead of a dry run.')
            command.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
            command.add_argument('--min-bytes', type=nonnegative, default=reflink.MIN_BYTES,
                                 help=f'Minimum file size in bytes to consider (default {reflink.MIN_BYTES}).')
            command.add_argument('paths', nargs='*', type=Path,
                                 help='Optional local root or repository paths to scan instead of hosts from the rules file.')
        if name == 'worktree':
            command.add_argument('path', nargs='?', metavar='PATH', help='New worktree folder (required). It must not exist.')
            command.add_argument('--repo', default='.', help='Source checkout (default: current folder).')
            command.add_argument('--branch', metavar='NAME', help='Create this new branch. The default is a detached HEAD.')
            command.add_argument('--base', default='HEAD', metavar='REF', help='Commit to check out (default HEAD).')
            command.add_argument('--include', action='append', default=[], type=worktree.include_name, metavar='NAME',
                                 help='Clone only ignored folders with this name. Repeat for more. '
                                      f"Replaces the defaults: {', '.join(worktree.DEFAULT_INCLUDES)}.")
            worktree_mode = command.add_mutually_exclusive_group()
            worktree_mode.add_argument('--dry-run', action='store_true', help='Show the plan without changes (default).')
            worktree_mode.add_argument('--apply', action='store_true',
                                       help='Create the worktree and clone the folders. Never falls back to a full copy.')
            command.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
        if name == 'lease':
            lease_actions = command.add_subparsers(dest='lease_action', required=True)
            acquire_cmd = lease_actions.add_parser(
                'acquire',
                help='Acquire or refresh a time-bounded cleanup lease on a path.',
                description='Acquire or refresh a time-bounded cleanup lease on a path.',
            )
            acquire_cmd.add_argument('path', help='Path to protect from cleanup.')
            acquire_cmd.add_argument('--ttl', required=True, metavar='DURATION',
                                     help='Lease duration such as 30m, 4h, 2d or 1w.')
            acquire_cmd.add_argument('--reason', default=None, help='Optional reason for holding the lease.')
            acquire_cmd.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
            renew_cmd = lease_actions.add_parser(
                'renew',
                help='Extend an existing active cleanup lease on a path.',
                description='Extend an existing active cleanup lease on a path.',
            )
            renew_cmd.add_argument('path', help='Path with an existing active lease.')
            renew_cmd.add_argument('--ttl', required=True, metavar='DURATION',
                                   help='New lease duration from now such as 30m, 4h, 2d or 1w.')
            renew_cmd.add_argument('--reason', default=None, help='Optional updated reason for the lease.')
            renew_cmd.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
            list_cmd = lease_actions.add_parser(
                'list',
                help='List active cleanup leases (expired leases are omitted).',
                description='List active cleanup leases (expired leases are omitted).',
            )
            list_cmd.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
            release_cmd = lease_actions.add_parser(
                'release',
                help='Release an active cleanup lease on a path.',
                description='Release an active cleanup lease on a path.',
            )
            release_cmd.add_argument('path', help='Path whose lease should be released.')
            release_cmd.add_argument('--json', action='store_true', help='Print one versioned JSON result.')
        if name == 'metrics':
            command.add_argument('--days', type=positive, default=metrics.DAYS, help=f'Count the last N days (default {metrics.DAYS}).')
        if name == 'approve':
            command.add_argument('plan', type=Path, help='The .plan.json file written next to a reclaim dry-run report.')
            command.add_argument('ids', nargs='+', metavar='ID', help='Item IDs from the plan, or all.')
        if name == 'triage':
            command.add_argument('--interactive', action='store_true', help='Review reclaim plan items one at a time.')
            command.add_argument('--json', action='store_true', help='Preview reclaim plan items as one JSON result.')
            command.add_argument('--archive-older-than', type=positive, metavar='DAYS',
                                 help='Select abandoned worktrees held at least DAYS from the current-rules dry-run plans.')
            mode = command.add_mutually_exclusive_group()
            mode.add_argument('--dry-run', action='store_true', help='List the selection without approving it (default).')
            mode.add_argument('--apply', action='store_true', help='Approve the selection so the next reclaim --apply archives it.')
        if name in ('reclaim', 'status', 'doctor', 'metrics', 'restore-drill', 'approve', 'top', 'triage', 'report-diff'):
            command.add_argument('--report-dir', type=Path, help='Use this directory for cleanup reports.')
        if name == 'find':
            command.add_argument('term', help='Search archive records and file paths for this text.')
        if name == 'restore':
            command.add_argument('id', help='Restore the archive or local quarantine entry with this ID.')
            command.add_argument('--local', action='store_true', help='Restore a quarantine entry on this machine.')
            command.add_argument('--to', help='Replace the archived root with this path, including with --member.')
            command.add_argument('--member', help='Restore only this path within the archive.')
            command.add_argument('--to-host', help='Recover a legacy archive on this POSIX host. Requires --to.')
    return result


def rules_problem(path, exc):
    return f'coldcleaner: {path}: ' + ' '.join(str(exc).splitlines())


def pressure_note(usage, config):
    if usage.percent >= config['alert_pct']:
        return f"  (at or above alert level {config['alert_pct']}%)"
    return ''


def status_summary(config, selected):
    code = version.describe()
    alert_pct = config['alert_pct']
    host_entries = []
    attention_items = []
    error_items = []
    for host in selected:
        try:
            usage = disk.measure(host)
        except Exception as exc:
            error_text = str(exc)
            host_entries.append(dict(
                name=host.name,
                kind=host.kind,
                local=host.ssh is None,
                available=False,
                disk_total_bytes=None,
                disk_used_bytes=None,
                disk_percent=None,
                at_or_above_alert=False,
                attention='',
                error=error_text,
            ))
            error_items.append(f'{host.name}: {error_text}')
            continue
        at_or_above = usage.percent >= alert_pct
        attention = (
            f'disk {usage.percent:.2f}% is at or above alert_pct {alert_pct}%'
            if at_or_above else ''
        )
        if attention:
            attention_items.append(f'{host.name}: {attention}')
        host_entries.append(dict(
            name=host.name,
            kind=host.kind,
            local=host.ssh is None,
            available=True,
            disk_total_bytes=usage.total,
            disk_used_bytes=usage.used,
            disk_percent=round(usage.percent, 2),
            at_or_above_alert=at_or_above,
            attention=attention,
            error=None,
        ))
    paths = report.paths(config['report_dir'])
    last_report = report.summarize_data(paths[-1]) if paths else None
    report_unreadable = last_report is not None and not last_report['readable']
    if report_unreadable:
        detail = last_report.get('error') or 'unreadable'
        error_items.append(f"last report unreadable ({detail}): {last_report['path']}")
    unavailable = [entry for entry in host_entries if not entry['available']]
    if (host_entries and len(unavailable) == len(host_entries)) or report_unreadable:
        status, result_code = 'incomplete', 2
    elif unavailable or attention_items:
        status, result_code = 'attention', 1
    else:
        status, result_code = 'ok', 0
    payload = dict(
        schema_version=JSON_SCHEMA_VERSION,
        status=status,
        code=code,
        alert_pct=alert_pct,
        report_dir=str(config['report_dir']),
        report_count=len(paths),
        hosts=host_entries,
        last_report=last_report,
        attention=attention_items,
        errors=error_items,
    )
    return payload, result_code


def print_archive(record):
    print(f'{record.id}  {record.host}:{record.source_path}  '
          f'archived {record.archived_at}  {record.status}  '
          f'{record.file_count} files, {report.size(record.original_bytes)} '
          f'({report.size(record.archive_bytes)} stored)')
    for member in record.matches:
        print(f'  member {member}')


def restore_drill(config, scratch):
    try:
        row = reclaim.drill(config['nas_root'], config['report_dir'], scratch)
    except Exception as exc:
        print(f'restore drill fail: {exc}')
        return 1
    reason = f" ({row['reason']})" if row['reason'] else ''
    print(f"restore drill {row['result']}: {row['host']} {row['id']} {row['archive']}{reason}")
    return 0 if row['result'] == 'pass' else 1


def _run_verify_archives(args, config):
    try:
        result = verify_archives.verify(config.get('nas_root'), host=args.host, deep=args.deep, limit=args.limit)
    except ValueError as exc:
        return refuse(args, f'coldcleaner: {exc}', code=2)
    if args.json:
        print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, **result)))
    else:
        print(f"{result['checked']} archives checked, {result['healthy']} healthy, {result['total_issues']} issues")
        for issue in result['issues']:
            print(f"{issue['code']} {issue['archive']!r}: {issue['detail']}")
        if result['truncated']:
            print(f"{result['total_issues'] - len(result['issues'])} additional issues omitted")
        if result['checked'] < result['total_archives']:
            print(f"{result['total_archives'] - result['checked']} archives outside the limit")
    return int(result['total_issues'] != 0)


def _run_report_diff(args):
    if len(args.reports) not in (0, 2) or args.reports and (args.latest or args.report_dir is not None):
        return refuse(args, 'coldcleaner: use BASE and TARGET, or --latest with an optional --report-dir', code=2)
    selection = {}
    if not args.reports:
        try:
            selection['report_dir'] = args.report_dir or rules.load(args.rules)['report_dir']
        except (OSError, ValueError, RuntimeError):
            return refuse(args, 'coldcleaner: report-diff could not load the rules file', code=2)
    try:
        result = report_diff.compare(*args.reports, **selection, category=args.category,
                                     min_growth_bytes=args.min_growth_bytes, limit=args.limit)
    except report_diff.ReportDiffError as exc:
        return refuse(args, f'coldcleaner: {exc}', code=2)
    failed = args.fail_on_growth is not None and result['delta_bytes'] > args.fail_on_growth
    if args.json:
        print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='attention' if failed else 'ok', **result)))
    else:
        print(report_diff.render(result))
        if failed:
            print('Reclaimable growth exceeds the --fail-on-growth threshold')
    return int(failed)


def json_failure(message, code):
    print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION,
                          status='refused' if code == 1 else 'incomplete', reason=message)))
    return code


def refuse(args, message, *, code=1):
    if getattr(args, 'json', False):
        return json_failure(message, code)
    print(message)
    return 2


def apply_and_preview(config, ready, missing, as_json, **run_options):
    deadline = time.monotonic() + reclaim.RUN_SECONDS
    outputs = [io.StringIO(), io.StringIO()]
    fleet_reports = []
    with contextlib.redirect_stdout(outputs[0] if as_json else sys.stdout):
        applied = run(config, ready, True, as_json=as_json, deadline=deadline, fleet_reports=fleet_reports,
                      skipped=[host.name for host in missing])
    with contextlib.redirect_stdout(outputs[1] if as_json else sys.stdout):
        previewed_code = run(config, missing, False, as_json=as_json, deadline=deadline,
                             automatic_preview=True, fleet_reports=fleet_reports, **run_options)
    result = 1 if 1 in (applied, previewed_code) or outage_without_completion(fleet_reports) else max(applied, previewed_code)
    if as_json:
        combined, preview = (json.loads(output.getvalue()) for output in outputs)
        print(json.dumps(dict(combined, status={0: 'ok', 1: 'incomplete', 3: 'attention'}[result], preview=preview)))
    return result


def previewed(config, selected):
    sha = config.get('rules_sha256')
    covered = set().union(*(report.dry_run_hosts(path, sha) for path in report.paths(config['report_dir'])))
    return [host for host in selected if host.name in covered]


def _reflink_rules_protected(args):
    explicit = args.rules is not None
    rules_path = args.rules if explicit else rules.DEFAULT_PATH
    if not explicit and not os.path.lexists(rules_path):
        return []
    config = rules.load(rules_path)
    found = []
    for host_cfg in config['hosts'].values():
        if host_cfg.get('kind') == 'posix':
            for item in rules.protected_paths(host_cfg):
                if item not in found:
                    found.append(item)
    return found


def _refuse_rules(args, exc):
    rules_path = args.rules if args.rules is not None else rules.DEFAULT_PATH
    code = 2 if isinstance(exc, (OSError, UnicodeDecodeError, rules.LocalHostError)) else 1
    return refuse(args, rules_problem(rules_path, exc), code=code)


def _run_worktree(args):
    if not args.path:
        return refuse(args, 'coldcleaner: worktree needs PATH', code=2)
    try:
        protected = _reflink_rules_protected(args)
    except (OSError, ValueError) as exc:
        return _refuse_rules(args, exc)
    try:
        result = worktree.create(args.path, repo=args.repo, branch=args.branch, base=args.base,
                                 includes=args.include, apply=args.apply, protected=protected)
    except ValueError as exc:
        return refuse(args, f'coldcleaner: {exc}')
    except (OSError, RuntimeError) as exc:
        return refuse(args, f'coldcleaner: {exc}', code=2)
    if args.json:
        print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, **result)))
    else:
        print(worktree.render_text(result))
    return 0 if result['status'] == 'ok' else 1


def _run_lease(args, host=None):
    action = args.lease_action
    try:
        if host is not None:
            if action == 'acquire':
                result = reclaim.probe(host, 'lease-acquire', path=args.path, ttl=args.ttl, reason=args.reason)
            elif action == 'renew':
                result = reclaim.probe(host, 'lease-renew', path=args.path, ttl=args.ttl, reason=args.reason)
            elif action == 'list':
                result = reclaim.probe(host, 'lease-list')
            else:
                result = reclaim.probe(host, 'lease-release', path=args.path)
        else:
            if action == 'acquire':
                result = reclaim_probe.lease_acquire(args.path, args.ttl, reason=args.reason)
            elif action == 'renew':
                result = reclaim_probe.lease_renew(args.path, args.ttl, reason=args.reason)
            elif action == 'list':
                result = reclaim_probe.lease_list()
            else:
                result = reclaim_probe.lease_release(args.path)
    except (LookupError, ValueError) as exc:
        return refuse(args, f'coldcleaner: {exc}', code=1)
    except Exception as exc:
        return refuse(args, f'coldcleaner: {exc}', code=2)

    if action == 'list':
        if args.json:
            print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok', leases=result)))
        elif not result:
            print('no active leases')
        else:
            for item in result:
                reason = f"  ({item['reason']})" if item.get('reason') else ''
                print(f"{item['expires_at']}  {item['path']}{reason}")
        return 0
    if action == 'release':
        if not result.get('released'):
            message = f"coldcleaner: no lease found for {result['path']}"
            if args.json:
                print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='refused',
                                      path=result['path'], released=False, reason=message)))
                return 1
            print(message)
            return 1
        if args.json:
            print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok', **result)))
        else:
            print(f"released lease: {result['path']}")
        return 0
    if args.json:
        print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok', lease=result)))
    else:
        verb = 'renewed' if result.get('renewed') else 'acquired'
        reason = f" ({result['reason']})" if result.get('reason') else ''
        print(f"{verb} lease until {result['expires_at']}: {result['path']}{reason}")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    hide_usage = next((arg for arg in argv if not arg.startswith('-')), None) == 'report-diff'
    try:
        with contextlib.redirect_stderr(io.StringIO()) if hide_usage else contextlib.nullcontext():
            args = parser().parse_args(argv)
    except SystemExit as exc:
        if hide_usage and exc.code == 2:
            print('coldcleaner: invalid report-diff arguments; run coldcleaner report-diff --help', file=sys.stderr)
        if exc.code == 2 and argv and '--json' in argv:
            if argv[0] in (*STANDARD_JSON_COMMANDS, 'reflink', 'worktree', 'lease', 'triage', 'find', 'metrics'):
                return json_failure('invalid arguments; see stderr', 2)
            if argv[0] == 'top':
                return json_failure('invalid arguments; see stderr', 1)
        raise
    if args.command == 'report-diff':
        return _run_report_diff(args)
    push_remote = getattr(args, 'push_remote', None)
    if push_remote is not None and not reclaim_probe.PUSH_REMOTE_NAME.fullmatch(push_remote):
        return refuse(args, '--push-remote needs a remote name', code=2)
    if push_remote == 'origin':
        push_remote = None
    if push_remote and getattr(args, 'no_gh', False):
        return refuse(args, '--push-remote needs GitHub pull request checks', code=2)
    if args.command == 'triage':
        if args.json and args.apply:
            return refuse(args, 'triage --json is a preview and cannot be combined with --apply')
        if args.interactive and not (args.dry_run or args.json) and not sys.stdin.isatty():
            return refuse(args, 'triage --interactive needs a terminal. Use --dry-run or --json to preview.')
    if args.command == 'lease' and not args.host:
        return _run_lease(args)
    if args.command == 'worktree':
        return _run_worktree(args)
    if args.command == 'reflink' and args.paths:
        if args.host or args.local:
            return refuse(args, 'coldcleaner: reflink does not combine positional paths with --host or --local', code=2)
        try:
            protected = _reflink_rules_protected(args)
        except (OSError, ValueError) as exc:
            return _refuse_rules(args, exc)
        result = reflink.dedupe(
            [str(p) for p in args.paths],
            apply=args.apply,
            min_bytes=args.min_bytes,
            protected=protected,
        )
        if args.json:
            print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, **result)))
        else:
            print(reflink.render_text(result))
        return 1 if result['errors'] else 0
    agent_preview = args.command == 'reclaim' and (args.agents or
                    args.rules is None and not os.path.lexists(rules.DEFAULT_PATH) and args.host in (None, 'local'))
    if agent_preview and args.agents and os.name == 'nt':
        return refuse(args, 'Windows does not support --agents, dehydrate or cold-archive. '
                      'Use explicit rules with kind = "powershell" for ordinary worktrees and archives.')
    if agent_preview and (os.name == 'nt' or args.rules or args.apply or args.local or args.i_reviewed or args.push_remote
                          or args.agents and args.host):
        if not args.agents:
            return refuse(args, rules_problem(rules.DEFAULT_PATH, 'rules file missing. Specify a file with --rules.'), code=2)
        return refuse(args, 'coldcleaner: --agents is a local POSIX preview only. Explicit rules are required for cleanup.', code=2)
    if args.rules is None:
        args.rules = rules.DEFAULT_PATH
    if args.command == 'mcp':
        try:
            rules.load(args.rules)
        except (OSError, ValueError) as exc:
            print(rules_problem(args.rules, exc), file=sys.stderr)
            return 2
        from . import mcp
        return mcp.serve(args.rules.resolve())
    if args.command == 'init':
        from . import setup
        try:
            setup.configure(args.rules, args.yes)
        except (OSError, ValueError, EOFError, KeyboardInterrupt) as exc:
            return refuse(args, rules_problem(args.rules, str(exc) or 'input ended; settings unchanged'))
        return 0
    local = getattr(args, 'local', False)
    if local and args.command == 'restore':
        parts = args.id.split(':')
        if len(parts) != 3 or parts[0] != 'quarantine':
            return refuse(args, '--local requires a quarantine ID')
        args.host = parts[1]
    if local and not args.host:
        return refuse(args, 'coldcleaner: --local needs --host naming this machine',
                      code=2 if args.command in STANDARD_JSON_COMMANDS else 1)
    try:
        overrides = {'local': args.host} if local else {}
        report_dir = getattr(args, 'report_dir', None)
        if os.name == 'nt' and report_dir is not None:
            overrides['report_dir'] = report_dir.absolute()
        config = rules.agent_preview() if agent_preview else rules.load(args.rules, **overrides)
    except (OSError, ValueError) as exc:
        message = rules_problem(args.rules, exc)
        code = 2 if args.command == 'verify-archives' or isinstance(exc, (OSError, UnicodeDecodeError, rules.LocalHostError)) else 1
        if args.command == 'check-rules' and not args.json:
            print(message)
            return code
        return refuse(args, message, code=code if args.command in STANDARD_JSON_COMMANDS else 1)
    if args.command == 'verify-archives':
        return _run_verify_archives(args, config)
    for option in ('host', 'to_host'):
        name = getattr(args, option, None)
        if name is not None and name not in hosts.HOSTS:
            return refuse(args, f'coldcleaner: unknown --{option.replace("_", "-")} host: {name}; known hosts: {", ".join(sorted(hosts.HOSTS))}',
                          code=2 if args.command in STANDARD_JSON_COMMANDS else 1)
    if getattr(args, 'to_host', None) and hosts.HOSTS[args.to_host].kind != 'posix':
        return refuse(args, 'coldcleaner: --to-host requires a POSIX host')
    if args.command == 'reclaim' and args.apply and not set(rules.ALL_TIERS).intersection(config['live']):
        tiers = 'worktree, clone, archive or rebuild'
        if config.get('agent_worktree_hosts'):
            tiers = 'worktree, clone, archive, rebuild, dehydrate or cold-archive'
        return refuse(args, f'coldcleaner: reclaim --apply refused: none of {tiers} is listed in live')
    if args.command == 'reclaim' and args.apply and config.get('archive_before_delete', 'on') != 'off':
        if os.name == 'nt':
            try:
                reclaim.check_nas(config['nas_root'])
            except (OSError, RuntimeError) as exc:
                return refuse(args, f'coldcleaner: reclaim --apply refused: {exc}')
        elif not Path(config['nas_root']).is_dir():
            return refuse(args, f"coldcleaner: reclaim --apply refused: nas_root {config['nas_root']} does not exist; "
                                'create it on a network share (NFS or SMB) or under local_archive_mount (see docs/reference.md#archive-storage)')
    if 'nas_root' not in config and (args.command in ('find', 'restore-drill')
                                     or args.command == 'restore' and not args.id.startswith('quarantine:')):
        return refuse(args, 'this archive command requires nas_root')
    if args.command == 'check-rules':
        if args.json:
            print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok', live=config['live'],
                                  alert_pct=config['alert_pct'])))
        else:
            live = ', '.join(config['live']) or 'none'
            print(f"OK: {args.rules} (live: {live}; alert {config['alert_pct']}%)")
        return 0
    try:
        if report_dir is not None and os.name != 'nt':
            config['report_dir'] = str(args.report_dir.resolve())
        if args.command in ('reclaim', 'triage'):
            if push_remote or args.approved_only:
                config.update(push_remote=push_remote, approved_only=args.approved_only)
                preview_policy = [config['rules_sha256'], push_remote, args.approved_only]
                config['rules_sha256'] = hashlib.sha256(json.dumps(preview_policy).encode()).hexdigest()
        selected = [hosts.HOSTS[args.host]] if getattr(args, 'host', None) else list(hosts.HOSTS.values())
        if args.command in ('reclaim', 'doctor', 'reflink') and not args.host:
            selected = [hosts.HOSTS[name] for name in config['reclaim_hosts']]
        if args.command == 'lease':
            return _run_lease(args, host=hosts.HOSTS[args.host])
        if args.command == 'reflink':
            result = reflink.run_hosts(config, selected, apply=args.apply, min_bytes=args.min_bytes)
            if args.json:
                print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, **result)))
            else:
                print(reflink.render_text(result))
            return 1 if result['errors'] else 0
        if args.command == 'doctor':
            if not args.json:
                return doctor.main(config, selected)
            checks = [dict(name=name, ok=ok, detail=detail) for name, (ok, detail) in doctor.checks(config, selected)]
            failed = any(not check['ok'] for check in checks)
            print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION,
                                  status='attention' if failed else 'ok', checks=checks)))
            return int(failed)
        if args.command == 'restore-drill':
            with _cache_session(config, no_cache=args.no_cache):
                return restore_drill(config, Path.home() / '.cache' / 'coldcleaner' / 'restore-drill')
        if args.command == 'approve':
            chosen = reclaim.approve(config['report_dir'], args.plan, args.ids)
            record_human_action(config, args.command, len(chosen))
            print(f"approved {len(chosen)} items in {Path(config['report_dir']) / reclaim.APPROVALS}: {', '.join(chosen) or 'none'}")
            return 0
        if args.command == 'triage':
            from . import triage
            if args.interactive or args.json or args.approved_only:
                rows = triage.review_items(config, selected, args.archive_older_than)
                if args.json:
                    print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok', items=rows), default=str))
                elif args.interactive and not args.dry_run:
                    triage.review(config, selected, rows, args.apply)
                else:
                    if args.apply:
                        raise ValueError('triage --approved-only --apply needs --interactive')
                    print('\n\n'.join(triage.review_summary(row) for row in rows) or triage.NO_ITEMS)
                return 0
            if args.apply and args.archive_older_than is None:
                raise ValueError('triage --apply needs --archive-older-than DAYS')
            items = triage.held(config, {host.name for host in selected})
            lines = triage.summary(items)
            if found := triage.rebuildable(config, {host.name for host in selected}):
                lines += ['', *found]
            if args.archive_older_than is not None:
                found, approved = triage.archive(config, triage.abandoned(config, items, args.archive_older_than), args.apply)
                lines += ['', *found]
                if approved:
                    record_human_action(config, 'approve', approved)
            print('\n'.join(lines))
            return 0
        if args.command == 'top':
            from . import top
            if not args.host:
                selected = [host for host in selected if host.kind != 'wsl' and host.name not in config['collect_hosts']]
            result = top.breakdown(config, selected)
            if args.json:
                print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, **result)))
            else:
                top.print_breakdown(result)
            return 2 if result['missing_hosts'] else 0
        if args.command == 'metrics':
            with _cache_session(config, no_cache=args.no_cache) as cache:
                found = metrics.compute(config['report_dir'], config.get('nas_root'), args.days)
            if args.json:
                print(json.dumps(dict(schema_version=JSON_SCHEMA_VERSION, status='ok',
                                      **metrics.as_json_dict(found, args.days, scan_cache_stats=cache.stats))))
            else:
                print('\n'.join(metrics.render(found, args.days)))
            return 0
        if args.command == 'reclaim':
            config['no_gh'] = args.no_gh
            if args.no_cache:
                config['no_cache'] = True
            collection = {'collect_reports': True} if args.apply and not args.host and config.get('collect_hosts') else {}
            if args.apply and args.i_reviewed is not None:
                covered = report.dry_run_hosts(args.i_reviewed, config.get('rules_sha256'), strict=True)
                missing = [host.name for host in selected if host.name not in covered]
                if missing:
                    return refuse(args, f"coldcleaner: reclaim --apply refused: {args.i_reviewed} is not a complete "
                                  f"reclaim dry-run report with the current rules for {', '.join(missing)}")
            automatic_preview = args.apply and args.i_reviewed is None
            ready = previewed(config, selected) if automatic_preview else selected
            if automatic_preview and not ready:
                result = run(config, selected, False, as_json=args.json, automatic_preview=True, **collection)
            elif len(ready) < len(selected):
                result = apply_and_preview(config, ready, [host for host in selected if host not in ready], args.json, **collection)
            else:
                result = run(config, selected, args.apply, as_json=args.json, **collection)
            return JSON_RUN_EXIT[result] if args.json else result
        if args.command == 'status':
            if args.json:
                payload, result_code = status_summary(config, selected)
                print(json.dumps(payload))
                return result_code
            failed = False
            code = version.describe()
            if code:
                print(f'Code: {code}')
            for host in selected:
                try:
                    usage = disk.measure(host)
                    print(f'{host.name}: {report.usage(usage)}{pressure_note(usage, config)}')
                except Exception as exc:
                    print(f'{host.name}: unavailable ({exc})')
                    failed = True
            paths = report.paths(config['report_dir'])
            print('Last report: ' + (str(paths[-1]) if paths else 'none'))
            for line in report.summarize(paths[-1]) if paths else ():
                print(line)
            return int(failed)
        if args.command == 'find':
            if not args.term:
                return refuse(args, 'coldcleaner: search term is empty')
            with _cache_session(config, no_cache=args.no_cache) as cache:
                records = store.find(args.term, config['nas_root'])
            record_human_action(config, args.command, len(records))
            if args.json:
                print(json.dumps(dict(
                    schema_version=JSON_SCHEMA_VERSION,
                    status='ok',
                    term=args.term,
                    records=[dict(
                        id=record.id, archived_at=record.archived_at, host=record.host,
                        source_path=record.source_path, archive_path=record.archive_path,
                        original_bytes=record.original_bytes, archive_bytes=record.archive_bytes,
                        file_count=record.file_count, status=record.status, matches=list(record.matches),
                    ) for record in records],
                    scan_cache=cache.stats.to_dict(),
                )))
            else:
                for record in records:
                    print_archive(record)
                if not records:
                    print(f'no archives match {args.term!r}')
        elif args.command == 'restore' and args.id.startswith('quarantine:'):
            _, host, ident = args.id.split(':')
            if host not in hosts.HOSTS or args.to_host or args.member:
                raise ValueError('quarantine restore needs the original host and the whole item')
            restored = reclaim.probe(hosts.HOSTS[host], 'quarantine-restore', host_name=host, id=ident, to=args.to)
            record_human_action(config, args.command, 1)
            print(f"restored {args.id} to {host}:{restored['restored']}")
            if restored.get('partial'):
                print('A previous purge was interrupted. The recovered item may be incomplete.', file=sys.stderr)
        elif args.command == 'restore':
            record = store.restore(args.id, config['nas_root'], to=args.to, member=args.member, to_host=args.to_host)
            record_human_action(config, args.command, 1)
            target = args.to if args.to is not None else record.source_path
            suffix = f' (member {args.member})' if args.member is not None else ''
            print(f'restored {record.id} to {record.host}:{target}{suffix}')
            print('Restored files keep their original modified times. If your cleanup rules cover this path, '
                  'a later run can archive them again.\n'
                  'To keep a restored folder, put an empty .keep-local file in it. To hold a single file for a week, run: '
                  f'coldcleaner lease --host {record.host} acquire PATH --ttl 7d', file=sys.stderr)
        return 0
    except Exception as exc:
        message = f'coldcleaner: {exc}'
        if args.command == 'reclaim' and args.json:
            print(message, file=sys.stderr)
            print(json.dumps(summary([], args.apply, None, version.describe(), 'incomplete', [message]), default=str))
            return 2
        if args.command in ('doctor', 'status', 'top', 'reflink', 'triage', 'find', 'metrics') and args.json:
            print(message, file=sys.stderr)
            return json_failure(message, 2)
        return refuse(args, message)
