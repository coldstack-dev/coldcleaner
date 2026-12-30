import os
import importlib
import shutil
import subprocess
import sys
from pathlib import Path

from . import hosts, protect, reclaim, rules

MINIMUM_PYTHON = (3, 14)


def reason(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        output = (exc.stderr or exc.stdout or b'').decode(errors='replace').strip().splitlines()
        return output[-1] if output else f'exit {exc.returncode}'
    lines = str(exc).strip().splitlines()
    return lines[-1] if lines else type(exc).__name__


def python(version=sys.version_info):
    found = f'Python {version[0]}.{version[1]}'
    if tuple(version[:2]) >= MINIMUM_PYTHON:
        return True, found
    return False, f'{found}; coldcleaner needs Python 3.14+'


def tool(name):
    path = shutil.which(name)
    return (True, path) if path else (False, f'{name} not found on PATH')


def zstd():
    if os.name == 'nt':
        importlib.import_module('compression.zstd')
        return True, 'Python compression.zstd'
    return tool('zstd')


def gh_auth():
    result = hosts.controller(['gh', 'auth', 'status'], check=False, timeout=60,
                              env=dict(os.environ, GH_TELEMETRY='false'))
    if result.returncode == 0:
        return True, 'gh auth status OK'
    if b'not logged into any GitHub hosts' in result.stderr:
        return False, 'You are not logged into any GitHub hosts. To log in, run: gh auth login'
    return False, f'gh auth status exited {result.returncode}. Check GitHub access on the controller.'


def writable(path):
    target = Path(path)
    while not target.exists() and target != target.parent:
        target = target.parent
    if not target.is_dir():
        return False, f'{path}: {target} is not a directory'
    if not os.access(target, os.W_OK | os.X_OK):
        return False, f'{path}: {target} is not writable'
    return True, str(path) if target == Path(path) else f'{path} (will be created in {target})'


def archive_storage(config, chosen_hosts):
    path = config['nas_root']
    live = config['live'] if config.get('archive_before_delete', 'on') != 'off' else []
    agents = any(rules.agent_tier(config, host, tier) for host in chosen_hosts for tier in rules.AGENT_TIERS)
    if (live or agents) and not Path(path).is_dir():
        return False, f'{path}: mount the archive and verify the directory is accessible'
    archiving = {'worktree', 'clone', 'archive'}.intersection(live)
    ssh_hosts = [host.name for host in chosen_hosts if host.ssh is not None]
    if archiving and ssh_hosts and config.get('local_archive_mount'):
        return False, f'{", ".join(ssh_hosts)}: {reclaim.LOCAL_ARCHIVE_ONLY}'
    if agents or (live if os.name == 'nt' else archiving):
        reclaim.check_nas(path, config.get('local_archive_mount'))
    return writable(path)


def reach(host):
    hosts.run(host, 'exit 0', timeout=60)
    return True, f'ssh {host.ssh}' if host.ssh else 'local shell'


def inventory(host):
    found = reclaim.probe(host, 'activity', references_only=True)
    return True, f"{len(found['references'])} process references readable"


def scheduler(host):
    found = protect.collect(host)
    if found.errors:
        return False, ' '.join('; '.join(found.errors).split())
    return True, f'{len(found.paths)} scheduler path references readable'


def open_files(host):
    path = '/coldcleaner-doctor'
    problem = protect.Protection(host, '', set(), []).batch([path], open_files='only')[path]
    return not problem, problem or 'lsof inventory readable'


def outcome(check, *args):
    try:
        return check(*args)
    except Exception as exc:
        return False, reason(exc)


def checks(config, chosen_hosts):
    yield 'python', outcome(python)
    if 'nas_root' in config:
        yield 'zstd', outcome(zstd)
    yield 'git', outcome(tool, 'git')
    yield 'gh auth', outcome(gh_auth)
    if 'nas_root' in config:
        yield 'nas_root', outcome(archive_storage, config, chosen_hosts)
    yield 'report_dir', outcome(writable, config['report_dir'])
    for host in chosen_hosts:
        reachable = outcome(reach, host)
        yield f'{host.name} reach', reachable
        needed = [('process inventory', inventory), ('scheduler inventory', scheduler)]
        if host.kind == 'posix':
            needed.append(('open files', open_files))
        for name, check in needed:
            yield f'{host.name} {name}', (outcome(check, host) if reachable[0]
                                          else (False, 'not checked: host unreachable'))


def main(config, chosen_hosts):
    failures = 0
    for name, (ok, detail) in checks(config, chosen_hosts):
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}", flush=True)
    print(f'doctor: {failures} check(s) failed' if failures else 'doctor: all checks passed')
    return 1 if failures else 0
