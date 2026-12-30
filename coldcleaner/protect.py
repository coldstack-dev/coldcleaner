import base64
import contextvars
import json
import ntpath
import os
import posixpath
import re
import subprocess
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from . import disk, hosts, reclaim_probe

PREVIEW_SCANNER = contextvars.ContextVar('coldcleaner_scanner', default=None)


SCHEDULERS = r'''
import glob, json, os, subprocess, sys
text = []
errors = []
seen = set()
def unit_not_loaded(name):
    result = subprocess.run(['systemctl', 'show', '--property=LoadState', '--value', name], capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.strip() == 'not-found'
def user_unit_absent(name, installed):
    if name in installed:
        return False
    if '.' in name and name.rsplit('.', 1)[0].endswith('@'):
        if any(ch in name for ch in '*?['):
            return False
        prefix, suffix = name.rsplit('.', 1)
        result = subprocess.run(
            ['systemctl', '--user', 'list-units', '--all', '--no-legend', '--no-pager', '--full', '--', prefix + '*.' + suffix],
            capture_output=True, text=True)
        return result.returncode == 0 and not result.stderr.strip() and not result.stdout.strip()
    result = subprocess.run(['systemctl', '--user', 'show', '--property=LoadState', '--value', '--', name],
                            capture_output=True, text=True)
    return result.returncode == 0 and not result.stderr.strip() and result.stdout.strip() == 'not-found'
def vanished_user_units(batch, result):
    diagnostics = result.stderr.splitlines()
    if result.returncode != 1 or not diagnostics:
        return set()
    missing = set()
    for line in diagnostics:
        if not (line.startswith('No files found for ') and line.endswith('.')):
            return set()
        name = line[len('No files found for '):-1]
        if name not in batch:
            return set()
        missing.add(name)
    check = subprocess.run(['systemctl', '--user', 'list-unit-files', '--no-legend', '--no-pager', '--full'],
                           capture_output=True, text=True)
    if check.returncode or check.stderr.strip():
        return set()
    installed = {line.split()[0] for line in check.stdout.splitlines() if line.strip()}
    return missing if all(user_unit_absent(name, installed) for name in missing) else set()
def read(path, unit=False):
    target = os.path.realpath(path)
    if target in seen:
        return
    try:
        with open(target) as f:
            text.append(f.read())
        seen.add(target)
    except FileNotFoundError as exc:
        names = {os.path.basename(path), os.path.basename(target)}
        if not (unit and os.path.islink(path) and all(unit_not_loaded(name) for name in names)):
            errors.append(str(exc))
    except (OSError, UnicodeError) as exc:
        errors.append(str(exc))
if sys.platform == 'darwin':
    import plistlib
    for root in ('~/Library/LaunchAgents', '/Library/LaunchAgents', '/Library/LaunchDaemons'):
        for path in glob.glob(os.path.expanduser(root) + '/*.plist'):
            try:
                with open(path, 'rb') as f:
                    obj = plistlib.load(f)
                text.append(json.dumps(obj))
            except Exception as exc:
                errors.append(str(exc))
else:
    result = subprocess.run(['systemctl', '--user', 'cat', '*'], capture_output=True, text=True)
    text.append(result.stdout)
    diagnostics = result.stderr.splitlines()
    if (any(not line.startswith('No files found for ') for line in diagnostics)
            or result.returncode and (result.returncode != 1 or not diagnostics)):
        errors.append('user systemd inventory failed: ' + result.stderr.strip())
    result = subprocess.run(['systemctl', '--user', 'list-unit-files', '--no-legend', '--no-pager', '--full'],
                            capture_output=True, text=True)
    if result.returncode or result.stderr.strip():
        errors.append('installed user systemd inventory failed: ' + result.stderr.strip())
    else:
        names = [line.split()[0] for line in result.stdout.splitlines() if line.strip()]
        for start in range(0, len(names), 128):
            batch = names[start:start + 128]
            while batch:
                result = subprocess.run(['systemctl', '--user', 'cat', '--', *batch],
                                        capture_output=True, text=True)
                text.append(result.stdout)
                if not result.returncode and not result.stderr.strip():
                    break
                missing = vanished_user_units(batch, result)
                if not missing:
                    errors.append('installed user systemd unit read failed: ' + (result.stderr.strip() or f'exit {result.returncode}'))
                    break
                batch = [name for name in batch if name not in missing]
    for root in ('/etc/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system'):
        for base, dirs, files in os.walk(root):
            for name in files:
                read(os.path.join(base, name), unit=True)
    for path in glob.glob('/etc/cron.d/*') + glob.glob('/etc/crontab'):
        read(path)
r = subprocess.run(['crontab', '-l'], capture_output=True, text=True)
text.append(r.stdout)
if r.returncode and 'no crontab' not in r.stderr.lower():
    errors.append('crontab inventory failed: ' + r.stderr.strip())
print(json.dumps(dict(home=os.path.expanduser('~'), text='\n'.join(text), errors=errors, darwin=sys.platform == 'darwin')))
'''


def extract_paths(text, home, windows=False, environment=None):
    text = text.replace('\\/', '/').replace('\\\\', '\\')
    text = re.sub(r'\$(?:\{HOME\}|HOME\b)', lambda _: home, text)
    text = text.replace('%h', home).replace('~/', home.rstrip('/') + '/')
    text = re.sub(r'(?<=[=\s])~(?=\s|$)', lambda _: home, text)
    for key, value in (environment or {}).items():
        text = re.sub('%' + re.escape(key) + '%', lambda _: value, text, flags=re.I)
        text = re.sub(r'\$env:' + re.escape(key), lambda _: value, text, flags=re.I)
    paths = found_paths(text, windows)
    if windows:
        wsl = (re.fullmatch(r'/mnt/([A-Za-z])(/.*)?', path) for path in found_paths(text, False))
        paths |= {match[1].upper() + ':\\' + (match[2] or '').strip('/').replace('/', '\\') for match in wsl if match}
    return paths


def found_paths(text, windows):
    pattern = r'[A-Za-z]:[\\/][^\s\"<>|;,}]*' if windows else r'/(?:[^\s\"\'<>;,}\\]|\\ )+'
    paths = set(re.findall(pattern, text))
    quoted = r'[\"\']([A-Za-z]:[\\/][^\"\']+)[\"\']' if windows else r'[\"\'](/[^\"\'\n]+)[\"\']'
    paths.update(re.findall(quoted, text))
    paths.update(re.findall(r'<string>(/[^<]+)</string>', text))
    if not windows and re.search(r'''(?:^|[=\s"'])/(?:$|[\s"'])''', text, re.M):
        paths.add('/')
    return {p.replace('\\ ', ' ').rstrip('):]') for p in paths if p != '//'}


def overlaps(left, right, windows=False):
    module = ntpath if windows else posixpath
    left, right = module.normcase(module.normpath(left)), module.normcase(module.normpath(right))
    try:
        return module.commonpath((left, right)) in (left, right)
    except ValueError:
        return False


def broad_reference(path, home, windows=False):
    module = ntpath if windows else posixpath
    path, home = module.normcase(module.normpath(path)), module.normcase(module.normpath(home))
    if path == home:
        return True
    if windows:
        return path in ('c:\\', r'c:\users', r'c:\windows') or (
            module.dirname(path) == 'c:\\' and module.basename(path).startswith('program files'))
    return path in ('/', '/usr', '/etc', '/var', '/opt', '/bin', '/sbin', '/tmp',
                    '/Users', '/home', '/System', '/Library') or (
        module.dirname(path) == '/' and module.basename(path).startswith('lib'))


POSIX_BATCH = r'''
import codecs, json, os, re, shutil, signal, subprocess, sys, time
from bisect import bisect_left
from pathlib import Path
paths, allow_git, open_files, *options = json.load(sys.stdin)
internal_links = set(options[0]) if options else set()
dehydrate = len(options) > 1 and options[1]
scanned = set(options[2]) if len(options) > 2 else set()
deadline = options[3] if len(options) > 3 else time.monotonic() + 840
def timed_out(*args):
    raise TimeoutError('protection check timed out')
signal.signal(signal.SIGALRM, timed_out)
signal.setitimer(signal.ITIMER_REAL, max(0, deadline - time.monotonic()))
def check_time():
    if time.monotonic() >= deadline:
        raise TimeoutError('protection check timed out')
def check(path):
    check_time()
    p = Path(path)
    p.lstat()
    if p.is_symlink() or any(x.is_symlink() for x in p.parents):
        return 'symlink'
    if not allow_git and p.name == '.git':
        return 'git metadata requires GitHub safety review'
    if any((x / '.keep-local').exists() for x in (p, *p.parents)):
        return '.keep-local'
    if path in scanned:
        return ''
    for base, dirs, files in (os.walk(p, onerror=lambda e: (_ for _ in ()).throw(e)) if p.is_dir() else []):
        check_time()
        if not allow_git and ('.git' in files or '.git' in dirs):
            return 'git metadata requires GitHub safety review'
        if '.keep-local' in files or '.keep-local' in dirs:
            return '.keep-local'
        if dehydrate:
            # Only build outputs move. The guard checks links against each output's root.
            continue
        for name in dirs + files:
            item = os.path.join(base, name)
            if os.path.islink(item) and (path not in internal_links or not Path(item).resolve().is_relative_to(p)):
                return 'symlink descendant'
    return ''
reasons = {}
pending = []
try:
    for path in paths:
        try:
            reason = '' if open_files == 'only' else check(path)
            if reason:
                reasons[path] = reason
            else:
                pending.append(path)
        except TimeoutError:
            raise
        except Exception as exc:
            reasons[path] = 'protection check incomplete: ' + str(exc)
    if pending and not open_files:
        reasons.update(dict.fromkeys(pending, ''))
    elif pending:
        check_time()
        if not shutil.which('lsof'):
            reasons.update(dict.fromkeys(pending, 'lsof unavailable'))
        else:
            result = subprocess.run(['lsof', '-nP', '-Fn'], capture_output=True,
                timeout=min(30, deadline - time.monotonic()))
            mounts = []
            unknown_error = False
            for line in os.fsdecode(result.stderr).splitlines():
                warning = re.fullmatch(r"lsof: WARNING: can't stat\(\) \S+ file system (/[^\r\n]+)", line)
                if warning:
                    mounts.append(os.path.normpath(warning[1]))
                elif not (mounts and (line.strip() == 'Output information may be incomplete.'
                        or re.fullmatch(r'\s+assuming "dev=[0-9]+" from mount table', line))):
                    unknown_error = True
            if unknown_error or result.returncode != 0 and not (result.returncode == 1 and not result.stdout):
                reasons.update(dict.fromkeys(pending, 'lsof check incomplete'))
            else:
                control_names = str.maketrans({code: '^' + chr(code ^ 64) for code in (*range(32), 127)})
                def visible_name(name):
                    previous = None
                    while name != previous:
                        previous = name
                        name = re.sub(rb"\\(?:[abfnrtv\\'\"]|x[0-9a-fA-F]{2}|[0-7]{1,3})",
                                      lambda match: codecs.escape_decode(match[0])[0], name)
                    return os.fsdecode(name.replace(bytes([92]), b'')).translate(control_names)
                open_paths = sorted({visible_name(line[1:]) for line in result.stdout.splitlines()
                                     if line.startswith(b'n')})
                for path in pending:
                    check_time()
                    normalized = os.path.normpath(path)
                    if any(os.path.commonpath((normalized, mount)) in (normalized, mount) for mount in mounts):
                        reasons[path] = 'lsof check incomplete'
                    else:
                        visible = visible_name(os.fsencode(normalized))
                        prefix = visible.rstrip('/') + '/'
                        exact = bisect_left(open_paths, visible)
                        child = bisect_left(open_paths, prefix)
                        held = ((exact < len(open_paths) and open_paths[exact] == visible)
                                or (child < len(open_paths) and open_paths[child].startswith(prefix)))
                        reasons[path] = 'open files' if held else ''
except (TimeoutError, subprocess.TimeoutExpired):
    reason = 'protection check timed out' if time.monotonic() >= deadline else 'lsof check timed out'
    reasons.update({path: reason for path in paths if path not in reasons})
except Exception as exc:
    reasons.update({path: 'protection check incomplete: ' + str(exc) for path in paths if path not in reasons})
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
print(json.dumps(reasons))
'''

POWERSHELL_BATCH = r'''$ErrorActionPreference='Stop'
$paths=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('PATHS_BASE64')))
$allowGit=ALLOW_GIT
$deadline=[DateTime]::UtcNow.AddSeconds(895)
function Check-Time {
if([DateTime]::UtcNow -ge $deadline) {throw 'protection check timed out'}
}
function Check-Path($path) {
Check-Time
$root=Get-Item -LiteralPath $path -Force -ErrorAction Stop
$p=$root
if(!$p.PSIsContainer) {$p=$p.Directory}
while($null -ne $p) {
Check-Time
if($p.Attributes -band [IO.FileAttributes]::ReparsePoint) {return 'reparse point'}
if(Test-Path -LiteralPath (Join-Path $p.FullName '.keep-local') -ErrorAction Stop) {return '.keep-local'}
$p=$p.Parent
}
$pending=New-Object 'System.Collections.Generic.Stack[System.IO.FileSystemInfo]'
$pending.Push($root)
while($pending.Count) {
Check-Time
$item=$pending.Pop()
if($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {return 'reparse point'}
if($item.Name -eq '.keep-local') {return '.keep-local'}
if(!$allowGit -and $item.Name -eq '.git') {return 'git metadata requires GitHub safety review'}
if($item.PSIsContainer) {
foreach($child in Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) {
Check-Time
$pending.Push($child)
}
}
}
return ''
}
$reasons=@{}
foreach($path in $paths) {
try {$reasons[$path]=Check-Path $path}
catch {$reasons[$path]=$_.Exception.Message}
}
ConvertTo-Json -InputObject $reasons -Compress
'''


@dataclass
class Protection:
    host: hosts.Host
    home: str
    paths: set[str]
    errors: list[str]
    broad_paths: set[str] = field(default_factory=set)
    darwin: bool = False

    def reason(self, path, *, allow_git=False, internal_links=False, dehydrate=False):
        return self.batch([path], allow_git=allow_git, internal_links=[path] if internal_links else (),
                          dehydrate=dehydrate)[path]

    def scheduler_holds(self, paths):
        if self.errors:
            return dict.fromkeys(paths, 'protection inventory incomplete: ' + '; '.join(self.errors))
        if not self.paths:
            return {}
        at_or_below, subtrees = defaultdict(list), defaultdict(list)
        windows = self.host.kind == 'powershell'
        module = ntpath if windows else posixpath
        fold = str.casefold if self.darwin else module.normcase
        indexed = not windows and len(paths) > 1 and all(
            item.startswith('/') and not item.startswith('//') for item in (*paths, *self.paths))
        if indexed:
            for item in sorted(self.paths):
                key = PurePosixPath(fold(posixpath.normpath(item)))
                at_or_below[key].append(item)
                if item in self.broad_paths or broad_reference(item, self.home):
                    continue
                subtrees[key].append(item)
                for parent in key.parents:
                    # Sorted insertion keeps the same first three reasons as the single-path check.
                    if len(at_or_below[parent]) < 3:
                        at_or_below[parent].append(item)
        reasons = {}
        for path in paths:
            if indexed:
                key = PurePosixPath(fold(posixpath.normpath(path)))
                referenced = list(at_or_below.get(key, ()))
                for parent in key.parents:
                    referenced.extend(subtrees.get(parent, ()))
                referenced.sort()
            else:
                normalized = fold(module.normpath(path))
                referenced = sorted(item for item in self.paths
                    if (normalized == fold(module.normpath(item))
                        if item in self.broad_paths or broad_reference(item, self.home, windows) else overlaps(normalized, fold(item), windows)))
            if referenced:
                reasons[path] = 'scheduler references ' + ', '.join(referenced[:3])
        return reasons

    def batch(self, paths, *, allow_git=False, open_files=True, internal_links=(), dehydrate=False):
        reasons = self.scheduler_holds(paths)
        windows = self.host.kind == 'powershell'
        pending = list(dict.fromkeys(path for path in paths if path not in reasons))
        if not pending:
            return reasons
        try:
            if windows:
                encoded = base64.b64encode(json.dumps(pending).encode()).decode()
                script = POWERSHELL_BATCH.replace('PATHS_BASE64', encoded).replace('ALLOW_GIT', '$true' if allow_git else '$false')
                result = disk.powershell(self.host, script, check=False, timeout=900)
                if result.returncode:
                    detail = result.stderr.decode(errors='replace').strip() or 'protection check failed'
                    return dict(reasons, **{path: detail for path in pending})
                checked = json.loads(result.stdout)
            else:
                request = [pending, allow_git, open_files]
                timeout = 900
                scanner = PREVIEW_SCANNER.get() if self.host.ssh is None and self.host.kind == 'posix' else None
                if scanner and open_files != 'only':
                    deadline = time.monotonic() + 840
                    clear = reclaim_probe.native_scan('descendants', scanner=scanner, allow_git=allow_git,
                                                      paths=[os.fsencode(path).hex() for path in pending])
                    if clear is None:
                        PREVIEW_SCANNER.set(None)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    timeout = remaining + 60
                    scanned = [path for path, ok in zip(pending, clear, strict=True) if ok] if clear else []
                    request.extend([sorted(internal_links), dehydrate, scanned, deadline])
                elif internal_links or dehydrate:
                    request.append(sorted(internal_links))
                    if dehydrate:
                        request.append(True)
                checked = disk.python(self.host, POSIX_BATCH, timeout=timeout, stdin_bytes=json.dumps(request).encode())
            if not isinstance(checked, dict):
                raise ValueError('invalid protection response')
            for path in pending:
                reason = checked.get(path)
                reasons[path] = reason if isinstance(reason, str) else 'protection check incomplete: missing or invalid result'
        except (TimeoutError, subprocess.TimeoutExpired):
            reasons.update({path: 'protection check timed out' for path in pending})
        except Exception as exc:
            reasons.update({path: 'protection check incomplete: ' + str(exc) for path in pending})
        return reasons


def psquote(value):
    return "'" + value.replace("'", "''") + "'"


def collect(host):
    if host.kind == 'powershell':
        script = r'''$ErrorActionPreference='Stop'
$actions=@(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { $_.Actions } | Select-Object Execute,Arguments,WorkingDirectory)
$envs=@{}; Get-ChildItem Env: | Where-Object { $_.Value -match '^[A-Za-z]:[\\/]' } | ForEach-Object { $envs[$_.Name]=$_.Value }
@{home=$env:USERPROFILE;text=($actions | ConvertTo-Json -Depth 6);env=$envs;errors=@()} | ConvertTo-Json -Depth 6 -Compress'''
        obj = json.loads(disk.powershell(host, script, timeout=120).stdout)
    else:
        obj = disk.python(host, SCHEDULERS)
    paths = extract_paths(obj['text'], obj['home'], host.kind == 'powershell', obj.get('env'))
    for path in tuple(paths):
        if any(c in path for c in '*?['):
            module = ntpath if host.kind == 'powershell' else posixpath
            paths.add(module.dirname(re.split(r'[*?\[]', path)[0]))
    return Protection(host, obj['home'], paths, obj['errors'], darwin=obj.get('darwin', False))
