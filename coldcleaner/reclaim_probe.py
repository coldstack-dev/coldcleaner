"""Stdlib probe sent to a cleanup host; every operation uses an explicit path."""
import errno
import hashlib
import heapq
from bisect import bisect_left
from contextlib import ExitStack, closing, contextmanager, suppress
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import json
import math
import os
from pathlib import Path
from pathlib import PurePosixPath
import re
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
import time
from urllib.parse import unquote, urlsplit
import uuid

if __package__:
    from .locking import lock


AGENT_WORKTREE_IDLE_DAYS = 3
AGENT_PRESETS = ('.t3/worktrees', '.codex/worktrees', '.claude/worktrees', '.cursor/worktrees',
                 '.opencode/worktrees', '.local/share/opencode/worktree', '.antigravity/worktrees',
                 '.gemini/antigravity/worktrees', '.gemini/antigravity/scratch')
AGENT_ROOTS = (*AGENT_PRESETS, 'worktrees', '.windsurf/worktrees', 'conductor/workspaces')
NODE_LOCKS = ('package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb')
PYTHON_MANIFESTS = ('pyproject.toml', 'setup.py', 'setup.cfg', 'requirements.txt', 'Pipfile', 'uv.lock', 'poetry.lock')
REBUILDABLE = {
    'node_modules': (('package.json',), NODE_LOCKS, True),
    'target': (('Cargo.toml',), (), False),
    **{name: ((), PYTHON_MANIFESTS, False) for name in ('.venv', 'venv', '.pytest_cache', '.mypy_cache', '.ruff_cache')},
}
DEHYDRATE = {
    '.next': (('package.json',), NODE_LOCKS, True),
    '__pycache__': ((), PYTHON_MANIFESTS, True),
    'dist': ((), PYTHON_MANIFESTS, False),
}
CARGO_ENTRIES = {'debug', 'release', 'doc', 'package', 'tmp', 'rls', 'CACHEDIR.TAG', '.rustc_info.json', '.cargo-lock'}
NODE_MARKERS = ('.package-lock.json', '.yarn-integrity', '.modules.yaml', '.yarn-state.yml', '.pnpm')
VENV_ENTRIES = {'bin', 'lib', 'lib64', 'include', 'share', 'etc', 'Scripts', 'Lib', 'Include', 'pyvenv.cfg', '.gitignore',
                'CACHEDIR.TAG', '.lock'}
NODE_HIDDEN = {'.bin', '.cache', '.vite', '.vite-temp', '.esbuild', '.turbo', *NODE_MARKERS}
PYTHON_LIB_ENTRIES = {'site-packages', 'dist-packages', 'lib-dynload'}
PYTEST_ENTRIES = {('README.md', False), ('.gitignore', False), ('CACHEDIR.TAG', False), ('v', True), ('v/cache', True),
                  ('v/cache/nodeids', False), ('v/cache/lastfailed', False), ('v/cache/stepwise', False)}
MYPY_ENTRIES = {'CACHEDIR.TAG', '.gitignore', 'plugins_snapshot.json', 'missing_stubs'}
MYPY_SUFFIXES = ('.meta.json', '.data.json', '.ff')
MYPY_SQLITE_SIDECARS = ('cache.db-wal', 'cache.db-shm', 'cache.db-journal')


def write_agent_tar(path, members, output):
    root = Path(path)
    members = set(members)
    with tarfile.open(fileobj=output, mode='w|') as archive:
        for base, dirs, files, fd in os.fwalk(root, follow_symlinks=False):
            prefix = Path(base).relative_to(root.parent)
            dirs[:] = [name for name in dirs if str(prefix / name) in members]
            for name in ['.', *files, *dirs]:
                member = str(prefix / name)
                if member not in members:
                    continue
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                item = tarfile.TarInfo(member)
                item.mode = stat.S_IMODE(info.st_mode)
                item.mtime = info.st_mtime
                if stat.S_ISDIR(info.st_mode):
                    if name == '.':
                        item.type = tarfile.DIRTYPE
                        archive.addfile(item)
                elif stat.S_ISLNK(info.st_mode):
                    target = internal_link(Path(base) / name, root, root)
                    item.type = tarfile.SYMTYPE
                    item.linkname = target
                    archive.addfile(item)
                elif stat.S_ISREG(info.st_mode):
                    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as source:
                        current = os.fstat(source.fileno())
                        if not os.path.samestat(info, current):
                            raise ValueError('source changed while archiving')
                        item.size = current.st_size
                        archive.addfile(item, source)
                else:
                    raise ValueError('special file: ' + member)


def sha256_hex(stream):
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(chunk)
    return digest.hexdigest()


def archive_identity(info):
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('verified archive is not a regular file')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify_payload(archive, receipt):
    identity = archive_identity(archive.lstat())
    with archive.open('rb') as stream:
        if archive_identity(os.fstat(stream.fileno())) != identity or sha256_hex(stream) != receipt.get('archive_sha256'):
            raise ValueError('verified archive SHA-256 mismatch')
    if archive_identity(archive.lstat()) != identity:
        raise ValueError('verified archive changed before removal')
    return identity


def verified_receipt(data, keep):
    if hashlib.sha256(data).hexdigest() != keep.get('receipt_sha256'):
        raise ValueError('verified archive receipt changed before removal')
    return json.loads(data)


def preservation_destination(source, receipt):
    destination = Path(receipt['destination'])
    def identity(info):
        return [info.st_dev, info.st_ino, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    try:
        original = source.lstat()
        if not stat.S_ISREG(original.st_mode):
            raise ValueError('preservation receipt requires a regular source file')
        if not destination.is_absolute() or destination.resolve(strict=True) != destination or overlap(destination, receipt['path']):
            raise ValueError('preservation destination must be an independent file outside the cleanup target')
        before = destination.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or os.path.samestat(original, before):
            raise ValueError('preservation destination is not an independent regular file')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
        for path, snapshot, reason in (
                (source, original, 'preservation receipt sha256 does not match the original'),
                (destination, before, 'preservation destination changed or its sha256 does not match')):
            with os.fdopen(os.open(path, flags), 'rb') as stream:
                if identity(os.fstat(stream.fileno())) != identity(snapshot) or sha256_hex(stream) != receipt['sha256']:
                    raise ValueError(reason)
        if identity(source.lstat()) != identity(original):
            raise ValueError('preservation source changed during verification')
        if identity(destination.lstat()) != identity(before) or destination.resolve(strict=True) != destination:
            raise ValueError('preservation destination changed')
        return identity(before)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f'preservation destination unavailable: {exc}') from None


def windows_change_time(kernel, handle, path):
    import ctypes
    from ctypes import wintypes

    class FileBasicInfo(ctypes.Structure):
        _fields_ = [('creation', ctypes.c_longlong), ('access', ctypes.c_longlong),
                    ('write', ctypes.c_longlong), ('change', ctypes.c_longlong),
                    ('attributes', wintypes.DWORD)]

    query = kernel.GetFileInformationByHandleEx
    query.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    query.restype = wintypes.BOOL
    info = FileBasicInfo()
    if not query(handle, 0, ctypes.byref(info), ctypes.sizeof(info)) or info.change <= 0:
        raise ValueError('Windows change time unavailable: ' + str(path))
    return info.change


@lru_cache(maxsize=1)
def windows_file_api(load):
    import ctypes
    from ctypes import wintypes
    kernel = load('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    ntdll = load('ntdll')
    ntdll.NtQueryInformationFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_ulong, ctypes.c_int]
    class Streams(ctypes.Structure):
        _fields_ = [('size', ctypes.c_longlong), ('name', wintypes.WCHAR * 296)]
    kernel.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(Streams), wintypes.DWORD]
    kernel.FindFirstStreamW.restype = wintypes.HANDLE
    kernel.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Streams)]
    kernel.FindClose.argtypes = [wintypes.HANDLE]
    return kernel, ntdll, Streams


def windows_file_safety(path, approval=False):
    import ctypes
    kernel, ntdll, Streams = windows_file_api(ctypes.WinDLL)
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x02000000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ValueError('Windows path is open or unreadable: ' + str(path))
    try:
        change = windows_change_time(kernel, handle, path) if approval else None
        directory = os.path.isdir(path)
        if not directory:
            users = ctypes.create_string_buffer(65536)
            status = ntdll.NtQueryInformationFile(handle, (ctypes.c_void_p * 2)(), users, len(users), 47)
            if status or ctypes.c_ulong.from_buffer(users).value:
                raise ValueError('Windows file is mapped by a running program: ' + str(path))
    finally:
        kernel.CloseHandle(handle)
    if not directory:
        handle = kernel.CreateFileW(str(path), 0x2, 7, None, 3, 0, None)
        if handle != ctypes.c_void_p(-1).value:
            kernel.CloseHandle(handle)
        elif ctypes.get_last_error() == 32:
            raise ValueError('Windows file is mapped by a running program or driver: ' + str(path))
    stream = Streams()
    handle = kernel.FindFirstStreamW(str(path), 0, ctypes.byref(stream), 0)
    if handle == ctypes.c_void_p(-1).value:
        if ctypes.get_last_error() != 38:
            raise ValueError('NTFS stream inventory incomplete: ' + str(path))
        return change
    try:
        while True:
            if stream.name.split(':') != ['', '', '$DATA']:
                raise ValueError('NTFS alternate streams require preservation: ' + str(path))
            if not kernel.FindNextStreamW(handle, ctypes.byref(stream)):
                if ctypes.get_last_error() != 38:
                    raise ValueError('NTFS stream inventory incomplete: ' + str(path))
                break
    finally:
        kernel.FindClose(handle)
    return change


def require_ntfs(path):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    query = kernel.GetVolumeInformationW
    query.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                      wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD,
                      wintypes.LPWSTR, wintypes.DWORD]
    query.restype = wintypes.BOOL
    filesystem = ctypes.create_unicode_buffer(32)
    if not query(path.anchor, None, 0, None, None, None, filesystem, len(filesystem)) or filesystem.value != 'NTFS':
        raise ValueError('Windows approval needs an NTFS source: ' + str(path))


def git(path, *args, check=True, binary=False, data=None):
    result = subprocess.run(['git', '-C', str(path), *args], capture_output=True, text=not binary, input=data,
                            env={**os.environ, 'GIT_OPTIONAL_LOCKS': '0', 'GIT_TERMINAL_PROMPT': '0',
                                 'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1'})
    if check and result.returncode:
        raise RuntimeError(os.fsdecode(result.stderr).strip() or 'Git check failed')
    if binary:
        return result.stdout
    return result.stdout.strip() if check else result


def real_key(path):
    fold = str.casefold if sys.platform == 'darwin' else os.path.normcase
    return fold(os.path.realpath(path))


def overlap(a, b):
    return overlap_keys(real_key(a), real_key(b))


def overlap_keys(a, b):
    try:
        return os.path.commonpath((a, b)) in (a, b)
    except ValueError:
        return False


def contains_key(outer, inner):
    return os.path.commonpath((outer, inner)) == outer


def broad_folder(reference, key, broad):
    for item in broad:
        if real_key(item) == key:
            try:
                if os.path.samefile(reference, item):
                    return True
            except OSError:
                pass
    return False


def contained(path, root):
    root = os.path.normcase(os.path.abspath(os.path.expandvars(os.path.expanduser(root))))
    return Path(os.path.normcase(os.path.abspath(path))).is_relative_to(root)


def agent_path(path):
    home = Path.home()
    path = Path(path)
    if not path.is_relative_to(home):
        return False
    parts = path.relative_to(home).parts[:-1]
    return (any(home / root in path.parents for root in AGENT_ROOTS) or '.worktrees' in parts
            or any(parts[index:index + 2] == ('.claude', 'worktrees') for index in range(len(parts))))


def _lstat_if_present(path):
    try:
        return os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


@contextmanager
def state_database(database):
    # Another name for this file can have a live WAL beside that name.
    if _ensure_not_symlink(database, 'agent database').st_nlink > 1:
        raise ValueError('agent database has a hard link')
    # SQLite's mode=ro can create sidecars for a closed WAL database. Immutable
    # reads ignore live WAL commits, so use them only for a stable, idle file.
    wal = Path(str(database) + '-wal')
    uri = database.as_uri() + '?mode=ro'
    before = session_key(database)
    idle = _lstat_if_present(wal) is None
    if idle:
        if _lstat_if_present(str(database) + '-journal') is not None:
            raise ValueError('agent database has a rollback journal')
        uri += '&immutable=1'
    elif _lstat_if_present(str(database) + '-shm') is None:
        raise ValueError('agent database WAL has no shared memory file')
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as db:
        yield db
    if idle and (session_key(database) != before or _lstat_if_present(wal) is not None
                 or _lstat_if_present(str(database) + '-journal') is not None):
        raise ValueError('agent database changed during inventory')


def threads():
    root = Path.home() / '.t3/userdata'
    database = root / 'statev2.sqlite'
    if _lstat_if_present(root) is None:
        return None
    with state_database(database) as db:
        rows = db.execute('''SELECT t.payload_json, t.archived_at, EXISTS
              (SELECT 1 FROM orchestration_v2_projection_runs r WHERE r.thread_id=t.thread_id
               AND r.status IN ('running','waiting')) FROM orchestration_v2_projection_threads t
            WHERE t.deleted_at IS NULL''')
        paths = []
        for text, archived, running in rows:
            row = json.loads(text)
            settled = row.get('settledOverride') == 'settled' or (
                not row.get('settledOverride') and
                (row.get('settledAt') or '') > (row.get('unsettledAt') or ''))
            if running or row.get('pinnedAt') or row.get('pinOrderKey') is not None or (
                    not settled and (not (row.get('archivedAt') or archived) or agent_path(row.get('worktreePath') or ''))):
                if row.get('worktreePath'):
                    paths.append(row['worktreePath'])
                elif row.get('projectId'):
                    project = db.execute('SELECT workspace_root FROM projection_projects WHERE project_id=?',
                                         (row['projectId'],)).fetchone()
                    if project:
                        paths.append(project[0])
        return paths


def codex_threads():
    root = Path.home() / '.codex'
    if _lstat_if_present(root) is None:
        return None
    databases = sorted(
        (root / name for name in os.listdir(root) if name.startswith('state_') and name.endswith('.sqlite')),
        key=lambda database: int(database.stem.removeprefix('state_')),
    )
    if not databases:
        raise ValueError('no state_*.sqlite in ' + str(root))
    with state_database(databases[-1]) as db:
        rows = db.execute('SELECT cwd, MAX(updated_at) FROM threads WHERE archived = 0 GROUP BY cwd').fetchall()
    broad = {os.path.normcase(str(Path.home())), os.path.normcase(os.path.abspath(os.sep))}
    if not all(isinstance(cwd, str) and isinstance(updated, int) for cwd, updated in rows):
        raise ValueError('unexpected threads.cwd or threads.updated_at type')
    return [(cwd, updated) for cwd, updated in rows if os.path.normcase(os.path.abspath(cwd)) not in broad]


def raise_error(error):
    raise error


def unique_keys(pairs):
    if len({key for key, _ in pairs}) != len(pairs):
        raise ValueError('duplicate key')
    return dict(pairs)


def record_cwds(value, session, parents=()):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == 'cwd' and isinstance(item, str):
                yield item
            elif key == 'cwd' and not (parents == ('input_schema', 'properties') and isinstance(item, dict)):
                raise ValueError('unexpected cwd in ' + str(session))
            else:
                yield from record_cwds(item, session, (parents + (key,))[-2:])
    elif isinstance(value, list):
        for item in value:
            yield from record_cwds(item, session)


def claude_cwds(lines, session):
    earlier = False
    for line in lines:
        if earlier and not line.rstrip(b'\r\n').strip(b'\0'):
            continue
        if line.strip():
            earlier = True
            try:
                record = json.loads(line, object_pairs_hook=unique_keys)
            except ValueError:
                raise ValueError('unexpected cwd in ' + str(session)) from None
            yield from record_cwds(record, session)


def windows_cwd(cwd):
    drive = re.fullmatch(r'/mnt/([A-Za-z])(/.*)?', cwd)
    return drive[1].upper() + ':\\' + (drive[2] or '').strip('/').replace('/', '\\') if drive else cwd


CLAUDE_SESSION_CACHE = '~/.cache/coldcleaner/claude-sessions.json'


def load_session_cache():
    try:
        found = json.loads(Path(expanded(CLAUDE_SESSION_CACHE)).read_text())
    except (OSError, ValueError):
        return {}
    valid = lambda entry: (isinstance(entry, dict) and isinstance(entry.get('stat'), list) and len(entry['stat']) == 5
                           and all(type(item) is int for item in entry['stat'])
                           and isinstance(entry.get('cwds'), list) and all(isinstance(cwd, str) for cwd in entry['cwds']))
    return found if isinstance(found, dict) and all(valid(entry) for entry in found.values()) else {}


RACY_SECONDS = 2


def session_key(session):
    status = session.stat()
    return status.st_mtime, [status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns]


def read_session(session, cache):
    for _ in range(3):
        updated, key = session_key(session)
        entry = cache.get(str(session))
        if not (entry and entry['stat'] == key and time.time() - updated >= RACY_SECONDS):
            with session.open('rb') as lines:
                entry = dict(stat=key, cwds=sorted(set(claude_cwds(lines, session))))
        if session_key(session)[1] == key:
            return updated, entry
    raise ValueError('Claude Code session kept changing while it was read: ' + str(session))


def claude_threads(since=None, cached=True):
    root = Path.home() / '.claude' / 'projects'
    root_info = _lstat_if_present(root)
    if root_info is None:
        return None
    if stat.S_ISLNK(root_info.st_mode) or getattr(root_info, 'st_file_attributes', 0) & 1024:
        raise ValueError('symlink in Claude Code sessions: ' + str(root))
    latest = {}
    cache, seen = load_session_cache() if cached else {}, {}
    for directory, folders, names in os.walk(root, onerror=raise_error):
        for name in folders + names:
            entry_path = os.path.join(directory, name)
            try:
                entry_info = os.lstat(entry_path)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(entry_info.st_mode) or getattr(entry_info, 'st_file_attributes', 0) & 1024:
                raise ValueError('symlink in Claude Code sessions: ' + entry_path)
        for name in names:
            if not name.endswith('.jsonl'):
                continue
            session = Path(directory) / name
            try:
                if since is not None and session.stat().st_mtime <= since:
                    if str(session) in cache:
                        seen[str(session)] = cache[str(session)]
                    continue
                updated, seen[str(session)] = read_session(session, cache)
            except FileNotFoundError:
                continue
            for cwd in seen[str(session)]['cwds']:
                cwd = windows_cwd(cwd) if os.name == 'nt' and cwd.startswith('/') else cwd
                if '\0' in cwd or not os.path.isabs(cwd) and not (os.name == 'nt' and cwd.startswith('/')):
                    raise ValueError('unexpected cwd in ' + str(session))
                latest[cwd] = max(latest.get(cwd, updated), updated)
    if cached is True and seen != cache:
        save_size_cache(CLAUDE_SESSION_CACHE, seen)
    broad = {os.path.normcase(str(Path.home())), os.path.normcase(os.path.abspath(os.sep))}
    return [(cwd, updated) for cwd, updated in latest.items() if os.path.normcase(os.path.abspath(cwd)) not in broad]


def t3_threads():
    found = threads()
    return None if found is None else [(path, None) for path in found]


ISO_DATETIME = re.compile(
    r'^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})?$',
    re.ASCII,
)
AGENT_PATH_KEYS = frozenset((
    'cwd', 'workspace', 'workspacePath', 'workspace_path', 'folder', 'folderUri',
    'directory', 'projectPath', 'project_path', 'worktree', 'worktreePath', 'configURIPath',
))
AGENT_URI_LIST_KEYS = frozenset(('workspace_uris', 'workspaceUris', 'workspaces'))
AGENT_ACTIVE_STATUSES = frozenset((
    'running', 'active', 'waiting', 'in_progress', 'busy', 'working', 'streaming',
    'cascade_run_status_running', 'cascade_run_status_waiting_for_user', 'cascade_run_status_pending',
))
AGENT_IDLE_STATUSES = frozenset((
    '', 'idle', 'done', 'completed', 'cancelled', 'canceled', 'error', 'failed', 'stopped', 'archived',
    'cascade_run_status_idle', 'cascade_run_status_done', 'cascade_run_status_completed',
    'cascade_run_status_cancelled', 'cascade_run_status_error',
))


def _broad_dirs():
    return {os.path.normcase(str(Path.home())), os.path.normcase(os.path.abspath(os.sep))}


def _parse_timestamp(value):
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError('unexpected boolean timestamp')
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value < 0:
            raise ValueError('invalid numeric timestamp: ' + repr(value))
        return float(value) / 1000.0 if value >= 10**11 else float(value)
    if not isinstance(value, str):
        raise ValueError('unexpected timestamp type: ' + type(value).__name__)
    text = value.strip()
    if not text:
        return None
    match = ISO_DATETIME.fullmatch(text)
    if not match:
        raise ValueError('invalid timestamp: ' + repr(value))
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    if year == 1 and month == 1 and day == 1 and hour == 0 and minute == 0 and second == 0:
        return 0.0
    offset_text = match.group(8)
    tz = timezone.utc
    if offset_text and offset_text != 'Z':
        sign = 1 if offset_text[0] == '+' else -1
        digits = offset_text[1:].replace(':', '')
        tz = timezone(timedelta(minutes=sign * (int(digits[:2]) * 60 + int(digits[2:]))))
    return datetime(year, month, day, hour, minute, second, tzinfo=tz).timestamp()


def _file_uri_to_path(value):
    if not isinstance(value, str):
        raise ValueError('unexpected workspace path type: ' + type(value).__name__)
    if not value:
        return None
    if '\0' in value:
        raise ValueError('NUL byte in workspace path')
    stripped = value.strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if lower.startswith('file://'):
        parsed = urlsplit(stripped)
        if parsed.netloc and parsed.netloc.lower() != 'localhost':
            return None
        decoded = unquote(parsed.path)
        if '\0' in decoded:
            raise ValueError('NUL byte in workspace URI')
        if re.match(r'^/[A-Za-z]:[\\/]', decoded):
            decoded = decoded[1:]
            if os.name == 'nt':
                decoded = decoded.replace('/', '\\')
        elif os.name == 'nt' and decoded.startswith('/'):
            decoded = windows_cwd(decoded)
        return decoded
    if '://' in stripped:
        return None
    converted = windows_cwd(value) if os.name == 'nt' and value.startswith('/') else value
    if not os.path.isabs(converted) and not (os.name == 'nt' and converted.startswith('/')):
        raise ValueError('non-absolute workspace path: ' + repr(value))
    return converted


def _merge_decoded_path(found, path, updated, broad):
    if not isinstance(path, str):
        raise ValueError('unexpected workspace path type: ' + type(path).__name__)
    if not path:
        return
    if '\0' in path:
        raise ValueError('NUL byte in workspace path')
    converted = windows_cwd(path) if os.name == 'nt' and path.startswith('/') else path
    if not os.path.isabs(converted) and not (os.name == 'nt' and converted.startswith('/')):
        raise ValueError('non-absolute workspace path: ' + repr(path))
    if os.path.normcase(os.path.abspath(converted)) in broad:
        return
    if converted not in found or updated is None:
        found[converted] = updated
    elif found[converted] is not None and updated > found[converted]:
        found[converted] = updated


def _merge_workspace(found, raw_path, updated, broad):
    converted = _file_uri_to_path(raw_path)
    if not converted:
        return
    _merge_decoded_path(found, converted, updated, broad)


def _vscode_app_roots(app_name):
    home = Path.home()
    candidates = []
    if os.name == 'nt':
        appdata = os.environ.get('APPDATA', '')
        if appdata:
            candidates.append(Path(appdata) / app_name / 'User')
    elif sys.platform == 'darwin':
        candidates.append(home / 'Library' / 'Application Support' / app_name / 'User')
    else:
        candidates.append(home / '.config' / app_name / 'User')
        xdg = os.environ.get('XDG_CONFIG_HOME', '')
        if xdg and os.path.isabs(xdg):
            extra = Path(xdg) / app_name / 'User'
            if extra not in candidates:
                candidates.append(extra)
    return candidates


def _ensure_not_symlink(path, label):
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
        raise ValueError(f'symlink in {label} state: {path}')
    return info


def _lstat_state_path(path, label):
    info = _lstat_if_present(path)
    if info is None:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
        raise ValueError(f'symlink in {label} state: {path}')
    return info


def _strip_jsonc(text):
    text = text.lstrip('\ufeff')
    out = []
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch == '"':
            start = index
            index += 1
            while index < length:
                cur = text[index]
                if cur == '\\':
                    index += 2
                    continue
                index += 1
                if cur == '"':
                    break
            else:
                raise ValueError('unterminated string in JSONC')
            out.append(text[start:index])
        elif ch == '/' and index + 1 < length and text[index + 1] == '/':
            index += 2
            while index < length and text[index] not in '\r\n':
                index += 1
        elif ch == '/' and index + 1 < length and text[index + 1] == '*':
            end = text.find('*/', index + 2)
            if end == -1:
                raise ValueError('unterminated block comment in JSONC')
            out.append(' ')
            index = end + 2
        else:
            out.append(ch)
            index += 1
    no_comments = ''.join(out)
    result = []
    index = 0
    length = len(no_comments)
    last_sig = ''
    while index < length:
        ch = no_comments[index]
        if ch == '"':
            start = index
            index += 1
            while index < length:
                cur = no_comments[index]
                if cur == '\\':
                    index += 2
                    continue
                index += 1
                if cur == '"':
                    break
            result.append(no_comments[start:index])
            last_sig = '"'
        elif ch == ',':
            look = index + 1
            while look < length and no_comments[look] in ' \t\r\n':
                look += 1
            if look < length and no_comments[look] in '}]' and last_sig not in ('', '[', '{', ','):
                index += 1
                continue
            result.append(ch)
            last_sig = ','
            index += 1
        else:
            result.append(ch)
            if ch not in ' \t\r\n':
                last_sig = ch
            index += 1
    return ''.join(result)


def _register_code_workspace(found, ws_path, updated, broad, app_name):
    target = Path(ws_path)
    linfo = _lstat_state_path(target, app_name)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError as exc:
        if updated is not None and exc.errno == errno.ENOENT:
            _merge_decoded_path(found, ws_path, updated, broad)
            return
        raise ValueError(f'unreadable {app_name} workspace file {target}: {exc}') from None
    except OSError as exc:
        if exc.errno == getattr(errno, 'ELOOP', -1):
            raise ValueError(f'symlink in {app_name} state: {target}') from None
        raise ValueError(f'unreadable {app_name} workspace file {target}: {exc}') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
                or (linfo is not None and not os.path.samestat(linfo, info))):
            raise ValueError(f'unreadable {app_name} workspace file {target}: not a regular file')
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            fd = None
            raw_text = stream.read()
        ws_obj = json.loads(_strip_jsonc(raw_text))
    except (OSError, ValueError) as exc:
        raise ValueError(f'unreadable {app_name} workspace file {target}: {exc}') from None
    finally:
        if fd is not None:
            os.close(fd)
    if not isinstance(ws_obj, dict):
        raise ValueError(f'malformed {app_name} workspace file {target}: expected JSON object')
    folders = ws_obj.get('folders')
    if not isinstance(folders, list):
        raise ValueError(f'malformed {app_name} workspace file {target}: missing folders list')
    _merge_decoded_path(found, ws_path, updated, broad)
    ws_parent = str(target.parent)
    for entry in folders:
        if not isinstance(entry, dict):
            raise ValueError(f'malformed folder entry in {app_name} workspace file {target}')
        uri = entry.get('uri')
        member_path = entry.get('path')
        if uri is not None:
            if not isinstance(uri, str):
                raise ValueError(f'malformed folder uri in {app_name} workspace file {target}')
            _merge_workspace(found, uri, updated, broad)
        elif member_path is not None:
            if not isinstance(member_path, str) or not member_path or '\0' in member_path:
                raise ValueError(f'malformed folder path in {app_name} workspace file {target}')
            lower = member_path.lower()
            if lower.startswith('file://') or '://' in member_path:
                _merge_workspace(found, member_path, updated, broad)
            else:
                converted = windows_cwd(member_path) if os.name == 'nt' and member_path.startswith('/') else member_path
                if os.path.isabs(converted) or (os.name == 'nt' and converted.startswith('/')):
                    resolved = os.path.normpath(converted)
                else:
                    resolved = os.path.normpath(os.path.join(ws_parent, converted))
                _merge_decoded_path(found, resolved, updated, broad)
        else:
            raise ValueError(f'malformed folder entry in {app_name} workspace file {target}')


def _register_vscode_reference(found, raw_value, updated, broad, app_name):
    converted = _file_uri_to_path(raw_value)
    if not converted:
        return False
    if converted.casefold().endswith('.code-workspace'):
        _register_code_workspace(found, converted, updated, broad, app_name)
    else:
        _merge_decoded_path(found, converted, updated, broad)
    return True


def _vscode_window_refs(window_obj, app_name='IDE'):
    if not isinstance(window_obj, dict):
        raise ValueError(f'malformed {app_name} window entry: expected object')
    refs = []
    for key in ('folder', 'folderUri', 'workspace', 'workspaceUri', 'configURIPath'):
        if key not in window_obj or window_obj[key] is None:
            continue
        value = window_obj[key]
        if isinstance(value, str):
            if not value.strip():
                raise ValueError(f'malformed {app_name} window field {key}: empty string')
            refs.append(value)
        elif key == 'workspace' and isinstance(value, dict):
            matched = False
            for subkey in ('configURIPath', 'configPath'):
                if subkey not in value or value[subkey] is None:
                    continue
                subval = value[subkey]
                if not isinstance(subval, str) or not subval.strip():
                    raise ValueError(f'malformed {app_name} window field workspace.{subkey}')
                refs.append(subval)
                matched = True
            if not matched:
                raise ValueError(f'malformed {app_name} window field workspace: missing configPath')
        else:
            raise ValueError(f'malformed {app_name} window field {key}: unexpected {type(value).__name__}')
    if 'workspaceIdentifier' in window_obj and window_obj['workspaceIdentifier'] is not None:
        ident = window_obj['workspaceIdentifier']
        if not isinstance(ident, dict):
            raise ValueError(f'malformed {app_name} window field workspaceIdentifier: expected object')
        matched = False
        for subkey in ('configURIPath', 'configPath'):
            if subkey not in ident or ident[subkey] is None:
                continue
            subval = ident[subkey]
            if not isinstance(subval, str) or not subval.strip():
                raise ValueError(f'malformed {app_name} window field workspaceIdentifier.{subkey}')
            refs.append(subval)
            matched = True
        if not matched:
            raise ValueError(f'malformed {app_name} window field workspaceIdentifier: missing configPath')
    return refs


def _vscode_workspaces(app_name, broad):
    found = {}
    installed = False
    for user_dir in _vscode_app_roots(app_name):
        user_info = _lstat_state_path(user_dir, app_name)
        if user_info is None:
            continue
        if not stat.S_ISDIR(user_info.st_mode):
            raise ValueError(f'{app_name} user directory is not a directory: {user_dir}')
        installed = True
        global_storage = user_dir / 'globalStorage'
        gs_info = _lstat_state_path(global_storage, app_name)
        if gs_info is not None:
            if not stat.S_ISDIR(gs_info.st_mode):
                raise ValueError(f'{app_name} globalStorage is not a directory: {global_storage}')
            storage = global_storage / 'storage.json'
            storage_info = _lstat_state_path(storage, app_name)
            if storage_info is not None:
                if not stat.S_ISREG(storage_info.st_mode):
                    raise ValueError(f'{app_name} storage.json is not a regular file: {storage}')
                try:
                    storage_mtime = storage_info.st_mtime
                    data = json.loads(storage.read_text(encoding='utf-8'))
                except (OSError, ValueError) as exc:
                    raise ValueError(f'unreadable {app_name} storage.json: {exc}') from None
                if not isinstance(data, dict):
                    raise ValueError(f'malformed {app_name} storage.json')
                windows_state = data.get('windowsState')
                if windows_state is not None:
                    if not isinstance(windows_state, dict):
                        raise ValueError(f'malformed {app_name} storage.json: windowsState must be an object')
                    opened = windows_state.get('openedWindows')
                    if opened is not None:
                        if not isinstance(opened, list):
                            raise ValueError(f'malformed {app_name} storage.json: openedWindows must be a list')
                        for item in opened:
                            if not isinstance(item, dict):
                                raise ValueError(f'malformed {app_name} storage.json: openedWindows entry must be an object')
                            for ref in _vscode_window_refs(item, app_name):
                                _register_vscode_reference(found, ref, None, broad, app_name)
                    last_active = windows_state.get('lastActiveWindow')
                    if last_active is not None:
                        if not isinstance(last_active, dict):
                            raise ValueError(f'malformed {app_name} storage.json: lastActiveWindow must be an object')
                        for ref in _vscode_window_refs(last_active, app_name):
                            _register_vscode_reference(found, ref, storage_mtime, broad, app_name)
        ws_root = user_dir / 'workspaceStorage'
        ws_root_info = _lstat_state_path(ws_root, app_name)
        if ws_root_info is not None:
            if not stat.S_ISDIR(ws_root_info.st_mode):
                raise ValueError(f'{app_name} workspaceStorage is not a directory: {ws_root}')
            for entry in ws_root.iterdir():
                entry_info = _ensure_not_symlink(entry, app_name)
                if not stat.S_ISDIR(entry_info.st_mode):
                    continue
                ws_file = entry / 'workspace.json'
                ws_file_info = _lstat_state_path(ws_file, app_name)
                has_lock = False
                newest = ws_file_info.st_mtime if ws_file_info is not None else 0.0
                for child in entry.iterdir():
                    if child.name.endswith('.lock'):
                        has_lock = True
                    elif child.name in ('state.vscdb', 'state.vscdb-wal'):
                        try:
                            newest = max(newest, os.lstat(child).st_mtime)
                        except FileNotFoundError:
                            pass
                if ws_file_info is None:
                    if has_lock:
                        raise ValueError(f'locked {app_name} workspaceStorage entry missing workspace.json: {entry}')
                    continue
                if not stat.S_ISREG(ws_file_info.st_mode):
                    raise ValueError(f'{app_name} workspace.json is not a regular file: {ws_file}')
                try:
                    ws_data = json.loads(ws_file.read_text(encoding='utf-8'))
                except (OSError, ValueError) as exc:
                    raise ValueError(f'unreadable {app_name} workspace.json in {entry}: {exc}') from None
                if not isinstance(ws_data, dict):
                    raise ValueError(f'malformed {app_name} workspace.json in {entry}')
                updated = None if has_lock else newest
                resolved_refs = 0
                for key in ('folder', 'workspace', 'configuration'):
                    if key not in ws_data or ws_data[key] is None:
                        continue
                    raw = ws_data[key]
                    if isinstance(raw, str):
                        if not raw.strip():
                            raise ValueError(f'malformed {app_name} workspace.json field {key} in {entry}')
                        if _register_vscode_reference(found, raw, updated, broad, app_name):
                            resolved_refs += 1
                    elif isinstance(raw, dict):
                        matched = False
                        for subkey in ('configURIPath', 'configPath', 'fsPath'):
                            if subkey not in raw or raw[subkey] is None:
                                continue
                            subval = raw[subkey]
                            if not isinstance(subval, str) or not subval.strip():
                                raise ValueError(f'malformed {app_name} workspace.json field {key}.{subkey} in {entry}')
                            if _register_vscode_reference(found, subval, updated, broad, app_name):
                                resolved_refs += 1
                            matched = True
                        if not matched:
                            raise ValueError(f'malformed {app_name} workspace.json field {key} in {entry}')
                    else:
                        raise ValueError(f'malformed {app_name} workspace.json field {key} in {entry}')
                if has_lock and not resolved_refs:
                    raise ValueError(f'locked {app_name} workspace.json has no resolvable workspace reference in {entry}')
    return installed, found


def _extract_agent_json_entries(data, file_mtime, active_default, broad, found):
    if not isinstance(data, (dict, list)):
        raise ValueError('expected JSON object or list')
    records = data if isinstance(data, list) else [data]
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get('killed') or record.get('archived') is True:
            continue
        time_info = record.get('time')
        if isinstance(time_info, dict) and time_info.get('archived'):
            continue
        if record.get('time_archived'):
            continue
        status = str(record.get('status') or record.get('state') or '').strip().lower()
        active = active_default or bool(record.get('active')) or bool(record.get('running')) or bool(record.get('not_fully_idle'))
        if status in AGENT_ACTIVE_STATUSES:
            active = True
        updated = None
        if not active:
            ts = None
            for key in ('updated_at', 'updatedAt', 'last_modified_time', 'lastModifiedTime', 'time_updated'):
                if record.get(key) is not None:
                    ts = _parse_timestamp(record[key])
                    break
            if ts is None and isinstance(time_info, dict) and time_info.get('updated') is not None:
                ts = _parse_timestamp(time_info['updated'])
            updated = file_mtime if ts is None else ts
        for key in AGENT_PATH_KEYS:
            value = record.get(key)
            if isinstance(value, str):
                _merge_workspace(found, value, updated, broad)
            elif value is not None:
                raise ValueError(f'unexpected {key} type')
        for key in AGENT_URI_LIST_KEYS:
            value = record.get(key)
            if value is None:
                continue
            if isinstance(value, str) and value.strip():
                value = json.loads(value) if value.strip().startswith('[') else [value]
            if not isinstance(value, list):
                raise ValueError(f'unexpected {key} type')
            for item in value:
                if isinstance(item, str):
                    _merge_workspace(found, item, updated, broad)
                elif isinstance(item, dict):
                    for subkey in ('folder', 'path', 'uri', 'workspace'):
                        if isinstance(item.get(subkey), str):
                            _merge_workspace(found, item[subkey], updated, broad)
        nested_sessions = record.get('sessions')
        if isinstance(nested_sessions, list):
            _extract_agent_json_entries(nested_sessions, file_mtime, active_default, broad, found)


def _scan_agent_state_file(path, agent_name, broad, found):
    info = _ensure_not_symlink(path, agent_name)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f'unexpected non-file in {agent_name} state: {path}')
    mtime = info.st_mtime
    is_lock = path.suffix.lower() == '.lock'
    raw = path.read_text(encoding='utf-8')
    if path.suffix.lower() == '.jsonl':
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except ValueError as exc:
                raise ValueError(f'invalid JSONL in {agent_name} state {path}: {exc}') from None
            _extract_agent_json_entries(obj, mtime, is_lock, broad, found)
        return
    stripped = raw.strip()
    if is_lock and stripped and not stripped.startswith(('{', '[')):
        for line in stripped.splitlines():
            line = line.strip()
            if line and (os.path.isabs(line) or line.lower().startswith('file://')):
                _merge_workspace(found, line, None, broad)
        return
    if not stripped:
        if is_lock:
            return
        raise ValueError(f'empty JSON in {agent_name} state: {path}')
    try:
        obj = json.loads(stripped)
    except ValueError as exc:
        raise ValueError(f'invalid JSON in {agent_name} state {path}: {exc}') from None
    _extract_agent_json_entries(obj, mtime, is_lock, broad, found)


def _scan_agent_state_dir(directory, agent_name, broad, found):
    dir_info = _lstat_state_path(directory, agent_name)
    if dir_info is None:
        return False
    if not stat.S_ISDIR(dir_info.st_mode):
        raise ValueError(f'{agent_name} state path is not a directory: {directory}')
    for base, dirs, files in os.walk(directory, onerror=raise_error):
        for name in dirs + files:
            _ensure_not_symlink(os.path.join(base, name), agent_name)
        for name in files:
            lower = name.lower()
            if lower.endswith(('.json', '.jsonl', '.lock')):
                _scan_agent_state_file(Path(base) / name, agent_name, broad, found)
    return True


def cursor_threads():
    broad = _broad_dirs()
    installed, found = _vscode_workspaces('Cursor', broad)
    dotdir = Path.home() / '.cursor'
    dotdir_info = _lstat_state_path(dotdir, 'Cursor')
    if dotdir_info is not None:
        if not stat.S_ISDIR(dotdir_info.st_mode):
            raise ValueError('Cursor state directory is not a directory: ' + str(dotdir))
        installed = True
        for name in ('ide_state.json', 'agent-state.json'):
            state_file = dotdir / name
            if _lstat_state_path(state_file, 'Cursor') is not None:
                _scan_agent_state_file(state_file, 'Cursor', broad, found)
        for child in dotdir.iterdir():
            if child.name.lower().endswith('.lock'):
                _scan_agent_state_file(child, 'Cursor', broad, found)
        for subdir in ('sessions', 'chats'):
            _scan_agent_state_dir(dotdir / subdir, 'Cursor', broad, found)
        projects = dotdir / 'projects'
        projects_info = _lstat_state_path(projects, 'Cursor')
        if projects_info is not None:
            if not stat.S_ISDIR(projects_info.st_mode):
                raise ValueError('Cursor projects path is not a directory: ' + str(projects))
            for base, dirs, files in os.walk(projects, onerror=raise_error):
                for name in dirs + files:
                    _ensure_not_symlink(os.path.join(base, name), 'Cursor')
                for name in files:
                    lower = name.lower()
                    if lower in ('project.json', 'session.json', 'active-session.json') or lower.endswith(('.jsonl', '.lock')):
                        _scan_agent_state_file(Path(base) / name, 'Cursor', broad, found)
    if not installed:
        return None
    return list(found.items())


def _read_opencode_db(database, broad, found):
    info = _ensure_not_symlink(database, 'OpenCode')
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('OpenCode database is not a regular file: ' + str(database))
    with state_database(database) as db:
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }

        def table_columns(table_name):
            return {row[1] for row in db.execute(f'PRAGMA table_info("{table_name}")')}

        def pick_updated(row_map, ts_cols, status_cols=()):
            for status_col in status_cols:
                status_val = row_map.get(status_col)
                if status_val is not None and str(status_val).strip().lower() in AGENT_ACTIVE_STATUSES:
                    return None
            for ts_col in ts_cols:
                val = row_map.get(ts_col)
                if val is not None:
                    return _parse_timestamp(val)
            return None

        def is_archived(row_map, arch_cols):
            for arch_col in arch_cols:
                val = row_map.get(arch_col)
                if val is not None and val not in (0, '', False):
                    return True
            return False

        queried_any = False

        for table in ('session', 'session_v2'):
            if table not in tables:
                continue
            cols = table_columns(table)
            path_cols = [c for c in ('directory', 'cwd', 'worktree') if c in cols]
            if not path_cols and 'path' in cols:
                path_cols = ['path']
            if not path_cols:
                raise ValueError(f'unexpected OpenCode {table} schema: missing path column')
            ts_cols = [c for c in ('time_updated', 'updated_at', 'time_created', 'created_at') if c in cols]
            arch_cols = [c for c in ('time_archived', 'archived_at', 'archived') if c in cols]
            status_cols = [c for c in ('status', 'state') if c in cols]
            select_cols = path_cols + ts_cols + arch_cols + status_cols
            query = 'SELECT ' + ', '.join(f'"{c}"' for c in select_cols) + f' FROM "{table}"'
            queried_any = True
            for row in db.execute(query):
                row_map = dict(zip(select_cols, row))
                if is_archived(row_map, arch_cols):
                    continue
                updated = pick_updated(row_map, ts_cols, status_cols)
                for col in path_cols:
                    val = row_map[col]
                    if val is None:
                        continue
                    if not isinstance(val, str):
                        raise ValueError(f'unexpected OpenCode {table}.{col} type')
                    if val:
                        _merge_workspace(found, val, updated, broad)

        if 'workspace' in tables:
            cols = table_columns('workspace')
            path_cols = [c for c in ('directory', 'worktree', 'root') if c in cols]
            if not path_cols and 'path' in cols:
                path_cols = ['path']
            ts_cols = [c for c in ('time_used', 'time_updated', 'updated_at', 'time_created', 'created_at') if c in cols]
            arch_cols = [c for c in ('time_archived', 'archived_at', 'archived') if c in cols]
            if path_cols:
                select_cols = path_cols + ts_cols + arch_cols
                query = 'SELECT ' + ', '.join(f'"{c}"' for c in select_cols) + ' FROM "workspace"'
                queried_any = True
                for row in db.execute(query):
                    row_map = dict(zip(select_cols, row))
                    if is_archived(row_map, arch_cols):
                        continue
                    updated = pick_updated(row_map, ts_cols)
                    for col in path_cols:
                        val = row_map[col]
                        if val is None:
                            continue
                        if not isinstance(val, str):
                            raise ValueError(f'unexpected OpenCode workspace.{col} type')
                        if val:
                            _merge_workspace(found, val, updated, broad)

        if 'project' in tables:
            cols = table_columns('project')
            path_cols = [c for c in ('worktree', 'directory') if c in cols]
            if not path_cols and 'path' in cols:
                path_cols = ['path']
            ts_cols = [c for c in ('time_updated', 'updated_at', 'time_created', 'created_at') if c in cols]
            arch_cols = [c for c in ('time_archived', 'archived_at', 'archived') if c in cols]
            extra_cols = ['sandboxes'] if 'sandboxes' in cols else []
            if path_cols or extra_cols:
                select_cols = path_cols + extra_cols + ts_cols + arch_cols
                query = 'SELECT ' + ', '.join(f'"{c}"' for c in select_cols) + ' FROM "project"'
                queried_any = True
                for row in db.execute(query):
                    row_map = dict(zip(select_cols, row))
                    if is_archived(row_map, arch_cols):
                        continue
                    updated = pick_updated(row_map, ts_cols)
                    for col in path_cols:
                        val = row_map[col]
                        if val is None:
                            continue
                        if not isinstance(val, str):
                            raise ValueError(f'unexpected OpenCode project.{col} type')
                        if val:
                            _merge_workspace(found, val, updated, broad)
                    if 'sandboxes' in row_map and row_map['sandboxes'] is not None:
                        raw_sb = row_map['sandboxes']
                        if not isinstance(raw_sb, str):
                            raise ValueError('unexpected OpenCode project.sandboxes type')
                        sb_text = raw_sb.strip()
                        if sb_text:
                            try:
                                sb_list = json.loads(sb_text)
                            except ValueError as exc:
                                raise ValueError(f'invalid OpenCode project.sandboxes JSON: {exc}') from None
                            if not isinstance(sb_list, list) or not all(isinstance(item, str) for item in sb_list):
                                raise ValueError('unexpected OpenCode project.sandboxes value')
                            for item in sb_list:
                                if item:
                                    _merge_workspace(found, item, updated, broad)

        if 'project_directory' in tables:
            cols = table_columns('project_directory')
            path_cols = ['directory'] if 'directory' in cols else (['path'] if 'path' in cols else [])
            ts_cols = [c for c in ('time_updated', 'updated_at', 'time_created', 'created_at') if c in cols]
            if path_cols:
                select_cols = path_cols + ts_cols
                query = 'SELECT ' + ', '.join(f'"{c}"' for c in select_cols) + ' FROM "project_directory"'
                queried_any = True
                for row in db.execute(query):
                    row_map = dict(zip(select_cols, row))
                    updated = pick_updated(row_map, ts_cols)
                    for col in path_cols:
                        val = row_map[col]
                        if val is None:
                            continue
                        if not isinstance(val, str):
                            raise ValueError(f'unexpected OpenCode project_directory.{col} type')
                        if val:
                            _merge_workspace(found, val, updated, broad)

        if not queried_any:
            raise ValueError('unexpected OpenCode database schema: no readable session or workspace tables')


def opencode_threads():
    broad = _broad_dirs()
    home = Path.home()
    roots = [home / '.local' / 'share' / 'opencode', home / '.opencode']
    xdg_data = os.environ.get('XDG_DATA_HOME', '')
    if xdg_data and os.path.isabs(xdg_data):
        candidate = Path(xdg_data) / 'opencode'
        if candidate not in roots:
            roots.insert(0, candidate)
    if os.name == 'nt':
        local_appdata = os.environ.get('LOCALAPPDATA', '')
        if local_appdata:
            candidate = Path(local_appdata) / 'opencode'
            if candidate not in roots:
                roots.insert(0, candidate)
    installed = False
    found = {}
    for root in roots:
        root_info = _lstat_state_path(root, 'OpenCode')
        if root_info is None:
            continue
        if not stat.S_ISDIR(root_info.st_mode):
            raise ValueError('OpenCode state path is not a directory: ' + str(root))
        installed = True
        database = root / 'opencode.db'
        if _lstat_state_path(database, 'OpenCode') is not None:
            _read_opencode_db(database, broad, found)
        for child in root.iterdir():
            if child.name.lower().endswith('.lock'):
                _scan_agent_state_file(child, 'OpenCode', broad, found)
        _scan_agent_state_dir(root / 'sessions', 'OpenCode', broad, found)
        storage_dir = root / 'storage'
        storage_info = _lstat_state_path(storage_dir, 'OpenCode')
        if storage_info is not None:
            if not stat.S_ISDIR(storage_info.st_mode):
                raise ValueError('OpenCode storage path is not a directory: ' + str(storage_dir))
            _scan_agent_state_dir(storage_dir / 'session', 'OpenCode', broad, found)
    if not installed:
        return None
    return list(found.items())


def _read_antigravity_db(database, broad, found):
    info = _ensure_not_symlink(database, 'Antigravity')
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('Antigravity database is not a regular file: ' + str(database))
    with state_database(database) as db:
        rows = db.execute(
            'SELECT workspace_uris, last_modified_time, status, not_fully_idle, killed FROM conversation_summaries'
        ).fetchall()
    for workspace_uris, last_modified_time, status, not_fully_idle, killed in rows:
        if killed:
            continue
        if not isinstance(workspace_uris, str):
            raise ValueError('unexpected Antigravity workspace_uris type')
        text = workspace_uris.strip()
        if not text:
            continue
        uris = json.loads(text) if text.startswith('[') else [text]
        if not isinstance(uris, list) or not all(isinstance(item, str) for item in uris):
            raise ValueError('unexpected Antigravity workspace_uris value')
        status_norm = str(status or '').strip().lower()
        active = bool(not_fully_idle) or (status_norm not in AGENT_IDLE_STATUSES)
        updated = None if active else _parse_timestamp(last_modified_time)
        if not active and updated == 0.0:
            continue
        for uri in uris:
            _merge_workspace(found, uri, updated, broad)


def antigravity_threads():
    broad = _broad_dirs()
    home = Path.home()
    installed, found = _vscode_workspaces('Antigravity', broad)
    roots = [home / '.gemini' / 'antigravity', home / '.antigravity', home / '.config' / 'antigravity']
    xdg = os.environ.get('XDG_CONFIG_HOME', '')
    if xdg and os.path.isabs(xdg):
        candidate = Path(xdg) / 'antigravity'
        if candidate not in roots:
            roots.append(candidate)
    providers_root = home / '.t3' / 'userdata' / 'providers' / 'antigravity'
    providers_info = _lstat_state_path(providers_root, 'Antigravity')
    if providers_info is not None:
        if not stat.S_ISDIR(providers_info.st_mode):
            raise ValueError('Antigravity provider directory is not a directory: ' + str(providers_root))
        for profile in providers_root.iterdir():
            profile_info = _ensure_not_symlink(profile, 'Antigravity')
            if not stat.S_ISDIR(profile_info.st_mode):
                continue
            acp = profile / 'antigravity-acp'
            if _lstat_state_path(acp, 'Antigravity') is not None:
                roots.append(acp)
    for root in roots:
        root_info = _lstat_state_path(root, 'Antigravity')
        if root_info is None:
            continue
        if not stat.S_ISDIR(root_info.st_mode):
            raise ValueError('Antigravity state path is not a directory: ' + str(root))
        installed = True
        database = root / 'conversation_summaries.db'
        if _lstat_state_path(database, 'Antigravity') is not None:
            _read_antigravity_db(database, broad, found)
        for child in root.iterdir():
            if child.name.lower().endswith('.lock'):
                _scan_agent_state_file(child, 'Antigravity', broad, found)
        _scan_agent_state_dir(root / 'sessions', 'Antigravity', broad, found)
    if not installed:
        return None
    return list(found.items())


def windsurf_threads():
    broad = _broad_dirs()
    home = Path.home()
    installed, found = _vscode_workspaces('Windsurf', broad)
    for root in (home / '.codeium' / 'windsurf', home / '.windsurf'):
        root_info = _lstat_state_path(root, 'Windsurf')
        if root_info is None:
            continue
        if not stat.S_ISDIR(root_info.st_mode):
            raise ValueError('Windsurf state path is not a directory: ' + str(root))
        installed = True
        for child in root.iterdir():
            if child.name.lower().endswith('.lock'):
                _scan_agent_state_file(child, 'Windsurf', broad, found)
        for subdir in ('cascade', 'sessions'):
            _scan_agent_state_dir(root / subdir, 'Windsurf', broad, found)
    if not installed:
        return None
    return list(found.items())


def workspaces(since=None, cached=True):
    found, notes, blocked = [], [], []
    for name, detect in (
            ('T3', t3_threads),
            ('Codex', codex_threads),
            ('Claude Code', lambda: claude_threads(since, cached)),
            ('Cursor', cursor_threads),
            ('OpenCode', opencode_threads),
            ('Antigravity', antigravity_threads),
            ('Windsurf', windsurf_threads),
    ):
        try:
            result = detect()
        except Exception as error:
            blocked.append(f'IN USE: {name} state unreadable, protecting every candidate: {type(error).__name__}: {error}')
            continue
        if result is None:
            notes.append(f'{name} not installed')
        else:
            found.extend([name, path, updated] for path, updated in result)
    return dict(threads=found, notes=notes, blocked=blocked)


def windows_arguments(command):
    import ctypes
    from ctypes import wintypes
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    shell.CommandLineToArgvW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    shell.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    count = ctypes.c_int()
    arguments = shell.CommandLineToArgvW(command, ctypes.byref(count))
    if not arguments:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return [arguments[index] for index in range(count.value)]
    finally:
        kernel.LocalFree(arguments)


def windows_paths(arguments):
    return [path for argument in arguments for path in re.findall(r'''[A-Za-z]:[\\/][^\r\n<>"'|;,]*''', argument)]


def exited(pid):
    import ctypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x1000, 0, pid)
    if not handle:
        return ctypes.get_last_error() == 87
    try:
        code = ctypes.c_ulong()
        return bool(kernel.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value != 259
    finally:
        kernel.CloseHandle(handle)


def drivers():
    import ctypes
    from ctypes import wintypes
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    psapi.GetDeviceDriverFileNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
    bases = (ctypes.c_void_p * 4096)()
    needed = wintypes.DWORD()
    if not psapi.EnumDeviceDrivers(bases, ctypes.sizeof(bases), ctypes.byref(needed)) or needed.value > ctypes.sizeof(bases):
        raise RuntimeError('process-use inventory incomplete: loaded drivers unreadable')
    root = os.environ.get('SystemRoot', 'C:\\Windows')
    name = ctypes.create_unicode_buffer(32768)
    paths = []
    for base in bases[:needed.value // ctypes.sizeof(ctypes.c_void_p)]:
        if not base or not psapi.GetDeviceDriverFileNameW(base, name, len(name)):
            raise RuntimeError('process-use inventory incomplete: loaded driver name unreadable')
        value = name.value
        paths.append(value[4:] if value.startswith('\\??\\') else
                     root + value[11:] if value.lower().startswith('\\systemroot\\') else value)
    return paths


def enable_debug_privilege():
    import ctypes
    from ctypes import wintypes

    class Privilege(ctypes.Structure):
        _fields_ = [('count', wintypes.DWORD), ('low', wintypes.DWORD),
                    ('high', wintypes.LONG), ('attributes', wintypes.DWORD)]

    security = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    security.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    security.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID]
    security.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(Privilege),
                                               wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    token_adjust_privileges = 0x20
    privilege_enabled = 2
    if not security.OpenProcessToken(-1, token_adjust_privileges, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        privilege = Privilege(count=1, attributes=privilege_enabled)
        luid = ctypes.byref(privilege, Privilege.low.offset)
        if not security.LookupPrivilegeValueW(None, 'SeDebugPrivilege', luid):
            raise ctypes.WinError(ctypes.get_last_error())
        if not security.AdjustTokenPrivileges(token, False, ctypes.byref(privilege), 0, None, None) or ctypes.get_last_error():
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel.CloseHandle(token)


def extended(path):
    path = str(path)
    return '\\\\?\\' + os.path.abspath(path) if os.name == 'nt' and not path.startswith('\\\\?\\') else path


def delete(path):
    import shutil
    def writable(function, name, error):
        if os.name != 'nt' or not isinstance(error, PermissionError):
            raise error
        os.chmod(name, stat.S_IWRITE)
        function(name)
    target = extended(path)
    if os.path.isdir(target) and not os.path.islink(target) and sys.version_info < (3, 12):
        shutil.rmtree(target, onerror=lambda function, name, info: writable(function, name, info[1]))
    elif os.path.isdir(target) and not os.path.islink(target):
        shutil.rmtree(target, onexc=writable)
    else:
        try:
            os.unlink(target)
        except PermissionError as error:
            writable(os.unlink, target, error)


def protected_process(pid):
    import ctypes

    class ExtendedBasicInformation(ctypes.Structure):
        _fields_ = [('Size', ctypes.c_size_t), ('ExitStatus', ctypes.c_int32), ('PebBaseAddress', ctypes.c_void_p),
                    ('AffinityMask', ctypes.c_size_t), ('BasePriority', ctypes.c_int32),
                    ('UniqueProcessId', ctypes.c_size_t), ('InheritedFromUniqueProcessId', ctypes.c_size_t),
                    ('Flags', ctypes.c_uint32)]

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ntdll = ctypes.WinDLL('ntdll')
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    ntdll.NtQueryInformationProcess.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
                                                ctypes.POINTER(ctypes.c_ulong)]
    handle = kernel.OpenProcess(0x1000, 0, pid)
    if not handle:
        return False
    try:
        returned = ctypes.c_ulong()
        level = ctypes.c_ubyte()
        status = ntdll.NtQueryInformationProcess(handle, 61, ctypes.byref(level), 1, ctypes.byref(returned))
        if status == 0 and level.value != 0:
            return True
        extended = ExtendedBasicInformation()
        extended.Size = ctypes.sizeof(extended)
        status = ntdll.NtQueryInformationProcess(handle, 0, ctypes.byref(extended), ctypes.sizeof(extended),
                                                 ctypes.byref(returned))
        return status == 0 and bool(extended.Flags & 0x81)
    finally:
        kernel.CloseHandle(handle)


PROC_SCAN = r"""
import json, os, re, sys
from pathlib import Path
by_namespace = sys.argv[2:] == ['--by-namespace']


def exited(proc):
    try:
        status = (proc / 'status').read_text()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return bool(re.search(r'^State:\s+Z', status, re.M) and re.search(r'^Threads:\s+1$', status, re.M))


def kernel_thread(proc):
    try:
        return bool(int((proc / 'stat').read_text().rsplit(')', 1)[1].split()[6]) & 0x00200000)
    except (FileNotFoundError, ProcessLookupError):
        return False

paths, namespaces = [], {}
for proc in Path(sys.argv[1]).iterdir():
    if not proc.name.isdigit() or int(proc.name) == os.getpid():
        continue
    found = []
    try:
        command = (proc / 'cmdline').read_bytes()
        for name in ('cwd', 'exe'):
            try:
                found.append(os.readlink(proc / name))
            except FileNotFoundError:
                pass
        for fd in (proc / 'fd').iterdir():
            try:
                found.append(os.readlink(fd))
            except FileNotFoundError:
                pass
        text = (command + b'\0' + (proc / 'environ').read_bytes()).decode('utf-8', 'surrogateescape')
        for item in text.split('\x00'):
            found.extend(re.findall(r"/[^\x00:=\x27\x22;,|()<>]+", item))
            found.extend(re.findall(r"/[^\s\x00:=\x27\x22;,|()<>]+", item))
        for line in (proc / 'maps').read_bytes().decode('utf-8', 'surrogateescape').splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[5].startswith('/'):
                found.append(fields[5].removesuffix(' (deleted)'))
        if by_namespace:
            if os.readlink(proc / 'root') != '/':
                sys.exit('process ' + proc.name + ' has a changed root')
            namespace = os.readlink(proc / 'ns' / 'mnt')
            if namespace not in namespaces:
                namespaces[namespace] = dict(mountinfo=(proc / 'mountinfo').read_text(), paths=[])
            namespaces[namespace]['paths'].extend(found)
    except (FileNotFoundError, ProcessLookupError):
        if by_namespace:
            if exited(proc) or kernel_thread(proc):
                continue
            sys.exit('process ' + proc.name + ' is running but its files are unreadable')
    except PermissionError:
        sys.exit('/proc not readable')
    paths.extend(found)
print(json.dumps(list(namespaces.values()) if by_namespace else paths))
"""


def drvfs_mounts(mountinfo):
    def unescape(field):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), field)
    mounts = {}
    for line in mountinfo.splitlines():
        fields = line.split()
        match = re.search(r'(?:^|,)aname=drvfs;path=([^;,]+)', fields[-1]) if ' - ' in line else None
        if match:
            root = unescape(fields[3]).strip('/')
            target = unescape(match[1]).rstrip('\\') + ('\\' + root.replace('/', '\\') if root else '')
            mounts[unescape(fields[4]).rstrip('/') or '/'] = target
    return sorted(mounts.items(), key=lambda mount: -len(mount[0]))


def windows_from_wsl(path, mounts):
    for point, target in mounts:
        if path == point or path.startswith(point.rstrip('/') + '/'):
            return target + '\\' + path[len(point):].strip('/').replace('/', '\\')
    return None


def wsl(distro, *command, stdin=None):
    result = subprocess.run(['wsl.exe', '-d', distro, '-u', 'root', '-e', *command], input=stdin,
                            capture_output=True, encoding='utf-8', errors='surrogateescape')
    if result.returncode:
        raise RuntimeError('process-use inventory incomplete: WSL distro ' + distro + ': ' + result.stderr.strip())
    return result.stdout


def running_distros():
    listing = subprocess.run(['wsl.exe', '--list', '--running', '--quiet'], capture_output=True, check=True).stdout
    text = listing.decode('utf-16-le') if b'\x00' in listing else listing.decode()
    distros = [line.strip() for line in text.splitlines() if line.strip()]
    if not distros:
        raise RuntimeError('process-use inventory incomplete: vmmemWSL is running but no WSL distro is listed')
    return distros


def wsl_references():
    paths = []
    for distro in running_distros():
        for namespace in json.loads(wsl(distro, 'python3', '-', '/proc', '--by-namespace', stdin=PROC_SCAN)):
            mounts = drvfs_mounts(namespace['mountinfo'])
            paths.extend(filter(None, (windows_from_wsl(path, mounts) for path in namespace['paths'])))
    return paths


SCAN_PATH = '/usr/local/libexec/coldcleaner-proc-scan.py'
NEEDS_SUDO = 'IN USE: process inventory needs passwordless sudo (see README#sudo)'
SUDO_REFUSED = re.compile(r"^sudo: (a password is required|sorry, user .* is not allowed"
                          r"|interactive authentication is required|I'm sorry .*\. I'm afraid I can't do that)", re.M)


def sudo_run(command, **kwargs):
    sudo = [] if os.geteuid() == 0 else ['sudo', '-n']
    try:
        result = subprocess.run(sudo + command, capture_output=True, **kwargs)
    except FileNotFoundError:
        if sudo:
            raise ValueError(NEEDS_SUDO) from None
        raise
    stderr = result.stderr if isinstance(result.stderr, str) else os.fsdecode(result.stderr)
    if sudo and result.returncode and SUDO_REFUSED.search(stderr):
        raise ValueError(NEEDS_SUDO)
    return result


def installed_scan():
    try:
        return Path(SCAN_PATH).read_text() == PROC_SCAN
    except (OSError, ValueError):
        return False


def darwin_references():
    def capture(command):
        result = sudo_run(command)
        if result.returncode:
            raise RuntimeError('process-use inventory incomplete: ' + command[0] + ': '
                               + result.stderr.decode(errors='replace').strip())
        return result

    lsof = capture(['lsof', '-nP', '-Fn'])
    paths = []
    for line in os.fsdecode(lsof.stderr).splitlines():
        warning = re.fullmatch(r"lsof: WARNING: can't stat\(\) \S+ file system (/.+)", line)
        if warning:
            paths.append(warning[1])
        elif not (paths and (line.strip() == 'Output information may be incomplete.'
                             or re.fullmatch(r'\s+assuming "dev=[0-9]+" from mount table', line))):
            raise RuntimeError('process-use inventory incomplete: lsof: ' + line)
    for line in lsof.stdout.splitlines():
        if line.startswith(b'n/'):
            name = os.fsdecode(line[1:])
            decoded = os.fsdecode(re.sub(rb"\\x([0-9a-fA-F]{2})", lambda match: bytes([int(match[1], 16)]), line[1:]))
            paths.extend({name, decoded})
    for line in os.fsdecode(capture(['ps', '-axww', '-o', 'command=']).stdout).splitlines():
        paths.extend(re.findall(r"/[^\x00:=\x27\x22;,|()<>]+", line))
        paths.extend(re.findall(r"/[^\s\x00:=\x27\x22;,|()<>]+", line))
    return paths


def references(proc='/proc'):
    if sys.platform == 'darwin':
        return darwin_references()
    if os.name == 'nt':
        script = "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress"
        result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                                capture_output=True, text=True, check=True)
        rows = json.loads(result.stdout)
        rows = rows if isinstance(rows, list) else [rows]
        paths, machines = [], []
        for row in rows:
            if row['ProcessId'] in (0, 4, os.getpid()):
                continue
            if not row.get('CommandLine'):
                if not row.get('ExecutablePath') and protected_process(row['ProcessId']):
                    continue
                if not row.get('ExecutablePath') and row.get('Name') in ('vmmemWSL', 'vmmemCmZygote'):
                    machines.append(row['Name'])
                    continue
                if exited(row['ProcessId']):
                    continue
                raise RuntimeError('process-use inventory incomplete: CommandLine unreadable for process ' +
                                   str(row['ProcessId']) + '; Windows reclaim requires elevation')
            if row.get('ExecutablePath'):
                paths.append(row['ExecutablePath'])
            paths.extend(windows_paths(windows_arguments(row['CommandLine'])))
        if 'vmmemCmZygote' in machines and any((row.get('Name') or '').lower().startswith('windowssandbox') for row in rows):
            raise RuntimeError('process-use inventory incomplete: a Windows Sandbox session is running')
        if machines.count('vmmemWSL') > 1:
            raise RuntimeError('process-use inventory incomplete: more than one WSL VM is running')
        if 'vmmemWSL' in machines:
            paths.extend(wsl_references())
        return paths + drivers()
    if os.geteuid() == 0:
        scan = ['-c', PROC_SCAN]
    elif installed_scan():
        scan = ['-I', SCAN_PATH]
    else:
        raise ValueError(NEEDS_SUDO)
    result = sudo_run(['python3', *scan, str(proc)], text=True)
    if result.returncode and result.stderr.strip() == '/proc not readable':
        raise ValueError('process inventory incomplete: /proc not readable')
    if result.returncode:
        raise RuntimeError('process-use inventory incomplete: ' + result.stderr.strip())
    return json.loads(result.stdout)


def windows_security(path, descriptor=None):
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL('advapi32', use_last_error=True)
    api.GetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID,
                                     wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    api.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID]
    if descriptor is not None:
        buffer = ctypes.create_string_buffer(bytes.fromhex(descriptor))
        control = ctypes.c_ushort(); revision = wintypes.DWORD()
        if not api.GetSecurityDescriptorControl(buffer, ctypes.byref(control), ctypes.byref(revision)):
            raise ctypes.WinError(ctypes.get_last_error())
        flags = 7 | (0x80000000 if control.value & 0x1000 else 0x20000000)
        if not api.SetFileSecurityW(str(path), flags, buffer):
            raise ctypes.WinError(ctypes.get_last_error())
    needed = wintypes.DWORD()
    api.GetFileSecurityW(str(path), 7, None, 0, ctypes.byref(needed))
    if not needed.value:
        raise ctypes.WinError(ctypes.get_last_error())
    buffer = ctypes.create_string_buffer(needed.value)
    if not api.GetFileSecurityW(str(path), 7, buffer, len(buffer), ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.raw[:needed.value].hex()


def mount_boundary(path):
    path = Path(os.path.abspath(path))
    if os.name != 'nt' and Path('/proc/self/mountinfo').exists():
        prefix = str(path).rstrip('/') + '/'
        for row in Path('/proc/self/mountinfo').read_text().splitlines():
            name = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), row.split()[4])
            if name == str(path) or name.startswith(prefix):
                raise ValueError('mounted filesystem in cleanup candidate: ' + name)
    elif os.path.ismount(path):
        raise ValueError('cleanup candidate is a mount point')


AGENT_CACHE_FILES = (
    '/coldpass/sources/*.tgz',
    '/coldpass/scans/*.json',
    '/coldpass/github-repos/*/*/*.json',
    '/t3-steer/*-nightly.*/t3',
)


REMOVING_NAME = re.compile(r'(?<=[/\\])\.([^/\\]+)\.coldcleaner-removing-[0-9a-f]{32}$')


def package_cache(path, *, home=None):
    path = REMOVING_NAME.sub(r'\1', str(path))
    parts = path.replace('\\', '/').casefold().split('/')
    if set(parts) & {'.npm', '.cargo', '.bun', 'node-compile-cache', 'npm-cache', 'pip-cache', 'uv-cache', 'go-build'}:
        return True
    if '.cache' not in parts:
        return False
    cache = PurePosixPath(home or Path.home()) / '.cache'
    item = PurePosixPath(path)
    if not cache.is_absolute() or not item.is_relative_to(cache):
        return True
    relative = item.relative_to(cache)
    if parts.count('.cache') != 1:
        return True
    return not any((PurePosixPath('/') / relative).match(pattern) for pattern in AGENT_CACHE_FILES)


def reject_package_caches(root):
    pending = [root]
    while pending:
        item = pending.pop()
        if package_cache(item):
            raise ValueError('package caches are excluded: ' + str(item))
        try:
            with os.scandir(item) as entries:
                pending.extend(Path(entry.path) for entry in entries if entry.is_dir(follow_symlinks=False)
                               and not getattr(entry.stat(follow_symlinks=False), 'st_file_attributes', 0) & 1024)
        except OSError:
            continue


OS_STAMP_XATTRS = frozenset(('com.apple.provenance', 'com.apple.quarantine'))


def xattr_names(path):
    if hasattr(os, 'listxattr'):
        return os.listxattr(path, follow_symlinks=False)
    if sys.platform != 'darwin':
        raise ValueError('extended attributes cannot be read on this platform: ' + str(path))
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    libc.listxattr.restype = ctypes.c_ssize_t
    def listed(names, size):
        size = libc.listxattr(os.fsencode(path), names, size, 1)
        if size < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), str(path))
        return size
    size = listed(None, 0)
    if size == 0:
        return []
    names = ctypes.create_string_buffer(size)
    size = listed(names, size)
    return [os.fsdecode(name) for name in names.raw[:size].split(b'\0') if name]


def has_xattrs_beyond_os_stamps(path):
    return not OS_STAMP_XATTRS.issuperset(xattr_names(path))


def allocation(info):
    return getattr(info, 'st_blocks', (info.st_size + 511) // 512) * 512


DU_MAX_WORKERS = 4
DU_ARG_CHUNK_BYTES = 65536
DU_ARG_CHUNK_COUNT = 512
_DU_GNU_STYLE = None
LINKED_FILES = 5
_scanner = None


def valid_links(value):
    if not isinstance(value, dict) or not isinstance(value.get('largest'), list):
        return False
    counts = [value.get('files'), value.get('bytes')]
    for item in value['largest']:
        if not isinstance(item, dict) or not isinstance(item.get('path'), str):
            return False
        counts += [item.get('bytes'), item.get('other_names')]
    return all(type(count) is int and count >= 0 for count in counts)


def native_scan(operation, *, timeout=840, scanner=None, **arguments):
    global _scanner
    binary, required = scanner or _scanner
    if not required:
        timeout /= 2
        if 'seconds' in arguments:
            arguments['seconds'] /= 2
    try:
        response = subprocess.run([binary, '_scan-v1'], timeout=timeout, check=True, capture_output=True,
                                  input=json.dumps(dict(op=operation, **arguments)).encode())
        data = json.loads(response.stdout)
        if (not isinstance(data, dict) or type(data.get('schema_version')) is not int
                or data['schema_version'] != 1 or 'result' not in data):
            raise ValueError('invalid scanner response')
        result = data['result']
        if operation == 'sizes':
            if (not isinstance(result, list) or len(result) != len(arguments['paths']) or
                    not all(isinstance(row, dict) and type(row.get('bytes')) is int and row['bytes'] >= 0
                            and type(row.get('complete')) is bool for row in result)):
                raise ValueError('invalid sizes')
        elif operation == 'descendants':
            if (not isinstance(result, list) or len(result) != len(arguments['paths'])
                    or not all(type(clear) is bool for clear in result)):
                raise ValueError('invalid descendant checks')
        elif result is not None:
            if (not isinstance(result, dict) or not re.fullmatch('[0-9a-f]{64}', str(result.get('digest')))
                    or any(type(result.get(key)) is not int or result[key] < 0 for key in ('bytes', 'freeable', 'logical_bytes', 'files'))
                    or result['freeable'] > result['bytes'] or not valid_links(result.get('linked_outside'))
                    or type(result.get('newest')) not in (int, float) or not math.isfinite(result['newest'])
                    or type(result.get('directory')) is not bool or result.get('manifest') != {} or result.get('security') != {}):
                raise ValueError('invalid tree metadata')
            if arguments.get('rebuild') and (not re.fullmatch('[0-9a-f]{64}', str(result.get('content')))
                    or not isinstance(result.get('identity'), list) or len(result['identity']) != 2
                    or not all(type(n) is int and n >= 0 for n in result['identity'])):
                raise ValueError('invalid build output metadata')
        return result
    except (OSError, subprocess.SubprocessError, ValueError, OverflowError) as exc:
        if required:
            reason = str(exc)
            if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
                detail = exc.stderr[:512].decode(errors='replace')
                reason += ' ' + ''.join(c if c.isprintable() else ' ' for c in detail).strip()
            raise RuntimeError(f'Rust scan failed: {reason}') from None
        if scanner is None and isinstance(exc, subprocess.TimeoutExpired):
            _scanner = None
        return None


def preview_sizes(candidates, deadline, excluded):
    if _scanner and candidates:
        seconds = max(0, deadline - time.monotonic())
        sizes = native_scan('sizes', paths=[os.fsencode(item[0]).hex() for item in candidates],
                            skip=[os.fsencode(path).hex() for path in excluded], seconds=seconds, timeout=seconds + 5)
        if sizes is not None:
            return dict(zip(candidates, sizes, strict=True))
    return (du_sizes if du_available() else python_sizes)(candidates, deadline, excluded)


def measure(path, deadline, skip=frozenset()):
    ext = extended(path)
    try:
        root = os.lstat(ext)
    except FileNotFoundError:
        return dict(bytes=0, complete=True)
    except OSError:
        return dict(bytes=0, complete=False)
    total = allocation(root); complete = True
    is_nt = os.name == 'nt'
    is_dir = stat.S_ISDIR
    if not is_dir(root.st_mode) or (is_nt and getattr(root, 'st_file_attributes', 0) & 1024):
        return dict(bytes=total, complete=True)
    root_dev = root.st_dev
    monotonic = time.monotonic
    normcase = os.path.normcase if is_nt else None
    seen = None
    pending = [ext]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if monotonic() > deadline:
                        return dict(bytes=total, complete=False)
                    if skip and (normcase(entry.path) if normcase else entry.path) in skip:
                        continue
                    try:
                        if is_nt and entry.is_dir(follow_symlinks=False):
                            info = os.lstat(entry.path)
                        else:
                            info = entry.stat(follow_symlinks=False)
                    except OSError:
                        complete = False
                        continue
                    if is_dir(info.st_mode):
                        if info.st_dev != root_dev or (is_nt and getattr(info, 'st_file_attributes', 0) & 1024):
                            continue
                        pending.append(entry.path)
                    elif not is_nt and info.st_nlink > 1:
                        key = (info.st_dev, info.st_ino)
                        if seen is None:
                            seen = {key}
                        elif key in seen:
                            continue
                        else:
                            seen.add(key)
                    total += allocation(info)
        except OSError:
            complete = False
    return dict(bytes=total, complete=complete)


def du_available():
    import shutil
    return os.name != 'nt' and shutil.which('du') is not None


def _du_posix_env():
    env = os.environ.copy()
    env['POSIXLY_CORRECT'] = '1'
    for key in ('BLOCKSIZE', 'BLOCK_SIZE', 'DU_BLOCK_SIZE'):
        env.pop(key, None)
    return env


def _run_du(command, left, env=None):
    import signal
    if left <= 0:
        return None
    try:
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError:
        return None
    try:
        stdout, stderr = proc.communicate(timeout=left)
        return proc.returncode, stdout, stderr
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        return None


def _parse_du_records(stdout, paths, *, nul, unit):
    if not stdout:
        return 0, 0
    if nul:
        if not stdout.endswith(b'\0'):
            raise ValueError('truncated du output')
        records = stdout[:-1].split(b'\0')
    elif len(paths) == 1:
        if not stdout.endswith(b'\n'):
            raise ValueError('truncated du output')
        records = [stdout[:-1]]
    else:
        records = stdout.splitlines()
    total = 0
    for record in records:
        raw, sep, _ = record.partition(b'\t')
        if not sep:
            raise ValueError('malformed du output')
        total += int(raw) * unit
    return total, len(records)


def _du_chunk(paths, deadline):
    global _DU_GNU_STYLE
    if not paths:
        return 0, True
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    use_gnu = _DU_GNU_STYLE
    if use_gnu is None:
        use_gnu = sys.platform != 'darwin'
    if use_gnu:
        ran = _run_du(['du', '-s', '-0', '-B', '1', '-x', '--', *paths], left)
        if ran is None:
            return None
        returncode, stdout, stderr = ran
        if returncode == 0 or b'\0' in stdout:
            _DU_GNU_STYLE = True
            try:
                total, count = _parse_du_records(stdout, paths, nul=True, unit=1)
            except ValueError:
                return None
            return total, returncode == 0 and count == len(paths)
        lower = stderr.lower()
        if _DU_GNU_STYLE is None and not stdout and any(
            marker in lower for marker in (b'invalid option', b'unrecognized option', b'illegal option', b'unexpected argument', b'usage:')
        ):
            _DU_GNU_STYLE = False
        else:
            return 0, False
    if len(paths) > 1 and any('\n' in item for item in paths):
        total = 0
        complete = True
        for item in paths:
            part = _du_chunk([item], deadline)
            if part is None:
                return None
            total += part[0]
            complete = complete and part[1]
        return total, complete
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    ran = _run_du(['du', '-sx', '--', *paths], left, env=_du_posix_env())
    if ran is None:
        return None
    returncode, stdout, _ = ran
    try:
        total, count = _parse_du_records(stdout, paths, nul=False, unit=512)
    except ValueError:
        return None
    return total, returncode == 0 and count == len(paths)


def du_total(paths, deadline):
    if not paths:
        return 0, True
    if time.monotonic() >= deadline:
        return None
    total = 0
    complete = True
    chunk = []
    chunk_bytes = 0
    for item in paths:
        size = len(os.fsencode(item)) + 1
        if chunk and (len(chunk) >= DU_ARG_CHUNK_COUNT or chunk_bytes + size > DU_ARG_CHUNK_BYTES):
            part = _du_chunk(chunk, deadline)
            if part is None:
                return None
            total += part[0]
            complete = complete and part[1]
            chunk = []
            chunk_bytes = 0
        chunk.append(item)
        chunk_bytes += size
    if chunk:
        part = _du_chunk(chunk, deadline)
        if part is None:
            return None
        total += part[0]
        complete = complete and part[1]
    return total, complete


def same_device(path, device):
    try:
        return os.lstat(path).st_dev == device
    except OSError:
        return False


def _outer_exclusions(path, excluded, device):
    if not excluded:
        return []
    prefix = path.rstrip(os.sep) + os.sep
    inside = sorted((item for item in excluded if item.startswith(prefix) and same_device(item, device)),
                    key=lambda item: item.rstrip(os.sep) + os.sep)
    outer = []
    last_prefix = None
    for item in inside:
        if last_prefix is not None and item.startswith(last_prefix):
            continue
        outer.append(item)
        last_prefix = item.rstrip(os.sep) + os.sep
    return outer


def du_size(path, excluded, deadline):
    try:
        root = os.lstat(path)
    except FileNotFoundError:
        return dict(bytes=0, complete=True)
    except OSError:
        return dict(bytes=0, complete=False)
    if not stat.S_ISDIR(root.st_mode):
        return dict(bytes=allocation(root), complete=True)
    device = root.st_dev
    outer = _outer_exclusions(path, excluded, device)
    if not outer:
        gross = du_total([path], deadline)
        if gross is None:
            return None
        return dict(bytes=gross[0], complete=gross[1])
    clean = path.rstrip(os.sep) or os.sep
    excluded_set = {item.rstrip(os.sep) or os.sep for item in outer}
    ancestors = {clean}
    for item in outer:
        cur = os.path.dirname(item.rstrip(os.sep))
        while cur and cur not in ancestors:
            ancestors.add(cur)
            if cur == clean:
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    total = allocation(root)
    complete = True
    du_targets = []
    walk = [clean]
    while walk:
        if time.monotonic() >= deadline:
            return None
        current = walk.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    epath = entry.path
                    if epath in excluded_set:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        complete = False
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        if info.st_dev != device:
                            continue
                        if epath in ancestors:
                            total += allocation(info)
                            walk.append(epath)
                        else:
                            du_targets.append(epath)
                    elif info.st_nlink > 1:
                        du_targets.append(epath)
                    else:
                        total += allocation(info)
        except OSError:
            complete = False
    if du_targets:
        measured = du_total(du_targets, deadline)
        if measured is None:
            return None
        total += measured[0]
        complete = complete and measured[1]
    return dict(bytes=total, complete=complete)


def du_sizes(candidates, deadline, excluded):
    candidates = list(candidates)
    if not candidates:
        return {}
    workers = max(1, min(DU_MAX_WORKERS, len(candidates)))
    if workers == 1:
        found = du_size(candidates[0][0], excluded, deadline)
        return {candidates[0]: found} if found else {}
    from concurrent.futures import ThreadPoolExecutor
    sizes = {}
    def run_batch(items, slice_seconds=None):
        iterator = iter(items)
        gate = threading.Lock()
        pending = []
        def worker():
            while True:
                now = time.monotonic()
                if now >= deadline:
                    return
                with gate:
                    item = next(iterator, None)
                if item is None:
                    return
                item_deadline = min(deadline, now + slice_seconds) if slice_seconds is not None else deadline
                size = du_size(item[0], excluded, item_deadline)
                with gate:
                    if size:
                        sizes[item] = size
                    elif slice_seconds is not None:
                        pending.append(item)
        count = min(workers, len(items))
        with ThreadPoolExecutor(count) as pool:
            futures = [pool.submit(worker) for _ in range(count)]
            for future in futures:
                future.result()
        return pending
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return sizes
    if len(candidates) > workers and remaining > 0.05:
        floor = min(0.5, remaining * 0.25)
        slice_seconds = min(remaining * 0.5, max(floor, remaining * 0.4 * workers / len(candidates)))
        pending = run_batch(candidates, slice_seconds=slice_seconds)
        if pending and time.monotonic() < deadline:
            run_batch(pending)
        return sizes
    run_batch(candidates)
    return sizes


def _sizes_parallel(paths, deadline):
    results = [None] * len(paths)
    dir_indices = {}
    is_nt = os.name == 'nt'
    for idx, item in enumerate(paths):
        if time.monotonic() >= deadline:
            results[idx:] = [dict(bytes=0, complete=False) for _ in range(len(paths) - idx)]
            break
        ext = extended(item)
        try:
            info = os.lstat(ext)
        except FileNotFoundError:
            results[idx] = dict(bytes=0, complete=True)
            continue
        except OSError:
            results[idx] = dict(bytes=0, complete=False)
            continue
        if not stat.S_ISDIR(info.st_mode) or (is_nt and getattr(info, 'st_file_attributes', 0) & 1024):
            results[idx] = dict(bytes=allocation(info), complete=True)
            continue
        dir_indices.setdefault(item, []).append(idx)
    if dir_indices:
        candidates = [(item,) for item in dir_indices]
        sizes = preview_sizes(candidates, deadline, ())
        for item, indices in dir_indices.items():
            found = sizes.get((item,), dict(bytes=0, complete=False))
            for idx in indices:
                results[idx] = dict(found)
    return results


def python_sizes(candidates, deadline, excluded):
    sizes = {}
    for _ in range(3):
        pending = [item for item in candidates if item not in sizes or not sizes[item]['complete']]
        for index, item in enumerate(pending):
            now = time.monotonic()
            if now > deadline:
                break
            size = measure(item[0], now + (deadline - now) / (len(pending) - index), excluded)
            if item not in sizes or size['complete'] or size['bytes'] >= sizes[item]['bytes']:
                sizes[item] = size
    return sizes


def size_cache(path):
    try:
        found = json.loads(Path(expanded(path)).read_text())
    except FileNotFoundError:
        return {}, []
    except (OSError, ValueError) as error:
        return {}, [f'Size cache unreadable, measured from scratch: {error}']
    valid = lambda entry: (isinstance(entry, dict) and type(entry.get('bytes')) is int and type(entry.get('mtime')) is int
                           and isinstance(entry.get('at'), str))
    if not isinstance(found, dict) or not all(isinstance(key, str) and valid(entry) for key, entry in found.items()):
        return {}, ['Size cache malformed, measured from scratch']
    return found, []


def save_size_cache(path, sizes):
    target = Path(expanded(path))
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f'{target.name}.{os.getpid()}.tmp')
        temporary.write_text(json.dumps(sizes, sort_keys=True))
        os.replace(temporary, target)
    except OSError as error:
        return [f'Size cache not saved: {error}']
    return []


def inventory(patterns, seconds):
    import fnmatch
    deadline = time.monotonic() + seconds
    paths = {}
    complete = True
    for pattern in patterns:
        target = Path(expanded(pattern))
        try:
            if not unlinked_path(target.parent):
                complete = False
                continue
            with os.scandir(target.parent) as entries:
                for entry in entries:
                    if time.monotonic() >= deadline:
                        complete = False
                        break
                    if not fnmatch.fnmatchcase(entry.name, target.name):
                        continue
                    if entry.is_symlink():
                        complete = False
                    elif entry.is_dir(follow_symlinks=False):
                        paths[entry.path] = pattern
        except FileNotFoundError:
            continue
        except OSError:
            complete = False
    sizes = preview_sizes([(path, path) for path in paths], deadline, set())
    rows = [dict(path=path, pattern=paths[path], **size) for (path, _), size in sizes.items()]
    rows.sort(key=lambda row: (-row['bytes'], row['path']))
    return dict(rows=rows, complete=complete and len(rows) == len(paths) and all(row['complete'] for row in rows))


def unlisted(roots, covered, skip, seconds, state=None, save=False):
    import glob
    deadline = time.monotonic() + seconds
    previous, notes = size_cache(state) if state else ({}, [])
    key = lambda path: os.path.normcase(extended(os.path.abspath(path)))
    excluded = {key(path) for path in skip}
    cut_short = lambda: dict(rows=[dict(path=path, bytes=old['bytes'], complete=True, measured=old['at'])
                                   for path, old in previous.items() if key(path) not in excluded],
                             complete=False, notes=notes, grew=[])
    for pattern in covered:
        for path in glob.iglob(expanded(pattern)):
            if time.monotonic() > deadline:
                return cut_short()
            excluded.add(key(path))
    scanned = []
    for pattern in roots:
        for root in glob.iglob(expanded(pattern)):
            if time.monotonic() > deadline:
                return cut_short()
            root = os.path.abspath(root)
            covered_root = any(key(parent) in excluded for parent in [root, *map(str, Path(root).parents)])
            if os.path.isdir(root) and not os.path.islink(root) and root not in scanned and not covered_root:
                scanned.append(root)
    excluded.update(key(path) for path in scanned)
    candidates, complete, mtimes, unseen = [], True, {}, set()
    for root in scanned:
        try:
            device = os.lstat(extended(root)).st_dev
            entries = os.scandir(extended(root))
        except OSError:
            complete = False
            unseen.update(path for path in previous if os.path.dirname(path) == root)
            continue
        with entries:
            children = []
            for entry in entries:
                if time.monotonic() > deadline:
                    return cut_short()
                children.append(entry)
        for entry in sorted(children, key=lambda entry: entry.name):
            if time.monotonic() > deadline:
                return cut_short()
            try:
                info = os.lstat(entry.path)
            except OSError:
                complete = False
                unseen.add(os.path.join(root, entry.name))
                continue
            if (os.path.normcase(entry.path) not in excluded and stat.S_ISDIR(info.st_mode) and info.st_dev == device
                    and not getattr(info, 'st_file_attributes', 0) & 1024):
                candidates.append((entry.path, os.path.join(root, entry.name)))
                mtimes[os.path.join(root, entry.name)] = info.st_mtime_ns
    candidates.sort(key=lambda item: previous.get(item[1], {}).get('mtime') == mtimes[item[1]])
    now = time.monotonic()
    sizes = preview_sizes(candidates, now + max(0, deadline - now) * 0.75, excluded)
    at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    kept = {path: previous[path] for path in unseen if path in previous}
    rows, grew = [dict(path=path, bytes=old['bytes'], complete=True, measured=old['at']) for path, old in kept.items()], []
    for item in candidates:
        shown = item[1]; size = sizes.get(item); old = previous.get(shown)
        if size and size['complete']:
            kept[shown] = dict(bytes=size['bytes'], mtime=mtimes[shown], at=at)
            rows.append(dict(path=shown, **size))
            if old and size['bytes'] > old['bytes']:
                grew.append(dict(path=shown, bytes=size['bytes'], before=old['bytes'], since=old['at']))
            continue
        if old:
            kept[shown] = old
            rows.append(dict(path=shown, bytes=old['bytes'], complete=True, measured=old['at']))
        elif size:
            rows.append(dict(path=shown, **size))
    complete = complete and len(rows) == len(candidates) + len(unseen & kept.keys()) and all(row['complete'] for row in rows)
    for item in candidates:
        if sizes.get(item, {}).get('complete') or time.monotonic() >= deadline:
            continue
        children = []
        try:
            device = os.lstat(item[0]).st_dev
            with os.scandir(item[0]) as entries:
                for entry in entries:
                    if time.monotonic() >= deadline:
                        break
                    try:
                        info = os.lstat(entry.path)
                    except OSError:
                        continue
                    if (key(entry.path) not in excluded and stat.S_ISDIR(info.st_mode) and info.st_dev == device
                            and not getattr(info, 'st_file_attributes', 0) & 1024):
                        children.append((entry.path, os.path.join(item[1], entry.name)))
        except OSError:
            continue
        child_sizes = preview_sizes(children, deadline, excluded)
        if child_sizes:
            child = max(child_sizes, key=lambda child: child_sizes[child]['bytes'])
            rows.append(dict(path=child[1], **child_sizes[child]))
    if state and save:
        notes += save_size_cache(state, kept)
    return dict(rows=sorted(rows, key=lambda row: -row['bytes']), complete=complete, notes=notes,
                grew=sorted(grew, key=lambda row: row['before'] - row['bytes']))


QUARANTINE_PREFIX = '.coldcleaner-quarantine-'
QUARANTINE_STATE = '~/.config/coldcleaner/quarantine'


def check_obsidian(vault):
    home = Path.home()
    roots = (home / '.t3' / 'worktrees', home / 'worktrees')
    try:
        for parent in (vault, *vault.parents):
            if not any(parent != root and parent.is_relative_to(root) for root in roots):
                break
            marker = parent / '.git'
            if marker.is_file() and not marker.is_symlink():
                admin, common = git_dirs(parent)
                if admin.parent == common / 'worktrees' and not configured_obsidian_vault(vault):
                    return
                break
    except (OSError, ValueError, RuntimeError):
        pass
    raise ValueError('protected location: Obsidian vault ' + str(vault))


def configured_obsidian_vault(vault):
    home = Path.home()
    if os.name == 'nt':
        appdata = os.environ.get('APPDATA')
        if not appdata:
            return True
        folders = [Path(appdata) / 'Obsidian']
    elif sys.platform == 'darwin':
        folders = [home / 'Library' / 'Application Support' / 'obsidian']
    else:
        folders = [home / '.config/obsidian',
                   home / '.var/app/md.obsidian.Obsidian/config/obsidian',
                   home / 'snap/obsidian/current/.config/obsidian']
        xdg = os.environ.get('XDG_CONFIG_HOME', '')
        if os.path.isabs(xdg):
            folders.append(Path(xdg) / 'obsidian')
    for folder in folders:
        try:
            config = json.loads((folder / 'obsidian.json').read_text(encoding='utf-8'))
        except FileNotFoundError:
            continue
        vaults = config.get('vaults', {}) if isinstance(config, dict) else None
        if not isinstance(vaults, dict):
            return True
        for entry in vaults.values():
            path = entry.get('path') if isinstance(entry, dict) else None
            if not isinstance(path, str) or not os.path.isabs(path) or overlap(vault, path):
                return True
    return False


def internal_link(item, root, original):
    target = os.readlink(item)
    raw = Path(target)
    if raw.is_absolute():
        try:
            relative = raw.relative_to(original)
        except ValueError:
            raise ValueError('symlink escapes worktree: ' + str(item)) from None
        back = os.path.relpath(root, item.parent)
        target = str(Path(back) / relative)
    destination = item.parent / target
    resolved = destination.resolve()
    if not (resolved.is_relative_to(root) or resolved.is_relative_to(original)) or not Path(os.path.abspath(destination)).is_relative_to(root):
        raise ValueError('symlink escapes worktree: ' + str(item))
    return target


def source_paths(path):
    result = git(path, 'ls-files', '--cached', '--others', '--exclude-standard', '-z', check=False)
    result.check_returncode()
    source = set()
    for name in result.stdout.split('\0'):
        if name:
            entry = Path(name)
            source.add(entry)
            source.update(entry.parents)
    return source


def json_sha256(items):
    items.sort()
    digest = hashlib.sha256()
    for chunk in json.JSONEncoder().iterencode(items):
        digest.update(chunk.encode('utf-8'))
    items.clear()
    return digest.hexdigest()


class EntryDigest:
    """Stream sorted entries with the exact JSON framing of existing approvals and quarantines."""
    def __init__(self):
        self.digest = hashlib.sha256(b'[')
        self.separator = b''

    def append(self, entry):
        self.digest.update(self.separator)
        self.digest.update(json.dumps(entry).encode('utf-8'))
        self.separator = b', '

    def finish(self):
        self.digest.update(b']')
        return self.digest.hexdigest()


UNSAFE_MEMBER = re.compile(r'[\x00-\x1f\\]')


def tree(path, hashes=False, approval=False, quarantined=False, agent_root=None, rebuild=False, days=None, cold=False):
    present(path)
    path = Path(path)
    if not quarantined and any(part.casefold().startswith(QUARANTINE_PREFIX) for part in path.parts):
        raise ValueError('held in local quarantine: ' + str(path))
    mount_boundary(path)
    path = Path(extended(path))
    approval = approval and os.name == 'nt'
    if approval:
        require_ntfs(path)
    if rebuild and package_cache(path):
        raise ValueError('package caches are excluded: ' + str(path))
    if _scanner and not (hashes or approval or quarantined) and path.is_dir():
        scanned = native_scan('tree', path=os.fsencode(path).hex(), days=days, agent=bool(agent_root), rebuild=rebuild)
        if scanned is not None:
            return scanned
    if not rebuild:
        reject_package_caches(path)
    root = path.lstat()
    result = {}; security = {}; allocated = freeable = logical = files = 0; newest = root.st_mtime
    names_seen = {}
    entries = EntryDigest()
    if rebuild:
        entries.append(('', 0, root.st_dev, root.st_ino, 0))
        content = EntryDigest()
    device = root.st_dev
    parent = path.parent
    cutoff = time.time() - days * 86400 if days is not None else None
    source = source_paths(path) if agent_root and hashes and not cold else set()
    pending = [(path.name, False)]
    while pending:
        relative, generated = heapq.heappop(pending)
        item = parent / relative
        name = item.name.casefold()
        if name.startswith(QUARANTINE_PREFIX):
            raise ValueError('contains local quarantine: ' + str(item))
        if not rebuild and package_cache(item):
            raise ValueError('package caches are excluded: ' + str(item))
        info = item.lstat()
        if info.st_dev != device:
            raise ValueError('filesystem boundary: ' + str(item))
        if os.name != 'nt' and (has_xattrs_beyond_os_stamps(item) or
                info.st_uid != os.geteuid() or info.st_gid != os.getegid() or info.st_mode & 0o7000):
            raise ValueError('access metadata requires separate preservation: ' + str(item))
        if item.suffix.casefold() in ('.vhd', '.vhdx', '.qcow2', '.vmdk', '.vdi'):
            raise ValueError('VM disk requires hypervisor dependency proof: ' + str(item))
        link = None
        if rebuild and name in ('.git', '.hg', '.svn'):
            raise ValueError('nested repository in build output: ' + str(item))
        if agent_root and item.name == '.git' and (item.parent != path or not stat.S_ISREG(info.st_mode)):
            raise ValueError('nested repository or unsafe Git pointer: ' + str(item))
        if agent_root and item != path and stat.S_ISLNK(info.st_mode):
            link = internal_link(item, path, Path(agent_root))
        elif rebuild and item != path and stat.S_ISLNK(info.st_mode):
            link = internal_link(item, path, path)
        elif stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('symlink or reparse point: ' + str(item))
        change = windows_file_safety(item, approval) if os.name == 'nt' else None
        if item.name == '.keep-local':
            raise ValueError('.keep-local: ' + str(item))
        if name == LEASE:
            check_lease(item)
        if name.endswith(MARKER):
            check_marker(item)
        if name == '.obsidian':
            check_obsidian(item.parent)
        if name in AGENT_MARKER_DIRS and (
                stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or getattr(info, 'st_file_attributes', 0) & 1024):
            check_agent_dir_markers(item)
        newest = max(newest, info.st_mtime)
        if cutoff is not None and item != path and newest > cutoff:
            raise ValueError('recent activity within %s days' % days)
        blocks = allocation(info)
        allocated += blocks
        entry = (relative, stat.S_IFMT(info.st_mode), info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        entries.append((*entry, change, info.st_ino) if approval else entry)
        if rebuild and item != path:
            content.append((str(item.relative_to(path)), *entry[1:]))
        directory = stat.S_ISDIR(info.st_mode)
        if not directory and info.st_nlink > 1:
            names = names_seen.setdefault(info.st_ino, [relative, blocks, 0, 0])
            names[2] += 1
            names[3] = info.st_nlink
            if names[2] != info.st_nlink:
                blocks = 0
        freeable += blocks
        generated = generated or (agent_root and not cold and item != path and directory and
                                  (item.name.startswith('.venv') or item.name in
                                   ('venv', 'node_modules', '__pycache__', 'target', 'dist', 'build', '.next',
                                    '.pytest_cache', '.mypy_cache', '.ruff_cache')))
        save = hashes and (not generated or item.relative_to(path) in source)
        if save:
            security[relative] = (windows_security(item) if os.name == 'nt' else
                                  dict(mode=info.st_mode & 0o777, uid=info.st_uid,
                                       gid=info.st_gid, mtime_ns=info.st_mtime_ns))
        if UNSAFE_MEMBER.search(relative):
            raise ValueError('unsupported archive member name: ' + repr(relative))
        if directory:
            children = os.listdir(item)
            if agent_root or rebuild:
                names = {child.casefold() for child in children}
                if 'head' in names and 'objects' in names:
                    raise ValueError('possible bare repository inside agent worktree: ' + str(item))
            for child in children:
                heapq.heappush(pending, (relative + '/' + child, generated))
            if save:
                result[relative] = None
        elif link is not None:
            if save:
                result[relative] = dict(link=link)
        elif stat.S_ISREG(info.st_mode):
            logical += info.st_size if not hashes or save else 0
            files += 1
            if save:
                with os.fdopen(os.open(item, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)), 'rb') as stream:
                    result[relative] = sha256_hex(stream)
        else:
            raise ValueError('special file: ' + str(item))
    digest = entries.finish()
    kept = sorted((names for names in names_seen.values() if names[1] and names[2] < names[3]), key=lambda names: -names[1])
    linked_outside = dict(files=len(kept), bytes=sum(names[1] for names in kept),
                          largest=[dict(path=name, bytes=size, other_names=links - seen)
                                   for name, size, seen, links in kept[:LINKED_FILES]])
    found = dict(bytes=allocated, freeable=freeable, linked_outside=linked_outside, logical_bytes=logical, files=files, newest=newest, manifest=result,
                 security=security, digest=digest, directory=stat.S_ISDIR(root.st_mode))
    if rebuild:
        found.update(identity=[root.st_dev, root.st_ino], content=content.finish())
    return found


PERSONAL_FOLDERS = ('Documents', 'Desktop', 'Pictures', 'Library', 'iCloud Drive', 'iCloudDrive', 'Google Drive')


def protected_location(path, extra=()):
    home = Path.home()
    locations = [expanded(QUARANTINE_STATE), *(str(home / name) for name in PERSONAL_FOLDERS)]
    locations += [os.path.expandvars(os.path.expanduser(item)) for item in extra]
    if os.name == 'nt':
        system = os.environ.get('SystemRoot', 'C:\\Windows')
        if not contained(path, os.path.join(system, 'Temp')):
            locations.append(system)
        locations += [os.environ[name] for name in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432',
                                                     'OneDrive', 'OneDriveConsumer', 'OneDriveCommercial') if os.environ.get(name)]
        anchor = Path(os.path.abspath(path)).parts[1:2]
        if anchor and anchor[0].casefold().startswith('program files'):
            return anchor[0]
    else:
        locations += ['/etc', '/usr', '/System']
    key = real_key(path)
    for location in locations:
        if location.endswith('*'):
            parent, prefix = os.path.split(location[:-1])
            parent = real_key(parent)
            prefix = prefix.casefold() if sys.platform == 'darwin' else prefix
            if contains_key(key, parent) or key.startswith(os.path.join(parent, prefix)):
                return location
        elif overlap_keys(key, real_key(location)):
            return location
    if contained(path, str(home)):
        first = Path(os.path.abspath(path)).relative_to(os.path.abspath(home)).parts[:1]
        if first and first[0].casefold().startswith('onedrive'):
            return str(home / first[0])
    return None


LOCAL_POLICY = '~/.config/coldcleaner/local.json'


def expanded(item):
    return os.path.expandvars(os.path.expanduser(item))


def local_policy():
    path = expanded(LOCAL_POLICY)
    try:
        policy = json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise ValueError('no host-local policy at ' + path) from None
    except (OSError, ValueError) as error:
        raise ValueError('host-local policy unreadable: ' + path + ': ' + str(error)) from None
    if not isinstance(policy, dict) or not set(policy) <= {'roots', 'archive'} or not all(
            isinstance(items, list) and all(isinstance(item, str) and os.path.isabs(expanded(item)) for item in items)
            for items in policy.values()):
        raise ValueError('host-local policy invalid: ' + path + ' needs absolute "roots" and "archive" lists')
    return policy


def archive_allowlist(policy):
    import glob
    for pattern in policy.get('archive', []):
        for found in glob.iglob(expanded(pattern)):
            yield os.path.normcase(os.path.normpath(found))


def preview_policy(paths):
    policy = local_policy()
    archives = {os.path.normcase(os.path.normpath(path)) for path, worktree in paths if not worktree}
    matched = archives.intersection(archive_allowlist(policy)) if archives else set()
    return [any(contained(path, root) for root in policy.get('roots', [])) if worktree
            else os.path.normcase(os.path.normpath(path)) in matched for path, worktree in paths]


def locally_allowed(path, worktree, *, moved=False):
    import glob
    policy = local_policy()
    if moved:
        import fnmatch
        source = Path(path)
        allowed = any(source.parent == Path(parent) and fnmatch.fnmatch(source.name, pattern.name)
                      and (not source.name.startswith('.') or pattern.name.startswith('.'))
                      for item in policy.get('archive', []) for pattern in [Path(expanded(item))]
                      for parent in glob.glob(str(pattern.parent)))
    elif worktree:
        allowed = any(contained(path, root) for root in policy.get('roots', []))
    else:
        target = os.path.normcase(os.path.normpath(path))
        allowed = target in archive_allowlist(policy)
    if not allowed:
        raise ValueError('outside host-local policy ' + expanded(LOCAL_POLICY) + ': ' + str(path))


LEASE = '.coldcleaner-lease'
LEASE_STATE = '~/.local/state/coldcleaner/leases.json'
LEASE_UNITS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}
LEASE_DURATION_TOKEN = re.compile(r'(\d+)([smhdw])', re.ASCII)
AGENT_MARKER_DIRS = {
    '.cursor': 'Cursor',
    '.opencode': 'OpenCode',
    '.antigravity': 'Antigravity',
    '.windsurf': 'Windsurf',
    '.t3': 'T3',
    '.claude': 'Claude Code',
    '.codex': 'Codex',
}
AGENT_LOCK_FILES = frozenset(('session.lock', 'agent.lock', 'active.lock'))
AGENT_SESSION_FILES = frozenset(('active-session.json',))
APPROVAL_STALE = 'APPROVAL STALE: changed since it was planned; approve it again from a new dry-run plan'


def check_agent_dir_markers(agent_dir):
    agent_dir = Path(agent_dir)
    agent = AGENT_MARKER_DIRS.get(agent_dir.name.casefold())
    if not agent:
        return
    try:
        dir_info = os.lstat(agent_dir)
    except OSError as error:
        raise ValueError(f'{agent} session marker check incomplete, protecting: {agent_dir}: {error}') from None
    if stat.S_ISLNK(dir_info.st_mode) or getattr(dir_info, 'st_file_attributes', 0) & 1024:
        raise ValueError(f'unsafe symlink or reparse point in {agent} session marker directory, protecting: {agent_dir}')
    if not stat.S_ISDIR(dir_info.st_mode):
        return
    try:
        names = os.listdir(agent_dir)
    except OSError as error:
        raise ValueError(f'{agent} session marker check incomplete, protecting: {error}') from None
    for name in names:
        lower = name.casefold()
        if lower not in AGENT_LOCK_FILES and lower not in AGENT_SESSION_FILES:
            continue
        marker = agent_dir / name
        try:
            info = os.lstat(marker)
        except OSError:
            raise ValueError(f'unreadable {agent} session marker, protecting: {marker}') from None
        if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError(f'unreadable {agent} session marker, protecting: {marker}')
        if lower in AGENT_LOCK_FILES:
            raise ValueError(f'{agent} active session lock: {marker}')
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
        fd = None
        try:
            fd = os.open(marker, flags)
            finfo = os.fstat(fd)
            if not stat.S_ISREG(finfo.st_mode) or getattr(finfo, 'st_file_attributes', 0) & 1024:
                raise ValueError('not a regular file')
            with os.fdopen(fd, 'r', encoding='utf-8') as stream:
                fd = None
                payload = json.loads(stream.read())
        except (OSError, ValueError):
            raise ValueError(f'unreadable {agent} session marker, protecting: {marker}') from None
        finally:
            if fd is not None:
                os.close(fd)
        if not isinstance(payload, dict):
            raise ValueError(f'unreadable {agent} session marker, protecting: {marker}')
        expires = payload.get('expires_at')
        if expires is not None:
            try:
                expiry = marker_time(expires).timestamp()
            except ValueError:
                raise ValueError(f'unreadable {agent} session marker, protecting: {marker}') from None
            if expiry <= time.time():
                continue
        raise ValueError(f'{agent} active session marker: {marker}')


def check_agent_markers(folder):
    folder = Path(folder)
    if folder in (Path(folder.anchor), Path.home()):
        return
    try:
        names = os.listdir(folder)
    except OSError as error:
        raise ValueError('agent session check incomplete, protecting: ' + str(error)) from None
    for name in names:
        agent = AGENT_MARKER_DIRS.get(name.casefold())
        if not agent:
            continue
        agent_dir = folder / name
        try:
            info = os.lstat(agent_dir)
        except OSError as error:
            raise ValueError(f'{agent} session marker check incomplete, protecting: {agent_dir}: {error}') from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError(f'unsafe symlink or reparse point in {agent} session marker directory, protecting: {agent_dir}')
        if stat.S_ISDIR(info.st_mode):
            check_agent_dir_markers(agent_dir)


def parse_ttl(duration):
    if not isinstance(duration, str) or not duration or duration != duration.strip():
        raise ValueError('invalid TTL duration: ' + repr(duration))
    lower = duration.lower()
    if not re.fullmatch(r'(?:\d+[smhdw])+', lower, re.ASCII):
        raise ValueError('invalid TTL duration (use e.g. 30m, 4h, 2d, 1w): ' + repr(duration))
    seen_units = set()
    total = 0
    for amount_text, unit in LEASE_DURATION_TOKEN.findall(lower):
        if unit in seen_units:
            raise ValueError('duplicate unit in TTL duration: ' + repr(duration))
        seen_units.add(unit)
        amount = int(amount_text)
        total += amount * LEASE_UNITS[unit]
    if total <= 0:
        raise ValueError('TTL duration must be greater than zero: ' + repr(duration))
    return total


def _format_utc(timestamp):
    try:
        dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        raise ValueError('TTL duration overflows supported UTC timestamps') from None
    if dt.year > 9999:
        raise ValueError('TTL duration overflows supported UTC timestamps')
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


def canonicalize_lease_path(raw_path, *, must_exist=True):
    if not isinstance(raw_path, str) or not raw_path or '\0' in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise ValueError('invalid lease path: ' + repr(raw_path))
    if '..' in raw_path.replace('\\', '/').split('/'):
        raise ValueError('path traversal ("..") is not allowed for leases: ' + repr(raw_path))
    expanded_raw = os.path.expanduser(raw_path)
    if '\0' in expanded_raw or '..' in expanded_raw.replace('\\', '/').split('/'):
        raise ValueError('path traversal ("..") is not allowed for leases: ' + repr(raw_path))
    candidate = Path(os.path.abspath(expanded_raw))
    if candidate in (Path(candidate.anchor), Path.home()):
        raise ValueError('cannot lease filesystem root or home directory: ' + str(candidate))
    for part in (candidate, *candidate.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f'cannot inspect lease path {part}: {exc}') from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('symlink paths are not allowed for leases: ' + str(part))
    if must_exist:
        if not os.path.lexists(candidate):
            raise ValueError('lease target does not exist: ' + str(candidate))
        info = candidate.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('symlink paths are not allowed for leases: ' + str(candidate))
    return os.path.normpath(str(candidate))


def _lease_state_file(state_path=None):
    target = Path(expanded(LEASE_STATE)) if state_path is None else Path(state_path)
    for part in (target, *target.parents):
        try:
            info = part.lstat()
        except FileNotFoundError as exc:
            if exc.errno == errno.ENOENT:
                continue
            raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
        except OSError as exc:
            raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('unsafe symlink in lease registry path: ' + str(part))
    return target


def _validate_lease_record(key, record):
    if not isinstance(key, str) or not key or '\0' in key or not os.path.isabs(key) or '..' in key.replace('\\', '/').split('/'):
        raise ValueError('invalid lease key: ' + repr(key))
    if not isinstance(record, dict) or record.get('path') != key:
        raise ValueError('invalid lease entry for ' + repr(key))
    expiry = marker_time(record.get('expires_at')).timestamp()
    if 'created_at' in record:
        marker_time(record['created_at'])
    if 'updated_at' in record:
        marker_time(record['updated_at'])
    if 'reason' in record and not isinstance(record['reason'], str):
        raise ValueError('invalid lease reason for ' + repr(key))
    if 'ttl_seconds' in record and (type(record['ttl_seconds']) is not int or record['ttl_seconds'] <= 0):
        raise ValueError('invalid lease ttl_seconds for ' + repr(key))
    return expiry


def read_lease_registry(state_path=None):
    target = _lease_state_file(state_path)
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError as exc:
        if exc.errno == errno.ENOENT:
            return {}
        raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
    except OSError as exc:
        if exc.errno == getattr(errno, 'ELOOP', -1):
            raise ValueError('unsafe symlink in lease registry path: ' + str(target)) from None
        raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('not a regular file')
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            fd = None
            raw = stream.read()
        data = json.loads(raw, object_pairs_hook=unique_keys)
        if (not isinstance(data, dict) or type(data.get('schema_version')) is not int
                or data.get('schema_version') != 1 or not isinstance(data.get('leases'), dict)):
            raise ValueError('invalid schema')
        leases = {}
        for key, record in data['leases'].items():
            _validate_lease_record(key, record)
            leases[key] = dict(record)
        return leases
    except (OSError, ValueError, TypeError) as exc:
        raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
    finally:
        if fd is not None:
            os.close(fd)


_LEASE_LOCK_STATE = threading.local()


def _last_lease_lock_waited():
    return bool(getattr(_LEASE_LOCK_STATE, 'waited', False))


@contextmanager
def _lease_registry_lock(state_path=None, *, shared=False):
    target = _lease_state_file(state_path)
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f'unreadable lease registry, protecting: {target}: {exc}') from None
    _lease_state_file(target)
    lock_path = target.with_name(target.name + '.lock')
    flags = (os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
             | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == getattr(errno, 'ELOOP', -1):
            raise ValueError('unsafe symlink lease lock: ' + str(lock_path)) from None
        raise ValueError(f'unreadable lease registry, protecting: {lock_path}: {exc}') from None
    stream = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('unsafe lease lock (not a regular file): ' + str(lock_path))
        stream = os.fdopen(fd, 'r+b')
        fd = None
        waited = False
        try:
            lock(stream, shared=shared, blocking=False)
        except BlockingIOError:
            waited = True
            lock(stream, shared=shared, blocking=True)
        _LEASE_LOCK_STATE.waited = waited
        yield target
    finally:
        if stream is not None:
            stream.close()
        elif fd is not None:
            os.close(fd)


def _write_lease_registry_unlocked(target, leases):
    payload = json.dumps(dict(schema_version=1, leases=leases), indent=2, sort_keys=True) + '\n'
    temp_path = target.with_name(f'.{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp')
    try:
        fd = os.open(temp_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, target)
        if os.name != 'nt':
            dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    finally:
        if os.path.lexists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def _prune_expired_leases(leases, current):
    return {
        key: record for key, record in leases.items()
        if marker_time(record['expires_at']).timestamp() > current
    }


def _validate_reason(reason):
    if reason is None:
        return None
    if not isinstance(reason, str) or any(ch in reason for ch in ('\0', '\r', '\n')):
        raise ValueError('lease reason must be a single-line string')
    return reason


def lease_acquire(raw_path, ttl, *, reason=None, now=None, state_path=None):
    ttl_seconds = parse_ttl(ttl)
    reason = _validate_reason(reason)
    canonicalize_lease_path(raw_path, must_exist=False)
    with _lease_registry_lock(state_path) as target:
        canonical = canonicalize_lease_path(raw_path, must_exist=True)
        current = time.time() if now is None else float(now)
        now_iso = _format_utc(math.floor(current))
        expires_iso = _format_utc(math.ceil(current) + ttl_seconds)
        leases = _prune_expired_leases(read_lease_registry(target), current)
        existing_key = next((k for k in leases if real_key(k) == real_key(canonical)), None)
        existing = leases.pop(existing_key, None) if existing_key is not None else None
        record = dict(
            path=canonical,
            expires_at=expires_iso,
            created_at=existing['created_at'] if existing else now_iso,
            updated_at=now_iso,
            ttl_seconds=ttl_seconds,
            reason=(existing.get('reason', '') if reason is None else reason) if existing else (reason or ''),
        )
        leases[canonical] = record
        _write_lease_registry_unlocked(target, leases)
    return dict(record, renewed=existing is not None)


def lease_renew(raw_path, ttl, *, reason=None, now=None, state_path=None):
    ttl_seconds = parse_ttl(ttl)
    reason = _validate_reason(reason)
    canonicalize_lease_path(raw_path, must_exist=False)
    with _lease_registry_lock(state_path) as target:
        canonical = canonicalize_lease_path(raw_path, must_exist=True)
        current = time.time() if now is None else float(now)
        now_iso = _format_utc(math.floor(current))
        expires_iso = _format_utc(math.ceil(current) + ttl_seconds)
        leases = _prune_expired_leases(read_lease_registry(target), current)
        existing_key = next((k for k in leases if real_key(k) == real_key(canonical)), None)
        if existing_key is None:
            raise LookupError('no active lease for ' + canonical)
        existing = leases.pop(existing_key)
        record = dict(
            path=canonical,
            expires_at=expires_iso,
            created_at=existing.get('created_at', now_iso),
            updated_at=now_iso,
            ttl_seconds=ttl_seconds,
            reason=existing.get('reason', '') if reason is None else reason,
        )
        leases[canonical] = record
        _write_lease_registry_unlocked(target, leases)
    return dict(record, renewed=True)


def lease_list(*, now=None, state_path=None):
    current = time.time() if now is None else float(now)
    leases = read_lease_registry(state_path)
    active = []
    for key in sorted(leases):
        record = leases[key]
        expiry = marker_time(record['expires_at']).timestamp()
        if expiry <= current:
            continue
        active.append(dict(record, remaining_seconds=max(1, math.ceil(expiry - current))))
    return active


def lease_release(raw_path, *, now=None, state_path=None):
    canonical = canonicalize_lease_path(raw_path, must_exist=False)
    with _lease_registry_lock(state_path) as target:
        current = time.time() if now is None else float(now)
        leases = read_lease_registry(target)
        match_key = next((k for k in leases if k == canonical or real_key(k) == real_key(canonical)), None)
        if match_key is None:
            return dict(path=canonical, released=False)
        removed = leases.pop(match_key)
        leases = _prune_expired_leases(leases, current)
        _write_lease_registry_unlocked(target, leases)
    return dict(path=removed['path'], released=True, expires_at=removed['expires_at'], reason=removed.get('reason', ''))


def check_registered_leases(path, *, now=None, state_path=None):
    leases = read_lease_registry(state_path)
    if not leases:
        return
    current = time.time() if now is None else float(now)
    target_key = real_key(path)
    for lease_path, record in leases.items():
        expiry = marker_time(record['expires_at']).timestamp()
        if expiry <= current:
            continue
        if overlap_keys(target_key, real_key(lease_path)):
            reason = record.get('reason', '')
            suffix = f' ({reason})' if reason else ''
            raise ValueError(f"leased until {record['expires_at']}: {lease_path}{suffix}")


def has_active_registered_lease(path, *, now=None, state_path=None):
    try:
        check_registered_leases(path, now=now, state_path=state_path)
    except (OSError, ValueError):
        return True
    return False


def check_lease(lease):
    try:
        linfo = os.lstat(lease)
    except FileNotFoundError as exc:
        if exc.errno == errno.ENOENT:
            return
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease)) from None
    except OSError:
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease)) from None
    if not stat.S_ISREG(linfo.st_mode) or getattr(linfo, 'st_file_attributes', 0) & 0x400:
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease))
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    try:
        fd = os.open(lease, flags)
    except FileNotFoundError as exc:
        if exc.errno == errno.ENOENT:
            return
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease)) from None
    except OSError:
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease)) from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
                or not os.path.samestat(linfo, info)):
            raise ValueError(lease)
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            fd = None
            text = stream.read().strip()
        if not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', text, re.ASCII):
            raise ValueError(text)
        expiry = datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
    except (OSError, ValueError):
        raise ValueError('unreadable .coldcleaner-lease, protecting: ' + str(lease)) from None
    finally:
        if fd is not None:
            os.close(fd)
    if expiry > time.time():
        raise ValueError('leased until ' + text + ': ' + str(lease))



def check_leases(folder, file_marker='', cached=None):
    if cached is not None and folder in cached:
        for name in cached[folder].get(file_marker.casefold(), ()):
            check_marker(folder / name)
        return
    try:
        names = os.listdir(folder)
    except OSError as error:
        raise ValueError('lease check incomplete, protecting: ' + str(error)) from None
    markers = {}
    for name in names:
        if name.casefold() == LEASE:
            check_lease(Path(folder) / name)
        if name.casefold() in (MARKER, file_marker.casefold()):
            check_marker(Path(folder) / name)
        if cached is not None and name.casefold().endswith(MARKER):
            markers.setdefault(name.casefold(), []).append(name)
    if cached is not None:
        check_agent_markers(folder)
        cached[folder] = markers


MARKER = '.cold-artifact.json'
UTC_TIME = re.compile(r'[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z')


def marker_time(value):
    if not isinstance(value, str) or not UTC_TIME.fullmatch(value):
        raise ValueError(value)
    return datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


def nonempty(value):
    if not isinstance(value, str) or not value:
        raise ValueError(value)
    return value


def fields(value, required, allowed):
    if not isinstance(value, dict) or not set(required) <= set(value) <= set(allowed):
        raise ValueError(value)
    return value


def marker_retention(marker):
    marker = fields(marker, ('schema_version', 'retention', 'provenance'), ('schema_version', 'retention', 'provenance'))
    if type(marker['schema_version']) is not int or marker['schema_version'] != 1:
        raise ValueError(marker['schema_version'])
    retention = fields(marker['retention'], ('owner', 'policy'), ('owner', 'policy', 'expires', 'preserved_at'))
    provenance = fields(marker['provenance'], ('producer', 'created_at'), ('producer', 'created_at', 'run_id', 'repo'))
    for value in [retention['owner'], provenance['producer']] + [
            item[key] for item, key in ((retention, 'preserved_at'), (provenance, 'run_id')) if key in item]:
        nonempty(value)
    created = marker_time(provenance['created_at'])
    if 'repo' in provenance:
        repo = fields(provenance['repo'], ('name', 'commit'), ('name', 'commit', 'snapshot_tree'))
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', nonempty(repo['name'])) or \
                not re.fullmatch(r'[0-9a-f]{40}', nonempty(repo['commit'])) or \
                repo.get('snapshot_tree') is not None and not re.fullmatch(r'[0-9a-f]{64}', nonempty(repo['snapshot_tree'])):
            raise ValueError(repo)
    if retention['policy'] not in ('temporary', 'keep') or (retention['policy'] == 'temporary') != ('expires' in retention):
        raise ValueError(retention)
    if 'expires' in retention and marker_time(retention['expires']) <= created:
        raise ValueError(retention['expires'])
    return retention


def check_marker(path):
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise ValueError(path)
        retention = marker_retention(json.loads(Path(path).read_text(encoding='utf-8')))
    except (OSError, ValueError, TypeError, KeyError):
        raise ValueError('invalid artifact marker, protecting: ' + str(path)) from None
    if retention['policy'] == 'keep':
        raise ValueError('artifact marker says keep (owner ' + retention['owner'] + '): ' + str(path))
    if marker_time(retention['expires']) > datetime.now(timezone.utc):
        raise ValueError('artifact marker owned by ' + retention['owner'] + ' until ' + retention['expires'] + ': ' + str(path))
    if retention['owner'].casefold() in running_programs():
        raise ValueError('artifact marker owner ' + retention['owner'] + ' is running: ' + str(path))


def running_programs():
    try:
        if os.name == 'nt':
            script = "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress"
            rows = json.loads(subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                                             capture_output=True, text=True, check=True).stdout)
            rows = rows if isinstance(rows, list) else [rows]
            commands = [(row['ProcessId'], [row.get('Name') or ''] + windows_arguments(row['CommandLine']))
                        for row in rows if row['ProcessId'] not in (0, 4)
                        and (row.get('CommandLine') or unreadable_command_line(row))]
            commands += [(None, args) for distro in running_distros()
                         for _, args in ps_rows(wsl(distro, 'ps', '-A', '-ww', '-o', 'pid=,args='))]
        else:
            command = ['ps', '-A', '-ww', '-o', 'pid=,args=']
            if sys.platform == 'darwin':
                result = sudo_run(command, text=True)
                if result.returncode:
                    raise ValueError(result.stderr.strip())
                listing = result.stdout
            else:
                if os.geteuid() and hides_processes(Path('/proc/self/mountinfo').read_text()):
                    raise ValueError("/proc hides other users' processes")
                listing = subprocess.run(command, capture_output=True, text=True, check=True).stdout
            commands = ps_rows(listing)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.CalledProcessError) as error:
        raise ValueError('artifact marker owner check incomplete, protecting: ' + str(error)) from None
    return {re.split(r'[\\/]', token)[-1].split('.')[0].casefold()
            for pid, tokens in commands if pid != os.getpid() for token in tokens}


def ps_rows(listing):
    rows = [(int(pid), args.split()) for pid, _, args in
            (line.strip().partition(' ') for line in listing.split('\n') if line.strip())]
    if not rows or not all(args for _, args in rows):
        raise ValueError('empty process list or a process without a command line')
    return rows


def hides_processes(mountinfo):
    for row in mountinfo.split('\n'):
        fields = row.split(' - ')
        if len(fields) == 2 and row.split()[4] == '/proc' and fields[1].split()[0] == 'proc':
            options = {key: value for key, _, value in (option.partition('=') for option in fields[1].split()[-1].split(','))}
            return options.get('hidepid', '0') not in ('0', 'off')
    return False


def unreadable_command_line(row):
    if not row.get('ExecutablePath') and (row.get('Name') in ('vmmemWSL', 'vmmemCmZygote')
                                          or protected_process(row['ProcessId'])):
        return False
    if exited(row['ProcessId']):
        return False
    raise ValueError('CommandLine unreadable for process ' + str(row['ProcessId']))


def excluded(path, patterns):
    import glob
    return any(overlap(path, found) for pattern in patterns for found in glob.glob(expanded(pattern)))


def present(path):
    if not os.path.lexists(path):
        raise ValueError('no longer exists; removed by another program')


def _check_keep_local(folder):
    marker = folder / '.keep-local'
    try:
        os.lstat(marker)
    except (FileNotFoundError, NotADirectoryError):
        return
    except OSError as error:
        raise ValueError('.keep-local check incomplete, protecting: ' + str(error)) from None
    raise ValueError('.keep-local or symlink ancestor: ' + str(folder))


def check_holds_above(path, *, include_self=False):
    check_registered_leases(path)
    if include_self:
        try:
            info = os.lstat(path)
        except OSError as error:
            raise ValueError('lease check incomplete, protecting: ' + str(error)) from None
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('.keep-local or symlink ancestor: ' + str(path))
        if stat.S_ISDIR(info.st_mode):
            _check_keep_local(path)
            check_leases(path)
            check_agent_markers(path)
    for parent in path.parents:
        _check_keep_local(parent)
        check_leases(parent, path.name + MARKER if parent == path.parent else '')
        check_agent_markers(parent)


def check_agent_sessions(path, days=0, *, broad=(), extra_paths=(), activity=None, activity_paths=None):
    cutoff = time.time() - days * 86400
    if activity is None:
        activity = workspaces(cutoff, cached=False)
        if activity['blocked']:
            raise ValueError('; '.join(activity['blocked']))
    activity_paths = activity_paths or ActivityPaths(activity)
    broad_dirs = [expanded(item) for item in (*broad, str(Path.home()))]
    held_keys = [real_key(path), *(real_key(extra) for extra in extra_paths)]
    for key in held_keys:
        for thread_key in activity_paths.overlapping_threads(key):
            for name, reference, updated in activity_paths.threads[thread_key]:
                if updated is not None and (updated <= cutoff or (
                        key != thread_key and contains_key(thread_key, key)
                        and broad_folder(reference, thread_key, broad_dirs))):
                    continue
                raise ValueError(f'{name} thread uses {reference}')
    return activity


class ActivityPaths:
    def __init__(self, activity):
        self.ancestors = {}
        self.threads = {}
        for row in activity['threads']:
            self.threads.setdefault(real_key(row[1]), []).append(row)
        self.keys = sorted(self.threads)
        self.references = sorted({real_key(item) for item in activity.get('references', ())})

    def overlapping_threads(self, key):
        for parent in (key, *map(str, Path(key).parents)):
            if parent in self.threads:
                yield parent
        prefix = key.rstrip(os.sep) + os.sep
        index = bisect_left(self.keys, prefix)
        while index < len(self.keys) and self.keys[index].startswith(prefix):
            yield self.keys[index]
            index += 1

    def check_references(self, *paths):
        for path in paths:
            key = real_key(path)
            prefix = key.rstrip(os.sep) + os.sep
            index = bisect_left(self.references, key)
            if index < len(self.references) and self.references[index] == key:
                raise ValueError('running process uses ' + key)
            index = bisect_left(self.references, prefix)
            if index < len(self.references) and self.references[index].startswith(prefix):
                raise ValueError('running process uses ' + self.references[index])


def guard(path, days=0, activity=None, protected=(), approval=False, activity_paths=None, broad=(), quarantined=False, agent=False,
          rebuild=None, check_sessions=True, exclude=()):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path in (Path(path.anchor), Path.home()):
        raise ValueError('invalid cleanup root')
    location = protected_location(path, protected)
    if location:
        raise ValueError('protected location: ' + location)
    if exclude and excluded(path, exclude):
        raise ValueError('excluded by rules')
    present(path)
    check_registered_leases(path)
    for parent in (path, *path.parents):
        if parent.is_symlink() or getattr(parent.lstat(), 'st_file_attributes', 0) & 1024:
            raise ValueError('.keep-local or symlink ancestor: ' + str(parent))
        _check_keep_local(parent)
        if (parent / '.obsidian').exists():
            check_obsidian(parent)
        if parent.is_dir():
            check_leases(parent, path.name + MARKER if parent == path.parent else '',
                         activity_paths.ancestors if activity_paths else None)
            if not activity_paths:
                check_agent_markers(parent)
    if activity is None:
        if check_sessions:
            activity = workspaces(time.time() - days * 86400, cached=False)
            if activity['blocked']:
                raise ValueError('; '.join(activity['blocked']))
        else:
            activity = dict(threads=[], notes=[], blocked=[])
        activity['references'] = references()
    if 'references' not in activity:
        raise ValueError('process inventory incomplete')
    activity_paths = activity_paths or ActivityPaths(activity)
    extra_paths = ()
    if rebuild:
        checkout = Path(rebuild)
        if checkout == path or not path.is_relative_to(checkout):
            raise ValueError('rebuildable cache is outside its checkout')
        checkout_idle(checkout, days)
        extra_paths = (checkout,)
    if check_sessions or activity['threads']:
        check_agent_sessions(path, days, broad=broad, extra_paths=extra_paths, activity=activity, activity_paths=activity_paths)
    activity_paths.check_references(path, *extra_paths)
    options = {'approval': True} if approval and os.name == 'nt' else {}
    if days:
        options['days'] = days
    if quarantined:
        options['quarantined'] = True
    if rebuild:
        options['rebuild'] = True
    if protected and not agent and (path / '.git').is_file():
        git_dirs(path, protected)
    if agent:
        options['agent_root'] = path
        admin, common = git_dirs(path, protected)
        if admin.parent != common / 'worktrees':
            raise ValueError('agent cleanup needs a registered linked worktree')
        if os.path.lexists(admin / 'locked') or in_progress(admin):
            raise ValueError('Git worktree locked or operation in progress')
        cutoff = time.time() - days * 86400
        event = git(path, 'reflog', 'show', '-1', '--date=unix', '--format=%gD', 'HEAD')
        latest = re.fullmatch(r'HEAD@\{(\d+)\}', event)
        if event and not latest:
            raise ValueError('unreadable Git activity timestamp')
        if ((latest and int(latest[1]) > cutoff)
                or any(item.exists() and item.stat().st_mtime > cutoff for item in (admin / 'HEAD', admin / 'index'))):
            raise ValueError('recent Git activity within %s days' % days)
    info = tree(path, **options)
    if info['newest'] > time.time() - days * 86400:
        raise ValueError('recent activity within %s days' % days)
    return info


NOT_A_REPOSITORY = re.compile(r'fatal: (invalid gitfile format|not a git repository \(or any )')
BAD_CONFIG = re.compile(r'fatal: bad config line \d+ in file ')


def disposable_stub(path, message=''):
    marker = Path(path) / '.git'
    if marker.is_file():
        return message.startswith('fatal: invalid gitfile format')
    if not marker.is_dir() or marker.is_symlink():
        return False
    if any(entry.is_symlink() or not entry.is_dir() for entry in marker.iterdir()):
        return False
    return not any(files for name in ('refs', 'logs', 'worktrees') for _, _, files in os.walk(marker / name))


def object_format(commit):
    return 'sha256' if len(commit) == 64 else 'sha1'


def reflog_ref(commit):
    if not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', commit):
        raise ValueError('invalid reflog commit: ' + commit)
    return 'refs/coldcleaner/reflog/' + commit


INDEX_REF = 'refs/coldcleaner/index'


def index_entries(path):
    return git(path, 'ls-files', '--stage', '-z', binary=True)


def check_index(path, expected):
    entries = index_entries(path)
    if hashlib.sha256(entries).hexdigest() != expected:
        raise ValueError('Git index differs from approved snapshot')
    return entries


def unsupported_index_state(path):
    options = ('diff', '--cached', '--name-only', '--no-renames', '-z')
    return (git(path, *options, '--ita-visible-in-index', binary=True) !=
            git(path, *options, '--ita-invisible-in-index', binary=True)
            or bool(git(path, 'ls-files', '--resolve-undo')))


def save_index(path, source, expected):
    entries = check_index(path, expected)
    if unsupported_index_state(path):
        raise ValueError('intent-to-add or resolve-undo entries need manual preservation')
    git(source, 'update-index', '-z', '--index-info', binary=True, data=entries)
    tree_id = git(source, 'write-tree')
    git(source, 'update-ref', INDEX_REF, tree_id)
    return tree_id


def repo(path, listing='', stub_ok=False, abandoned=False, push_remote=None, checked=None):
    present(path)
    shown = git(path, 'rev-parse', '--show-toplevel', check=False)
    if shown.returncode:
        message = shown.stderr.strip()
        if stub_ok and NOT_A_REPOSITORY.match(message) and disposable_stub(path, message):
            return None
        raise RuntimeError(message or 'Git check failed')
    top = shown.stdout.strip()
    if os.path.normcase(os.path.realpath(top)) != os.path.normcase(os.path.realpath(path)):
        if stub_ok and disposable_stub(path):
            return None
        raise ValueError('not a repository root')
    try:
        return repo_state(path, listing, abandoned, push_remote, checked)
    except RuntimeError as exc:
        raise ValueError('UNIQUE: Git repository unreadable: ' + str(exc)) from None


def git_dirs(path, protected=()):
    admin, common = git(path, 'rev-parse', '--path-format=absolute', '--git-dir', '--git-common-dir').splitlines()
    if admin != common or (Path(path) / '.git').is_file():
        for directory in (admin, common):
            if location := protected_location(directory, protected):
                raise ValueError('protected location: ' + location)
    return Path(admin), Path(common)


GIT_LOCK_DIRS = frozenset((
    'branches', 'fsmonitor--daemon', 'hooks', 'info', 'lfs', 'logs',
    'modules', 'objects', 'rebase-apply', 'rebase-merge', 'refs',
    'reftable', 'remotes', 'rr-cache', 'sequencer', 'svn', 'worktrees',
))


def check_batch_locks(admin, common, checked):
    if checked is not None and common in checked and admin.parent == common / 'worktrees':
        return
    check_git_locks(admin, common)
    if checked is not None:
        checked.add(common)


def check_git_locks(admin, common):
    try:
        pending = [(root, 'root') for root in dict.fromkeys((common.resolve(strict=True), admin.resolve(strict=True)))]
        while pending:
            current, mode = pending.pop()
            with os.scandir(current) as entries:
                for entry in entries:
                    if entry.name.lower().endswith('.lock'):
                        raise ValueError('Git transaction lock: ' + entry.path)
                    if entry.is_dir():
                        name = entry.name.lower()
                        if mode == 'root' and name not in GIT_LOCK_DIRS:
                            continue
                        if entry.is_symlink() or (os.name == 'nt' and entry.is_junction()):
                            raise OSError('cannot inspect linked Git directory ' + entry.path)
                        next_mode = 'worktrees' if mode == 'root' and name == 'worktrees' else (
                            'root' if mode == 'worktrees' else 'tree')
                        pending.append((entry.path, next_mode))
    except OSError as exc:
        raise ValueError('Git transaction lock state unreadable: ' + str(exc)) from None


PUSH_REMOTE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*')


def selected_remote(path, name):
    if not PUSH_REMOTE_NAME.fullmatch(name):
        raise ValueError('invalid push remote name')
    configured = git(path, 'config', '--get-all', f'remote.{name}.url', check=False)
    effective = git(path, 'remote', 'get-url', '--all', name, check=False)
    urls = configured.stdout.splitlines()
    if configured.returncode or effective.returncode or len(urls) != 1 or not urls[0]:
        raise ValueError('selected push remote needs exactly one URL')
    if effective.stdout.splitlines() != urls:
        raise ValueError('selected push URL is rewritten')
    return urls[0]


def verified_tracking_refs(path, name, refs):
    prefix = 'refs/remotes/' + name + '/'
    verified = {}
    for line in git(path, 'for-each-ref', '--format=%(objectname) %(refname) %(symref)', prefix).splitlines():
        fields = line.split()
        if len(fields) != 2:
            continue
        oid, ref = fields
        branch = 'refs/heads/' + ref[len(prefix):]
        if ref.startswith(prefix) and re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', oid) and refs.get(branch) == oid:
            verified[branch] = oid
    if refs.get('HEAD') in verified.values():
        verified['HEAD'] = refs['HEAD']
    return verified


def repo_state(path, listing, abandoned=False, push_remote=None, checked=None):
    admin, common = git_dirs(path)
    check_batch_locks(admin, common, checked)
    local_refs = git(path, 'for-each-ref', '--format=%(refname)',
                     'refs/worktree/', 'refs/bisect/', 'refs/rewritten/')
    if local_refs:
        raise ValueError('per-worktree refs require preservation: ' + ', '.join(local_refs.splitlines()))
    head = git(path, 'rev-parse', '--verify', '-q', 'HEAD', check=False).stdout.strip()
    target = git(path, 'symbolic-ref', '-q', 'HEAD', check=False).stdout.strip()
    if not head and (not target.startswith('refs/heads/') or git(path, 'for-each-ref', '--format=%(refname)', target)):
        head = git(path, 'rev-parse', 'HEAD')
    branch = target.removeprefix('refs/heads/')
    if target and not target.startswith('refs/heads/'):
        raise ValueError('non-branch symbolic HEAD requires manual preservation')
    dirty = bool(git(path, 'status', '--porcelain=v1', '--untracked-files=normal'))
    entries = index_entries(path)
    unsupported = bool(re.search(rb'(?:^|\0)160000 | [123]\t', entries)
                       or re.search(rb'(?:^|\0)[a-zS] ', git(path, 'ls-files', '-v', '-z', binary=True)))
    dirty = dirty or unsupported
    staged = git(path, 'diff', '--cached', '--quiet', check=False).returncode
    index_digest = None if unsupported or in_progress(admin) or staged not in (0, 1) else hashlib.sha256(entries).hexdigest()
    index_only = index_digest is None or staged != 0
    ignored = bool(git(path, 'ls-files', '--others', '--ignored', '--exclude-standard', '--directory', '--no-empty-directory'))
    if (common / 'info/grafts').exists() and (common / 'info/grafts').stat().st_size:
        raise ValueError('Git grafts prevent ancestry proof')
    refs = dict((line.split()[1], line.split()[0]) for line in listing.splitlines() if len(line.split()) == 2)
    if push_remote and listing:
        refs = verified_tracking_refs(path, push_remote, refs)
    published_refs = set(refs.values())
    published = head in published_refs
    if not published and head and published_refs:
        containing = set(git(path, 'for-each-ref', '--format=%(objectname)', '--contains', head).splitlines())
        published = bool(containing & published_refs)
    merged = False
    main = refs.get('HEAD') if push_remote else default_branch(refs)
    if main and head and git(path, 'cat-file', '-e', main + '^{commit}', check=False).returncode == 0:
        merged = git(path, 'merge-base', '--is-ancestor', head, main, check=False).returncode == 0
        published = published or merged
    reflog = []
    if (published or abandoned) and (Path(path) / '.git').is_file():
        history = set()
        for ref in ['HEAD', *(['refs/heads/' + branch] if branch else [])]:
            history.update(git(path, 'reflog', 'show', '--format=%H', ref).splitlines())
        reflog = sorted(unpublished(path, sorted(history - {head}), published_refs))
    worktree = (Path(path) / '.git').is_file()
    linked = []
    if not worktree:
        root = os.path.realpath(path)
        linked = [line[9:] for line in git(path, 'worktree', 'list', '--porcelain').splitlines()
                  if line.startswith('worktree ') and os.path.isdir(line[9:]) and os.path.realpath(line[9:]) != root]
    linked_worktree = worktree and admin.resolve() != common.resolve()
    stash_heads = git(path, 'stash', 'list', '--format=%H').splitlines()
    shared_stash = bool(stash_heads)
    agent_worktree = linked_worktree and os.name == 'posix' and agent_path(path)
    if agent_worktree and (os.path.lexists(admin / 'config.worktree') or unsupported_index_state(path)):
        index_digest = None
        index_only = True
    if agent_worktree and abandoned:
        reflog = sorted(set(reflog).union(stash_heads) - {head})
    stashes = not linked_worktree and shared_stash
    origin = git(path, 'remote', 'get-url', 'origin', check=False).stdout.strip()
    return dict(path=str(path), head=head, branch=branch, dirty=dirty, index_only=index_only, index_digest=index_digest, ignored=ignored,
                stashes=stashes, shared_stash=shared_stash, agent_worktree=agent_worktree, published=published, merged=merged, reflog=reflog,
                linked_worktrees=linked,
                worktree=worktree, common=str(common),
                remote=selected_remote(path, push_remote) if push_remote else origin,
                **({'origin': origin, 'verified_refs': refs} if push_remote else {}))


GIT_OPERATIONS = ('rebase-merge', 'rebase-apply', 'MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'BISECT_LOG',
                  'sequencer')


def in_progress(admin):
    return any((admin / name).exists() for name in GIT_OPERATIONS)


def discard_rollback(path):
    try:
        delete(path)
    except PermissionError:
        for folder, _, _ in os.walk(path):
            os.chmod(folder, 0o700)
        delete(path)


def rollback_copy(folder, parent, stack):
    import shutil
    import tempfile
    scratch = Path(tempfile.mkdtemp(dir=parent, prefix='.coldcleaner-rollback-'))
    stack.callback(discard_rollback, scratch)
    shutil.copytree(folder, scratch / 'original', symlinks=True, copy_function=os.link)
    return scratch


def remove_agent_worktree(common, pairs, cleanup, rollback, remove_branch):
    (quarantine, work_copy), (retired, admin_copy) = pairs
    registry_mode = stat.S_IMODE(retired.parent.stat().st_mode)
    try:
        for pointer, target, scratch in ((quarantine / '.git', 'gitdir: ' + str(retired), work_copy),
                                         (retired / 'gitdir', str(quarantine / '.git'), admin_copy)):
            replacement = scratch / 'pointer'
            replacement.write_text(target + '\n')
            os.replace(replacement, pointer)
        git(common, 'worktree', 'remove', '--force', '--force', '--', str(quarantine))
        remove_branch()
    except BaseException:
        try:
            if not retired.parent.exists():
                retired.parent.mkdir(mode=registry_mode)
                retired.parent.chmod(registry_mode)
            for folder, scratch in pairs:
                if folder.exists():
                    os.rename(folder, scratch / 'partial')
                os.rename(scratch / 'original', folder)
        except OSError as exc:
            cleanup.pop_all()
            rollback.pop_all()
            remaining = [scratch / 'original' if (scratch / 'original').exists() else folder for folder, scratch in pairs]
            raise RuntimeError(f'worktree rollback incomplete; recovery paths: {remaining[0]}, {remaining[1]}: {exc}') from exc
        raise


def remove_abandoned(source, common, verify, archived, unchanged, agent, remove_branch, *, days=0, broad=(), archived_present=None):
    import uuid
    admin = Path(git(source, 'rev-parse', '--path-format=absolute', '--git-dir'))
    binding = check_admin(source, common, admin)
    token = 'coldcleaner removing ' + uuid.uuid4().hex
    with _lease_registry_lock(shared=True):
        check_agent_sessions(source, days, broad=broad)
        check_holds_above(source, include_self=True)
        try:
            with open(admin / 'locked', 'x') as lock:
                lock.write(token)
        except FileExistsError:
            raise ValueError('worktree is locked') from None
        quarantine = source.with_name('.' + source.name + '.coldcleaner-removing-' + uuid.uuid4().hex)
        retired = admin.with_name('.' + admin.name + '.coldcleaner-removing-' + uuid.uuid4().hex)
        def unlock():
            lock = admin / 'locked'
            if lock.is_file() and lock.read_text() == token:
                lock.unlink()

        with ExitStack() as scratch, ExitStack() as rollback:
            rollback.callback(unlock)
            os.rename(source, quarantine)
            rollback.callback(os.rename, quarantine, source)
            check_unused(source, quarantine)
            snapshot = fingerprint(admin)
            if agent:
                work_copy = rollback_copy(quarantine, source.parent, scratch)
                admin_copy = rollback_copy(admin, common, scratch)
            quarantine_baseline = quarantine_snapshot(quarantine)
            verify(quarantine)
            unchanged(quarantine)
            if check_admin(source, common, admin, token) != binding:
                raise ValueError('worktree admin folder changed before removal')
            check_agent_sessions(source, days, broad=broad)
            check_holds_above(source)
            check_git_locks(admin, common)
            os.rename(admin, retired)
            rollback.callback(os.rename, retired, admin)
            check_unused(source, quarantine, admin, retired)
            if fingerprint(retired) != snapshot:
                raise ValueError('Git proof changed before removal')
            archive_proof = archived()
            if quarantine_snapshot(quarantine) != quarantine_baseline:
                raise ValueError('worktree changed before removal')
            check_holds_above(source)
            if archived_present is not None:
                archived_present(archive_proof)
            if agent:
                pairs = ((quarantine, work_copy), (retired, admin_copy))
                remove_agent_worktree(common, pairs, scratch, rollback, remove_branch)
            else:
                remove_branch()
            rollback.pop_all()
        if not agent:
            delete(quarantine)
            delete(retired)


def quarantine_snapshot(folder):
    root = Path(extended(folder))
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or getattr(root_info, 'st_file_attributes', 0) & 1024:
        raise ValueError('worktree changed before removal')
    device = root_info.st_dev
    entries = EntryDigest()
    pending = ['']
    while pending:
        relative = heapq.heappop(pending)
        item = root / relative
        info = item.lstat()
        if info.st_dev != device:
            raise ValueError('filesystem boundary: ' + str(item))
        if item != root:
            if item.name == '.keep-local':
                raise ValueError('.keep-local: ' + str(item))
            if item.name.casefold() == LEASE:
                check_lease(item)
            if item.name.casefold().endswith(MARKER):
                check_marker(item)
            if item.name.casefold() in AGENT_MARKER_DIRS and (
                    stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                    or getattr(info, 'st_file_attributes', 0) & 1024):
                check_agent_dir_markers(item)
        if stat.S_ISLNK(info.st_mode):
            entries.append((relative, 'link', info.st_mode, info.st_mtime_ns, info.st_ctime_ns, info.st_ino, os.readlink(item)))
        elif getattr(info, 'st_file_attributes', 0) & 1024:
            raise ValueError('symlink or reparse point: ' + str(item))
        elif stat.S_ISDIR(info.st_mode):
            entries.append((relative, 'dir', info.st_mode, info.st_mtime_ns, info.st_ctime_ns, info.st_ino))
            for name in os.listdir(item):
                heapq.heappush(pending, relative + '/' + name if relative else name)
        elif stat.S_ISREG(info.st_mode):
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
            fd = os.open(item, flags)
            with os.fdopen(fd, 'rb') as stream:
                finfo = os.fstat(stream.fileno())
                if not stat.S_ISREG(finfo.st_mode) or not os.path.samestat(info, finfo):
                    raise ValueError('worktree changed before removal')
                digest = sha256_hex(stream)
            entries.append((relative, 'file', info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino, digest))
        else:
            raise ValueError('special file: ' + str(item))
    return entries.finish()


def fingerprint(folder):
    return sorted((str(item.relative_to(folder)), item.is_dir() or hashlib.sha256(item.read_bytes()).hexdigest())
                  for item in folder.rglob('*'))


def check_admin(source, common, admin, token=None):
    if admin.parent != common / 'worktrees':
        raise ValueError('worktree admin folder is outside the repository')
    lock = admin / 'locked'
    if token is None and lock.exists() or token is not None and lock.read_text() != token:
        raise ValueError('worktree is locked')
    if in_progress(admin):
        raise ValueError('Git operation in progress')
    check_git_locks(admin, common)
    binding = (admin / 'gitdir').read_text().strip()
    if Path(binding).resolve() != (source / '.git').resolve():
        raise ValueError('worktree admin folder belongs to another worktree')
    return binding


def check_unused(*paths):
    keys = [os.path.realpath(path) for path in paths]
    for reference in references():
        reference = os.path.realpath(reference)
        if any(reference == key or reference.startswith(key.rstrip(os.sep) + os.sep) for key in keys):
            raise ValueError('running process uses ' + reference)


def own_config_fails(path):
    env = {key: value for key, value in os.environ.items() if key not in ('GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS')}
    result = subprocess.run(['git', '-C', str(path), 'worktree', 'list', '--porcelain'], capture_output=True, text=True,
                            env={**env, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull})
    return bool(BAD_CONFIG.match(result.stderr.strip()))


def preset_roots():
    home = Path.home()
    candidates = [home / name for name in AGENT_PRESETS]
    for parent in ('projects', 'REPOS', 'src', 'code'):
        folder = home / parent
        if not folder.is_dir() or folder.is_symlink():
            continue
        for project in folder.iterdir():
            if not project.is_symlink() and project.is_dir():
                candidates.extend((project / '.claude/worktrees', project / '.worktrees'))
    return [str(path) for path in candidates if path.is_dir() and path.resolve(strict=True) == path]


def discover(roots, presets=False):
    if presets:
        roots = list(dict.fromkeys([*roots, *preset_roots()]))
    found = {}
    errors, notes = [], []
    for configured in roots:
        root = os.path.expandvars(os.path.expanduser(configured))
        if not os.path.isdir(root):
            continue
        for base, dirs, files in os.walk(root, onerror=lambda e: notes.append('Unreadable, skipped: ' + str(e.filename) + ': ' + str(e.strerror))
                                         if isinstance(e, PermissionError) else errors.append(str(e))):
            if '.git' in dirs or '.git' in files:
                if os.path.normpath(base) in found:
                    dirs[:] = []
                    continue
                try:
                    if '.git' in files:
                        git_dirs(base)
                    result = git(base, 'worktree', 'list', '--porcelain')
                except ValueError:
                    found.setdefault(os.path.normpath(base), configured)
                    dirs[:] = []
                    continue
                except RuntimeError as exc:
                    if NOT_A_REPOSITORY.match(str(exc)):
                        notes.append('Not a repository, skipped: ' + base + ': ' + str(exc))
                    elif BAD_CONFIG.match(str(exc)) and own_config_fails(base):
                        notes.append('Git cannot read this repository, skipped: ' + base + ': ' + str(exc))
                    else:
                        errors.append(base + ': ' + str(exc))
                    dirs[:] = [d for d in dirs if d != '.git']
                    continue
                found.setdefault(os.path.normpath(base), configured)
                for line in result.splitlines():
                    owner = next((r for r in roots if contained(line[9:], r)), None) if line.startswith('worktree ') else None
                    if owner is not None:
                        found.setdefault(os.path.normpath(line[9:]), owner)
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if d not in ('node_modules', '.venv', 'venv', '.git', '__pycache__')
                           and not os.path.islink(os.path.join(base, d))]
    paths = sorted(p for p in found if (Path(p) / '.git').is_file())
    clones = sorted(p for p in found if (Path(p) / '.git').is_dir())
    return dict(paths=paths, clones=clones, roots=found, errors=errors, notes=notes)


def checkout_idle(checkout, days):
    admin, _ = git_dirs(checkout)
    cutoff = time.time() - days * 86400
    for item in (admin / 'HEAD', admin / 'index', admin / 'logs' / 'HEAD'):
        if item.exists() and item.stat().st_mtime > cutoff:
            raise ValueError('recent Git activity in checkout within %s days' % days)


def regular_file(path):
    return path.is_file() and not path.is_symlink()


def rebuild_proof(folder, checkout):
    required, choices, upward = REBUILDABLE.get(folder.name) or DEHYDRATE[folder.name]
    if not all(regular_file(folder.parent / name) for name in required):
        return None
    places = [folder.parent, *(parent for parent in folder.parent.parents if parent.is_relative_to(checkout))] if upward else [folder.parent]
    found = next((place / name for place in places for name in choices if regular_file(place / name)), None)
    if choices and found is None:
        return None
    return [str(folder.parent / name) for name in required] + ([str(found)] if found else [])


def package_dir(item):
    return item.is_dir() and regular_file(item / 'package.json')


def walk(folder):
    for base, dirs, files in os.walk(folder):
        relative = PurePosixPath(Path(base).relative_to(folder).as_posix())
        for name in dirs:
            yield relative / name, not os.path.islink(os.path.join(base, name))
        for name in files:
            yield relative / name, False


def venv_lib(item):
    if item.name == 'Lib':
        return all(child.name == 'site-packages' and child.is_dir() for child in item.iterdir())
    return all(re.fullmatch(r'python[0-9]+(\.[0-9]+)*t?', child.name) and child.is_dir()
               and all(inner.name in PYTHON_LIB_ENTRIES and inner.is_dir() for inner in child.iterdir())
               for child in item.iterdir())


def mypy_entry(folder, path, directory):
    top = path.parts[0]
    if len(path.parts) == 1 and top in MYPY_ENTRIES:
        return not directory
    if not version_name(top):
        return False
    if directory or path.name.endswith(MYPY_SUFFIXES):
        return True
    if len(path.parts) != 2:
        return False
    if path.name == 'cache.db':
        return sqlite_file(folder / path)
    return path.name in MYPY_SQLITE_SIDECARS


def sqlite_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        return False
    try:
        return stat.S_ISREG(os.fstat(fd).st_mode) and os.read(fd, 16) == b'SQLite format 3\x00'
    except OSError:
        return False
    finally:
        os.close(fd)


def ruff_entry(path, directory):
    if len(path.parts) == 1:
        return path.name in ('CACHEDIR.TAG', '.gitignore') and not directory or version_name(path.name) and directory
    return len(path.parts) == 2 and version_name(path.parts[0]) and not directory and re.fullmatch('[0-9a-f]+', path.name)


def version_name(name):
    return re.fullmatch(r'[0-9]+(\.[0-9]+)*', name) is not None


def python_bytecode(item):
    match = re.fullmatch(r'(.+)\.cpython-3[0-9]+t?(\.opt-[12])?\.pyc', item.name)
    if not match or not regular_file(item) or not regular_file(item.parent.parent / (match[1] + '.py')):
        return False
    with item.open('rb') as stream:
        return stream.read(4)[2:] == b'\r\n'


def wheel_file(item):
    import zipfile
    if not regular_file(item) or item.suffix != '.whl':
        return False
    try:
        with zipfile.ZipFile(item) as wheel:
            return any(name.endswith('.dist-info/WHEEL') and name[:-5] + 'RECORD' in wheel.NameToInfo
                       for name in wheel.namelist())
    except zipfile.BadZipFile:
        return False


def tool_made(folder):
    names = {item.name: item for item in folder.iterdir()}
    kind = folder.name
    if kind == '__pycache__':
        return bool(names) and all(python_bytecode(item) for item in names.values())
    if kind == 'dist':
        return bool(names) and all(wheel_file(item) for item in names.values())
    if kind == '.next':
        if not all(regular_file(folder / name) for name in ('BUILD_ID', 'build-manifest.json')):
            return False
        try:
            package = json.loads((folder.parent / 'package.json').read_text(encoding='utf-8'))
        except (ValueError, OSError, RecursionError):
            return False
        return (isinstance(package, dict) and any(isinstance(package.get(key), dict) and 'next' in package[key]
                                                 for key in ('dependencies', 'devDependencies'))
                and all(name in ('BUILD_ID', 'cache', 'server', 'static', 'trace', 'trace-build', 'types', 'diagnostics',
                                 'standalone', 'package.json', 'build', 'turbopack', 'required-server-files.json',
                                 'next-server.js.nft.json', 'next-minimal-server.js.nft.json', 'export-marker.json')
                        or name.endswith('-manifest.json') for name in names))
    if kind == 'target':
        return bool({'CACHEDIR.TAG', '.rustc_info.json'} & set(names)) and all(
            name in CARGO_ENTRIES or (re.fullmatch('flycheck[0-9]+', name) and item.is_dir())
            or (item.is_dir() and any((item / build).is_dir() for build in ('debug', 'release'))) for name, item in names.items())
    if kind == 'node_modules':
        return bool(set(NODE_MARKERS) & set(names)) and all(
            name in NODE_HIDDEN or package_dir(item)
            or (name.startswith('@') and item.is_dir() and all(package_dir(child) for child in item.iterdir()))
            for name, item in names.items())
    if kind in ('.venv', 'venv'):
        return (regular_file(folder / 'pyvenv.cfg') and set(names) <= VENV_ENTRIES
                and all(venv_lib(names[name]) for name in ('lib', 'lib64', 'Lib') if name in names))
    if not regular_file(folder / 'CACHEDIR.TAG'):
        return False
    if kind == '.pytest_cache':
        return all((str(path), directory) in PYTEST_ENTRIES for path, directory in walk(folder))
    if kind == '.mypy_cache':
        return all(mypy_entry(folder, path, directory) for path, directory in walk(folder))
    return all(ruff_entry(path, directory) for path, directory in walk(folder))


def checkout_snapshot(checkout, days, moved=None, *, checked=None):
    checkout = Path(checkout)
    if (checkout != checkout.resolve(strict=True) or '.git' in checkout.parts
            or Path(git(checkout, 'rev-parse', '--show-toplevel')) != checkout):
        raise ValueError('dehydrate requires a real Git checkout root')
    admin, common = git_dirs(checkout)
    if in_progress(admin) or os.path.lexists(admin / 'locked'):
        raise ValueError('Git worktree locked or operation in progress')
    check_batch_locks(admin, common, checked)
    check_registered_leases(checkout)
    checkout_idle(checkout, days)
    info = checkout.lstat()
    digest = hashlib.sha256(index_entries(checkout))
    digest.update(git(checkout, 'rev-parse', '--verify', 'HEAD').encode())
    digest.update(json.dumps([info.st_dev, info.st_ino]).encode())
    cutoff = time.time() - days * 86400
    exclude = ['--', ':(exclude,literal)' + str(moved.relative_to(checkout))] if moved else []
    listed = git(checkout, 'ls-files', '--cached', '--others', '--exclude-standard', '-z', *exclude, binary=True)
    for name in listed.split(b'\0'):
        if not name:
            continue
        item = checkout / os.fsdecode(name)
        try:
            info = item.lstat()
        except FileNotFoundError:
            digest.update(b'missing\0' + name + b'\0')
            continue
        if info.st_mtime > cutoff:
            raise ValueError('recent checkout activity within %s days: %s' % (days, item))
        digest.update(name + b'\0' + json.dumps([info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]).encode())
    return digest.hexdigest()


def rebuildable(checkout, dehydrate=False, days=0, checked=None):
    checkout = Path(checkout)
    listed = git(checkout, 'ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory', binary=True)
    found = []
    for raw in listed.split(b'\0'):
        name = os.fsdecode(raw)
        folder = checkout / name.rstrip('/')
        if (not name.endswith('/') or not (folder.name in REBUILDABLE or dehydrate and folder.name in DEHYDRATE)
                or package_cache(folder) or not folder.is_relative_to(checkout) or '..' in folder.parts
                or any(item.is_symlink() for item in (folder, *folder.parents) if item.is_relative_to(checkout))
                or not folder.is_dir() or git(checkout, '--literal-pathspecs', 'ls-files', '-z', '--', name)):
            continue
        proof = rebuild_proof(folder, checkout)
        if not proof or not tool_made(folder):
            continue
        if dehydrate and (git(checkout, '--literal-pathspecs', 'ls-tree', '-r', 'HEAD', '--', name)
                          or git(checkout, '--literal-pathspecs', 'ls-files', '--others', '--exclude-standard', '--', name)
                          or git(checkout, 'check-ignore', '-q', '--', name, check=False).returncode):
            continue
        found.append(dict(path=str(folder), proof=proof))
    if found and dehydrate:
        snapshot = checkout_snapshot(checkout, days, checked=checked)
        for item in found:
            item['snapshot'] = snapshot
    return found


def remove_rebuildable(path, request):
    import shutil
    import uuid
    locally_allowed(path, True)
    snapshot = request.get('snapshot')
    if snapshot and (not request.get('keep') or request['days'] < AGENT_WORKTREE_IDLE_DAYS):
        raise ValueError('dehydrate requires a verified local archive and three idle days')
    if not any(item['path'] == path and item.get('snapshot') == snapshot
               for item in rebuildable(request['checkout'], bool(snapshot), request['days'])):
        raise ValueError('rebuildable proof changed before removal')
    if not getattr(shutil.rmtree, 'avoids_symlink_attacks', False):
        raise ValueError('symlink-safe delete is unavailable on this host')
    current = guard(path, request['days'], protected=request.get('protected', ()), broad=request.get('broad', ()),
                    rebuild=request['checkout'], check_sessions=False, exclude=request.get('exclude', ()))
    if current['digest'] != request['digest']:
        raise ValueError(APPROVAL_STALE)
    source = Path(path)
    removing = source.with_name('.' + source.name + '.coldcleaner-removing-' + uuid.uuid4().hex)
    with _lease_registry_lock(shared=True):
        check_agent_sessions(source, request['days'], broad=request.get('broad', ()), extra_paths=(request['checkout'],))
        check_holds_above(source, include_self=True)
        os.rename(source, removing)
        try:
            moved = tree(removing, hashes=bool(snapshot), rebuild=True)
            if moved['identity'] != current['identity'] or moved['content'] != current['content']:
                raise ValueError(APPROVAL_STALE)
            if snapshot:
                keep = request['keep']
                archive = Path(keep['file'])
                receipt_path = archive.with_suffix('.sha256.json')
                receipt_stat = archive_identity(receipt_path.lstat())
                receipt = verified_receipt(receipt_path.read_bytes(), keep)
                if (receipt['source'] != path or receipt['host'] != request['host_name']
                        or archive.stat().st_size != keep['bytes'] or keep.get('mount') and not os.path.ismount(keep['mount'])):
                    raise ValueError('verified archive identity changed before removal')
                for key in ('manifest', 'security'):
                    actual = {source.name + name[len(removing.name):]: value for name, value in moved[key].items()}
                    if receipt[key] != actual:
                        raise ValueError('verified archive differs from build output')
                archive_stat = verify_payload(archive, receipt)
                if checkout_snapshot(request['checkout'], request['days'], removing) != snapshot:
                    raise ValueError(APPROVAL_STALE)
                check_agent_sessions(source, request['days'], broad=request.get('broad', ()),
                                     extra_paths=(request['checkout'],))
                if (archive_identity(receipt_path.lstat()) != receipt_stat
                        or archive_identity(archive.lstat()) != archive_stat
                        or tree(removing, rebuild=True)['digest'] != moved['digest']):
                    raise ValueError('archive or build output changed before removal')
            check_unused(request['checkout'])
            check_holds_above(source)
        except Exception:
            try:
                os.rename(removing, source)
            except OSError:
                pass
            raise
        delete(removing)
    return dict(removed=path, bytes=current['freeable'])


def default_branch(refs):
    if 'HEAD' in refs:
        return refs['HEAD']
    found = [refs[name] for name in ('refs/heads/main', 'refs/heads/master') if name in refs]
    return found[0] if len(found) == 1 else None


def unpublished(path, commits, published):
    if not commits:
        return set()
    known = published & set(git(path, 'for-each-ref', '--format=%(objectname)').splitlines())
    if not known:
        return set(commits)
    result = git(path, 'rev-list', *commits, '--not', *known, '--', check=False)
    if result.returncode:
        return set(commits)
    return set(result.stdout.split()) & set(commits)


def clone_proof(path, listing):
    published = set(line.split()[0] for line in listing.splitlines() if len(line.split()) == 2)
    commits, unique = {}, []
    for line in git(path, 'for-each-ref', '--format=%(objectname) %(objecttype) %(refname)').splitlines():
        sha, kind, ref = line.split(' ', 2)
        if ref == 'refs/stash' or sha in published:
            continue
        if kind == 'commit':
            commits.setdefault(sha, []).append(ref)
        else:
            unique.append(ref)
    missing = unpublished(path, list(commits), published)
    unique += sorted(ref for sha in missing for ref in commits[sha])
    history = set()
    for ref in ['HEAD', *git(path, 'for-each-ref', '--format=%(refname)', 'refs/heads/').splitlines()]:
        history.update(git(path, 'reflog', 'show', '--format=%H', ref, '--').split())
    return dict(unique_refs=unique, reflog=sorted(unpublished(path, sorted(history), published)))


RESTORE_EXISTS_CODE = 73
RESTORE_EXISTS = 'restore destination already exists: nothing there was changed; use --to PATH to restore to a new path'


class RestoreDestinationExists(FileExistsError):
    pass


def rename_new(source, target):
    if os.name == 'nt':
        os.rename(source, target)
        return
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'darwin' and hasattr(libc, 'renamex_np'):
        result = libc.renamex_np(os.fsencode(source), os.fsencode(target), 4)
    elif sys.platform.startswith('linux') and hasattr(libc, 'renameat2'):
        result = libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    else:
        raise ValueError('atomic restore without overwrite is unavailable')
    if result:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(target))


def refuse_existing(target):
    if os.path.lexists(target):
        raise RestoreDestinationExists(RESTORE_EXISTS)


def unsupported(error):
    return error.errno in (errno.EINVAL, errno.ENOSYS, errno.ENOTSUP, errno.EOPNOTSUPP)


def copy_new(source, target):
    with open(source, 'rb') as original, open(target, 'xb', opener=lambda path, flags: os.open(path, flags, 0o600)) as output:
        try:
            for chunk in iter(lambda: original.read(1024 * 1024), b''):
                output.write(chunk)
            output.flush()
            wanted, created = os.fstat(original.fileno()), os.fstat(output.fileno())
            if (wanted.st_uid, wanted.st_gid) != (created.st_uid, created.st_gid):
                os.fchown(output.fileno(), wanted.st_uid, wanted.st_gid)
            os.fchmod(output.fileno(), stat.S_IMODE(wanted.st_mode))
            os.utime(output.fileno(), ns=(wanted.st_atime_ns, wanted.st_mtime_ns))
            os.fsync(output.fileno())
            if not same_file(output.fileno(), target):
                raise RestoreDestinationExists(RESTORE_EXISTS)
        except BaseException:
            if same_file(output.fileno(), target):
                os.unlink(target)
            raise


def same_file(descriptor, path):
    try:
        return os.path.samestat(os.fstat(descriptor), os.lstat(path))
    except FileNotFoundError:
        return False


def claim_new(source, target):
    mode = os.lstat(source).st_mode
    if stat.S_ISLNK(mode):
        os.symlink(os.readlink(source), target)
        os.unlink(source)
        return
    if not stat.S_ISDIR(mode):
        try:
            os.link(source, target)
        except OSError as error:
            if not stat.S_ISREG(mode) or not (error.errno == errno.EPERM or unsupported(error)):
                raise
            copy_new(source, target)
        os.unlink(source)
        return
    os.mkdir(target)
    claimed = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not same_file(claimed, target):
            raise RestoreDestinationExists(RESTORE_EXISTS)
        os.rename(source, target)
    except OSError:
        with suppress(OSError):
            if same_file(claimed, target):
                os.rmdir(target)
        raise
    finally:
        os.close(claimed)


def publish_restore(source, target, exclusive):
    refuse_existing(target)
    try:
        try:
            rename_new(source, target)
        except (OSError, ValueError) as error:
            if exclusive or not (isinstance(error, ValueError) or unsupported(error)):
                raise
            claim_new(source, target)
    except OSError as error:
        if error.errno in (errno.EEXIST, errno.ENOTEMPTY):
            raise RestoreDestinationExists(RESTORE_EXISTS) from None
        raise


def quarantine_record(ident):
    if not isinstance(ident, str) or not re.fullmatch('[0-9a-f]{32}', ident):
        raise ValueError('invalid quarantine ID')
    return Path(expanded(QUARANTINE_STATE)) / (ident + '.json')


def save_quarantine_record(record, entry):
    pending = record.with_suffix('.partial')
    try:
        with pending.open('x', encoding='utf-8') as stream:
            json.dump(entry, stream)
            stream.flush()
            os.fsync(stream.fileno())
        pending.replace(record)
    finally:
        pending.unlink(missing_ok=True)


def unlinked_path(path):
    if not path.is_absolute() or '..' in path.parts:
        return False
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 1024:
            return False
    return True


def held_path(source, ident):
    return source.parent / (QUARANTINE_PREFIX + ident) / source.name


def quarantine_policy(source, policy):
    import fnmatch
    def overlaps_pattern(pattern):
        parts = Path(expanded(pattern)).parts
        return all(fnmatch.fnmatch(part, glob_part) for part, glob_part in zip(source.parts, parts))
    archive = [rule for rule in policy['archive'] if overlaps_pattern(rule['path'] if isinstance(rule, dict) else rule)]
    exclude = [pattern for pattern in policy['exclude'] if overlaps_pattern(pattern)]
    relevant = dict(policy, archive=archive, exclude=exclude)
    return hashlib.sha256(json.dumps(relevant, sort_keys=True).encode()).hexdigest()


def quarantine_entries(host, *, retire=False, policy=None):
    entries = []
    state = Path(expanded(QUARANTINE_STATE))
    if not state.is_dir():
        return entries
    for record in sorted(state.glob('*.json')):
        try:
            quarantine_record(record.stem)
            entry = json.loads(record.read_bytes())
            if entry['host'] != host:
                continue
            if not {'source', 'identity', 'bytes', 'days', 'rule', 'category', 'policy', 'receipt', 'expires', 'exclude'} <= entry.keys():
                raise ValueError('incomplete quarantine record')
            source = Path(entry['source'])
            held = held_path(source, record.stem)
            retiring = held.parent.with_name(held.parent.name + '-purging') / held.name
            path = retiring if retiring.parent.exists() else held
            try:
                path.lstat()
            except FileNotFoundError:
                if source.parent.stat().st_dev != entry['identity'][0]:
                    raise ValueError('source filesystem is unavailable')
                restored = entry.get('restored')
                if restored and time.time() < entry['restore_until']:
                    try:
                        info = os.lstat(restored)
                    except FileNotFoundError:
                        pass
                    else:
                        if [info.st_dev, info.st_ino] == entry['identity']:
                            entries.append(dict(restore_hold=restored))
                            continue
                if retire:
                    record.unlink()
                if not restored:
                    entries.append(dict(note=f'Quarantined item is missing: {path}'))
                continue
            if type(entry['bytes']) is not int or type(entry['days']) is not int or not all(
                    isinstance(entry[key], str) for key in ('rule', 'category', 'policy')):
                raise ValueError('invalid quarantine record')
            entries.append(dict(entry, id=record.stem, path=str(path),
                                policy_matches=policy is not None and entry['policy'] == quarantine_policy(source, policy),
                                expired=entry['expires'] is not None and time.time() >= entry['expires']))
        except (OSError, ValueError, TypeError, KeyError, IndexError) as exc:
            entries.append(dict(note=f'Quarantine record held at {record}: {exc}'))
    return entries


def quarantine_action(request):
    op = request['operation']
    if op == 'quarantine-list':
        return quarantine_entries(request['host_name'], retire=request.get('retire', False), policy=request['policy'])
    record = quarantine_record(request['id'])
    entry = json.loads(record.read_bytes())
    if entry['host'] != request['host_name']:
        raise ValueError('quarantine record belongs to another host')
    source = Path(entry['source'])
    held = held_path(source, request['id'])
    retiring = held.parent.with_name(held.parent.name + '-purging') / held.name
    if os.path.lexists(retiring.parent):
        if os.path.lexists(held.parent):
            raise ValueError('ambiguous local quarantine directories')
        held = retiring
    def check_identity():
        info = held.lstat()
        if not unlinked_path(held) or [info.st_dev, info.st_ino] != entry['identity']:
            raise ValueError('quarantined item changed identity')
    check_identity()
    if op == 'quarantine-restore':
        target = Path(request.get('to') or source)
        if not unlinked_path(target) or overlap(target, held.parent):
            raise ValueError('invalid restore destination')
        entry.update(restored=str(target), restore_until=time.time() + entry['days'] * 86400)
        save_quarantine_record(record, entry)
        main(dict(operation='restore-publish', path=held, to=target, exclusive=True))
        result = dict(restored=str(target), partial=entry.get('purge_started', False))
        held.parent.rmdir()
        return result
    else:
        if not entry.get('expires') or time.time() < entry['expires'] or entry['policy'] != quarantine_policy(source, request['policy']):
            raise ValueError('quarantine retention or rules prevent purge')
        locally_allowed(source, False, moved=True)
        if protected_location(source, request['protected']) or excluded(source, entry['exclude']):
            raise ValueError('original path is protected or excluded')
        with _lease_registry_lock(shared=True):
            activity = check_agent_sessions(source, entry['days'], broad=request['broad'], extra_paths=(held,))
            check_holds_above(source)
            if str(held) != request['path']:
                raise ValueError('quarantine location changed during protection checks')
            guard(held, days=entry['days'], activity=dict(activity, references=references()),
                  protected=request['protected'], broad=request['broad'], quarantined=True)
            original = held_path(source, request['id'])
            if held != retiring:
                rename_new(held.parent, retiring.parent)
                held = retiring
            try:
                check_identity()
                activity = check_agent_sessions(source, entry['days'], broad=request['broad'], extra_paths=(held,))
                current = guard(held, days=entry['days'], activity=dict(activity, references=references()),
                                protected=request['protected'], broad=request['broad'], quarantined=True)
                if current['digest'] != entry['digest'] or current['bytes'] > request['bytes']:
                    raise ValueError('quarantined item changed since removal')
                if entry.get('receipt'):
                    if entry['receipt'] != request.get('receipt'):
                        raise ValueError('preservation receipt changed before purge')
                    preservation_destination(held, entry['receipt'])
                check_identity()
                check_holds_above(source)
                entry['purge_started'] = True
                save_quarantine_record(record, entry)
                delete(held)
            except Exception:
                rename_new(held.parent, original.parent)
                raise
            result = dict(bytes=current['freeable'])
            record.unlink()
            held.parent.rmdir()
        return result


def main(request):
    op = request['operation']
    state = Path(expanded(QUARANTINE_STATE))
    retire = op == 'quarantine-list' and request.get('retire')
    if retire and not state.is_dir():
        return []
    if retire or op in ('quarantine-restore', 'quarantine-purge') or op == 'remove' and request.get('quarantine'):
        if not unlinked_path(state):
            raise ValueError('unsafe quarantine registry path')
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != 'nt' and (state.stat().st_uid != os.geteuid() or state.stat().st_mode & 0o022):
            raise ValueError('quarantine registry is writable outside the owner')
        with (state / 'entries.lock').open('ab') as stream:
            lock(stream)
            return run_operation(request)
    return run_operation(request)


def run_operation(request):
    op = request['operation']
    path = request.get('path')
    if op in ('quarantine-list', 'quarantine-restore', 'quarantine-purge'):
        return quarantine_action(request)
    if op == 'preservation':
        return preservation_destination(Path(path), request['receipt'])
    if op == 'batch':
        results, rejected = [], set()
        contexts = {}
        checked = set()
        activity = request.get('activity')
        activity_paths = ActivityPaths(activity) if activity is not None else None
        for item in request['requests']:
            if item['operation'] not in ('guard', 'context', 'repositories', 'repo', 'origin', 'rebuildable'):
                raise ValueError('batch only runs read-only checks')
            if item['path'] in rejected:
                results.append(dict(skipped=True))
                continue
            try:
                if item['operation'] == 'guard' and 'activity' not in item:
                    result = guard(item['path'], item.get('days', 0), activity, item.get('protected', ()),
                                   item.get('approval', False), activity_paths, item.get('broad', ()),
                                   rebuild=item.get('rebuild'), exclude=item.get('exclude', ()), agent=item.get('agent', False))
                elif item['operation'] == 'rebuildable':
                    result = rebuildable(item['path'], item.get('dehydrate', False), item.get('days', 0), checked)
                elif item['operation'] == 'origin':
                    origin = git(item['path'], 'remote', 'get-url', 'origin', check=False)
                    if origin.returncode not in (0, 2):
                        raise RuntimeError('Git origin unavailable')
                    result = origin.stdout.strip()
                elif item['operation'] == 'context' and not os.path.isdir(item['path']):
                    parent = os.path.dirname(item['path'])
                    if parent not in contexts:
                        contexts[parent] = main(item)
                    result = contexts[parent]
                elif item['operation'] == 'repo' and item.keys() <= {'operation', 'path', 'origin'}:
                    listing = request['listings'][item['origin']] if 'origin' in item else ''
                    result = repo(item['path'], listing, checked=checked)
                else:
                    result = main(item)
                results.append(dict(result=result))
            except Exception as error:
                results.append(dict(error=str(error), value=isinstance(error, ValueError)))
                rejected.add(item['path'])
        return results
    if op == 'busy':
        activity = request['activity']
        if 'references' not in activity:
            raise ValueError('process inventory incomplete')
        paths = ActivityPaths(activity)
        held = {}
        agent_paths = set(request.get('agent_paths', ()))
        for item in request['paths']:
            try:
                check_agent_sessions(item, request['days'], broad=request['broad'], activity=activity, activity_paths=paths)
                paths.check_references(item)
                if item in agent_paths and request['days'] < AGENT_WORKTREE_IDLE_DAYS:
                    try:
                        check_agent_sessions(item, AGENT_WORKTREE_IDLE_DAYS, broad=request['broad'],
                                             activity=activity, activity_paths=paths)
                    except ValueError:
                        admin, common = git_dirs(item)
                        if admin.resolve() != common.resolve():
                            raise
            except ValueError as error:
                held[item] = str(error)
                if request.get('worktrees'):
                    status = git(item, 'status', '--porcelain=v1', '--untracked-files=normal', check=False)
                    reason = 'uncommitted work or stashes' if not status.returncode and status.stdout else 'active workspace'
                    held[item] = f'IN USE: {reason}; {error}'
        return held
    if op == 'discover':
        return discover(request['roots'], request.get('presets', False))
    if op == 'expand':
        import glob
        found = {}
        containers = {match for pattern in request.get('containers', []) for match in glob.glob(expanded(pattern))}
        for pattern in request['patterns']:
            for match in glob.glob(expanded(pattern)):
                if pattern in request.get('children', []) or pattern in request.get('containers', []):
                    if Path(match).is_symlink() or not Path(match).is_dir():
                        continue
                    candidates = [str(child) for child in Path(match).iterdir()
                                  if pattern in request.get('children', []) or not child.name.startswith('.')]
                else:
                    candidates = [match]
                for p in candidates:
                    if not any(part.casefold().startswith(QUARANTINE_PREFIX) for part in Path(p).parts):
                        found.setdefault(p, []).append(pattern)
        seps = os.sep + (os.altsep or '')
        norm = lambda k: k.rstrip(seps) or k
        keys = {p: real_key(p) for p in found}
        own_patterns = {}
        for order, p in enumerate(found):
            nk = norm(keys[p])
            bucket = own_patterns.setdefault(nk, {})
            for sub, pattern in enumerate(found[p]):
                bucket.setdefault(pattern, (order, sub))
        related_by_key = {nk: dict(patterns) for nk, patterns in own_patterns.items()}
        for nk, patterns in own_patterns.items():
            cur = nk
            while True:
                parent = os.path.dirname(cur)
                pnorm = norm(parent)
                if not parent or pnorm == cur:
                    break
                if pnorm in own_patterns:
                    for pat, rank in own_patterns[pnorm].items():
                        if pat not in related_by_key[nk] or rank < related_by_key[nk][pat]:
                            related_by_key[nk][pat] = rank
                    for pat, rank in patterns.items():
                        if pat not in related_by_key[pnorm] or rank < related_by_key[pnorm][pat]:
                            related_by_key[pnorm][pat] = rank
                cur = pnorm
        ordered_patterns = {
            nk: [pat for pat, _ in sorted(patterns.items(), key=lambda item: item[1])]
            for nk, patterns in related_by_key.items()
        }
        related = {
            p: list(dict.fromkeys(found[p] + ordered_patterns[norm(keys[p])]))
            for p in found
        }
        exclude = request.get('exclude', {})
        exclude_keys = {}
        for items in exclude.values():
            for item in items:
                if item not in exclude_keys:
                    exclude_keys[item] = [real_key(match) for match in glob.glob(expanded(item))]
        def is_excluded(path_key, patterns):
            return any(overlap_keys(path_key, target) for pattern in patterns
                       for item in exclude.get(pattern, []) for target in exclude_keys.get(item, ()))
        return {p: patterns for p, patterns in sorted(related.items())
                if p not in containers and not is_excluded(keys[p], patterns)}
    if op == 'repo':
        return repo(path, request.get('listing', ''), request.get('stub_ok', False), request.get('abandoned', False),
                    request.get('push_remote'))
    if op == 'clone':
        return clone_proof(path, request['listing'])
    if op == 'context':
        parent = path if Path(path).is_dir() else str(Path(path).parent)
        result = git(parent, 'rev-parse', '--show-toplevel', check=False)
        return result.stdout.strip() if result.returncode == 0 else None
    if op == 'repositories':
        found = []
        if Path(path).is_dir():
            if _scanner and not request.get('reject_bare'):
                if native_scan('descendants', paths=[os.fsencode(path).hex()], allow_git=False) == [True]:
                    return found
            root = extended(path)
            for base, dirs, files in os.walk(root, onerror=lambda e: (_ for _ in ()).throw(e)):
                if request.get('reject_bare') and 'head' in {name.casefold() for name in files} and 'objects' in {name.casefold() for name in dirs}:
                    raise ValueError('Git repositories require archive_before_delete; use the clone or worktree tier')
                if '.git' in dirs or '.git' in files:
                    found.append(path + base[len(root):])
                dirs[:] = [name for name in dirs if name != '.git']
        return found
    if op == 'inventory':
        return inventory(request['patterns'], request['seconds'])
    if op == 'preview-policy':
        return preview_policy(request['paths'])
    if op == 'unlisted':
        return unlisted(request['roots'], request['covered'], request['skip'], request['seconds'], request.get('state'), request.get('save', False))
    if op == 'sizes':
        paths = request['paths']
        deadline = time.monotonic() + request['seconds']
        if request.get('parallel'):
            if time.monotonic() >= deadline:
                return [dict(bytes=0, complete=False) for _ in paths]
            return _sizes_parallel(paths, deadline)
        return [measure(item, deadline) for item in paths]
    if op == 'allowed':
        return locally_allowed(path, request['worktree'])
    if op == 'guard':
        return guard(path, request.get('days', 0), request.get('activity'), request.get('protected', ()), request.get('approval', False),
                     broad=request.get('broad', ()), agent=request.get('agent', False), rebuild=request.get('rebuild'),
                     exclude=request.get('exclude', ()))
    if op == 'rebuildable':
        return rebuildable(path, request.get('dehydrate', False), request.get('days', 0))
    if op == 'rebuild-remove':
        return remove_rebuildable(path, request)
    if op == 'lease-acquire':
        return lease_acquire(path, request['ttl'], reason=request.get('reason'))
    if op == 'keep-local':
        if not Path(path).is_absolute():
            raise ValueError('keep needs an absolute path')
        with _lease_registry_lock():
            folder = Path(canonicalize_lease_path(path))
            if not folder.is_dir():
                raise ValueError('keep markers need a directory. Use a lease to hold a file.')
            marker = folder / '.keep-local'
            try:
                with marker.open('x'):
                    pass
            except FileExistsError:
                pass
        return dict(path=str(marker))
    if op == 'lease-renew':
        return lease_renew(path, request['ttl'], reason=request.get('reason'))
    if op == 'lease-list':
        return lease_list()
    if op == 'lease-release':
        return lease_release(path)
    if op == 'activity':
        cached = True if request.get('save_cache') else 'read-only'
        found = {} if request.get('references_only') else workspaces(cached=cached)
        return dict(**found, references=list(dict.fromkeys(references())))
    if op == 'manifest':
        options = dict(agent_root=path) if request.get('agent') else {}
        if request.get('cold'):
            options['cold'] = True
        if request.get('rebuild'):
            options['rebuild'] = True
        return tree(path, True, **options)
    if op == 'bundle':
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory(prefix='coldcleaner-head-') as directory:
            bundle = Path(directory) / 'head.bundle'
            source = Path(directory) / 'source.git'
            git(directory, 'init', '-q', '--bare', '--object-format=' + git(path, 'rev-parse', '--show-object-format'), str(source))
            common = git(path, 'rev-parse', '--path-format=absolute', '--git-common-dir')
            (source / 'objects/info/alternates').write_text(str(Path(common) / 'objects') + '\n')
            git(source, 'update-ref', '--no-deref', 'HEAD', git(path, 'rev-parse', '--verify', 'HEAD^{commit}'))
            for commit in request.get('reflog', []):
                git(source, 'update-ref', reflog_ref(commit), commit + '^{commit}')
            metadata = {}
            refs = ['HEAD', *map(reflog_ref, request.get('reflog', []))]
            if request.get('index_digest'):
                metadata['index_tree'] = save_index(path, source, request['index_digest'])
                refs.append(INDEX_REF)
            git(source, 'bundle', 'create', str(bundle), *refs)
            with bundle.open('rb') as stream:
                print(json.dumps(dict(sha256=sha256_hex(stream), **metadata)), flush=True)
            with bundle.open('rb') as stream:
                shutil.copyfileobj(stream, sys.stdout.buffer)
        return None
    if op == 'restore-git':
        import shutil
        import tempfile
        target = Path(path)
        pointer = target / '.git'
        if not pointer.is_file() or pointer.is_symlink():
            raise ValueError('restored worktree pointer is missing or unsafe')
        with tempfile.TemporaryDirectory(prefix='coldcleaner-head-') as directory:
            bundle = Path(directory) / 'head.bundle'
            with bundle.open('xb') as output:
                shutil.copyfileobj(sys.stdin.buffer, output)
            with bundle.open('rb') as stream:
                if sha256_hex(stream) != request['sha256']:
                    raise ValueError('Git recovery bundle SHA-256 mismatch')
            pointer.unlink()
            git(path, 'init', '--object-format=' + object_format(request['head']))
            git(path, 'fetch', str(bundle), 'HEAD')
            if git(path, 'rev-parse', 'FETCH_HEAD') != request['head']:
                raise ValueError('Git recovery head differs')
            if request.get('reflog'):
                git(path, 'fetch', str(bundle), *(f'{reflog_ref(c)}:{reflog_ref(c)}' for c in request['reflog']))
            if request['branch']:
                git(path, 'symbolic-ref', 'HEAD', 'refs/heads/' + request['branch'])
            git(path, 'update-ref', '--no-deref', 'HEAD', request['head']) if not request['branch'] else git(path, 'update-ref', 'HEAD', request['head'])
            if request.get('index_digest'):
                git(path, 'fetch', str(bundle), INDEX_REF + ':' + INDEX_REF)
                if git(path, 'rev-parse', INDEX_REF) != request['index_tree']:
                    raise ValueError('Git recovery index tree differs')
                git(path, 'read-tree', INDEX_REF)
                check_index(path, request['index_digest'])
            else:
                git(path, 'read-tree', request['head'])
            if request['remote']:
                git(path, 'remote', 'add', 'origin', request['remote'])
        return dict(restored_git=path)
    if op == 'tar':
        path = extended(path)
        if 'members' in request:
            write_agent_tar(path, request['members'], sys.stdout.buffer)
            return None
        with tarfile.open(fileobj=sys.stdout.buffer, mode='w|', dereference=True) as archive:
            archive.add(path, arcname=Path(path).name)
        return None
    if op == 'restore-stage':
        import tempfile
        target = Path(path)
        if not target.is_absolute() or '..' in target.parts or target in (Path(target.anchor), Path.home()):
            raise ValueError('invalid restore destination')
        refuse_existing(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        return tempfile.mkdtemp(dir=target.parent, prefix='.coldcleaner-restore-')
    if op == 'restore-publish':
        target = Path(request['to'])
        publish_restore(path, target, request.get('exclusive'))
        return dict(restored=str(target))
    if op == 'restore-cleanup':
        import shutil
        if not Path(path).name.startswith('.coldcleaner-restore-'):
            raise ValueError('not a restore staging folder: ' + path)
        shutil.rmtree(path)
        return None
    if op == 'restore':
        import shutil
        import tempfile
        target = Path(path)
        if not target.is_absolute() or '..' in target.parts or target in (Path(target.anchor), Path.home()):
            raise ValueError('invalid restore destination')
        refuse_existing(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        expected = request['manifest']
        roots = {PurePosixPath(name).parts[0] for name in expected}
        if len(roots) != 1:
            raise ValueError('invalid archive root')
        root = roots.pop()
        selected = request.get('member')
        if selected is not None and selected.rstrip('/') not in expected:
            raise ValueError('member is not in the archive')
        wanted = {name: digest for name, digest in expected.items() if selected is None or
                  name == selected.rstrip('/') or name.startswith(selected.rstrip('/') + '/')}
        with tempfile.TemporaryDirectory(dir=target.parent, prefix='.coldcleaner-restore-') as staging:
            found = set()
            metadata = []
            links = []
            with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
                for item in archive:
                    name = item.name.rstrip('/')
                    member_path = PurePosixPath(name)
                    if member_path.is_absolute() or '..' in member_path.parts or '\\' in name or member_path.parts[:1] != (root,):
                        raise ValueError('unsafe archive path')
                    if (str(member_path) != name or root in ('.', '..') or name not in expected or name in found
                            or not (item.isdir() or item.isfile() or item.issym())):
                        raise ValueError('unexpected archive member')
                    found.add(name)
                    if item.issym():
                        if (os.name == 'nt' or name == root or os.path.isabs(item.linkname)
                                or expected[name] != dict(link=item.linkname)):
                            raise ValueError('unsafe archive link')
                        if name in wanted:
                            links.append((Path(staging).joinpath(*member_path.parts), item.linkname))
                        continue
                    if item.isdir() != (expected[name] is None):
                        raise ValueError('archive member type differs from manifest')
                    if name not in wanted:
                        continue
                    metadata.append(item)
                    destination = Path(staging).joinpath(*member_path.parts)
                    if item.isdir():
                        destination.mkdir(parents=True, exist_ok=True)
                    else:
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        digest = hashlib.sha256()
                        with archive.extractfile(item) as source, destination.open('xb') as output:
                            for chunk in iter(lambda: source.read(1024 * 1024), b''):
                                output.write(chunk); digest.update(chunk)
                            output.flush(); os.fsync(output.fileno())
                        if digest.hexdigest() != wanted[name]:
                            raise ValueError('restore SHA-256 mismatch')
            if found != set(expected) or not set(wanted) <= found:
                raise ValueError('incomplete archive')
            source = Path(staging) / root
            for destination, link in links:
                destination.parent.mkdir(parents=True, exist_ok=True)
            for destination, link in links:
                destination.symlink_to(link)
            for destination, _ in links:
                internal_link(destination, source, source)
            for item in reversed(metadata):
                destination = Path(staging).joinpath(*PurePosixPath(item.name.rstrip('/')).parts)
                os.chmod(destination, item.mode & 0o777)
                os.utime(destination, (item.mtime, item.mtime))
                security = request.get('security', {}).get(item.name.rstrip('/'))
                if security is not None:
                    if os.name == 'nt':
                        windows_security(destination, security)
                    else:
                        os.chown(destination, security['uid'], security['gid'])
                        os.chmod(destination, security['mode'])
                        os.utime(destination, ns=(security['mtime_ns'], security['mtime_ns']))
            publish_restore(source, target, request.get('exclusive'))
        return dict(restored=str(target))
    if op == 'remove':
        locally_allowed(path, bool(request.get('head')) or request.get('clone', False))
        agent = request.get('agent', False)
        index_digest = request.get('index_digest')
        if index_digest and not (agent and request.get('abandoned')):
            raise ValueError('an archived Git index requires an approved agent worktree')
        if agent and (not request.get('head') or request.get('manifest') is None or not request.get('keep')
                      or request.get('days', 0) < AGENT_WORKTREE_IDLE_DAYS):
            raise ValueError('agent worktree requires three idle days and verified local NAS copy')
        current = guard(path, request.get('days', 0), protected=request.get('protected', ()), approval=request.get('digest') is not None,
                        broad=request.get('broad', ()), agent=agent, check_sessions=False)
        if request.get('digest') is not None and current['digest'] != request['digest']:
            raise ValueError(APPROVAL_STALE)
        if excluded(path, request.get('exclude', ())):
            raise ValueError('excluded by rules')
        def verify(source):
            if request.get('manifest') is None and request.get('security') is None:
                return None
            options = dict(agent_root=path, cold=bool(index_digest)) if agent else {}
            if request.get('quarantine'):
                options['quarantined'] = True
            current = tree(source, True, **options)
            for key, reason in (('manifest', 'source changed after verified NAS copy'),
                                ('security', 'source security changed after verified NAS copy')):
                actual = {Path(path).name + name[len(source.name):]: value for name, value in current[key].items()}
                if request.get(key) is not None and actual != request[key]:
                    raise ValueError(reason)
            return current['digest']
        def archived_present(proof=None):
            keep = request.get('keep')
            if keep:
                try:
                    keep_info = os.stat(keep['file'])
                except OSError:
                    raise ValueError('verified archive is no longer present') from None
                if (not stat.S_ISREG(keep_info.st_mode) or keep_info.st_size != keep['bytes']
                        or keep.get('mount') and not os.path.ismount(keep['mount'])):
                    raise ValueError('verified archive is no longer present')
            if agent and proof is not None:
                archive = Path(keep['file'])
                if index_digest and archive_identity(archive.lstat()) != proof['archive']:
                    raise ValueError('verified archive changed before removal')
                receipt_path = archive.with_suffix('.sha256.json')
                bundle_path = archive.parent / 'head.bundle'
                try:
                    receipt_info = os.lstat(receipt_path)
                    bundle_info = os.lstat(bundle_path)
                except OSError:
                    raise ValueError('verified archive is no longer present') from None
                if (not stat.S_ISREG(receipt_info.st_mode)
                        or (receipt_info.st_dev, receipt_info.st_ino, receipt_info.st_size,
                            receipt_info.st_mtime_ns, receipt_info.st_ctime_ns) != proof['receipt']
                        or not stat.S_ISREG(bundle_info.st_mode)
                        or (bundle_info.st_dev, bundle_info.st_ino, bundle_info.st_size,
                            bundle_info.st_mtime_ns, bundle_info.st_ctime_ns) != proof['bundle']):
                    raise ValueError('verified archive changed before removal')
        def archived():
            archived_present()
            if not agent:
                return None
            archive = Path(request['keep']['file'])
            receipt_path = archive.with_suffix('.sha256.json')
            with receipt_path.open('rb') as rstream:
                receipt_info = os.fstat(rstream.fileno())
                data = rstream.read()
                receipt = verified_receipt(data, request['keep']) if index_digest else json.loads(data)
            recovery = receipt['git']
            if (receipt['source'] != path or receipt['manifest'] != request['manifest']
                    or receipt['security'] != request['security'] or recovery['head'] != request['head']
                    or index_digest and (recovery.get('index_digest') != index_digest or recovery['branch'] != request['branch'])
                    or recovery['reflog'] != request['reflog']):
                raise ValueError('verified archive receipt changed before removal')
            bundle_path = archive.parent / 'head.bundle'
            with bundle_path.open('rb') as stream:
                bundle_info = os.fstat(stream.fileno())
                if sha256_hex(stream) != recovery['sha256']:
                    raise ValueError('NAS Git recovery bundle SHA-256 mismatch')
            proof = dict(
                receipt=(receipt_info.st_dev, receipt_info.st_ino, receipt_info.st_size,
                         receipt_info.st_mtime_ns, receipt_info.st_ctime_ns),
                bundle=(bundle_info.st_dev, bundle_info.st_ino, bundle_info.st_size,
                        bundle_info.st_mtime_ns, bundle_info.st_ctime_ns),
            )
            if index_digest:
                proof['archive'] = verify_payload(archive, receipt)
            archived_present(proof)
            return proof
        branch_removed = False
        recovery = {}
        abandoned = request.get('abandoned', False)
        if abandoned and (request.get('digest') is None or request.get('manifest') is None):
            raise ValueError('abandoned work needs an approved item and a verified NAS copy')
        if request.get('head'):
            push_remote = request.get('push_remote')
            state = repo(path, request['listing'], abandoned=abandoned or agent, push_remote=push_remote)
            if (state['head'] != request['head'] or state['branch'] != request['branch']
                    or state['remote'] != request['remote'] or state['stashes']
                    or push_remote and (state['shared_stash'] or state['origin'] != request['origin'])
                    or agent and not state['agent_worktree']
                    or (state['index_digest'] != index_digest if index_digest else state['index_only'])
                    or abandoned and state['shared_stash'] and not agent
                    or not abandoned and (state['dirty'] or not state['published'])
                    or state['ignored'] and request.get('manifest') is None
                    or state['reflog'] and (request.get('manifest') is None
                                            or not set(state['reflog']) <= set(request.get('reflog') or ()))):
                raise ValueError('Git proof changed before removal')
            recovery = {key: state[key] for key in ('head', 'branch', 'remote', 'merged')}
            branch = state['branch']
            verify(Path(path))
            branches = git(path, 'worktree', 'list', '--porcelain').splitlines()
            keep_branch = abandoned or branches.count('branch refs/heads/' + branch) > 1
            def unchanged(source):
                current = repo(source, request['listing'], abandoned=abandoned or agent, push_remote=push_remote)
                if (current['head'] != state['head'] or current['branch'] != state['branch']
                        or current['remote'] != state['remote'] or current['stashes']
                        or push_remote and (current['shared_stash'] or current['origin'] != state['origin'])
                        or current['dirty'] and not abandoned
                        or abandoned and current['shared_stash'] and not agent
                        or not abandoned and not current['published']
                        or current['ignored'] and request.get('manifest') is None
                        or (current['index_digest'] != index_digest if index_digest else current['index_only'])
                        or not set(current['reflog']) <= set(request.get('reflog') or ())):
                    raise ValueError('Git proof changed before removal')
            def verify_worktree(source):
                if request.get('manifest') is None and request.get('security') is None:
                    return tree(source)['digest']
                return verify(source)
            def remove_branch():
                nonlocal branch_removed
                if branch and not keep_branch:
                    subprocess.run(['git', '--git-dir', state['common'], 'update-ref', '-d',
                                    'refs/heads/' + branch, state['head']], check=True, capture_output=True)
                    branch_removed = True
            remove_abandoned(Path(path), Path(state['common']), verify_worktree, archived, unchanged, agent, remove_branch,
                             days=request.get('days', 0), broad=request.get('broad', ()), archived_present=archived_present)
        else:
            import uuid
            source = Path(path)
            verify(source)
            retention = request.get('quarantine')
            ident = uuid.uuid4().hex
            quarantine = source.with_name('.' + source.name + '.coldcleaner-removing-' + ident)
            with _lease_registry_lock(shared=True):
                check_agent_sessions(source, request.get('days', 0), broad=request.get('broad', ()))
                check_holds_above(source, include_self=True)
                if retention:
                    for item in quarantine_entries(retention['host']):
                        if 'restore_hold' in item and overlap(source, item['restore_hold']):
                            raise ValueError('recently restored from quarantine: ' + item['restore_hold'])
                    days = retention['days']
                    if type(days) is not int or days < 1 or not request.get('manifest'):
                        raise ValueError('quarantine requires a positive retention interval and verified source')
                    record = quarantine_record(ident)
                    quarantine = held_path(source, ident)
                    before = source.stat()
                    entry = dict(source=str(source), identity=[before.st_dev, before.st_ino],
                                 bytes=current['bytes'], receipt=request.get('receipt'), exclude=request.get('exclude', []),
                                 expires=None, **retention)
                    entry['policy'] = quarantine_policy(source, retention['policy'])
                    if record.exists():
                        raise ValueError('quarantine ID already exists')
                    quarantine.parent.mkdir(mode=0o700)
                    try:
                        save_quarantine_record(record, entry)
                        rename_new(source, quarantine)
                    except Exception:
                        record.unlink(missing_ok=True)
                        quarantine.parent.rmdir()
                        raise
                else:
                    os.rename(source, quarantine)
                try:
                    verify(quarantine)
                    archive_proof = archived()
                    check_holds_above(source)
                    archived_present(archive_proof)
                    if receipt := request.get('receipt'):
                        if preservation_destination(quarantine, receipt) != request['destination_identity']:
                            raise ValueError('preservation destination changed before removal')
                    if retention:
                        if not os.path.samestat(before, quarantine.stat()):
                            raise ValueError('source changed identity during quarantine')
                        entry['digest'] = tree(quarantine, quarantined=True)['digest']
                        entry['expires'] = time.time() + days * 86400
                        save_quarantine_record(record, entry)
                        return dict(quarantine_path=str(quarantine), restore_id=f"quarantine:{entry['host']}:{ident}")
                except Exception:
                    if retention:
                        rename_new(quarantine, source)
                        record.unlink()
                        quarantine.parent.rmdir()
                    else:
                        os.rename(quarantine, source)
                    raise
                delete(quarantine)
        return dict(removed=path, branch_removed=branch_removed, **recovery)
    raise ValueError('unknown operation')
