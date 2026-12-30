"""Sound SQLite incremental cache for archive indexes, manifests, receipts and bundles.

Safety invariant:
This cache ONLY stores parsed metadata for archive indexes (INDEX.csv), archive
file lists (*.files.txt), archive receipts (*.sha256.json), Git recovery bundle
metadata (head.bundle), and Coldvault preservation receipts. Every cached entry
is keyed strictly by exact file identity stamps (path, st_dev, st_ino, st_size,
st_mtime_ns, st_ctime_ns) obtained via os.lstat(), plus schema and code version
tags.

On Windows (sys.platform == 'win32'), st_ctime_ns is file creation time rather
than POSIX inode change time, so same-size edits with restored mtime could keep
all five stat fields identical; persistent caching is therefore disabled on
Windows and falls back deterministically to live uncached reads.

This cache MUST NEVER be used to skip real lstat()/mtime_ns walks or idle_days
checks on live mutable workspaces or candidate directories, nor to bypass
verified pre-removal archive/receipt checks.
"""

from contextlib import contextmanager, suppress
import contextvars
from dataclasses import dataclass
from datetime import datetime
import fnmatch
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
import urllib.parse

from . import version

SCHEMA_VERSION = 2
CACHE_FILENAME = 'archive-scan-cache.sqlite3'
SIDECAR_SUFFIXES = ('-wal', '-shm', '-journal')
SQLITE_CHUNK = 400
WINDOWS_UNSUPPORTED_REASON = 'archive scan cache disabled on Windows (st_ctime_ns is creation time, not inode change time)'

_CURRENT_CACHE: contextvars.ContextVar['ArchiveScanCache | None'] = contextvars.ContextVar(
    'coldcleaner_scan_cache',
    default=None,
)


def platform_supported():
    """Return True when the OS provides POSIX inode change time (st_ctime_ns)."""
    return sys.platform != 'win32'


def _code_version():
    try:
        return f'{version.number()}:schema-{SCHEMA_VERSION}'
    except Exception:
        return f'unknown:schema-{SCHEMA_VERSION}'


def default_cache_path():
    """Return the default host cache path outside workspaces and archive roots."""
    return Path.home() / '.cache' / 'coldcleaner' / CACHE_FILENAME


def _is_symlink_or_reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & 1024)


def file_stamp(path):
    """Return exact (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns) for a regular file.

    Returns None if the path does not exist, cannot be lstat'd, is a symlink /
    reparse point, or is not a regular file.
    """
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _stamp_as_text(stamp):
    return tuple(str(value) for value in stamp)


def _as_path(item):
    return item if isinstance(item, Path) else Path(item)


def _scope_key(root):
    path = Path(root)
    try:
        return str(path.resolve())
    except OSError:
        return os.path.abspath(str(path))


def _path_inside(candidate, root):
    cand_norm = os.path.normcase(os.path.abspath(str(candidate)))
    for raw in {os.path.abspath(str(root)), _scope_key(root)}:
        root_norm = os.path.normcase(raw).rstrip(os.sep)
        if not root_norm:
            continue
        if cand_norm == root_norm or cand_norm.startswith(root_norm + os.sep):
            return True
    return False


def _pattern_covers_path(pattern, candidate):
    """Return True if a configured glob pattern matches candidate or any ancestor."""
    expanded = os.path.expandvars(os.path.expanduser(str(pattern)))
    if not expanded:
        return False
    pat_parts = Path(os.path.abspath(expanded)).parts
    candidates = {os.path.abspath(str(candidate))}
    with suppress(OSError):
        candidates.add(str(Path(candidate).parent.resolve() / Path(candidate).name))
    for raw_candidate in candidates:
        cand_parts = Path(raw_candidate).parts
        if len(pat_parts) > len(cand_parts):
            continue
        if all(
            fnmatch.fnmatchcase(os.path.normcase(part), os.path.normcase(glob_part))
            for part, glob_part in zip(cand_parts, pat_parts)
        ):
            return True
    return False


def _validate_cache_path(db_path, forbidden_roots=(), forbidden_patterns=()):
    path = Path(db_path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError(f'unsafe cache path: {path}')
    for part in (path, *path.parents):
        try:
            info = os.lstat(part)
        except FileNotFoundError:
            continue
        if _is_symlink_or_reparse(info):
            raise ValueError(f'symlinked cache path rejected: {part}')
        if part == path:
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f'cache path is not a regular file: {part}')
        elif not stat.S_ISDIR(info.st_mode):
            raise ValueError(f'cache parent is not a directory: {part}')
    for suffix in SIDECAR_SUFFIXES:
        sidecar = Path(str(path) + suffix)
        try:
            info = os.lstat(sidecar)
        except FileNotFoundError:
            continue
        if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError(f'symlinked or unsafe cache sidecar rejected: {sidecar}')
    for root in forbidden_roots:
        if root is not None and _path_inside(path, root):
            raise ValueError(f'cache path must not reside inside archive or workspace root: {root}')
    for pattern in forbidden_patterns:
        if pattern and _pattern_covers_path(pattern, path):
            raise ValueError(f'cache path must not reside inside configured archive pattern: {pattern}')
    return path


def _ensure_cache_dir(db_path):
    parent = db_path.parent
    missing = []
    current = parent
    while not os.path.lexists(current):
        missing.append(current)
        next_parent = current.parent
        if next_parent == current:
            break
        current = next_parent
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(directory)
        if _is_symlink_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f'symlinked cache directory rejected: {directory}')


def _validate_index_payload(data):
    if not isinstance(data, dict):
        raise ValueError('cached index payload must be a dict')
    records = data.get('records')
    restored = data.get('restored_by_host')
    if not isinstance(records, list) or not isinstance(restored, dict):
        raise ValueError('cached index payload missing records or restored_by_host')
    for row in records:
        if (
            not isinstance(row, list)
            or len(row) != 9
            or not all(isinstance(row[i], str) for i in (0, 1, 2, 3, 4, 8))
            or not all(type(row[i]) is int for i in (5, 6, 7))
            or row[8] not in {'stored', 'expired', 'restored'}
        ):
            raise ValueError('cached index record row has invalid shape')
    for host_name, count in restored.items():
        if not isinstance(host_name, str) or type(count) is not int or count < 0:
            raise ValueError('cached restored_by_host entry has invalid shape')
    return data


def _validate_manifest_payload(data):
    if not isinstance(data, list) or not all(isinstance(item, str) for item in data):
        raise ValueError('cached manifest payload must be a list of strings')
    return data


def _validate_receipt_payload(data):
    if not isinstance(data, dict):
        raise ValueError('cached archive receipt payload must be a dict')
    manifest = data.get('manifest')
    if not isinstance(manifest, dict):
        raise ValueError('cached archive receipt payload missing manifest dict')
    for member, entry in manifest.items():
        if not isinstance(member, str):
            raise ValueError('cached archive receipt manifest key must be str')
        if entry is None or isinstance(entry, str):
            continue
        if isinstance(entry, dict) and set(entry) == {'link'} and isinstance(entry['link'], str):
            continue
        raise ValueError('cached archive receipt manifest entry has invalid shape')
    for key in ('host', 'source', 'distro'):
        value = data.get(key)
        if value is not None and not isinstance(value, str):
            raise ValueError(f'cached archive receipt {key} must be str or None')
    security = data.get('security')
    if security is not None:
        if not isinstance(security, dict) or not all(
            isinstance(k, str) and (v is None or isinstance(v, dict)) for k, v in security.items()
        ):
            raise ValueError('cached archive receipt security has invalid shape')
    git = data.get('git')
    if git is not None:
        if (
            not isinstance(git, dict)
            or not isinstance(git.get('head'), str)
            or 'branch' not in git
            or (git['branch'] is not None and not isinstance(git['branch'], str))
            or not isinstance(git.get('remote'), str)
            or (git.get('sha256') is not None and not isinstance(git.get('sha256'), str))
        ):
            raise ValueError('cached archive receipt git metadata has invalid shape')
        reflog = git.get('reflog')
        if reflog is not None and (not isinstance(reflog, list) or not all(isinstance(item, str) for item in reflog)):
            raise ValueError('cached archive receipt git reflog has invalid shape')
    return data


def _validate_preservation_receipt_payload(data):
    required = {'schema_version', 'host', 'path', 'sha256', 'destination', 'verified_at'}
    if (
        not isinstance(data, dict)
        or set(data) != required
        or type(data.get('schema_version')) is not int
        or data['schema_version'] != 2
        or not all(isinstance(data.get(key), str) for key in ('host', 'path', 'sha256', 'destination', 'verified_at'))
        or not re.fullmatch('[0-9a-f]{64}', data['sha256'])
        or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', data['verified_at'])
    ):
        raise ValueError('cached preservation receipt payload has invalid shape')
    datetime.strptime(data['verified_at'], '%Y-%m-%dT%H:%M:%SZ')
    return data


def _validate_bundle_payload(data):
    if not isinstance(data, dict):
        raise ValueError('cached bundle metadata payload must be a dict')
    sha256 = data.get('sha256')
    if not isinstance(sha256, str) or not sha256:
        raise ValueError('cached bundle metadata sha256 must be a non-empty str')
    heads = data.get('heads')
    if isinstance(heads, list):
        if not all(isinstance(item, str) for item in heads):
            raise ValueError('cached bundle metadata heads list must contain only str')
    elif isinstance(heads, dict):
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in heads.items()):
            raise ValueError('cached bundle metadata heads dict must map str to str')
    else:
        raise ValueError('cached bundle metadata heads must be list[str] or dict[str, str]')
    return data


@dataclass
class CacheStats:
    """Telemetry for archive scan cache activity within one run or command."""

    enabled: bool = True
    status: str = 'ok'  # 'ok' | 'bypassed' | 'fallback' | 'unsupported'
    hits: int = 0
    misses: int = 0
    pruned: int = 0
    fallback_reason: str | None = None

    @property
    def active(self):
        return self.hits > 0 or self.misses > 0 or self.pruned > 0 or self.status != 'ok'

    def to_dict(self):
        payload = {
            'status': self.status,
            'hits': self.hits,
            'misses': self.misses,
            'pruned': self.pruned,
        }
        if self.fallback_reason:
            payload['fallback_reason'] = self.fallback_reason
        return payload


class ArchiveScanCache:
    """Incremental SQLite cache for immutable/stat-stamped archive metadata."""

    def __init__(self, path=None, *, enabled=True, read_only=False, forbidden_roots=(), forbidden_patterns=()):
        self.path = Path(path) if path is not None else default_cache_path()
        self.read_only = bool(read_only)
        self._forbidden_roots = [Path(root) for root in forbidden_roots if root is not None]
        self._forbidden_patterns = [str(pat) for pat in forbidden_patterns if pat]
        if not enabled:
            self.stats = CacheStats(enabled=False, status='bypassed')
        elif not platform_supported():
            self.stats = CacheStats(enabled=False, status='unsupported', fallback_reason=WINDOWS_UNSUPPORTED_REASON)
        else:
            self.stats = CacheStats(enabled=True, status='ok')
        self._conn = None
        self._code_version = _code_version()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if self._conn is not None:
            with suppress(sqlite3.Error):
                self._conn.close()
            self._conn = None

    def _enter_fallback(self, reason):
        self.close()
        self.stats.status = 'fallback'
        if not self.stats.fallback_reason:
            self.stats.fallback_reason = str(reason)

    def _check_usable(self):
        if not self.stats.enabled:
            return False
        if not platform_supported():
            self.close()
            self.stats.enabled = False
            self.stats.status = 'unsupported'
            if not self.stats.fallback_reason:
                self.stats.fallback_reason = WINDOWS_UNSUPPORTED_REASON
            return False
        return self.stats.status != 'fallback'

    def add_forbidden(self, roots=(), patterns=()):
        """Register additional forbidden roots/patterns and fall back if cache path overlaps them."""
        for root in roots:
            if root is None:
                continue
            path = Path(root)
            if path not in self._forbidden_roots:
                self._forbidden_roots.append(path)
            if self._check_usable() and _path_inside(self.path, path):
                self._enter_fallback(f'cache path must not reside inside archive or workspace root: {path}')
        for pattern in patterns:
            if not pattern:
                continue
            text = str(pattern)
            if text not in self._forbidden_patterns:
                self._forbidden_patterns.append(text)
            if self._check_usable() and _pattern_covers_path(text, self.path):
                self._enter_fallback(f'cache path must not reside inside configured archive pattern: {text}')

    def _check_scope_boundary(self, scope):
        if not self._check_usable():
            return
        if scope is None:
            return
        root = Path(scope)
        if _path_inside(self.path, root):
            self._enter_fallback(f'cache path must not reside inside archive or workspace root: {root}')
            return
        if root not in self._forbidden_roots:
            self._forbidden_roots.append(root)

    def _rollback(self, conn):
        if conn is not None and conn.in_transaction:
            with suppress(sqlite3.Error):
                conn.execute('ROLLBACK')

    def _create_table_sql(self, *, if_not_exists=False):
        clause = 'IF NOT EXISTS ' if if_not_exists else ''
        return (
            f'CREATE TABLE {clause}archive_entries ('
            'scope TEXT NOT NULL, '
            'kind TEXT NOT NULL, '
            'path TEXT NOT NULL, '
            'st_dev TEXT NOT NULL, '
            'st_ino TEXT NOT NULL, '
            'st_size TEXT NOT NULL, '
            'st_mtime_ns TEXT NOT NULL, '
            'st_ctime_ns TEXT NOT NULL, '
            'schema_version INTEGER NOT NULL, '
            'code_version TEXT NOT NULL, '
            'payload TEXT NOT NULL, '
            'updated_at REAL NOT NULL, '
            'PRIMARY KEY (scope, kind, path)'
            ')'
        )

    def _connect(self):
        if not self._check_usable():
            return None
        if self._conn is not None:
            return self._conn
        conn = None
        if self.read_only:
            try:
                _validate_cache_path(self.path, self._forbidden_roots, self._forbidden_patterns)
                if not os.path.lexists(self.path):
                    return None
                info = os.lstat(self.path)
                if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
                    raise ValueError(f'symlinked or non-regular cache file rejected: {self.path}')
                uri = f'file:{urllib.parse.quote(str(self.path), safe="/:")}?mode=ro&immutable=1'
                conn = sqlite3.connect(uri, uri=True, timeout=5.0, isolation_level=None)
                user_version = conn.execute('PRAGMA user_version').fetchone()[0]
                if user_version != SCHEMA_VERSION:
                    conn.close()
                    return None
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'archive_entries'"
                ).fetchone()
                if has_table is None:
                    conn.close()
                    return None
                self._conn = conn
                return conn
            except (sqlite3.Error, OSError, ValueError, OverflowError) as exc:
                if conn is not None:
                    with suppress(sqlite3.Error):
                        conn.close()
                self._enter_fallback(exc)
                return None
        try:
            _validate_cache_path(self.path, self._forbidden_roots, self._forbidden_patterns)
            _ensure_cache_dir(self.path)
            _validate_cache_path(self.path, self._forbidden_roots, self._forbidden_patterns)
            existed = os.path.lexists(self.path)
            conn = sqlite3.connect(str(self.path), timeout=5.0, isolation_level=None)
            info = os.lstat(self.path)
            if _is_symlink_or_reparse(info) or not stat.S_ISREG(info.st_mode):
                raise ValueError(f'symlinked or non-regular cache file rejected: {self.path}')
            if not existed and os.name != 'nt':
                with suppress(OSError):
                    os.chmod(self.path, 0o600)
            conn.execute('PRAGMA busy_timeout = 5000')
            conn.execute('PRAGMA journal_mode = WAL')
            conn.execute('PRAGMA synchronous = NORMAL')
            conn.execute('BEGIN IMMEDIATE')
            user_version = conn.execute('PRAGMA user_version').fetchone()[0]
            if user_version != SCHEMA_VERSION:
                conn.execute('DROP TABLE IF EXISTS archive_entries')
                conn.execute(self._create_table_sql(if_not_exists=False))
                conn.execute(
                    'CREATE INDEX idx_archive_entries_scope_kind '
                    'ON archive_entries (scope, kind)'
                )
                conn.execute(f'PRAGMA user_version = {SCHEMA_VERSION}')
            else:
                conn.execute(self._create_table_sql(if_not_exists=True))
                conn.execute(
                    'CREATE INDEX IF NOT EXISTS idx_archive_entries_scope_kind '
                    'ON archive_entries (scope, kind)'
                )
            conn.execute('COMMIT')
            self._conn = conn
            return conn
        except (sqlite3.Error, OSError, ValueError, OverflowError) as exc:
            self._rollback(conn)
            if conn is not None:
                with suppress(sqlite3.Error):
                    conn.close()
            self._enter_fallback(exc)
            return None

    def get_or_load(self, scope, kind, path, loader, *, deserialize=None, serialize=None):
        """Return cached parsed payload if exact lstat stamp matches, else load and store."""
        self._check_scope_boundary(scope)
        target = Path(path)
        if not self._check_usable():
            self.stats.misses += 1
            return loader(target)
        stamp = file_stamp(target)
        if stamp is None:
            self.stats.misses += 1
            return loader(target)
        stamp_text = _stamp_as_text(stamp)
        conn = self._connect()
        if conn is None:
            self.stats.misses += 1
            return loader(target)
        scope_str = _scope_key(scope)
        key = str(target)
        try:
            row = conn.execute(
                'SELECT st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, '
                'schema_version, code_version, payload '
                'FROM archive_entries WHERE scope = ? AND kind = ? AND path = ?',
                (scope_str, kind, key),
            ).fetchone()
        except (sqlite3.Error, OSError, OverflowError) as exc:
            self._enter_fallback(exc)
            self.stats.misses += 1
            return loader(target)
        if row is not None and row[:5] == stamp_text and row[5] == SCHEMA_VERSION and row[6] == self._code_version:
            try:
                decoded = json.loads(row[7])
                value = deserialize(decoded) if deserialize is not None else decoded
                self.stats.hits += 1
                return value
            except (ValueError, TypeError, KeyError):
                pass
        self.stats.misses += 1
        value = loader(target)
        if self.read_only:
            return value
        after = file_stamp(target)
        if after == stamp and self._conn is not None:
            try:
                encoded = json.dumps(serialize(value) if serialize is not None else value, ensure_ascii=False)
                now = time.time()
                self._conn.execute('BEGIN IMMEDIATE')
                self._conn.execute(
                    'INSERT OR REPLACE INTO archive_entries '
                    '(scope, kind, path, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, '
                    'schema_version, code_version, payload, updated_at) '
                    'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    (scope_str, kind, key, *stamp_text, SCHEMA_VERSION, self._code_version, encoded, now),
                )
                self._conn.execute('COMMIT')
            except (sqlite3.Error, OSError, OverflowError) as exc:
                self._rollback(self._conn)
                self._enter_fallback(exc)
        return value

    def load_many(self, scope, kind, paths, loader, *, prune=True, deserialize=None, serialize=None):
        """Batch-load many archive files in one scope using a single SQLite read and atomic write/prune."""
        self._check_scope_boundary(scope)
        unique_paths = list(dict.fromkeys(map(_as_path, paths)))
        scope_str = _scope_key(scope)
        if not unique_paths:
            if prune:
                self.prune_scope(scope_str, kind, ())
            return {}

        def _uncached():
            out = {}
            for item in unique_paths:
                key = str(item)
                if item.exists():
                    self.stats.misses += 1
                    out[key] = loader(item)
                else:
                    out[key] = None
            return out

        if not self._check_usable():
            return _uncached()
        conn = self._connect()
        if conn is None:
            return _uncached()

        query = ('SELECT path, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, '
                 'schema_version, code_version, payload FROM archive_entries WHERE scope = ? AND kind = ?')
        params = [scope_str, kind]
        if not prune and len(unique_paths) <= SQLITE_CHUNK:
            query += ' AND path IN (' + ','.join('?' for _ in unique_paths) + ')'
            params.extend(map(str, unique_paths))
        try:
            rows = conn.execute(query, params).fetchall()
        except (sqlite3.Error, OSError, OverflowError) as exc:
            self._enter_fallback(exc)
            return _uncached()

        all_existing = set()
        cached = {}
        for row in rows:
            row_path = row[0]
            all_existing.add(row_path)
            if row[6] == SCHEMA_VERSION and row[7] == self._code_version:
                cached[row_path] = (row[1:6], row[8])

        results = {}
        live_keys = set()
        to_upsert = []
        now = time.time()
        for item in unique_paths:
            key = str(item)
            stamp = file_stamp(item)
            if stamp is None:
                if item.exists():
                    self.stats.misses += 1
                    results[key] = loader(item)
                else:
                    results[key] = None
                continue
            stamp_text = _stamp_as_text(stamp)
            live_keys.add(key)
            hit = cached.get(key)
            if hit is not None and hit[0] == stamp_text:
                try:
                    decoded = json.loads(hit[1])
                    results[key] = deserialize(decoded) if deserialize is not None else decoded
                    self.stats.hits += 1
                    continue
                except (ValueError, TypeError, KeyError):
                    pass
            self.stats.misses += 1
            value = loader(item)
            results[key] = value
            if not self.read_only and file_stamp(item) == stamp:
                encoded = json.dumps(serialize(value) if serialize is not None else value, ensure_ascii=False)
                to_upsert.append(
                    (scope_str, kind, key, *stamp_text, SCHEMA_VERSION, self._code_version, encoded, now)
                )

        stale = sorted(all_existing - live_keys) if (prune and not self.read_only) else []
        if not self.read_only and (to_upsert or stale) and self._conn is not None:
            try:
                self._conn.execute('BEGIN IMMEDIATE')
                if to_upsert:
                    self._conn.executemany(
                        'INSERT OR REPLACE INTO archive_entries '
                        '(scope, kind, path, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns, '
                        'schema_version, code_version, payload, updated_at) '
                        'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                        to_upsert,
                    )
                for start in range(0, len(stale), SQLITE_CHUNK):
                    chunk = stale[start:start + SQLITE_CHUNK]
                    placeholders = ','.join('?' for _ in chunk)
                    self._conn.execute(
                        f'DELETE FROM archive_entries WHERE scope = ? AND kind = ? AND path IN ({placeholders})',
                        (scope_str, kind, *chunk),
                    )
                self._conn.execute('COMMIT')
                self.stats.pruned += len(stale)
            except (sqlite3.Error, OSError, OverflowError) as exc:
                self._rollback(self._conn)
                self._enter_fallback(exc)
        return results

    def prune_scope(self, scope, kind, live_paths):
        """Delete cached entries for (scope, kind) whose paths are not in live_paths."""
        if self.read_only:
            return 0
        self._check_scope_boundary(scope)
        if not self._check_usable():
            return 0
        if self._conn is None and not os.path.lexists(self.path):
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        scope_str = _scope_key(scope)
        try:
            existing = [
                row[0]
                for row in conn.execute(
                    'SELECT path FROM archive_entries WHERE scope = ? AND kind = ?',
                    (scope_str, kind),
                ).fetchall()
            ]
            if not existing:
                return 0
            live_set = {str(_as_path(item)) for item in live_paths}
            stale = [item for item in existing if item not in live_set]
            if not stale:
                return 0
            conn.execute('BEGIN IMMEDIATE')
            for start in range(0, len(stale), SQLITE_CHUNK):
                chunk = stale[start:start + SQLITE_CHUNK]
                placeholders = ','.join('?' for _ in chunk)
                conn.execute(
                    f'DELETE FROM archive_entries WHERE scope = ? AND kind = ? AND path IN ({placeholders})',
                    (scope_str, kind, *chunk),
                )
            conn.execute('COMMIT')
            self.stats.pruned += len(stale)
            return len(stale)
        except (sqlite3.Error, OSError, OverflowError) as exc:
            self._rollback(conn)
            self._enter_fallback(exc)
            return 0

    def prune_missing(self, scope=None):
        """Remove cached entries whose backing files no longer exist on disk."""
        if self.read_only or not self._check_usable():
            return 0
        if self._conn is None and not os.path.lexists(self.path):
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        try:
            if scope is not None:
                rows = conn.execute(
                    'SELECT scope, kind, path FROM archive_entries WHERE scope = ?',
                    (_scope_key(scope),),
                ).fetchall()
            else:
                rows = conn.execute('SELECT scope, kind, path FROM archive_entries').fetchall()
            stale = [(s, k, p) for s, k, p in rows if file_stamp(p) is None]
            if not stale:
                return 0
            conn.execute('BEGIN IMMEDIATE')
            conn.executemany(
                'DELETE FROM archive_entries WHERE scope = ? AND kind = ? AND path = ?',
                stale,
            )
            conn.execute('COMMIT')
            self.stats.pruned += len(stale)
            return len(stale)
        except (sqlite3.Error, OSError, OverflowError) as exc:
            self._rollback(conn)
            self._enter_fallback(exc)
            return 0

    def prune_archive_store(self, root, records, *, archive_paths=None, prune_manifests=True):
        """Prune cached archive metadata entries for archives no longer present in INDEX.csv."""
        if self.read_only:
            return 0
        root = Path(root)
        self._check_scope_boundary(root)
        if not self._check_usable():
            return 0
        if self._conn is None and not os.path.lexists(self.path):
            return 0
        pruned = 0
        index_path = root / 'INDEX.csv'
        if not records and not index_path.exists():
            for kind in ('index', 'manifest', 'receipt', 'bundle'):
                pruned += self.prune_scope(root, kind, ())
            return pruned
        if archive_paths is None:
            archive_paths = []
            for record in records:
                candidate = Path(record.archive_path)
                if not candidate.is_absolute():
                    candidate = root / candidate
                archive_paths.append(candidate)
        live_receipts = (ap.with_suffix('.sha256.json') for ap in archive_paths)
        live_bundles = (ap.parent / 'head.bundle' for ap in archive_paths)
        if prune_manifests:
            live_manifests = [ap.with_name(ap.name.removesuffix('.tar.zst') + '.files.txt') for ap in archive_paths]
            pruned += self.prune_scope(root, 'manifest', live_manifests)
        pruned += self.prune_scope(root, 'receipt', live_receipts)
        pruned += self.prune_scope(root, 'bundle', live_bundles)
        return pruned

    def _serialize_index_records(self, records):
        restored_by_host = {}
        rows = []
        for record in records:
            rows.append([
                record.id,
                record.archived_at,
                record.host,
                record.source_path,
                record.archive_path,
                record.original_bytes,
                record.archive_bytes,
                record.file_count,
                record.status,
            ])
            if record.status == 'restored':
                restored_by_host[record.host] = restored_by_host.get(record.host, 0) + 1
        return {'records': rows, 'restored_by_host': restored_by_host}

    def read_index(self, root, index_path, parser, record_cls):
        """Read and cache INDEX.csv records keyed by exact file stat stamp."""
        root = Path(root)
        index_path = Path(index_path)
        if not index_path.exists():
            self.prune_archive_store(root, ())
            return []

        def _deserialize(data):
            valid = _validate_index_payload(data)
            return [record_cls(*row) for row in valid['records']]

        return self.get_or_load(
            root,
            'index',
            index_path,
            parser,
            deserialize=_deserialize,
            serialize=self._serialize_index_records,
        )

    def read_index_restored_counts(self, root, index_path, parser):
        """Return {host: restored_count} from cached INDEX.csv without allocating all Record objects on hit."""
        root = Path(root)
        index_path = Path(index_path)
        if not index_path.exists():
            self.prune_archive_store(root, ())
            return {}

        def _load_bundle(path):
            return self._serialize_index_records(parser(path))

        data = self.get_or_load(
            root,
            'index',
            index_path,
            _load_bundle,
            deserialize=_validate_index_payload,
            serialize=_validate_index_payload,
        )
        return dict(data['restored_by_host'])

    def read_manifests(self, root, manifest_paths, loader, *, prune=True):
        """Batch-read and cache archive *.files.txt manifests, pruning deleted entries."""
        return self.load_many(
            root,
            'manifest',
            manifest_paths,
            loader,
            prune=prune,
            deserialize=_validate_manifest_payload,
        )

    def read_receipt(self, root, receipt_path, loader):
        """Read and cache an archive *.sha256.json receipt keyed by exact stat stamp."""
        return self.get_or_load(
            root,
            'receipt',
            receipt_path,
            loader,
            deserialize=_validate_receipt_payload,
        )

    def read_bundle_meta(self, root, bundle_path, loader):
        """Read and cache archive head.bundle metadata keyed by exact stat stamp."""
        return self.get_or_load(
            root,
            'bundle',
            bundle_path,
            loader,
            deserialize=_validate_bundle_payload,
        )

    def read_preservation_receipt(self, memory_store, receipt_path, loader):
        """Read and cache a Coldvault preservation receipt keyed by exact stat stamp."""
        return self.get_or_load(
            memory_store,
            'preservation_receipt',
            receipt_path,
            loader,
            deserialize=_validate_preservation_receipt_payload,
        )

    def entry_count(self, scope=None, kind=None):
        """Return the number of stored cache rows (for inspection and tests)."""
        if not self._check_usable():
            return 0
        if self._conn is None and not os.path.lexists(self.path):
            return 0
        conn = self._connect()
        if conn is None:
            return 0
        try:
            clauses, params = [], []
            if scope is not None:
                clauses.append('scope = ?')
                params.append(_scope_key(scope))
            if kind is not None:
                clauses.append('kind = ?')
                params.append(kind)
            where = (' WHERE ' + ' AND '.join(clauses)) if clauses else ''
            return conn.execute(f'SELECT COUNT(*) FROM archive_entries{where}', params).fetchone()[0]
        except (sqlite3.Error, OSError, OverflowError) as exc:
            self._enter_fallback(exc)
            return 0


def current():
    """Return the active ArchiveScanCache for the current context, if any."""
    return _CURRENT_CACHE.get()


@contextmanager
def session(*, path=None, enabled=True, read_only=False, forbidden_roots=(), forbidden_patterns=(), cache=None):
    """Context manager binding an ArchiveScanCache to the current execution context."""
    owned = cache is None
    active = (
        ArchiveScanCache(
            path=path,
            enabled=enabled,
            read_only=read_only,
            forbidden_roots=forbidden_roots,
            forbidden_patterns=forbidden_patterns,
        )
        if owned
        else cache
    )
    token = _CURRENT_CACHE.set(active)
    try:
        yield active
    finally:
        _CURRENT_CACHE.reset(token)
        if owned:
            active.close()
