import csv
import errno
import gzip
import io
import json
import math
import os
import posixpath
import re
import stat
import tarfile
import zlib
from compression import zstd
from contextlib import ExitStack, contextmanager
from pathlib import Path, PurePosixPath

from . import regular_file, store
from .reclaim_probe import sha256_hex

HOST_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
DIGEST = re.compile(r'[0-9a-f]{64}')
PAYLOADS = ('.tar.zst', '.tar.gz', '.tar')
SIDECARS = ('.tar.sha256.json', '.sha256.json', '.files.txt')
MAX_METADATA_BYTES = 128 * 1024 * 1024
MAX_TAR_METADATA_BYTES = 16 * 1024 * 1024
MAX_ISSUES = 500
CHUNK_BYTES = 1024 * 1024


class IntegrityIssue(ValueError):
    def __init__(self, category, code, detail):
        super().__init__(detail)
        self.category = category
        self.code = code


@contextmanager
def _directory(name, parent=None, access=os.O_RDONLY):
    fd = os.open(name, access | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _file_issue(error, label):
    if isinstance(error, FileNotFoundError):
        return IntegrityIssue('incomplete', 'missing_file', f'{label} is missing')
    if error.errno in (errno.EINVAL, errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
        return IntegrityIssue('unsafe_entries', 'unsafe_entry', f'{label} is not a safe regular file or directory')
    return IntegrityIssue('corrupt', 'unreadable_entry', f'{label} could not be read')


@contextmanager
def _file(directory, name, label):
    try:
        with regular_file.open_at(name, directory) as stream:
            yield stream
    except OSError as error:
        raise _file_issue(error, label) from None


def _bundle_name(name):
    for suffix in (*PAYLOADS, *SIDECARS):
        if name.endswith(suffix):
            return name.removesuffix(suffix)
    return None


def _discover(directory, path, names, candidates, add, host):
    depth = len(path)
    for name in sorted(names):
        entry = (*path, name)
        if not path and name in ('INDEX.csv', '.attempts', '.index.lock'):
            if name == 'INDEX.csv':
                continue
        elif not path and host is not None and host != name and not name.startswith('.index-'):
            continue
        if depth >= 2 and (stem := _bundle_name(name)) is not None:
            candidates.setdefault((*path, stem), set()).add(name)
            continue
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            kind = info.st_mode
            folder = stat.S_ISDIR(kind)
            if not (folder or stat.S_ISREG(kind)):
                add(entry, IntegrityIssue('unsafe_entries', 'unsafe_entry', 'entry is a link or special file'))
            elif (name.endswith('.partial') or name == 'attempt.creating'
                  or not path and name.startswith('.index-')):
                add(entry, IntegrityIssue('incomplete', 'staging_artifact', 'unfinished archive staging entry'))
            elif not path and name == '.attempts':
                with _directory(name, directory) as attempts:
                    for marker in sorted(os.listdir(attempts)):
                        marker_host = marker.split('+', 1)[0]
                        if host is None or host == marker_host:
                            mode = os.stat(marker, dir_fd=attempts, follow_symlinks=False).st_mode
                            if stat.S_ISREG(mode):
                                add((name, marker), IntegrityIssue('incomplete', 'staging_artifact',
                                                                  'unfinished archive attempt'), marker_host)
                            else:
                                add((name, marker), IntegrityIssue('unsafe_entries', 'unsafe_entry',
                                                                  'attempt marker is not a regular file'), marker_host)
            elif not path and name == '.index.lock':
                if folder:
                    add(entry, IntegrityIssue('unsafe_entries', 'unsafe_entry', 'index lock is not a regular file'))
            elif folder and (depth == 2 or depth == 1 and DATE.fullmatch(name)
                             or depth == 0 and HOST_NAME.fullmatch(name)):
                with _directory(name, directory) as child:
                    _discover(child, entry, os.listdir(child), candidates, add, host)
        except OSError as error:
            add(entry, _file_issue(error, 'store entry'))


def _indexed_bundles(directory, root, host, add):
    indexed = {}
    try:
        stream = regular_file.open_at('INDEX.csv', directory)
    except FileNotFoundError:
        return indexed
    except OSError as error:
        add(('INDEX.csv',), _file_issue(error, 'archive index'))
        return None

    try:
        with stream, io.TextIOWrapper(stream, encoding='utf-8', newline='') as rows:
            for record in store._index_records(rows):
                if record.status == 'expired' or host is not None and host != record.host:
                    continue
                path = Path(record.archive_path)
                if path.is_absolute():
                    path = path.relative_to(root)
                parts = path.parts
                if (len(parts) not in (3, 4) or parts[0] != record.host or not HOST_NAME.fullmatch(parts[0])
                        or not DATE.fullmatch(parts[1])
                        or any('\\' in part or '\0' in part or part == '..' for part in parts)
                        or not path.name.endswith(PAYLOADS)):
                    raise ValueError('invalid indexed archive path')
                key = (*parts[:-1], _bundle_name(parts[-1]))
                if key in indexed:
                    raise ValueError('duplicate indexed archive path')
                indexed[key] = (parts[-1], record)
    except (OSError, csv.Error, TypeError, ValueError):
        add(('INDEX.csv',), IntegrityIssue('corrupt', 'invalid_index', 'archive index is unreadable or invalid'))
        return None
    return indexed


def _invalid_json(_):
    raise ValueError('non-finite JSON number')


def _finite_float(value):
    number = float(value)
    return number if math.isfinite(number) else _invalid_json(value)


def _json_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate JSON key')
    return result


def _member_path(name):
    path = PurePosixPath(name)
    if (not path.parts or str(path) != name or path.is_absolute() or '..' in path.parts
            or '\\' in name or any(ord(char) < 32 for char in name)):
        raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'archive contains an unsafe member path')
    return path


def _matches_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def _read_metadata(source):
    size = os.fstat(source.fileno()).st_size
    if size > MAX_METADATA_BYTES:
        raise ValueError('oversized archive metadata')
    return regular_file.read_bounded(source, size).decode('utf-8')


def _read_listing(directory, name):
    with _file(directory, name, 'file list') as source:
        rows = _read_metadata(source).splitlines()
    names = {name.rstrip('/') for name in rows}
    if not names or len(names) != len(rows):
        raise ValueError('empty file list or duplicate entries')
    return names


def _read_receipt(directory, name, names, host, record):
    with _file(directory, name, 'SHA-256 receipt') as source:
        receipt = json.loads(_read_metadata(source),
                             parse_constant=_invalid_json, parse_float=_finite_float, object_pairs_hook=_json_object)
    if (not isinstance(receipt, dict) or not isinstance(receipt.get('manifest'), dict)
            or receipt.get('host') != host or not isinstance(receipt.get('source'), str)
            or not receipt['source'] or (record is not None and receipt['source'] != record.source_path)):
        raise ValueError('invalid receipt fields')
    manifest = receipt['manifest']
    if manifest.keys() != names:
        raise ValueError('receipt and file list differ')
    for digest in manifest.values():
        if isinstance(digest, dict) and digest.keys() == {'link'} and isinstance(digest['link'], str):
            continue
        if digest is not None and not _matches_digest(digest):
            raise ValueError('invalid manifest digest')
    git = receipt.get('git')
    if git is not None and (not isinstance(git, dict) or not _matches_digest(git.get('sha256'))):
        raise ValueError('invalid Git recovery digest')
    return manifest, git


def _check_links(links, root):
    for name, target in links.items():
        normalized = posixpath.normpath(posixpath.join(posixpath.dirname(name), target))
        if (name == root or not target or target.startswith('/') or '\\' in target
                or any(ord(char) < 32 for char in target)
                or (normalized != root and not normalized.startswith(root + '/'))):
            raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'archive contains an unsafe symbolic link target')

    resolved = {}
    cache_budget = MAX_METADATA_BYTES
    for first in links:
        if first in resolved:
            continue
        location = posixpath.dirname(first)
        active = {first}
        stack = [(first, iter(links[first].split('/')))]
        while stack:
            name, components = stack[-1]
            part = next(components, None)
            if part is None:
                if len(location) <= cache_budget:
                    resolved[name] = location
                    cache_budget -= len(location)
                active.remove(name)
                stack.pop()
            elif part == '..':
                if location == root:
                    raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'archive symbolic link escapes the archive root')
                location = posixpath.dirname(location)
            elif part not in ('', '.'):
                location += '/' + part
                if location in resolved:
                    location = resolved[location]
                elif location in links:
                    if location in active:
                        raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'archive contains a symbolic link cycle')
                    active.add(location)
                    stack.append((location, iter(links[location].split('/'))))
                    location = posixpath.dirname(location)


class _TarInfo(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except tarfile.EOFHeaderError:
            if archive.fileobj.read(tarfile.BLOCKSIZE) != bytes(tarfile.BLOCKSIZE):
                raise tarfile.ReadError('missing tar end marker') from None
            raise
        except tarfile.HeaderError:
            raise tarfile.ReadError('invalid or missing tar header') from None

    def _proc_member(self, archive):
        if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                         tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            archive.member_metadata_bytes += self.size
            if self.type == tarfile.XGLTYPE:
                archive.global_metadata_bytes += self.size
            if (self.size < 0 or archive.member_metadata_bytes > MAX_TAR_METADATA_BYTES
                    or archive.global_metadata_bytes > MAX_TAR_METADATA_BYTES):
                raise tarfile.ReadError('oversized tar metadata')
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise tarfile.ReadError('unsupported sparse tar member')
        return super()._proc_member(archive)

    def _proc_gnusparse_10(self, *args):
        raise tarfile.ReadError('unsupported sparse tar member')


class _Archive(tarfile.TarFile):
    def __init__(self, *args, **kwargs):
        self.global_metadata_bytes = 0
        super().__init__(*args, **kwargs)

    def next(self):
        self.member_metadata_bytes = 0
        return super().next()


def _check_members(stream, names, manifest, deep):
    remaining = names.copy()
    parents = {str(_member_path(name).parent) for name in names} - {'.'}
    roots = {name.split('/', 1)[0] for name in names}
    if len(roots) != 1 or not parents <= names:
        raise ValueError('invalid archive tree')
    links = {name: entry['link'] for name, entry in (manifest or {}).items() if isinstance(entry, dict)}
    _check_links(links, roots.pop())
    regular = set()
    with _Archive.open(fileobj=stream, mode='r:', stream=True, tarinfo=_TarInfo) as archive:
        for member in archive:
            name = member.name.rstrip('/')
            _member_path(name)
            is_regular = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
            is_link = member.issym()
            if is_link and (member.size != 0 or links.get(name) != member.linkname):
                raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'tar symbolic link differs from receipt')
            legacy_hardlink = manifest is None and member.islnk() and member.linkname in regular
            if (member.size < 0 or member.sparse is not None
                    or not (member.isdir() or is_regular or is_link or legacy_hardlink)
                    or (name in parents and not member.isdir())):
                raise IntegrityIssue('unsafe_entries', 'unsafe_member', 'archive contains an unsafe member type')
            if name not in remaining:
                raise ValueError('unexpected or duplicate tar member')
            remaining.remove(name)
            if manifest is not None and (member.isdir() != (manifest[name] is None) or is_link != (name in links)):
                raise ValueError('tar member type differs from receipt')
            if is_regular:
                if manifest is None:
                    regular.add(name)
                elif deep:
                    with archive.extractfile(member) as content:
                        if sha256_hex(content) != manifest[name]:
                            raise IntegrityIssue('corrupt', 'sha256_mismatch', 'archive member SHA-256 differs from receipt')
    if remaining:
        raise ValueError('tar members differ from file list')
    while chunk := stream.read(CHUNK_BYTES):
        if chunk.strip(b'\0'):
            raise ValueError('unexpected data after tar end marker')


def _check_bundle(directory, stem, files, indexed, host, nested, deep):
    payloads = files.intersection(stem + suffix for suffix in PAYLOADS)
    if len(payloads) > 1:
        raise IntegrityIssue('corrupt', 'duplicate_payload', 'multiple payloads share the same file list')
    payload, record = indexed or (next(iter(payloads), stem + '.tar.zst'), None)
    receipt = str(Path(payload).with_suffix('.sha256.json'))
    manifest = None
    try:
        with _file(directory, payload, 'archive payload') as raw:
            names = _read_listing(directory, stem + '.files.txt')
            git = None
            if nested or files.intersection(stem + suffix for suffix in SIDECARS[:2]):
                manifest, git = _read_receipt(directory, receipt, names, host, record)
            if record and (record.archive_bytes != os.fstat(raw.fileno()).st_size or record.file_count != len(names)):
                raise IntegrityIssue('corrupt', 'index_mismatch', 'payload size or member count differs from index')
            if git:
                with _file(directory, 'head.bundle', 'Git recovery bundle') as bundle:
                    if deep and sha256_hex(bundle) != git['sha256']:
                        raise IntegrityIssue('corrupt', 'sha256_mismatch', 'Git recovery bundle SHA-256 differs from receipt')
            with ExitStack() as stack:
                source = raw
                if payload.endswith('.zst'):
                    source = stack.enter_context(zstd.ZstdFile(raw))
                elif payload.endswith('.gz'):
                    source = stack.enter_context(gzip.GzipFile(fileobj=raw))
                _check_members(source, names, manifest, deep)
    except IntegrityIssue:
        raise
    except (ValueError, EOFError, OverflowError, RecursionError, tarfile.TarError, zstd.ZstdError, zlib.error):
        raise IntegrityIssue('corrupt', 'invalid_bundle', 'archive metadata or tar stream is invalid') from None
    return payload, manifest is not None


def verify(nas_root, *, host=None, deep=False, limit=None):
    if host is not None and not HOST_NAME.fullmatch(host):
        raise ValueError('host must be a valid archive host name')
    if limit is not None and limit < 1:
        raise ValueError('limit must be a positive integer')
    if os.open not in os.supports_dir_fd or not hasattr(os, 'O_NOFOLLOW'):
        raise ValueError('archive verification requires a POSIX controller')
    if nas_root is None:
        raise ValueError('archive verification requires nas_root')

    root = Path(nas_root).absolute()
    counts = dict(checked=0, healthy=0, corrupt=0, incomplete=0, unsafe_entries=0)
    issues = []
    total_issues = 0
    hashed_archives = 0

    def add(path, issue, archive_host=None):
        nonlocal total_issues
        counts[issue.category] += 1
        total_issues += 1
        if len(issues) < MAX_ISSUES:
            issues.append(dict(code=issue.code, archive='/'.join(path),
                               host=archive_host or (path[0] if len(path) > 1 else None), detail=str(issue)))

    candidates = {}
    with ExitStack() as stack:
        try:
            directory = stack.enter_context(_directory(root))
            entries = os.listdir(directory)
        except OSError:
            raise ValueError('nas_root could not be opened as a readable directory') from None
        indexed = _indexed_bundles(directory, root, host, add)
        _discover(directory, (), entries, candidates, add, host)
        ordered = sorted(candidates.keys() | (indexed or {}).keys())
        for key in ordered[:limit]:
            counts['checked'] += 1
            *parents, stem = key
            expected = (indexed or {}).get(key)
            files = candidates.get(key, set())
            label = expected[0] if expected else next(iter(sorted(files)), stem)
            try:
                with ExitStack() as branch:
                    parent = directory
                    for name in parents:
                        parent = branch.enter_context(_directory(name, parent))
                    label, has_hashes = _check_bundle(parent, stem, files, expected, parents[0], len(parents) == 3, deep)
                if expected is None and indexed is not None:
                    raise IntegrityIssue('incomplete', 'unindexed_bundle', 'archive has no active index record')
            except IntegrityIssue as issue:
                add((*parents, label), issue)
            except OSError as error:
                add((*parents, label), _file_issue(error, 'archive directory'))
            else:
                counts['healthy'] += 1
                hashed_archives += int(deep and has_hashes)

    issues.sort(key=lambda issue: (issue['archive'], issue['code']))
    return dict(status='attention' if total_issues else 'ok', deep=deep, hashed_archives=hashed_archives,
                **counts, total_archives=len(ordered), issues=issues, total_issues=total_issues,
                truncated=total_issues > len(issues))
