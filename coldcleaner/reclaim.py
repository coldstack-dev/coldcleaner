"""Reclaim configured agent data; package caches are out of scope."""
from collections import Counter
import contextlib
import gzip
import hashlib
import json
import ntpath
import os
from pathlib import Path, PurePosixPath
import random
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import shutil
from dataclasses import replace
from datetime import datetime, timezone
from urllib.parse import urlsplit
import uuid

from . import hosts, locking, protect, reclaim_probe, report, rules, scan_cache, store, version


SOURCE = Path(locking.__file__).read_text() + '\n' + Path(reclaim_probe.__file__).read_text() + '''
try:
    request = json.loads(sys.stdin.buffer.readline())
    _scanner = request.pop('_scanner', None)
    if request.get('windows_local') and request['operation'] in ('activity', 'batch', 'guard', 'manifest', 'remove', 'quarantine-purge'):
        enable_debug_privilege()
    response = main(request)
    if request['operation'] not in ('tar', 'bundle'):
        print(json.dumps(response))
except Exception as error:
    print(str(error), file=sys.stderr)
    raise SystemExit(RESTORE_EXISTS_CODE if isinstance(error, RestoreDestinationExists)
                     else 3 if isinstance(error, ValueError) else 1)
'''


@contextlib.contextmanager
def preview_engine(enabled):
    scanner = None
    if enabled:
        engine = os.environ.get('COLDCLEANER_ENGINE', 'auto')
        if engine not in ('auto', 'rust', 'python'):
            raise ValueError('COLDCLEANER_ENGINE must be auto, rust or python')
        if engine != 'python':
            binary = shutil.which(os.environ.get('COLDCLEANER_RS', 'coldcleaner-rs'))
            if binary and os.path.isabs(binary):
                scanner = (binary, engine == 'rust')
            elif engine == 'rust':
                raise ValueError('coldcleaner-rs unavailable, set COLDCLEANER_RS to an absolute executable path')
    with protect.PREVIEW_SCANNER.set(scanner):
        yield


def probe(host, operation, timeout=900, **request):
    if (protect.PREVIEW_SCANNER.get() and host.ssh is None and host.kind == 'posix'
            and operation in ('guard', 'batch', 'inventory', 'sizes', 'unlisted', 'repositories')):
        request['_scanner'] = protect.PREVIEW_SCANNER.get()
    if host.kind == 'powershell' and host.ssh is None and os.name == 'nt':
        request['windows_local'] = True
    try:
        result = hosts.python_run(host, SOURCE, dict(operation=operation, **request), timeout=timeout)
        return json.loads(result.stdout)
    except subprocess.CalledProcessError as exc:
        reason = exc.stderr.decode(errors='replace').strip() or 'host probe failed'
        raise (ValueError if exc.returncode == 3 else RuntimeError)(reason) from None


BATCH = 500
PROTECTION_BATCH = 50
GIT_BATCH = 50
PR_BATCH = 8
PR_RETRY_DELAYS = (0.5, 1)
PR_FIELDS = 'nodes{state headRefOid url headRepository{nameWithOwner}} pageInfo{hasNextPage endCursor}'
WORKTREE_MERGED_DAYS = 1
LIMIT_REACHED = 'deletion limit reached'
RUN_SECONDS = 5 * 3600
HOST_RESERVE_SECONDS = 15 * 60
DEADLINE = 'run deadline reached'
APPROVALS = 'approvals.json'
APPROVAL_NEEDED = 'APPROVAL NEEDED: approve it from a reclaim dry-run plan with coldcleaner approve'
APPROVAL_STALE = reclaim_probe.APPROVAL_STALE
APPROVAL_WINDOWS = 'APPROVAL UNAVAILABLE: Windows reports no file change time, so an approved item cannot be proven unchanged'
LOCAL_ARCHIVE_ONLY = 'local_archive_mount only supports data on the controller; the remote host cannot recheck the drive'
ITEM_ID = re.compile(r'[0-9a-f]{16}')
PLAN_KEYS = {'id', 'host', 'tier', 'path', 'bytes', 'approval', 'rule', 'reason'}
SIZE_SECONDS = 120
SIZE_BATCH = BATCH
UNLISTED_SECONDS = 30
UNLISTED_STATE = '~/.cache/coldcleaner/unlisted.json'
UNLISTED_ROWS = 20
HINTS = (
    ('agent transcripts', re.compile(r'^\.?(claude|codex|t3|cursor|gemini|aider|opencode|windsurf|antigravity)$|transcript|session')),
    ('benchmark output', re.compile(r'bench|perf|profil|results?$|runs$|outputs?$')),
    ('looks like scratch', re.compile(r'scratch|^\.?te?mp\b|tmp$|spike|playground|sandbox|^\.?trash')),
)


class DeadlineReached(Exception):
    pass


class LimitReached(ValueError):
    def __init__(self, size):
        super().__init__(LIMIT_REACHED)
        self.size = size


def describe(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        detail = (exc.stderr or b'').decode(errors='replace').strip()
        return '\n'.join(detail.splitlines()[:3])[:1000] or f'command exited with status {exc.returncode}'
    return str(exc)


def hint(path):
    name = re.split(r'[\\/]', path.rstrip('\\/'))[-1].casefold()
    return next((label for label, pattern in HINTS if pattern.search(name)), '')


GITHUB_SCP = re.compile(r'git@github\.com:(\S+)')


def github_url(url):
    if GITHUB_SCP.fullmatch(url):
        return True
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return parsed.scheme in {'https', 'ssh', 'git'} and parsed.hostname == 'github.com'


def repository(url):
    if not github_url(url):
        raise ValueError('origin must be GitHub')
    scp = GITHUB_SCP.fullmatch(url)
    value = scp[1] if scp else urlsplit(url).path.lstrip('/')
    value = value.removesuffix('.git')
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', value):
        raise ValueError('invalid GitHub repository')
    return value


def push_repository(url):
    if GITHUB_SCP.fullmatch(url):
        return repository(url)
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise ValueError('selected push remote must use GitHub over HTTPS or SSH') from None
    authority = parsed.netloc.rsplit('@', 1)[-1].lower()
    port = {'https': '443', 'ssh': '22'}.get(parsed.scheme)
    if not port or authority not in ('github.com', f'github.com:{port}'):
        raise ValueError('selected push remote must use GitHub over HTTPS or SSH')
    return repository(url)


def display_remote(url):
    if re.match(r'[A-Za-z][A-Za-z0-9+.-]*://', url):
        try:
            parsed = urlsplit(url)
            host, path = parsed.hostname, parsed.path
        except ValueError:
            return '<invalid remote URL>'
        clean = parsed._replace(netloc=parsed.netloc.rsplit('@', 1)[-1]).geturl()
    else:
        scp = re.fullmatch(r'(?:[^:/\\@\s]+@)?(\[[^\]]+\]|[^:/\\@\s]+):(.*)', url)
        if not scp:
            return url
        host, path = scp.groups()
        clean = f'{host}:{path}'
    if host and host.casefold() == 'github.com':
        try:
            return 'https://github.com/' + repository('https://github.com/' + path.lstrip('/'))
        except ValueError:
            pass
    return clean


class GitHubUnavailable(RuntimeError):
    pass


def access_denied(stderr):
    if isinstance(stderr, str):
        stderr = stderr.encode()
    message = (stderr or b'').lower()
    return any(marker in message for marker in (
        b'authentication failed', b'could not read username', b'terminal prompts disabled',
        b'permission denied (publickey', b'gh auth login', b'not logged into', b'http 401',
        b'requested url returned error: 401', b'requested url returned error: 403'))


def github_pr_query(args, repo=None):
    for delay in (*PR_RETRY_DELAYS, None):
        try:
            try:
                result = hosts.controller(args, timeout=30)
            except FileNotFoundError:
                raise GitHubUnavailable('gh not found') from None
            response = json.loads(result.stdout)
            if not isinstance(response, dict) or response.get('errors') or not isinstance(response.get('data'), dict):
                raise RuntimeError('GitHub PR inventory incomplete')
            return response['data']
        except subprocess.CalledProcessError as exc:
            if exc.returncode == 127:
                raise GitHubUnavailable('gh not found') from None
            if exc.returncode == 4 or access_denied(exc.stderr):
                raise ValueError(report.GITHUB_AUTH_HOLD) from None
            if repo and missing_repository(exc.stdout):
                raise ValueError('UNIQUE: GitHub repository not found: ' + repo) from None
            if delay is None:
                raise
        except GitHubUnavailable:
            raise
        except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
            if delay is None:
                raise RuntimeError('GitHub PR inventory incomplete: ' + str(exc)) from exc
        time.sleep(delay)


def pr_rows(page, head_repository):
    nodes = page['nodes']
    if not isinstance(nodes, list) or not isinstance(page['pageInfo']['hasNextPage'], bool):
        raise RuntimeError('GitHub PR inventory contains an invalid page')
    rows = []
    for row in nodes:
        if row['state'] not in ('OPEN', 'CLOSED', 'MERGED') or not row['url'] or not row['headRefOid']:
            raise RuntimeError('GitHub PR inventory contains an invalid pull request')
        source = row['headRepository']
        if source is not None and source['nameWithOwner'].casefold() == head_repository.casefold():
            rows.append(row)
    return rows


def deduplicate_prs(rows):
    return list({row['url']: row for row in sorted(rows, key=lambda row: row['state'] == 'OPEN')}.values())


def pull_requests(repo, branch, head=None, head_repository=None):
    owner, name = repo.split('/')
    selections = {
        'branch': 'pullRequests(headRefName:$branch,first:100,after:$branchCursor){' + PR_FIELDS + '}',
        'head': 'object(expression:$head){... on Commit{associatedPullRequests(first:100,after:$headCursor){' + PR_FIELDS + '}}}',
    }
    values = {key: value for key, value in (('branch', branch), ('head', head)) if value}
    pending = dict.fromkeys(values)
    rows = []
    while pending:
        variables = ''.join(f',${key}:String!,${key}Cursor:String' for key in pending)
        query = ('query($owner:String!,$name:String!' + variables + '){repository(owner:$owner,name:$name){'
                 'nameWithOwner parent{nameWithOwner} ' + ' '.join(selections[key] for key in pending) + '}}')
        args = ['gh', 'api', 'graphql', '-f', 'query=' + query, '-f', 'owner=' + owner,
                '-f', 'name=' + name]
        for key, cursor in pending.items():
            args += ['-f', f'{key}={values[key]}']
            if cursor:
                args += ['-f', f'{key}Cursor={cursor}']
        root = github_pr_query(args, repo)['repository']
        head_repository = head_repository or root.get('nameWithOwner') or repo
        parent = (root['parent'] or {}).get('nameWithOwner')
        following = {}
        for key in pending:
            if key == 'head' and root['object'] is None:
                continue
            page = root['pullRequests'] if key == 'branch' else root['object']['associatedPullRequests']
            rows.extend(pr_rows(page, head_repository))
            if page['pageInfo']['hasNextPage']:
                cursor = page['pageInfo']['endCursor']
                if not cursor or cursor == pending[key]:
                    raise RuntimeError('GitHub PR inventory pagination did not advance')
                following[key] = cursor
        pending = following
    if values and parent:
        rows += pull_requests(parent, branch, head, head_repository)
    if branch and head:
        return deduplicate_prs(rows)
    return rows


def pull_requests_batch(keys):
    selections = []
    for index, (repo, branch, head) in enumerate(keys):
        owner, name = map(json.dumps, repo.split('/'))
        fields = ['nameWithOwner', 'parent{nameWithOwner}']
        if branch:
            fields.append(f'pullRequests(headRefName:{json.dumps(branch)},first:10){{{PR_FIELDS}}}')
        if head:
            fields.append(f'object(expression:{json.dumps(head)}){{... on Commit{{associatedPullRequests(first:10){{{PR_FIELDS}}}}}}}')
        selections.append(f'r{index}:repository(owner:{owner},name:{name}){{{" ".join(fields)}}}')
    data = github_pr_query(['gh', 'api', 'graphql', '-f', 'query={' + ' '.join(selections) + '}'])
    complete = {}
    for index, key in enumerate(keys):
        repo, branch, head = key
        root = data[f'r{index}']
        if not root or root['parent']:
            continue
        pages = [root['pullRequests']] if branch else []
        if head and root['object'] is not None:
            pages.append(root['object']['associatedPullRequests'])
        if all(page['pageInfo']['hasNextPage'] is False for page in pages):
            rows = [row for page in pages for row in pr_rows(page, root.get('nameWithOwner') or repo)]
            complete[key] = deduplicate_prs(rows) if branch and head else rows
    return complete


def missing_repository(stdout):
    try:
        errors = json.loads(stdout or b'{}').get('errors') or []
    except ValueError:
        return False
    return bool(errors) and all(error.get('type') == 'NOT_FOUND' and error.get('path') == ['repository'] for error in errors)


def published_main(listing):
    return reclaim_probe.default_branch(dict(reversed(line.split()) for line in listing.splitlines() if len(line.split()) == 2))


def merged_on_github(repo, head, main):
    if not main or not all(re.fullmatch('[0-9a-f]{40}', sha) for sha in (main, head)):
        return False
    try:
        result = hosts.controller(['gh', 'api', f'repos/{repo}/compare/{main}...{head}', '--jq', '.status'])
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False
    return result.stdout.decode().strip() in ('behind', 'identical')


def completion(state, prs):
    if state['dirty'] or state['stashes']:
        return 'IN USE: uncommitted work or stashes'
    if any(row['state'] == 'OPEN' for row in prs):
        return 'IN USE: open pull request'
    if not state['published']:
        return 'UNIQUE: unpushed commits or incomplete origin proof'
    if not state['merged'] and not state.get('squashed') and not any(
            row['state'] in ('CLOSED', 'MERGED') and row['headRefOid'] == state['head'] for row in prs):
        return 'IN USE: work is neither merged nor closed at this head'
    return ''


ABANDONED_HOLDS = ('IN USE: uncommitted work or stashes', 'UNIQUE: unpushed commits or incomplete origin proof',
                   'IN USE: work is neither merged nor closed at this head')


def abandoned_work(state, prs, agent=False, cold=False):
    supported = state.get('index_digest') and state['head'] if cold else not state['index_only']
    return (completion(state, prs) in ABANDONED_HOLDS and (agent or not state['shared_stash']) and supported
            and not any(row['state'] == 'OPEN' for row in prs))


def git_state(host, path):
    context = probe(host, 'context', path=path)
    module = ntpath if host.kind == 'powershell' else os.path
    if context is None or module.normcase(module.normpath(context)) != module.normcase(module.normpath(path)):
        return None
    state = probe(host, 'repo', path=path)
    return state if state['worktree'] else None


def check_bundle(destination, head, reflog=(), index_digest=None, index_tree=None):
    expected = [head + ' HEAD', *(c + ' ' + reclaim_probe.reflog_ref(c) for c in reflog)]
    with tempfile.TemporaryDirectory(prefix='coldcleaner-verify-') as verifier:
        subprocess.run(['git', 'init', '--bare', '--object-format=' + reclaim_probe.object_format(head), verifier], check=True, capture_output=True)
        subprocess.run(['git', '-C', verifier, 'bundle', 'verify', str(destination)], check=True, capture_output=True)
        if index_digest:
            if not index_tree or not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', index_tree):
                raise ValueError('missing Git recovery index tree')
            expected.append(index_tree + ' ' + reclaim_probe.INDEX_REF)
            reclaim_probe.git(verifier, 'bundle', 'unbundle', str(destination))
            reclaim_probe.git(verifier, 'read-tree', index_tree)
            reclaim_probe.check_index(verifier, index_digest)
            reclaim_probe.git(verifier, 'fsck', '--strict', '--no-dangling', head, index_tree, *reflog)
    heads = subprocess.run(['git', 'bundle', 'list-heads', str(destination)], check=True, capture_output=True, text=True).stdout.strip()
    if sorted(heads.splitlines()) != sorted(expected):
        raise ValueError('Git recovery bundle head differs')


def preserve_git(host, path, directory, state):
    destination = directory / 'head.bundle'
    with tempfile.TemporaryFile() as errors:
        process = hosts.python_stream(host, SOURCE, dict(operation='bundle', path=path, reflog=state['reflog'],
                                                        index_digest=state.get('index_digest')), stderr=errors)
        try:
            try:
                metadata = json.loads(process.stdout.readline())
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError('Git recovery bundle unavailable: missing or invalid metadata') from exc
            if not isinstance(metadata, dict) or not isinstance(metadata.get('sha256'), str):
                raise ValueError('Git recovery bundle unavailable: missing SHA-256')
            digest = hashlib.sha256()
            with destination.open('xb') as output:
                for chunk in iter(lambda: process.stdout.read(1024 * 1024), b''):
                    output.write(chunk); digest.update(chunk)
                output.flush(); os.fsync(output.fileno())
            if process.wait() or digest.hexdigest() != metadata['sha256']:
                raise RuntimeError('Git recovery bundle transfer failed')
            if destination.stat().st_size == 0:
                raise ValueError('Git recovery bundle unavailable: empty bundle')
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.terminate(); process.wait()
    destination.chmod(0o600)
    with destination.open('rb') as stream:
        if reclaim_probe.sha256_hex(stream) != metadata['sha256']:
            raise RuntimeError('NAS Git recovery bundle SHA-256 mismatch')
    check_bundle(destination, state['head'], state['reflog'], state.get('index_digest'), metadata.get('index_tree'))
    if state.get('index_digest'):
        metadata['index_digest'] = state['index_digest']
    return dict(head=state['head'], branch=state['branch'], remote=display_remote(state['remote']),
                reflog=state['reflog'], **metadata)


@contextlib.contextmanager
def archive_stream(archive_path):
    if os.name == 'nt':
        from compression import zstd

        try:
            with zstd.open(archive_path) as stream:
                yield stream
                while stream.read(1024 * 1024):
                    pass
        except zstd.ZstdError as exc:
            raise OSError('zstd could not decompress the archive') from exc
        return
    with tempfile.TemporaryFile() as errors:
        decompressor = subprocess.Popen(['zstd', '-dc', '--', str(archive_path)], stdout=subprocess.PIPE, stderr=errors)
        try:
            yield decompressor.stdout
            while decompressor.stdout.read(1024 * 1024):
                pass
            if decompressor.wait():
                raise OSError('zstd could not decompress the archive')
        finally:
            decompressor.stdout.close()
            if decompressor.poll() is None:
                decompressor.terminate(); decompressor.wait()


def read_archive(archive_path):
    found = {}
    try:
        with archive_stream(archive_path) as stream, tarfile.open(fileobj=stream, mode='r|', stream=True) as archive:
            for member in archive:
                if member.issym() and member.name not in found:
                    found[member.name] = dict(link=member.linkname)
                    continue
                if member.name in found or not (member.isdir() or member.isfile()):
                    raise ValueError('unexpected archive member')
                found[member.name.rstrip('/')] = (reclaim_probe.sha256_hex(archive.extractfile(member))
                                                  if member.isfile() else None)
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise RuntimeError('NAS archive test-read failed') from exc
    return found


ATTEMPT = 'attempt.creating'
PENDING = '.attempts'


def retire_attempts(root, records):
    pending = root / PENDING
    entries = list(pending.iterdir()) if pending.is_dir() else []
    if not entries:
        return
    indexed = {store._archive_path(root, record).parent.resolve() for record in records}
    for entry in entries:
        parts = entry.name.split('+')
        if (len(parts) != 3 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', parts[0])
                or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', parts[1]) or not re.fullmatch(r'[0-9a-f]{32}', parts[2])):
            raise RuntimeError(f'unexpected NAS attempt entry {entry}')
        directory = root.joinpath(*parts)
        marker = directory / ATTEMPT
        if directory.resolve() not in indexed and marker.is_file():
            for item in directory.iterdir():
                if item != marker:
                    item.unlink()
            marker.unlink()
            directory.rmdir()
        entry.unlink()


def git_identity(git):
    return git and (git['head'], git['branch'], display_remote(git['remote']), tuple(git.get('reflog') or ()),
                    git.get('index_digest'))


def _load_archive_receipt(receipt):
    saved = json.loads(receipt.read_text(encoding='utf-8'))
    if not isinstance(saved, dict) or 'manifest' not in saved:
        raise ValueError('archive receipt missing manifest')
    return saved


def stored_copy(host, path, root, records, initial, git, *, verify_copy=True, cache=None):
    active_cache = None if verify_copy else (cache if cache is not None else scan_cache.current())
    for record in reversed(records):
        if record.status != 'stored' or record.host != host.name or record.source_path != path:
            continue
        final = store._archive_path(root, record)
        receipt = final.with_suffix('.sha256.json')
        if not receipt.is_file() or not final.is_file() or final.stat().st_size != record.archive_bytes:
            continue
        try:
            saved = (active_cache.read_receipt(root, receipt, _load_archive_receipt)
                     if active_cache is not None else _load_archive_receipt(receipt))
            same = (saved.get('host'), saved.get('source'), saved.get('distro'), saved['manifest'], saved.get('security'),
                    git_identity(saved.get('git'))) == \
                (host.name, path, host.distro, initial['manifest'], initial['security'], git_identity(git))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise RuntimeError(f'unreadable archive receipt {receipt}') from exc
        if not same:
            continue
        if git:
            bundle = final.parent / 'head.bundle'
            with bundle.open('rb') as stream:
                if reclaim_probe.sha256_hex(stream) != saved['git'].get('sha256'):
                    raise RuntimeError('Git recovery bundle SHA-256 mismatch')
            check_bundle(bundle, git['head'], git['reflog'], git.get('index_digest'), saved['git'].get('index_tree'))
        if (initial.get('cold') or initial.get('rebuild')) and not saved.get('archive_sha256'):
            continue
        found = read_archive(final) if verify_copy else initial['manifest']
        if found != initial['manifest']:
            raise RuntimeError('NAS contents differ from source SHA-256 manifest')
        listing = store._manifest_path(final)
        names = ''.join(name + '\n' for name in found)
        if not listing.is_file() or listing.read_text() != names:
            listing.write_text(names)
            listing.chmod(0o600)
        if initial.get('cold') or initial.get('rebuild'):
            return replace(record, receipt_sha256=hashlib.sha256(json.dumps(saved, sort_keys=True).encode()).hexdigest())
        return record
    return None


def compressor(path):
    if os.name != 'nt':
        return ['zstd', '-T2', '-3', '-o', str(path)]
    source = """
import shutil, sys
from compression import zstd
with zstd.open(sys.argv[1], 'xb', level=3) as output:
    shutil.copyfileobj(sys.stdin.buffer, output)
"""
    return [sys.executable, '-c', source, str(path)]


def copy(host, path, root, records, initial, git, *, verify_copy=True):
    if shutil.disk_usage(root).free < 2 * initial['logical_bytes'] + len(initial['manifest']) * 1024:
        raise ValueError('NAS has insufficient free space for a complete verified copy')
    ident = uuid.uuid4().hex
    day = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    directory = root / host.name / day / ident
    pending = root / PENDING / '+'.join((host.name, day, ident))
    pending.parent.mkdir(parents=True, exist_ok=True)
    store._sync_directory(root)
    pending.touch()
    store._sync_directory(pending.parent)
    directory.mkdir(parents=True, mode=0o700)
    (directory / ATTEMPT).touch()
    store._sync_directory(directory)
    git_recovery = git and preserve_git(host, path, directory, git)
    final = directory / (ident + '.tar.zst')
    partial = final.with_suffix('.partial')
    receipt = final.with_suffix('.sha256.json')
    manifest_path = store._manifest_path(final)
    members = dict(members=list(initial['manifest'])) if initial.get('agent') or initial.get('rebuild') else {}
    store._pipe(lambda errors: hosts.python_stream(host, SOURCE, dict(operation='tar', path=path, **members), stderr=errors),
                lambda source, errors: subprocess.Popen(compressor(partial), stdin=source, stderr=errors))
    verified = initial.get('cold') or initial.get('rebuild')
    identity = reclaim_probe.archive_identity(partial.lstat()) if verified else None
    found = read_archive(partial) if verify_copy else initial['manifest']
    if found != initial['manifest']:
        raise RuntimeError('NAS contents differ from source SHA-256 manifest')
    extra = {}
    with partial.open('r+b') as stream:
        os.fsync(stream.fileno())
        if verified:
            extra['archive_sha256'] = reclaim_probe.sha256_hex(stream)
            if identity != reclaim_probe.archive_identity(os.fstat(stream.fileno())) or identity != reclaim_probe.archive_identity(partial.lstat()):
                raise ValueError('archive changed during verification')
    store._publish(partial, final)
    final.chmod(0o600)
    encoded = json.dumps(dict(host=host.name, distro=host.distro, source=path,
                              manifest=found, security=initial['security'], git=git_recovery, **extra), sort_keys=True).encode()
    receipt.write_bytes(encoded)
    manifest_path.write_text(''.join(name + '\n' for name in found))
    for path_to_sync in (receipt, manifest_path):
        path_to_sync.chmod(0o600)
        with path_to_sync.open('r+b') as stream:
            os.fsync(stream.fileno())
    store._sync_directory(directory)
    record = store.Record(ident, datetime.now(timezone.utc).isoformat(), host.name, path,
                          str(final), initial['bytes'], final.stat().st_size,
                          len(found), 'stored', receipt_sha256=hashlib.sha256(encoded).hexdigest() if verified else None)
    store._write_index(root, [*records, record])
    (directory / ATTEMPT).unlink()
    pending.unlink()
    return record


def preserve(host, path, root, before_remove, reflog=(), deadline=None, *, verify_copy=True, agent=False, cache=None,
             index_digest=None, rebuild=False):
    options = dict(agent=True) if agent else {}
    if index_digest or rebuild:
        if not verify_copy or host.ssh is not None or host.kind != 'posix':
            raise ValueError('agent archives require local POSIX verification')
        options.update(cold=bool(index_digest), rebuild=rebuild)
    initial = probe(host, 'manifest', path=path, **options)
    initial.update(options)
    root = Path(root)
    with store._index_lock(root, deadline):
        records = store._read_index(root, use_cache=False)
        retire_attempts(root, records)
        git = git_state(host, path)
        if index_digest and (not agent or not git or git.get('index_digest') != index_digest):
            raise ValueError('Git index changed before archive')
        if reflog and not git:
            raise ValueError('reflog history needs a Git worktree to bundle')
        if git:
            git['reflog'] = list(reflog)
            if not index_digest:
                git.pop('index_digest', None)
        record = (stored_copy(host, path, root, records, initial, git, verify_copy=verify_copy,
                              cache=None if verify_copy else cache)
                  or copy(host, path, root, records, initial, git, verify_copy=verify_copy))
    before_remove()
    final = store._archive_path(root, record)
    if not final.is_file() or final.stat().st_size != record.archive_bytes:
        raise ValueError('verified archive is no longer present')
    current = probe(host, 'manifest', path=path, **options)
    if current['manifest'] != initial['manifest'] or current['security'] != initial['security']:
        raise ValueError('source changed after verified NAS copy')
    return record, initial['manifest'], initial['security']


def send_restore(host, request, path, compressed, workdir):
    python = 'python3'
    options = {}
    source = 'import os,signal,sys;from pathlib import Path;signal.signal(signal.SIGPIPE,signal.SIG_DFL);sys.stdout.buffer.write(Path(sys.argv[1]).read_bytes());sys.stdout.buffer.flush();args=["zstd","-dc","--",sys.argv[2]] if sys.argv[3]=="True" else ["cat","--",sys.argv[2]];os.execvp(args[0],args)'
    if os.name == 'nt':
        python = sys.executable
        options['delete_on_close'] = False
        source = """
import shutil, sys
with open(sys.argv[1], 'rb') as header:
    shutil.copyfileobj(header, sys.stdout.buffer)
sys.stdout.buffer.flush()
if sys.argv[3] == 'True':
    from compression.zstd import open as open_archive
else:
    open_archive = open
with open_archive(sys.argv[2], 'rb') as archive:
    shutil.copyfileobj(archive, sys.stdout.buffer)
"""
    with tempfile.NamedTemporaryFile(dir=workdir, prefix='.restore-', mode='wb', **options) as header:
        header.write(hosts.python_payload(SOURCE, request))
        header.flush()
        store._pipe(lambda errors: subprocess.Popen([python, '-c', source, header.name, str(path), str(compressed)],
                                                   stdout=subprocess.PIPE, stderr=errors),
                    lambda source, errors: hosts.python_sink(host, stdin=source, stderr=errors))


def restore_receipt(record, archive_path):
    saved = json.loads(archive_path.with_suffix('.sha256.json').read_text())
    if saved['host'] != record.host or saved['source'] != record.source_path:
        raise ValueError('archive receipt identity mismatch')
    recovery = saved.get('git')
    if 'archive_sha256' in saved:
        reclaim_probe.verify_payload(archive_path, saved)
        if recovery or (archive_path.parent / 'head.bundle').exists():
            if not recovery or not recovery.get('index_digest') or not recovery.get('index_tree'):
                raise ValueError('missing Git recovery index metadata')
    elif recovery and recovery.get('index_digest'):
        raise ValueError('missing verified archive digest')
    return saved


def restore_archive(host, record, archive_path, *, to=None, member=None):
    saved = restore_receipt(record, archive_path)
    if saved['host'] != host.name:
        raise ValueError('archive receipt identity mismatch')
    if saved.get('distro'):
        host = hosts.Host(host.name, 'wsl-maintenance', host.ssh, saved['distro'])
    request = dict(operation='restore', path=to if to is not None else record.source_path,
                   manifest=saved['manifest'], security=saved.get('security', {}), member=member)
    if 'archive_sha256' in saved:
        request['exclusive'] = True
    def transfer(request, path, compressed):
        try:
            send_restore(host, request, path, compressed, archive_path.parent)
        except store.StreamError as error:
            if error.consumer != reclaim_probe.RESTORE_EXISTS_CODE:
                raise
            message = reclaim_probe.RESTORE_EXISTS
            if error.producer not in ((0,) if os.name == 'nt' else (0, -signal.SIGPIPE)):
                detail = error.stderr.replace(message, '').strip() or 'no error output'
                message += (f'\nThe archive reader also failed (exit {error.producer}). '
                            f'This may be a separate problem with the archive: {detail}')
            raise RuntimeError(message) from None
    recovery = saved.get('git') if member is None else None
    if recovery and not (archive_path.parent / 'head.bundle').is_file():
        raise ValueError('Git recovery bundle is missing')
    if recovery:
        destination = request['path']
        staging = probe(host, 'restore-stage', path=destination)
        module = ntpath if host.kind == 'powershell' else os.path
        request['path'] = module.join(staging, 'tree')
        try:
            transfer(request, archive_path, True)
            transfer(dict(operation='restore-git', path=request['path'], **recovery), archive_path.parent / 'head.bundle', False)
            probe(host, 'restore-publish', path=request['path'], to=destination, exclusive=request.get('exclusive', False))
        finally:
            probe(host, 'restore-cleanup', path=staging)
    else:
        transfer(request, archive_path, True)


DRILL_LOG = 'restore-drill.jsonl'


def extracted_bytes(archive_path):
    with archive_stream(archive_path) as stream, tarfile.open(fileobj=stream, mode='r|', stream=True) as archive:
        return sum(member.size for member in archive)


def drill_candidate(root, scratch):
    free = shutil.disk_usage(scratch).free
    records = [record for record in store._read_index(root) if record.status == 'stored']
    for record in random.sample(records, len(records)):
        archive_path = store._archive_path(root, record)
        if 2 * record.original_bytes >= free or not archive_path.with_suffix('.sha256.json').is_file():
            continue
        try:
            fits = 2 * extracted_bytes(archive_path) < free
        except (OSError, EOFError, tarfile.TarError) as exc:
            return record, archive_path, f'archive unreadable before restore: {exc}'
        if fits:
            return record, archive_path, None
    raise LookupError(f'no stored archive with a SHA-256 receipt fits in {scratch}')


def unlock_tree(path):
    for directory, names, files in os.walk(path):
        for name in names:
            path = os.path.join(directory, name)
            if not os.path.islink(path):
                os.chmod(path, 0o700)
        for name in files:
            path = os.path.join(directory, name)
            if not os.path.islink(path):
                os.chmod(path, 0o600)


def restored_digests(target, root):
    if target.is_file():
        with target.open('rb') as stream:
            return {root: reclaim_probe.sha256_hex(stream)}
    found = {}
    for directory, names, files in os.walk(target):
        base = PurePosixPath(root, Path(directory).relative_to(target).as_posix())
        found[str(base)] = None
        for name in [*files, *(name for name in names if (Path(directory) / name).is_symlink())]:
            path = Path(directory) / name
            if path.is_symlink():
                found[str(base / name)] = dict(link=os.readlink(path))
                continue
            with path.open('rb') as stream:
                found[str(base / name)] = reclaim_probe.sha256_hex(stream)
    return found


def check_restore(record, archive_path, scratch):
    saved = restore_receipt(record, archive_path)
    expected = saved['manifest']
    listing = store._manifest_path(archive_path).read_text(encoding='utf-8').splitlines()
    root = PurePosixPath(next(iter(expected))).parts[0]
    work = Path(tempfile.mkdtemp(dir=scratch, prefix='restore-drill-'))
    try:
        target = work / root
        local = hosts.Host('local', 'powershell') if os.name == 'nt' else hosts.LOCAL
        send_restore(local, dict(operation='restore', path=str(target), manifest=expected, security={}, member=None),
                     archive_path, True, work)
        unlock_tree(work)
        found = restored_digests(target, root)
        if sorted(found) != sorted(listing):
            raise ValueError('restored paths differ from .files.txt')
        if found != expected:
            raise ValueError('restored SHA-256s differ from the archive receipt')
        if saved.get('git'):
            send_restore(local, dict(operation='restore-git', path=str(target), **saved['git']),
                         archive_path.parent / 'head.bundle', False, work)
    finally:
        unlock_tree(work)
        shutil.rmtree(work)


def drill(nas_root, report_dir, scratch):
    scratch = Path(scratch).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    record, archive_path, problem = drill_candidate(Path(nas_root), scratch)
    try:
        if problem:
            raise RuntimeError(problem)
        check_restore(record, archive_path, scratch)
        row = dict(result='pass', reason=None)
    except Exception as exc:
        row = dict(result='fail', reason=' '.join(str(exc).split())[:500] or type(exc).__name__)
    row = dict(at=datetime.now(timezone.utc).isoformat(), host=record.host, id=record.id,
               archive=str(archive_path), **row)
    log = Path(report_dir) / DRILL_LOG
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(row, sort_keys=True) + '\n')
    return row


def filesystem_types(path):
    target = Path(path).resolve(strict=True)
    if sys.platform == 'darwin':
        output = subprocess.run(['/sbin/mount'], capture_output=True, text=True, check=True, timeout=30).stdout
        mounts = [(Path(match[1]), match[2]) for line in output.splitlines()
                  if (match := re.fullmatch(r'.+? on (/.*) \((\w+)(?:, .*)?\)', line))]
    else:
        mounts = []
        for line in Path('/proc/self/mountinfo').read_text().splitlines():
            fields, kind = line.split(' - ', 1)
            point = re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields.split()[4])
            mounts.append((Path(point), kind.split()[0]))
    covering = [(point, kind) for point, kind in mounts if target.is_relative_to(point)]
    if not covering:
        raise RuntimeError(f'cannot identify the filesystem for {path}')
    closest = max((point for point, _ in covering), key=lambda point: len(point.parts))
    return {kind for point, kind in covering if point == closest}


def check_local_archive(root, mount, source=None):
    if not os.path.ismount(mount):
        raise RuntimeError(f'archive drive is not mounted at {mount}')
    drive = os.stat(mount).st_dev
    destination = Path(root).resolve()
    while not destination.exists():
        destination = destination.parent
    if os.stat(destination).st_dev != drive:
        raise RuntimeError(f'archive folder {root} is not on the drive mounted at {mount}')
    if drive == os.stat('/').st_dev:
        raise RuntimeError(f'archive drive at {mount} is on the same filesystem as /')
    if filesystem_types(mount) & {'tmpfs', 'ramfs', 'devtmpfs'}:
        raise RuntimeError(f'archive drive at {mount} is memory-backed and will not survive a reboot')
    if source is not None and drive == os.stat(source).st_dev:
        raise RuntimeError(f'archive drive at {mount} is on the same filesystem as the data being removed')
    return drive


def check_nas(root, mount=None, source=None):
    if os.name == 'nt':
        target = Path(root).resolve(strict=True)
        if mount or not target.anchor.startswith('\\\\') or target.anchor.startswith(('\\\\?\\', '\\\\.\\')) or not target.is_dir():
            raise RuntimeError('Windows archives require a mounted SMB share addressed by UNC path')
        device = target.stat().st_dev
        if source is not None and os.stat(source).st_dev == device:
            raise RuntimeError('archive share is on the same filesystem as the data being removed')
        return target.anchor.casefold(), device
    if mount:
        return check_local_archive(root, mount, source)
    filesystems = filesystem_types(root)
    allowed = {'nfs', 'nfs4', 'cifs', 'smb3', 'smbfs'}
    if not filesystems & allowed or filesystems - allowed - {'autofs'}:
        raise RuntimeError('archive target is not a mounted NAS filesystem')


def retention(path, days):
    normalized = path.replace('\\', '/').casefold()
    if normalized.startswith(('/tmp/', '/var/tmp/')) or '/appdata/local/temp/' in normalized or '/windows/temp/' in normalized:
        return max(7, days)
    return days


def package_cache(path, *, home=None):
    return reclaim_probe.package_cache(path, home=home)


def blocked(reason):
    if reason:
        if 'incomplete' in reason or 'unavailable' in reason or 'timed out' in reason:
            raise RuntimeError(reason)
        raise ValueError(reason)


def rotate_actions(live, now):
    data = live.read_bytes()
    packed = live.with_name(f'reclaim-actions-{now:%Y%m%dT%H%M%S%fZ}.jsonl.gz')
    partial = packed.with_name(packed.name + '.partial')
    with partial.open('xb') as stream:
        stream.write(gzip.compress(data))
        stream.flush(); os.fsync(stream.fileno())
    if gzip.decompress(partial.read_bytes()) != data:
        raise ValueError(f'rotated actions log {partial} does not read back')
    os.link(partial, packed)
    partial.unlink()
    live.unlink()


def append_action(directory, row, limit_mb, now):
    append_actions(directory, [(row, now)], limit_mb)


def append_actions(directory, rows, limit_mb):
    live = directory / 'reclaim-actions.jsonl'
    size = live.stat().st_size if live.exists() else 0
    stream = None
    try:
        for row, now in rows:
            line = json.dumps(row) + '\n'
            if size and size + len(line) > limit_mb * 1024 * 1024:
                if stream:
                    stream.close()
                    stream = None
                rotate_actions(live, now)
                size = 0
            if stream is None:
                stream = live.open('a', newline='\n')
            stream.write(line)
            size += len(line)
        if stream:
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if stream:
            stream.close()


def linked_outside(info):
    return {'linked_outside': info['linked_outside']} if info['linked_outside']['files'] else {}


def item_id(host, tier, path, info, head=None):
    key = [host, tier, path, head, info['digest']]
    return hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16]


@contextlib.contextmanager
def approvals(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / APPROVALS
    with (directory / 'approvals.lock').open('a') as lock:
        locking.lock(lock)
        found = json.loads(path.read_text()) if path.exists() else {}
        if not isinstance(found, dict) or not all(ITEM_ID.fullmatch(key) and isinstance(row, dict) for key, row in found.items()):
            raise ValueError(f'{path} is not a map of approved item IDs')
        before = json.dumps(found, sort_keys=True)
        yield found
        if json.dumps(found, sort_keys=True) != before:
            partial = path.with_name(path.name + '.partial')
            with partial.open('w') as stream:
                stream.write(json.dumps(found, indent=1, sort_keys=True))
                stream.flush(); os.fsync(stream.fileno())
            partial.replace(path)


def write_plan(path, reports, rules_sha256):
    items = [dict(id=row['id'], host=entry.name, tier=row['tier'], path=row['path'], bytes=row['bytes'],
                  approval=row['approval'], rule=row['rule'], reason=row['reason'])
             for entry in reports for row in entry.actions if 'id' in row]
    Path(path).write_text(json.dumps(dict(rules_sha256=rules_sha256, items=items), indent=1))
    return path


def valid_plan_items(items):
    return isinstance(items, list) and all(
        isinstance(item, dict) and set(item) == PLAN_KEYS and isinstance(item['id'], str) and ITEM_ID.fullmatch(item['id'])
        and item['tier'] in rules.ALL_TIERS and type(item['bytes']) is int and type(item['approval']) is bool
        and all(isinstance(item[key], str) for key in ('host', 'path', 'rule', 'reason')) for item in items)


def read_plan(plan, rules_sha256=None):
    data = json.loads(Path(plan).read_text())
    items = data.get('items') if isinstance(data, dict) else None
    if not valid_plan_items(items):
        raise ValueError(f'{plan} is not a reclaim dry-run plan')
    if rules_sha256 is not None and data.get('rules_sha256') != rules_sha256:
        raise ValueError('reclaim plan does not match the current rules')
    if len({item['id'] for item in items}) != len(items):
        raise ValueError('reclaim plan contains duplicate IDs')
    return items


def approve(directory, plan, ids, *, expected=None, rules_sha256=None):
    with approvals(directory) as found:
        items = read_plan(plan, rules_sha256)
        items = {item['id']: item for item in items}
        if expected is not None and items.get(expected['id']) != expected:
            raise ValueError('reclaim plan item changed during review')
        if 'all' in ids and len(ids) > 1:
            raise ValueError('approve takes item IDs or all, not both')
        chosen = list(items) if ids == ['all'] else list(dict.fromkeys(ids))
        unknown = [ident for ident in chosen if ident not in items]
        if unknown:
            raise ValueError(f'not in plan {plan}: ' + ', '.join(unknown))
        at = datetime.now(timezone.utc).isoformat()
        for ident in chosen:
            found[ident] = dict(host=items[ident]['host'], tier=items[ident]['tier'], path=items[ident]['path'],
                                plan=str(Path(plan).resolve()), approved_at=at)
    from . import fleet
    try:
        fleet.event(directory, approvals=len(chosen))
    except OSError as exc:
        print(f'coldcleaner: approval saved; storage time not recorded: {exc}', file=sys.stderr)
    return chosen


class Reclaimer:
    def __init__(self, host, config, apply, protection, report):
        self.host, self.config, self.apply = host, config, apply
        self.protection, self.report = protection, report
        self.rules = config['hosts'].get(host.name, {})
        if self.rules.get('report_only'):
            self.rules = dict(self.rules, protected=rules.protected_paths(self.rules))
        if isinstance(self.protection, protect.Protection):
            self.protection.broad_paths.update(self.rules.get('shared_roots', []))
        self.listings = {}; self.prs = {}; self.merges = {}
        self.checked = {}; self.activity = None; self.prefetched = {}; self.unsized = []
        self.measured = {}
        self.linked_repos = set()
        self.code = version.revision()
        self.removed = 0; self.removed_bytes = 0; self.limit_reached = False
        self.discovered = []; self.discovery = None
        self.deadline = None
        self.github = not config.get('no_gh')
        if not self.github:
            self.local_proof_note('--no-gh')

    def local_proof_note(self, why):
        self.report.notes.append(f'Pull requests not checked ({why}): only checkouts whose head is an ancestor of the published '
                                 'default branch qualify, by local Git ancestry; closed, squash-merged and abandoned work stays held.')

    def pull_requests(self, *key):
        if self.github:
            try:
                return pull_requests(*key)
            except GitHubUnavailable:
                self.github = False
                self.local_proof_note('GitHub CLI gh not found')
        return None

    def inventory(self):
        left = UNLISTED_SECONDS + 60 if self.deadline is None else max(1, self.deadline - time.monotonic())
        found = probe(self.host, 'inventory', patterns=self.rules['report_only'],
                      seconds=max(0, min(UNLISTED_SECONDS, left - 60)), timeout=min(UNLISTED_SECONDS + 60, left))
        for row in found['rows']:
            self.log('inventory', row['path'], 'report only', row['bytes'], 'Owner-managed state. Review with its owner.',
                     record=False, rule=self.rule('report_only', row['pattern']), idle_days=None, complete=row['complete'])
        if not found['complete']:
            self.report.errors.append('Report-only inventory incomplete. Check links, permissions and time limits. Sizes are lower bounds.')

    def preview_policy(self):
        rows = [row for row in self.report.actions if report.would_free(row) and row['tier'] != 'rebuild']
        if not rows:
            return
        left = 60 if self.deadline is None else max(1, self.deadline - time.monotonic())
        try:
            checked = probe(self.host, 'preview-policy', paths=[(row['path'], row['tier'] != 'archive') for row in rows],
                            timeout=min(60, left))
            if not isinstance(checked, list) or len(checked) != len(rows) or any(type(flag) is not bool for flag in checked):
                raise ValueError('incomplete local policy response')
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            for row in rows:
                row['local_policy'] = 'unknown'
            return
        for row, match in zip(rows, checked):
            row['local_policy'] = 'matched' if match else 'outside'

    def unlisted(self):
        try:
            left = UNLISTED_SECONDS + 60 if self.deadline is None else max(1, self.deadline - time.monotonic())
            seconds = max(0, min(UNLISTED_SECONDS, left - 60))
            found = probe(self.host, 'unlisted', roots=[*self.rules.get('roots', []), '~'],
                          covered=rules.archive_patterns(self.rules) + self.rules.get('report_only', []),
                          state=UNLISTED_STATE, save=self.apply,
                          skip=self.discovered, seconds=seconds, timeout=min(seconds + 60, left))
        except Exception as exc:
            self.report.notes.append(f'Large unlisted folder scan unavailable: {exc}')
            self.report.unlisted_complete = False
            return
        rows = sorted(found['rows'], key=lambda row: row['bytes'], reverse=True)[:UNLISTED_ROWS]
        self.report.unlisted = [dict(row, hint=hint(row['path'])) for row in rows]
        self.report.unlisted_complete = found['complete']
        self.report.grew = found.get('grew', [])[:UNLISTED_ROWS]
        self.report.notes.extend(found.get('notes', []))

    def check_deadline(self, progress):
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise DeadlineReached(f'{DEADLINE} {progress}; the rest waits for the next run')

    def limit(self, key):
        return self.rules.get(key, self.config.get(key, rules.LIMIT_KEYS[key]))

    def budget(self, size, reserve=True, *, skip_oversized=False):
        if self.limit_reached or self.removed + 1 > self.limit('max_items_per_run'):
            self.limit_reached = True
            raise LimitReached(size)
        if self.removed_bytes + size > self.limit('max_gib_per_run') * 1024**3:
            self.limit_reached = not skip_oversized
            raise LimitReached(size)
        if reserve:
            self.removed += 1
            self.removed_bytes += size

    def copy_source(self, path, recheck, reflog=(), agent=False, *, index_digest=None, rebuild=False):
        if (index_digest or rebuild) and (self.config.get('archive_before_delete') == 'off'
                                         or self.config.get('backup_copy_check') == 'off'):
            raise ValueError('agent cleanup requires a verified archive')
        if self.config.get('archive_before_delete', 'on') == 'off':
            if reflog:
                raise ValueError('unpublished reflog history requires archive_before_delete')
            initial = probe(self.host, 'manifest', path=path)
            recheck()
            return None, initial['manifest'], initial['security'], None
        drive = self.archive_target(path)
        options = {} if self.config.get('backup_copy_check', 'on') != 'off' else dict(verify_copy=False)
        if agent:
            options['agent'] = True
        if index_digest or rebuild:
            options.update(index_digest=index_digest, rebuild=rebuild)
        saved, manifest, security = preserve(self.host, path, self.config['nas_root'],
                                             lambda: (recheck(), self.archive_target(path, drive)),
                                             reflog, self.deadline, **options)
        return saved, manifest, security, drive

    def waiting_days(self, path, days):
        if 'wait_period_days' in self.config:
            return self.config['wait_period_days']
        return days

    def archive_target(self, path, expected=None):
        if self.config.get('local_archive_mount') and self.host.ssh is not None:
            raise RuntimeError(LOCAL_ARCHIVE_ONLY)
        drive = check_nas(self.config['nas_root'], self.config.get('local_archive_mount'), path if self.host.ssh is None else None)
        if expected is not None and drive != expected:
            raise RuntimeError('archive drive changed while the copy was being made')
        return drive

    def keep(self, record):
        if record and self.host.ssh is None:
            return dict(file=record.archive_path, bytes=record.archive_bytes, mount=self.config.get('local_archive_mount'),
                        receipt_sha256=record.receipt_sha256)

    def archive_present(self, path, drive, record):
        self.archive_target(path, drive)
        final = Path(record.archive_path)
        if not final.is_file() or final.stat().st_size != record.archive_bytes:
            raise ValueError('verified archive is no longer present')

    def archive_days(self, patterns, path):
        days = [rules.archive_entry(self.rules, pattern)['days'] for pattern in patterns]
        return self.waiting_days(path, retention(path, max(self.config['archive_idle_days'] if value is None else value for value in days)))

    def gated(self, tier, patterns=()):
        return self.config.get('approved_only', False) or tier in ('clone', 'rebuild', *rules.AGENT_TIERS) or tier in self.config.get('approval', []) or any(
            rules.archive_entry(self.rules, pattern)['approval'] for pattern in patterns)

    def check_approval(self, ident, tier, path):
        if self.host.kind == 'powershell' and self.host.ssh is not None:
            raise ValueError(APPROVAL_WINDOWS)
        with approvals(self.config['report_dir']) as found:
            row = found.get(ident, {})
            if (row.get('host'), row.get('tier'), row.get('path')) == (self.host.name, tier, path):
                return
            stale = any((row.get('host'), row.get('tier'), row.get('path')) == (self.host.name, tier, path) for row in found.values())
        raise ValueError(APPROVAL_STALE if stale else APPROVAL_NEEDED)

    def consume(self, ident):
        with approvals(self.config['report_dir']) as found:
            found.pop(ident, None)

    def rule(self, key, match):
        return f'{self.host.name}.{key}:{match}'

    def log(self, tier, path, action, size=0, reason='', record=True, *, rule, idle_days, **extra):
        if 'remote' in extra:
            extra['remote'] = display_remote(extra['remote'])
        row = dict(tier=tier, path=path, action=action, bytes=size, reason=reason, rule=rule, idle_days=idle_days,
                   rules_sha256=self.config.get('rules_sha256'), code=self.code, **extra)
        self.report.actions.append(row)
        if record:
            self.record(row)
        return row

    def skip(self, tier, path, size, reason, *, rule, idle_days, **extra):
        if isinstance(reason, LimitReached):
            size = reason.size
        if size:
            extra['allocated_bytes'] = size
        row = self.log(tier, path, 'skip', size, str(reason), record=bool(size), rule=rule, idle_days=idle_days, **extra)
        if not size:
            self.unsized.append(row)

    def record(self, row):
        self.record_many([row])

    def record_many(self, rows):
        if not self.apply or not rows:
            return
        directory = Path(self.config['report_dir'])
        directory.mkdir(parents=True, exist_ok=True)
        def entries():
            for row in rows:
                now = datetime.now(timezone.utc)
                yield dict(host=self.host.name, at=now.isoformat(), **row), now
        with (directory / 'reclaim-actions.lock').open('a') as lock:
            locking.lock(lock)
            append_actions(directory, entries(), self.config.get('actions_log_mb', 10))

    def size_skips(self):
        rows, self.unsized = self.unsized, []
        pending = []
        for row in rows:
            if row['path'] in self.measured:
                row['bytes'] = self.measured[row['path']]
            else:
                pending.append(row)
        self.measured.clear()
        if not pending:
            self.record_many(rows)
            return
        all_rows, rows = rows, pending
        deadline = time.monotonic() + SIZE_SECONDS
        if self.deadline is not None:
            deadline = min(deadline, self.deadline)
        partial = 0
        try:
            for start in range(0, len(rows), SIZE_BATCH):
                chunk = rows[start:start + SIZE_BATCH]
                left = deadline - time.monotonic()
                if left <= 0:
                    partial += len(rows) - start
                    break
                remaining_chunks = -(-(len(rows) - start) // SIZE_BATCH)
                chunk_seconds = left / remaining_chunks if remaining_chunks > 1 else left
                found_rows = probe(self.host, 'sizes', paths=[row['path'] for row in chunk],
                                   seconds=chunk_seconds, parallel=True, timeout=chunk_seconds + 30)
                if len(found_rows) != len(chunk):
                    raise RuntimeError('incomplete size probe response')
                for row, found in zip(chunk, found_rows):
                    row['bytes'] = found['bytes']
                    partial += not found['complete']
            if partial:
                self.report.notes.append(f'{rows[0]["tier"]} skip sizes: {partial} are lower bounds (unreadable entries or the {SIZE_SECONDS}s cap)')
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            self.report.notes.append(f'{rows[0]["tier"]} skip sizes unavailable: {exc}')
        finally:
            self.record_many(all_rows)

    def origin_listing(self, repo, fresh=False):
        if fresh or repo not in self.listings:
            url = 'https://github.com/' + repo + '.git'
            try:
                effective = hosts.controller(['git', 'ls-remote', '--get-url', '--', url]).stdout.decode().strip()
                if repository(effective).casefold() != repo.casefold():
                    raise ValueError('origin URL is rewritten to another repository')
                result = hosts.controller(['git', 'ls-remote', '--', url], git_noninteractive=True)
            except subprocess.CalledProcessError as exc:
                if access_denied(exc.stderr):
                    raise ValueError(report.GITHUB_AUTH_HOLD) from None
                if b'remote: Repository not found.' in (exc.stderr or b''):
                    raise ValueError('UNIQUE: GitHub repository not found: ' + repo) from None
                raise RuntimeError(f'Git origin lookup failed for {display_remote(url)} (exit {exc.returncode})') from None
            self.listings[repo] = result.stdout.decode()
        return self.listings[repo]

    def mirror_listing(self, repo, fresh):
        url = 'https://github.com/' + repo + '.git'
        if fresh or url not in self.listings:
            command = ['git', '-c', 'protocol.allow=never', '-c', 'protocol.https.allow=always',
                       '-c', f'http.{url}.sslVerify=true', '-c', f'http.{url}.followRedirects=false', 'ls-remote']
            env = dict(os.environ, GIT_ALLOW_PROTOCOL='https', GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='Never')
            env.pop('GIT_SSL_NO_VERIFY', None)
            options = dict(capture_output=True, text=True, check=True, timeout=180, env=env)
            try:
                effective = subprocess.run([*command, '--get-url', '--', url], **options).stdout.strip()
                if effective != url:
                    raise ValueError('selected push URL is rewritten')
                result = subprocess.run([*command, '--', url], **options)
            except subprocess.TimeoutExpired:
                raise RuntimeError('selected push remote lookup timed out') from None
            except subprocess.CalledProcessError as exc:
                if access_denied(exc.stderr):
                    raise ValueError(report.GITHUB_AUTH_HOLD) from None
                raise RuntimeError(f'selected push remote lookup failed (exit {exc.returncode})') from None
            self.listings[url] = result.stdout
        return self.listings[url]

    def push_options(self, state=None):
        name = self.config.get('push_remote')
        if not name:
            return {}
        return {'push_remote': name} if state is None else {'push_remote': name, 'origin': state['origin']}

    def mirror_proof(self, path, fresh, options):
        local = self.ask('repo', path, fresh, **options)
        selected = push_repository(local['remote'])
        repos = {selected.casefold(): selected}
        if github_url(local['origin']):
            origin = repository(local['origin'])
            repos.setdefault(origin.casefold(), origin)
        if not self.github:
            raise ValueError('selected push remote requires a GitHub pull request check')
        if local['shared_stash']:
            raise ValueError('IN USE: uncommitted work or stashes')
        listing = self.mirror_listing(selected, fresh)
        state = probe(self.host, 'repo', path=path, listing=listing, **options)
        if any(state[key] != local[key] for key in ('remote', 'origin', 'head', 'branch')) or state['shared_stash']:
            raise ValueError('Git state changed during selected remote proof')
        prs = []
        for repo in repos.values():
            key = repo, state['branch'], state['head']
            if fresh or key not in self.prs:
                found = self.pull_requests(*key)
                if found is None:
                    raise ValueError('IN USE: pull request state unknown without the GitHub CLI')
                self.prs[key] = found
            prs.extend(self.prs[key])
        if (state['ignored'] or state['reflog']) and (
                self.config.get('archive_before_delete', 'on') == 'off' or self.config.get('backup_copy_check', 'on') == 'off'):
            raise ValueError('ignored files or unpublished reflog history require a verified archive')
        return state, deduplicate_prs(prs), listing

    def proof(self, path, fresh=False):
        if options := self.push_options():
            return self.mirror_proof(path, fresh, options)
        local = self.ask('repo', path, fresh)
        repo = repository(local['remote'])
        listing = self.origin_listing(repo, fresh)
        prepared = None if fresh else self.prefetched.get(('proof', path, None))
        state = (prepared[1].copy() if prepared and prepared[0] == listing
                 else probe(self.host, 'repo', path=path, listing=listing))
        if state['remote'] != local['remote']:
            raise ValueError('origin changed during Git proof')
        key = repo, state['branch'], state['head']
        if fresh or key not in self.prs:
            self.prs[key] = self.pull_requests(*key) or []
        if not self.github and not state['branch']:
            state['merged'] = False
        if state['published'] and not state['merged']:
            state['merged'] = self.merged(repo, state['head'], published_main(listing))
        state['squashed'] = state['published'] and not state['merged'] and any(
            row['state'] == 'MERGED' and self.merged(repo, state['head'], row['headRefOid']) for row in self.prs[key])
        return state, self.prs[key], listing

    def largest_git_paths(self, paths):
        if len(paths) < 2:
            return paths
        measured = {}
        for start in range(0, len(paths), SIZE_BATCH):
            self.check_deadline('while measuring Git checkouts; 0 items done')
            seconds = SIZE_SECONDS
            if self.deadline is not None:
                seconds = min(seconds, max(0, self.deadline - time.monotonic()))
            if seconds <= 0:
                break
            chunk = paths[start:start + SIZE_BATCH]
            try:
                sizes = probe(self.host, 'sizes', paths=chunk, seconds=seconds, parallel=True, timeout=seconds + 30)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                continue
            measured.update((path, size['bytes']) for path, size in zip(chunk, sizes))
            self.measured.update((path, size['bytes']) for path, size in zip(chunk, sizes) if size.get('complete'))
        return sorted(paths, key=lambda path: -measured.get(path, 0))

    def worktree_paths(self, paths, agent_paths):
        if self.apply and 'worktree' in self.config['live']:
            paths = self.largest_git_paths(paths)
        for start in range(0, len(paths), GIT_BATCH):
            self.check_deadline(f'after {start} of {len(paths)} items')
            chunk = paths[start:start + GIT_BATCH]
            if len(chunk) > 1:
                self.prefetch_worktree_prs(chunk, agent_paths)
                guarded = [path for (op, path, _), reply in self.prefetched.items()
                           if op == 'guard' and 'result' in reply]
                if guarded and self.host.kind != 'powershell':
                    self.checked.update(self.protection.batch(guarded, allow_git=True,
                                                              internal_links=agent_paths.intersection(guarded)))
            try:
                yield from chunk
            finally:
                self.prefetched.clear()

    def prefetch_repos(self, paths, *, clones=False):
        if self.push_options():
            return []
        try:
            if clones:
                origins = probe(self.host, 'batch', requests=[dict(operation='origin', path=path) for path in paths])
                for path, result in zip(paths, origins):
                    if 'result' in result:
                        try:
                            repository(result['result'])
                        except ValueError as exc:
                            self.prefetched['repo', path, None] = dict(error=str(exc), value=True)
                paths = [path for path in paths if ('repo', path, None) not in self.prefetched]
                if not paths:
                    return []
            results = probe(self.host, 'batch', requests=[dict(operation='repo', path=path) for path in paths])
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return []
        for path, result in zip(paths, results):
            self.prefetched['repo', path, None] = result
        return results

    def prefetch_worktree_prs(self, paths, agent_paths):
        results = self.prefetch_repos(paths)
        keys, listings, checks = {}, {}, []
        for path, result in zip(paths, results):
            self.check_deadline('while preparing worktree PR checks')
            local = result.get('result')
            if local is None or local['dirty'] or local['stashes']:
                continue
            try:
                repo = repository(local['remote'])
                listings[repo] = self.origin_listing(repo)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                continue
            checks.append(dict(operation='repo', path=path, origin=repo))
            key = repo, local['branch'], local['head']
            if self.github and key not in self.prs and (key[1] or key[2]):
                keys[key] = None
        keys = list(keys)
        for start in range(0, len(keys), PR_BATCH):
            self.check_deadline('while fetching worktree PR checks')
            try:
                self.prs.update(pull_requests_batch(keys[start:start + PR_BATCH]))
            except (RuntimeError, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
                continue
        try:
            if checks:
                replies = probe(self.host, 'batch', requests=checks, listings=listings)
                for check, reply in zip(checks, replies):
                    if 'result' in reply:
                        self.prefetched['proof', check['path'], None] = (listings[check['origin']], reply['result'])
            if not self.activity or self.activity['blocked']:
                return
            requests = []
            for path, result in zip(paths, results):
                local = result.get('result')
                if not local or local['stashes']:
                    continue
                agent = path in agent_paths and local['agent_worktree']
                state = self.prefetched.get(('proof', path, None), (None, local))[1]
                prs = []
                if not state['dirty']:
                    try:
                        repo = repository(state['remote'])
                    except ValueError:
                        continue
                    prs = self.prs.get((repo, state['branch'], state['head']), [])
                if any(row['state'] == 'OPEN' for row in prs):
                    continue
                abandoned = bool(completion(state, prs))
                days = self.worktree_days(path, agent, abandoned, state['merged'])
                requests.extend((dict(operation='guard', path=path, agent=agent, exclude=self.rules.get('exclude', []),
                                      **self.guard_options(days, abandoned or self.gated('worktree'))),
                                 dict(operation='context', path=path),
                                 dict(operation='repositories', path=path, reject_bare=True)))
            if requests:
                replies = probe(self.host, 'batch', requests=requests, activity=self.activity)
                for request, reply in zip(requests, replies):
                    self.prefetched[request['operation'], request['path'], request.get('days')] = reply
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return

    def worktree_days(self, path, agent, abandoned, merged=False):
        if agent:
            days = max(reclaim_probe.AGENT_WORKTREE_IDLE_DAYS, self.config.get('wait_period_days', 0))
            if abandoned and rules.agent_tier(self.config, self.host, 'cold-archive'):
                days = max(days, self.config['abandoned_idle_days'])
            return days
        if abandoned:
            return self.config['abandoned_idle_days']
        days = self.config['worktree_idle_days']
        return self.waiting_days(path, min(days, WORKTREE_MERGED_DAYS) if merged else days)

    def merged(self, *check):
        if not self.github:
            return False
        if check not in self.merges:
            self.merges[check] = merged_on_github(*check)
        return self.merges[check]

    def prefetch(self, candidates):
        self.check_deadline('while preparing, before the activity probe')
        try:
            self.load_activity()
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            return
        if self.activity['blocked']:
            return
        for start in range(0, len(candidates), BATCH):
            self.check_deadline(f'while preparing, after {start // BATCH} of {-(-len(candidates) // BATCH)} prefetch batches; 0 items done')
            chunk = [request for path, days, gated in candidates[start:start + BATCH] for request in (
                dict(operation='guard', path=path, **self.guard_options(days, gated)),
                dict(operation='context', path=path), dict(operation='repositories', path=path))]
            try:
                results = probe(self.host, 'batch', requests=chunk, activity=self.activity)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                if self.apply and 'archive' in self.config['live']:
                    for request in (item for item in chunk if item['operation'] == 'guard'):
                        self.check_deadline('while measuring archive candidates; 0 items done')
                        try:
                            info = probe(self.host, activity=self.activity, **request)
                        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                            continue
                        self.prefetched['guard', request['path'], request['days']] = {'result': info}
                continue
            for request, result in zip(chunk, results):
                self.prefetched[request['operation'], request['path'], request.get('days')] = result
        contexts = list(dict.fromkeys(reply['result'] for (op, _, _), reply in self.prefetched.items()
                                      if op == 'context' and reply.get('result')))
        for start in range(0, len(contexts), GIT_BATCH):
            self.check_deadline('while checking enclosing archive repositories')
            self.prefetch_repos(contexts[start:start + GIT_BATCH])

    def load_activity(self):
        if self.activity is None:
            self.activity = probe(self.host, 'activity', save_cache=self.apply)
            for note in self.activity['notes'] + self.activity['blocked']:
                if note not in self.report.notes:
                    self.report.notes.append(note)

    def ask(self, operation, path, fresh, **request):
        found = None if fresh else self.prefetched.get((operation, path, request.get('days')))
        if found is None or 'skipped' in found:
            return probe(self.host, operation, path=path, **request)
        if 'error' in found:
            raise (ValueError if found['value'] else RuntimeError)(found['error'])
        return found['result']

    def guard_options(self, days, gated):
        return dict(days=days, protected=self.rules.get('protected', []), broad=self.broad_cwds(),
                    approval=gated and self.host.kind == 'powershell' and self.host.ssh is None)

    def broad_cwds(self):
        return [*self.rules.get('roots', []), *self.rules.get('shared_roots', [])]

    def safe(self, path, days=0, allow_git=False, fresh=False, archive=False, gated=False, abandoned=False, agent=False):
        if not fresh:
            self.load_activity()
            if self.activity['blocked']:
                raise ValueError('; '.join(self.activity['blocked']))
        options = self.guard_options(days, gated)
        if agent:
            options['agent'] = True
            options['exclude'] = self.rules.get('exclude', [])
        info = self.ask('guard', path, fresh, activity=self.activity, **options)
        context = self.ask('context', path, fresh)
        contexts = (self.ask('repositories', path, fresh or archive, reject_bare=True)
                    if self.config.get('archive_before_delete', 'on') == 'off' or abandoned or agent
                    else self.ask('repositories', path, fresh))
        if context and context not in contexts:
            contexts.append(context)
        for context in contexts:
            if not fresh and context in self.linked_repos:
                raise ValueError('IN USE: repository owns other registered worktrees')
            state = (self.ask('repo', context, False) if not fresh and 'result' in self.prefetched.get(('repo', context, None), {})
                     else probe(self.host, 'repo', path=context, stub_ok=True))
            if state is None:
                note = f'Not a repository, skipped: {context}: .git holds no HEAD, index, refs or reflogs'
                if note not in self.report.notes:
                    self.report.notes.append(note)
                allow_git = True
                continue
            inside = os.path.normcase(context.replace('\\', '/')).startswith(os.path.normcase(path.replace('\\', '/')).rstrip('/') + '/')
            same = os.path.normcase(context.replace('\\', '/')) == os.path.normcase(path.replace('\\', '/'))
            if (abandoned or agent) and inside:
                raise ValueError('nested repository inside abandoned work')
            if (inside or archive and same) and self.config.get('archive_before_delete', 'on') == 'off':
                raise ValueError('Git repositories require archive_before_delete; use the clone or worktree tier')
            if archive and (same or inside) and state['worktree']:
                raise ValueError('registered worktree must use Git retirement')
            if not state['worktree'] and state['linked_worktrees']:
                self.linked_repos.add(context)
                raise ValueError('IN USE: repository owns other registered worktrees')
            if archive and (state['dirty'] or state['stashes']):
                raise ValueError('IN USE: uncommitted work or stashes')
            if not state['worktree'] and (inside or archive and same):
                problem = 'IN USE: uncommitted work or stashes' if state['dirty'] or state['stashes'] else ''
                if problem:
                    raise ValueError(problem)
                if state['remote']:
                    repo = repository(state['remote'])
                    key = repo, state['branch'], state['head']
                    if fresh or key not in self.prs:
                        found = self.pull_requests(*key)
                        if found is None:
                            raise ValueError('IN USE: pull request state unknown without the GitHub CLI')
                        self.prs[key] = found
                    if any(row['state'] == 'OPEN' for row in self.prs[key]):
                        problem = 'IN USE: open pull request'
            else:
                state, prs, _ = self.proof(context, fresh)
                cold = agent and rules.agent_tier(self.config, self.host, 'cold-archive')
                problem = '' if abandoned and same and self.github and abandoned_work(state, prs, agent, cold) else completion(state, prs)
            if problem:
                raise ValueError(problem)
            allow_git = True
        protection = protect.collect(self.host) if fresh else self.protection
        if isinstance(protection, protect.Protection):
            protection.broad_paths.update(self.rules.get('shared_roots', []))
        if self.host.kind == 'powershell':
            if protection.errors:
                raise RuntimeError('protection inventory incomplete: ' + '; '.join(protection.errors))
            references = [reference for reference in protection.paths if
                (path.replace('\\', '/').casefold().rstrip('/') == reference.replace('\\', '/').casefold().rstrip('/')
                 if reference in protection.broad_paths or protect.broad_reference(reference, protection.home, True)
                 else protect.overlaps(path, reference, True))]
            reason = 'scheduler references ' + ', '.join(references) if references else ''
        else:
            reason = protection.reason(path, allow_git=allow_git, internal_links=agent) if fresh or path not in self.checked else self.checked[path]
        blocked(reason)
        return info

    def discover(self):
        presets = (self.host.kind == 'posix' and self.config.get('agent_presets', False)
                   and self.host.name in self.config.get('agent_worktree_hosts', ()))
        return probe(self.host, 'discover', roots=self.rules.get('roots', []), presets=presets)

    def worktrees(self):
        discovery = self.discovery = self.discover()
        paths = self.discovered = discovery['paths']
        self.report.errors.extend('Worktree discovery incomplete: ' + error for error in discovery['errors'])
        self.report.notes.extend(discovery['notes'])
        self.check_deadline('while preparing, before the protection check; 0 items done')
        agent_paths = set()
        if (self.host.ssh is None and self.host.kind == 'posix'
                and self.host.name in self.config.get('agent_worktree_hosts', [])
                and self.config.get('archive_before_delete', 'on') == 'on'
                and self.config.get('backup_copy_check', 'on') == 'on'):
            agent_paths = {path for path in paths if reclaim_probe.agent_path(path)}
        held = {}
        if paths:
            try:
                self.load_activity()
                minimum = min(self.config['abandoned_idle_days'], reclaim_probe.AGENT_WORKTREE_IDLE_DAYS,
                              self.config.get('wait_period_days', min(self.config['worktree_idle_days'], WORKTREE_MERGED_DAYS)))
                held = probe(self.host, 'busy', paths=paths, activity=self.activity,
                             broad=self.broad_cwds(), days=minimum, worktrees=True, agent_paths=sorted(agent_paths))
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                held = {}
            paths = [path for path in paths if path not in held]
        try:
            for done, path in enumerate(self.worktree_paths(paths, agent_paths)):
                self.check_deadline(f'after {done} of {len(paths)} items')
                size = 0; days = None
                tier = 'worktree'
                rule = self.rule('roots', discovery['roots'][path])
                try:
                    local = self.ask('repo', path, False)
                    agent = path in agent_paths and local['agent_worktree']
                    cold = agent and rules.agent_tier(self.config, self.host, 'cold-archive')
                    abandoned_days = self.worktree_days(path, agent, True)
                    if local['stashes'] or local['dirty'] and not self.idle_enough(path, abandoned_days, agent):
                        raise ValueError('IN USE: uncommitted work or stashes')
                    try:
                        state, prs, listing = self.proof(path)
                    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
                        if local['dirty']:
                            raise ValueError('IN USE: uncommitted work or stashes') from None
                        raise
                    reason = completion(state, prs)
                    if reason.startswith('UNIQUE: unpushed'):
                        reason += ': head ' + state['head'][:12] + ' is not on ' + display_remote(state['remote'])
                    if reason and self.github and abandoned_work(state, prs, agent, cold):
                        days = abandoned_days
                        if cold:
                            tier = 'cold-archive'
                        self.abandoned(path, rule, days, state, prs, reason, agent)
                        continue
                    if local['dirty']:
                        raise ValueError('IN USE: uncommitted work or stashes')
                    if reason:
                        raise ValueError(reason)
                    days = self.worktree_days(path, agent, False, state['merged'])
                    if agent and (state['index_only'] or any(row['state'] == 'OPEN' for row in prs)):
                        raise ValueError('IN USE: active Git work')
                    if self.config.get('archive_before_delete', 'on') == 'off':
                        if state['reflog']:
                            raise ValueError('unpublished reflog history requires archive_before_delete')
                        if state['ignored'] and (self.host.kind == 'powershell' or 'nas_root' not in self.config):
                            raise ValueError('ignored files require archive_before_delete')
                    gated = self.gated('worktree')
                    info = self.safe(path, days, True, gated=gated, agent=agent)
                    size = info['bytes']
                    ident = item_id(self.host.name, 'worktree', path, info, state['head'])
                    if not self.apply or 'worktree' not in self.config['live']:
                        self.log('worktree', path, 'would remove worktree', info['freeable'],
                                 'DURABLE ELSEWHERE: current head is published and merged/closed; ' +
                                 ('unique reflog history and ' if state['reflog'] else '') + ('ignored data require a verified NAS copy' if self.config.get('archive_before_delete', 'on') != 'off' and self.config.get('backup_copy_check', 'on') != 'off' else
                                  'archive enabled; copy check disabled' if self.config.get('archive_before_delete', 'on') != 'off' else 'archive disabled by rules')
                                 if state['ignored'] or state['reflog'] else
                                 'DURABLE ELSEWHERE: clean published head is merged/closed',
                                 head=state['head'], branch=state['branch'], remote=state['remote'],
                                 merged=state['merged'], rule=rule, idle_days=days, id=ident, approval=gated, allocated_bytes=size, **linked_outside(info),
                                 pull_requests=[row['url'] for row in prs if row['headRefOid'] == state['head']])
                        continue
                    if gated:
                        self.check_approval(ident, 'worktree', path)
                    def recheck():
                        current, current_prs, _ = self.proof(path, True)
                        problem = completion(current, current_prs)
                        if problem or current['head'] != state['head']:
                            raise ValueError(problem or 'head changed after preview')
                        checked = self.safe(path, days, True, True, gated=gated, agent=agent)
                        if gated and item_id(self.host.name, 'worktree', path, checked, state['head']) != ident:
                            raise ValueError(APPROVAL_STALE)
                        return checked
                    if self.limit_reached:
                        raise LimitReached(size)
                    probe(self.host, 'allowed', path=path, worktree=True)
                    fresh = recheck()['bytes']
                    self.budget(fresh, reserve=False, skip_oversized=True)
                    manifest = None; saved = None; security = None
                    if agent:
                        state['reflog'] = probe(self.host, 'repo', path=path, listing=listing, abandoned=True,
                                                **self.push_options())['reflog']
                    if agent or state['ignored'] or state['reflog']:
                        saved, manifest, security, drive = self.copy_source(path, recheck, state['reflog'], agent)
                    current, current_prs, listing = self.proof(path, True)
                    if completion(current, current_prs) or current['head'] != state['head']:
                        raise ValueError('Git completion changed before removal')
                    if saved:
                        self.archive_present(path, drive, saved)
                    self.budget(max(fresh, saved.original_bytes if saved else 0), skip_oversized=True)
                    removed = probe(self.host, 'remove', path=path, days=days, protected=self.rules.get('protected', []), broad=self.broad_cwds(),
                                    head=state['head'], branch=current['branch'], remote=current['remote'],
                                    listing=listing, manifest=manifest, security=security, keep=self.keep(saved),
                                    agent=agent, exclude=self.rules.get('exclude', []),
                                    reflog=state['reflog'], digest=info['digest'] if gated else None,
                                    **self.push_options(current))
                    recovery, fields = self.recovery(saved, worktree=True, agent=agent)
                    action = 'remove worktree and local branch' if removed['branch_removed'] else 'remove worktree; retain local branch'
                    self.log('worktree', path, action, info['freeable'],
                             'DURABLE ELSEWHERE: published merged/closed head; clean, no process or coding-agent use' +
                             (('; ignored files SHA-256 verified at ' if self.config.get('backup_copy_check', 'on') != 'off' else '; copy check disabled; archive at ') + saved.archive_path if saved else '') +
                             ('; unique reflog commits bundled in head.bundle' if state['reflog'] else '') + recovery,
                             head=removed['head'], branch=removed['branch'], remote=removed['remote'],
                             merged=removed['merged'] or current['merged'], rule=rule, idle_days=days, allocated_bytes=size,
                             pull_requests=[row['url'] for row in current_prs if row['headRefOid'] == removed['head']], **fields)
                    if gated:
                        self.consume(ident)
                except ValueError as exc:
                    self.skip(tier, path, size, exc, rule=rule, idle_days=days)
                except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                    self.log(tier, path, 'error', size, describe(exc), rule=rule, idle_days=days)
        finally:
            self.checked.clear()
            for path, reason in held.items():
                self.skip('worktree', path, 0, reason, rule=self.rule('roots', discovery['roots'][path]), idle_days=None)
            self.size_skips()

    def idle_enough(self, path, days, agent):
        try:
            self.load_activity()
            self.ask('guard', path, False, activity=self.activity, exclude=self.rules.get('exclude', []),
                     agent=agent, **self.guard_options(days, True))
        except ValueError:
            return False
        return not self.activity['blocked']

    def abandoned(self, path, rule, days, state, prs, reason, agent=False):
        cold = agent and rules.agent_tier(self.config, self.host, 'cold-archive')
        tier = 'cold-archive' if cold else 'worktree'
        index_digest = state['index_digest'] if cold else None
        if self.push_options() and (self.config.get('archive_before_delete', 'on') == 'off'
                                    or self.config.get('backup_copy_check', 'on') == 'off'):
            raise ValueError('abandoned work needs a verified archive')
        try:
            info = self.safe(path, days, True, gated=True, abandoned=True, agent=agent)
        except ValueError:
            raise ValueError(reason) from None
        size = info['freeable']
        identity = ([state['head'], state['branch'], state['remote'], index_digest, self.config['rules_sha256']]
                    if cold else 'abandoned ' + state['head'])
        ident = item_id(self.host.name, tier, path, info, identity)
        contents = 'whole tree including ignored files, staged index' if cold else 'source' if agent else 'whole tree'
        why = f'ABANDONED: {reason}; idle {days} days; approval required; {contents} and Git history go to a verified NAS copy'
        fields = dict(rule=rule, idle_days=days, allocated_bytes=info['bytes'],
                      head=state['head'], branch=state['branch'], remote=state['remote'],
                      pull_requests=[row['url'] for row in prs if row['headRefOid'] == state['head']])
        if not self.apply or tier not in self.config['live']:
            self.log(tier, path, 'would archive abandoned worktree', size, why,
                     merged=state['merged'], id=ident, approval=True, **linked_outside(info), **fields)
            return
        if self.config.get('archive_before_delete', 'on') == 'off' or self.config.get('backup_copy_check', 'on') == 'off':
            raise ValueError(f'{reason}; abandoned work needs archive_before_delete and backup_copy_check')
        try:
            self.check_approval(ident, tier, path)
        except ValueError as exc:
            raise ValueError(f'{reason}; {exc}') from None
        def still_abandoned():
            current, current_prs, listing = self.proof(path, True)
            if (current['head'] != state['head'] or not self.github or not abandoned_work(current, current_prs, agent, cold)
                    or cold and any(current[key] != state[key] for key in ('branch', 'remote', 'index_digest'))):
                raise ValueError('Git state changed after preview')
            return current, listing
        def recheck():
            still_abandoned()
            checked = self.safe(path, days, True, True, gated=True, abandoned=True, agent=agent)
            if item_id(self.host.name, tier, path, checked, identity) != ident:
                raise ValueError(APPROVAL_STALE)
            return checked
        if self.limit_reached:
            raise LimitReached(info['bytes'])
        probe(self.host, 'allowed', path=path, worktree=True)
        fresh = recheck()['bytes']
        self.budget(fresh, reserve=False, skip_oversized=True)
        _, listing = still_abandoned()
        reflog = probe(self.host, 'repo', path=path, listing=listing, abandoned=True, **self.push_options())['reflog']
        saved, manifest, security, drive = self.copy_source(path, recheck, reflog, agent, index_digest=index_digest)
        current, listing = still_abandoned()
        self.archive_present(path, drive, saved)
        self.budget(max(fresh, saved.original_bytes), skip_oversized=True)
        removed = probe(self.host, 'remove', path=path, days=days, protected=self.rules.get('protected', []), broad=self.broad_cwds(),
                        head=state['head'], branch=current['branch'], remote=current['remote'], listing=listing,
                        manifest=manifest, security=security, keep=self.keep(saved), reflog=reflog,
                        digest=info['digest'], abandoned=True, agent=agent, exclude=self.rules.get('exclude', []),
                        index_digest=index_digest, **self.push_options(current))
        recovery, restore = self.recovery(saved, worktree=not cold, agent=agent and not cold)
        self.log(tier, path, 'archive abandoned worktree; retain local branch', size,
                 why + recovery + '; SHA-256 verified at ' + saved.archive_path, merged=removed['merged'], **fields, **restore)
        self.consume(ident)

    def clone_state(self, path, fresh=False):
        local = self.ask('repo', path, fresh)
        if local['dirty'] or local['stashes']:
            raise ValueError('IN USE: uncommitted work or stashes')
        if 'nas_root' not in self.config and local['ignored']:
            raise ValueError('ignored files require archive_before_delete')
        if local['linked_worktrees']:
            raise ValueError('IN USE: repository owns other registered worktrees')
        state, prs, listing = self.proof(path, fresh)
        reason = completion(state, prs)
        if reason:
            raise ValueError(reason)
        destination = 'GitHub origin'
        if self.push_options():
            listing = '\n'.join(f'{oid} {ref}' for ref, oid in state['verified_refs'].items())
            destination = 'the selected remote'
        found = probe(self.host, 'clone', path=path, listing=listing)
        if found['unique_refs']:
            raise ValueError(f'UNIQUE: local refs not on {destination}: ' + ', '.join(found['unique_refs'][:5]))
        if found['reflog']:
            raise ValueError(f"UNIQUE: {len(found['reflog'])} reflog commits not on {destination}")
        return state

    def clone_key(self, path, fresh=True):
        options = self.push_options()
        state = self.ask('repo', path, fresh, **options)
        if state['worktree']:
            raise ValueError('not a standalone checkout')
        parse = push_repository if options else repository
        return parse(state['remote']).casefold()

    def clones(self):
        discovery = self.discovery or self.discover()
        paths = discovery['clones']
        destination = 'the selected remote' if self.push_options() else 'GitHub'
        repos = {}
        for done, path in enumerate(paths):
            self.check_deadline(f'while preparing, after {done} of {len(paths)} clone probes; 0 items done')
            if done % GIT_BATCH == 0:
                self.prefetch_repos(paths[done:done + GIT_BATCH], clones=True)
            try:
                repos[path] = self.clone_key(path, fresh=False)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                repos[path] = exc
        self.check_deadline('while preparing, before the protection check; 0 items done')
        counts = Counter(key for key in repos.values() if isinstance(key, str))
        clean = [path for path in paths if isinstance(repos[path], str)
                 and not any(self.prefetched.get(('repo', path, None), {}).get('result', {}).get(key)
                             for key in ('dirty', 'stashes', 'linked_worktrees'))]
        single = {path for path in clean if counts[repos[path]] == 1}
        candidates = [path for path in clean if path not in single]
        self.checked = self.protection.batch(candidates, allow_git=True) if candidates and self.host.kind != 'powershell' else {}
        days = self.config.get('wait_period_days', self.config['worktree_idle_days'])
        gone = set()
        def keeper(path, key):
            for other in paths:
                if other == path or other in gone or repos[other] != key or other.startswith((path + '/', path + '\\')):
                    continue
                try:
                    if self.clone_key(other) == key:
                        return
                except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                    continue
            raise ValueError('KEEP: only checkout of ' + key + ' on this host')
        try:
            ordered = sorted(candidates, key=lambda item: (len(item), item), reverse=True)
            pending = self.largest_git_paths(ordered)
            deferred = set(paths).difference(candidates)
            pending.extend(path for path in paths if path in deferred)
            for done, path in enumerate(pending):
                self.check_deadline(f'after {done} of {len(paths)} items')
                size = 0
                rule = self.rule('roots', discovery['roots'][path])
                try:
                    key = repos[path]
                    if not isinstance(key, str):
                        raise key
                    if path in single:
                        raise ValueError('KEEP: only checkout of ' + key + ' on this host')
                    state = self.clone_state(path)
                    keeper(path, key)
                    info = self.safe(path, days, True, gated=True)
                    size = info['bytes']
                    ident = item_id(self.host.name, 'clone', path, info, state['head'])
                    if not self.apply or 'clone' not in self.config['live']:
                        if info['bytes'] <= self.limit('max_gib_per_run') * 1024**3:
                            gone.add(path)
                        self.log('clone', path, 'would remove clone', info['freeable'],
                                 f'DURABLE ELSEWHERE: every local ref, HEAD and reflog is on {destination}; another checkout remains; ' +
                                 ('the clone requires a verified NAS copy' if self.config.get('archive_before_delete', 'on') != 'off' and self.config.get('backup_copy_check', 'on') != 'off' else
                                  'archive enabled; copy check disabled' if self.config.get('archive_before_delete', 'on') != 'off' else 'archive disabled by rules'),
                                 head=state['head'], branch=state['branch'], remote=state['remote'],
                                 rule=rule, idle_days=days, id=ident, approval=True, allocated_bytes=size,
                                 **linked_outside(info))
                        continue
                    self.check_approval(ident, 'clone', path)
                    def recheck():
                        keeper(path, key)
                        current = self.clone_state(path, True)
                        if current['head'] != state['head']:
                            raise ValueError('head changed after preview')
                        checked = self.safe(path, days, True, True, gated=True)
                        if item_id(self.host.name, 'clone', path, checked, state['head']) != ident:
                            raise ValueError(APPROVAL_STALE)
                        return checked
                    if self.limit_reached:
                        raise LimitReached(size)
                    probe(self.host, 'allowed', path=path, worktree=True)
                    fresh = recheck()['bytes']
                    self.budget(fresh, reserve=False, skip_oversized=True)
                    saved, manifest, security, drive = self.copy_source(path, recheck)
                    if saved:
                        self.archive_present(path, drive, saved)
                    self.budget(max(fresh, saved.original_bytes if saved else 0), skip_oversized=True)
                    probe(self.host, 'remove', path=path, days=days, protected=self.rules.get('protected', []), broad=self.broad_cwds(), clone=True,
                          manifest=manifest, security=security, keep=self.keep(saved), digest=info['digest'])
                    gone.add(path)
                    recovery, fields = self.recovery(saved)
                    self.log('clone', path, 'remove clone', info['freeable'],
                             f'DURABLE ELSEWHERE: every local ref, HEAD and reflog is on {destination}; clean, idle, not in use; another checkout remains; ' +
                             (('every file SHA-256 verified at ' if self.config.get('backup_copy_check', 'on') != 'off' else 'Archive copy check disabled; copy at ') + saved.archive_path if saved else 'archive disabled by rules') + recovery,
                             head=state['head'], branch=state['branch'], remote=state['remote'], rule=rule, idle_days=days,
                             allocated_bytes=size, **fields)
                    self.consume(ident)
                except ValueError as exc:
                    self.skip('clone', path, size, exc, rule=rule, idle_days=days)
                except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                    self.log('clone', path, 'error', size, str(exc), rule=rule, idle_days=days)
        finally:
            self.checked.clear()
            for path in paths:
                self.prefetched.pop(('repo', path, None), None)
            self.size_skips()

    def dehydrate(self):
        if rules.agent_tier(self.config, self.host, 'dehydrate'):
            self.rebuilds(dehydrate=True)

    def rebuild_probes(self, requests, **shared):
        try:
            replies = probe(self.host, 'batch', requests=requests, **shared)
            if isinstance(replies, list) and len(replies) == len(requests):
                return replies
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            pass
        replies = []
        for request in requests:
            self.check_deadline(f"while checking {request['path']}")
            try:
                replies.append(dict(result=probe(self.host, **request, **shared)))
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                replies.append(dict(error=describe(exc), value=isinstance(exc, ValueError)))
        return replies

    def rebuilds(self, *, dehydrate=False):
        if self.host.kind != 'posix':
            self.report.notes.append('Rebuildable cache pass skipped: POSIX hosts only')
            return
        discovery = self.discovery or self.discover()
        days = self.config.get('wait_period_days', self.config['worktree_idle_days'])
        removed = {row['path'] for row in self.report.actions if row['action'].startswith(('remove', 'archive abandoned'))}
        preview = self.config.get('agent_preview') and not self.apply
        inventory_reason = ''
        if dehydrate:
            days = max(reclaim_probe.AGENT_WORKTREE_IDLE_DAYS, days)
            if self.config.get('agent_preview'):
                self.report.notes.append(f"Agent presets found {len(discovery['paths'])} linked worktrees and "
                                         f"{len(discovery['clones'])} repositories. Local preview only.")
            try:
                self.load_activity()
                inventory_reason = '; '.join(self.activity['blocked'])
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
                if not preview:
                    raise
                inventory_reason = describe(exc)
            if inventory_reason:
                if not preview:
                    self.report.errors.append('Dehydration skipped because activity checks failed: ' + inventory_reason)
                    return
                self.report.notes.append('Build inventory only. Activity checks incomplete: ' + inventory_reason)
            if not self.discovery:
                self.report.errors.extend('Worktree discovery incomplete: ' + error for error in discovery['errors'])
                self.report.notes.extend(discovery['notes'])
        checkouts = [path for path in [*discovery['paths'], *discovery['clones']] if path not in removed]
        if dehydrate and checkouts and not inventory_reason:
            held = probe(self.host, 'busy', paths=checkouts, activity=self.activity, days=days, broad=self.broad_cwds())
            checkouts = [path for path in checkouts if path not in held]
            if held:
                self.report.notes.append(f'Dehydrate skipped {len(held)} active checkouts')
        try:
            for done in range(0, len(checkouts), GIT_BATCH):
                self.check_deadline(f'after {done} of {len(checkouts)} checkouts')
                chunk = checkouts[done:done + GIT_BATCH]
                requests = [dict(operation='rebuildable', path=path, dehydrate=dehydrate, days=days) for path in chunk]
                replies = self.rebuild_probes(requests)
                found = {}
                for checkout, reply in zip(chunk, replies, strict=True):
                    if 'error' in reply:
                        self.report.notes.append(f"Rebuildable cache scan skipped {checkout}: {reply['error']}")
                    elif reply['result']:
                        found[checkout] = reply['result']
                reasons = {}
                if dehydrate and found and not inventory_reason:
                    reasons = self.protection.batch(list(found), allow_git=True, dehydrate=True)
                pending = []
                for checkout, items in found.items():
                    reason = inventory_reason or (reasons[checkout] if dehydrate else '')
                    if reason and not preview:
                        self.report.notes.append(f'Rebuildable cache scan skipped {checkout}: {reason}')
                        continue
                    for item in items:
                        if dehydrate and not item.get('snapshot'):
                            raise ValueError('dehydrate checkout snapshot missing')
                        rule = self.rule('roots', discovery['roots'][checkout])
                        if reason:
                            row = self.log('dehydrate', item['path'], 'report only', 0, reason, record=False,
                                           rule=rule, idle_days=days)
                            self.unsized.append(row)
                        else:
                            pending.append((checkout, item, rule))
                for start in range(0, len(pending), GIT_BATCH):
                    batch = pending[start:start + GIT_BATCH]
                    replies = [None] * len(batch)
                    if dehydrate:
                        checks = [dict(operation='guard', path=item['path'], rebuild=checkout,
                                       exclude=self.rules.get('exclude', []), **self.guard_options(days, True))
                                  for checkout, item, _ in batch]
                        replies = self.rebuild_probes(checks, activity=self.activity)
                    for (checkout, item, rule), reply in zip(batch, replies, strict=True):
                        self.check_deadline(f'while scanning {checkout}')
                        self.rebuild(checkout, item, days, rule, reply)
        finally:
            self.size_skips()

    def rebuild(self, checkout, item, days, rule, reply=None):
        path, size = item['path'], 0
        snapshot = item.get('snapshot')
        tier = 'dehydrate' if snapshot else 'rebuild'
        action = 'dehydrate' if snapshot else 'delete rebuildable cache'
        why = ('REBUILDABLE: ignored by Git and rebuilt from ' + ', '.join(PurePosixPath(proof).name for proof in item['proof'])
               + ('; approval and a verified archive required' if snapshot else '; idle, not in use; deleted without a NAS copy'))
        try:
            self.load_activity()
            if self.activity['blocked']:
                raise ValueError('; '.join(self.activity['blocked']))
            guard = dict(rebuild=checkout, exclude=self.rules.get('exclude', []), **self.guard_options(days, True))
            if reply is not None and 'error' in reply:
                raise (ValueError if reply['value'] else RuntimeError)(reply['error'])
            info = reply['result'] if reply is not None else probe(self.host, 'guard', path=path, activity=self.activity, **guard)
            size = info['bytes']
            if not snapshot:
                blocked(self.protection.reason(path, internal_links=True))
            identity = [checkout, snapshot, self.config['rules_sha256']] if snapshot else checkout
            ident = item_id(self.host.name, tier, path, info, identity)
            if not self.apply or tier not in self.config['live']:
                self.log(tier, path, 'would ' + action, info['freeable'], why, rule=rule, idle_days=days, id=ident, approval=True,
                         allocated_bytes=size, **linked_outside(info))
                return
            self.check_approval(ident, tier, path)
            options, fields = {}, {}
            if snapshot:
                self.budget(info['bytes'], reserve=False, skip_oversized=True)
                probe(self.host, 'allowed', path=path, worktree=True)
                def recheck():
                    blocked(protect.collect(self.host).reason(checkout, allow_git=True, dehydrate=True))
                    checked = probe(self.host, 'guard', path=path, **guard)
                    if checked['digest'] != info['digest']:
                        raise ValueError(APPROVAL_STALE)
                saved, _, _, drive = self.copy_source(path, recheck, rebuild=True)
                self.archive_present(path, drive, saved)
                options.update(snapshot=snapshot, keep=self.keep(saved), host_name=self.host.name)
                fields['restore_id'] = saved.id
                why += '; recover with ' + self.restore_command(saved.id)
            self.budget(info['bytes'], skip_oversized=True)
            done = probe(self.host, 'rebuild-remove', path=path, checkout=checkout, days=days, digest=info['digest'],
                         protected=self.rules.get('protected', []), broad=self.broad_cwds(),
                         exclude=self.rules.get('exclude', []), **options)
            self.log(tier, path, action, done['bytes'], why, rule=rule, idle_days=days, allocated_bytes=size, **fields)
            self.consume(ident)
        except ValueError as exc:
            self.skip(tier, path, size, exc, rule=rule, idle_days=days)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            self.log(tier, path, 'error', size, describe(exc), rule=rule, idle_days=days)

    def restore_command(self, ident):
        local = ' --local' if ident.startswith('quarantine:') and self.host.ssh is None and self.rules.get('ssh') else ''
        return f'coldcleaner restore{local} {ident}'

    def recovery(self, saved, *, worktree=False, agent=False):
        if not saved or self.config.get('backup_copy_check', 'on') == 'off':
            return '', {}
        contents = 'a standalone repository ' if worktree else ''
        if agent:
            contents += 'without ignored build and cache files '
        return f'; recover {contents}with {self.restore_command(saved.id)}', dict(restore_id=saved.id)

    def quarantine_policy(self):
        return dict(archive=self.rules.get('archive', []), exclude=self.rules.get('exclude', []),
                    approval='archive' in self.config.get('approval', []), notes_vault=self.config.get('notes_vault', 'on'),
                    idle=self.config.get('archive_idle_days'), wait=self.config.get('wait_period_days'))

    def quarantines(self):
        restored = []
        purge = self.apply and 'archive' in self.config['live'] and not self.config.get('approved_only')
        try:
            entries = probe(self.host, 'quarantine-list', host_name=self.host.name,
                            retire=purge, policy=self.quarantine_policy())
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            self.report.errors.append(f'Quarantine inventory incomplete: {exc}')
            return restored
        for entry in entries:
            self.check_deadline('while checking local quarantine')
            if 'note' in entry:
                self.report.notes.append(entry['note'])
                continue
            if 'restore_hold' in entry:
                restored.append(entry['restore_hold'])
                continue
            path, size = entry['path'], entry['bytes']
            fields = dict(rule=entry['rule'], idle_days=entry['days'], category=entry['category'])
            restore_id = f"quarantine:{self.host.name}:{entry['id']}"
            reason = f'Quarantined at {path}; restore with {self.restore_command(restore_id)}'
            if not entry['expired']:
                self.log('archive', path, 'held in quarantine', size, reason, **fields)
                continue
            try:
                if not entry['policy_matches']:
                    raise ValueError('archive policy changed since quarantine; restore and reassess')
                if not purge:
                    self.log('archive', path, 'would purge', size, reason + '; held bytes are not counted as freeable', **fields)
                    continue
                protection = protect.collect(self.host)
                if isinstance(protection, protect.Protection):
                    protection.broad_paths.update(self.rules.get('shared_roots', []))
                blocked(protection.reason(path))
                receipt = entry['receipt'] and rules.preservation_receipt(
                    self.config, self.host.name, entry['source'], 'sha256', use_cache=False)
                self.budget(size)
                result = probe(self.host, 'quarantine-purge', path=path, host_name=self.host.name, id=entry['id'],
                               policy=self.quarantine_policy(), protected=self.rules.get('protected', []),
                               broad=self.broad_cwds(), bytes=size, receipt=receipt)
                self.log('archive', path, 'purge quarantine', result['bytes'], f"Retention elapsed for {entry['source']}",
                         allocated_bytes=size, **fields)
            except ValueError as exc:
                self.log('archive', path, 'skip', size, str(exc), **fields)
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                self.log('archive', path, 'error', size, str(exc), **fields)

        return restored

    def archives(self):
        standalone = self.config.get('archive_before_delete', 'on') == 'off'
        listed = rules.archive_patterns(self.rules)
        children = [entry['path'] for entry in self.rules.get('archive', [])
                    if isinstance(entry, dict) and 'age_days' in entry]
        containers = [entry['path'] for entry in self.rules.get('archive', [])
                      if isinstance(entry, dict) and entry.get('children')]
        patterns = probe(self.host, 'expand', patterns=listed, children=children,
                         containers=containers,
                         exclude={pattern: rules.archive_entry(self.rules, pattern)['exclude'] for pattern in listed})
        self.check_deadline('while preparing archive patterns; 0 items done')
        restored = self.quarantines()
        paths = list(patterns)
        home = self.protection.home if isinstance(self.protection, protect.Protection) else None
        packages = {path for path in paths if package_cache(path, home=home)}
        tagged = {}
        for pattern in listed:
            if rules.archive_entry(self.rules, pattern)['category']:
                self.check_deadline('while preparing archive patterns; 0 items done')
                tagged[pattern] = set(probe(self.host, 'expand', patterns=[pattern], children=children,
                                            containers=containers, exclude={}))
        self.checked = {}
        self.prefetch([(path, self.archive_days(patterns[path], path), self.gated('archive', patterns[path]))
                       for path in paths if path not in packages])
        if self.apply and 'archive' in self.config['live']:
            measured = {path: row['result']['bytes'] for (operation, path, _), row in self.prefetched.items()
                        if operation == 'guard' and 'result' in row}
            byte_limit = self.limit('max_gib_per_run') * 1024**3
            slots = [index for index, path in enumerate(paths) if path in measured and measured[path] <= byte_limit]
            largest_first = sorted((paths[index] for index in slots), key=measured.__getitem__, reverse=True)
            for index, path in zip(slots, largest_first):
                paths[index] = path
        if self.host.kind != 'powershell':
            guarded = {path: found['result'].get('directory', True) for (operation, path, _), found in self.prefetched.items()
                       if operation == 'guard' and 'result' in found
                       and self.prefetched.get(('context', path, None)) == {'result': None}
                       and self.prefetched.get(('repositories', path, None)) == {'result': []}}
            for recursive, size in ((False, BATCH), (True, min(PROTECTION_BATCH, BATCH))):
                group = [path for path, directory in guarded.items() if directory == recursive]
                share_lsof = not self.apply and size < BATCH < len(group)
                pending = []
                for start in range(0, len(group), size):
                    self.check_deadline(f'while preparing, after {len(self.checked)} of {len(guarded)} protection checks; 0 items done')
                    chunk = group[start:start + size]
                    if share_lsof:
                        for path, reason in self.protection.batch(chunk, open_files=False).items():
                            if reason:
                                self.checked[path] = reason
                            else:
                                pending.append(path)
                    else:
                        self.checked.update(self.protection.batch(chunk))
                for start in range(0, len(pending), BATCH):
                    self.check_deadline('while checking open archive files')
                    self.checked.update(self.protection.batch(pending[start:start + BATCH], open_files='only'))
        try:
            for done, path in enumerate(paths):
                self.check_deadline(f'after {done} of {len(paths)} items')
                size = 0
                rule = self.rule('archive', patterns[path][0])
                category = next((rules.archive_entry(self.rules, pattern)['category'] for pattern, matched in tagged.items()
                                 if path in matched), rules.CATEGORIES[0])
                exclude = [item for pattern in patterns[path] for item in rules.archive_entry(self.rules, pattern)['exclude']]
                days = None
                try:
                    if path in packages:
                        raise ValueError('package caches are excluded')
                    if any(protect.overlaps(path, target, self.host.kind == 'powershell') for target in restored):
                        raise ValueError('recently restored from quarantine')
                    if 'nas_root' not in self.config and not standalone:
                        raise ValueError('archive requires nas_root')
                    days = self.archive_days(patterns[path], path)
                    gated = self.gated('archive', patterns[path])
                    info = self.safe(path, days, archive=True, gated=gated)
                    size = info['bytes']
                    policies = {entry.get('preservation', rules.PRESERVATION[0]) for entry in self.rules.get('archive', [])
                                if isinstance(entry, dict) and entry.get('category') == 'artifact'
                                and any(protect.overlaps(path, item, self.host.kind == 'powershell') for item in tagged[entry['path']])}
                    policy = next((name for name in rules.PRESERVATION if name in policies), None)
                    if self.config.get('notes_vault', 'on') == 'off':
                        policy = None
                    receipt = policy and rules.preservation_receipt(self.config, self.host.name, path, policy)
                    destination_identity = receipt and probe(self.host, 'preservation', path=path, receipt=receipt)
                    ident = item_id(self.host.name, 'archive', path, info)
                    if not self.apply or 'archive' not in self.config['live']:
                        self.log('archive', path, 'would archive and remove' if self.config.get('archive_before_delete', 'on') != 'off' else 'would remove', info['freeable'],
                                 ('UNIQUE: copy to NAS and verify every file SHA-256 before removal' if self.config.get('backup_copy_check', 'on') != 'off' else 'Copy to NAS; copy check disabled') if self.config.get('archive_before_delete', 'on') != 'off' else f"Local quarantine for {self.config['quarantine_days']} days", rule=rule, idle_days=days,
                                 category=category, id=ident, approval=gated, allocated_bytes=size, **linked_outside(info),
                                 **({'quarantine_days': self.config['quarantine_days']} if standalone else {}))
                        continue
                    if gated:
                        self.check_approval(ident, 'archive', path)
                    def recheck():
                        checked = self.safe(path, days, fresh=True, archive=True, gated=gated)
                        if gated and item_id(self.host.name, 'archive', path, checked) != ident:
                            raise ValueError(APPROVAL_STALE)
                        return checked
                    if self.limit_reached:
                        raise LimitReached(size)
                    probe(self.host, 'allowed', path=path, worktree=False)
                    fresh = recheck()['bytes']
                    self.budget(fresh, reserve=False)
                    saved, manifest, security, drive = self.copy_source(path, recheck)
                    if saved:
                        self.archive_present(path, drive, saved)
                    if receipt and rules.preservation_receipt(self.config, self.host.name, path, policy, use_cache=False) != receipt:
                        raise ValueError('preservation receipt changed before removal')
                    self.budget(max(fresh, saved.original_bytes if saved else 0))
                    quarantine = dict(days=self.config['quarantine_days'], policy=self.quarantine_policy(),
                                      rule=rule, category=category, host=self.host.name) if standalone else None
                    removed = probe(self.host, 'remove', path=path, days=days, protected=self.rules.get('protected', []),
                                    broad=self.broad_cwds(), exclude=exclude, manifest=manifest, security=security,
                                    keep=self.keep(saved), receipt=receipt, destination_identity=destination_identity,
                                    digest=info['digest'] if gated else None, quarantine=quarantine)
                    recovery, fields = self.recovery(saved)
                    if standalone:
                        reason = (f"Quarantined at {removed['quarantine_path']} for {quarantine['days']} days; "
                                  f"restore with {self.restore_command(removed['restore_id'])}")
                    elif self.config.get('backup_copy_check', 'on') != 'off':
                        reason = 'DURABLE ELSEWHERE: every file SHA-256 verified at ' + saved.archive_path + recovery
                    else:
                        reason = 'Archive copy check disabled; copy at ' + saved.archive_path
                    self.log('archive', path, 'archive and remove' if saved else 'remove', size if standalone else info['freeable'], reason,
                             rule=rule, idle_days=days, category=category, allocated_bytes=size, **(removed if standalone else fields))
                    if gated:
                        self.consume(ident)
                except ValueError as exc:
                    self.skip('archive', path, size, exc, rule=rule, idle_days=days, category=category)
                except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                    self.log('archive', path, 'error', size, str(exc), rule=rule, idle_days=days, category=category)
                finally:
                    self.prefetched.pop(('guard', path, days), None)
                    self.prefetched.pop(('context', path, None), None)
                    self.prefetched.pop(('repositories', path, None), None)
                    self.checked.pop(path, None)
        finally:
            self.prefetched.clear()
            self.checked.clear()
            self.size_skips()
