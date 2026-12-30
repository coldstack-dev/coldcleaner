import argparse
from collections import Counter
import ctypes
import errno
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess

from . import reclaim_probe, reflink

FICLONE = 0x40049409
CLONE_NOFOLLOW = 0x0001
CLONE_BACKENDS = {
    'linux-fideduperange': 'linux-ficlone',
    'apfs-no-atomic-inplace': 'apfs-clonefile',
}

DEFAULT_INCLUDES = (
    '.mypy_cache', '.next', '.nuxt', '.pytest_cache', '.ruff_cache', '.svelte-kit', '.turbo', '.venv',
    'node_modules', 'target', 'venv',
)
SYMLINK_NOTE = (
    'symlinks are never cloned, so run your package manager in the new worktree to restore node_modules/.bin '
    'and virtual environment interpreters; cloned virtual environments still name the source path'
)


def include_name(value):
    name = value.casefold()
    if (not value or value in ('.', '..') or '/' in value or '\\' in value or '\0' in value
            or name == '.git' or name in reclaim_probe.AGENT_MARKER_DIRS):
        raise argparse.ArgumentTypeError(f'{value!r} is not a directory name that can be cloned')
    return value


def _git_text(repo, *args):
    return os.fsdecode(reflink._git(repo, *args)).removesuffix('\n')


def _git_names(repo, *args):
    return [os.fsdecode(name) for name in reflink._git(repo, *args).split(b'\0') if name]


def _check_branch(repo, branch):
    ref = f'refs/heads/{branch}'
    try:
        reflink._git(repo, 'check-ref-format', ref)
    except RuntimeError:
        raise ValueError(f'invalid branch name: {branch}') from None
    if branch.startswith('-'):
        raise ValueError(f'invalid branch name: {branch}')
    if reflink._git(repo, 'for-each-ref', '--format=%(refname)', ref):
        raise ValueError(f'branch already exists or is a prefix of one: {branch}')


def _ignored_in(worktree, rel):
    result = subprocess.run(['git', '-C', worktree, 'check-ignore', '-q', '--', f'{rel}/x'], capture_output=True)
    if result.returncode not in (0, 1):
        raise RuntimeError(os.fsdecode(result.stderr).strip() or 'git check-ignore failed')
    return result.returncode == 0


def _ignores_itself(directory):
    try:
        return '*' in (Path(directory) / '.gitignore').read_text(encoding='utf-8').splitlines()
    except (OSError, UnicodeDecodeError):
        return False


def _plan(repo, base, includes, device, protected_roots, skipped):
    at_base = set(_git_names(repo, 'ls-tree', '-r', '-t', '-z', '--name-only', base))
    listed = _git_names(repo, 'ls-files', '--others', '--ignored', '--exclude-standard', '--directory', '-z')
    open_writes = reflink._open_write_inodes()
    plan = []
    for name in listed:
        rel = name.rstrip('/')
        if not name.endswith('/') or os.path.basename(rel) not in includes:
            continue
        source = os.path.join(repo, rel)
        if os.path.realpath(source) != source or not os.path.isdir(source):
            skipped['symlink'] += 1
            continue
        if os.path.lexists(os.path.join(source, '.git')):
            skipped['nested_git_repo'] += 1
            continue
        if reflink._is_protected(source, protected_roots) or any(
                os.path.lexists(os.path.join(source, marker)) for marker in ('.keep-local', '.obsidian')):
            skipped['protected'] += 1
            continue
        if reflink._folder_has_active_lease(source):
            skipped['leased'] += 1
            continue
        if reflink._folder_has_active_agent_marker(source):
            skipped['active_agent_session'] += 1
            continue
        if rel in at_base:
            skipped['tracked_at_base'] += 1
            continue
        parent = os.path.dirname(rel)
        if parent and parent not in at_base:
            skipped['parent_missing_at_base'] += 1
            continue
        by_rel = {}
        reflink._scan_worktree(source, set(), open_writes, 0, skipped, by_rel, protected_roots, include_empty=True)
        files = []
        for file_rel, [(path, st, _)] in sorted(by_rel.items()):
            if st.st_dev == device:
                files.append((file_rel, path, st))
            else:
                skipped['cross_device'] += 1
        if files:
            plan.append((rel, files))
    return plan


def _darwin_libc():
    return ctypes.CDLL(None, use_errno=True)


def _clonefile(source, target):
    clonefile = getattr(_darwin_libc(), 'clonefile', None)
    if clonefile is None:
        raise reflink.UnsupportedReflinkError(errno.ENOTSUP, 'clonefile unavailable')
    if clonefile(os.fsencode(source), os.fsencode(target), CLONE_NOFOLLOW) != 0:
        code = ctypes.get_errno()
        if code in reflink.UNSUPPORTED_ERRNOS:
            raise reflink.UnsupportedReflinkError(code, os.strerror(code))
        raise OSError(code, os.strerror(code), target)


def _ficlone_ioctl(target_fd, source_fd):
    reflink.fcntl.ioctl(target_fd, FICLONE, source_fd)


def _ficlone(source_fd, target, source_st):
    target_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            _ficlone_ioctl(target_fd, source_fd)
        except OSError as exc:
            if exc.errno in reflink.UNSUPPORTED_ERRNOS:
                raise reflink.UnsupportedReflinkError(exc.errno, exc.strerror) from None
            raise
        os.fchmod(target_fd, stat.S_IMODE(source_st.st_mode))
        os.utime(target_fd, ns=(source_st.st_atime_ns, source_st.st_mtime_ns))
    finally:
        os.close(target_fd)


def _content_key(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid, st.st_nlink)


def _clone_new_file(source, target, source_st, backend):
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if reflink._stat_key(os.fstat(source_fd)) != reflink._stat_key(source_st):
            raise reflink.FileChangedError(f'{source} changed before clone')
        if backend == 'apfs-clonefile':
            _clonefile(source, target)
        else:
            _ficlone(source_fd, target, source_st)
        for current in (os.fstat(source_fd), os.lstat(source)):
            if _content_key(current) != _content_key(source_st):
                raise reflink.FileChangedError(f'{source} changed during clone')
        made = os.lstat(target)
        if not stat.S_ISREG(made.st_mode) or made.st_size != source_st.st_size:
            raise reflink.FileChangedError(f'{source} changed during clone')
    finally:
        os.close(source_fd)


def _probe_clone(directory, plan, backend):
    _, source, st = max((item for _, files in plan for item in files), key=lambda item: item[2].st_size)
    probe_dir = os.path.join(directory, f'.coldcleaner-worktree-{secrets.token_hex(8)}.tmp')
    os.mkdir(probe_dir, 0o700)
    try:
        _clone_new_file(source, os.path.join(probe_dir, 'probe'), st, backend)
    finally:
        shutil.rmtree(probe_dir)


def _clone_directory(destination, rel, files, backend):
    target = os.path.join(destination, rel)
    parent = os.path.dirname(target)
    if os.path.realpath(parent) != parent or not os.path.isdir(parent):
        raise OSError('parent is not a directory in the new worktree')
    if os.path.lexists(target):
        raise OSError('already exists in the new worktree')
    staging = os.path.join(parent, f'.coldcleaner-worktree-{secrets.token_hex(8)}.tmp')
    os.mkdir(staging)
    try:
        for file_rel, source, st in files:
            made = os.path.join(staging, file_rel)
            os.makedirs(os.path.dirname(made), exist_ok=True)
            _clone_new_file(source, made, st, backend)
        os.rename(staging, target)
    except BaseException:
        shutil.rmtree(staging)
        raise


def create(path, *, repo='.', branch=None, base='HEAD', includes=(), apply=False, protected=(), backend_detector=None):
    detect = backend_detector or reflink.detect_backend
    includes = set(includes or DEFAULT_INCLUDES)
    protected_roots = reflink._protected_roots(protected)
    try:
        repo = os.path.realpath(_git_text(repo, 'rev-parse', '--show-toplevel'))
        base = _git_text(repo, 'rev-parse', '--verify', '--end-of-options', f'{base}^{{commit}}')
        common = os.path.realpath(_git_text(repo, 'rev-parse', '--path-format=absolute', '--git-common-dir'))
    except RuntimeError as exc:
        raise ValueError(str(exc)) from None
    if branch is not None:
        _check_branch(repo, branch)
    requested = os.path.abspath(os.path.expanduser(path))
    destination = os.path.join(os.path.realpath(os.path.dirname(requested)), os.path.basename(requested))
    if os.path.lexists(destination):
        raise ValueError(f'destination already exists: {destination}')
    if Path(destination).is_relative_to(common) or any(
            part.casefold() == '.git' for part in Path(destination).parts):
        raise ValueError(f'destination is inside Git metadata: {destination}')
    for location in (repo, destination):
        if reflink._is_protected(location, protected_roots):
            raise ValueError(f'protected location: {location}')
    ancestor = os.path.dirname(destination)
    while not os.path.isdir(ancestor):
        if os.path.lexists(ancestor):
            raise ValueError(f'not a directory: {ancestor}')
        ancestor = os.path.dirname(ancestor)

    device = os.stat(ancestor).st_dev
    backend = 'unsupported'
    if os.stat(repo).st_dev == device:
        found = detect(ancestor)
        if found == detect(repo):
            backend = CLONE_BACKENDS.get(found, 'unsupported')
    skipped = Counter()
    plan = _plan(repo, base, includes, device, protected_roots, skipped)
    for rel, _ in plan:
        if Path(destination).is_relative_to(os.path.join(repo, rel)):
            raise ValueError(f'destination is inside a directory to clone: {rel}')
    directories = [dict(path=rel, files=len(files), bytes=sum(st.st_size for _, _, st in files), action='would clone')
                   for rel, files in plan]
    result = dict(
        status='ok',
        mode='apply' if apply else 'dry-run',
        backend=backend,
        apply_supported=backend != 'unsupported',
        repo=repo,
        worktree=destination,
        branch=branch,
        base=base,
        created=False,
        directories=directories,
        cloned_files=0,
        cloned_bytes=0,
        estimated_saved_bytes=sum(item['bytes'] for item in directories),
        skipped=skipped,
        notes=[SYMLINK_NOTE] if plan else [],
        errors=[],
    )
    if backend != 'unsupported' and apply and plan:
        try:
            _probe_clone(ancestor, plan, backend)
        except reflink.UnsupportedReflinkError:
            backend = 'unsupported'
        except OSError as exc:
            result.update(status='incomplete', errors=[f'clone check failed, nothing created: {exc}'])
            return result
    if backend == 'unsupported':
        for item in directories:
            item['action'] = 'unsupported'
        result.update(status='unsupported', backend='unsupported', apply_supported=False, estimated_saved_bytes=0)
        result['notes'].append('source and destination must share one Btrfs, XFS or APFS volume that supports '
                               'copy-on-write clones; nothing was created or copied')
        return result
    if not apply:
        return result

    mode = ['-b', branch] if branch is not None else ['--detach']
    added = subprocess.run(['git', '-C', repo, 'worktree', 'add', *mode, '--', destination, base], capture_output=True)
    result['created'] = os.path.lexists(destination)
    if added.returncode:
        for item in directories:
            item['action'] = 'skipped'
        result.update(status='incomplete', errors=[os.fsdecode(added.stderr).strip() or 'git worktree add failed'])
        return result
    for item, (rel, files) in zip(directories, plan):
        try:
            if not _ignored_in(destination, rel) and not _ignores_itself(os.path.join(repo, rel)):
                item['action'] = 'skipped'
                skipped['not_ignored_at_base'] += 1
                continue
            _clone_directory(destination, rel, files, backend)
        except (OSError, RuntimeError) as exc:
            item['action'] = 'failed'
            result['errors'].append(f'{rel}: {exc}')
            continue
        item['action'] = 'cloned'
        result['cloned_files'] += item['files']
        result['cloned_bytes'] += item['bytes']
    if result['errors']:
        result['status'] = 'incomplete'
    return result


def render_text(result):
    size = reflink._format_bytes
    lines = [
        f"Mode: {result['mode']} (backend: {result['backend']}, status: {result['status']})",
        f"Worktree: {result['worktree']} ({result['branch'] or 'detached'} at {result['base']})",
    ]
    if result['mode'] == 'apply':
        lines.append(f"Created: {'yes' if result['created'] else 'no'}; "
                     f"cloned {result['cloned_files']} files, {size(result['cloned_bytes'])}")
    else:
        lines.append(f"Estimated savings: {size(result['estimated_saved_bytes'])}")
    for item in result['directories']:
        lines.append(f"  {item['action']}  {size(item['bytes'])}  {item['path']} ({item['files']} files)")
    if result['skipped']:
        lines.append('Skipped: ' + ', '.join(f'{key}={count}' for key, count in sorted(result['skipped'].items())))
    lines.extend(f'Note: {note}' for note in result['notes'])
    lines.extend(f'Error: {error}' for error in result['errors'])
    if result['mode'] == 'dry-run' and result['apply_supported']:
        lines.append('Dry run. Rerun with --apply to create the worktree.')
    return '\n'.join(lines)
