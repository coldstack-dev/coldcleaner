import errno
import os
import stat


def _open(path, flags):
    return os.open(path, flags | getattr(os, 'O_NONBLOCK', 0))


def open_at(name, directory):
    def opener(path, flags):
        before = os.stat(path, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise OSError(errno.EINVAL, 'Not a regular file')
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            after = os.fstat(fd)
            if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
                raise OSError(errno.EINVAL, 'File changed while opening')
        except BaseException:
            os.close(fd)
            raise
        return fd

    return open(name, 'rb', opener=opener)


def read(path, limit):
    with open(path, 'rb', opener=_open) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise OSError(errno.EINVAL, 'Not a regular file', str(path))
        return read_bounded(source, limit)


def read_bounded(source, limit):
    data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f'file is larger than {limit} bytes')
    return data
