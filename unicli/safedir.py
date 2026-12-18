"""Directories the root service writes into for someone else.

open_dir() resolves the path once, then opens it one component at a time
without following links, so a directory swapped for a link while the service
works fails instead of sending its files elsewhere. Do the file work relative
to the returned descriptor (dir_fd=).
"""
from __future__ import annotations

import os

from .errors import APIError

FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def open_dir(path: str, owner: int | None = None) -> int:
    """An open descriptor of the directory path; with owner (a uid), only a
    directory that user owns."""
    if not os.path.isabs(path):
        raise APIError(f"{path}: give an absolute path")
    real = os.path.realpath(path)
    fd = os.open("/", FLAGS)
    try:
        for part in [p for p in real.split("/") if p]:
            nfd = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = nfd
        if owner is not None and os.fstat(fd).st_uid != owner:
            raise APIError(f"{path}: not your directory")
        return fd
    except OSError as e:
        os.close(fd)
        raise APIError(f"{path}: {e.strerror}") from None
    except BaseException:
        os.close(fd)
        raise


def exists(name: str, fd: int) -> bool:
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def create(name: str, fd: int):
    """A new file name in the directory fd (never an existing one or a link)."""
    return os.fdopen(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644,
                             dir_fd=fd), "wb")
