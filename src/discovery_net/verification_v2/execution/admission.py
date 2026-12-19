"""Exclusive operator admission across processes, independent of the evidence store."""

import os
import stat
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from ..resources import AdmissionBusy, AdmissionDomain, AdmissionUnavailable

_MARKER = "unreconciled"


def _acquire(directory: Path) -> int:
    import fcntl

    if directory.resolve(strict=True) != directory:
        raise AdmissionUnavailable("configure an absolute, canonical operator directory")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise AdmissionUnavailable("the operator directory must be private")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AdmissionBusy("the operator domain is occupied") from error
        if not os.path.samestat(info, directory.stat(follow_symlinks=False)):
            raise AdmissionUnavailable("operator directory changed during admission")
        try:
            os.stat(_MARKER, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return fd
        raise AdmissionUnavailable("operator capacity is quarantined")
    except BaseException:
        os.close(fd)
        raise


class OperatorDomain(AdmissionDomain):
    """Share one fixed, operator-owned local directory across all participating engines.

    Provision it outside cache trees, with trusted ancestors. Never replace or
    unlink it. The factory does no recovery, preparation, or filesystem I/O.
    """

    def __init__(self, directory: Path) -> None:
        self._directory = directory

    @contextmanager
    def _exclusive(self) -> Generator[int, None, None]:
        try:
            fd = _acquire(self._directory)
        except (ImportError, OSError, ValueError) as error:
            raise AdmissionUnavailable("cannot establish operator admission") from error
        try:
            yield fd
        finally:
            # A supervisor retaining a duplicate still holds the lock after owner loss.
            os.close(fd)

    @contextmanager
    def admit(self) -> Generator[None, None, None]:
        """Refuse immediately before allowing any input preparation."""
        with self._exclusive():
            yield

    @contextmanager
    def reserve_host(self) -> Generator[int, None, None]:
        """Keep a persistent quarantine on owner loss or failed reconciliation."""
        with self._exclusive() as fd:
            try:
                os.mkdir(_MARKER, mode=0o700, dir_fd=fd)
                os.fsync(fd)
            except OSError as error:
                raise AdmissionUnavailable("cannot reserve operator capacity") from error
            yield fd
            # Only a clean exit from the trusted supervisor releases the reservation.
            os.rmdir(_MARKER, dir_fd=fd)
