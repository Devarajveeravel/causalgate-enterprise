"""Single serving process per deployment (supported topology for v1.x).

The Scenario Engine keeps running executions, approval futures and live event notification in the memory of the
API process, and SQLite is a single-writer database. A second API process - another Uvicorn worker, a second
container on the same volume, or a second Kubernetes replica on the same PostgreSQL database - could not pause,
resume, cancel or approve an execution owned by the first one. Instead of degrading silently, the serving process
takes an exclusive lease at startup and a second process refuses to start:

* a file lock on ``<data_dir>/.causalgate-serve.lock`` (every deployment; covers SQLite, the demo workspace and
  scenario sandboxes, and any processes that share the data volume), and
* for PostgreSQL, a session-level advisory lock held on a dedicated connection for the life of the process
  (covers replicas on different hosts that share the database).

CLI maintenance commands that must not run next to a live server (demo reset, restore) check the same lease.
"""

from __future__ import annotations

import contextlib
import logging
import os
from pathlib import Path
from typing import Any

from causalgate.config import Settings

log = logging.getLogger(__name__)

ADVISORY_LOCK_KEY = 0x0C0A5A1E  # arbitrary, stable: "CausalGate serve"
LOCK_NAME = ".causalgate-serve.lock"


class SingleProcessViolation(RuntimeError):
    """Raised when another CausalGate API process already serves this data directory or database."""


class ProcessLease:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._fd: int | None = None
        self._pg: Any = None

    @property
    def lock_path(self) -> Path:
        return self.settings.data_dir / LOCK_NAME

    def acquire(self) -> None:
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        if not _try_lock(fd):
            os.close(fd)
            raise SingleProcessViolation(
                f"another CausalGate API process already serves {self.settings.data_dir} "
                "(supported topology: exactly one API process per deployment - run uvicorn with --workers 1 "
                "and one replica; see docs/DEPLOYMENT.md)"
            )
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode())
        self._fd = fd
        url = self.settings.resolved_database_url
        # Only an enabled live plane uses the configured database; a disabled plane is never contacted.
        if self.settings.live_environment_enabled and url.startswith("postgresql"):
            try:
                self._pg = _pg_advisory_lock(url)
            except SingleProcessViolation:
                self.release()
                raise

    def release(self) -> None:
        if self._pg is not None:
            with contextlib.suppress(Exception):
                self._pg.close()
            self._pg = None
        if self._fd is not None:
            with contextlib.suppress(OSError):
                _unlock(self._fd)
                os.close(self._fd)
            self._fd = None

    @staticmethod
    def is_held(settings: Settings) -> bool:
        """True if a serving process currently holds the lease for this data directory."""
        path = settings.data_dir / LOCK_NAME
        if not path.exists():
            return False
        fd = os.open(path, os.O_RDWR)
        try:
            if _try_lock(fd):
                _unlock(fd)
                return False
            return True
        finally:
            os.close(fd)


def _try_lock(fd: int) -> bool:
    try:
        import fcntl

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True
    except ImportError:  # pragma: no cover - Windows development hosts
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        except OSError:
            return False
        return True


def _unlock(fd: int) -> None:
    try:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)
    except ImportError:  # pragma: no cover - Windows development hosts
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]


def _pg_advisory_lock(url: str) -> Any:
    import psycopg

    dsn = url.replace("postgresql+psycopg://", "postgresql://", 1)
    conn = psycopg.connect(dsn, autocommit=True)
    got = conn.execute("SELECT pg_try_advisory_lock(%s)", (ADVISORY_LOCK_KEY,)).fetchone()
    if not got or not got[0]:
        conn.close()
        raise SingleProcessViolation(
            "another CausalGate API process already serves this PostgreSQL database (supported topology: exactly "
            "one API process per deployment; Kubernetes replicas: 1)"
        )
    return conn
