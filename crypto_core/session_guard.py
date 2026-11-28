"""Worker-local admission and a short, serialized publication/commit boundary.

This does not authenticate users. UI admission uses the existing locked window.
A completed commit is never undone when a session is subsequently revoked.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import threading

_current = ContextVar('module_session', default=None)

class SessionExpired(ValueError):
    pass

class SessionLease:
    def __init__(self):
        self._lock = threading.RLock()
        self._revoked = threading.Event()

    @property
    def active(self):
        return not self._revoked.is_set()

    def request_revoke(self):
        # Immediately reject queued work/results, even if publication is active.
        self._revoked.set()

    def wait_for_commits(self):
        # Completion barrier: after this returns, no previously admitted
        # publication can still be pending. Never undo a completed commit.
        with self._lock:
            pass

    def revoke(self):
        self.request_revoke()
        self.wait_for_commits()

    @contextmanager
    def commit(self):
        with self._lock:
            if not self.active:
                raise SessionExpired('Sesi terkunci; operasi belum disimpan dibatalkan.')
            yield

@contextmanager
def using_session(session):
    marker = _current.set(session)
    try:
        yield
    finally:
        _current.reset(marker)

def current_session():
    return _current.get()

def require_session():
    session = current_session()
    if session is not None and not session.active:
        raise SessionExpired('Sesi autentikasi tidak berlaku.')

@contextmanager
def commit_guard():
    session = current_session()
    if session is None:  # Core APIs also serve isolated non-GUI tests.
        yield
    else:
        with session.commit():
            yield
