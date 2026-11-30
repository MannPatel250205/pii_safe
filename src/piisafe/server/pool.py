"""Long-lived guards, one per (tenant, session), each behind its own (in-process) lock.

Loading a session decrypts its whole registry, so guards are cached (LRU).
The per-session lock is what keeps aliases correct under concurrency: two
requests for the same session can never both allocate USER_005.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from piisafe.config import DEFAULT_TENANT
from piisafe.exceptions import SessionNotFoundError
from piisafe.guard import PIISafeGuard
from piisafe.policy import Policy

_Key = tuple[str, str]  # (tenant, session_id)


class GuardPool:
    def __init__(
        self,
        state_dir: Path,
        policy: Callable[[str], Policy],
        max_size: int = 32,
        database_url: str | None = None,
        key_provider: str | None = None,
    ) -> None:
        self.state_dir = state_dir
        self._database_url = database_url
        self._key_provider = key_provider
        self._policy = policy
        self._max = max_size
        self._guards: OrderedDict[_Key, PIISafeGuard] = OrderedDict()
        self._built_at: dict[_Key, int] = {}
        self._generation = 0
        self._locks: dict[_Key, threading.Lock] = {}
        self._mutex = threading.Lock()

    def _lock_for(self, key: _Key) -> threading.Lock:
        with self._mutex:
            return self._locks.setdefault(key, threading.Lock())

    @contextmanager
    def session(
        self, session_id: str, *, tenant: str = DEFAULT_TENANT, create: bool = True,
        store_exists: Callable[[str], bool] | None = None,
    ) -> Iterator[PIISafeGuard]:
        key = (tenant, session_id)
        lock = self._lock_for(key)
        with lock:
            guard = self._guards.get(key)
            if guard is not None and self._built_at.get(key) != self._generation:
                with self._mutex:  # policy changed since this guard was built: rebuild it
                    self._guards.pop(key, None)
                guard.close()
                guard = None
            if guard is None:
                if not create and store_exists is not None and not store_exists(session_id):
                    raise SessionNotFoundError(f"session '{session_id}' not found")
                guard = PIISafeGuard(self._policy(tenant), session_id, state_dir=self.state_dir,
                                     database_url=self._database_url, key_provider=self._key_provider,
                                     tenant=tenant)
                with self._mutex:
                    self._guards[key] = guard
                    self._built_at[key] = self._generation
            with self._mutex:
                self._guards.move_to_end(key)
            try:
                # exclusive(): cross-process lock + reload if another replica / the CLI
                # changed this session; writes everything back on exit.
                with guard.exclusive():
                    yield guard
            finally:
                guard.block_mode = "raise"
        self._evict()

    def _evict(self) -> None:
        while True:
            with self._mutex:
                if len(self._guards) <= self._max:
                    return
                tenant, sid = next(iter(self._guards))
            self.drop(sid, tenant)

    def drop(self, session_id: str, tenant: str = DEFAULT_TENANT) -> None:
        """Close and forget a session's guard (after delete, merge-by-CLI, policy change)."""
        key = (tenant, session_id)
        lock = self._lock_for(key)
        with lock:
            with self._mutex:
                guard = self._guards.pop(key, None)
            if guard is not None:
                guard.close()

    def invalidate(self) -> None:
        """Policy changed: guards are rebuilt lazily on their next use (safe from any thread)."""
        with self._mutex:
            self._generation += 1

    def clear(self) -> None:
        with self._mutex:
            keys = list(self._guards)
        for tenant, sid in keys:
            self.drop(sid, tenant)
