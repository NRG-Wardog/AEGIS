"""Read-only live policy source. Cache validated and lowered snapshots."""

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import sqlite3
import threading
from action_registry import TOOLS
from policy_store import active_snapshot, decode_active
from predicate_ir import lower


class PolicyUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Snapshot:
    version: int
    ir: dict
    checks: tuple
    required: tuple
    provenance: frozenset


class LivePolicy:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._row = None
        self._snapshot = None

    @contextmanager
    def admission(self):
        with ExitStack() as stack:
            try:
                row = stack.enter_context(active_snapshot(self.path))
                with self._lock:
                    if self._row is not None:
                        if row[0] < self._row[0]:
                            raise ValueError("policy version rollback")
                        if row[0] == self._row[0] and row != self._row:
                            raise ValueError("approved version changed in place")
                    if row != self._row:
                        ir = decode_active(row)
                        checks, required = lower(ir, TOOLS)
                        fields = frozenset(
                            field
                            for rule in ir["controls"]
                            if rule["kind"] == "provenance"
                            for field in rule["params"]["required"]
                        )
                        self._snapshot = Snapshot(row[0], ir, tuple(checks), required, fields)
                        self._row = row
                    snapshot = self._snapshot
            except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError) as exc:
                raise PolicyUnavailable("policy unavailable or invalid") from exc
            # Keep the SQLite read lock until admission completes. In DELETE
            # journal mode a writer cannot commit a replacement during it.
            yield snapshot

    def status(self):
        with self.admission() as snapshot:
            return snapshot.version
