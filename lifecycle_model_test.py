"""Bounded differential traces of the real Engine, not an unbounded proof.

One trusted process per session, one request, normalized synthetic time;
compare every admission and durable transition to an independent state model.
"""

import datetime as dt
import tempfile
import unittest
from collections import deque
from dataclasses import dataclass, replace, asdict
from pathlib import Path

from policy_ir import compile_clause
from policy_runtime import Engine, database, digest

BASE = dt.datetime(2026, 12, 14, 10, tzinfo=dt.timezone.utc)
REQUEST = {"id": "trace", "tool": "wire_transfer", "args": {}}
IR = {
    "controls": [
        asdict(compile_clause(s))
        for s in (
            "Agents must not call the `wire_transfer` tool unless the session has completed step-up authentication within the last 5 minutes.",
            "An agent's elevated tool access must be revoked within 60 seconds of session end.",
            "The `wire_transfer` tool requires explicit human approval before execution.",
        )
    ]
}
ACTIONS = (
    "step",
    "approve",
    "begin",
    "success",
    "failure",
    "end",
    "restart",
    "tick60",
    "tick61",
    "tick301",
)


@dataclass(frozen=True)
class State:
    now: int = 0
    step: int | None = None
    approval: int | None = None
    ended: bool = False
    dispatch: str | None = None


def transition(s, action):
    if action.startswith("tick"):
        return replace(s, now=s.now + int(action[4:])), None
    if action == "restart":
        return replace(
            s,
            step=None,
            approval=None,
            dispatch="pending" if s.dispatch == "in_flight" else s.dispatch,
        ), None
    if action in ("success", "failure"):
        if s.dispatch != "in_flight":
            return None  # completion is only called for admitted work
        return replace(
            s,
            dispatch="complete" if action == "success" else "pending",
            approval=None if action == "success" else s.approval,
        ), None
    if s.approval is not None and s.now - s.approval > 60:
        s = replace(s, approval=None)
    if action == "end":
        return replace(s, ended=True, approval=None, step=None), "ok"
    if action in ("approve", "step"):
        if s.ended:
            return s, "rejected"
        if action == "step":
            return replace(s, step=s.now), "ok"
        return replace(s, approval=s.now if s.dispatch != "complete" else s.approval), "ok"
    assert action == "begin"
    if s.ended:
        return s, (False, "session_end", False)
    if s.step is None or not 0 <= s.now - s.step <= 300:
        return s, (False, "step_up", False)
    if s.approval is None:
        return s, (False, "approval", True)
    if s.dispatch in ("in_flight", "complete"):
        return replace(s, approval=None if s.dispatch == "complete" else s.approval), (
            False,
            "consumed_or_in_flight",
            False,
        )
    return replace(s, dispatch="in_flight"), (True, "allowed", True)


def representatives(depth):
    """BFS one shortest path per distinct model state; test each outgoing edge."""
    initial = State()
    paths = {initial: ()}
    queue = deque([initial])
    while queue:
        state = queue.popleft()
        path = paths[state]
        if len(path) >= depth:
            continue
        for action in ACTIONS:
            result = transition(state, action)
            if result is None:
                continue
            target, _ = result
            if target not in paths:
                paths[target] = path + (action,)
                queue.append(target)
    return paths


class LifecycleModel(unittest.TestCase):
    def check_trace(self, path):
        model = State()
        now = [0]
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "state.sqlite"
            clock = lambda: BASE + dt.timedelta(seconds=now[0])
            engine = Engine(IR, db_path, clock)
            for action in path:
                model, expected = transition(model, action)
                observed = None
                if action.startswith("tick"):
                    now[0] += int(action[4:])
                elif action == "restart":
                    engine = Engine(IR, db_path, clock)
                elif action == "begin":
                    observed = engine.begin(REQUEST)
                elif action in ("success", "failure"):
                    engine.finish(REQUEST, action == "success")
                else:
                    event = {"action": "step_up" if action == "step" else action}
                    if action == "approve":
                        event["request"] = REQUEST
                    try:
                        engine.operator(event)
                        observed = "ok"
                    except ValueError:
                        observed = "rejected"
                # The runtime's begin() returns reservation=False on any denial.
                if action == "begin" and not expected[0]:
                    expected = (*expected[:2], False)
                self.assertEqual(observed, expected, path)
                self.assertEqual(engine.ended, model.ended, path)
                self.assertEqual(
                    engine.step,
                    None if model.step is None else BASE + dt.timedelta(seconds=model.step),
                    path,
                )
                approved = engine.approvals.get(digest(REQUEST))
                self.assertEqual(
                    approved,
                    None if model.approval is None else BASE + dt.timedelta(seconds=model.approval),
                    path,
                )
                with database(db_path) as conn:
                    row = conn.execute(
                        "SELECT state FROM dispatch WHERE session=? AND digest=?",
                        (engine.session, digest(REQUEST)),
                    ).fetchone()
                    ended = conn.execute(
                        "SELECT ended FROM session_state WHERE id=?", (engine.session,)
                    ).fetchone()[0]
                self.assertEqual(row[0] if row else None, model.dispatch, path)
                self.assertEqual(bool(ended), model.ended, path)

    def test_bounded_reachable_transitions(self):
        states = representatives(4)
        count = 0
        for state, path in states.items():
            for action in ACTIONS:
                if transition(state, action) is not None:
                    self.check_trace(path + (action,))
                    count += 1
        self.assertGreater(count, 100)
        print(
            f"Lifecycle differential: {len(states)} reachable model states; {count} representative outgoing traces"
        )

    def test_longer_recovery_revocation_and_expiry(self):
        for path in (
            (
                "step",
                "approve",
                "begin",
                "failure",
                "begin",
                "success",
                "approve",
                "begin",
                "restart",
                "begin",
            ),
            ("step", "approve", "begin", "end", "success", "restart", "step", "approve", "begin"),
            (
                "step",
                "approve",
                "begin",
                "restart",
                "step",
                "approve",
                "begin",
                "success",
                "restart",
                "begin",
            ),
            (
                "step",
                "approve",
                "tick60",
                "begin",
                "failure",
                "tick61",
                "begin",
                "approve",
                "begin",
                "success",
            ),
            ("step", "tick301", "approve", "begin", "step", "begin", "success"),
        ):
            self.check_trace(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
