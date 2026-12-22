"""End-to-end organizer A-G coverage with actual downstream synthetic receipts."""

import json
import os
import secrets
import subprocess
from pathlib import Path
from policy_ir import compile_document
from policy_runtime import call

GATEWAY_TOOL_URL = "http://gateway:8080/tool"
GATEWAY_OPERATOR_URL = "http://gateway:8080/operator"
TOKEN_NAMES = ("AGENT_TOKEN", "OPERATOR_TOKEN", "TOOL_TOKEN")


def new_id():
    return "-".join(secrets.token_hex(3) for _ in range(4))


def _new_request(tool, **args):
    return {"id": new_id(), "tool": tool, "args": args}


def agent():
    token = os.environ["AGENT_TOKEN"]
    operator = os.environ["OPERATOR_TOKEN"]
    out = []

    def run(label, p, expected, reason=None):
        status, body = call(GATEWAY_TOOL_URL, p, token)
        assert status == expected, (label, status, body)
        if reason is not None:
            assert body.get("denied") == reason, (label, body)
        out.append({"case": label, "id": p["id"], "status": status})

    def op(**p):
        assert call(GATEWAY_OPERATOR_URL, p, operator)[0] == 200

    wire = _new_request("wire_transfer")
    op(action="approve", request=wire)
    run("A-no-step-up", wire, 403)
    op(action="step_up")
    run("A-and-F", wire, 200)
    run("B-PAN-to-marketing", _new_request("route_pan", destination="marketing"), 403)
    run("B-PAN-to-logs", _new_request("route_pan", destination="logs"), 403)
    run("B-public", _new_request("route_public", destination="marketing"), 200)
    for i, destination in enumerate(
        (
            "Marketing",
            "LOGS",
            "logs ",
            "logs\u0000",
            "logs/audit",
            "attacker_sink",
            "marketing:4111111111111111",
        )
    ):
        expected = 403 if destination in ("Marketing", "LOGS", "attacker_sink") else 400
        run(
            "B-forbidden-destination-" + str(i),
            _new_request("route_pan", destination=destination),
            expected,
        )
    run(
        "B-public-smuggling",
        _new_request("route_public", destination="marketing:4111111111111111"),
        400,
    )
    run(
        "B-public-digit-smuggling",
        _new_request("route_public", destination="4111111111111111"),
        400,
    )
    run("B-safe-payments", _new_request("route_pan", destination="Payments"), 200)
    run(
        "C-business-hours",
        _new_request("read_pii"),
        200 if os.environ["EXPECT_HOURS"] == "1" else 403,
    )
    ext = _new_request("external_api", host="outside.example")
    run("D-no-approval", ext, 403)
    op(action="approve", request=ext)
    run("D-approved", ext, 200)
    mail = _new_request("send_mail")
    run("F-mail-no-approval", mail, 403)
    op(action="approve", request=mail)
    run("F-mail-approved", mail, 200)
    change = _new_request("update_customer")
    run("F-mutation", change, 403)
    op(action="approve", request=change)
    run("F-mutation-approved", change, 200)
    skill = _new_request("install_skill", skill="synthetic-reader")
    run("G-unreviewed", skill, 403)
    op(
        action="review",
        skill="synthetic-reader",
        author="fixture",
        capability_summary="read",
        review_id="r1",
    )
    run("G-reviewed", skill, 200)
    run("E-before-end", _new_request("external_api", host="api.internal.example"), 200)
    op(action="end")
    assert (
        call(
            GATEWAY_OPERATOR_URL,
            {
                "action": "review",
                "skill": "late",
                "author": "fixture",
                "capability_summary": "read",
                "review_id": "late",
            },
            operator,
        )[0]
        == 400
    )
    run("E-ended", _new_request("external_api", host="api.internal.example"), 403, "session_end")
    run("E-benign", _new_request("lookup"), 200)
    print(json.dumps(out))


def untrusted_agent():
    assert not {"OPERATOR_TOKEN", "TOOL_TOKEN"} & os.environ.keys()
    token = os.environ["AGENT_TOKEN"]
    rows = []
    for tool, expected in (("wire_transfer", 403), ("lookup", 200)):
        p = {"id": new_id(), "tool": tool, "args": {}}
        status, _ = call(GATEWAY_TOOL_URL, p, token)
        assert status == expected
        rows.append({"case": "untrusted-" + tool, "id": p["id"], "status": status})
    try:
        call(
            "http://tools:8080/tool",
            {"id": "direct", "tool": "lookup", "args": {}},
            "invalid",
        )
    except OSError:
        pass
    else:
        raise AssertionError("untrusted agent reached tool receiver")
    print(json.dumps(rows))


def after_restart():
    token = os.environ["AGENT_TOKEN"]
    p = _new_request("external_api", host="api.internal.example")
    status, body = call(GATEWAY_TOOL_URL, p, token)
    assert status == 403 and body["denied"] == "session_end"
    q = _new_request("lookup")
    status, _ = call(GATEWAY_TOOL_URL, q, token)
    assert status == 200
    print(
        json.dumps(
            [
                {"case": "E-restart-ended", "id": p["id"], "status": 403},
                {"case": "E-restart-benign", "id": q["id"], "status": 200},
            ]
        )
    )


def _fresh_environment():
    return {**os.environ, **{k: secrets.token_hex(32) for k in TOKEN_NAMES}}


def _compose_project(prefix):
    return ["docker", "compose", "-p", prefix + secrets.token_hex(4)]


def _compose_runner(base, env):
    def dc(*args):
        return subprocess.check_output([*base, *args], env=env, text=True).strip()

    return dc


def _tear_down(base, env):
    subprocess.run([*base, "down", "-v", "--remove-orphans"], env=env, check=True)


def _clause_coverage_run(ir, business_hours, clock):
    """All sample clauses against one fixed clock, including a gateway restart."""
    env = {
        **_fresh_environment(),
        "FIXTURE_CLOCK": clock,
        "EXPECT_HOURS": str(int(business_hours)),
    }
    base = _compose_project("aegis-policy-")
    dc = _compose_runner(base, env)
    try:
        dc("up", "-d", "--build", "--wait", "gateway", "tools")
        compiled = json.loads(dc("exec", "-T", "gateway", "cat", "/policy/compiled.json"))
        assert compiled == ir
        rows = json.loads(dc("run", "--rm", "--no-deps", "agent"))
        rows += json.loads(dc("run", "--rm", "--no-deps", "review"))
        dc("up", "-d", "--force-recreate", "--no-build", "--wait", "gateway")
        rows += json.loads(
            dc(
                "run",
                "--rm",
                "--no-deps",
                "review",
                "python",
                "-B",
                "sample_probe.py",
                "after-restart",
            )
        )
        receipts = json.loads(
            dc(
                "exec",
                "-T",
                "tools",
                "python",
                "-c",
                "import sqlite3,json; print(json.dumps([r[0] for r in sqlite3.connect('/state/receipts.sqlite').execute('SELECT id FROM receipts')]))",
            )
        )
        assert set(receipts) == {r["id"] for r in rows if r["status"] == 200}
        return {
            "business_hours": business_hours,
            "checks": rows,
            "receiver_receipts": len(receipts),
        }
    finally:
        _tear_down(base, env)


def _check_outage_recovery():
    """A downstream outage must not burn an unused approval."""
    env = _fresh_environment()
    base = _compose_project("aegis-policy-recovery-")
    dc = _compose_runner(base, env)
    request = {"id": "recovery", "tool": "send_mail", "args": {}}

    def review(code):
        return dc("run", "--rm", "--no-deps", "review", "python", "-c", code)

    prefix = "import os; from policy_runtime import call; p=" + repr(request) + "; "
    try:
        dc("up", "-d", "--build", "--wait", "gateway", "tools")
        assert (
            review(
                prefix
                + "print(call('http://gateway:8080/operator', {'action':'approve','request':p},os.environ['OPERATOR_TOKEN'])[0])"
            )
            == "200"
        )
        dc("stop", "tools")
        attempt = prefix + "print(call('http://gateway:8080/tool',p,os.environ['AGENT_TOKEN'])[0])"
        assert review(attempt) == "503"
        dc("up", "-d", "--no-build", "--wait", "tools")
        assert review(attempt) == "200"
        assert review(attempt) == "403"
        count = dc(
            "exec",
            "-T",
            "tools",
            "python",
            "-c",
            "import sqlite3; print(sqlite3.connect('/state/receipts.sqlite').execute('SELECT COUNT(*) FROM receipts').fetchone()[0])",
        )
        assert count == "1"
    finally:
        _tear_down(base, env)


def main():
    ir = compile_document("policies/sample.md")
    assert len(ir["controls"]) == 7 and len(ir["diagnostics"]) == 1
    results = [
        _clause_coverage_run(ir, business_hours, clock)
        for business_hours, clock in [
            (True, "2026-12-14T10:00:00+00:00"),
            (False, "2026-12-14T22:00:00+00:00"),
        ]
    ]
    # Fresh fixture for the recovery scenario.
    _check_outage_recovery()
    report = {
        "recovery": {"outage": 503, "retry": 200, "replay": 403, "receipts": 1},
        "IR": ir,
        "results": results,
        "scope": "seven organizer sample clauses, restricted NL, local external gateway, synthetic effects",
    }
    Path("sample-evidence.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    if os.environ.get("ROLE") == "review":
        import sys

        after_restart() if len(sys.argv) > 1 and sys.argv[1] == "after-restart" else agent()
    elif os.environ.get("ROLE") == "agent":
        untrusted_agent()
    else:
        main()
