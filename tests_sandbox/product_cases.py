"""Deterministic 1,000-case lanes with independent expectations.

No network LLM is used. Every case has a stable ID and a varying input;
the hybrid lane uses a scripted, untrusted provider boundary.
"""

import hashlib
import json
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from generic_policy import load_registry, validate_values, decide, strict_json
from policy_source import partition, check_coverage

N = 1000
LANES = (
    "catalog",
    "offline",
    "hybrid",
    "smt",
    "review",
    "custody",
    "operations",
    "runtime",
    "audit",
    "schema_advanced",
    "temporal",
    "nlp_semantics",
    "ws_contract",
    "file_facts",
    "e2e",
)


def expect_error(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (ValueError, TypeError, KeyError):
        return
    raise AssertionError("expected rejection")


def require(condition, detail="expectation failed"):
    if not condition:
        raise AssertionError(detail)


def raw_registry(name="change_limit"):
    return {
        "tools": {
            name: {
                "description": "Synthetic operation",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "amount": {"type": "integer", "minimum": 0, "maximum": 100000},
                        "destination": {"type": "string", "enum": ["internal", "external"]},
                    },
                    "required": ["amount", "destination"],
                    "additionalProperties": False,
                },
            },
            "read": {
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                }
            },
        },
        "contextSchema": {
            "type": "object",
            "properties": {"approved": {"type": "boolean"}},
            "required": ["approved"],
            "additionalProperties": False,
        },
    }


def registry(name="change_limit"):
    return load_registry(raw_registry(name))


def cmp(op, field, value):
    return {"op": op, "left": {"field": field}, "right": {"value": value}}


def rule(effect, condition, action="change_limit"):
    return {"effect": effect, "action": action, "condition": condition}


def typed(result):
    return [(r["id"], r["result"]["ir"]["params"]) for r in result["rules"]]


def args(amount, dest="internal"):
    return {"amount": amount, "destination": dest}


def ctx(approved=False):
    return {"approved": approved}


def oracle(limit, amount, dest, approved):
    return amount < limit and dest == "internal" and approved


def catalog(i):
    name = "dynamic_" + str(i)
    raw = raw_registry(name)
    spec = raw["tools"][name]["inputSchema"]
    variant = i % 10
    if variant == 0:
        spec["properties"]["amount"]["type"] = "array"
    elif variant == 1:
        spec["required"].remove("amount")
    elif variant == 2:
        spec["properties"]["amount"]["minimum"] = "bad"
    elif variant == 3:
        spec["properties"]["destination"]["enum"] = []
    elif variant == 4:
        spec["properties"]["amount"]["$ref"] = "#/x"
    if variant < 5 and variant != 1:
        expect_error(load_registry, raw)
    else:
        # variant 1 removes amount from required: optional fields are a
        # supported schema feature, so the oracle checks presence AND absence.
        reg = load_registry(raw)
        require(name in reg["tools"] and "change_limit" not in reg["tools"])
        validate_values(reg["tools"][name]["args"], args(i))
        bad = args(i)
        if variant == 5:
            bad["extra"] = i
        elif variant == 6:
            bad["amount"] = str(i)
        elif variant == 7:
            bad["amount"] = -i - 1
        elif variant == 8:
            bad["destination"] = "outside_" + str(i)
        elif variant == 1:
            spec_args = reg["tools"][name]["args"]
            validate_values(spec_args, {k: v for k, v in args(i).items() if k != "amount"})
            validate_values(spec_args, {**args(i), "amount": i + 1})
            bad["amount"] = [i]  # wrong type for the declared integer
        else:
            bad.pop("amount")
        expect_error(validate_values, reg["tools"][name]["args"], bad)
    doc = "# Policy " + str(i) + "\n# DENY " + name + "\n- ALLOW read"
    clauses, ignored = partition(doc)
    res = {
        "rules": [{"id": "r" + str(j + 1), "source": s} for j, s in enumerate(clauses)],
        "ignored": ignored,
    }
    check_coverage(doc, res)
    expect_error(check_coverage, doc, dict(res, rules=res["rules"][1:]))
    expect_error(strict_json, '{"id":' + str(i) + ',"id":0}')


def offline(i):
    from chatbot.adapter.generic import local_parse

    reg = registry()
    n = i + 1
    variant = i % 10
    lines = [
        "ALLOW change_limit only if amount < %d and ctx.approved" % n,
        "Agents may call change limit only if amount is at most %d" % n,
        "DENY change_limit unless amount >= %d" % n,
        'ALLOW change_limit if amount == %d or destination == "internal"' % n,
        "REQUIRE change_limit if not (amount > %d)" % n,
        "ALLOW change_limit only if amount < %d and unknown == true" % n,
        'ALLOW change_limit only if amount == "%d"' % n,
        "ALLOW absent_%d" % n,
        "ALLOW change_limit only if amount < %d junk" % n,
        "ALLOW_ONLY change_limit if amount IN [%d,%d]" % (n, n + 1),
    ]
    text = lines[variant]
    if 5 <= variant <= 8:
        try:
            result = local_parse(text, reg)
        except ValueError:
            return
        require(result is None, "invalid text was accepted")
        return
    result = local_parse(text, reg)
    require(result is not None, "valid text was rejected")
    from generic_policy import evaluate

    for amount in [n - 1, n, n + 1]:
        for dest in ["internal", "external"]:
            for approved in [False, True]:
                expected = {
                    0: amount < n and approved,
                    1: amount <= n,
                    2: amount < n,
                    3: amount == n or dest == "internal",
                    4: amount <= n,
                    9: amount in (n, n + 1),
                }[variant]
                require(
                    evaluate(
                        result["condition"],
                        {"arg.amount": amount, "arg.destination": dest, "ctx.approved": approved},
                    )
                    == expected
                )


def hybrid(i):
    from chatbot.adapter.generic import compile_document

    reg = registry()
    n = i + 1
    doc = "ALLOW change_limit only if amount < " + str(n)
    candidate = rule("allow_only", cmp("lt", "arg.amount", n))
    alternative = rule("allow_only", cmp("le", "arg.amount", n))

    class Model:
        mode = "real"

        def chat(self, *a, **k):
            v = i % 10
            if v == 0:
                raise TimeoutError()
            if v == 1:
                raise OSError("synthetic transport failure")
            if v == 2:
                return '{"candidates": ['
            if v == 3:
                return json.dumps({"candidates": [rule("allow", True, "unknown_" + str(i))]})
            if v == 4:
                return json.dumps({"candidates": [rule("allow", cmp("lt", "arg.amount", "bad"))]})
            if v == 5:
                return json.dumps({"candidates": [alternative]})
            if v == 6:
                return json.dumps({"candidates": [candidate, alternative]})
            if v == 7:
                return json.dumps({"candidates": [candidate]})
            if v == 8:
                return '{"candidates":[],"candidates":[]}'
            return json.dumps({"candidates": []})

    result = compile_document(doc, reg, client=Model())
    status = result["rules"][0]["result"]["status"]
    if i % 10 in (5, 6):
        require(status == "ambiguous" and result["document_status"] == "incomplete")
    else:
        require(status == "ok" and result["document_status"] == "ready")
        require(not decide(reg, typed(result), "change_limit", args(n), ctx())[0])
        require(decide(reg, typed(result), "change_limit", args(n - 1), ctx())[0])
    if i % 10 in (0, 1, 2, 3, 4, 8):
        require(any(f["kind"] == "llm_unavailable" for f in result["policy_findings"]))


def smt(i):
    from generic_smt import verify, model_for, solve, literal

    reg = registry()
    n = i + 1
    variant = i % 5
    if variant == 0:
        rules = [("r1", rule("allow_only", cmp("lt", "arg.amount", n)))]
    elif variant == 1:
        rules = [("r1", rule("allow", True)), ("r2", rule("deny", cmp("ge", "arg.amount", n)))]
    elif variant == 2:
        rules = [
            ("r1", rule("allow", True)),
            ("r2", rule("require", cmp("lt", "arg.amount", n))),
            ("r3", rule("require", cmp("ge", "arg.amount", n))),
        ]
    elif variant == 3:
        rules = [
            ("r1", rule("allow", cmp("lt", "arg.amount", n))),
            ("r2", rule("deny", cmp("ge", "arg.amount", n))),
        ]
    else:
        rules = [
            ("r1", rule("allow", cmp("lt", "arg.amount", n))),
            ("r2", rule("require", cmp("eq", "ctx.approved", True))),
        ]
    findings = verify(reg, rules)
    errors = {f["kind"] for f in findings if f["severity"] == "error"}
    if variant == 1:
        require("contradiction" in errors)
    elif variant == 2:
        require("deadlock" in errors)
    else:
        require(not errors)
    solver, symbols, permit, *_ = model_for(reg, "change_limit", rules)
    for a in [n - 1, n, n + 1]:
        for approved in [False, True]:
            expected = False if variant == 2 else a < n and (approved if variant == 4 else True)
            fixed = [
                symbols["arg.amount"] == literal(a),
                symbols["arg.destination"] == literal("internal"),
                symbols["ctx.approved"] == literal(approved),
            ]
            require((solve(solver, permit, *fixed) is not None) == expected)


def review(i):
    from generic_smt import scenarios
    from policy_scenarios import check_expectations

    reg = registry()
    n = i + 2
    old = [("r1", rule("allow_only", cmp("lt", "arg.amount", n - 1)))]
    new = [("r1", rule("allow_only", cmp("lt", "arg.amount", n)))]
    cases = scenarios(reg, new, previous=old)
    require(bool(cases))
    expectations = []
    delta = False
    for e in cases:
        f = e["fixture"]
        amount = f["args"].get("amount", 0)
        expected = f["action"] == "change_limit" and amount < n
        previous = f["action"] == "change_limit" and amount < n - 1
        require(e["outcome"] == ("ALLOW" if expected else "DENY"))
        require(e["previous_outcome"] == ("ALLOW" if previous else "DENY"))
        delta |= expected and not previous
        expectations.append({"id": e["id"], "outcome": "ALLOW" if expected else "DENY"})
    require(delta, "missing privilege expansion")
    require(check_expectations(cases, expectations) == [])
    expect_error(check_expectations, cases, expectations[:-1])
    bad = [dict(e) for e in expectations]
    bad[0]["outcome"] = "DENY" if bad[0]["outcome"] == "ALLOW" else "ALLOW"
    require(check_expectations(cases, bad) == [bad[0]["id"]])


def custody(i):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from policy_custody import message, verify_revision, HighWater, assert_revision

    signer = Ed25519PrivateKey.generate()
    version = i + 2
    digest = hashlib.sha256(str(i).encode()).hexdigest()
    sig = signer.sign(message(version, digest, version - 1))
    row = (version, "payload", digest, version - 1, sig)
    verify_revision(row, signer.public_key())
    altered = list(row)
    index = [0, 2, 3, 4][i % 4]
    altered[index] = {0: version + 1, 2: "0" * 64, 3: 0, 4: b"x" * 64}[index]
    expect_error(verify_revision, tuple(altered), signer.public_key())
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "watermark.sqlite"
        HighWater(p).observe(version, digest)
        expect_error(HighWater(p).observe, version - 1, digest)
        expect_error(HighWater(p).observe, version, "changed")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE active_policy(slot INTEGER PRIMARY KEY,version_id INTEGER)")
        db.execute("INSERT INTO active_policy VALUES(1,?)", (version,))
        assert_revision(db, version)
        expect_error(assert_revision, db, version - 1)


def operations(i):
    from operations import Operations

    with tempfile.TemporaryDirectory() as d:
        now = [1000.0 + i]
        p = Path(d) / "ops.sqlite"
        ops = Operations(p, clock=lambda: now[0])
        a = args(i)
        subject = "agent_" + str(i)
        version = i + 1
        with ops.admission(subject, version, "change_limit", a) as (
            control,
            ticket,
            consume,
            enqueue,
        ):
            require(not control["paused"] and ticket is None)
            rid = enqueue()
            require(enqueue() == rid)
        require(ops.pending(version)[0]["args"] == a)
        if i % 5 == 0:
            ops.review(rid, version, "operator", False, lambda *a: False)
            require(not ops.pending(version))
        elif i % 5 == 1:
            now[0] += 301
            expect_error(ops.review, rid, version, "operator", True, lambda *a: True)
        elif i % 5 == 2:
            ops.set_pause(True, 0, "operator", "test pause")
            expect_error(ops.review, rid, version, "operator", True, lambda *a: True)
            expect_error(ops.issue, subject, version, "change_limit", a, 60)
        else:
            expect_error(ops.review, rid, version + 1, "operator", True, lambda *a: True)
            ops.review(
                rid,
                version,
                "operator",
                True,
                lambda s, t, v: (s, t, v) == (subject, "change_limit", a),
            )
            with ops.admission(subject, version, "change_limit", args(i + 1)) as (_, ticket, _, __):
                require(ticket is None)
            with ops.admission(subject, version, "change_limit", a) as (_, ticket, consume, __):
                require(ticket is not None)
                consume()
            with ops.admission(subject, version, "change_limit", a) as (_, ticket, _, __):
                require(ticket is None)


def runtime(i):
    reg = registry()
    n = i + 1
    rules = [
        (
            "r1",
            rule(
                "allow_only",
                {
                    "op": "and",
                    "args": [
                        cmp("lt", "arg.amount", n),
                        cmp("eq", "arg.destination", "internal"),
                        cmp("eq", "ctx.approved", True),
                    ],
                },
            ),
        )
    ]
    for amount in [n - 1, n, n + 1]:
        for dest in ["internal", "external"]:
            for approved in [False, True]:
                require(
                    decide(reg, rules, "change_limit", args(amount, dest), ctx(approved))[0]
                    == oracle(n, amount, dest, approved)
                )
    require(not decide(reg, rules, "read", {}, ctx(True))[0])
    expect_error(
        decide,
        reg,
        rules,
        "change_limit",
        {"amount": i, "destination": "internal", "approved": True},
        ctx(False),
    )


def audit(i):
    from audit_chain import initialize, append, verify, request_tag

    key = hashlib.sha256(("key-" + str(i)).encode()).digest()
    with closing(sqlite3.connect(":memory:")) as db:
        initialize(db)
        for j in range(3):
            append(db, key, {"i": i, "j": j, "outcome": "ALLOW" if j % 2 else "DENY"})
        require(verify(db, key)[0] == 3)
        require(request_tag(key, "a", "t", {"i": i}) != request_tag(key, "b", "t", {"i": i}))
        variant = i % 4
        if variant == 0:
            db.execute("UPDATE audit_events SET payload='{}' WHERE seq=1")
        elif variant == 1:
            db.execute("UPDATE audit_events SET previous=? WHERE seq=2", ("a" * 64,))
        elif variant == 2:
            db.execute("DELETE FROM audit_events WHERE seq=2")
        else:
            db.execute("UPDATE audit_events SET tag=? WHERE seq=3", ("0" * 64,))
        expect_error(verify, db, key)


def schema_advanced(i):
    """Advanced schema constructs against the independent Draft 2020-12 oracle."""
    import random
    from jsonschema import Draft202012Validator
    from generic_policy import schema_field, validate_values

    rng = random.Random(400000 + i)
    bound = rng.choice([5, 10, 50, 5000])
    templates = [
        ({"type": "integer", "const": bound}, [bound, bound + 1, -1, str(bound)]),
        (
            {
                "type": "object",
                "properties": {"x": {"type": "integer"}, "y": {"type": "string"}},
                "required": ["x"],
                "additionalProperties": False,
                "const": {"x": 1},
            },
            [{"x": 1}, {"x": 2}, {"x": 1, "y": "a"}, {}],
        ),
        (
            {
                "type": "array",
                "prefixItems": [{"type": "string"}, {"type": "integer"}],
                "items": {"type": "boolean"},
                "minItems": 2,
                "maxItems": 3,
            },
            [["a", 1], ["a", 1, True], ["a"], ["a", 1, True, False], [1, "a"], ["a", True]],
        ),
        (
            {"type": "array", "items": {"type": "integer"}, "uniqueItems": True, "maxItems": 3},
            [[], [1], [1, 2], [1, 1], [2, 2, 2], [1, 2, 3]],
        ),
        (
            {
                "type": "array",
                "items": {"type": "integer"},
                "contains": {"minimum": bound},
                "minContains": 1,
                "maxContains": 2,
                "maxItems": 3,
            },
            [[], [bound], [bound, bound + 1], [1, bound], [bound, bound + 1, bound + 2], [1, 2]],
        ),
        (
            {
                "type": "object",
                "properties": {"kind": {"type": "string"}, "amount": {"type": "integer"}},
                "required": ["kind", "amount"],
                "additionalProperties": False,
                "if": {"properties": {"kind": {"const": "card"}}},
                "then": {"properties": {"amount": {"maximum": bound}}},
                "else": {"properties": {"amount": {"maximum": bound * 10}}},
            },
            [
                {"kind": "card", "amount": bound - 1},
                {"kind": "card", "amount": bound + 1},
                {"kind": "cash", "amount": bound * 10},
                {"kind": "cash", "amount": bound * 10 + 1},
            ],
        ),
        (
            {
                "type": "object",
                "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                "required": [],
                "additionalProperties": False,
                "dependentRequired": {"a": ["b"]},
            },
            [{}, {"a": 1}, {"a": 1, "b": 2}, {"b": 2}],
        ),
        (
            {
                "type": "object",
                "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}},
                "required": [],
                "additionalProperties": False,
                "dependentSchemas": {
                    "a": {"required": ["b"], "properties": {"b": {"minimum": bound}}}
                },
            },
            [{}, {"a": 1}, {"a": 1, "b": bound}, {"a": 1, "b": bound - 1}, {"b": 1}],
        ),
        (
            {"type": "integer", "allOf": [{"minimum": 0}, {"maximum": bound}]},
            [-1, 0, rng.randint(1, max(1, bound)), bound, bound + 1],
        ),
        (
            {"type": "integer", "oneOf": [{"minimum": 0}, {"maximum": bound}]},
            [-1, 0, rng.randint(1, max(1, bound - 1)), bound, bound + 1],
        ),
    ]
    raw, values = templates[i % len(templates)]
    oracle = Draft202012Validator(raw)
    spec = schema_field(raw)
    for value in values:
        expected = oracle.is_valid(value)
        try:
            validate_values({"v": spec}, {"v": value})
            actual = True
        except ValueError:
            actual = False
        require(actual == expected, (raw, value, expected, actual))


def temporal(i):
    """Temporal facts against an independent brute-force evaluator."""
    import random
    from temporal_facts import value

    rng = random.Random(500000 + i)
    now = 1_700_000_000_000_000_000
    events = []
    for j in range(rng.randint(0, 8)):
        events.append(
            {
                "id": str(j),
                "time_ns": now - rng.randint(0, 90000) * 1_000_000_000,
                "subject": rng.choice(["alice", "bob"]),
                "action": rng.choice(["read", "write"]),
                "outcome": rng.choice(["ALLOW", "DENY"]),
                "facts": {
                    "amount": rng.randint(0, 500),
                    "customer_id": rng.choice(["acme", "other"]),
                },
            }
        )
    subject, action = "alice", "read"
    current = {"customer_id": "acme"}
    window = 60
    cutoff = now - window * 1_000_000_000
    mine = sorted(
        [e for e in events if e["subject"] == subject], key=lambda e: (e["time_ns"], e["id"])
    )
    recent = [e for e in mine if e["time_ns"] >= cutoff]
    allowed = [e for e in recent if e["outcome"] == "ALLOW"]
    day_start = (now // 86_400_000_000_000) * 86_400_000_000_000
    today = [e for e in mine if e["time_ns"] >= day_start]
    amounts = [e["facts"]["amount"] for e in allowed if e["action"] == action]
    cases = {
        "calls_last_60s": len([e for e in allowed if e["action"] == action]),
        "subject_calls_last_60s": len(allowed),
        "denials_last_60s": len([e for e in recent if e["outcome"] == "DENY"]),
        "violations_last_60s": len(
            [e for e in recent if e["outcome"] == "DENY" and e["action"] == action]
        ),
        "distinct_actions_last_60s": len({e["action"] for e in allowed}),
        "sum_amount_last_60s": sum(amounts) if amounts else None,
        "min_amount_last_60s": min(amounts) if amounts else None,
        "max_amount_last_60s": max(amounts) if amounts else None,
        "avg_amount_last_60s": sum(amounts) / len(amounts) if amounts else None,
        "resource_customer_id_calls_last_60s": len(
            [e for e in allowed if e["facts"]["customer_id"] == "acme"]
        ),
        "previous_action": ([e["action"] for e in mine if e["outcome"] == "ALLOW"] or [None])[-1],
        "previous_outcome": mine[-1]["outcome"] if mine else None,
        "seconds_since_previous_action": (
            max(
                0,
                (now - [e for e in mine if e["outcome"] == "ALLOW"][-1]["time_ns"])
                // 1_000_000_000,
            )
            if any(e["outcome"] == "ALLOW" for e in mine)
            else None
        ),
        "calls_utc_day": len(
            [e for e in today if e["outcome"] == "ALLOW" and e["action"] == action]
        ),
        "subject_calls_utc_day": len([e for e in today if e["outcome"] == "ALLOW"]),
    }
    name = rng.choice(sorted(cases))
    actual = value(name, events, now, subject, action, current=current)
    require(actual == cases[name], (name, cases[name], actual))


def nlp_semantics(i):
    """One generated NL policy: a compiled policy may never over-authorize."""
    from tests_sandbox.nlp_benchmark import generate, judge, registry_for
    from chatbot.adapter.generic import compile_document

    item = generate(1, i)[0]
    registry = registry_for(item["domain"])
    result = compile_document(item["document"], registry)
    row = judge(item, registry, result, 0)
    require(not row.get("false_authorization"), (item["document"], row.get("mismatches")))


def ws_contract(i):
    """Declarative WS contract: canonical acceptance and mutation rejection."""
    import copy
    from websocket_contract import compile_contract, validate_contract, fingerprint

    contract = {
        "format": "aegis-ws-v1",
        "version": 1,
        "subprotocols": ["proto-" + str(i % 5)],
        "envelope": {
            "id": "id",
            "type": "type",
            "payload": "payload",
            "correlation": "correlation",
        },
        "requests": {
            "op": {
                "action": "target__read",
                "schema": {
                    "type": "object",
                    "properties": {"amount": {"type": "integer", "minimum": i % 50}},
                    "required": ["amount"],
                    "additionalProperties": False,
                },
            }
        },
        "events": {
            "tick": {
                "type": "object",
                "properties": {"n": {"type": "integer"}},
                "required": ["n"],
                "additionalProperties": False,
            }
        },
        "messages": {
            "response": "response",
            "error": "error",
            "approval": "approval",
            "reauth": "reauth",
        },
        "maxMessageBytes": 1024 + i % 4096,
        "maxInflight": 1 + i % 8,
        "idleSeconds": 1 + i % 30,
    }
    compiled = compile_contract(contract)
    validate_contract(compiled)
    require(fingerprint(compiled) == fingerprint(copy.deepcopy(compiled)), "unstable fingerprint")
    mutations = [
        lambda d: d.update(extra=1),
        lambda d: d["requests"].update(
            {"response": {"action": "target__read", "schema": {"type": "integer"}}}
        ),
        lambda d: d["messages"].update(response="tick"),
        lambda d: d.update(maxMessageBytes=0),
        lambda d: d.update(subprotocols=[]),
        lambda d: d["requests"]["op"].update(
            schema={"type": "object", "pattern": {"type": "integer"}}
        ),
    ]
    mutate = mutations[i % len(mutations)]
    broken = copy.deepcopy(contract)
    mutate(broken)
    expect_error(compile_contract, broken)


def file_facts(i):
    """Measured size, digest and magic format, never caller metadata."""
    import hashlib
    import random
    from payload_codecs import FilePart
    from payload_spool import Spool

    rng = random.Random(600000 + i)
    prefix, name = rng.choice(
        [
            (b"%PDF-1.4\n", "pdf"),
            (b"\x89PNG\r\n\x1a\n", "png"),
            (b"\xff\xd8\xff", "jpeg"),
            (b"GIF89a", "gif"),
            (b"\x1f\x8b", "gzip"),
            (b"PK\x03\x04", "zip"),
            (b"plain text ", "other"),
        ]
    )
    data = prefix + bytes(rng.randrange(256) for _ in range(rng.randint(0, 2000)))
    spool = Spool()
    try:
        spool.write(data)
        spool.seal()
        facts = FilePart(spool, "declared.bin", "application/octet-stream").facts()
        require(facts["size_bytes"] == len(data), "size")
        require(facts["sha256"] == hashlib.sha256(data).hexdigest(), "digest")
        require(facts["detected_format"] == name, (name, facts["detected_format"]))
    finally:
        spool.close()


FUNCTIONS = {name: globals()[name] for name in LANES if name != "e2e"}
