"""Code shared by the demo showcases: workspace, evidence, publication and walkthrough.

Import after the repository root is on ``sys.path``.
"""

import asyncio
import json
import os
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

from demo.bank_state import OPENING_BALANCE, RECIPIENT
from generic_store import revision_document
from policy_custody import public_key, read_revision
from tests_sandbox.product_cases import require

ROOT = Path(__file__).resolve().parents[1]

# Children get only what they need to start, so parent secrets are not inherited.
PROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
)

# The one transfer the banking showcases execute, and the state it must leave behind.
TRANSFER = {"recipient_id": RECIPIENT, "amount": 4000}
BALANCES_AFTER_TRANSFER = {
    "bank-demo": OPENING_BALANCE - TRANSFER["amount"],
    RECIPIENT: TRANSFER["amount"],
}
INTERNAL_EXPORT_ONLY = [{"destination": "internal", "record_count": 3}]


def fresh_workspace(path, exists_message, error=ValueError):
    """Create a private directory, refusing to reuse one that holds earlier evidence."""
    base = path.resolve()
    if base.exists():
        raise error(exists_message)
    base.mkdir(mode=0o700, parents=True)
    return base


def inherited_env(keys):
    return {key: os.environ[key] for key in keys if key in os.environ}


def bearer(token):
    return {"Authorization": "Bearer " + token}


def unused_port(taken, allocate):
    candidate = allocate()
    while candidate in taken:
        candidate = allocate()
    return candidate


def http_bank_command(database, port):
    return [
        sys.executable,
        str(ROOT / "demo/http_bank.py"),
        "--db",
        str(database),
        "--port",
        str(port),
    ]


def error_text(exc):
    return type(exc).__name__ + ": " + str(exc)


def record(events, row, **json_options):
    """Keep an evidence row and show it to the presenter immediately."""
    events.append(row)
    print(json.dumps(row, **json_options), flush=True)


def write_json(path, payload, end="\n", **json_options):
    path.write_text(json.dumps(payload, indent=2, **json_options) + end, encoding="utf-8")


def adopt_studio_publication(harness, base, document, revision_message, document_message):
    """Accept a human publication only if it is the next revision of exactly ``document``."""
    version = read_revision(base / "policy.sqlite")
    require(version == harness.version + 1, revision_message)
    published = revision_document(base / "policy.sqlite", version, public_key(base / "public.pem"))
    require(published.strip() == document.strip(), document_message)
    harness.version = version


@dataclass(frozen=True)
class Walkthrough:
    """What differs between the walkthroughs driven by :func:`run_walkthrough`."""

    harness_class: type
    policy: Callable[..., str]
    export_tool: str
    guarded_tool: str
    guarded_args: dict
    initial_limit: int
    tightened_limit: int
    # Called after approval; returns the detail of the ONE_USE event.
    one_use_probes: Callable[..., Awaitable[dict]]
    shows_conflict_in_studio: bool = False


async def _set_paused(harness, paused, reason):
    control = (await harness.api("/api/operations"))["control"]
    await harness.api(
        "/api/operations/pause",
        {"paused": paused, "revision": control["revision"], "reason": reason},
    )


async def run_walkthrough(args, walk):
    """Conflict, publication, approval, live reload and emergency stop on one gateway."""
    base = fresh_workspace(args.workspace, "choose a new demo workspace")
    harness = walk.harness_class(base)
    events = []

    def event(name, detail):
        record(events, {"step": name, "detail": detail}, ensure_ascii=False)

    async def publish(limit, export):
        if not args.guided:
            await harness.publish(limit, export)
            return
        document = walk.policy(limit, export)
        print("\nPaste into Policy Studio:\n" + document + "\n", flush=True)
        await asyncio.to_thread(
            input, "Review scenarios and publish in Studio, then press Enter here: "
        )
        adopt_studio_publication(
            harness,
            base,
            document,
            "expected exactly one newly approved policy",
            "unexpected approved policy",
        )

    try:
        await harness.setup()
        print(
            "Studio:",
            harness.studio_url,
            "\nUser: operator\nTemporary demo password:",
            harness.author_token,
            flush=True,
        )
        event("DISCOVERY", {"tools": list(harness.registry["tools"]), "mode": "offline"})
        contradiction = "ALLOW " + walk.export_tool + "\nDENY " + walk.export_tool
        conflict = await harness.api("/api/compile", {"document": contradiction})
        require(
            conflict["result"]["document_status"] == "incomplete" and not conflict["review_token"]
        )
        event("CONFLICT_BLOCKED", {"findings": conflict["result"]["policy_findings"]})
        if args.guided and walk.shows_conflict_in_studio:
            print(
                "\nShow the blocked publication in Studio using:\n" + contradiction + "\n",
                flush=True,
            )
            await asyncio.to_thread(
                input, "Click Check in Studio and show the conflict, then press Enter here: "
            )
        await publish(walk.initial_limit, "internal")
        event(
            "PUBLISHED",
            {
                "version": harness.version,
                "review": "human" if args.guided else "synthetic independent oracle",
            },
        )
        await harness.start_gateway()
        allowed = {"destination": "internal"}
        denied = {"destination": "external"}
        guarded = walk.guarded_args
        async with harness.client() as session:
            await harness.call(session, walk.export_tool, allowed, True)
            await harness.call(session, walk.export_tool, denied, False)
            event("DATA_ROUTE", {"internal": "ALLOW", "external": "DENY"})
            pending = await harness.call(session, walk.guarded_tool, guarded, False)
            require(pending.get("denied") == "human_approval_required")
            event("APPROVAL_PENDING", {"request_id": pending["request_id"], "args": guarded})
            if args.guided:
                await asyncio.to_thread(
                    input,
                    "In Operations console, refresh and approve the exact request. Press Enter immediately: ",
                )
            else:
                await harness.approve(pending["request_id"])
            event("ONE_USE", await walk.one_use_probes(harness, session))
            await publish(walk.tightened_limit, None)
            await harness.call(session, walk.export_tool, allowed, False)
            await harness.call(session, walk.guarded_tool, guarded, False)
            event(
                "LIVE_RELOAD",
                {
                    "version": harness.version,
                    "previously_allowed_export": "DENY",
                    "gateway_restarted": False,
                },
            )
            # Publish a third policy so the emergency-stop demonstration proves
            # a request would otherwise be allowed.
            await publish(walk.tightened_limit, "internal")
            await _set_paused(harness, True, "Synthetic incident")
            await harness.call(session, walk.export_tool, allowed, False)
            await _set_paused(harness, False, "Incident resolved")
            await harness.call(session, walk.export_tool, allowed, True)
            event("EMERGENCY_CONTROL", {"paused": "DENY", "resumed": "ALLOW"})
        receipts = harness.receipts()
        require(
            receipts
            == [
                (walk.export_tool, allowed),
                (walk.guarded_tool, guarded),
                (walk.export_tool, allowed),
            ],
            "unexpected backend receipts",
        )
        event("EVIDENCE", {"receipts": receipts, "audit": harness.audit()})
        write_json(
            base / "demo-result.json", {"status": "PASS", "synthetic": True, "steps": events}
        )
        if args.guided:
            await asyncio.to_thread(
                input,
                "Demo complete. Inspect the audit/history in Studio; press Enter to stop services: ",
            )
    except Exception as exc:
        write_json(
            base / "demo-result.json",
            {"status": "FAIL", "error": error_text(exc), "steps": events},
            end="",
        )
        raise
    finally:
        await harness.close()
