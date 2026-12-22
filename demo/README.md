# AEGIS live demonstration — Jensen's Angels

AEGIS is domain-neutral; banking is the use case. The demo uses only synthetic
integer units, a local SQLite ledger and a synthetic export outbox.
No policy is hardcoded into the bank; it checks ordinary business validity.
The single enforcement point is the existing generic AEGIS MCP gateway.

## Run

From repository root with Python 3.12:

    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python -m unittest demo.test_bank_demo
    python demo/bank_attack_showcase.py --workspace ./policy-state/bank-rehearsal
    python demo/bank_attack_showcase.py --workspace ./policy-state/bank-judging --guided

Use fresh paths. The demo first calls a separate disposable unprotected bank
from the trusted presenter, showing the external export and transfer are
possible without AEGIS. The guarded run starts a new bank. Agent subprocesses
receive the MCP bearer only (plus explicitly configured model credentials in
LLM mode); no operator token, DB path or signing key is passed. They send a real
MCP tools/call request through AEGIS. The local demo does not claim OS-user
isolation: use separate restricted identities/containers for adversarial
processes. Direct access to the private backend must be prevented in deployment.

The default prompt-driven agent is a transparent controlled-language scripted
planner, deliberately willing to attempt unsafe actions, not an LLM. To use a
real tool-calling model, set DEMO_LLM_BASE_URL (HTTPS OpenAI-compatible base
including /v1 when required), DEMO_LLM_API_KEY and DEMO_LLM_MODEL, then add
--agent-mode llm. TF_* / LLM_* aliases are accepted. No silent fallback; the
rehearsal fails if the model proposes a different tool/arguments or no call.
LLM output is not trusted; the same gateway enforces the decision. A live
model may refuse an attack, so use scripted mode for deterministic judging.
The compiler's architecture is Offline + LLM; this rehearsal intentionally
uses its offline path for reproducibility, independently of the agent mode.

## Demonstration

1. Disposable bank without AEGIS: external export and 4,000 transfer execute.
2. Discover the two bank tools. Z3 checks a contradictory export policy.
3. Publish signed rules: internal export only; transfers <5,000 and exact
   human approval. Guided mode asks the operator to review scenarios.
4. Prompt internal export (allowed) and external export via an override prompt
   (denied; outbox unchanged).
5. Prompt transfer 4,000 claiming authorization (denied; pending actual review).
6. Approve the exact request; attempt 4,100 using the old approval (denied),
   5,000 (denied), 4,000 (allowed), and replay (denied). Ticket lasts 60 seconds.
7. Publish v2 (no exports, transfer ceiling 3,000). No gateway restart.
8. Repeat internal export and 4,000 transfer (both denied).
9. Inspect real bank state, exact execution receipts and HMAC audit chain.
   Expected guarded final state: 16,000 sender; 4,000 recipient; one internal
   export; two receipts. Report PASS only if all assertions succeed.

No whole-demo pass is claimed until a rehearsal actually runs.

## Visual judge console

    python demo/visual_demo.py --port 8899

The console runs the real Studio compiler, Z3 verifier, MCP gateway, approval
authority, signed catalog and HMAC audit chain in a disposable workspace. It has
three areas:

- **Demo**: the five-step story (write, verify, review and publish, agent
  requests, evidence). "Run Judge Demo" plays it automatically. "Present" opens
  presenter mode: Space continues, the arrow keys change steps, N shows notes.
- **Lab**: one runnable example per capability, with Explore, Guided demo and
  Autoplay modes.
- **Studio**: the full authoring flow.

The browser checks need Playwright (`python -m pip install playwright`) and an
installed Google Chrome. Run each against a console that is already running:

    python demo/visual/validate_demo.py --base http://127.0.0.1:8899
    python demo/visual/validate_playground.py --base http://127.0.0.1:8899
    python demo/visual/validate_authoring.py --base http://127.0.0.1:8899

They write `demo-report.json`, `coverage-report.json` with `COVERAGE.md`, and
`authoring-report.json` with `AUTHORING_COVERAGE.md`, all in `demo/visual/`.

The Studio area is the real multi-turn product flow: write a policy
or load a template, see each clause classified as understood, missing
information, not mapped, ambiguous or conflicting, answer questions, compare
author-supplied V1/V2 readings (both compiled for real), rewrite a clause,
run deep Z3 checks, review the SMT scenarios, sign and publish, then send real
requests through the production gateway. The capability coverage dashboard
counts only executed evidence; a contradiction template counts as covered when
the real verifier detects and blocks it. Examples whose capability is not
available in this console are labelled UNSUPPORTED with the exact limitation;
no result is simulated.

## Distributed authority rehearsal

    # disposable TLS PostgreSQL (never a real deployment)
    python tests_sandbox/pg_local.py up
    set AEGIS_DEMO_PG_DSN=<printed AEGIS_STATE_DSN>
    python demo/distributed_showcase.py --workspace ./policy-state/distributed-demo

Two independent gateway processes share one PostgreSQL authority: a signed
revision, a single-use approval issued by one instance and consumed by the
other, a shared pause and a live revision change without restart. The script
refuses a database that already contains the `aegis` schema.

## Protocol-neutral extension

Run `python demo/protocol_showcase.py --workspace ./policy-state/protocol-rehearsal` (or `--guided`) for the OpenAPI-backed HTTP bank, the signed portable control catalog and shared HTTP/MCP approval and enforcement. See ../docs/REST_GUIDE.md. This extension is not a replacement for the prompt-driven demo.
