# Hybrid compiler and database-backed gateway

The authoritative registry is action_registry.py, derived from the actual nine
gateway tools and their argument schemas. The compiler cannot deploy controls
against arbitrary external dictionaries or unsupported capabilities.

## Run
From repository root:
    python -m pip install -r requirements-hybrid.txt
    cp chatbot/.env.example chatbot/.env
Set COMPILER_MODE=real. LLM_MODE=mock gives a deterministic offline path; set
LLM_MODE=real and the existing OpenAI-compatible provider settings to enable
the independent model candidate path. Use synthetic policies only: real mode
sends policy sentences and clarification answers to the configured provider.

    python chatbot/server.py

Open the loopback Policy Studio, load its real-mode sample, answer the UTC
weekday/time questions, review the exact meanings, and Confirm all. This
writes an immutable version and atomically changes the active SQLite pointer.
Each submission is a complete replacement bundle, not an append. Explicit tool
grants are mandatory; restrictions alone do not grant access.

After authoring, use the existing Compose secrets/setup:
    docker compose -f compose.yaml -f compose.hybrid.yaml up -d --build
For later policy versions, confirm the replacement in the authoring UI. No
gateway restart is required.

The gateway checks the active SQLite snapshot read-only before every new
tool admission or policy-dependent operator event. Validated predicates are
cached per immutable version. In DELETE journal mode a reader holds its
transaction through admission, so publication cannot commit ahead of an
admission using the old version. Each new session action observes the
committed version or fails closed with HTTP 503. The health endpoint reports
the validated version. Previously admitted effects may finish after a change.
Policy updates clear in-memory step-up and approvals and use version-bound
provenance records. Session termination and dispatch history are retained.
Missing/corrupt database, same-version edits, rollback within the running
process, incompatible journal mode, or changed registry fail closed; no
legacy fallback in DB mode.
Ensure the host directory and DB are readable by container UID 65534; do not
give the agent write access. The original compose.yaml remains the legacy
organizer sample mode.

## Boundaries
- spaCy blank English tokenizer, sentencizer and PhraseMatcher plus a strict
  grammar provide a deterministic offline parser. It is not a general semantic
  parser or a trained dependency model. The LLM proposes typed candidates; all
  proposals are validated. Disagreement requires author choice, model-only
  results require explicit author confirmation, missing local values require
  clarification, unknown actions cannot be approved.
- Z3 checks explicit grant/deny conflicts and combined reachability under the
  existing concrete gateway abstraction, returns rule IDs from unsat cores and
  fails closed on unknown. Identical controls warn; absence of explicit grants
  warns and denies all. This does not prove English intent or arbitrary temporal
  traces. Existing formal_verify.py remains the separate legacy proof harness.
- Existing policy kinds and runtime limits are retained: UTC whole-hour
  windows, synthetic tools, PAN routing restricted to payments, immediate
  session-end revocation, no arbitrary argument predicates.
- SQLite is a trusted local control plane, not an authentication system.
  Loopback authoring assumes a trusted local OS user. Checksums detect accidental
  corruption, not malicious DB writers. No remote multi-user authoring. In-flight admitted actions retain existing gateway semantics.

## Iterative intent review
Every compiled rule displays its deterministic IR summary, not an LLM-generated
paraphrase. The author may correct any rule, even one marked ready. The revised
text triggers whole-document compilation and invalidates previous answers and
choices. Conflicts link to affected rules for correction. In real mode,
confirmation requires a current server-issued review token and a successful
SQLite version receipt; a failed compile or publish cannot be shown as saved.

## Formal language and scenario review
See POLICY_GRAMMAR.md for the abstract typed grammar and predicate grammar.
For a fully compiled document, policy_scenarios.py produces up to 48 feasible
SMT witnesses, including per-tool decisions and rule boundaries. Every witness
is replayed through the deterministic predicate evaluator. The author selects
ALLOW or DENY before the expected outcome is revealed. Any disagreement blocks
activation; correct the policy and recompile. The server binds the choices to
the exact review token and persists the cases and choices in the approved
SQLite version. These are synthetic authorization checks, not tool receipts.


## MCP integration and test sandboxes
The organizer lab stub is an HTTP echo, not a standard tools/list server.
This branch adds a local stdio MCP adapter via the Python SDK. It exposes
per-tool JSON Schemas and routes all calls to the enforcing gateway using
only the agent credential. No MCP client receives operator or backend tokens.

With hybrid Compose services running, configure the MCP host to launch:
    docker compose -f compose.yaml -f compose.hybrid.yaml run --rm -T mcp

For an accessible local gateway, install requirements-mcp.txt and launch
python mcp_gateway.py with AGENT_TOKEN and MCP_GATEWAY_URL set.
mcp_discover.py exports actual tools/list schemas from a trusted MCP command.

Scope: the current compiler/gateway supports the nine implemented banking
actions. Discovery exports arbitrary MCP schemas, but does not authorize or
register unsupported external actions. General external registry compilation
and arbitrary typed argument predicates remain outstanding.

Run the isolated tests:
    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python tests_sandbox/run.py
