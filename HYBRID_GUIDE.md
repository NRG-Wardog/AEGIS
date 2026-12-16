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
For later policy versions:
    docker compose -f compose.yaml -f compose.hybrid.yaml restart gateway

The gateway loads the active approved version read-only at startup, validates
its digest, source and registry identity, and caches lowered predicates in
memory. Missing/corrupt database or changed registry fails startup; no legacy
fallback in DB mode. Until restart the running gateway uses the previously
loaded version. Stop/restart before relying on a more restrictive version.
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
  corruption, not malicious DB writers. No remote multi-user authoring or live
  reload. In-flight admitted actions retain existing gateway semantics.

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
