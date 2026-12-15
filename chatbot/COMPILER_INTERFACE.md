# Compiler interface — contract between the chatbot and the compiler

Interface version: 2 (draft, Dec 15 2026)
Change from v1: the compiler now receives the whole policy document, not one sentence. Splitting into rules and whole-policy checks belong to the compiler.

## 1. Purpose
This is the only connection point between the chatbot (UI) and the policy compiler.
The chatbot never calls compiler internals directly and never splits or interprets the policy itself. It only sends the document and displays what comes back.
Any compiler (current regex, or the new one) can be plugged in as long as it follows this contract.

## 2. Input
One call per compile round, always with the full document:

```json
{
  "document": "Agents must not call the `wire_transfer` tool unless ...\nAgents must not access fields labeled `PII` outside business hours.\n...",
  "answers": [
    {"rule_id": "r2", "id": "timezone", "value": "UTC"}
  ],
  "choices": [
    {"rule_id": "r4", "option_id": "a"}
  ]
}
```

- `document` (string, required): the full policy text, pasted or loaded from a `.md` / `.txt` file.
- `answers` (list, optional): answers to clarification questions, matched by `rule_id` and question `id`.
- `choices` (list, optional): the option the author picked for each `ambiguous` rule.
- The compiler is stateless. On every round the chatbot re-sends the same `document` together with all answers and choices so far.
- If the author edits the document, previous answers and choices are dropped and compilation starts over.

## 3. Output

```json
{
  "interface_version": 2,
  "document_status": "incomplete",
  "rules": [
    {"id": "r1", "source": "...", "result": {"status": "ok", "ir": {}, "summary": "..."}},
    {"id": "r2", "source": "...", "result": {"status": "needs_info", "missing": []}},
    {"id": "r3", "source": "...", "result": {"status": "ambiguous", "options": []}}
  ],
  "ignored": [
    {"text": "# Bank agent policy", "reason": "heading"}
  ],
  "policy_findings": [
    {"severity": "error", "kind": "contradiction", "rules": ["r3", "r5"], "message": "..."}
  ]
}
```

- `document_status`: `ready` when every rule is `ok` (or has a chosen option) and there is no finding with severity `error`. Otherwise `incomplete`.
- `rules`: every rule the compiler found, in document order.
  - `id`: stable for the same document (`r1`, `r2`, ...).
  - `source`: the exact text of that rule from the document, for the audit trail.
  - `result`: exactly one of the three per-rule statuses (section 4).
- `ignored`: text the compiler decided is not a rule (headings, descriptions), with a reason, so the author can see nothing was silently dropped.
- `policy_findings`: problems across rules (contradictions, joint deadlocks, duplicates). Each has `severity` (`error` or `warning`), `kind`, the affected `rules`, and a plain-English `message`. Empty until whole-policy checks (Z3) are implemented.

## 4. Per-rule result — exactly one of three statuses

### 4.1 `ok` — understood, ready for confirmation
```json
{
  "status": "ok",
  "ir": {"kind": "step_up", "params": {"tool": "wire_transfer", "seconds": 300}, "source": "..."},
  "summary": "Block calls to wire_transfer unless step-up authentication happened in the last 300 seconds."
}
```

### 4.2 `needs_info` — information is missing
```json
{
  "status": "needs_info",
  "missing": [
    {"id": "timezone", "question": "Which timezone defines business hours?"}
  ]
}
```
When the rule cannot be parsed at all: a single item with `id: "rephrase"` asking the author to rephrase that rule.

### 4.3 `ambiguous` — more than one reasonable interpretation
```json
{
  "status": "ambiguous",
  "options": [
    {"id": "a", "ir": {}, "summary": "Interpretation A ..."},
    {"id": "b", "ir": {}, "summary": "Interpretation B ..."}
  ]
}
```
Once the author picks an option (sent back in `choices`), the compiler returns that rule as `ok` with the chosen IR.

## 5. IR format (current)
One rule:
```json
{"kind": "<rule type>", "params": {"...": "..."}, "source": "<original rule text>"}
```
Kinds supported by the current compiler (`policy_ir.py`, branch `aegis/development`):
`step_up`, `data_route`, `business_hours`, `egress_approval`, `session_end`, `human_approval`, `provenance`, `tool_allow`, `tool_deny`.
The IR format may change when the team redesigns the compiler. The chatbot shows `ir` only as collapsible raw JSON and relies on `summary` for human-readable text.

## 6. Binding rules
1. The compiler never guesses. Missing information → `needs_info`. More than one interpretation → `ambiguous`.
2. Every call returns a full response as in section 3. No exception escapes the adapter: an internal error on one rule maps that rule to `needs_info` / `rephrase`; a failure of the whole call returns a single rule `r1` with the full document as `source` and `needs_info` / `rephrase`.
3. `summary` is generated from the IR by a deterministic template, not written freely by an LLM, so what the author confirms matches the IR exactly.
4. `source` always holds the original text, for the audit trail (rule text → IR → decision).
5. No secrets and no real data in inputs, outputs or logs. Synthetic data only.

## 7. Implementations
- **Real (today):** splits the document the same way `compile_document` in `policy_ir.py` does (non-empty lines, skipping `#` headings, stripping a leading `- `; or `## Policy X` sections for the sample format), and calls `compile_clause` on each rule. Success → `ok`. Any exception → `needs_info` / `rephrase`. Headings go to `ignored`. `policy_findings` is always empty. It cannot produce `ambiguous` or specific questions.
- **Mock:** returns a mix of all three statuses by simple keywords, plus one example `policy_findings` entry, for UI testing.

## 8. Chatbot behavior (UI side, for reference)
- Input: paste text in the chat, or load a `.md` / `.txt` file (read in the browser).
- One results screen: one card per rule, colored by status (ok / needs_info / ambiguous), questions and options inside the card. `ignored` and `policy_findings` shown above the cards.
- The author resolves only the non-ok cards. "Confirm all" is enabled only when `document_status` is `ready`.
- Plain language, single page, IR JSON hidden by default. A single rule is just a document with one rule.

## 9. Open questions for the team (tomorrow)
1. Final IR format for the new compiler, and where the `summary` templates live.
2. Which whole-policy checks Z3 runs to fill `policy_findings`, and which are `error` vs `warning`.
3. Where the LLM rewrite to the formal grammar happens inside the compiler, and how disagreement between the two paths maps to `ambiguous`.
4. How the confirmed policy reaches the gateway, given that `load_artifact` currently accepts only IR that matches a recompiled source file.
