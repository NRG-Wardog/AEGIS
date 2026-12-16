# Compiler interface — contract between the chatbot and the compiler

Interface version: 2 (draft, Dec 15 2026; updated Dec 16 2026 to match the chatbot code on branch `feature/policy-chatbot`)
Change from v1: the compiler now receives the whole policy document, not one sentence. Splitting into rules and whole-policy checks belong to the compiler.

## 1. Purpose
This is the only connection point between the chatbot (UI) and the policy compiler.
The chatbot never calls compiler internals directly and never splits or interprets the policy itself. It only sends the document and displays what comes back.
Any compiler can be plugged in as long as it follows this contract. The chatbot's side lives in `chatbot/adapter/` (section 7).
A team-facing explanation with a full worked example is in `chatbot/COMPILER_GUIDE.md`.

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
- Limits enforced by the chatbot server before the compiler is called: `document` up to 50,000 characters; up to 200 answers and 100 choices; `rule_id`, `id` and `option_id` up to 64 characters; an answer `value` up to 500 characters. Requests over a limit are rejected with HTTP 400 and never reach the compiler.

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

- `document_status`: `ready` when there is at least one rule, every rule is `ok` (an `ambiguous` rule becomes `ok` once its option is chosen), and there is no finding with severity `error`. Otherwise `incomplete`. The adapter recomputes this and never trusts a `ready` it cannot confirm (section 7.1).
- `rules`: every rule the compiler found, in document order.
  - `id`: stable for the same document (`r1`, `r2`, ...). Answers and choices are matched to rules by this id, so the same document must produce the same ids on every round. Ids must be unique.
  - `source`: the exact text of that rule from the document, for the audit trail. Must not be empty.
  - `result`: exactly one of the three per-rule statuses (section 4).
- `ignored`: text the compiler decided is not a rule (headings, descriptions), with a reason, so the author can see nothing was silently dropped.
- `policy_findings`: problems across rules (contradictions, joint deadlocks, duplicates). Each has `severity` (`error` or `warning`), `kind`, the affected `rules`, and a plain-English `message`. Every id in `rules` must exist in `rules`. Empty list when there are no findings. The UI has labels for `contradiction`, `duplicate` and `deadlock`; any other `kind` is shown as is.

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
- At least one item; item ids are unique within the rule.
- The author's answers come back in `answers` with the same `rule_id` and `id`. If an answer cannot be used, ask the same question again (the mock prefixes it with "That answer was not understood.").
- When the rule cannot be parsed at all: a single item with `id: "rephrase"` asking the author to rephrase that rule. The chatbot shows no input field for it, only an "Edit document" button.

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
- At least two options; option ids are unique within the rule.
- Once the author picks an option (sent back in `choices`), the compiler returns that rule as `ok` with the chosen IR and summary. An unknown `option_id` leaves the rule `ambiguous`.

## 5. IR format (current)
One rule:
```json
{"kind": "<rule type>", "params": {"...": "..."}, "source": "<original rule text>"}
```
Exactly these three keys. `ir.source` must be identical to the rule's `source` (section 3), for every `ok` IR and every option IR.
Kinds the chatbot knows today (the mock and the summary templates), taken from the current compiler (`policy_ir.py`, branch `aegis/development`):
`step_up`, `data_route`, `business_hours`, `egress_approval`, `session_end`, `human_approval`, `provenance`, `tool_allow`, `tool_deny`.
The IR format may change when the team redesigns the compiler. The chatbot shows `ir` only as collapsible raw JSON and relies on `summary` for human-readable text.

## 6. Binding rules
1. The compiler never guesses. Missing information → `needs_info`. More than one interpretation → `ambiguous`.
2. Every call returns a full response as in section 3. No exception escapes the adapter: an internal error on one rule maps that rule to `needs_info` / `rephrase`; a failure of the whole call returns a single rule `r1` with the full document as `source` and `needs_info` / `rephrase`.
3. `summary` is generated from the IR by a deterministic template, not written freely by an LLM, so what the author confirms matches the IR exactly.
4. `source` always holds the original text, for the audit trail (rule text → IR → decision).
5. No secrets and no real data in inputs, outputs or logs. Synthetic data only.

## 7. Implementations and the adapter

### 7.1 Adapter (`chatbot/adapter/__init__.py`)
The chatbot calls only `compile_document(document, answers, choices)`. It picks the implementation by `COMPILER_MODE` (`mock` by default, or `real`, set in `chatbot/.env`) and checks every response against this contract before the UI sees it:
- Whole response unusable → the section 6.2 fallback (one rule `r1`, the full document, `needs_info` / `rephrase`). This happens when: the top-level keys are not exactly the five in section 3; `interface_version` is not `2`; `document_status` is not `ready` / `incomplete`; a rule is missing `id` / `source` / `result` or has extra keys; two rules share an id; an `ignored` item is not `{text, reason}`; a finding has a bad `severity`, extra or missing keys, or points to a rule id that does not exist; the call raises.
- One rule's `result` invalid (wrong keys, empty `missing`, fewer than two options, duplicate ids, empty `summary`, an IR with wrong keys or a `source` that differs from the rule's `source`) → only that rule becomes `needs_info` / `rephrase`.
- `document_status` is set to `incomplete` unless the compiler said `ready` and section 3's rule confirms it.
- Extra keys are rejected, not ignored: the response must match the shapes exactly.

### 7.2 Real (`chatbot/adapter/real.py`)
Not connected yet, on purpose: the new compiler will take the whole document and return the list of rules itself. Until then `real.py` raises, so `COMPILER_MODE=real` always returns the fallback. To connect the compiler, call it from `real.py` and return its response unchanged; the adapter does the checking.
The chatbot does not import `policy_ir.py`. The current compiler on `aegis/development` (`compile_clause` per sentence) is not used.

### 7.3 Mock (`chatbot/adapter/mock.py`)
For UI work without the compiler. Splits the document into sentences, sends headings and sentences without a policy word (must, may, can, never, only, require...) to `ignored`, and recognises the rule kinds of section 5 by keywords. It produces all three statuses, real questions (timezone, hours, tool, label, window, delay), an `ambiguous` rule ("... require approval"), and real findings: a tool both allowed and denied → `contradiction` (error); two rules with the same IR → `duplicate` (warning). Summaries come from fixed templates in `chatbot/adapter/summaries.py`.
Sample documents: `chatbot/samples/bank-policy.txt`, `chatbot/samples/conflicting-policy.txt`.

## 8. Chatbot behavior (UI side, for reference)
- Input: paste text into the editor, or load a `.md` / `.txt` file (read in the browser; only the text is sent).
- One results screen: one card per rule, colored by status (ok / needs_info / ambiguous / rephrase), questions and options inside the card. `policy_findings` and `ignored` shown above the cards; each finding links to its rules.
- The author resolves only the non-ok cards. Each answer or choice triggers a new round with the full document. "Confirm all" is enabled only when `document_status` is `ready`.
- Plain language, single page, IR JSON hidden by default. A single rule is just a document with one rule.
- After "Confirm all", "Export JSON" downloads the confirmed policy:
```json
{
  "interface_version": 2,
  "exported_at": "<ISO time>",
  "confirmed_at": "<ISO time>",
  "document": "<the full document>",
  "rules": [{"id": "r1", "source": "...", "ir": {}, "summary": "..."}],
  "ignored": [],
  "policy_findings": []
}
```
- The chatbot never shows compiler internals or error details: a failure is shown as a rule to rephrase.

## 9. Open questions for the team
1. Final IR format for the new compiler, and where the `summary` templates live.
2. Which whole-policy checks Z3 runs to fill `policy_findings`, and which are `error` vs `warning`.
3. Where the LLM rewrite to the formal grammar happens inside the compiler, and how disagreement between the two paths maps to `ambiguous`.
4. How the confirmed policy reaches the gateway, given that `load_artifact` currently accepts only IR that matches a recompiled source file.
