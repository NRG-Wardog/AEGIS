# Compiler guide: what the new compiler must do to work with the chatbot

This is the team-facing explanation of `COMPILER_INTERFACE.md` (interface v2).
The contract is the source of truth; this guide explains it with one full example.

## 1. The idea in one paragraph

A policy author (for example a compliance officer) writes a policy in plain English.
The chatbot sends the **whole document** to the compiler. The compiler splits it into
rules, turns each rule into IR, and says for each rule whether it is understood, missing
information, or ambiguous. It also checks the policy as a whole (contradictions,
duplicates). The chatbot only shows the result, asks the author the compiler's questions,
and sends the answers back. When every rule is understood and nothing conflicts, the author
confirms the whole policy and exports it as JSON.

## 2. Who does what

| Compiler (team) | Chatbot (done) |
|---|---|
| Splits the document into rules | Never splits or interprets the text |
| Decides what is not a rule (headings, descriptions) | Shows ignored lines with the reason |
| Turns each rule into IR, or asks a question, or offers options | Shows one card per rule, asks the questions, shows the options |
| Writes `summary` from the IR with a fixed template | Shows `summary` as the human-readable meaning |
| Checks the whole policy (contradictions, duplicates, deadlocks) | Shows findings and links them to the rules |
| Decides `document_status` | Re-checks it; enables "Confirm all" only on `ready` |

## 3. One call, step by step

There is one function: `compile_document(document, answers, choices)`.
The compiler keeps **no state**. Every round the chatbot sends the full document again,
with all answers and choices given so far.

### Round 1: the author pastes a document

Input:
```json
{
  "document": "# Support policy\nAgents must never use the account deletion tool.\nAgents may access fields labeled PII only during business hours.",
  "answers": [],
  "choices": []
}
```

Output:
```json
{
  "interface_version": 2,
  "document_status": "incomplete",
  "rules": [
    {
      "id": "r1",
      "source": "Agents must never use the account deletion tool.",
      "result": {
        "status": "ok",
        "ir": {"kind": "tool_deny", "params": {"tool": "delete_account"},
               "source": "Agents must never use the account deletion tool."},
        "summary": "Block all calls to `delete_account`."
      }
    },
    {
      "id": "r2",
      "source": "Agents may access fields labeled PII only during business hours.",
      "result": {
        "status": "needs_info",
        "missing": [
          {"id": "timezone", "question": "Which timezone defines business hours (for example: UTC)?"},
          {"id": "hours", "question": "What are the business hours, Monday to Friday (for example: 09:00-17:00)?"}
        ]
      }
    }
  ],
  "ignored": [{"text": "# Support policy", "reason": "heading"}],
  "policy_findings": []
}
```

The chatbot shows r1 as a green card and r2 as an orange card with two input fields.

### Round 2: the author answers

Input: the **same document**, plus the answers, tagged with the rule id and question id:
```json
{
  "document": "# Support policy\nAgents must never use the account deletion tool.\nAgents may access fields labeled PII only during business hours.",
  "answers": [
    {"rule_id": "r2", "id": "timezone", "value": "UTC"},
    {"rule_id": "r2", "id": "hours", "value": "09:00-17:00"}
  ],
  "choices": []
}
```

Output: r1 is unchanged, r2 is now `ok`, and the document is `ready`:
```json
{
  "id": "r2",
  "source": "Agents may access fields labeled PII only during business hours.",
  "result": {
    "status": "ok",
    "ir": {"kind": "business_hours",
           "params": {"classification": "PII", "timezone": "UTC", "weekdays": [0, 1, 2, 3, 4],
                      "start_hour": 9, "end_hour": 17},
           "source": "Agents may access fields labeled PII only during business hours."},
    "summary": "Allow access to fields labeled PII only on Mon, Tue, Wed, Thu, Fri, 09:00-17:00 (UTC)."
  }
}
```

"Confirm all" is now enabled. If the author edits the document, all answers and choices are
dropped and round 1 starts again.

### Ambiguous rules

For "Refunds require approval." the compiler cannot know whether approval covers only refunds
or every tool that changes customer records, so it returns two options:
```json
{
  "status": "ambiguous",
  "options": [
    {"id": "a", "ir": {"kind": "human_approval", "params": {"tools": ["issue_refund"], "mutates": false}, "source": "Refunds require approval."},
     "summary": "Require an explicit human approval token before calling `issue_refund`."},
    {"id": "b", "ir": {"kind": "human_approval", "params": {"tools": ["issue_refund"], "mutates": true}, "source": "Refunds require approval."},
     "summary": "Require an explicit human approval token before calling `issue_refund` and any tool that mutates customer records."}
  ]
}
```
The author picks one; the next round carries `{"rule_id": "r3", "option_id": "b"}` in
`choices`, and the compiler returns that rule as `ok` with option b's IR and summary.

### Whole-policy findings

If the document both allows and blocks `delete_account`:
```json
{"severity": "error", "kind": "contradiction", "rules": ["r1", "r5"],
 "message": "`delete_account` is both allowed and blocked. Keep only one of these rules."}
```
An `error` keeps the document `incomplete`, even if every rule is `ok`. A `warning` (for
example `duplicate`) is shown but does not block confirmation.

## 4. Requirements for the compiler (checklist)

1. **Whole document in, list of rules out.** The compiler does the splitting.
2. **Stateless.** Everything needed is in `document`, `answers` and `choices`.
3. **Stable ids.** The same document gives the same ids (`r1`, `r2`, ...) on every round,
   in document order. Answers and choices are matched by these ids.
4. **Exact source.** `source` is the rule's original text, and every IR's `source` is
   identical to it. This is the audit trail: text → IR → decision.
5. **Never guess.** Missing information → `needs_info` with a question. More than one
   reasonable meaning → `ambiguous` with at least two options.
6. **Ask again on a bad answer.** If an answer cannot be used, return the same question
   (the mock prefixes it with "That answer was not understood.").
7. **Rephrase when lost.** If a rule cannot be mapped at all, return `needs_info` with one
   item whose `id` is `"rephrase"`. The chatbot then asks the author to edit the document.
8. **Nothing silently dropped.** Text that is not a rule goes to `ignored` with a reason.
9. **Deterministic summaries.** `summary` is built from the IR by a fixed template, never
   free text from an LLM, so the author confirms exactly what the IR says. Templates for the
   9 current kinds already exist in `chatbot/adapter/summaries.py` and can be reused.
10. **Errors stay local.** An error on one rule affects only that rule.
11. **No secrets, synthetic data only**, in inputs, outputs and logs.

## 5. What the chatbot rejects

The adapter (`chatbot/adapter/__init__.py`) checks every response before the UI sees it.
Shapes must match **exactly**: extra keys are rejected, not ignored.

- **Whole response replaced by the fallback** (one rule `r1` with the full document,
  "please rephrase"): wrong top-level keys, `interface_version` not `2`, unknown
  `document_status`, a rule without `id` / `source` / `result`, duplicate rule ids,
  a bad `ignored` item, a finding that points to a rule id that does not exist, or any exception.
- **Only one rule replaced by "please rephrase"**: that rule's `result` has wrong keys,
  an empty `missing` list, fewer than two options, duplicate question or option ids, an empty
  `summary`, or an IR whose keys are not exactly `kind`, `params`, `source` or whose `source`
  differs from the rule's `source`.
- **`ready` overruled**: the chatbot recomputes the status (at least one rule, all `ok`, no
  `error` finding) and shows `incomplete` if the compiler's `ready` does not hold.

If your output shows up in the UI as "please rephrase" for no clear reason, one of these
checks failed.

## 6. Limits

Checked by the chatbot server before the compiler is called (HTTP 400 otherwise):
document up to 50,000 characters; up to 200 answers and 100 choices; ids up to 64
characters; an answer value up to 500 characters.

## 7. How to plug the compiler in

1. Implement `compile_document(document, answers, choices)` in `chatbot/adapter/real.py`
   so it calls the new compiler and returns its response unchanged.
2. Set `COMPILER_MODE=real` in `chatbot/.env` (copy `.env.example` first).
3. Run the server and test in the browser:
   ```bash
   cd chatbot
   python3 server.py
   ```
   Then open `http://127.0.0.1:8765`.
4. Run the tests: `python3 -m unittest discover -s tests` (from `chatbot/`).

Until step 1 is done, `COMPILER_MODE=real` always returns the fallback. The default,
`COMPILER_MODE=mock`, needs no compiler, no key and no network. To see the expected
behaviour, load `chatbot/samples/bank-policy.txt` or `chatbot/samples/conflicting-policy.txt`.

## 8. Open questions

See section 9 of `COMPILER_INTERFACE.md`: the final IR format and where the summary
templates live, which whole-policy checks Z3 runs, where the LLM rewrite happens and how
disagreement maps to `ambiguous`, and how the confirmed policy reaches the gateway.
