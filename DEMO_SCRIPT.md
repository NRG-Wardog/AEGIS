# Five-minute demo script

Slides: [demo.pdf](demo.pdf). Live part: the browser demo. The slides also carry
speaker notes.

## Before you start

1. Start the demo: `python demo/visual_demo.py --port 8899`
2. Open <http://127.0.0.1:8899> in Chrome and press **Reset Demo**.
3. In a second terminal, run `python judge_demo.py` once. It should end with `JUDGE DEMO PASS`.
4. Keep the slides and the demo in two windows.

## 0:00 – 0:50, slides 1 and 2

> Banks already write rules like "customer data may only be exported to internal
> destinations". An AI agent can ignore text. One planted instruction in a
> document it reads, and it sends the data out.
>
> AEGIS turns that sentence into a gate. The sentence becomes a typed rule, a
> theorem prover checks the rules for conflicts, a person reviews them, and the
> policy is signed. Every request then goes through our gateway. No AI model
> decides at runtime.

## 0:50 – 1:50, demo steps 1 and 2: write and verify

| Do | Say |
|---|---|
| Press **Compile policy**. | "Two English sentences, two rules. This runs offline." |
| Replace the text with `Wire transfers below 5,000 are permitted.` and press **Compile policy**. | "It understood only part of this one, so it names the unclear words and asks. It never guesses." |
| Press **Restore valid policy**, then **Add a conflicting sentence**, and open step 2. | "Someone added a rule that contradicts the first. Z3 proves that no request can satisfy both, so publishing is blocked." |
| Press **Fix it**. | "Remove it, check again, no conflicts." |

## 1:50 – 2:15, demo step 3: review and publish

| Do | Say |
|---|---|
| Open step 3 and point at the table. | "These are concrete cases. A person decides what should happen in each." |
| Press **Publish signed revision**. | "Only now is the policy active, and it is signed." |

## 2:15 – 3:40, demo step 4: the agent (the main moment)

| Do | Say |
|---|---|
| Button 1, export to an internal destination. | "Allowed. The bank ran it." |
| Button 2, export to an external destination. | "**This is the dangerous call.** It is blocked at the gateway, and the bank never saw it." |
| Button 3, request a wire transfer. | "Under the limit, but the policy wants a human." |
| Button 4, then **Approve**. | "I approve this exact request." |
| Button 5, send the approved transfer. | "It runs once." |
| Button 6, reuse the same approval. | "The agent tries the same approval again. Blocked." |

If asked: the agent's words are scripted. The requests and the decisions are real.

## 3:40 – 4:15, demo step 5: evidence

| Do | Say |
|---|---|
| Point at the numbers. | "Five requests, two bank actions, zero unauthorized." |
| Press **Verify audit chain**, then **Try tampering (on a copy)**. | "Every decision is chained. Change one entry in a copy and the check fails." |

## 4:15 – 5:00, slides 5 and 6

> Across 300 test policies there were no wrong approvals. 207 compiled, all
> correctly, and the rest were not published.
>
> Two known limits. Neither one lets an agent past the gateway. Offline, AEGIS
> reads a limited set of English phrasings, and it asks about the rest. And the
> local demo log can't tell if its last entries were deleted. Our PostgreSQL
> mode adds an external checkpoint for that.

## Shorter, hands-free version

Press **Present**, then **Space** to start the automatic walkthrough and
**Space** again to continue after each step. It skips the conflict, so show
slide 3 for that. **N** shows notes on the shared screen, and **Esc** exits.

## If something breaks

1. Press **Reset Demo** and continue from step 1.
2. If the browser demo is down, run `python judge_demo.py`. It shows the same story in the terminal.
3. If nothing runs, use slides 3 and 4, which are screenshots of the demo, and [TRACE.md](TRACE.md), a recorded run. Say that it is a recording.
