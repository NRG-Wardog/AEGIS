# AEGIS: a policy compiler for AI agents

**A written policy can't stop an AI agent. AEGIS turns it into a gate that can.**

A compliance team writes rules in plain English. AEGIS compiles each sentence
into a typed rule, checks the rules for conflicts with the Z3 theorem prover,
has a person review concrete cases, and signs the result. From then on every
request the agent makes goes through the AEGIS gateway. No AI model decides at
runtime.

![The AEGIS demo blocking an agent that reuses an approval](docs/images/demo-blocked.png)

|  |  |
|---|---|
| **Challenge** | #4, Policy Compiler ([GUIDE.md](GUIDE.md)) |
| **Team** | Data Angels: [@NRG-Wardog](https://github.com/NRG-Wardog), [@bar19072003](https://github.com/bar19072003), [@YahavEfrati](https://github.com/YahavEfrati), [@binyami8](https://github.com/binyami8), [@misskiki29](https://github.com/misskiki29) |
| **Demo** | [Video](https://drive.google.com/drive/folders/1n6KYxwsj9OSVAaYLlrA6d6oOiSqKKuhc?usp=drive_link), [Slides (PDF)](demo.pdf) and the [5-minute script](DEMO_SCRIPT.md) |
| **Scenario** | [SCENARIO.md](SCENARIO.md): a fictional bank and three policies |
| **Evidence** | [TRACE.md](TRACE.md): recorded allow and deny decisions |

## Run it

You need Python 3.12. No API key is required; only the installation uses the network.

```bash
python3.12 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
```

**In the terminal** (a few seconds):

```bash
python judge_demo.py
```

It compiles two English policies, shows Z3 rejecting a contradictory one,
publishes a signed revision, sends allowed and denied requests through the real
gateway, and prints the bank's receipts and the verified audit chain.

**In the browser:**

```bash
python demo/visual_demo.py --port 8899
```

Open <http://127.0.0.1:8899> and press **Run Judge Demo**. The *Demo* tab is the
five-step story, *Lab* holds one runnable example per capability, and *Studio*
is the full authoring flow. All money, customers and receipts are synthetic.

## How it works

```mermaid
flowchart LR
  P[English policy] --> R[Typed rules] --> Z[Z3 check] --> H[Human review] --> S[Signed policy] --> G[Gateway]
  A[AI agent] --> G
  G -->|allowed| B[Bank]
  G --> L[(Audit log)]
```

| Step | What it guarantees | Code |
|---|---|---|
| Compile | A sentence becomes a rule only if every word is accounted for. Otherwise AEGIS names the unclear words and asks. | [`chatbot/adapter/generic.py`](chatbot/adapter/generic.py) |
| Verify | Contradictions and rules that can never apply block publication. | [`generic_smt.py`](generic_smt.py) |
| Publish | Only a reviewed, signed revision becomes active. | [`generic_store.py`](generic_store.py), [`policy_custody.py`](policy_custody.py) |
| Enforce | Default deny. An approval covers one exact request and works once. | [`generic_mcp_gateway.py`](generic_mcp_gateway.py), [`enforcement_core.py`](enforcement_core.py) |
| Audit | Every decision is chained with an HMAC, so editing an entry is detected. | [`audit_chain.py`](audit_chain.py) |

An optional language model can propose a rule for a sentence the offline
compiler cannot read, for example in Hebrew. A person must confirm the proposal
before it can be published.

## What we measured

| Check | Result | Measured on |
|---|---|---|
| Acceptance suite | 383 tests in 19 lanes, 0 failed. 14 skipped: they need PostgreSQL and Redis servers. | revision `bcee052` |
| Policy benchmark, 300 generated documents | 207 compiled, all with correct decisions. 93 not compiled: 73 were meant to be refused, 20 are Hebrew. | 22 Dec 2026 |
| Browser checks | Demo 15/15. Lab 68 passed, 4 marked unsupported. Studio 16/16 templates. | 22 Dec 2026 |
| Generated case campaign | 15,000 of 15,000 passed | revision `98b003f` |

Browser reports: [Lab](demo/visual/COVERAGE.md), [Studio](demo/visual/AUTHORING_COVERAGE.md).
To repeat the acceptance suite: `python tests_sandbox/run.py`.

## Known limits

Neither of the first two lets an agent past the gateway.

- **Phrasings.** Offline, AEGIS reads a limited set of English phrasings. Other sentences get a question, never a guess. An optional language model covers more, and a person confirms each rule.
- **End of the local log.** The local demo log can't tell if its last entries were deleted. Edits are detected. The PostgreSQL mode adds an external checkpoint for this.
- **Direct access.** The bank must accept requests only from the gateway. An agent that holds the bank's own credentials bypasses it.
- **Exactly-once execution.** If the bank's answer is lost, AEGIS does not retry. Avoiding a duplicate or a missed action needs support on the bank's side.

## More

Setup guides, architecture notes and engineering reports are in [docs/](docs/README.md).
Licensed under [Apache-2.0](LICENSE).
