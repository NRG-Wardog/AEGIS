# AEGIS — Policy Compiler

**Team working label:** AEGIS. Official slug and member names require team confirmation. Private development, not a published submission.

## Current implementation

The deterministic restricted-language compiler translates organizer policies A–G to a source-bound artifact. The gateway validates it and lowers it into executable predicates, with isolated client and downstream synthetic receipts. Z3 found no counterexample to an independent normative A–G formula under the declared request-metadata model; deletion of each clause produced a counterexample. Sample H is illustrative and not compiled. External API calls and tool effects are synthetic; general natural language equivalence is not claimed.

## Reproduce

Use Python 3.12, Linux Docker Engine and Docker Compose v2. From this repository's `aegis/development` branch run:

```bash
python policy_ir.py policies/sample.md
python sample_probe.py
python -m pip install -r requirements-formal.txt
python formal_verify.py
```

Each acceptance driver creates a disposable Compose project and generates synthetic credentials in memory. No real data or external targets. Do not point these fixtures at production. The probes clean up only their generated project and volumes.

## Evidence

- [External gateway / compiled IR](https://github.com/NRG-Wardog/AEGIS-CH4/actions/runs/49117737286)
- [Symbolic equivalence and seven mutation witnesses](https://github.com/NRG-Wardog/AEGIS-CH4/actions/runs/49117737374)

[Scenario](SCENARIO.md) · [TRACE](TRACE.md) · [Official guide](GUIDE.md) · [Submission checklist](SUBMIT.md).

## Demo and submission

The research draft is in RESEARCH_NOTE.md, and the updated presentation narrative is in DEMO_SCRIPT.md. The canonical [demo.pdf](demo.pdf) is the reviewed A–G presentation. [Research draft PDF](research-paper.pdf) includes the H-shaped local target; the older HTML remains historical. Final shared slides/video and any academic-track eligibility are not yet confirmed.

Official deadline: 22 December 2026, 23:59. Publish only after team approval, under the event organization with the confirmed slug, roster and accessible demo, and tag `submission-v1`. See [organizer submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md). Apache-2.0.

Historical prototype source and tests remain in this repository for regression; the commands above are the current acceptance path.

## Private submission candidate

Provisional label: AEGIS. Owner-supplied GitHub handles: @NRG-Wardog, @bar19072003, @YahavEfrati, @binyami8, @misskiki29. Official membership and names require team confirmation.

[Reviewed presentation PDF](demo.pdf) (private reviewer access). [Evidence archive](https://github.com/NRG-Wardog/AEGIS-CH4/tree/aegis/evidence-20261213-v1).

Policy H local capability target: SANDBOX_TARGET.md. The four-page research draft is archived; native OpenShell is not claimed.

Live model execution deferred by owner. No publication or tag in this rehearsal.
