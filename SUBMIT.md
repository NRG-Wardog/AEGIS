# Submit — Challenge#4

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch4-<team-slug>`**
- [ ] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [ ] Tag **`submission-v1`** on the default branch
- [ ] Apache-2.0 `LICENSE`; no secrets

## README

- [ ] Team name + member names (and GitHub usernames)
- [x] Challenge#4 — Policy Compiler
- [x] **Demo link** (slides **or** ≤5–7 min recording) — [demo.pdf](demo.pdf) / [slides.html](slides.html); recording URL placeholder
- [x] How to run / pointer to `GUIDE.md`
- [x] Judge entry point: `python judge_demo.py` (offline, no API key)

## Challenge artifacts

- [x] ≥2 NL policies → structured controls → enforced on harness
- [x] `SCENARIO.md` completed (organization context, two offline policies, one verified Hebrew SubQ policy)
- [x] Tests or `TRACE.md` with allow + deny evidence
- [x] Demo: one blocked dangerous call + one honest residual gap ([demo.pdf](demo.pdf), [DEMO_SCRIPT.md](DEMO_SCRIPT.md))



## Private readiness

- [x] Updated reproduction instructions and evidence archive (`evidence/judge/`, [TRACE.md](TRACE.md)).
- [x] Presentation PDF refreshed for the current candidate (6 slides, `79c3357`).
- [x] Provisional GitHub handles recorded.
- [ ] Confirm official roster and team slug.
- [ ] Human visual review and public demo access.
- [ ] Repeat independent audit and confirm original findings.
- [ ] Check rehearsal result; authorize publication, default branch and tag.
- [ ] Confirm academic track eligibility and authors.

## Private submission candidate

Provisional label: AEGIS. Owner-supplied GitHub handles: @NRG-Wardog, @bar19072003, @YahavEfrati, @binyami8, @misskiki29. Official membership and names require team confirmation.

Presentation: [demo.pdf](demo.pdf) ([slides.html](slides.html)). Four-page research paper: [research-paper.pdf](research-paper.pdf) ([research-paper.html](research-paper.html)). Evidence manifest: [evidence/README.md](evidence/README.md).

Policy H local capability target: [SANDBOX_TARGET.md](SANDBOX_TARGET.md) (historically 23/23 cases in Linux Docker; native OpenShell is not claimed; on Windows the lane is recorded as skipped). Current qualification: [QUALIFICATION_REPORT.md](QUALIFICATION_REPORT.md) at candidate `79c3357`, with sanitized evidence in [evidence/judge/](evidence/judge/).

Live SubQ model execution is configured (`subq-savant-1.4`) and qualified; the LLM is never in the runtime authorization path. No publication or tag in this rehearsal.
