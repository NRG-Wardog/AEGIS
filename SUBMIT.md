# Submit — Challenge#4

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch4-<team-slug>`**
- [ ] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [ ] Tag **`submission-v1`** on the default branch
- [ ] Apache-2.0 `LICENSE`; no secrets

## README

- [ ] Team name + member names (and GitHub usernames)
- [ ] Challenge#4 — Policy Compiler
- [ ] **Demo link** (slides **or** ≤5–7 min recording) — reachable without asking you
- [ ] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [ ] ≥2 NL policies → structured controls → enforced on harness
- [ ] `SCENARIO.md` completed
- [ ] Tests or `TRACE.md` with allow + deny evidence
- [ ] Demo: one blocked dangerous call + one honest residual gap


## Local readiness evidence (not official submission)

- [x] Two NL policies to IR and enforced by local gateway
- [x] Allow/deny, tamper, concurrent replay and receipts
- [x] Offline parser and ambiguity checks
- [x] SCENARIO and TRACE
- [x] Demo PDF committed
- [ ] Final team roster / event org / submission tag / judge review

Do not mark the original official publication checklist complete until the event organization repository and tag actually exist. See [demo.pdf](demo.pdf) and [TRACE.md](TRACE.md).

- [x] Third policy, explicit deny and unknown-tool rejection demonstrated end to end ([CI](https://github.com/NRG-Wardog/starter-ch4-policy-compiler/actions/runs/49106386023))
