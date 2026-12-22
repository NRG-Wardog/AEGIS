# AEGIS live presentation demo

Run on Python 3.12 from the repository root. This is a real local MCP/HTTP
demo using synthetic CRM actions; no real customer data or external LLM.

    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python demo/showcase.py --workspace ./policy-state/rehearsal

The automated rehearsal uses independent synthetic expectations, not actual
human approval. It starts the authenticated Policy Studio and production-mode
MCP gateway, creates temporary keys and signed policy revisions, checks
backend receipts and HMAC evidence, and stops its processes. Inspect
demo-result.json and service logs inside the chosen new workspace. Never
share the workspace: it contains private keys and credentials.

For the judging session use a DIFFERENT new directory:

    python demo/showcase.py --workspace ./policy-state/judging --guided

Open the printed Studio URL; sign in as operator with the ephemeral password.
When instructed, paste the displayed policy document, click Check, review
the generated examples, and confirm. Open the Operations console and refresh
for the live approval request. Inspect and approve exact parameters; press
Enter in the demo terminal within 60 seconds. The other calls are driven by
the script; the emergency pause/resume uses the real operator API.

## Presentation sequence
1. Discover tools dynamically; show two synthetic actions.
2. Submit contradictory ALLOW/DENY; verify Z3 blocks publication.
3. Publish a policy without any LLM: internal export only; salary < 30000
   requires human approval.
4. Internal export succeeds; external export is blocked.
5. Salary update enters the real inbox; manager approves once. Modified
   request and replay fail; the approved request reaches the backend.
6. Publish a stricter policy: deny export, lower salary ceiling. Same running
   gateway immediately denies the previously allowed export.
7. Publish the third policy, pause and resume, inspect version history and
   decision projection.
8. Show exactly three backend receipts and verify the authenticated audit
   chain. Explain that the receipts, not the displayed decisions, establish
   whether the synthetic tool actually executed.

If any check fails, the demo stops and writes FAIL evidence. Do not present
an automated rehearsal as human review or claim a pass without execution.
No real Nebius key is necessary. Use a separate, authorized provider demo
if testing real hybrid mode.

## 10,000-case acceptance matrix

    python tests_sandbox/scale_acceptance.py --manifest --report ./policy-state/matrix.json
    python tests_sandbox/scale_acceptance.py --report ./policy-state/scale.json

Each lane has 1,000 deterministic IDs. For a short smoke run use
--count 10; for distributed runs use --shards 10 --shard-index 0 through 9
and distinct report paths. Each end-to-end case publishes a new signed
policy via the authenticated Studio, checks all generated scenarios against
an independent oracle, exercises six real MCP calls and checks the exact
backend receipts and audit chain. The fixture shares running processes per
shard to test live reload. On an unexpected failure remaining E2E cases are
NOT_RUN, not PASS. The hybrid stage uses scripted provider behavior; it is
not a benchmark of a live model's semantic accuracy. Do not equate a
generated matrix with a measured 10,000-pass result.


### Windows launcher

    powershell -File demo/start.ps1 -Install
    powershell -File demo/start.ps1 -Guided

The second command uses a fresh workspace and requires an actual human
review in Studio. The install switch is optional if dependencies are ready.
On Linux/macOS, use bash demo/start.sh --guided with dependencies installed.

### Merge shard evidence

After all shards complete, combine their JSON outputs:

    python tests_sandbox/merge_scale_reports.py policy-state/shard-*.json --output policy-state/combined.json

On Windows PowerShell, pass the actual report paths (expand with Get-ChildItem
if the shell does not expand wildcards). The merger rejects duplicate IDs,
missing IDs, planned-only reports, dirty/unverified source, and mixed commits.
A complete matrix pass is not a deployment certification.
