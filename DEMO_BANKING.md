# Banking presentation variant

The original CRM demo and 10,000-case acceptance matrix remain unchanged.
The banking variant reuses the same generic Studio, Z3 verifier, signed store,
approval authority and HTTP MCP gateway with a separate synthetic tool catalog.
The upstream writes receipts only; no funds or real customer data are involved.

    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python demo/banking_showcase.py --workspace ./policy-state/bank-rehearsal

For live human review:
    python demo/banking_showcase.py --workspace ./policy-state/bank-judging --guided

Use a fresh directory for every run. The guided flow shows an overlapping
ALLOW/DENY conflict; publishes an internal-only export rule and transfer
amount < 5000 with single-use approval; blocks external export, a modified transfer at 4100 (still within the ceiling), a transfer at 5000,
and replay; lowers the transfer ceiling to 3000 and
blocks export; publishes a third revision, pauses/resumes, and checks
exactly three synthetic backend receipts. Currency is illustrative integer units.

The scripted automated rehearsal uses an independent synthetic oracle, not
a human approval. The guided version requires the actual operator to review
scenarios and approve the exact transfer. The source is newly added and
requires local runtime qualification; no successful run is claimed here.
