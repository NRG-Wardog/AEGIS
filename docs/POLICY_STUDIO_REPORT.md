# Policy Studio report

The Studio is Ron's existing `chatbot/` application, extended in place.

| Requirement | Status | Evidence / limitation |
|---|---|---|
| PostgreSQL shared authority | VERIFIED_COMPLETE | `AEGIS_STATE_DSN` + `AEGIS_AUDIT_KEY`: status, history, approvals, pause, audit, simulation, control catalog and publication all use `PGState` (`test_studio_manages_the_shared_authority`) |
| No misleading local activation state in PG mode | VERIFIED_COMPLETE | operator views branch to the shared authority; the confirm receipt reports `authority: postgresql` |
| Role-based access control | VERIFIED_COMPLETE | admin, author, reviewer, approver and auditor roles enforced server-side (`chatbot/roles.py`, `test_roles`) |
| Tenant scoping | VERIFIED_COMPLETE | a directory tenant rejects principals from another tenant (`test_tenant_scoping`) |
| Separation of duties | IMPLEMENTED_NOT_QUALIFIED | `require_independent_approval` blocks self-confirmation; no browser-level test of the full dual-control flow |
| Draft management, version history, comparison | PARTIALLY_IMPLEMENTED | history and load-as-draft exist; no side-by-side diff view |
| Controlled rollback | VERIFIED_COMPLETE | only as a new signed revision (older revisions cannot be activated) |
| Pending approval management | VERIFIED_COMPLETE | shared inbox with approve/reject in PG mode |
| Session/ticket revocation | VERIFIED_COMPLETE | per-ticket revoke, pause revokes all |
| Catalog management and change review | PARTIALLY_IMPLEMENTED | candidate manifest review plus semantic diff and gates; discovery is still a CLI step |
| Simulation | PARTIALLY_IMPLEMENTED | non-dispatching decision over the active policy; full admission pipeline (context providers, approvals) not simulated |
| Explanation of allow/deny | PARTIALLY_IMPLEMENTED | rule reason strings; no structured explanation tree |
| Formal verification results and witnesses | PARTIALLY_IMPLEMENTED | findings and SMT scenarios shown; no counterexample export |
| Paragraph-level authoring | VERIFIED_COMPLETE | sentence segmentation and controlled-prose extraction (`test_paragraph_authoring`) |
| Multi-turn clarification | PARTIALLY_IMPLEMENTED | one-shot questions; no conversation state |
| Browser-based E2E qualification | PARTIALLY_IMPLEMENTED | the demo console, which drives this Studio's API, is tested in a real browser (`demo/visual/AUTHORING_COVERAGE.md`); the Studio's own page (`chatbot/static`) is tested at API level only |

Authoring protection: every route authenticates. With no user directory the
historical single operator is an administrator; with `AEGIS_STUDIO_USERS` the
role is enforced per route. One credential historically covered authoring,
review and operations; the role file now separates them.
