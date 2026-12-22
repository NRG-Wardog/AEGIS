# AEGIS portable control catalog

The Challenge 4 output is a technical control artifact, not an allowlist.
AEGIS compiles source clauses to typed predicates, checks them with Z3, asks
the human to review concrete decision scenarios and publishes a signed policy.
The same IR is evaluated at runtime. The catalog view includes source clause,
control ID, action, typed condition, readable condition, findings and reviewed
scenarios. Risk labels identify unauthorized invocation; they are not a full
independent risk assessment.

In signed generic Studio, authenticated GET /api/control-catalog returns the
currently active portable catalog. The Studio Export control catalog button downloads that same signed artifact after publication. Unsigned development exports are explicitly labeled unsigned review files. The CLI works without Studio:

    python control_catalog.py export --db approved.sqlite --registry registry.json --verify-key public.pem --artifact controls.json
    python control_catalog.py verify --registry registry.json --verify-key public.pem --artifact controls.json
    python control_catalog.py install --db deployment.sqlite --registry registry.json --verify-key public.pem --artifact controls.json

Use a trusted registry and public key provisioned out of band. Export uses the
existing signed revision, not a new compiler or signature. Verification
checks the signature, source coverage, registry hash, catalog derivation,
reviewed examples against runtime semantics, and re-runs Z3. Install is
transactional and rejects an older or non-successor revision. On a fresh DB
start with the first revision (parent 0); distribute later revisions in order.
This is a single-authority lineage, not a federation or branch-merging format.
Keep the runtime watermark and operator state protected; do not reset them to
install an older policy. The artifact includes policy text and review examples;
treat it as confidential organizational configuration.

The control catalog can be consumed independently of the authoring UI.
No unsigned, unreviewed, or manually edited catalog is accepted.
