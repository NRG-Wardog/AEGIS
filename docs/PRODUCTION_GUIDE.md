# AEGIS — hardened local deployment candidate

The generic MCP path is the production-oriented path; the original banking
and unsigned mock paths remain for development and historical comparisons.
This is **not a production certification**. Do not deploy sensitive or
irreversible external tools until the acceptance gates below pass on the
actual target. One trusted principal and one registry per gateway instance
are supported. Generic context and argument schemas remain the documented
flat required primitive fragment.

## Boundaries and provisioning

Use separate OS/container identities for author, gateway and agent. The
agent receives only its scoped MCP bearer credential, never the signing key,
policy database writer, audit key, approval database writer, or upstream
credentials. Place sensitive state outside the Git checkout. Provision
independent keys for each deployment. Back up encrypted operator state;
rotate secrets under operator change control. Neither Git nor a Docker build
context is a secret store.

Install Python 3.12 dependencies:
    python -m pip install -r requirements-hybrid.txt -r requirements-mcp.txt
    python -m pip check

Use an operator-owned directory, create keys (private key and audit key
permissions must be restricted to their respective trusted identities):
    python policy_custody.py author-private.pem verify-public.pem
    python audit_chain.py keygen audit.key

Discover the upstream tool schema with a trusted command:
    python mcp_discover.py --output tools.json -- <trusted upstream command>

The catalog can be wrapped with a trusted contextSchema. In the hardened
profile, ctx.subject is a string resolved from the gateway principal and
ctx.request_approved is a boolean resolved from a request-bound authority.
Do not put these in agent tool arguments. The demo's global manager_approved
file is intentionally forbidden in the hardened profile. Other dynamic
context fields require a separately implemented trusted provider.

Set ACTION_REGISTRY, POLICY_DB, AEGIS_SIGNING_KEY, AEGIS_AUTHOR_NAME and a
strong AEGIS_AUTHOR_TOKEN in the authoring process environment. Set
COMPILER_MODE=real and LLM_MODE=offline or auto. Start:
    python chatbot/server.py

Open http://127.0.0.1:8765 locally; authenticate with the configured operator
name/token. Review every rule and scenario. Baseline version 0 means no
previous published policy. Compilation compares compatible old/new policies
and asks the author to classify synthetic privilege-change cases. A stale
review cannot overwrite a newer active revision. Signed mode should start
with a fresh database; legacy unsigned histories are not implicitly trusted.
A review token is not a runtime credential.

## Runtime

For an existing manual deployment, provision new runtime state explicitly
before first start using deployment_state.provision_runtime (or use aegis.py
init below). Hardened startup refuses missing state instead of resetting
approval, audit or rollback databases. Do not reinitialize state to recover
an existing deployment. Recovery requires trusted backup reconciliation.

Give the gateway the public verification key, read-only policy directory,
separate writable watermark, approval and audit DBs, and protected audit key.
The private Ed25519 key is not required by the gateway. Example (placeholders
refer to operator-owned paths):
    python generic_mcp_gateway.py --production --subject agent-a \
      --registry registry.json --db approved.sqlite \
      --verify-key verify-public.pem --watermark watermark.sqlite \
      --audit decisions.sqlite --audit-key audit.key \
      --authority-db approvals.sqlite -- \
      <trusted upstream command>

Stdio must be hosted in a trusted process boundary, not launched by an
untrusted agent with filesystem access to the secrets. For an HTTP boundary,
add --http --http-host 127.0.0.1 --http-port 8766 and set a strong
AEGIS_AGENT_TOKEN. Non-loopback production HTTP requires --tls-cert and
--tls-key, or an explicit --internal-http setting for an externally isolated
network with a trusted TLS edge. Never expose the cleartext internal
transport to an untrusted network. Configure explicit allowed hosts.
Do not expose authoring or approval CLI to the agent. Production multi-user
identity federation, RBAC and a remote authoring service are not provided.

Example controlled English:
    ALLOW update_salary only if salary < 30000 and ctx.request_approved == true

After independently reviewing the exact operation, a trusted operator can
issue a short-lived, single-use approval:
    python request_authority.py --authority-db approvals.sqlite issue \
      --registry registry.json --policy approved.sqlite \
      --verify-key verify-public.pem --subject agent-a \
      --action update_salary --args-file reviewed-request.json --ttl 60

The exact request, principal and active policy version must match. Revoke
unused approvals using request_authority.py ... revoke TICKET. Approvals
cannot be reused, including concurrent calls. Approval is not a grant on
its own: the compiled policy must also permit the request. An admitted
effect may finish after policy publication or cancellation. An unknown
backend outcome is not automatically retried. Use upstream idempotency and
reconciliation for non-idempotent effects.

## Operations and evidence

The hardened gateway verifies signed policy content, registry identity and
persistent local version watermark before admission. Never rewind the active
pointer for a rollback. Re-publish reviewed earlier rules as a new signed
revision instead. If both policy DB and watermark are maliciously restored,
the local watermark cannot detect it: store an external trusted checkpoint
and protect backup/restore authority.

Verify the append-only HMAC event chain:
    python audit_chain.py verify decisions.sqlite audit.key

The decision projection is for convenience; use the authenticated event
chain as evidence. Retain its sequence/head in a separate trusted system
to detect tail truncation. HMAC is integrity evidence under key custody,
not an external timestamp or non-repudiation guarantee. Audit writes before
dispatch are mandatory in hardened mode; if post-dispatch logging fails,
the effect may already have occurred. Investigate and reconcile before retry.

An LLM cannot authorize tool calls. Offline mode needs no provider key.
Nebius variables are aliases for the compatible API. Remote mode sends
policy text and tool descriptions to the configured provider; use synthetic
data unless the organization's data governance explicitly permits it.

## Release gates — fail closed on missing evidence

Run:
    python tests_sandbox/run.py
    python -m compileall -q .
    node --check chatbot/static/app.js

Also run the network-isolated Docker tests and container-separated MCP probe
described in GENERIC_GUIDE.md, on the actual target host. Verify with actual
backend receipts and run the signed MCP integration lane. Run browser UAT,
provider disconnect/recovery, restart and tamper fault injection, dependency
and image security scan, and concurrent admission/load qualification.
Require zero unexpected permits, no blocked operation reaching the backend,
no duplicate approval use, and all mandatory policy/authorization tests
passing. Define deployment-specific latency, capacity and recovery targets,
measure them, and retain evidence bound to the exact commit and environment.
A complete dependency lock, SBOM, independent threat-model review, operational
backup/restore test and external identity integration (if applicable) are
remaining release gates. Do not label unexecuted tests PASS.


## Product launcher (local single-instance installation)
From repository root, with the dependencies installed:
    python aegis.py --workspace ./policy-state/demo init --demo
    python aegis.py --workspace ./policy-state/demo studio
Authenticate using the operator name (default operator) and the token in
the author/token file. Load policy/example.txt in the Studio and explicitly
review/confirm all scenarios. No initial permission is granted by init.
In another terminal:
    python aegis.py --workspace ./policy-state/demo doctor
    python aegis.py --workspace ./policy-state/demo gateway
In a third terminal:
    python aegis.py --workspace ./policy-state/demo call export_data --args '{"destination":"internal"}'
    python aegis.py --workspace ./policy-state/demo call update_salary --args '{"employee_id":"e1","salary":100}'
The second request is denied with a pending approval ID. Open Operations
console, refresh, inspect exact arguments, approve once, and repeat the
identical call within 60 seconds. Another repeat is denied. Pause admissions
from the console with a reason; resume explicitly. Previously admitted
effects may still finish. Load a historical version only as a new draft.
Simulations do not dispatch and do not consume approvals.

For another MCP server, replace init --demo with init -- <trusted command>
and optional --upstream-env NAME (before --). Run discovery from a trusted
account. The launcher is a convenient local operator workflow; it does not
by itself create OS identities or enforce filesystem isolation. For real
deployment separate author, gateway and agent accounts/containers, mount
only their required paths, and use protected TLS or stdio transport.
Workspace secrets are generated once; do not check them into Git. On Windows
apply appropriate ACLs (POSIX modes alone do not provide Windows ACLs).
A failed init leaves an incomplete directory; do not reuse it without
inspection. doctor checks local configuration, not runtime qualification.


The Operations console's recent decisions are a read-only projection, not the
HMAC proof; verify the chain separately. The operator-control event table is
trusted local state, not externally anchored. Pending arguments are temporarily
stored for exact review; use protected disk and backup controls. The queue
bounds are 256 pending requests, 128 KiB per request, five-minute pending
lifetime, and 60-second approval lifetime in the UI. A rejected request may
be submitted again; production abuse/rate qualification remains required.
The authenticated MCP HTTP endpoints /healthz and /readyz distinguish
process liveness from policy/catalog readiness and emergency pause.

Use tests_sandbox/run.py --report <path> for measured lane evidence.
Do not substitute --core-only for the full run.
