# AEGIS resource budgets

HTTP has no protocol-wide maximum entity length (RFC 9110 section 8.6).
The operator must nevertheless bound memory, disk, time and concurrency.
The policy ceiling is separate from these operational resource budgets.

All variables in aegis_limits.py use the AEGIS_ prefix. Defaults are
512 actions, 1024 rules, 4096 review scenarios, 128 schema fields,
16 MiB registry, 32 MiB manifest, 64 MiB catalog and 16 MiB OpenAPI spec.
The same settings must be provisioned to authoring and runtime processes.
Exceeding a formal verification budget blocks publication; never silently
skip witnesses to allow larger deployments.

The dynamic HTTP transport implements spooled request admission and streamed responses.
AEGIS_MAX_REQUEST_BYTES defaults to 268435456; AEGIS_MAX_RESPONSE_BYTES defaults to 0.
Zero disables the respective per-message byte ceiling, not resource budgets.
AEGIS_SPOOL_QUOTA_BYTES defaults to 2147483648 per gateway process; multipart
staging can account for both the original entity and extracted parts.
AEGIS_SPOOL_MEMORY_BYTES defaults to 1048576 per spool; choose a protected
AEGIS_SPOOL_DIR with sufficient capacity. See EXTENDED_GATEWAY.md. Buffered JSON and MCP still
require explicit finite parser limits. Never disable quota or backpressure.
