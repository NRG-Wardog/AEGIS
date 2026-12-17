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

Request/response streaming settings are reserved for the corresponding
transport implementation; zero is an opt-in to no per-message size
ceiling, not a promise of unlimited capacity. Buffered JSON and MCP still
require explicit finite parser limits. Never disable quota or backpressure.
