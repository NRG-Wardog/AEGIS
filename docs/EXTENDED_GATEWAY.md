# Extended generic gateway — candidate capabilities and qualification

Canonical launch: dynamic_gateway.py. Discover with dynamic_discover.py.
The same compiler, signed deployment and enforcement engine are used for
MCP and native HTTP. No domain-specific logic is required.

## Schema and policy language
Recursive closed objects, optional properties, nullable values, bounded
homogeneous arrays, scalar enums and numeric/string bounds. Arrays without
maxItems receive the configured DEFAULT_ARRAY_ITEMS bound, recorded in the
effective registry. Missing is distinct from null; unknown conditions cannot
grant and unknown deny conditions block. Supported offline syntax:
    ALLOW assets__write only if exists(arg.customer.id) and arg.customer.id > 0
    ALLOW assets__pay only if all(arg.amounts, item < 5000) and sum(arg.amounts) <= 9000
    ALLOW files__upload only if not (arg.file.detected_format == "zip" and arg.file.size_bytes > 10000000)
COUNT, SUM, LENGTH, EXISTS, ALL, ANY, CONTAINS, STARTS_WITH, ENDS_WITH share
the concrete and finite symbolic policy algebra. Z3 verifies the bounded
typed model; it does not prove arbitrary English, file-format recognition,
network behavior or external identity provider correctness.

## HTTP codecs
Signed OpenAPI operation contracts support JSON root values, nested JSON
objects/arrays, optional fields, scalar/array query parameters (form explode),
scalar headers, application/x-www-form-urlencoded, multipart/form-data
(scalar text and file parts), binary request bodies with type:string and
format:binary, and a restricted XML object/array grammar with root <body>,
no DTD, entities, namespaces, attributes or mixed content. One canonical
media type per operation. Uploads are staged before admission, then
reconstructed from validated arguments; a raw binary file is forwarded from
the same staged bytes. File metadata includes detected format, measured size,
SHA-256, filename and declared content type. ZIP detection does not extract
archive members. The file schema is enforced and caller-supplied metadata
cannot replace actual bytes. File-bearing HTTP actions are not exposed as
MCP tools because this version does not implement a binary MCP transport.

## Resource budgets
See RESOURCE_LIMITS.md. Default AEGIS_MAX_REQUEST_BYTES=268435456, configurable
to 0 for no per-request byte ceiling. AEGIS_SPOOL_QUOTA_BYTES=2147483648 is
still finite and shared within each gateway process; multipart can require
both original staging and per-file staging. Memory threshold defaults to
1 MiB per spool; use AEGIS_SPOOL_DIR for a protected temporary filesystem.
AEGIS_MAX_RESPONSE_BYTES=0 streams native allowed HTTP responses without
a total size ceiling, subject to idle deadlines, connection limits, client
backpressure and upstream capacity. MCP results remain bounded and buffered.
There is no partial-request forwarding before policy admission. Streaming
responses do not implement response-content inspection. A limit exceeded
after response headers were sent terminates the stream, not a false success.
If TLS is required, configure --tls-cert and --tls-key, optionally --http2
(Hypercorn with ALPN) and --client-ca (client certificate transport gate).
mTLS connection verification is separate from application principal identity.

## Authentication
The legacy bearer token remains supported. Optional --auth-config points
to a protected operator-owned JSON file:
    {"format":"aegis-auth-v1","providers":[
      {"kind":"api_key","subject":"alice","role":"writer","secret":{"token_file":"/run/secrets/alice"}},
      {"kind":"basic","subject":"bob","role":"reader","username":"bob","secret":{"token_env":"BOB_PASSWORD"}}
    ]}
Other provider kinds are bearer and jwt_rs256. JWT provider requires issuer,
audience, absolute public_key path and principals mapping from verified sub to
{subject,role}; exp/iat/iss/aud/sub and RS256 signature are checked.
Use an explicit context schema accepting all authorized subjects. No raw
credential values belong in descriptors, policy artifacts, logs or Git.
Backend adapter auth accepts bearer/basic/api_key/oauth2_client_credentials/
mtls/none via the "auth" field instead of token_file or token_env.
OAuth client-credentials uses the configured token URL and client secret;
mTLS uses absolute cert_file,key_file,ca_file references.
No public OAuth authorization flow, remote JWKS rotation or introspection
is implemented.

## Context
Pass --context-schema <path> to dynamic_discover.py. Available names:
subject, request_approved, role, auth_method, source_ip, transport,
utc_hour (0..23), utc_weekday (0..6), utc_minute_of_day, epoch_seconds,
argument_bytes, session_age_seconds (JWT issue time; optional if not
available), files_clean, file_count, file_bytes, external, external_live,
and the durable temporal facts below (windows 1..86400 s):

    calls_last_<N>s / subject_calls_last_<N>s        admitted calls
    denials_last_<N>s / subject_denials_last_<N>s    denied requests
    violations_last_<N>s                            denials of this action
    distinct_actions_last_<N>s                      admitted action kinds
    sum|min|max|avg_<field>_last_<N>s                over admitted numeric facts
    subject_sum|min|max|avg_<field>_last_<N>s        across actions
    calls_utc_day / subject_calls_utc_day / denials_utc_day
    seconds_since_previous_action, previous_action, previous_outcome

Aggregate fields are recorded only when a context field names them, and only
their numeric values are retained with the decision (never the whole
argument). A missing recorded fact makes the aggregate unknown, never zero.
Context values come from trusted auth, the server clock (the shared database
clock in PostgreSQL mode), canonical arguments or the durable admitted-event
journal. Windows exclude the current request and include prior admissions even
if the backend later fails. Review captures the context snapshot and runtime
re-evaluates current context on execution. SMT treats temporal facts as
unconstrained typed symbols: that is a sound over-approximation for finding
contradictions, not a proof of temporal properties.

## Remaining bounded scope
Not arbitrary JSON Schema/OpenAPI coverage: schema composition, arbitrary
maps, recursive references, parameter styles beyond supported ones, optional
request bodies, alternative media types on one operation, full XML binding,
file arrays, body compression, unrestricted regex, response content policy,
WebSocket/CONNECT/TRACE, and all provider-specific identity systems remain
outside this candidate. Unsupported or unknown input must not be forwarded.
No production certification. All new end-to-end lanes must pass on the exact
candidate before claiming qualified support.

## Advanced candidate additions

See [ADVANCED_EXTENSIONS.md](ADVANCED_EXTENSIONS.md) for the newer source changes and precise remaining limitations. That document supersedes conflicting earlier scope descriptions above.
