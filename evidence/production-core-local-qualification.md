# Local production-core qualification (partial, 2026-12-17)

Six Python unittest cases executed successfully in the assistant's isolated
Linux Python 3.13 environment (cryptography 46.0.4), not the target host.
Source and test files were copied through the GitHub connector and verified
byte-for-byte with Git blob SHA-1 identities before execution. These modules
and tests require neither Z3 nor the MCP SDK.

    python -m unittest -v test_custody test_audit_chain test_authority
    Ran 6 tests in 0.091s
    OK

Passed: stale-review precondition, Ed25519 signature and persistent rollback,
audit integrity, request digest privacy binding, concurrent one-use approval
(exact binding and expiry), approval transaction rollback.

| Git source path | Git blob |
|---|---|
| policy_custody.py | fdd98da8eed3c8802d66ab27942304dafcd1022f |
| audit_chain.py | 6fe72d815def0faa299c989f13ea684b44db2c6d |
| request_authority.py | 4730a7c61b71dcfaf5fcea166cf8b5da9c070acf |
| action_registry.py | eba80eb6e7fd8bc59f1816e16e71adc7b58eaf03 |
| generic_policy.py | a4051d814ebd8c4a638ec844f433e538a632c451 |
| tests_sandbox/test_custody.py | 17a8d7f552aaf2fe199dcf7d3d454d07433b38b1 |
| tests_sandbox/test_audit_chain.py | d44f6a678c72b284241a1fe27f2b588279fa9909 |
| tests_sandbox/test_authority.py | f18630ef40328f68dc553b6d1bfa402b1e9a46e5 |

Not executed: full compiler/Z3 verification, MCP SDK integration, container
and browser UAT, real Nebius, target throughput and restart qualification.
GitHub network access from the test environment was unavailable and Z3/MCP
Python packages were not installed there. Historical banking evidence does
not qualify the new generic or production path.
