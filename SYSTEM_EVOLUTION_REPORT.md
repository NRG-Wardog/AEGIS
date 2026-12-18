# System evolution report

| Requirement | Status | Evidence / limitation |
|---|---|---|
| Canonical catalog fingerprints | VERIFIED_COMPLETE | `policy_evolution.schema_fingerprint` / action and context fingerprints; order-insensitive test |
| Semantic schema comparison | VERIFIED_COMPLETE | field-level diff (type, enum, bounds, required/optional, lengths, limits, composition, route, target) |
| Operation discovery and removed/renamed detection | VERIFIED_COMPLETE | `diff_manifests`; unique-fingerprint rename pairing, ambiguous groups stay add+remove |
| Authorization-impact analysis | VERIFIED_COMPLETE | `affected_rules` maps each changed path to rule IDs with reasons |
| Compatibility-aware reuse of verified artifacts | VERIFIED_COMPLETE | `generic_store.previous_rules` reuses only compatible actions and re-validates every reused rule |
| Incompatible changes fail closed | VERIFIED_COMPLETE | `expansion_gate` blocks breaking/removed/renamed actions; the Studio refuses their activation |
| No privilege expansion without review | VERIFIED_COMPLETE | gate result: a compatible non-widening change needs an SMT no-expansion proof; otherwise explicit acknowledgment is required |
| New operations denied until authorized | VERIFIED_COMPLETE | default deny; new actions have no rules |
| Removed operations stop executing | VERIFIED_COMPLETE | runtime rejects unknown actions; evolution gate blocks their rules |
| Live demonstration without restart | VERIFIED_COMPLETE | `demo/dynamic_showcase.py` (add, drift, removal on one gateway) |
| Periodic discovery / refresh loop | PARTIALLY_IMPLEMENTED | explicit and manual refresh exist; no scheduler or durable evolution workflow |
| Automatic activation loop with operator-approved rules | PARTIALLY_IMPLEMENTED | the gate is enforced at publication; no unattended activation daemon |
| Multi-instance discovery coordination | OPEN | one discovery process; shared manifest is a file |

The expansion gate uses the same finite SMT domain as the runtime. When the
catalog change widens a schema, the gate always requires review because the new
request domain is not modeled by a no-expansion query over the old domain.
