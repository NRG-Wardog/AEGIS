> **Verification update:** The packaged measurements describe frozen revision `c909f335968f` only. The earlier custom `export_customers` denial was redundant because that name was not registered. The new candidate denies a registered tool and checks before/after reachability and rule-removal witnesses. Its Z3, live receipt and native Windows results are pending fresh execution. Do not present historical PDF or JSON results as measurements of this candidate.

# Portable measured evidence

Generated directly from frozen runtime commit `c909f335968fe19ca578ab41a0b85627029ad5d8` on isolated local Docker Compose v2 / Python 3.12 / Z3 4.13.4 without modifying any runtime source files after capture. See [TRACE.md](../TRACE.md) and [README.md](../README.md) for exact reproduction commands.

| File | Git blob SHA | Frozen runtime commit |
| --- | --- | --- |
| [formal-evidence.json](formal-evidence.json) | `b765243922c6ffd38470d77629938985f405bce2` | `c909f335968f` |
| [sample-evidence.json](sample-evidence.json) | `2aa506d52e5724b802db55e28724b561a29aa5b4` | `c909f335968f` |

## Current judge bundle (`evidence/judge/`)

Sanitized JSON produced by `judge_demo.py`, `demo/protocol_showcase.py` and the
coupled offline benchmark on the candidate recorded in
[`judge/manifest.json`](judge/manifest.json): banking trace, protocol trace,
compiled typed IR, actual backend receipts, audit verification and the offline
benchmark summary. It contains no secrets, keys or raw databases. Its hashes
are in [`judge/SHA256SUMS`](judge/SHA256SUMS) and appended to the repository
manifest below.

## Byte-integrity manifest

[`SHA256SUMS`](SHA256SUMS) and [`EVIDENCE_SOURCES.tsv`](EVIDENCE_SOURCES.tsv) record exact committed bytes and the old measured runtime revision. The corrected HTML sources are drafts pending fresh results and PDF rendering; the historical PDFs are not their renderings. Run `sha256sum -c evidence/SHA256SUMS` from the repository root. Integrity is not execution or visual verification. Refresh the manifest after the new acceptance capture and rendering.

**Policy-change candidate:** 90 native SMT-LIB queries, six offline test methods passed. Native Z3 solver adapter used the exact runtime tool registry extracted from Git; the pinned Python Z3 path and fresh integrated acceptance remain pending. No previous proof or PDF measurement was rebound.
