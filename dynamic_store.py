"""Read an atomic signed policy + registry + routing revision."""

from contextlib import contextmanager
import hashlib
from action_registry import sha
from generic_policy import need, strict_json, validate_rule
from policy_store import active_snapshot
from policy_custody import verify_revision
from dynamic_catalog import validate_manifest
from policy_source import partition


class DynamicLive:
    def __init__(self, path, verifier, watermark=None):
        need(verifier is not None, "signed deployment required")
        self.path, self.verifier, self.watermark = path, verifier, watermark

    @contextmanager
    def admission(self):
        with active_snapshot(self.path, signed=True) as row:
            version, raw, digest = row[:3]
            verify_revision(row, self.verifier)
            payload = strict_json(raw)
            need(payload["schema"] == 2 and sha(payload) == digest, "invalid signed policy")
            registry = validate_manifest(payload["deployment"])
            need(sha(registry) == payload["registry_sha256"], "registry identity mismatch")
            need(
                hashlib.sha256(payload["document"].encode()).hexdigest()
                == payload["source_sha256"],
                "invalid source",
            )
            clauses, ignored = partition(payload["document"])
            rules = payload["rules"]
            need(
                len(clauses) == len(rules) > 0 and payload["ignored"] == ignored,
                "invalid source coverage",
            )
            need(
                not any(f["severity"] == "error" for f in payload["findings"]),
                "unresolved findings",
            )
            for i, (rid, rule) in enumerate(rules, 1):
                need(rid == "r" + str(i), "invalid control ID")
                validate_rule(rule, registry)
            if self.watermark is not None:
                self.watermark.observe(version, digest)
            yield version, registry, rules, payload["deployment"]
