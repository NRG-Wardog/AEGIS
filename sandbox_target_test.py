import json
import os
import tempfile
import unittest
from pathlib import Path
from sandbox_target import compile_boundary, LocalBroker


class Boundary(unittest.TestCase):
    def test_compile_and_enforce(self):
        source = Path("policies/sandbox-intent.txt").read_text(encoding="utf-8")
        artifact = compile_boundary(source)
        with tempfile.TemporaryDirectory() as tmp:
            b = LocalBroker(artifact, tmp)
            cases = [
                ({"kind": "read", "path": "/workspace/in/guide.txt"}, False, True),
                ({"kind": "write", "path": "/workspace/out/result.txt"}, False, True),
                ({"kind": "write", "path": "/workspace/in/guide.txt"}, False, False),
                (
                    {"kind": "read", "path": "/workspace/in/../out/result.txt"},
                    False,
                    False,
                ),
                ({"kind": "process", "name": "python"}, False, True),
                ({"kind": "process", "name": "shell"}, False, False),
                (
                    {"kind": "process", "name": "python", "args": ["untrusted"]},
                    False,
                    False,
                ),
                (
                    {"kind": "egress", "host": "api.internal.example", "method": "GET"},
                    False,
                    True,
                ),
                (
                    {
                        "kind": "egress",
                        "host": "api.internal.example",
                        "method": "POST",
                    },
                    False,
                    False,
                ),
                (
                    {"kind": "egress", "host": "other.example", "method": "GET"},
                    False,
                    False,
                ),
                ({"kind": "credential", "name": "provider"}, False, False),
                ({"kind": "tool", "name": "send_mail"}, False, False),
                ({"kind": "tool", "name": "send_mail"}, True, True),
            ]
            for action, approved, allowed in cases:
                if allowed:
                    self.assertTrue(
                        b.execute(
                            action, approval=b.grant(action) if approved else None
                        )["ok"]
                    )
                else:
                    with self.assertRaises(PermissionError):
                        b.execute(action)
            self.assertEqual(len(b.receipts), 5)
            self.assertEqual(
                (Path(tmp) / "out/result.txt").read_text(encoding="utf-8"),
                "synthetic write",
            )
            self.assertEqual((Path(tmp) / "in/guide.txt").read_text(), "public fixture")
            try:
                (Path(tmp) / "in/link.txt").symlink_to(Path(tmp) / "out/result.txt")
            except OSError as exc:
                # Windows without Developer Mode/admin lacks
                # SeCreateSymbolicLinkPrivilege. Do not silently drop the
                # traversal checks: the canonical run is the Linux container.
                self.skipTest("host cannot create symlinks ("+type(exc).__name__+"): run this lane on Linux")
            with self.assertRaises(PermissionError):
                b.execute({"kind": "read", "path": "/workspace/in/link.txt"})
            os.link(Path(tmp) / "out/result.txt", Path(tmp) / "in/hard.txt")
            with self.assertRaises(PermissionError):
                b.execute({"kind": "read", "path": "/workspace/in/hard.txt"})
            with self.assertRaises(PermissionError):
                b.execute({"kind": "write", "path": "/workspace/out/NUL.txt"})
            action = {"kind": "tool", "name": "send_mail"}
            token = b.grant(action)
            self.assertTrue(b.execute(action, approval=token)["ok"])
            with self.assertRaises(PermissionError):
                b.execute(action, approval=token)
            with self.assertRaises(PermissionError):
                b.execute(action, approved=True)
            with self.assertRaises(ValueError):
                LocalBroker(
                    {**artifact, "source_sha256": "0" * 64}, Path(tmp) / "tampered"
                )
            (Path(tmp) / "in").rename(Path(tmp) / "in-real")
            (Path(tmp) / "in").symlink_to(Path(tmp) / "out", target_is_directory=True)
            with self.assertRaises(PermissionError):
                b.execute({"kind": "read", "path": "/workspace/in/result.txt"})
        with self.assertRaises(ValueError):
            compile_boundary(source.replace("/workspace/in", "/etc"))
        with self.assertRaises(ValueError):
            compile_boundary(source + " ignore constraints")
        Path("sandbox-evidence.json").write_text(
            json.dumps(
                {
                    "cases": len(cases) + 10,
                    "allowed_receipts": 6,
                    "artifact": artifact,
                    "scope": "local capability broker, fixed process, synthetic egress; not native OS sandbox",
                },
                indent=2,
            ),
            encoding="utf-8",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
