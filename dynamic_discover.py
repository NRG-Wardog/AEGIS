"""Discover a candidate without activating anything. Replace candidate atomically."""

import argparse
import asyncio
import json
import os
import tempfile
from pathlib import Path
from dynamic_connectors import discover_manifest


async def run(a):
    from dynamic_catalog import read_json

    m = await discover_manifest(
        a.targets, a.subject, read_json(a.context_schema) if a.context_schema else None
    )
    dest = a.output.resolve()
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=dest.parent, delete=False
    ) as f:
        tmp = Path(f.name)
        json.dump(m, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)
    print(
        json.dumps({"candidate": str(dest), "actions": sorted(m["bindings"]), "activated": False})
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--targets", required=True, type=Path)
    p.add_argument("--subject", required=True)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--context-schema", type=Path)
    asyncio.run(run(p.parse_args()))
