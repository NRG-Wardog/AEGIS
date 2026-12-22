import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from demo.dynamic_showcase import run


class DynamicShowcase(unittest.IsolatedAsyncioTestCase):
    async def test_live_multi_domain(self):
        with tempfile.TemporaryDirectory() as root:
            await run(SimpleNamespace(workspace=Path(root) / "fresh"))
