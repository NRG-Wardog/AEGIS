"""clamd INSTREAM integration over loopback TCP (fake daemon, real protocol)."""

import asyncio
import os
import unittest
from payload_codecs import FilePart
from payload_spool import Spool


class FakeClamd:
    def __init__(self, reply):
        self.reply, self.received = reply, bytearray()

    async def handle(self, reader, writer):
        assert await reader.readexactly(10) == b"zINSTREAM\0"
        while True:
            size = int.from_bytes(await reader.readexactly(4), "big")
            if size == 0:
                break
            self.received.extend(await reader.readexactly(size))
        writer.write(self.reply)
        await writer.drain()
        writer.close()


class ContentInspectionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.saved = {
            k: os.environ.get(k)
            for k in ("AEGIS_CLAMD_HOST", "AEGIS_CLAMD_PORT", "AEGIS_CLAMD_SOCKET")
        }
        for key in self.saved:
            os.environ.pop(key, None)
        self.servers = []

    async def asyncTearDown(self):
        for server in self.servers:
            server.close()
            await server.wait_closed()
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    async def start(self, reply):
        fake = FakeClamd(reply)
        server = await asyncio.start_server(fake.handle, "127.0.0.1", 0)
        self.servers.append(server)
        os.environ["AEGIS_CLAMD_HOST"] = "127.0.0.1"
        os.environ["AEGIS_CLAMD_PORT"] = str(server.sockets[0].getsockname()[1])
        return fake

    def part(self, data):
        spool = Spool()
        spool.write(data)
        spool.seal()
        self.addCleanup(spool.close)
        return FilePart(spool, "sample.bin", "application/octet-stream")

    async def test_clean_and_infected_verdicts(self):
        from content_inspection import facts

        data = b"measured file bytes" * 100
        fake = await self.start(b"stream: OK\0")
        result = await facts(
            {"document": self.part(data)}, {"files_clean", "file_count", "file_bytes"}
        )
        self.assertEqual(result, {"file_count": 1, "file_bytes": len(data), "files_clean": True})
        self.assertEqual(bytes(fake.received), data)
        await self.start(b"stream: Eicar-Test-Signature FOUND\0")
        result = await facts({"document": self.part(b"malware")}, {"files_clean"})
        self.assertEqual(result, {"files_clean": False})

    async def test_scanner_error_is_never_clean(self):
        from content_inspection import facts

        await self.start(b"stream: UNKNOWN\0")
        with self.assertRaises(ValueError):
            await facts({"document": self.part(b"x")}, {"files_clean"})

    async def test_no_files_needs_no_scanner(self):
        from content_inspection import facts

        self.assertEqual(
            await facts({}, {"files_clean", "file_count", "file_bytes"}),
            {"file_count": 0, "file_bytes": 0, "files_clean": True},
        )

    async def test_missing_scanner_fails_closed(self):
        from content_inspection import facts

        with self.assertRaises(ValueError):
            await facts({"document": self.part(b"x")}, {"files_clean"})
        os.environ["AEGIS_CLAMD_HOST"] = "10.0.0.5"
        os.environ["AEGIS_CLAMD_PORT"] = "3310"
        with self.assertRaises(ValueError):
            await facts({"document": self.part(b"x")}, {"files_clean"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
