"""Local ClamAV integration. File contents are never sent to an LLM.

Only an operator-selected Unix socket is used. INSTREAM operates on the
same sealed spool later dispatched. Any scanner error is unavailable,
not a clean verdict. The engine itself is ClamAV, not an AEGIS heuristic.
"""
import asyncio
import os
import struct
from pathlib import Path
from generic_policy import need

def file_parts(parts):
    from xml_mapping import XMLPayload
    for value in (parts or {}).values():
        if isinstance(value,XMLPayload):continue
        if isinstance(value,list):yield from value
        else:yield value

async def scan_one(part,socket,timeout=60):
    need(Path(socket).is_absolute(),"absolute scanner socket required")
    async with asyncio.timeout(timeout):
        reader,writer=await asyncio.open_unix_connection(socket,limit=8192)
        try:
            writer.write(b"zINSTREAM\0")
            for chunk in part.spool.chunks():
                writer.write(struct.pack("!I",len(chunk))+chunk)
                await writer.drain()
            writer.write(b"\0\0\0\0");await writer.drain()
            reply=await reader.readuntil(b"\0")
            if reply==b"stream: OK\0":return True
            if reply.startswith(b"stream: ") and reply.endswith(b" FOUND\0"):return False
            raise ValueError("content inspection unavailable")
        finally:
            writer.close()
            await writer.wait_closed()

async def facts(parts,fields):
    if not ({"files_clean","file_count","file_bytes"}&set(fields)):return {}
    files=list(file_parts(parts))
    result={}
    if "file_count" in fields:result["file_count"]=len(files)
    if "file_bytes" in fields:result["file_bytes"]=sum(p.spool.size for p in files)
    if "files_clean" in fields:
        if not files:result["files_clean"]=True
        else:
            socket=os.environ.get("AEGIS_CLAMD_SOCKET","")
            need(socket,"configured ClamAV scanner required")
            for p in files:
                if not await scan_one(p,socket):
                    result["files_clean"]=False
                    break
            else:result["files_clean"]=True
    return result
