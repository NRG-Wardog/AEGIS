"""Restricted NL compiler and a broker-enforced sandbox-shaped target.
Local capabilities only. This is not an OS sandbox or OpenShell integration."""

import json
import re
import sys
import hashlib
import os
import stat
import secrets
import threading
import subprocess
from contextlib import contextmanager
from pathlib import Path

MAX_READ_CHARS = 4096
PROCESS_TIMEOUT_SECONDS = 3


def compile_boundary(source):
    source = " ".join(source.split())
    match = re.fullmatch(
        r"Allow reading (/[a-z/]+) and writing (/[a-z/]+); allow process (python); allow (GET|POST) to (api\.internal\.example|inference\.local); deny provider keys in agents; require human approval for (send_mail|wire_transfer)\.",
        source,
    )
    if not match:
        raise ValueError("unsupported sandbox intent")
    read, write, process, method, host, tool = match.groups()
    if read != "/workspace/in" or write != "/workspace/out":
        raise ValueError("paths outside local fixture")
    return {
        "version": 1,
        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "sandbox": {
            "filesystem": {"read": [read], "write": [write]},
            "processes": {"allow": [process]},
            "egress": {
                "default": "deny",
                "allow": [{"host": host, "methods": [method]}],
            },
            "credentials": {"provider_keys_in_agent": False},
            "approvals": {"require_human": [tool]},
        },
    }


def authorize(artifact, action, *, approved=False):
    p = artifact["sandbox"]
    kind = action.get("kind")
    if kind in ("read", "write"):
        # Only single file names under the configured roots. No symlinks,
        # raw filesystem paths, traversal or arbitrary OS operation.
        if set(action) != {"kind", "path"} or not isinstance(action["path"], str):
            return False
        return any(
            re.fullmatch(re.escape(root) + r"/[a-zA-Z0-9_-]+\.txt", action["path"])
            for root in p["filesystem"][kind]
        )
    if kind == "process":
        return set(action) == {"kind", "name"} and action["name"] in p["processes"]["allow"]
    if kind == "egress":
        return set(action) == {"kind", "host", "method"} and any(
            action["host"] == r["host"] and action["method"] in r["methods"]
            for r in p["egress"]["allow"]
        )
    if kind == "credential":
        return False
    if kind == "tool":
        return (
            set(action) == {"kind", "name"}
            and action["name"] in p["approvals"]["require_human"]
            and approved
        )
    return False


def _is_reparse_point(meta):
    """Windows junctions and symlinks; always false where the attribute is absent."""
    return getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def verify_directory(path):
    """Reject symlinks/reparse points in every existing ancestor."""
    path = Path(os.path.abspath(path))
    for component in (*reversed(path.parents), path):
        meta = component.lstat()
        if stat.S_ISLNK(meta.st_mode) or not stat.S_ISDIR(meta.st_mode) or _is_reparse_point(meta):
            raise PermissionError("unsafe directory")
    return path


def file_name(value):
    name = value.rsplit("/", 1)[-1]
    if not re.fullmatch(r"[a-zA-Z0-9_-]+\.txt", name):
        raise PermissionError("unsafe filename")
    if re.fullmatch(r"(?i)(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", name[:-4]):
        raise PermissionError("reserved filename")
    return name


def check_regular(meta):
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or _is_reparse_point(meta):
        raise PermissionError("unsafe file")


@contextmanager
def safe_open(directory, name, write=False):
    directory = verify_directory(directory)
    if not write and name not in os.listdir(directory):
        raise PermissionError("missing or case-mismatched filename")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL if write else os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    # POSIX anchors every path component at an already-open parent descriptor.
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        descriptor = os.open(directory.anchor, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in directory.parts[1:]:
                child = os.open(
                    part,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=descriptor,
                )
                os.close(descriptor)
                descriptor = child
            if not write:
                check_regular(os.stat(name, dir_fd=descriptor, follow_symlinks=False))
            fd = os.open(name, flags, 0o600, dir_fd=descriptor)
            try:
                check_regular(os.fstat(fd))
                with os.fdopen(fd, "w" if write else "r", encoding="utf-8") as stream:
                    fd = None
                    yield stream
            finally:
                if fd is not None:
                    os.close(fd)
        finally:
            os.close(descriptor)
    else:
        # Windows fixture directory is operator-owned, not writable by the agent.
        target = directory / name
        if not write:
            check_regular(target.lstat())
        fd = os.open(target, flags, 0o600)
        try:
            check_regular(os.fstat(fd))
            verify_directory(directory)
            check_regular(target.lstat())
            if not target.resolve().is_relative_to(directory.resolve()):
                raise PermissionError("outside root")
            with os.fdopen(fd, "w" if write else "r", encoding="utf-8") as stream:
                fd = None
                yield stream
        finally:
            if fd is not None:
                os.close(fd)


class LocalBroker:
    """Trusted local capability broker; no arbitrary OS process execution."""

    def __init__(self, artifact, root, *, source=None):
        if source is None:
            source = (Path(__file__).parent / "policies/sandbox-intent.txt").read_text(
                encoding="utf-8"
            )
        if artifact != compile_boundary(source):
            raise ValueError("untrusted sandbox artifact")
        self.artifact = artifact
        self.root = Path(root)
        verify_directory(self.root.parent)
        self.root.mkdir(exist_ok=True)
        verify_directory(self.root)
        self.input = self.root / "in"
        self.output = self.root / "out"
        for path in (self.input, self.output):
            path.mkdir(exist_ok=True)
            verify_directory(path)
        if not (self.input / "guide.txt").exists():
            with safe_open(self.input, "guide.txt", write=True) as stream:
                stream.write("public fixture")
        self.receipts = []
        self.approvals = {}
        self.lock = threading.Lock()

    def grant(self, action):
        """Trusted operator API; never exposed to the untrusted client."""
        if action.get("kind") != "tool" or not authorize(self.artifact, action, approved=True):
            raise PermissionError("invalid approval")
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.approvals[token] = json.dumps(action, sort_keys=True)
        return token

    def _admit(self, kind, action, approval):
        """Authorize atomically, consuming a tool approval so it cannot be replayed."""
        with self.lock:
            authorized = isinstance(approval, str) and self.approvals.get(approval) == json.dumps(
                action, sort_keys=True
            )
            if not authorize(self.artifact, action, approved=authorized):
                raise PermissionError("boundary denied")
            if kind == "tool":
                self.approvals.pop(approval)

    def _file_effect(self, kind, action):
        """Perform an authorized read or write, returning the result fields it adds."""
        directory = self.input if kind == "read" else self.output
        try:
            with safe_open(directory, file_name(action["path"]), write=kind == "write") as stream:
                if kind == "write":
                    stream.write("synthetic write")
                    return {}
                content = stream.read(MAX_READ_CHARS + 1)
                if len(content) > MAX_READ_CHARS:
                    raise PermissionError("oversize file")
                return {"text": content}
        except OSError as exc:
            raise PermissionError("file operation denied") from exc

    def _effect(self, kind, action):
        if kind in ("read", "write"):
            return self._file_effect(kind, action)
        if kind == "process":
            output = subprocess.check_output(
                [sys.executable, "-I", "-c", "print('fixture process')"],
                text=True,
                timeout=PROCESS_TIMEOUT_SECONDS,
                env={},
            )
            return {"stdout": output.strip()}
        if kind == "egress":
            return {"receipt": "synthetic local host/method receipt"}
        if kind == "tool":
            return {"receipt": "synthetic approved tool"}
        return {}

    def execute(self, action, *, approval=None, approved=False):
        if approved:
            raise PermissionError("boolean approval is not a credential")
        kind = action.get("kind")
        self._admit(kind, action, approval)
        result = {"ok": True, **self._effect(kind, action)}
        with self.lock:
            self.receipts.append(dict(action))
        return result


if __name__ == "__main__":
    print(json.dumps(compile_boundary(Path(sys.argv[1]).read_text(encoding="utf-8")), indent=2))
