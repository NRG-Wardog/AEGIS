"""AEGIS local product launcher. Run with --help for supported operations."""

import argparse
import asyncio
import importlib.util
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from generic_policy import need, read_registry, load_registry, strict_json

ROOT = Path(__file__).resolve().parent
VERSION = "0.9.0-rc1"
STUDIO_PORT = 8765
GATEWAY_PORT = 8766
DISCOVERY_TIMEOUT_SECONDS = 30
CALL_TIMEOUT_SECONDS = 25
MAX_PRINCIPAL_CHARS = 128


def write_private(path, text):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text + "\n")


def workspace(path):
    p = path.expanduser().resolve()
    need((p / "workspace.json").is_file(), "workspace not initialized")
    cfg = strict_json((p / "workspace.json").read_text(encoding="utf-8"))
    need(
        cfg.get("schema") == 1
        and isinstance(cfg.get("backend"), list)
        and cfg["backend"]
        and all(isinstance(x, str) and x for x in cfg["backend"]),
        "invalid workspace configuration",
    )
    return p, cfg


def _is_principal(name):
    # Principals must work as HTTP Basic user names, which cannot contain ":".
    return 0 < len(name) <= MAX_PRINCIPAL_CHARS and ":" not in name


def env_for(keys):
    return {k: os.environ[k] for k in keys if k in os.environ}


BASE_ENV = ("PATH", "SYSTEMROOT", "WINDIR", "HOME", "USERPROFILE", "TMP", "TEMP", "LANG", "LC_ALL")
LLM_ENV = (
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "TF_API_KEY",
    "TF_BASE_URL",
    "TF_MODEL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


async def initialize(args):
    from mcp import StdioServerParameters
    from mcp_discover import discover
    from policy_custody import generate
    from audit_chain import create_key
    from deployment_state import provision_runtime

    p = args.workspace.expanduser().resolve()
    cmd = args.command[1:] if args.command and args.command[0] == "--" else args.command
    need(bool(args.demo) != bool(cmd), "choose --demo or an explicit trusted MCP command")
    need(_is_principal(args.subject), "invalid subject")
    need(_is_principal(args.author), "invalid operator name")
    need(not p.exists(), "workspace must be a new directory")
    p.mkdir(mode=0o700, parents=True)
    for name in ("author", "gateway", "policy", "runtime"):
        (p / name).mkdir(mode=0o700)
    if args.demo:
        cmd = [
            sys.executable,
            str(ROOT / "tests_sandbox/generic_backend.py"),
            str(p / "runtime" / "demo-receipts.sqlite"),
        ]
    env = env_for((*BASE_ENV, *args.upstream_env))
    catalog = await asyncio.wait_for(
        discover(StdioServerParameters(command=cmd[0], args=cmd[1:], env=env)),
        timeout=DISCOVERY_TIMEOUT_SECONDS,
    )
    registry = {
        "tools": catalog,
        "contextSchema": {
            "type": "object",
            "properties": {
                "subject": {"type": "string", "enum": [args.subject]},
                "request_approved": {"type": "boolean"},
            },
            "required": ["subject", "request_approved"],
            "additionalProperties": False,
        },
    }
    load_registry(registry)
    (p / "policy" / "registry.json").write_text(
        json.dumps(registry, indent=2) + "\n", encoding="utf-8"
    )
    generate(p / "author" / "signing.pem", p / "policy" / "verify.pem")
    create_key(p / "gateway" / "audit.key")
    write_private(p / "author" / "token", secrets.token_urlsafe(32))
    write_private(p / "gateway" / "agent.token", secrets.token_urlsafe(32))
    provision_runtime(
        p / "runtime" / "operations.sqlite",
        p / "runtime" / "watermark.sqlite",
        p / "runtime" / "audit.sqlite",
        p / "gateway" / "audit.key",
    )
    cfg = {
        "schema": 1,
        "backend": cmd,
        "subject": args.subject,
        "author": args.author,
        "upstream_env": args.upstream_env,
        "demo": args.demo,
    }
    write_private(p / "workspace.json", json.dumps(cfg, indent=2))
    if args.demo:
        (p / "policy" / "example.txt").write_text(
            'ALLOW export_data only if destination == "internal"\n'
            "ALLOW update_salary only if salary < 30000 and ctx.request_approved == true\n",
            encoding="utf-8",
        )
    print("Workspace initialized. No active policy exists; publish one in Policy Studio first.")
    print("Operator credential file:", p / "author" / "token")
    print("Agent credential file:", p / "gateway" / "agent.token")


def studio(p, cfg, args):
    env = env_for((*BASE_ENV, *LLM_ENV))
    env.update(
        COMPILER_MODE="real",
        LLM_MODE=args.llm,
        ACTION_REGISTRY=str(p / "policy" / "registry.json"),
        POLICY_DB=str(p / "policy" / "approved.sqlite"),
        AEGIS_SIGNING_KEY=str(p / "author" / "signing.pem"),
        AEGIS_AUTHOR_NAME=cfg["author"],
        AEGIS_AUTHOR_TOKEN=(p / "author" / "token").read_text().strip(),
        AEGIS_AUTHORITY_DB=str(p / "runtime" / "operations.sqlite"),
        AEGIS_AUDIT_DB=str(p / "runtime" / "audit.sqlite"),
    )
    return subprocess.call(
        [sys.executable, str(ROOT / "chatbot/server.py"), "--port", str(args.port)],
        env=env,
        cwd=ROOT,
    )


def gateway(p, cfg, args):
    env = env_for((*BASE_ENV, *cfg["upstream_env"]))
    env["AEGIS_AGENT_TOKEN"] = (p / "gateway" / "agent.token").read_text().strip()
    cmd = [
        sys.executable,
        str(ROOT / "generic_mcp_gateway.py"),
        "--production",
        "--subject",
        cfg["subject"],
        "--registry",
        str(p / "policy" / "registry.json"),
        "--db",
        str(p / "policy" / "approved.sqlite"),
        "--verify-key",
        str(p / "policy" / "verify.pem"),
        "--watermark",
        str(p / "runtime" / "watermark.sqlite"),
        "--audit",
        str(p / "runtime" / "audit.sqlite"),
        "--audit-key",
        str(p / "gateway" / "audit.key"),
        "--authority-db",
        str(p / "runtime" / "operations.sqlite"),
        "--http",
        "--http-host",
        "127.0.0.1",
        "--http-port",
        str(args.port),
    ]
    for name in cfg["upstream_env"]:
        cmd.extend(["--upstream-env", name])
    return subprocess.call(cmd + ["--", *cfg["backend"]], env=env, cwd=ROOT)


def doctor(p, cfg):
    from deployment_state import require_runtime
    from policy_custody import public_key, private_key
    from generic_store import GenericLive
    from operations import Operations
    from audit_chain import verify, read_key
    import sqlite3
    from contextlib import closing

    checks = {}

    def check(name, fn):
        try:
            checks[name] = {"ok": True, "detail": fn()}
        except Exception as exc:
            checks[name] = {"ok": False, "detail": type(exc).__name__}

    check(
        "dependencies",
        lambda: all(
            importlib.util.find_spec(x) is not None for x in ("mcp", "z3", "spacy", "cryptography")
        ),
    )
    if checks["dependencies"].get("detail") is False:
        checks["dependencies"]["ok"] = False
    check("registry", lambda: len(read_registry(p / "policy" / "registry.json")["tools"]))

    def keys():
        pub = public_key(p / "policy" / "verify.pem")
        signer = private_key(p / "author" / "signing.pem")
        pub.verify(signer.sign(b"AEGIS_DOCTOR"), b"AEGIS_DOCTOR")
        return "matching"

    check("signing_keys", keys)
    check(
        "runtime_state",
        lambda: require_runtime(
            p / "runtime" / "operations.sqlite",
            p / "runtime" / "watermark.sqlite",
            p / "runtime" / "audit.sqlite",
        ),
    )

    def audit():
        with closing(
            sqlite3.connect((p / "runtime" / "audit.sqlite").as_uri() + "?mode=ro", uri=True)
        ) as db:
            count, head = verify(db, read_key(p / "gateway" / "audit.key"))
        return {"events": count, "head": head}

    check("audit_chain", audit)

    def control():
        return Operations(p / "runtime" / "operations.sqlite").status()

    if checks["runtime_state"]["ok"]:
        check("operator_control", control)

    def active():
        with GenericLive(
            p / "policy" / "approved.sqlite", verifier=public_key(p / "policy" / "verify.pem")
        ).admission(read_registry(p / "policy" / "registry.json")) as (version, rules):
            return {"version": version, "rules": len(rules)}

    check("approved_policy", active)
    print(
        json.dumps(
            {
                "version": VERSION,
                "checks": checks,
                "note": "Local configuration check, not a live MCP or security qualification.",
            },
            indent=2,
            default=str,
        )
    )
    return 0 if all(c["ok"] for c in checks.values()) else 1


async def call(p, cfg, args):
    """Operator smoke client; never retries or auto-approves."""
    import httpx
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    token = (p / "gateway" / "agent.token").read_text().strip()
    values = strict_json(args.args)
    need(isinstance(values, dict), "arguments must be JSON object")
    async with httpx.AsyncClient(
        headers={"Authorization": "Bearer " + token},
        timeout=CALL_TIMEOUT_SECONDS,
        trust_env=False,
    ) as http:
        async with streamable_http_client(
            "http://127.0.0.1:%d/mcp" % args.port, http_client=http, terminate_on_close=False
        ) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(args.action, values)
                print(result.model_dump_json(indent=2, exclude_none=True))
                return 1 if result.isError else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--workspace", type=Path, default=Path.home() / ".aegis")
    sub = parser.add_subparsers(dest="mode", required=True)
    init = sub.add_parser("init")
    init.add_argument("--demo", action="store_true")
    init.add_argument("--subject", default="agent-a")
    init.add_argument("--author", default="operator")
    init.add_argument("--upstream-env", action="append", default=[])
    init.add_argument("command", nargs=argparse.REMAINDER)
    st = sub.add_parser("studio")
    st.add_argument("--port", type=int, default=STUDIO_PORT)
    st.add_argument("--llm", choices=["offline", "auto"], default="offline")
    gw = sub.add_parser("gateway")
    gw.add_argument("--port", type=int, default=GATEWAY_PORT)
    sub.add_parser("doctor")
    c = sub.add_parser("call")
    c.add_argument("action")
    c.add_argument("--args", default="{}")
    c.add_argument("--port", type=int, default=GATEWAY_PORT)
    args = parser.parse_args()
    try:
        if args.mode == "init":
            asyncio.run(initialize(args))
            return 0
        p, cfg = workspace(args.workspace)
        if args.mode == "doctor":
            return doctor(p, cfg)
        if args.mode == "studio":
            return studio(p, cfg, args)
        if args.mode == "gateway":
            return gateway(p, cfg, args)
        return asyncio.run(call(p, cfg, args))
    except (OSError, ValueError, RuntimeError, ImportError) as exc:
        print("AEGIS operation failed: " + type(exc).__name__, file=sys.stderr)
        # Avoid exposing secret-bearing process configuration in errors.
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
