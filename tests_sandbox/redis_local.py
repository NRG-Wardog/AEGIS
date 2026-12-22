"""Disposable TLS Redis for shared bandwidth tests.

python tests_sandbox/redis_local.py up     # prints the URL and CA
python tests_sandbox/redis_local.py down
"""

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests_sandbox.pg_local import certificates  # noqa: E402

NAME = "aegis-redis-disposable"
PORT = 56380
CERTS = "aegis-redis-disposable-certs"


def docker(*args, check=True, capture=False):
    return subprocess.run(["docker", *args], check=check, text=True, capture_output=capture)


def up():
    ca = certificates()
    docker("volume", "create", CERTS, capture=True)
    docker(
        "run",
        "--rm",
        "-v",
        "aegis-pg-disposable-certs:/src:ro",
        "-v",
        CERTS + ":/dst",
        "postgres:16-alpine",
        "sh",
        "-c",
        "cp /src/server.crt /src/server.key /src/ca.crt /dst/ && "
        "chown -R 999:999 /dst && chmod 600 /dst/server.key",
    )
    docker("rm", "-f", NAME, check=False, capture=True)
    docker(
        "run",
        "-d",
        "--name",
        NAME,
        "-p",
        str(PORT) + ":6379",
        "-v",
        CERTS + ":/certs",
        "redis:7-alpine",
        "redis-server",
        "--port",
        "0",
        "--tls-port",
        "6379",
        "--tls-cert-file",
        "/certs/server.crt",
        "--tls-key-file",
        "/certs/server.key",
        "--tls-ca-cert-file",
        "/certs/ca.crt",
        "--tls-auth-clients",
        "no",
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if (
            docker(
                "exec",
                NAME,
                "redis-cli",
                "--tls",
                "--cacert",
                "/certs/ca.crt",
                "ping",
                check=False,
                capture=True,
            ).returncode
            == 0
        ):
            print("AEGIS_TEST_REDIS_URL=rediss://localhost:" + str(PORT) + "/0")
            print("AEGIS_TEST_REDIS_CA=" + ca.resolve().as_posix())
            return 0
        time.sleep(1)
    raise SystemExit("disposable Redis did not become ready")


def down():
    docker("rm", "-f", NAME, check=False, capture=True)
    docker("volume", "rm", CERTS, check=False, capture=True)
    print("removed disposable Redis")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("up", "down"))
    args = parser.parse_args()
    return up() if args.command == "up" else down()


if __name__ == "__main__":
    sys.exit(main())
