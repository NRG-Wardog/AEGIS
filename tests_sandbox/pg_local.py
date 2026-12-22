"""Disposable local PostgreSQL with verified TLS for shared-authority tests.

The production check in pg_state.py refuses plaintext TCP, so the disposable
server speaks TLS with a throwaway CA. Nothing here is a deployment artifact.

    python tests_sandbox/pg_local.py up     # prints the DSN to export
    python tests_sandbox/pg_local.py down
"""

import argparse
import datetime as dt
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "policy-state" / "pg-local"
NAME = "aegis-pg-disposable"
PORT = 55432
PASSWORD = "aegis-disposable"
CERTS = "aegis-pg-disposable-certs"


def docker(*args, check=True, capture=False):
    return subprocess.run(["docker", *args], check=check, text=True, capture_output=capture)


def certificates():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    STATE.mkdir(parents=True, exist_ok=True)
    ca_key = STATE / "ca.key"
    ca_crt = STATE / "ca.crt"
    server_key = STATE / "server.key"
    server_crt = STATE / "server.crt"
    if ca_crt.exists() and server_crt.exists():
        return ca_crt
    now = dt.datetime.now(dt.timezone.utc)
    ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AEGIS disposable test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca, hashes.SHA256())
    )
    ca_crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ca_key.write_bytes(
        ca.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca, hashes.SHA256())
    )
    server_crt.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    server_key.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return ca_crt


def up():
    ca = certificates()
    docker("volume", "create", CERTS, capture=True)
    # The postgres image runs as the postgres user; it must own a 0600 key.
    docker(
        "run",
        "--rm",
        "-v",
        CERTS + ":/certs",
        "-v",
        str(STATE) + ":/src",
        "postgres:16-alpine",
        "sh",
        "-c",
        "cp /src/ca.crt /src/server.crt /src/server.key /certs/ && "
        "chown -R postgres:postgres /certs && chmod 600 /certs/server.key && "
        "chmod 644 /certs/ca.crt /certs/server.crt",
    )
    docker("rm", "-f", NAME, check=False, capture=True)
    docker(
        "run",
        "-d",
        "--name",
        NAME,
        "-e",
        "POSTGRES_PASSWORD=" + PASSWORD,
        "-e",
        "POSTGRES_DB=aegis",
        "-p",
        str(PORT) + ":5432",
        "-v",
        CERTS + ":/certs",
        "postgres:16-alpine",
        "-c",
        "ssl=on",
        "-c",
        "ssl_cert_file=/certs/server.crt",
        "-c",
        "ssl_key_file=/certs/server.key",
        "-c",
        "ssl_ca_file=/certs/ca.crt",
    )
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if (
            docker(
                "exec", NAME, "pg_isready", "-U", "postgres", check=False, capture=True
            ).returncode
            == 0
        ):
            # libpq conninfo treats backslash as an escape; forward slashes
            # are portable for the certificate path on every host.
            dsn = (
                "host=localhost port="
                + str(PORT)
                + " user=postgres password="
                + PASSWORD
                + " dbname=aegis sslmode=verify-full sslrootcert="
                + ca.resolve().as_posix()
            )
            print("AEGIS_TEST_DISPOSABLE_PG_DSN=" + dsn)
            print("AEGIS_STATE_DSN=" + dsn)
            return 0
        time.sleep(1)
    raise SystemExit("disposable PostgreSQL did not become ready")


def down():
    docker("rm", "-f", NAME, check=False, capture=True)
    docker("volume", "rm", CERTS, check=False, capture=True)
    print("removed disposable PostgreSQL")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("up", "down"))
    args = parser.parse_args()
    return up() if args.command == "up" else down()


if __name__ == "__main__":
    sys.exit(main())
