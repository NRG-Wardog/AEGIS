import base64
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from auth_providers import authenticate, CURRENT, validate_backend_auth
from trusted_context import resolve


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.path = self.dir / "auth.json"
        self.secret = self.dir / "secret"
        self.secret.write_text("long-local-test-secret-123456789")
        self.ref = {"token_file": str(self.secret)}
        self.entries = [
            {"kind": "bearer", "subject": "a", "role": "reader", "secret": self.ref},
            {
                "kind": "basic",
                "subject": "b",
                "role": "operator",
                "username": "bob",
                "secret": self.ref,
            },
            {"kind": "api_key", "subject": "c", "role": "writer", "secret": self.ref},
        ]
        self.save()

    def save(self):
        self.path.write_text(json.dumps({"format": "aegis-auth-v1", "providers": self.entries}))

    def check(self, headers):
        return authenticate(headers, {"client": ("127.0.0.1", 4)}, config=self.path)

    def test_auth_modes_and_spoof(self):
        secret = self.secret.read_text().encode()
        for headers, subject in [
            ({b"authorization": [b"Bearer " + secret]}, "a"),
            ({b"authorization": [b"Basic " + base64.b64encode(b"bob:" + secret)]}, "b"),
            ({b"x-api-key": [secret]}, "c"),
        ]:
            self.assertEqual(self.check({**headers, b"x-user-id": [b"admin"]}).subject, subject)
        # RFC 7235 schemes are case-insensitive.
        self.assertEqual(self.check({b"authorization": [b"bearer " + secret]}).subject, "a")
        self.assertEqual(
            self.check(
                {b"authorization": [b"basic " + base64.b64encode(b"bob:" + secret)]}
            ).subject,
            "b",
        )
        for headers in [
            {},
            {b"authorization": [b"Bearer wrong"]},
            {b"authorization": [b"Bearer " + secret], b"x-api-key": [secret]},
        ]:
            with self.assertRaises(ValueError):
                self.check(headers)

    def test_jwt_signature_issuer_audience_and_expiration(self):
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization as s

        k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = self.dir / "public.pem"
        pub.write_bytes(
            k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)
        )
        self.entries.append(
            {
                "kind": "jwt_rs256",
                "issuer": "trusted",
                "audience": "aegis",
                "public_key": str(pub),
                "principals": {"alice": {"subject": "a", "role": "operator"}},
            }
        )
        self.save()
        now = int(time.time())
        claims = {"iss": "trusted", "aud": "aegis", "sub": "alice", "iat": now, "exp": now + 120}

        def header(claims, key=k):
            return {
                b"authorization": [b"Bearer " + jwt.encode(claims, key, algorithm="RS256").encode()]
            }

        self.assertEqual(self.check(header(claims)).role, "operator")
        for extra in ({"exp": now - 1}, {"aud": "other"}, {"iss": "other"}, {"sub": "admin"}):
            with self.assertRaises(ValueError):
                self.check(header({**claims, **extra}))
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(ValueError):
            self.check(header(claims, other))

    def test_remote_introspection_is_not_amplified(self):
        # A presented credential must not fan out to every configured remote
        # verifier; introspection runs only when no local verifier matched.
        self.entries.append(
            {
                "kind": "oauth2_introspection",
                "issuer": "trusted",
                "audience": "aegis",
                "introspection_url": "https://id.example.invalid/introspect",
                "client_id": "client",
                "secret": self.ref,
                "principals": {"alice": {"subject": "a", "role": "operator"}},
            }
        )
        self.save()
        secret = self.secret.read_text().encode()
        with patch("auth_providers.introspect") as spy:
            self.assertEqual(self.check({b"x-api-key": [secret]}).subject, "c")
            self.assertEqual(self.check({b"authorization": [b"Bearer " + secret]}).subject, "a")
            spy.assert_not_called()
            spy.return_value = ({"subject": "a", "role": "operator"}, 0)
            self.check({b"authorization": [b"Bearer opaque-token"]})
            self.assertEqual(spy.call_count, 1)

    def test_jwks_kid_selection_and_rotation(self):
        import jwt as pyjwt
        from cryptography.hazmat.primitives.asymmetric import rsa

        def material(kid):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            jwk = json.loads(pyjwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
            jwk.update(kid=kid, alg="RS256", use="sig", kty="RSA")
            return key, jwk

        first, first_jwk = material("k1")
        second, second_jwk = material("k2")
        jwks = self.dir / "jwks.json"

        def write(*keys):
            jwks.write_text(json.dumps({"keys": list(keys)}))

        write(first_jwk)
        self.entries.append(
            {
                "kind": "jwt_jwks",
                "issuer": "trusted",
                "audience": "aegis",
                "jwks_file": str(jwks),
                "principals": {"alice": {"subject": "a", "role": "operator"}},
            }
        )
        self.save()
        now = int(time.time())
        claims = {"iss": "trusted", "aud": "aegis", "sub": "alice", "iat": now, "exp": now + 120}

        def token(key, kid):
            return {
                b"authorization": [
                    b"Bearer "
                    + pyjwt.encode(claims, key, algorithm="RS256", headers={"kid": kid}).encode()
                ]
            }

        self.assertEqual(self.check(token(first, "k1")).role, "operator")
        with self.assertRaises(ValueError):
            self.check(token(first, "k2"))
        write(second_jwk)  # operator rotates the JWKS file in place
        self.assertEqual(self.check(token(second, "k2")).role, "operator")
        with self.assertRaises(ValueError):
            self.check(token(first, "k1"))

    def test_trusted_context(self):
        ident = self.check({b"x-api-key": [self.secret.read_text().encode()]})
        t = CURRENT.set(ident)
        try:
            values = resolve(
                {
                    "subject": {"type": "string"},
                    "role": {"type": "string"},
                    "utc_hour": {"type": "integer"},
                    "transport": {"type": "string"},
                },
                "c",
                "action",
                {},
                None,
                "http",
            )
            self.assertEqual(values["subject"], "c")
            self.assertEqual(values["role"], "writer")
            self.assertTrue(0 <= values["utc_hour"] <= 23)
        finally:
            CURRENT.reset(t)

    def test_backend_provider_validation(self):
        self.assertEqual(
            validate_backend_auth({"kind": "bearer", "secret": self.ref})["kind"], "bearer"
        )
        with self.assertRaises(ValueError):
            validate_backend_auth({"kind": "api_key", "header": "host", "secret": self.ref})
