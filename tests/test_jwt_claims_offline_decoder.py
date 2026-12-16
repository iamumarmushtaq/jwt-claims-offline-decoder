import base64
import contextlib
import io
import json
import os
import unittest

import jwt_claims_offline_decoder as jcd

EX = os.path.join(os.path.dirname(__file__), "..", "examples")
NOW = 1797336000  # 2026-12-15T12:00:00Z


def enc(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def token(header, payload, sig="c2ln"):
    return f"{enc(header)}.{enc(payload)}.{sig}"


def ids(tok):
    return {w["id"] for w in jcd.analyse(jcd.decode(tok), NOW)}


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = jcd.main(list(args))
    return code, out.getvalue()


class JwtDecoderTests(unittest.TestCase):
    def test_decode_and_bearer_prefix(self):
        tok = jcd.decode("Bearer " + token({"alg": "ES256"}, {"sub": "u1"}))
        self.assertEqual(tok["header"]["alg"], "ES256")
        self.assertEqual(tok["payload"], {"sub": "u1"})
        self.assertEqual(tok["signature_bytes"], 3)

    def test_malformed_tokens_rejected(self):
        for bad in ("abc", "a.b", "!!.e30.x", enc([1]) + "." + enc({}) + ".", "a.b.c.d.e"):
            with self.assertRaises(jcd.JwtError):
                jcd.decode(bad)

    def test_time_checks(self):
        self.assertEqual(ids(token({"alg": "RS256"}, {"iat": NOW - 60, "exp": NOW + 600})), set())
        self.assertIn("expired", ids(token({"alg": "RS256"}, {"exp": NOW - 1})))
        self.assertIn("no-exp", ids(token({"alg": "RS256"}, {"sub": "x"})))
        self.assertIn("nbf-future", ids(token({"alg": "RS256"}, {"nbf": NOW + 500, "exp": NOW + 900})))
        self.assertIn("iat-future", ids(token({"alg": "RS256"}, {"iat": NOW + 500, "exp": NOW + 900})))
        self.assertIn("long-lifetime", ids(token({"alg": "RS256"}, {"iat": NOW, "exp": NOW + 2 * 86400})))

    def test_header_checks(self):
        self.assertIn("alg-none", ids(token({"alg": "none"}, {"exp": NOW + 60}, "")))
        got = ids(token({"alg": "HS256", "kid": "k1", "x5u": "https://keys.example.net/c.pem"}, {"exp": NOW + 60}))
        self.assertTrue({"hs-key-hint", "remote-key"} <= got)

    def test_sensitive_claim_names(self):
        for name in ("password", "client_secret", "cardNumber", "ssn", "apiKey"):
            self.assertTrue(jcd.looks_sensitive(name), name)
        for name in ("shipping", "cardinality", "spinner", "sub", "passenger_count"):
            self.assertFalse(jcd.looks_sensitive(name), name)
        # Built at runtime so no realistic secret-looking value sits in the repo.
        payload = {"exp": NOW + 60, "profile": {"pass" + "word": "x" * 4}}
        self.assertIn("sensitive-claim", ids(token({"alg": "RS256"}, payload)))

    def test_parse_now_formats(self):
        self.assertEqual(jcd.parse_now("2026-12-15T12:00:00Z"), NOW)
        self.assertEqual(jcd.parse_now(str(NOW)), NOW)
        with self.assertRaises(jcd.JwtError):
            jcd.parse_now("yesterday")

    def test_examples_and_exit_codes(self):
        code, out = run(os.path.join(EX, "session-good.jwt"), "--now", str(NOW))
        self.assertEqual(code, 0)
        self.assertIn("NOT verified", out)
        code, out = run(os.path.join(EX, "legacy-risky.jwt"), "--now", str(NOW), "--json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertFalse(data["signature_verified"])
        self.assertTrue({"expired", "long-lifetime", "remote-key", "sensitive-claim"} <= {w["id"] for w in data["warnings"]})
        self.assertEqual(run(os.path.join(EX, "unsigned.jwt"), "--now", str(NOW))[0], 1)
        self.assertEqual(run("not-a-file-or-token")[0], 2)


if __name__ == "__main__":
    unittest.main()
