# jwt-claims-offline-decoder

[![CI](https://github.com/iamumarmushtaq/jwt-claims-offline-decoder/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/jwt-claims-offline-decoder/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/jwt-claims-offline-decoder/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/jwt-claims-offline-decoder) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Decode a JWT offline and flag risky claims and headers, without ever verifying or sending it.**

Paste a token, point it at a file or pipe it in, and it decodes the header and claims locally, turns `iat`, `nbf` and `exp` into dates and "5m ago" style times, and warns about the things that go wrong in real systems: `alg: none`, tokens that never expire or live for weeks, remote key URLs in the header, and passwords or card numbers stuffed into the payload. It never checks the signature and says so in every report, so use it for debugging and review, not for deciding whether to trust a token.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 jwt_claims_offline_decoder.py examples/legacy-risky.jwt --now 2026-12-15T12:00:00Z
```

More ways to use it:

```bash
python3 jwt_claims_offline_decoder.py eyJhbGciOi...                      # token as an argument
python3 jwt_claims_offline_decoder.py token.txt                          # token in a file
pbpaste | python3 jwt_claims_offline_decoder.py -                        # token on stdin
python3 jwt_claims_offline_decoder.py token.txt --now 2026-12-15 --json  # fixed clock, JSON
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/jwt-claims-offline-decoder` and run `jwt-claims-offline-decoder`.

## Sample output

```console
$ python3 jwt_claims_offline_decoder.py examples/legacy-risky.jwt --now 2026-12-15T12:00:00Z
Header:
  {
    "alg": "HS256",
    "typ": "JWT",
    "kid": "legacy-key",
    "jku": "https://keys.example.net/jwks.json"
  }
Claims:
  iss            "legacy-portal"  [issuer]
  sub            "admin"  [subject]
  role           "admin"
  iat            1793880000  2026-11-05 12:00:00 UTC  (40d ago)
  exp            1796547600  2026-12-06 09:00:00 UTC  (9d 3h ago)
  user_password  "example-only"
  cardNumber     "0000-EXAMPLE"
Signature: 32 bytes, NOT verified (this tool never checks signatures)

[WARN] HS256 (shared secret) with key hint kid, jku: check the server cannot be tricked into using a public key as the HMAC secret
[WARN] header jku points at a remote key URL (https://keys.example.net/jwks.json); servers must not fetch keys from the token
[WARN] expired 9d 3h ago (2026-12-06 09:00:00 UTC)
[WARN] lifetime is 30d 21h, longer than 24h
[WARN] claim 'user_password' looks sensitive; JWT payloads are only encoded, not encrypted
[WARN] claim 'cardNumber' looks sensitive; JWT payloads are only encoded, not encrypted

6 warning(s) at 2026-12-15 12:00:00 UTC
```

```console
$ python3 jwt_claims_offline_decoder.py examples/session-good.jwt --now 2026-12-15T12:00:00Z
Header:
  {
    "alg": "ES256",
    "typ": "JWT",
    "kid": "2026-12-signing"
  }
Claims:
  iss    "https://auth.example.com"  [issuer]
  sub    "user-1042"  [subject]
  aud    "https://app.example.com"  [audience]
  iat    1797335700  2026-12-15 11:55:00 UTC  (5m ago)
  nbf    1797335700  2026-12-15 11:55:00 UTC  (5m ago)
  exp    1797336600  2026-12-15 12:10:00 UTC  (in 10m)
  jti    "6f1c2a9e"  [token id]
  scope  "orders:read profile"
Signature: 64 bytes, NOT verified (this tool never checks signatures)

No warnings at 2026-12-15 12:00:00 UTC
```

## What it warns about

- `alg` is `none` or missing: the token is unsigned
- No `exp`, already expired, `nbf` still in the future, or `iat` in the future (60 s clock-skew allowance)
- Lifetime from `iat` (or `nbf`) to `exp` longer than 24 hours
- `HS*` algorithms combined with `kid`, `jku`, `x5u` or `jwk` key hints (algorithm-confusion risk)
- `jku` / `x5u` remote key URLs and embedded `jwk` keys in the header
- Claim names that look like passwords, secrets, API keys, SSNs or card data, at any depth

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Decoded with no warnings |
| `1` | Decoded, with at least one warning |
| `2` | Not a JWT, bad base64url/JSON, or an encrypted JWE |

## Scope

Fully offline: it never fetches `jku` or `x5u` URLs and never verifies signatures. Do not paste live production tokens into shared terminals or logs. The sample tokens in `examples/` carry fake signatures and fake values.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
