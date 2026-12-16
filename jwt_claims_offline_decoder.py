"""jwt-claims-offline-decoder: decode a JWT offline and flag risky claims and headers, without ever verifying or sending it."""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import sys
from datetime import datetime, timezone

__version__ = "0.1.0"

TIME_CLAIMS = ("iat", "nbf", "exp")
MAX_LIFETIME = 24 * 3600
SENSITIVE_WORDS = {"password", "passwd", "pwd", "pass", "secret", "ssn", "card", "ccn", "cvv", "cvc", "pin"}
SENSITIVE_JOINED = ("password", "secret", "creditcard", "cardnumber", "apikey", "privatekey", "socialsecurity")
CLAIM_NAMES = {
    "iss": "issuer", "sub": "subject", "aud": "audience", "exp": "expires",
    "nbf": "not before", "iat": "issued at", "jti": "token id",
}


class JwtError(ValueError):
    pass


def b64url_decode(part: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", part):
        raise JwtError("segment is not base64url")
    try:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    except (binascii.Error, ValueError) as exc:
        raise JwtError(f"bad base64url: {exc}") from exc


def decode(token: str) -> dict:
    """Split and decode a compact JWS. Returns header, payload and signature length. Never verifies."""
    token = token.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    parts = token.split(".")
    if len(parts) == 5:
        raise JwtError("this is an encrypted JWE (5 parts); its claims cannot be read without the key")
    if len(parts) != 3:
        raise JwtError(f"expected 3 dot-separated parts, got {len(parts)}")
    out = {}
    for name, part in (("header", parts[0]), ("payload", parts[1])):
        try:
            value = json.loads(b64url_decode(part).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise JwtError(f"{name} is not JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise JwtError(f"{name} is not a JSON object")
        out[name] = value
    out["signature_bytes"] = len(b64url_decode(parts[2]))
    return out


def parse_now(value: str | None) -> int:
    if value is None:
        return int(datetime.now(timezone.utc).timestamp())
    if re.fullmatch(r"-?\d+(\.\d+)?", value):
        return int(float(value))
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise JwtError(f"--now must be epoch seconds or ISO 8601, got {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def human_delta(seconds: int) -> str:
    s = abs(int(seconds))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if s >= size:
            big, rest = divmod(s, size)
            small = {"d": ("h", 3600), "h": ("m", 60), "m": ("s", 1)}[unit]
            r = rest // small[1]
            text = f"{big}{unit}" + (f" {r}{small[0]}" if r else "")
            break
    else:
        text = f"{s}s"
    return f"in {text}" if seconds > 0 else (f"{text} ago" if seconds < 0 else "now")


def iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _num(v) -> int | None:
    return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def analyse(tok: dict, now: int) -> list[dict]:
    """Return warnings: {id, message}. Purely informational; the signature is never checked."""
    h, p = tok["header"], tok["payload"]
    w: list[dict] = []

    def add(wid: str, msg: str) -> None:
        w.append({"id": wid, "message": msg})

    alg = str(h.get("alg", ""))
    if alg.lower() == "none" or not alg:
        add("alg-none", f"alg is {alg or 'missing'!r}: the token is unsigned and anyone can forge it")
    elif alg.upper().startswith("HS") and any(k in h for k in ("kid", "jku", "x5u", "jwk")):
        hints = ", ".join(k for k in ("kid", "jku", "x5u", "jwk") if k in h)
        add("hs-key-hint", f"{alg} (shared secret) with key hint {hints}: check the server cannot be tricked "
            "into using a public key as the HMAC secret")
    for k in ("jku", "x5u"):
        if k in h:
            add("remote-key", f"header {k} points at a remote key URL ({h[k]}); servers must not fetch keys from the token")
    if "jwk" in h:
        add("embedded-key", "header embeds its own jwk; servers must not trust a key carried by the token")
    if "crit" in h:
        add("crit", f"header marks {h['crit']} as critical; the verifier must understand them")

    iat, nbf, exp = (_num(p.get(c)) for c in TIME_CLAIMS)
    for c in TIME_CLAIMS:
        if c in p and _num(p[c]) is None:
            add("bad-time", f"{c} is not a number: {p[c]!r}")
    if exp is None and "exp" not in p:
        add("no-exp", "no exp claim: the token never expires")
    elif exp is not None and exp <= now:
        add("expired", f"expired {human_delta(exp - now)} ({iso(exp)})")
    if nbf is not None and nbf > now:
        add("nbf-future", f"not valid yet: nbf is {human_delta(nbf - now)} ({iso(nbf)})")
    if iat is not None and iat > now + 60:
        add("iat-future", f"issued in the future: iat is {human_delta(iat - now)} ({iso(iat)})")
    start = iat if iat is not None else nbf
    if exp is not None and start is not None and exp - start > MAX_LIFETIME:
        add("long-lifetime", f"lifetime is {human_delta(exp - start)[3:]}, longer than 24h")

    def walk(obj, path: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                sub = f"{path}.{k}" if path else k
                if looks_sensitive(str(k)):
                    add("sensitive-claim", f"claim {sub!r} looks sensitive; JWT payloads are only encoded, not encrypted")
                walk(v, sub)

    walk(p, "")
    return w


def looks_sensitive(name: str) -> bool:
    """True for claim names like password, client_secret, cardNumber or ssn, but not shipping or cardinality."""
    words = [w.lower() for w in re.split(r"[_\-.\s]+|(?<=[a-z0-9])(?=[A-Z])", name) if w]
    joined = "".join(words)
    return any(w in SENSITIVE_WORDS for w in words) or any(j in joined for j in SENSITIVE_JOINED)


def read_token(source: str | None) -> str:
    if source is None or source == "-":
        return sys.stdin.read()
    if os.path.isfile(source):
        with open(source, encoding="utf-8") as fh:
            return fh.read()
    if source.count(".") >= 2:
        return source
    raise OSError(f"{source}: not a file and not a token")


def report_text(tok: dict, warnings: list[dict], now: int) -> str:
    lines = ["Header:"]
    lines += ["  " + ln for ln in json.dumps(tok["header"], indent=2).splitlines()]
    lines.append("Claims:")
    width = max([len(k) for k in tok["payload"]] + [3])
    for k, v in tok["payload"].items():
        shown = json.dumps(v)
        if k in TIME_CLAIMS and _num(v) is not None:
            shown = f"{_num(v)}  {iso(_num(v))}  ({human_delta(_num(v) - now)})"
        label = CLAIM_NAMES.get(k, "")
        lines.append(f"  {k:<{width}}  {shown}" + (f"  [{label}]" if label and k not in TIME_CLAIMS else ""))
    lines.append(f"Signature: {tok['signature_bytes']} bytes, NOT verified (this tool never checks signatures)")
    lines.append("")
    if warnings:
        lines += [f"[WARN] {x['message']}" for x in warnings]
        lines.append(f"\n{len(warnings)} warning(s) at {iso(now)}")
    else:
        lines.append(f"No warnings at {iso(now)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="jwt-claims-offline-decoder", description=__doc__)
    p.add_argument("token", nargs="?", help="the JWT, a file holding it, or - for stdin (default stdin)")
    p.add_argument("--now", help="reference time as epoch seconds or ISO 8601 (default: current time)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        now = parse_now(a.now)
        tok = decode(read_token(a.token))
    except (OSError, ValueError) as exc:
        print(f"jwt-claims-offline-decoder: {exc}", file=sys.stderr)
        return 2
    warnings = analyse(tok, now)
    if a.json:
        print(json.dumps({"header": tok["header"], "payload": tok["payload"],
                          "signature_bytes": tok["signature_bytes"], "signature_verified": False,
                          "now": now, "warnings": warnings}, indent=2))
    else:
        print(report_text(tok, warnings, now))
    return 1 if warnings else 0


if __name__ == "__main__":
    raise SystemExit(main())
