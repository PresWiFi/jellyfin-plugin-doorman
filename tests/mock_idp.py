#!/usr/bin/env python3
"""Mock OpenID Provider for Doorman end-to-end tests. Not for real use.

Auto-approves every /authorize request as the identity set with POST /mock/next-user.
Checks client credentials, redirect URI, PKCE (S256) and issues signed ID tokens.

    python3 mock_idp.py --port 9000 [--alg RS256|ES256|HS256]
"""
import argparse
import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

CLIENT_ID = "jellyfin"
CLIENT_SECRET = "test-secret"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def int_b64u(n: int, length: int | None = None) -> str:
    length = length or (n.bit_length() + 7) // 8
    return b64u(n.to_bytes(length, "big"))


class Idp:
    def __init__(self, issuer: str, alg: str):
        self.issuer = issuer
        self.alg = alg
        self.kid = "k1"
        self.codes = {}
        self.tokens = {}
        self.next_user = {"sub": "u-1", "preferred_username": "alice", "email": "alice@example.com", "groups": ["jellyfin-users"]}
        self.last_error = None
        if alg == "RS256":
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        elif alg == "ES256":
            self.key = ec.generate_private_key(ec.SECP256R1())
        else:
            self.key = None

    def jwks(self):
        if self.alg == "RS256":
            pub = self.key.public_key().public_numbers()
            return {"keys": [{"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "n": int_b64u(pub.n), "e": int_b64u(pub.e)}]}
        if self.alg == "ES256":
            pub = self.key.public_key().public_numbers()
            return {"keys": [{"kty": "EC", "kid": self.kid, "use": "sig", "crv": "P-256", "x": int_b64u(pub.x, 32), "y": int_b64u(pub.y, 32)}]}
        return {"keys": []}

    def sign(self, payload: dict) -> str:
        header = {"alg": self.alg, "typ": "JWT", "kid": self.kid}
        signing_input = (b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(payload).encode())).encode()
        if self.alg == "RS256":
            sig = self.key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif self.alg == "ES256":
            r, s = decode_dss_signature(self.key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = hmac.new(CLIENT_SECRET.encode(), signing_input, hashlib.sha256).digest()
        return signing_input.decode() + "." + b64u(sig)


def make_handler(idp: Idp):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send_json(self, obj, status=200):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def fail(self, msg, status=400):
            idp.last_error = msg
            self.send_json({"error": "invalid_request", "error_description": msg}, status)

        def do_GET(self):
            u = urllib.parse.urlparse(self.path)
            q = dict(urllib.parse.parse_qsl(u.query))
            if u.path == "/.well-known/openid-configuration":
                return self.send_json({
                    "issuer": idp.issuer,
                    "authorization_endpoint": idp.issuer + "/authorize",
                    "token_endpoint": idp.issuer + "/token",
                    "userinfo_endpoint": idp.issuer + "/userinfo",
                    "jwks_uri": idp.issuer + "/jwks",
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
                })
            if u.path == "/jwks":
                return self.send_json(idp.jwks())
            if u.path == "/authorize":
                if q.get("client_id") != CLIENT_ID:
                    return self.fail("bad client_id")
                if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                    return self.fail("expected code flow with S256 PKCE")
                if "openid" not in q.get("scope", "").split():
                    return self.fail("missing openid scope")
                code = secrets.token_urlsafe(16)
                idp.codes[code] = {"q": q, "user": dict(idp.next_user), "t": time.time()}
                loc = q["redirect_uri"] + ("&" if "?" in q["redirect_uri"] else "?") + urllib.parse.urlencode({"code": code, "state": q["state"]})
                self.send_response(302)
                self.send_header("Location", loc)
                self.end_headers()
                return
            if u.path == "/userinfo":
                tok = self.headers.get("Authorization", "")[7:]
                user = idp.tokens.get(tok)
                if not user:
                    return self.fail("bad token", 401)
                return self.send_json(user)
            if u.path == "/mock/last-error":
                return self.send_json({"error": idp.last_error})
            self.send_error(404)

        def do_POST(self):
            u = urllib.parse.urlparse(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            if u.path == "/mock/next-user":
                idp.next_user = json.loads(body)
                return self.send_json({"ok": True})
            if u.path == "/token":
                f = dict(urllib.parse.parse_qsl(body))
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Basic "):
                    cid, _, csec = base64.b64decode(auth[6:]).decode().partition(":")
                    cid, csec = urllib.parse.unquote(cid), urllib.parse.unquote(csec)
                else:
                    cid, csec = f.get("client_id"), f.get("client_secret")
                if cid != CLIENT_ID or csec != CLIENT_SECRET:
                    return self.fail("bad client credentials", 401)
                entry = idp.codes.pop(f.get("code", ""), None)
                if not entry or time.time() - entry["t"] > 60:
                    return self.fail("bad or reused code")
                q = entry["q"]
                if f.get("redirect_uri") != q["redirect_uri"]:
                    return self.fail("redirect_uri mismatch")
                if b64u(hashlib.sha256(f.get("code_verifier", "").encode()).digest()) != q["code_challenge"]:
                    return self.fail("PKCE verification failed")
                user = entry["user"]
                now = int(time.time())
                claims = {"iss": idp.issuer, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": q.get("nonce"), "sub": user["sub"]}
                # Like Authentik: some claims only in the ID token, groups only via userinfo when asked.
                claims["preferred_username"] = user.get("preferred_username")
                access = secrets.token_urlsafe(16)
                idp.tokens[access] = user
                return self.send_json({"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": idp.sign(claims)})
            self.send_error(404)

    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--alg", default="RS256", choices=["RS256", "ES256", "HS256"])
    a = ap.parse_args()
    idp = Idp(f"http://127.0.0.1:{a.port}", a.alg)
    ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(idp)).serve_forever()


if __name__ == "__main__":
    main()
