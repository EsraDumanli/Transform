"""Google sign-in for the portal (OpenID Connect, authorization-code flow with PKCE).

Owner decisions (AUTH-GOOGLE.md):
* Only Google accounts on a local allowlist may sign in (the file is git-ignored).
* Two roles: admins (approve agents, devices, builds, revocations) and users
  (may only delegate their own access).
* A grant's principal is always the signed-in, verified account.
* If Google isn't configured, the portal keeps the typed-name mode.

Security notes
--------------
* ``state`` (CSRF on the login), ``nonce`` (replay) and PKCE (code interception)
  are checked on every login. Pending logins expire after 10 minutes.
* The ID token is verified with Google's own library (signature, audience =
  our client ID, issuer, expiry), then ``email_verified`` and the allowlist.
* Sessions are random IDs in an ``HttpOnly; SameSite=Lax`` cookie, kept in
  memory and expiring after ``session_minutes``. Restarting the portal signs
  everyone out. (No ``Secure`` flag: the portal is plain http on localhost.)
* Tokens, codes and the client secret are never logged or traced.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

GOOGLE_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"
GOOGLE_ORIGINS = ["https://accounts.google.com", "https://oauth2.googleapis.com", "https://www.googleapis.com"]
PENDING_TTL = 600
COOKIE = "portal_session"


class AuthError(Exception):
    """A sign-in failed. The message is safe to show to the person signing in."""


@dataclass
class Session:
    sid: str
    email: str
    name: str
    role: str            # "admin" | "user"
    expires: float


@dataclass
class AuthConfig:
    client_id: str
    client_secret: str
    redirect_uri: str
    admins: set[str]
    users: set[str]
    session_minutes: int


def load_auth_config(cfg: dict, resolve) -> tuple[AuthConfig | None, str]:
    """Return (config, "") if Google sign-in is configured, else (None, reason).

    "Not configured" is the typed-name fallback (owner decision). A section that
    is present but broken is an error, so a typo can't silently disable sign-in.
    """
    from .config import ConfigError
    a = (cfg.get("portal") or {}).get("auth")
    if not a:
        return None, "no portal.auth section"
    if a.get("provider") != "google":
        raise ConfigError('portal.auth.provider must be "google"')
    for k in ("client_id_env", "client_secret_env", "redirect_uri", "allowlist_file", "session_minutes"):
        if not a.get(k):
            raise ConfigError(f"portal.auth.{k} is required")
    cid, secret = os.environ.get(a["client_id_env"], ""), os.environ.get(a["client_secret_env"], "")
    if not cid or not secret:
        return None, f"environment variables {a['client_id_env']} / {a['client_secret_env']} aren't set"
    parsed = urllib.parse.urlsplit(a["redirect_uri"])
    if parsed.scheme != "http" or parsed.hostname not in ("localhost", "127.0.0.1") or parsed.path != "/auth/callback":
        raise ConfigError("portal.auth.redirect_uri must be http://localhost:<port>/auth/callback (the portal is local only)")
    path = Path(resolve(a["allowlist_file"]))
    if not path.exists():
        raise ConfigError(f"Google sign-in is configured but the allowlist {path} doesn't exist "
                          "(see examples/allowed-users.example.json); nobody could sign in")
    try:
        allow = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from e
    if not isinstance(allow, dict) or set(allow) - {"admins", "users", "_comment"}:
        raise ConfigError(f'{path}: expected {{"admins": [...], "users": [...]}}')
    admins = {e.strip().lower() for e in allow.get("admins", []) if isinstance(e, str) and e.strip()}
    users = {e.strip().lower() for e in allow.get("users", []) if isinstance(e, str) and e.strip()}
    if not admins:
        raise ConfigError(f"{path}: at least one admin is required")
    minutes = a["session_minutes"]
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= 720:
        raise ConfigError("portal.auth.session_minutes must be a whole number from 1 to 720")
    return AuthConfig(cid, secret, a["redirect_uri"], admins, users - admins, minutes), ""


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _exchange_code(cfg: AuthConfig, code: str, verifier: str) -> dict:
    import requests  # dependency of google-auth
    r = requests.post(GOOGLE_TOKEN, timeout=10, data={
        "code": code, "client_id": cfg.client_id, "client_secret": cfg.client_secret,
        "redirect_uri": cfg.redirect_uri, "grant_type": "authorization_code", "code_verifier": verifier})
    if r.status_code != 200:
        raise AuthError(f"Google refused the sign-in code (HTTP {r.status_code})")
    return r.json()


def _verify_id_token(token: str, client_id: str) -> dict:
    from google.auth.transport import requests as g_requests
    from google.oauth2 import id_token
    try:
        return id_token.verify_oauth2_token(token, g_requests.Request(), client_id)
    except ValueError as e:
        raise AuthError(f"Google's ID token didn't verify: {e}") from e


class GoogleAuth:
    def __init__(self, cfg: AuthConfig, exchange=_exchange_code, verify=_verify_id_token, clock=time.time):
        self.cfg, self._exchange, self._verify, self._clock = cfg, exchange, verify, clock
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[str, str, float]] = {}   # state -> (nonce, pkce verifier, expiry)
        self._sessions: dict[str, Session] = {}

    def login_url(self) -> str:
        state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
        challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
        with self._lock:
            now = self._clock()
            self._pending = {k: v for k, v in self._pending.items() if v[2] > now}
            self._pending[state] = (nonce, verifier, now + PENDING_TTL)
        q = {"client_id": self.cfg.client_id, "redirect_uri": self.cfg.redirect_uri, "response_type": "code",
             "scope": "openid email profile", "state": state, "nonce": nonce, "code_challenge": challenge,
             "code_challenge_method": "S256", "prompt": "select_account"}
        return GOOGLE_AUTHORIZE + "?" + urllib.parse.urlencode(q)

    def callback(self, query: dict) -> Session:
        if query.get("error"):
            raise AuthError(f"Google sign-in was cancelled or failed ({query['error']})")
        state, code = query.get("state", ""), query.get("code", "")
        with self._lock:
            pending = self._pending.pop(state, None)     # single use
        if pending is None or pending[2] < self._clock():
            raise AuthError("this sign-in link is unknown or expired; start again from the portal")
        if not code:
            raise AuthError("Google didn't return a sign-in code")
        nonce, verifier, _ = pending
        tokens = self._exchange(self.cfg, code, verifier)
        claims = self._verify(tokens.get("id_token", ""), self.cfg.client_id)
        if claims.get("nonce") != nonce:
            raise AuthError("sign-in response doesn't match this login (nonce)")
        if claims.get("iss") not in ("accounts.google.com", "https://accounts.google.com"):
            raise AuthError("ID token wasn't issued by Google")
        if not claims.get("email_verified"):
            raise AuthError("Google says this account's email isn't verified")
        email = str(claims.get("email", "")).lower()
        role = "admin" if email in self.cfg.admins else "user" if email in self.cfg.users else ""
        if not role:
            raise AuthError(f"{email} isn't on this portal's allowlist")
        s = Session(sid=secrets.token_urlsafe(32), email=email, name=str(claims.get("name", "")) or email,
                    role=role, expires=self._clock() + self.cfg.session_minutes * 60)
        with self._lock:
            self._sessions[s.sid] = s
        return s

    def session(self, cookie_header: str | None) -> Session | None:
        sid = _cookie(cookie_header, COOKIE)
        if not sid:
            return None
        with self._lock:
            s = self._sessions.get(sid)
            if s and s.expires < self._clock():
                del self._sessions[sid]
                s = None
        return s

    def logout(self, cookie_header: str | None) -> None:
        sid = _cookie(cookie_header, COOKIE)
        with self._lock:
            self._sessions.pop(sid or "", None)

    def set_cookie(self, s: Session) -> str:
        return f"{COOKIE}={s.sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age={self.cfg.session_minutes * 60}"

    @staticmethod
    def clear_cookie() -> str:
        return f"{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"


def _cookie(header: str | None, name: str) -> str:
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return ""
