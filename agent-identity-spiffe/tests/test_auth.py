"""Google sign-in, with Google's token endpoint and ID-token check replaced by fakes (no network)."""

import json
import urllib.parse
from pathlib import Path

import pytest

from spiffe_identity.auth import AuthConfig, AuthError, GoogleAuth, load_auth_config
from spiffe_identity.config import ConfigError
from spiffe_identity.portal import Portal
from tests.helpers import events, make_gate

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
ADMIN, USER = "admin@example.com", "user@example.com"
TOKEN = "t" * 40


def auth_cfg(**kw):
    return AuthConfig(client_id="cid.apps.googleusercontent.com", client_secret="s3cret", redirect_uri="http://localhost:8765/auth/callback",
                      admins={ADMIN}, users={USER}, session_minutes=kw.get("minutes", 60))


class FakeGoogle:
    """Plays Google's part: remembers the nonce from the login URL and returns matching claims."""
    def __init__(self):
        self.email, self.verified, self.nonce_override, self.calls = ADMIN, True, None, []

    def exchange(self, cfg, code, verifier):
        self.calls.append(("exchange", code, len(verifier)))
        return {"id_token": "fake-id-token"}

    def verify(self, token, client_id):
        assert token == "fake-id-token" and client_id == "cid.apps.googleusercontent.com"
        return {"iss": "https://accounts.google.com", "aud": client_id, "email": self.email,
                "email_verified": self.verified, "name": "Test", "nonce": self.nonce_override or self.nonce}


def login(auth, fake):
    url = auth.login_url()
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    assert q["code_challenge_method"] == "S256" and q["response_type"] == "code" and "openid" in q["scope"]
    fake.nonce = q["nonce"]
    return q["state"]


def test_happy_path_admin(tmp_path):
    fake = FakeGoogle()
    auth = GoogleAuth(auth_cfg(), exchange=fake.exchange, verify=fake.verify)
    state = login(auth, fake)
    s = auth.callback({"state": state, "code": "abc"})
    assert s.email == ADMIN and s.role == "admin"
    cookie = auth.set_cookie(s)
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert auth.session(f"portal_session={s.sid}").email == ADMIN
    with pytest.raises(AuthError, match="unknown or expired"):                  # state is single-use
        auth.callback({"state": state, "code": "abc"})


@pytest.mark.parametrize("setup, match", [
    (lambda f: setattr(f, "email", "stranger@example.com"), "allowlist"),
    (lambda f: setattr(f, "verified", False), "isn't verified"),
    (lambda f: setattr(f, "nonce_override", "other"), "nonce"),
])
def test_rejected_logins(setup, match):
    fake = FakeGoogle()
    auth = GoogleAuth(auth_cfg(), exchange=fake.exchange, verify=fake.verify)
    state = login(auth, fake)
    setup(fake)
    with pytest.raises(AuthError, match=match):
        auth.callback({"state": state, "code": "abc"})


def test_forged_state_and_expiry():
    fake = FakeGoogle()
    now = [1000.0]
    auth = GoogleAuth(auth_cfg(minutes=1), exchange=fake.exchange, verify=fake.verify, clock=lambda: now[0])
    with pytest.raises(AuthError):
        auth.callback({"state": "forged", "code": "abc"})
    assert fake.calls == []                                                     # never talked to "Google"
    s = auth.callback({"state": login(auth, fake), "code": "abc"})
    now[0] += 61
    assert auth.session(f"portal_session={s.sid}") is None                     # session expired


def test_auth_config_rules(tmp_path, monkeypatch):
    allow = tmp_path / "allowed.json"
    cfg = {"_base_dir": str(tmp_path), "portal": {"auth": {"provider": "google", "client_id_env": "GID", "client_secret_env": "GSEC",
           "redirect_uri": "http://localhost:8765/auth/callback", "allowlist_file": str(allow), "session_minutes": 60}}}
    resolve = lambda p: p  # noqa: E731
    assert load_auth_config(cfg, resolve)[0] is None                           # env vars unset -> typed fallback
    monkeypatch.setenv("GID", "cid"); monkeypatch.setenv("GSEC", "sec")
    with pytest.raises(ConfigError, match="doesn't exist"):
        load_auth_config(cfg, resolve)
    allow.write_text(json.dumps({"admins": [], "users": ["u@x"]}))
    with pytest.raises(ConfigError, match="at least one admin"):
        load_auth_config(cfg, resolve)
    allow.write_text(json.dumps({"admins": ["A@X.com"], "users": ["a@x.com", "u@x"]}))
    ac, _ = load_auth_config(cfg, resolve)
    assert ac.admins == {"a@x.com"} and ac.users == {"u@x"}                    # lowercased; admins not duplicated as users
    cfg["portal"]["auth"]["redirect_uri"] = "https://evil.example.com/auth/callback"
    with pytest.raises(ConfigError, match="localhost"):
        load_auth_config(cfg, resolve)


# ---- the portal with Google sign-in --------------------------------------------------

class FakeClient:
    def __init__(self):
        self.entries, self.grants, self.n = [], [], 0

    def list_entries(self):
        return list(self.entries)

    def list_grants(self):
        return list(self.grants)

    def create_grant(self, principal, agent, scopes, minutes, created_by, note="", principal_verified=False, verified_by=""):
        self.n += 1
        g = {"id": f"g_{self.n}", "principal": principal, "principal_verified": principal_verified, "verified_by": verified_by,
             "agent_spiffe_id": agent, "scopes": scopes, "created_by": created_by, "state": "active"}
        self.grants.append(g)
        return g

    def withdraw_grant(self, gid, who):
        return {"id": gid}


class H(dict):
    def get(self, k, d=""):
        return super().get(k, d)


def portal(tmp_path, fake):
    cfg = json.loads((EXAMPLES / "demo.config.json").read_text())
    cfg["_base_dir"] = str(EXAMPLES)
    cfg["portal"] = {"listen_host": "127.0.0.1", "listen_port": 8765, "scan_file": str(tmp_path / "scan.json")}
    gate = make_gate(tmp_path, {"portal.scan": {}, "portal.grants": {}, "portal.auth.google": {"origins": [
        "https://accounts.google.com", "https://oauth2.googleapis.com", "https://www.googleapis.com"]}}, "portal")
    auth = GoogleAuth(auth_cfg(), exchange=fake.exchange, verify=fake.verify)
    return Portal(cfg, "", FakeClient(), gate, token=TOKEN, auth=auth), auth


def sign_in(p, auth, fake, email):
    fake.email = email
    status, _, _, hdrs = p.handle("GET", "/auth/login", H({"Host": "localhost:8765"}), b"")
    assert status == 302 and hdrs["Location"].startswith("https://accounts.google.com/")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(hdrs["Location"]).query))
    fake.nonce = q["nonce"]
    status, _, _, hdrs = p.handle("GET", "/auth/callback", H({"Host": "localhost:8765"}), b"",
                                  urllib.parse.urlencode({"state": q["state"], "code": "abc"}))
    assert status == 302 and hdrs["Location"] == "/"
    return hdrs["Set-Cookie"].split(";")[0]


def api(p, method, path, cookie, body=None):
    h = H({"Host": "localhost:8765", "Cookie": cookie, "X-Portal-Token": TOKEN, "Content-Type": "application/json"})
    status, _, out = p.handle(method, path, h, json.dumps(body or {}).encode())[:3]
    return status, json.loads(out)


def test_portal_requires_sign_in_and_enforces_roles(tmp_path):
    fake = FakeGoogle()
    p, auth = portal(tmp_path, fake)
    assert api(p, "GET", "/api/state", "")[0] == 401                          # not signed in
    status, _, _, hdrs = p.handle("GET", "/auth/login", H({"Host": "127.0.0.1:8765"}), b"")
    assert status == 302 and hdrs["Location"] == "http://localhost:8765/auth/login"   # cookie must land on localhost

    user = sign_in(p, auth, fake, USER)
    st, state = api(p, "GET", "/api/state", user)
    assert state["auth"] == {"mode": "google", "verified": True, "email": USER, "name": "Test", "role": "user"}
    st, err = api(p, "POST", "/api/scan", user)
    assert st == 409 and "admin" in err["error"]                               # users can't run admin actions
    st, _, out = p.handle("GET", "/api/trace", H({"Host": "localhost:8765", "Cookie": user}), b"", "")[:3]
    assert st == 403 and b"admin" in out                                       # trace is admin-only
    st, out = api(p, "POST", "/api/grant", user, {"principal": "Someone Else", "agent_spiffe_id": "spiffe://demo.local/a",
                                                   "scopes": ["tool:x.y"], "minutes": 10})
    assert st == 200
    g = p.client.grants[-1]
    assert g["principal"] == USER and g["principal_verified"] is True and g["verified_by"] == "google"   # typed name ignored
    p.client.grants.append({"id": "g_admins", "principal": ADMIN, "state": "active"})
    st, err = api(p, "POST", "/api/withdraw-grant", user, {"grant_id": "g_admins"})
    assert st == 409 and "your own" in err["error"]
    assert api(p, "POST", "/api/withdraw-grant", user, {"grant_id": g["id"]})[0] == 200

    admin = sign_in(p, auth, fake, ADMIN)
    assert api(p, "POST", "/api/scan", admin)[0] == 200                         # admins can
    acted = [e for e in events(p.gate) if e.get("tool") == "portal.scan" and e["event"] == "action.result"]
    assert acted[-1]["actor"] == ADMIN                                          # trace records the signed-in person

    st, _, out, hdrs = p.handle("POST", "/auth/logout", H({"Host": "localhost:8765", "Cookie": admin, "X-Portal-Token": TOKEN}), b"")
    assert "Max-Age=0" in hdrs["Set-Cookie"] and api(p, "GET", "/api/state", admin)[0] == 401


def test_typed_mode_still_works_without_google(tmp_path):
    cfg = json.loads((EXAMPLES / "demo.config.json").read_text())
    cfg["_base_dir"] = str(EXAMPLES)
    cfg["portal"] = {"listen_host": "127.0.0.1", "listen_port": 8765, "scan_file": str(tmp_path / "scan.json")}
    p = Portal(cfg, "Esra", FakeClient(), make_gate(tmp_path, {"portal.grants": {}}, "portal"), token=TOKEN)
    st, state = api(p, "GET", "/api/state", "")
    assert st == 200 and state["auth"]["mode"] == "typed" and state["approver"] == "Esra"
    with pytest.raises(Exception):
        Portal(cfg, "", FakeClient(), make_gate(tmp_path, {}, "portal"))         # no Google and no name -> refuse
