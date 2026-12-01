"""Credential brokering (app/broker.py): a passport exchanged for a GitHub installation token.

The upstream is mocked. Nothing here talks to GitHub, and every assertion that a secret
stayed out of a log, an audit row, or a later response uses a value built in the test.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from app import broker, crypto, logscrub
from app.config import settings
from app.models import AuditLog, BrokeredCredential, Passport, Tenant

TOKEN = "ghs_" + "A" * 32
OTHER = "ghs_" + "B" * 32


def _pem() -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def _line(pem: str) -> str:
    return next(ln for ln in pem.splitlines() if ln and not ln.startswith("-----"))


def _exp(minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _payload(repos, permissions, *, minutes=50, token=TOKEN, selection="selected", extra_repo=None,
             perm_override=None):
    names = list(repos)
    if extra_repo:
        names.append(extra_repo)
    return {
        "token": token,
        "expires_at": _exp(minutes),
        "permissions": perm_override if perm_override is not None else {**permissions, "metadata": "read"},
        "repository_selection": selection,
        "repositories": [{"full_name": f"acme/{name}"} for name in names],
    }


class Upstream:
    def __init__(self, monkeypatch, payload=None):
        self.created = []
        self.revoked = []
        self.payload = payload
        self.fail_revoke = False
        monkeypatch.setattr(broker, "github_create_token", self.create)
        monkeypatch.setattr(broker, "github_revoke_token", self.revoke)

    def create(self, app_jwt, installation_id, repositories, permissions):
        self.created.append({"jwt": app_jwt, "installation_id": installation_id,
                             "repositories": repositories, "permissions": permissions})
        if self.payload:
            return self.payload
        return _payload(repositories, permissions)

    def revoke(self, token):
        if self.fail_revoke:
            raise broker.BrokerError(502, "github refused the revoke (503)")
        self.revoked.append(token)


def _enable(monkeypatch):
    monkeypatch.setattr(settings, "credential_broker_enabled", True)


def _configure(client, pem, **extra):
    body = {"credential_broker": True, "github_app_id": "12345",
            "github_installation_id": "67890", "github_org": "acme", "github_app_key": pem}
    body.update(extra)
    r = client.patch("/api/tenant", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def _agent(client, name="deploy-bot"):
    return client.post("/api/agents", json={"name": name, "kind": "service"}).json()


def _passport(client, agent_id, **github):
    scope = github or {"repos": ["acme/api", "acme/web"],
                       "permissions": {"contents": "write", "pull_requests": "read"}}
    r = client.post(f"/api/agents/{agent_id}/passport",
                    json={"ttl_minutes": 120, "github": scope})
    assert r.status_code == 200, r.text
    return r.json()


def _exchange(raw_client, token, repos=None, perms=None):
    return raw_client.post("/api/credentials/github", headers={"Authorization": f"Bearer {token}"},
                           json={"repositories": repos or ["acme/api"],
                                 "permissions": perms or {"contents": "read"}})


def test_both_switches_default_off_and_the_key_is_write_only(client, raw_client, monkeypatch):
    pem = _pem()
    secret = _line(pem)
    me = client.get("/api/auth/me").json()["tenant"]
    assert me["credential_broker"] is False
    assert me["credential_broker_enabled"] is False
    assert me["github_app_key_set"] is False
    a = _agent(client)
    out = _passport(client, a["id"])
    # Deployment flag off wins, even after the org opts in and a passport exists.
    _configure(client, pem)
    r = _exchange(raw_client, out["token"])
    assert r.status_code == 403 and "deployment" in r.json()["detail"]
    assert secret not in r.text and "BEGIN" not in client.get("/api/auth/me").text
    _enable(monkeypatch)
    client.patch("/api/tenant", json={"credential_broker": False})
    r = _exchange(raw_client, out["token"])
    assert r.status_code == 403 and "organization" in r.json()["detail"]


def test_private_key_is_audited_as_set_and_rejected_when_it_is_not_a_key(client, db_factory):
    pem = _pem()
    secret = _line(pem)
    _configure(client, pem)
    me = client.get("/api/auth/me").json()["tenant"]
    assert me["github_app_id"] == "12345" and me["github_org"] == "acme"
    assert me["github_app_key_set"] is True and secret not in json.dumps(me)
    db = db_factory()
    stored = [row.detail for row in db.query(AuditLog).filter(AuditLog.action == "tenant.update")]
    db.close()
    assert stored and secret not in str(stored)
    assert any(d.get("github_app_key") == "(set)" for d in stored)
    bogus = "-----BEGIN PRIVATE KEY-----\n" + ("QUJD" * 40) + "\n-----END PRIVATE KEY-----\n"
    bad = client.patch("/api/tenant", json={"github_app_key": bogus})
    assert bad.status_code == 400 and "QUJD" not in bad.text and "PRIVATE KEY" not in bad.json()["detail"]


def test_mints_a_narrower_token_inside_the_passport(client, raw_client, monkeypatch, caplog, db_factory):
    pem = _pem()
    secret = _line(pem)
    _enable(monkeypatch)
    _configure(client, pem)
    a = _agent(client)
    issued = _passport(client, a["id"])
    assert issued["passport"]["scope"]["github"]["repos"] == ["acme/api", "acme/web"]
    up = Upstream(monkeypatch)

    def create(*args, **kwargs):
        logging.getLogger("palivane.broker").warning("upstream returned %s key %s", TOKEN, pem)
        return up.create(*args, **kwargs)

    monkeypatch.setattr(broker, "github_create_token", create)
    with caplog.at_level(logging.INFO):
        r = _exchange(raw_client, issued["token"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token"] == TOKEN
    assert TOKEN not in json.dumps(body["credential"])
    assert body["credential"]["repositories"] == ["acme/api"]
    assert body["credential"]["permissions"]["contents"] == "read"
    assert body["credential"]["permissions"]["metadata"] == "read"
    assert 2900 < body["expires_in"] < 3100
    assert up.created[0]["repositories"] == ["api"]
    assert up.created[0]["installation_id"] == "67890"
    assert up.created[0]["permissions"] == {"contents": "read"}
    assert "BEGIN" not in up.created[0]["jwt"]
    assert TOKEN not in caplog.text and secret not in caplog.text
    assert "«redacted" in caplog.text

    listed = client.get("/api/credentials").json()["credentials"]
    assert len(listed) == 1 and TOKEN not in json.dumps(listed) and listed[0]["live"] is True
    db = db_factory()
    row = db.query(BrokeredCredential).one()
    tenant = db.query(Tenant).filter(Tenant.slug == "acme").one()
    assert TOKEN not in (row.token_sealed or "")
    assert crypto.unseal_secret(row.token_sealed, crypto.tenant_dek(tenant, db)) == TOKEN
    fingerprint = row.token_fp
    assert fingerprint == hashlib.sha256(TOKEN.encode()).hexdigest()
    audits = [a.detail for a in db.query(AuditLog).filter(AuditLog.action == "credential.issue")]
    db.close()
    assert len(audits) == 1 and TOKEN not in str(audits[0])
    assert audits[0]["token_fp"] == fingerprint
    assert audits[0]["ttl_seconds"] > 0


def test_refuses_outside_the_passport_without_calling_github(client, raw_client, monkeypatch):
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    tok = _passport(client, a["id"])["token"]
    up = Upstream(monkeypatch)
    assert _exchange(raw_client, tok, repos=["acme/other"]).status_code == 403
    assert _exchange(raw_client, tok, repos=["other/api"]).status_code == 403
    assert _exchange(raw_client, tok, perms={"contents": "admin"}).status_code == 403
    assert _exchange(raw_client, tok, perms={"pull_requests": "write"}).status_code == 403
    assert up.created == []
    # Narrower than the ceiling is allowed: the passport has contents:write.
    up.payload = None
    ok = _exchange(raw_client, tok, perms={"contents": "read"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["credential"]["permissions"]["contents"] == "read"


def test_a_short_passport_is_not_exchanged(client, raw_client, monkeypatch):
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    r = client.post(f"/api/agents/{a['id']}/passport", json={
        "ttl_minutes": 30, "github": {"repos": ["acme/api"], "permissions": {"contents": "read"}}})
    assert r.status_code == 200, r.text
    up = Upstream(monkeypatch)
    denied = _exchange(raw_client, r.json()["token"])
    assert denied.status_code == 409 and "passport expires" in denied.json()["detail"]
    assert up.created == []


def test_upstream_token_that_outlives_or_outscopes_is_revoked_and_not_returned(
        client, raw_client, monkeypatch, db_factory):
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    tok = _passport(client, a["id"])["token"]
    cases = [
        _payload(["api"], {"contents": "read"}, minutes=180),
        _payload(["api"], {"contents": "read"}, extra_repo="other"),
        _payload(["api"], {"contents": "read"}, selection="all"),
        _payload(["api"], {"contents": "read"}, perm_override={"contents": "write"}),
        {**_payload(["api"], {"contents": "read"}), "token": "ghp_" + "C" * 32},
    ]
    for payload in cases:
        up = Upstream(monkeypatch, payload=payload)
        r = _exchange(raw_client, tok)
        assert r.status_code == 409, payload
        assert TOKEN not in r.text and "ghp_" not in r.text
        leaked = payload["token"]
        if broker._revocable(leaked) and leaked.startswith("ghs_"):
            assert up.revoked == [leaked]
        assert client.get("/api/credentials").json()["credentials"] == []
    db = db_factory()
    assert db.query(BrokeredCredential).count() == 0
    blob = str([row.detail for row in db.query(AuditLog).all()])
    db.close()
    assert TOKEN not in blob and "ghp_" not in blob


def test_revoke_wipes_the_stored_token_and_a_failure_can_be_retried(
        client, raw_client, monkeypatch, db_factory):
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    tok = _passport(client, a["id"])["token"]
    up = Upstream(monkeypatch)
    up.fail_revoke = True
    cred_id = _exchange(raw_client, tok).json()["credential"]["id"]
    failed = client.post(f"/api/credentials/{cred_id}/revoke")
    assert failed.status_code == 502 and TOKEN not in failed.text
    db = db_factory()
    row = db.get(BrokeredCredential, cred_id)
    assert row.revoked_at is None and row.revoke_error and TOKEN not in row.token_sealed
    db.close()
    up.fail_revoke = False
    ok = client.post(f"/api/credentials/{cred_id}/revoke")
    assert ok.status_code == 200 and ok.json()["revoked_at"] and ok.json()["live"] is False
    assert up.revoked == [TOKEN]
    db = db_factory()
    row = db.get(BrokeredCredential, cred_id)
    assert row.token_sealed == "" and row.revoked_at is not None
    audits = str([a.detail for a in db.query(AuditLog).filter(AuditLog.action.like("credential.%"))])
    db.close()
    assert TOKEN not in audits
    assert client.get("/api/credentials").json()["credentials"] == []
    ended = client.get("/api/credentials?all=1").json()["credentials"]
    assert ended[0]["live"] is False and TOKEN not in json.dumps(ended)


def test_passport_revoke_agent_disable_and_turning_the_org_off_revoke_upstream(
        client, raw_client, monkeypatch):
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    issued = _passport(client, a["id"])
    up = Upstream(monkeypatch)

    def create(*args, **kwargs):
        token = TOKEN if not up.created else OTHER
        up.created.append(token)
        return _payload(["api"], {"contents": "read"}, token=token)

    monkeypatch.setattr(broker, "github_create_token", create)
    first = _exchange(raw_client, issued["token"]).json()["credential"]["id"]
    second = _exchange(raw_client, issued["token"]).json()["credential"]["id"]
    assert client.post(f"/api/passports/{issued['passport']['id']}/revoke").status_code == 200
    assert set(up.revoked) == {TOKEN, OTHER}
    assert client.get("/api/credentials").json()["credentials"] == []

    issued2 = _passport(client, a["id"])
    up.revoked.clear()
    monkeypatch.setattr(broker, "github_create_token",
                        lambda *a, **k: _payload(["api"], {"contents": "read"}))
    _exchange(raw_client, issued2["token"])
    client.patch(f"/api/agents/{a['id']}", json={"active": False})
    assert up.revoked == [TOKEN]

    client.patch(f"/api/agents/{a['id']}", json={"active": True})
    issued3 = _passport(client, a["id"])
    up.revoked.clear()
    _exchange(raw_client, issued3["token"])
    client.patch("/api/tenant", json={"credential_broker": False})
    assert up.revoked == [TOKEN]
    assert first and second


def test_another_org_cannot_see_or_revoke(client, raw_client, monkeypatch, db_factory):
    from app import users as users_cli
    _enable(monkeypatch)
    _configure(client, _pem())
    a = _agent(client)
    tok = _passport(client, a["id"])["token"]
    Upstream(monkeypatch)
    cred_id = _exchange(raw_client, tok).json()["credential"]["id"]
    db = db_factory()
    users_cli.create_tenant(db, "other", "Other", plan="enterprise")
    users_cli.create_user(db, "other", "admin@other.com", "password123", "admin")
    db.close()
    login = raw_client.post("/api/auth/login", json={"email": "admin@other.com", "password": "password123"})
    assert login.status_code == 200, login.text
    other = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert raw_client.get("/api/credentials", headers=other).json()["credentials"] == []
    missing = raw_client.post(f"/api/credentials/{cred_id}/revoke", headers=other)
    assert missing.status_code == 404
    assert client.get("/api/credentials").json()["credentials"][0]["live"] is True


def test_github_scope_on_a_passport_is_exact_and_required(client):
    a = _agent(client)
    bad = client.post(f"/api/agents/{a['id']}/passport",
                      json={"ttl_minutes": 90, "github": {"repos": ["acme/*"], "permissions": {"contents": "read"}}})
    assert bad.status_code == 400
    mixed = client.post(f"/api/agents/{a['id']}/passport", json={
        "ttl_minutes": 90, "servers": ["Files"],
        "github": {"repos": ["Acme/API"], "permissions": {"Contents": "Read"}}})
    assert mixed.status_code == 200, mixed.text
    assert mixed.json()["passport"]["scope"]["github"] == {
        "repos": ["acme/api"], "permissions": {"contents": "read"}}
    assert mixed.json()["passport"]["scope"]["servers"] == ["files"]
    no_gh = client.post(f"/api/agents/{a['id']}/passport", json={"ttl_minutes": 90, "servers": ["files"]})
    assert "github" not in no_gh.json()["passport"]["scope"]


def test_app_jwt_and_http_errors_do_not_carry_secrets(monkeypatch, caplog):
    pem = _pem()
    secret = _line(pem)
    token = broker.app_jwt("12345", pem, now=1_700_000_000)
    from app.security import jwt_unverified_claims
    claims = jwt_unverified_claims(token)
    assert claims["iss"] == "12345"
    assert claims["exp"] - claims["iat"] <= 600
    seg = token.split(".")[0]
    seg += "=" * (-len(seg) % 4)
    header = json.loads(base64.urlsafe_b64decode(seg))
    assert header["alg"] == "RS256"
    assert secret not in token and "BEGIN" not in token

    leaked = "ghs_" + "D" * 32

    class Resp:
        status_code = 422
        text = "body " + leaked

        def json(self):
            return {"message": "nope", "token": leaked}

    class Client:
        def __init__(self, *args, **kwargs):
            assert kwargs.get("follow_redirects") is False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, headers=None, json=None):
            Client.url = url
            Client.auth = headers["Authorization"]
            Client.body = json
            return Resp()

    monkeypatch.setattr(broker.httpx, "Client", Client)
    with caplog.at_level(logging.ERROR):
        with pytest.raises(broker.BrokerError) as caught:
            broker.github_create_token("header.payload.sig", "67890", ["api"], {"contents": "read"})
        logging.getLogger("palivane.broker").error("failed %s key %s", Resp.text, pem)
    assert secret not in caplog.text and "BEGIN PRIVATE KEY" not in caplog.text
    assert "67890" in Client.url and Client.url.startswith("https://api.github.com/")
    assert Client.body == {"repositories": ["api"], "permissions": {"contents": "read"}}
    assert Client.auth == "Bearer header.payload.sig"
    assert leaked not in str(caught.value) and secret not in str(caught.value)
    assert leaked not in caplog.text and secret not in caplog.text


def test_scope_helpers_fail_closed():
    assert broker.permissions_within({"contents": "read"}, {"contents": "write"}) == ""
    assert "exceeds" in broker.permissions_within({"contents": "admin"}, {"contents": "write"})
    assert "outside" in broker.permissions_within({"issues": "read"}, {"contents": "write"})
    assert broker.granted_permissions_ok({"contents": "read", "metadata": "read"}, {"contents": "read"}) == ""
    assert "not requested" in broker.granted_permissions_ok({"issues": "read"}, {"contents": "read"})
    names, why = broker.granted_repos(
        {"repository_selection": "selected", "repositories": [{"full_name": "Acme/API"}]},
        {"acme/api"})
    assert names == ["acme/api"] and why == ""
    assert broker.granted_repos({"repository_selection": "all", "repositories": []}, {"acme/api"})[1]
    with pytest.raises(HTTPException):
        broker.normalize_github_scope({"repos": [], "permissions": {"contents": "read"}})


def test_log_scrubber_covers_pem_github_tokens_and_jwts(caplog):
    logscrub.install()
    pem = "-----BEGIN PRIVATE KEY-----\n" + ("QUJD" * 8) + "\n-----END PRIVATE KEY-----"
    jwt = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjM0NSJ9.signaturevalue"
    token = "ghs_" + "E" * 24
    with caplog.at_level(logging.WARNING, logger="palivane.broker.test"):
        logging.getLogger("palivane.broker.test").warning("leak %s %s %s", pem, jwt, token)
    assert "QUJD" not in caplog.text and token not in caplog.text and "eyJhbGci" not in caplog.text
    assert "«redacted-private-key»" in caplog.text
    assert "«redacted-github-token»" in caplog.text
    assert "«redacted-jwt»" in caplog.text


def test_passport_rows_stay_unchanged_without_a_github_ceiling(client, db_factory):
    """Issuing an ordinary passport still stores the same scope shape."""
    a = _agent(client)
    out = client.post(f"/api/agents/{a['id']}/passport", json={"ttl_minutes": 60, "servers": ["files"]})
    assert out.status_code == 200
    assert "github" not in out.json()["passport"]["scope"]
    db = db_factory()
    assert db.query(Passport).count() == 1
    db.close()
