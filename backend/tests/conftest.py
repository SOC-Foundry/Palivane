"""Shared fixtures: an isolated temp DB and authenticated/raw API clients.

Endpoints require auth, so tests run against a fresh sqlite DB (via a `get_db`
dependency override) seeded with a tenant + admin, and a TestClient that carries a
valid bearer token.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import users as users_cli
from app.database import Base, get_db, mark_request
from app.main import app


@pytest.fixture(autouse=True)
def _isolate_palivane_state(tmp_path, monkeypatch):
    """Keep capture-plane circuit-breaker state out of the real ~/.palivane during tests."""
    monkeypatch.setenv("PALIVANE_STATE_DIR", str(tmp_path / "palivane-state"))
    # palivane-posture's AI-asset inventory reads the real ~/.claude, ~/.codex, … and adds
    # a post to every run; the posture tests that count posts predate it. Off by default,
    # test_posture_inventory.py turns it back on against a throwaway HOME.
    monkeypatch.setenv("PALIVANE_NO_INVENTORY", "1")
    # Session correlation is a global, default-on side effect (it writes an extra
    # correlated finding when an actor's events form an attack chain). Default it OFF so
    # unrelated tests get a clean per-event baseline; the correlation tests opt in
    # explicitly with their own monkeypatch.
    from app.config import settings as _settings
    monkeypatch.setattr(_settings, "session_correlation", False)
    # The suite runs on SQLite with signup on and no PALIVANE_SECRET_KEY: the local-dev
    # shape that main.lifespan refuses unless it is opted into. Tests that enter the
    # lifespan (`with TestClient(app)`) need the opt-in; the boot-gate tests clear it.
    monkeypatch.setattr(_settings, "allow_dev_key", True)


@pytest.fixture
def db_factory(tmp_path):
    """Bind the app to a throwaway sqlite DB for the duration of one test."""
    eng = create_engine(f"sqlite:///{tmp_path/'test.db'}",
                        connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    Session = sessionmaker(bind=eng)

    def _override():
        db = Session()
        # Same guard the production get_db sets: a handler that queries a tenant
        # table before bind_tenant or allow_cross_tenant fails the test.
        mark_request(db)
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override
    yield Session
    app.dependency_overrides.clear()


def _token(client: TestClient, email: str, password: str) -> str:
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def raw_client(db_factory):
    """Unauthenticated client (for testing auth gating)."""
    return TestClient(app)


@pytest.fixture
def client(db_factory):
    """Authenticated admin client for tenant 'acme' (Enterprise plan, so tests of gated
    features — SSO, SIEM, MDM — exercise the features themselves, not the plan gate)."""
    db = db_factory()
    users_cli.create_tenant(db, "acme", "Acme", plan="enterprise")
    users_cli.create_user(db, "acme", "admin@acme.com", "password123", "admin")
    db.close()
    c = TestClient(app)
    c.headers.update({"Authorization": f"Bearer {_token(c, 'admin@acme.com', 'password123')}"})
    return c


@pytest.fixture
def signed_release(monkeypatch, tmp_path_factory):
    """A release signed with a throwaway ECDSA P-256 key, pinned the way install.sh pins
    it: ~/.palivane/release-pubkey.pem and a release-require-sig record of 1. Clients take
    no trust anchor from the environment, so HOME is set to a fresh directory holding that
    pin. A test that runs a client under another HOME pins it with
    `make.pin(home, require="1", pubkey=None)` (require "0" = an unsigned deployment's
    install record; pubkey = pin some other key). Returns `make(files)` ->
    (manifest_json_bytes, manifest_sig_bytes) for a {name: body_bytes} map, exactly as
    /cli/manifest.json and /cli/manifest.sig would serve them."""
    import hashlib
    import json as _json
    from pathlib import Path

    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import ec

    from app import release_signing

    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setenv("PALIVANE_RELEASE_SIGNING_KEY", priv.private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode())
    monkeypatch.setenv("PALIVANE_RELEASE_PUBKEY", pub_pem)   # server side: what install.sh bakes
    monkeypatch.delenv("PALIVANE_RELEASE_REQUIRE_SIG", raising=False)

    def pin(home, require: str = "1", pubkey: str | None = None) -> None:
        d = Path(home) / ".palivane"
        d.mkdir(parents=True, exist_ok=True)
        (d / "release-pubkey.pem").write_text(pubkey or pub_pem)
        (d / "release-require-sig").write_text(require + "\n")

    home = tmp_path_factory.mktemp("release-home")
    monkeypatch.setenv("HOME", str(home))
    pin(home)

    def make(files: dict, **extra):
        meta = {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b)}
                for n, b in files.items()}
        manifest = {"version": "9.9.9", "self_update": True, "files": meta, **extra}
        return (_json.dumps(manifest).encode(),
                release_signing.sign_files(meta).encode())
    make.pin = pin
    make.pubkey = pub_pem
    return make


@pytest.fixture(autouse=True)
def _registries_offline(monkeypatch):
    """The phantom-dependency check asks PyPI/npm/... about package names; a test must never
    reach the network. Answer "could not be asked" (fail-open) unless a test fakes it."""
    from app import registry_lookup
    registry_lookup.clear_cache()
    monkeypatch.setattr(registry_lookup, "lookup", lambda eco, name: None)


@pytest.fixture(autouse=True)
def _no_approval_slack_thread(monkeypatch):
    """A hold must not start a thread against the process database. Tests that want the
    Slack post call deliver() themselves."""
    from app import approvals
    monkeypatch.setattr(approvals, "_NOTIFIER", None)


@pytest.fixture(autouse=True)
def _fresh_inference_hook_replays():
    """inference_hooks keeps a per-process memory of verdicts by webhook-id, and tests reuse
    tenant ids, request ids and bodies across their own databases."""
    from app import inference_hooks
    inference_hooks._seen.clear()
    yield
    inference_hooks._seen.clear()
