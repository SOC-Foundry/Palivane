"""CycloneDX 1.7 AI-BOM: the inventory Palivane already stores, validated against the schema.

The sample file is the builder's output for one frozen organization. Regenerate it with
UPDATE_AI_BOM_SAMPLE=1 after an intentional change to the document, then re-read it.
"""
from __future__ import annotations

import importlib.util
import json
import os
from datetime import datetime, timedelta
from importlib.machinery import SourceFileLoader
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker

from app.ai_bom import SPEC_VERSION, build_ai_bom, dumps, inventory_counts
from app.models import (BrowserExtension, DeviceAsset, DiscoveredUsage, Finding, Passport,
                        SaasConnector, SensorHeartbeat)

_ROOT = Path(__file__).resolve().parents[2]
_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "cyclonedx"
_SCHEMA = json.loads((_FIXTURE / "bom-1.7.schema.json").read_text())
_VALIDATOR = Draft7Validator(_SCHEMA, format_checker=FormatChecker())
_SAMPLE = _FIXTURE / "sample.cdx.json"

NOW = datetime(2026, 11, 30, 19, 0, 0)
SERIAL = "urn:uuid:11111111-2222-4333-8444-555555555555"
_SECRET_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "acme-xy123",
    "sekret",
    "sp-123",
    "wh1",
    "main.ai.payload_logging",
    "dbc-abc.cloud.databricks.com",
)


def _check(doc: dict) -> None:
    errors = sorted(_VALIDATOR.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:12])


def _kinds(doc: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in list(doc.get("components") or []) + list(doc.get("services") or []):
        kind = next((p["value"] for p in item.get("properties") or []
                     if p["name"] == "palivane:inventory"), "")
        out.setdefault(kind, []).append(item["name"])
    return out


def _freeze(db, tid: int) -> None:
    for row in db.query(DiscoveredUsage).filter(DiscoveredUsage.tenant_id == tid):
        row.first_seen = NOW
        row.last_seen = NOW
    for row in db.query(Passport).filter(Passport.tenant_id == tid):
        row.issued_at = NOW
        row.expires_at = NOW + timedelta(hours=1)
        row.revoked_at = None
        row.last_used_at = None
    for row in db.query(SaasConnector).filter(SaasConnector.tenant_id == tid):
        row.last_sync_at = NOW
        row.last_sync_status = "ok"
        row.created_at = NOW
    db.commit()


def _seed(client, db_factory) -> tuple[str, str]:
    """One of every inventory class, with secrets present in the database and absent from the BOM."""
    agent = client.post("/api/agents", json={"name": "deploy-bot", "kind": "service", "role": "release"}).json()
    issued = client.post(f"/api/agents/{agent['id']}/passport", json={
        "ttl_minutes": 60, "servers": ["files"], "tools": ["read_file"],
        "commands": ["git *"], "providers": ["anthropic"], "note": "release day",
    })
    assert issued.status_code == 200, issued.text
    token = issued.json()["token"]

    assert client.post("/api/discovery/ingest", json={"events": [
        {"actor": "erin@acme.com", "destination": "https://claude.ai/chat", "count": 2},
    ]}).status_code == 200
    assert client.post("/api/discovery/oauth-grants", json={"grants": [
        {"app_name": "ChatGPT", "app_id": "client-1", "user": "erin@acme.com",
         "provider": "google", "scopes": ["https://www.googleapis.com/auth/gmail.readonly"]},
    ]}).status_code == 200
    assert client.post("/api/discovery/connectors", json={
        "platform": "snowflake", "label": "prod",
        "credentials": {"account": "acme-xy123", "user": "PALIVANE_RO",
                        "private_key": "-----BEGIN PRIVATE KEY-----\nnot-real\n-----END PRIVATE KEY-----"},
    }).status_code == 200
    assert client.post("/api/discovery/connectors", json={
        "platform": "databricks", "label": "prod",
        "credentials": {"host": "dbc-abc.cloud.databricks.com", "client_id": "sp-123",
                        "client_secret": "sekret", "warehouse_id": "wh1",
                        "inference_table": "main.ai.payload_logging"},
    }).status_code == 200

    db = db_factory()
    tid = db.query(SaasConnector).first().tenant_id
    db.add_all([
        DeviceAsset(tenant_id=tid, device="alice@laptop", actor="alice@acme.com", kind="mcp_server",
                    name="files", version="1.2.0", source="~/.claude.json",
                    extra={"transport": "stdio", "command": "npx", "package": "npm:@acme/files",
                           "sources": ["~/.claude.json"]},
                    first_seen=NOW, last_seen=NOW),
        DeviceAsset(tenant_id=tid, device="alice@laptop", actor="alice@acme.com", kind="agent",
                    name="claude-code", version="2.1.4", first_seen=NOW, last_seen=NOW),
        DeviceAsset(tenant_id=tid, device="alice@laptop", actor="alice@acme.com", kind="skill",
                    name="review-pr", version="0.3.0", first_seen=NOW, last_seen=NOW),
        DeviceAsset(tenant_id=tid, device="alice@laptop", actor="alice@acme.com", kind="plugin",
                    name="docs-writer", first_seen=NOW, last_seen=NOW),
        SensorHeartbeat(tenant_id=tid, actor="alice@acme.com", plane="mcp", tool="",
                        client="palivane-hook", agent="claude-code", agent_version="2.1.4",
                        tools={"read_file": 4, "Bash": 1}, count=5, first_seen=NOW, last_seen=NOW),
        BrowserExtension(tenant_id=tid, device="browser-1", actor="alice@acme.com",
                         ext_id="ofpnmcalabcbjgholdjcjblkibolbppb", name="Monica", version="3.1.0",
                         enabled=True, first_seen=NOW, last_seen=NOW),
        BrowserExtension(tenant_id=tid, device="browser-1", actor="alice@acme.com",
                         ext_id="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", name="Ordinary Adblock",
                         enabled=True, first_seen=NOW, last_seen=NOW),
        Finding(tenant_id=tid, surface="llm_io", channel="anthropic", subject="claude-sonnet-4-5",
                sender="alice@acme.com", content="do not export this prompt", severity="low",
                last_seen=NOW, created_at=NOW),
        Finding(tenant_id=tid, surface="llm_io", channel="anthropic",
                subject="LLM response (claude-sonnet-4-5)", sender="alice@acme.com",
                content="", severity="low", last_seen=NOW, created_at=NOW),
        Finding(tenant_id=tid, surface="llm_io", channel="anthropic", subject="unknown",
                sender="alice@acme.com", content="", severity="low", last_seen=NOW, created_at=NOW),
        Finding(tenant_id=tid, surface="ai_usage", channel="warehouse", subject="Snowflake Cortex COMPLETE",
                sender="analyst@acme.com", content="SSN 078-05-1120", severity="high",
                last_seen=NOW, created_at=NOW),
        Finding(tenant_id=tid, surface="ai_usage", channel="warehouse", subject="Snowflake Cortex SUMMARIZE",
                sender="analyst@acme.com", content="", severity="low", last_seen=NOW, created_at=NOW),
        Finding(tenant_id=tid, surface="ai_usage", channel="warehouse", subject="Databricks model serving",
                sender="", content="sekret in a prompt", severity="low", last_seen=NOW, created_at=NOW),
    ])
    db.commit()
    jti = db.query(Passport).one().jti
    _freeze(db, tid)
    db.close()
    return token, jti


def _bom(db_factory):
    db = db_factory()
    tid = db.query(SaasConnector).first().tenant_id
    doc = build_ai_bom(db, tid, org="acme", sanctioned="", now=NOW, serial=SERIAL)
    db.close()
    return doc


def test_an_empty_inventory_is_a_valid_bom(client, db_factory):
    from app.models import Tenant
    db = db_factory()
    tid = db.query(Tenant).filter(Tenant.slug == "acme").one().id
    doc = build_ai_bom(db, tid, org="acme", now=NOW, serial=SERIAL)
    db.close()
    _check(doc)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == SPEC_VERSION
    assert doc["metadata"]["lifecycles"] == [{"phase": "discovery"}]
    assert "components" not in doc and "services" not in doc
    assert inventory_counts(doc) == {}
    assert doc["compositions"][0]["aggregate"] == "incomplete"


def test_populated_bom_lists_every_class_and_validates(client, db_factory):
    token, jti = _seed(client, db_factory)
    doc = _bom(db_factory)
    _check(doc)
    kinds = _kinds(doc)
    assert kinds["device"] == ["alice@laptop", "browser-1"]
    assert kinds["registered-agent"] == ["deploy-bot"]
    assert kinds["coding-agent"] == ["claude-code"]
    assert "Claude" in kinds["ai-app"] and "ChatGPT" in kinds["ai-app"]
    assert kinds["browser-extension"] == ["Monica"]
    assert "Ordinary Adblock" not in json.dumps(doc)
    assert kinds["mcp-server"] == ["files"]
    assert set(kinds["mcp-tool"]) == {"Bash", "read_file"}
    assert kinds["model"] == ["claude-sonnet-4-5"]
    assert kinds["skill"] == ["review-pr"] and kinds["plugin"] == ["docs-writer"]
    assert any(name.startswith("Capability passport") for name in kinds["passport"])
    assert any("ChatGPT grant" in name for name in kinds["oauth-grant"])
    assert set(kinds["warehouse-ai"]) == {"Snowflake Cortex", "Databricks"}

    text = dumps(doc)
    assert token not in text and jti not in text
    for marker in _SECRET_MARKERS:
        assert marker not in text, marker
    assert "do not export this prompt" not in text
    assert "078-05-1120" not in text

    model = next(c for c in doc["components"] if c["name"] == "claude-sonnet-4-5")
    assert model["type"] == "machine-learning-model"
    assert model["modelCard"]["modelParameters"]["task"] == "text-generation"
    assert model["supplier"]["name"] == "Anthropic"
    assert next(p["value"] for p in model["properties"] if p["name"] == "palivane:findings") == "2"

    passport = next(c for c in doc["components"] if c["type"] == "cryptographic-asset")
    material = passport["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert passport["cryptoProperties"]["assetType"] == "related-crypto-material"
    assert material["type"] == "token" and material["state"] == "active"
    assert "value" not in material

    snow = next(s for s in doc["services"] if s["name"] == "Snowflake Cortex")
    fns = next(p["value"] for p in snow["properties"] if p["name"] == "palivane:functions")
    assert fns == "COMPLETE,SUMMARIZE"
    grant = next(s for s in doc["services"] if s["bom-ref"].startswith("oauth-grant:"))
    assert grant["data"][0]["classification"] == "confidential"
    assert grant["x-trust-boundary"] is True

    root = doc["metadata"]["component"]["bom-ref"]
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert root in deps and grant["bom-ref"] in deps[root]
    assert deps[grant["bom-ref"]] == []


def test_sample_file_is_the_frozen_document(client, db_factory):
    _seed(client, db_factory)
    text = dumps(_bom(db_factory))
    if os.environ.get("UPDATE_AI_BOM_SAMPLE"):
        _SAMPLE.write_text(text)
    assert _SAMPLE.is_file(), "sample missing; run with UPDATE_AI_BOM_SAMPLE=1"
    assert _SAMPLE.read_text() == text
    _check(json.loads(_SAMPLE.read_text()))


def test_download_is_admin_or_auditor_or_a_console_key(client, raw_client, db_factory):
    _seed(client, db_factory)
    r = client.get("/api/export/ai-bom")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    assert "palivane-ai-bom-acme.cdx.json" in r.headers["content-disposition"]
    doc = r.json()
    _check(doc)
    assert doc["specVersion"] == "1.7"

    from app.models import AuditLog
    db = db_factory()
    assert db.query(AuditLog).filter(AuditLog.action == "ai_bom.export").count() == 1

    created = client.post("/api/users", json={
        "email": "audit@acme.com", "password": "password123", "role": "auditor"})
    assert created.status_code == 200, created.text
    tok = raw_client.post("/api/auth/login", json={"email": "audit@acme.com", "password": "password123"}).json()
    aud = raw_client.get("/api/export/ai-bom", headers={"Authorization": f"Bearer {tok['access_token']}"})
    assert aud.status_code == 200, aud.text

    analyst = client.post("/api/users", json={
        "email": "analyst@acme.com", "password": "password123", "role": "analyst"})
    assert analyst.status_code == 200, analyst.text
    atok = raw_client.post("/api/auth/login", json={"email": "analyst@acme.com", "password": "password123"}).json()
    assert raw_client.get("/api/export/ai-bom",
                          headers={"Authorization": f"Bearer {atok['access_token']}"}).status_code == 403
    assert raw_client.get("/api/export/ai-bom").status_code == 401

    read = client.post("/api/apikeys", json={"label": "bom", "scope": "console_read"}).json()["token"]
    keyed = raw_client.get("/api/export/ai-bom", headers={"Authorization": f"Bearer {read}"})
    assert keyed.status_code == 200, keyed.text
    ingest = client.post("/api/apikeys", json={"label": "cap", "scope": "ingest"}).json()["token"]
    assert raw_client.get("/api/export/ai-bom", headers={"Authorization": f"Bearer {ingest}"}).status_code == 401


def test_closeout_appendix_and_evidence_pack_carry_the_same_inventory(client, db_factory):
    _seed(client, db_factory)
    close = client.get("/api/reports/closeout?days=7")
    assert close.status_code == 200, close.text
    appendix = close.json()["ai_bom"]
    assert appendix["spec_version"] == "1.7"
    assert appendix["attachment"] == "ai-bom.cdx.json"
    assert appendix["download"] == "/api/export/ai-bom"
    assert appendix["counts"]["model"] == 1
    assert appendix["counts"]["warehouse-ai"] == 2
    assert "current inventory" in appendix["note"]

    import io
    import zipfile
    pack = client.get("/api/export/evidence?days=7")
    assert pack.status_code == 200, pack.text
    z = zipfile.ZipFile(io.BytesIO(pack.content))
    bom = json.loads(z.read("ai-bom.cdx.json"))
    _check(bom)
    assert _kinds(bom)["warehouse-ai"]
    assert "078-05-1120" not in z.read("ai-bom.cdx.json").decode()
    assert "ai-bom.cdx.json" in z.read("README.txt").decode()


def test_over_cap_is_marked_truncated(client, db_factory):
    from app.models import Tenant
    db = db_factory()
    tid = db.query(Tenant).filter(Tenant.slug == "acme").one().id
    db.add_all([
        DeviceAsset(tenant_id=tid, device=f"host-{i}", actor="a@acme.com", kind="agent",
                    name=f"agent-{i}", first_seen=NOW, last_seen=NOW)
        for i in range(2001)
    ])
    db.commit()
    doc = build_ai_bom(db, tid, org="acme", now=NOW, serial=SERIAL)
    db.close()
    _check(doc)
    truncated = next(p["value"] for p in doc["metadata"]["component"]["properties"]
                     if p["name"] == "palivane:truncated")
    assert "coding-agent" in truncated
    assert inventory_counts(doc)["coding-agent"] == 2000


def _load_cli():
    spec = importlib.util.spec_from_loader(
        "pv_ai_bom_cli", SourceFileLoader("pv_ai_bom_cli", str(_ROOT / "cli" / "palivane-ai-bom")))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_cli_writes_the_document_and_refuses_a_missing_key(tmp_path, monkeypatch):
    mod = _load_cli()
    monkeypatch.delenv("PALIVANE_READ_TOKEN", raising=False)
    monkeypatch.delenv("PALIVANE_TOKEN", raising=False)
    monkeypatch.setattr(mod, "_settings_env", lambda path="": {})
    assert mod.main([]) == 2

    monkeypatch.setenv("PALIVANE_READ_TOKEN", "ak_test")
    body = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7"}) + "\n"
    monkeypatch.setattr(mod, "fetch", lambda url, token, timeout=60.0: (200, body, "palivane-ai-bom-acme.cdx.json"))
    dest = tmp_path / "out.cdx.json"
    assert mod.main(["-o", str(dest)]) == 0
    assert json.loads(dest.read_text())["specVersion"] == "1.7"

    monkeypatch.setattr(mod, "fetch", lambda url, token, timeout=60.0: (401, '{"detail":"bad key"}', ""))
    assert mod.main([]) == 1
