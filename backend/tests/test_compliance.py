"""Compliance-framework mapping + the /api/compliance/report export."""

from __future__ import annotations

import json

from app.policies import (CATALOG, FRAMEWORK_LABELS, FRAMEWORK_MAP, FRAMEWORK_SOURCES,
                          VALID_KEYS, compliance_report, frameworks_for)


def test_every_check_is_mapped_and_uses_known_codes():
    # every catalog check has a mapping (the module-level assert also guards this)
    assert set(FRAMEWORK_MAP) == VALID_KEYS
    for key in VALID_KEYS:
        fw = frameworks_for(key)
        assert fw, f"{key} has no framework mapping"
        for family, codes in fw.items():
            known = FRAMEWORK_LABELS[family]          # KeyError if the family is bogus
            for code in codes:
                assert code in known, f"{key}: unknown {family} code {code}"


def test_catalog_endpoint_carries_frameworks(client):
    cat = client.get("/api/policies").json()
    pi = next(c for c in cat["checks"] if c["key"] == "prompt_injection")
    assert pi["frameworks"]["owasp_llm"] == ["LLM01"]
    assert "AML.T0051" in pi["frameworks"]["mitre_atlas"]
    assert "A.6.2.6" in pi["frameworks"]["iso_42001"]


def _control(report, family, code):
    fw = next(f for f in report["frameworks"] if f["framework"] == family)
    return next(c for c in fw["controls"] if c["code"] == code)


def test_report_marks_enabled_control_covered_and_disabled_as_gap(client):
    # LLM08 (Hidden Context Exposure, 2026; LLM07 System Prompt Leakage in 2025) is mapped by
    # exactly one check (data_exfiltration), so disabling that check turns the control
    # covered -> gap. A control with several mapped checks (e.g. LLM01) would stay covered
    # until they're all off — that's the point.
    llm08 = _control(client.get("/api/compliance/report").json(), "owasp_llm", "LLM08")
    assert llm08["checks"] == ["data_exfiltration"] and llm08["status"] == "covered"

    assert client.patch("/api/tenant", json={"disabled_checks": ["data_exfiltration"]}).status_code == 200
    llm08b = _control(client.get("/api/compliance/report").json(), "owasp_llm", "LLM08")
    assert llm08b["status"] == "gap" and llm08b["enabled_checks"] == []
    assert "data_exfiltration" in llm08b["checks"]          # still mapped, just off


def test_report_has_all_six_frameworks_and_counts(client):
    r = client.get("/api/compliance/report").json()
    families = {f["framework"] for f in r["frameworks"]}
    assert families == {"owasp_llm", "owasp_agentic", "nist_ai_rmf", "eu_ai_act",
                        "iso_42001", "mitre_atlas"}
    for f in r["frameworks"]:
        assert f["covered"] <= f["mapped"] <= f["total"]
        assert f["source"]
    assert r["checks_enabled"] == len(CATALOG)     # default: all on


def test_iso_42001_is_annex_a_and_atlas_is_the_2026_11_subset():
    """ISO/IEC 42001:2023 Annex A Table A.1 is 38 controls. ATLAS labels are the
    techniques the checks address in content release 2026.11, including agent tool
    poisoning (AML.T0110) and its definition sub-technique, and not the two
    sub-techniques the tool-poisoning check does not read."""
    iso = FRAMEWORK_LABELS["iso_42001"]
    assert len(iso) == 38
    assert iso["A.2.2"] == "AI policy"
    assert iso["A.6.2.6"] == "AI system operation and monitoring"
    assert iso["A.6.2.8"] == "AI system recording of event logs"
    assert iso["A.7.5"] == "Data provenance"
    assert iso["A.10.4"] == "Customers"
    # The objective numbers (A.2, A.6.1, …) are not controls; every id is a control.
    assert all(code.count(".") >= 1 and not code.endswith(".") for code in iso)

    atlas = FRAMEWORK_LABELS["mitre_atlas"]
    assert atlas["AML.T0110"] == "AI Agent Tool Poisoning"
    assert atlas["AML.T0110.000"] == "AI Agent Tool Poisoning: Definition and Instructions"
    assert "AML.T0110.001" not in atlas and "AML.T0110.002" not in atlas
    poison = frameworks_for("tool_poisoning")["mitre_atlas"]
    assert poison == ["AML.T0110", "AML.T0110.000"]
    # Data leaving for an external AI tool is not an ATLAS disclosure technique.
    for key in ("secret_leak", "pii_exposure", "phi_exposure", "source_code_leak",
                "confidential_data", "unsanctioned_ai"):
        assert "mitre_atlas" not in frameworks_for(key), key
    assert "2026.11" in FRAMEWORK_SOURCES["mitre_atlas"]
    assert "ISO/IEC 42001:2023" in FRAMEWORK_SOURCES["iso_42001"]


def test_report_csv_includes_iso_and_atlas(client):
    body = client.get("/api/compliance/report?format=csv").text
    assert "iso_42001" in body and "A.6.2.6" in body
    assert "mitre_atlas" in body and "AML.T0110" in body
    assert "AI Agent Tool Poisoning" in body


def test_report_csv_export(client):
    r = client.get("/api/compliance/report?format=csv")
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    body = r.text
    assert "framework,control,control_name,status" in body.splitlines()[0]
    assert "LLM01" in body and "Prompt Injection" in body


def _control_pack(pack, family, code):
    return next(c for c in pack["controls"] if c["framework"] == family and c["code"] == code)


def _evidence(control, source):
    return next(e for e in control["evidence"] if e["source"] == source)


def test_evidence_pack_records_findings_attestations_and_the_window(client, db_factory):
    """A finding counts toward the controls its check maps to, inside the date range.
    A commit attestation is the evidence for the provenance and event-log controls.
    Content never leaves with the pack."""
    from datetime import datetime, timedelta, timezone
    from app.models import CommitAttestation, Finding, Tenant

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db = db_factory()
    tid = db.query(Tenant).filter(Tenant.slug == "acme").one().id
    secret = "AKIAEVIDENCEPACKSHOULDNOTLEAK"
    db.add(Finding(
        tenant_id=tid, sender="ada@acme.com", surface="mcp", channel="mcp",
        content=secret,
        signals=[{"category": "tool_poisoning", "title": "Injected preamble", "weight": 1,
                  "evidence": secret}],
        severity="high", status="open", last_seen=now, created_at=now,
    ))
    db.add(Finding(
        tenant_id=tid, sender="ada@acme.com", surface="llm_io", channel="gateway",
        content=secret,
        signals=[{"category": "prompt_injection", "check": "prompt_injection_ml",
                  "title": "Prompt injection", "weight": 1}],
        severity="high", status="open", last_seen=now - timedelta(days=2), created_at=now,
    ))
    # Outside the 7-day window: present in the table, absent from the pack.
    db.add(Finding(
        tenant_id=tid, sender="old@acme.com", surface="mcp", channel="mcp",
        signals=[{"category": "tool_poisoning", "title": "old", "weight": 1}],
        severity="high", status="open",
        last_seen=now - timedelta(days=40), created_at=now - timedelta(days=40),
    ))
    db.add(CommitAttestation(
        tenant_id=tid, sha="a" * 40, repo="acme/app", actor="ada@acme.com",
        agent="claude-code", findings=1, finding_ids=[1], blocked=0, tool_calls=4,
        window_start=now - timedelta(hours=2), window_end=now, created_at=now, token="hmac",
    ))
    db.add(CommitAttestation(
        tenant_id=tid, sha="b" * 40, repo="acme/old", actor="ada@acme.com",
        agent="claude-code", created_at=now - timedelta(days=40), token="hmac",
    ))
    db.commit()
    db.close()

    pack = client.get("/api/compliance/evidence?days=7").json()
    blob = json.dumps(pack)
    assert secret not in blob and "hmac" not in blob
    assert pack["date_range"]["days"] == 7 and pack["date_range"]["timezone"] == "UTC"
    assert pack["sources"]["findings"]["count"] == 2
    assert pack["sources"]["commit_attestations"]["count"] == 1
    assert pack["sources"]["commit_attestations"]["commits"][0]["sha"] == "a" * 40
    assert pack["sources"]["closeout"]["report"]["days"] == 7
    assert "iso_42001" in pack["citations"] and "2026.11" in pack["citations"]["mitre_atlas"]

    poison = _control_pack(pack, "mitre_atlas", "AML.T0110")
    assert poison["policy_status"] == "covered"
    ev = _evidence(poison, "findings")
    assert ev["count"] == 1 and ev["by_check"] == {"tool_poisoning": 1}
    assert ev["finding_ids"]

    # A detector sub-key follows its category, the same way the policy filter does.
    injection = _control_pack(pack, "mitre_atlas", "AML.T0051")
    assert _evidence(injection, "findings")["by_check"] == {"prompt_injection": 1}
    # Jailbreak shares no check with either finding.
    jailbreak = _control_pack(pack, "mitre_atlas", "AML.T0054")
    assert _evidence(jailbreak, "findings")["count"] == 0

    logs = _control_pack(pack, "iso_42001", "A.6.2.8")
    assert logs["policy_status"] == "not_mapped"  # no detection check is the log
    assert _evidence(logs, "findings")["count"] == 2
    assert _evidence(logs, "commit_attestations")["count"] == 1
    provenance = _control_pack(pack, "iso_42001", "A.7.5")
    assert _evidence(provenance, "commit_attestations")["commits"][0]["repo"] == "acme/app"
    # A control with nothing recorded and no mapped check stays an empty row.
    customers = _control_pack(pack, "iso_42001", "A.10.4")
    assert customers["policy_status"] == "not_mapped" and customers["evidence"] == []


def test_evidence_pack_keeps_recorded_findings_when_the_check_is_disabled(client, db_factory):
    from datetime import datetime, timezone
    from app.models import Finding, Tenant

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db = db_factory()
    tid = db.query(Tenant).filter(Tenant.slug == "acme").one().id
    db.add(Finding(
        tenant_id=tid, sender="ada@acme.com", surface="llm_io", channel="gateway",
        signals=[{"category": "data_exfiltration", "title": "System prompt", "weight": 1}],
        severity="high", status="open", last_seen=now, created_at=now,
    ))
    db.commit()
    db.close()
    assert client.patch("/api/tenant", json={"disabled_checks": ["data_exfiltration"]}).status_code == 200
    pack = client.get("/api/compliance/evidence?days=7").json()
    llm08 = _control_pack(pack, "owasp_llm", "LLM08")
    assert llm08["policy_status"] == "gap" and llm08["enabled_checks"] == []
    assert _evidence(llm08, "findings")["count"] == 1


def test_evidence_pack_csv_and_access(client, db_factory):
    r = client.get("/api/compliance/evidence?format=csv&days=30")
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    assert "palivane-evidence.csv" in r.headers["content-disposition"]
    header = r.text.splitlines()[0]
    assert header == ("framework,control,control_name,policy_status,date_start,date_end,"
                      "evidence_source,recorded,count")
    assert "AML.T0110" in r.text and "A.6.2.8" in r.text
    assert "No findings" in r.text or "findings recorded" in r.text

    from app import users as users_cli
    db = db_factory()
    users_cli.create_user(db, "acme", "analyst@acme.com", "password123", "analyst")
    users_cli.create_user(db, "acme", "audit@acme.com", "password123", "auditor")
    db.close()
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    tok = c.post("/api/auth/login", json={"email": "analyst@acme.com",
                                          "password": "password123"}).json()["access_token"]
    c.headers.update({"Authorization": f"Bearer {tok}"})
    assert c.get("/api/compliance/evidence").status_code == 403
    tok = c.post("/api/auth/login", json={"email": "audit@acme.com",
                                          "password": "password123"}).json()["access_token"]
    c.headers.update({"Authorization": f"Bearer {tok}"})
    assert c.get("/api/compliance/evidence?days=7").status_code == 200


def test_report_is_admin_only(client, db_factory):
    from app import users as users_cli
    db = db_factory()
    users_cli.create_user(db, "acme", "analyst@acme.com", "password123", "analyst")
    db.close()
    from fastapi.testclient import TestClient
    from app.main import app
    c = TestClient(app)
    tok = c.post("/api/auth/login", json={"email": "analyst@acme.com",
                                          "password": "password123"}).json()["access_token"]
    c.headers.update({"Authorization": f"Bearer {tok}"})
    assert c.get("/api/compliance/report").status_code == 403
