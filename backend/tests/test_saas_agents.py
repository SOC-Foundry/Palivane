"""SaaS-built agent inventory. Mocked admin APIs only: nothing here can reach a
live Microsoft, Salesforce, or ChatGPT tenant."""

from __future__ import annotations

import importlib.util
import urllib.parse
from pathlib import Path

import pytest

from app import saas_agents as sa
from app import saas_connectors as sc
from app.detectors.base import AnalysisInput, Surface
from app.detectors.saas_agent import TITLE, SaasAgentDetector, agent_is_risky

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "connector_smoke.py"
_spec = importlib.util.spec_from_file_location("connector_smoke_agents", _SCRIPT)
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)

_MS = {"tenant_id": "t1", "client_id": "app", "client_secret": "s3cret",
       "environment_url": "https://org.crm.dynamics.com"}
_SF = {"instance_url": "https://acme.my.salesforce.com", "client_id": "cid",
       "client_secret": "s3cret"}

_BOT = "0Xx000000000001AAA"
_BOT_READ = "0Xx000000000002AAA"
_BOT_IDLE = "0Xx000000000003AAA"
_VER = "0Hv000000000001AAA"
_PLAN = "0Pa000000000001AAA"
_USER = "005000000000001AAA"
_PSET = "0PS000000000001AAA"


def test_classify_access_splits_operation_names():
    assert sa.classify_access("CreateItem") == "write"
    assert sa.classify_access("GetItems") == "read"
    assert sa.classify_access("Create Record") == "write"
    assert sa.classify_access("Query Records") == "read"
    assert sa.classify_access("Send Email") == "write"
    assert sa.classify_access("Identify Record by Name") == "unknown"


def test_dataverse_url_rejects_anything_that_is_not_an_instance():
    with pytest.raises(sc.ConnectorError, match="instance URL"):
        sa.fetch_copilot_studio({**_MS, "environment_url": "http://169.254.169.254"})
    with pytest.raises(sc.ConnectorError, match="instance URL"):
        sa.fetch_copilot_studio({**_MS, "environment_url": "https://org.crm.dynamics.com/api"})
    with pytest.raises(sc.ConnectorError, match="dynamics.com"):
        sa.fetch_copilot_studio({**_MS, "environment_url": "https://example.com"})


def _copilot_http(pages):
    def fake(url, **kw):
        pages.append(url)
        if "login.microsoftonline.com" in url:
            return {"access_token": "at"}
        if "/bots?" in url:
            return {"value": [
                {"botid": "bot-write", "name": "Expense Helper", "accesscontrolpolicy": 0,
                 "authenticationmode": 1, "componentstate": 0,
                 "owninguser": {"internalemailaddress": "alice@contoso.com"}},
                {"botid": "bot-group", "name": "Team Helper", "accesscontrolpolicy": 2,
                 "authenticationmode": 2, "componentstate": 0,
                 "owninguser": {"internalemailaddress": "bob@contoso.com"}},
                {"botid": "bot-draft", "name": "Draft Helper", "accesscontrolpolicy": 0,
                 "authenticationmode": 1, "componentstate": 1,
                 "owninguser": {"internalemailaddress": "alice@contoso.com"}},
                {"botid": "bot-read", "name": "Reader", "accesscontrolpolicy": 0,
                 "authenticationmode": 2, "componentstate": 0,
                 "owninguser": {"internalemailaddress": "cara@contoso.com"}},
                {"botid": "bot-dead", "name": "Gone", "componentstate": 2},
            ]}
        if "/botcomponents?" in url:
            def comp(parent, op, kind=9):
                return {"name": op or "Finance site", "componenttype": kind,
                        "componentstate": 0, "_parentbotid_value": parent,
                        "data": f'operationId: "{op}"' if op else "",
                        "content": "https://contoso.sharepoint.com/sites/Finance" if kind == 16 else "",
                        "botcomponent_connectionreference": (
                            [{"connectionreferenceid": "cr1"}] if op else [])}
            return {"value": [
                comp("bot-write", "CreateItem"),
                comp("bot-write", "", 16),
                comp("bot-group", "PostMessage"),
                comp("bot-draft", "DeleteItem"),
                comp("bot-read", "GetItems"),
            ]}
        if "/connectionreferences?" in url:
            return {"value": [{
                "connectionreferenceid": "cr1",
                "connectionreferencedisplayname": "SharePoint",
                "connectionreferencelogicalname": "cr_sharepoint",
                "connectorid": "shared_sharepointonline",
                "owninguser": {"internalemailaddress": "alice@contoso.com"},
            }]}
        raise AssertionError(url)
    return fake


def test_copilot_studio_inventories_and_flags_only_the_org_wide_writer(client, monkeypatch):
    seen = []
    monkeypatch.setattr(sc, "_http_json", _copilot_http(seen))
    row = client.post("/api/discovery/connectors", json={
        "platform": "copilot_studio", "label": "prod", "credentials": _MS}).json()
    out = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert out.status_code == 200, out.text
    body = out.json()
    assert body["agents"] == 4 and body["risky"] == 1 and body["findings"] == 1
    assert not any("api.bap.microsoft.com" in u for u in seen)
    inv = client.get("/api/discovery/inventory").json()
    assert inv["summary"]["saas_agents"] == 4
    assert inv["summary"]["risky_saas_agents"] == 1
    by_name = {a["name"]: a for a in inv["saas_agents"]}
    assert "Gone" not in by_name
    expense = by_name["Expense Helper"]
    assert expense["owner"] == "alice@contoso.com"
    assert expense["audience"] == "org" and expense["risky"] is True
    assert expense["environment"] == "org.crm.dynamics.com"
    kinds = {c["kind"] for c in expense["connections"]}
    assert {"connector", "action", "knowledge"} <= kinds
    sharepoint = next(c for c in expense["connections"] if c["kind"] == "connector")
    assert sharepoint["access"] == "write"
    assert expense["permissions"][0]["principal"] == "alice@contoso.com"
    assert by_name["Team Helper"]["risky"] is False
    assert by_name["Draft Helper"]["risky"] is False
    assert by_name["Reader"]["risky"] is False
    findings = client.get("/api/findings?surface=saas_agent").json()["findings"]
    assert len(findings) == 1
    assert findings[0]["sender"] == "alice@contoso.com"
    assert findings[0]["subject"] == "Expense Helper"
    assert any(s["title"] == TITLE for s in findings[0]["top_signals"])

    again = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert again.status_code == 200
    folded = client.get("/api/findings?surface=saas_agent").json()["findings"]
    assert len(folded) == 1 and folded[0]["seen_count"] == 2


def test_copilot_studio_lists_environments_when_no_url_is_pasted(monkeypatch):
    bodies = []

    def fake(url, **kw):
        bodies.append(urllib.parse.unquote((kw.get("data") or b"").decode()))
        if "login.microsoftonline.com" in url:
            return {"access_token": "at"}
        if "api.bap.microsoft.com" in url:
            return {"value": [{"properties": {
                "displayName": "Contoso", "databaseType": "CommonDataService",
                "linkedEnvironmentMetadata": {
                    "instanceUrl": "https://org.crm.dynamics.com/",
                    "instanceState": "Ready"}}}]}
        return {"value": []}

    monkeypatch.setattr(sc, "_http_json", fake)
    fetched = sa.fetch_copilot_studio(
        {"tenant_id": "t1", "client_id": "app", "client_secret": "s3cret"})
    assert fetched["agents"] == []
    assert fetched["environments"] == ["Contoso (org.crm.dynamics.com)"]
    assert any("api.bap.microsoft.com/.default" in b for b in bodies)
    assert any("org.crm.dynamics.com/.default" in b for b in bodies)


def test_copilot_studio_does_not_wipe_inventory_when_dataverse_refuses(client, monkeypatch):
    def fake(url, **kw):
        if "login.microsoftonline.com" in url:
            return {"access_token": "at"}
        raise sc.ConnectorError("HTTP 403 from org.crm.dynamics.com: missing prvReadbot")
    monkeypatch.setattr(sc, "_http_json", fake)
    row = client.post("/api/discovery/connectors", json={
        "platform": "copilot_studio", "label": "prod", "credentials": _MS}).json()
    out = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert out.status_code == 502
    assert "prvReadbot" in out.json()["detail"]


def _sf_http(fail_actions=False):
    def fake(url, **kw):
        if url.endswith("/services/oauth2/token"):
            return {"access_token": "at", "instance_url": "https://acme.my.salesforce.com"}
        if fail_actions and "GenAiFunctionDefinition" in url:
            raise sc.ConnectorError("HTTP 400 from acme.my.salesforce.com: "
                                    "sObject type 'GenAiFunctionDefinition' is not supported")
        def records(rows):
            return {"done": True, "records": rows}
        if "FROM+BotDefinition" in url or "FROM%20BotDefinition" in url:
            return records([
                {"Id": _BOT, "MasterLabel": "Service Agent", "DeveloperName": "Service_Agent",
                 "Type": "InternalCopilot", "AgentType": "AgentforceEmployeeAgent",
                 "BotUserId": _USER,
                 "BotUser": {"Username": "agent@acme.com", "Name": "Agent User",
                             "Profile": {"Name": "Standard User"}},
                 "CreatedBy": {"Username": "maker@acme.com", "Name": "Maker"}},
                {"Id": _BOT_READ, "MasterLabel": "Lookup Agent", "Type": "ExternalCopilot",
                 "BotUserId": _USER,
                 "BotUser": {"Username": "agent@acme.com", "Profile": {"Name": "Standard User"}},
                 "CreatedBy": {"Username": "maker@acme.com"}},
                {"Id": _BOT_IDLE, "MasterLabel": "Draft Agent", "Type": "InternalCopilot",
                 "BotUserId": _USER,
                 "BotUser": {"Username": "agent@acme.com", "Profile": {"Name": "Standard User"}},
                 "CreatedBy": {"Username": "maker@acme.com"}},
                {"Id": "0Xx000000000009AAA", "MasterLabel": "Classic Bot", "Type": "Bot",
                 "AgentType": None, "CreatedBy": {"Username": "maker@acme.com"}},
            ])
        if "FROM+BotVersion" in url:
            return records([
                {"Id": _VER, "BotDefinitionId": _BOT, "Status": "Active", "VersionNumber": 1},
                {"Id": "0Hv000000000002AAA", "BotDefinitionId": _BOT_READ,
                 "Status": "Active", "VersionNumber": 1},
                {"Id": "0Hv000000000003AAA", "BotDefinitionId": _BOT_IDLE,
                 "Status": "Inactive", "VersionNumber": 1},
            ])
        if "FROM+GenAiPlannerDefinition" in url:
            return records([
                {"Id": _PLAN, "DeveloperName": "Service_Planner", "LinkedBotVersionId": _VER},
                {"Id": "0Pa000000000002AAA", "LinkedBotVersionId": "0Hv000000000002AAA"},
            ])
        if "FROM+GenAiPluginDefinition" in url:
            return records([
                {"Id": "0Gp000000000001AAA", "MasterLabel": "Cases", "PlannerId": _PLAN},
            ])
        if "FROM+GenAiFunctionDefinition" in url:
            return records([
                {"Id": "0Gf000000000001AAA", "MasterLabel": "Create Record",
                 "DeveloperName": "Create_Record", "InvocationTarget": "CreateRecord",
                 "InvocationTargetType": "standardInvocableAction", "PlannerId": _PLAN},
                {"Id": "0Gf000000000002AAA", "MasterLabel": "Query Records",
                 "DeveloperName": "Query_Records", "InvocationTarget": "QueryRecords",
                 "PlannerId": "0Pa000000000002AAA"},
            ])
        if "FROM+PermissionSetAssignment" in url:
            return records([{
                "AssigneeId": _USER, "PermissionSetId": _PSET,
                "PermissionSet": {"Label": "Case Manager", "Name": "Case_Manager",
                                  "IsOwnedByProfile": False},
            }])
        if "FROM+ObjectPermissions" in url:
            return records([{
                "ParentId": _PSET, "SobjectType": "Case",
                "PermissionsCreate": True, "PermissionsEdit": True, "PermissionsDelete": False,
            }])
        raise AssertionError(url)
    return fake


def test_agentforce_records_the_maker_the_action_and_the_agent_user(client, monkeypatch):
    monkeypatch.setattr(sc, "_http_json", _sf_http())
    row = client.post("/api/discovery/connectors", json={
        "platform": "agentforce", "label": "prod", "credentials": _SF}).json()
    out = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert out.status_code == 200, out.text
    assert out.json()["agents"] == 3 and out.json()["risky"] == 1
    inv = client.get("/api/discovery/inventory").json()
    by_name = {a["name"]: a for a in inv["saas_agents"]}
    assert "Classic Bot" not in by_name
    agent = by_name["Service Agent"]
    assert agent["owner"] == "maker@acme.com"
    assert agent["audience"] == "org" and agent["status"] == "active" and agent["risky"] is True
    assert any(c["name"] == "Create Record" and c["access"] == "write" for c in agent["connections"])
    assert any(c["kind"] == "topic" and c["name"] == "Cases" for c in agent["connections"])
    grants = " ".join(agent["permissions"][0]["grants"])
    assert agent["permissions"][0]["principal"] == "agent@acme.com"
    assert "Standard User" in grants and "Case Manager" in grants and "Case (create, edit)" in grants
    assert by_name["Lookup Agent"]["audience"] == "external" and by_name["Lookup Agent"]["risky"] is False
    assert by_name["Draft Agent"]["status"] == "inactive" and by_name["Draft Agent"]["risky"] is False
    findings = client.get("/api/findings?surface=saas_agent").json()["findings"]
    assert len(findings) == 1 and findings[0]["subject"] == "Service Agent"


def test_agentforce_keeps_the_agent_when_actions_cannot_be_read(client, monkeypatch):
    monkeypatch.setattr(sc, "_http_json", _sf_http(fail_actions=True))
    row = client.post("/api/discovery/connectors", json={
        "platform": "agentforce", "label": "prod", "credentials": _SF}).json()
    out = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert out.status_code == 200, out.text
    assert out.json()["agents"] == 3 and out.json()["risky"] == 0
    assert any("Actions" in w for w in out.json()["warnings"])
    names = {a["name"] for a in client.get("/api/discovery/inventory").json()["saas_agents"]}
    assert "Service Agent" in names
    assert client.get("/api/findings?surface=saas_agent").json()["findings"] == []


def test_a_removed_agent_leaves_the_inventory_and_the_finding_stays(client, monkeypatch):
    monkeypatch.setattr(sc, "_http_json", _sf_http())
    row = client.post("/api/discovery/connectors", json={
        "platform": "agentforce", "label": "prod", "credentials": _SF}).json()
    assert client.post(f"/api/discovery/connectors/{row['id']}/sync").status_code == 200

    def only_the_reader(url, **kw):
        if url.endswith("/services/oauth2/token"):
            return {"access_token": "at", "instance_url": "https://acme.my.salesforce.com"}
        if "FROM+BotDefinition" in url:
            return {"done": True, "records": [{
                "Id": _BOT_READ, "MasterLabel": "Lookup Agent", "Type": "ExternalCopilot",
                "BotUserId": _USER,
                "BotUser": {"Username": "agent@acme.com", "Profile": {"Name": "Standard User"}},
                "CreatedBy": {"Username": "maker@acme.com"}}]}
        if "FROM+BotVersion" in url:
            return {"done": True, "records": [
                {"Id": "0Hv000000000002AAA", "BotDefinitionId": _BOT_READ, "Status": "Active"}]}
        return {"done": True, "records": []}

    monkeypatch.setattr(sc, "_http_json", only_the_reader)
    second = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert second.status_code == 200, second.text
    assert second.json()["removed"] >= 1
    names = {a["name"] for a in client.get("/api/discovery/inventory").json()["saas_agents"]}
    assert names == {"Lookup Agent"}
    assert len(client.get("/api/findings?surface=saas_agent").json()["findings"]) == 1


def test_chatgpt_enterprise_does_not_call_an_api(client, monkeypatch):
    def boom(url, **kw):
        raise AssertionError(f"called the network: {url}")
    monkeypatch.setattr(sc, "_http_json", boom)
    with pytest.raises(sc.ConnectorError, match="custom GPTs"):
        sa.fetch_chatgpt_enterprise({})
    assert sc.PLATFORMS["chatgpt_enterprise"]["manual_only"] is True
    row = client.post("/api/discovery/connectors", json={
        "platform": "chatgpt_enterprise", "credentials": {}}).json()
    out = client.post(f"/api/discovery/connectors/{row['id']}/sync")
    assert out.status_code == 502
    assert "custom GPTs" in out.json()["detail"]
    assert "not been validated" in out.json()["detail"]


def test_detector_matches_the_inventory_rule():
    risky = {"audience": "org", "status": "published", "name": "Helper", "owner": "a@b.c",
             "platform": "copilot_studio", "external_id": "1",
             "connections": [{"name": "SharePoint", "access": "write"}],
             "permissions": [{"principal": "a@b.c"}]}
    assert agent_is_risky(risky) is True
    signals = SaasAgentDetector().analyze(AnalysisInput(
        content="x", surface=Surface.SAAS_AGENT, metadata={"saas_agent": risky}))
    assert len(signals) == 1 and signals[0].title == TITLE
    assert signals[0].check == "saas_agent_sharing"
    safe = {**risky, "audience": "group"}
    assert agent_is_risky(safe) is False
    assert SaasAgentDetector().analyze(AnalysisInput(
        content="x", surface=Surface.SAAS_AGENT, metadata={"saas_agent": safe})) == []


def test_smoke_skips_platforms_that_are_not_grant_fetchers(capsys):
    assert smoke.run(["--platform", "copilot_studio"]) == 0
    out = capsys.readouterr().out
    assert "SMOKE: SKIP" in out and "not been validated" in out
    assert smoke.run(["--platform", "chatgpt_enterprise"]) == 0
    out = capsys.readouterr().out
    assert "SMOKE: SKIP" in out and "custom GPTs" in out
