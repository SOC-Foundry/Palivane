"""Toxic flow: untrusted content + private data + an outbound channel, scored before it runs.

The combination is taken from observed tool calls and from live passport scopes. A role's
allow-list is declared config and does not count. The finding names the smallest passport
cut that drops one of the three legs.
"""
from __future__ import annotations

from app.policies import frameworks_for
from app.session_correlation import stages_in
from app.toxic_flow import analyze, command_legs, server_legs, tool_legs

UA = "palivane-hook/1.3.4 (claude-code/2.1.4)"


def _on(monkeypatch):
    monkeypatch.setattr("app.config.settings.toxic_flow", True)


def test_legs_of_tools_commands_and_servers():
    assert tool_legs("WebFetch") == frozenset({"untrusted"})
    assert tool_legs("read_file") == frozenset({"private"})
    assert "private" in tool_legs("read_*")
    assert tool_legs("*") == frozenset()
    assert tool_legs("bash") == frozenset()
    assert command_legs("curl *") == frozenset({"untrusted", "exfil"})
    assert command_legs("git *") == frozenset()
    assert command_legs("npm test") == frozenset()
    assert command_legs("cat") == frozenset({"private"})
    assert server_legs("slack") == frozenset({"untrusted", "exfil"})
    assert server_legs("files-mcp") == frozenset({"private"})
    assert server_legs("*") == frozenset()


def test_check_maps_to_asi02_and_asi03():
    assert {"ASI02", "ASI03"} <= set(frameworks_for("toxic_flow")["owasp_agentic"])


def test_toxic_flow_does_not_join_a_session_chain():
    assert stages_in([{"category": "toxic_flow", "weight": 0.9, "confidence": 0.92}]) == set()


def test_passport_is_scored_before_any_call_and_the_cut_is_the_outbound_command():
    flow = analyze([], [{"id": 4, "scope": {
        "tools": ["WebFetch", "read_file"], "commands": ["curl *"], "servers": []}}])
    assert flow["severity"] == "high" and flow["exercised"] is False
    assert flow["cut"]["leg"] == "exfil"
    assert flow["cut"]["edits"] == [{
        "action": "remove", "dimension": "commands", "pattern": "curl *", "passport_id": 4}]
    assert "curl *" in flow["cut"]["summary"]


def test_a_smaller_leg_wins_over_the_exfil_preference():
    # Two outbound tools and one untrusted tool: dropping the single untrusted tool is smaller.
    flow = analyze([], [{"id": 1, "scope": {
        "tools": ["webfetch", "send_email", "post_message", "read_file"], "commands": []}}])
    assert flow["cut"]["leg"] == "untrusted"
    assert [e["pattern"] for e in flow["cut"]["edits"]] == ["webfetch"]


def test_tie_breaks_toward_the_outbound_channel():
    flow = analyze([], [{"id": 1, "scope": {
        "tools": ["webfetch", "read_file", "send_email"], "commands": []}}])
    assert flow["cut"]["leg"] == "exfil"
    assert flow["cut"]["edits"][0]["pattern"] == "send_email"


def test_an_unrestricted_shell_is_the_trifecta_before_it_runs():
    flow = analyze([], [{"id": 7, "scope": {"tools": ["Bash"], "commands": [], "servers": []}}])
    assert flow["severity"] == "high"
    assert set(flow["legs"]) == {"untrusted", "private", "exfil"}
    edit = flow["cut"]["edits"][0]
    assert edit["action"] == "restrict" and edit["pattern"] == "*"
    assert "empty command list" in flow["cut"]["summary"]
    # The suggested scope must not itself be an open shell.
    assert analyze([], [{"id": 1, "scope": flow["cut"]["suggested_scope"]}]) is None


def test_a_star_and_local_git_are_not_a_toxic_flow():
    assert analyze([], [{"id": 1, "scope": {"tools": ["*"], "commands": [], "servers": []}}]) is None
    assert analyze([], [{"id": 1, "scope": {
        "tools": ["webfetch", "read_file", "bash"],
        "commands": ["git *", "npm test"], "servers": ["files-mcp"]}}]) is None


def test_slack_and_files_servers_are_toxic_and_the_cut_drops_slack():
    flow = analyze([], [{"id": 3, "scope": {"servers": ["slack", "files-mcp"], "tools": [], "commands": []}}])
    assert flow["cut"]["leg"] == "exfil"
    assert flow["cut"]["edits"][0]["pattern"] == "slack"


def test_observed_use_without_a_passport_and_the_suggested_scope_is_not_toxic():
    obs = [
        {"tool": "WebFetch", "server": "", "heads": [], "sensitive": False},
        {"tool": "Read", "server": "", "heads": [], "sensitive": False},
        {"tool": "Bash", "server": "", "heads": ["curl"], "sensitive": False},
    ]
    flow = analyze(obs, [])
    assert flow["exercised"] is True and flow["severity"] == "critical"
    assert flow["cut"]["leg"] == "exfil"
    assert flow["cut"]["edits"][0]["pattern"] == "curl"
    assert analyze(obs, [{"id": 1, "scope": flow["cut"]["suggested_scope"]}]) is None


def test_a_command_the_passport_denies_does_not_count():
    obs = [{"tool": "bash", "server": "", "heads": ["curl"], "sensitive": False}]
    scope = {"tools": ["bash", "webfetch", "read_file"], "commands": ["git *"], "servers": []}
    assert analyze(obs, [{"id": 1, "scope": scope}]) is None


def test_a_sensitive_path_supplies_the_private_leg():
    obs = [
        {"tool": "webfetch", "server": "", "heads": [], "sensitive": False},
        {"tool": "bash", "server": "", "heads": ["curl"], "sensitive": True},
    ]
    flow = analyze(obs, [])
    assert flow["exercised"] is True
    assert any("sensitive path" in label for label in flow["legs"]["private"])


def _agent(client, name="triage-bot"):
    return client.post("/api/agents", json={"name": name, "kind": "service"}).json()


def test_issuing_a_toxic_passport_records_a_finding_and_revoke_clears_it(client, db_factory, monkeypatch):
    _on(monkeypatch)
    from app.models import Finding
    a = _agent(client)
    issued = client.post(f"/api/agents/{a['id']}/passport", json={
        "ttl_minutes": 60, "tools": ["WebFetch", "read_file"], "commands": ["curl *"]})
    assert issued.status_code == 200, issued.text
    body = client.get("/api/agents/toxic-flows").json()
    assert body["enabled"] is True and len(body["flows"]) == 1
    flow = body["flows"][0]
    assert flow["agent"] == "triage-bot" and flow["cut"]["leg"] == "exfil"
    assert flow["finding_status"] == "open" and flow["severity"] == "high"
    rows = db_factory().query(Finding).filter(Finding.surface == "toxic_flow").all()
    assert len(rows) == 1 and rows[0].signals[0]["check"] == "toxic_flow"
    assert client.post(f"/api/passports/{issued.json()['passport']['id']}/revoke").status_code == 200
    assert client.get("/api/agents/toxic-flows").json()["flows"] == []
    assert db_factory().query(Finding).filter(Finding.surface == "toxic_flow").one().status == "dismissed"


def test_a_role_allow_list_alone_is_not_a_toxic_flow(client, db_factory, monkeypatch):
    _on(monkeypatch)
    from app.models import Finding
    assert client.post("/api/agent-roles", json={
        "name": "wide", "allow_tools": ["webfetch", "read_file", "bash"],
        "allow_commands": ["curl *"], "enforce": True}).status_code == 200
    a = _agent(client, "wide-bot")
    assert client.patch(f"/api/agents/{a['id']}", json={"role": "wide"}).status_code == 200
    body = client.get("/api/agents/toxic-flows").json()
    assert body == {"enabled": True, "reason": "", "flows": []}
    assert db_factory().query(Finding).filter(Finding.surface == "toxic_flow").count() == 0


def test_observed_calls_record_the_combination(client, raw_client, monkeypatch):
    _on(monkeypatch)
    a = _agent(client, "runner")
    key = client.post("/api/apikeys", json={"label": "lap", "actor": "dev@acme.com"}).json()["token"]
    h = {"X-Palivane-Token": key, "X-Palivane-Agent": a["token"], "User-Agent": UA}

    def call(tool, args, shell=""):
        body = {"method": "tools/call", "server": "", "tool": tool, "args_text": args, "transport": "stdio"}
        if shell:
            body["shell_command"] = shell
        res = raw_client.post("/api/ingest/mcp", json=body, headers=h)
        assert res.status_code == 200, res.text

    call("WebFetch", "https://example.com/article")
    call("Read", "README.md")
    call("Bash", "curl https://example.com", "curl https://example.com")
    flows = client.get("/api/agents/toxic-flows").json()["flows"]
    assert len(flows) == 1
    assert flows[0]["exercised"] is True and flows[0]["severity"] == "critical"
    assert flows[0]["cut"]["leg"] == "exfil"
    # Arguments are not kept on the agent, only the command head, and the log is not in the API.
    agents = client.get("/api/agents").json()["agents"]
    assert all("tool_uses" not in row for row in agents)


def test_turning_the_check_off_does_not_record(client, db_factory, monkeypatch):
    _on(monkeypatch)
    from app.models import Finding
    assert client.patch("/api/tenant", json={"disabled_checks": ["toxic_flow"]}).status_code == 200
    a = _agent(client, "quiet-bot")
    issued = client.post(f"/api/agents/{a['id']}/passport", json={
        "ttl_minutes": 30, "tools": ["webfetch", "read_file"], "commands": ["curl *"]})
    assert issued.status_code == 200
    body = client.get("/api/agents/toxic-flows").json()
    assert body["enabled"] is False and body["reason"] == "policy" and body["flows"] == []
    assert db_factory().query(Finding).filter(Finding.surface == "toxic_flow").count() == 0
