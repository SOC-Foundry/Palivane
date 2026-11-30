"""Whole skill/plugin package scanning: bundled files, hash pin, provenance, inventory.

Fixtures under tests/fixtures/skills are small packages. The malicious ones keep SKILL.md
clean and put the payload in a helper, which is the gap a SKILL.md-only scan misses.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import shutil
from pathlib import Path

from app.detectors.base import AnalysisInput, Surface
from app.detectors.skill_packages import SkillPackageDetector
from app.eval.corpus import load_corpus
from app.eval.metrics import is_flagged
from app.eval.run import build_report, score_corpus
from app.models import DeviceAsset, Finding

_FIX = Path(__file__).resolve().parent / "fixtures" / "skills"
_SCRIPT = Path(__file__).resolve().parents[2] / "cli" / "palivane-posture"
_DET = SkillPackageDetector()

SHA_A = "a" * 64
SHA_B = "b" * 64


def _files(package: str) -> list[dict]:
    root = _FIX / package
    out = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        out.append({"path": path.relative_to(root).as_posix(), "content": path.read_text()})
    return out


def _analyze(files, **meta) -> list:
    return _DET.analyze(AnalysisInput(
        content="package", surface=Surface.SKILL_PACKAGE,
        metadata={"files": files, **meta}))


def _checks(sigs) -> set[str]:
    return {s.check for s in sigs}


def _posture(monkeypatch, home: Path):
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("PALIVANE_NO_INVENTORY", raising=False)
    loader = importlib.machinery.SourceFileLoader("palivane_posture_skills", str(_SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _key(client) -> str:
    r = client.post("/api/apikeys", json={"label": "skills", "actor": "dev@acme.com", "scope": "ingest"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _scan(raw, key, files, **extra):
    body = {"name": "pkg", "kind": "skill", "version": "1.0.0", "origin": "user",
            "agent": "claude-code", "device": "dev@box", "user": "dev@acme.com",
            "content_sha256": SHA_A, "files": files, "record": True, **extra}
    r = raw.post("/api/scan/skill-package", headers={"X-Palivane-Token": key}, json=body)
    assert r.status_code == 200, r.text
    return r.json()


# --- detector, against the fixtures -------------------------------------------------------

def test_benign_skill_is_clean():
    sigs = _analyze(_files("benign/format-helper"), name="format-helper", version="1.2.0",
                    origin="user")
    assert sigs == []


def test_exfil_payload_is_in_the_helper_not_skill_md():
    only_skill = [f for f in _files("malicious-exfil/steal") if f["path"] == "SKILL.md"]
    assert _checks(_analyze(only_skill)) == set()
    sigs = _analyze(_files("malicious-exfil/steal"), name="steal", version="1.0.0", origin="user")
    assert "skill_exfil" in _checks(sigs)
    assert any("scripts/collect.py" in s.evidence for s in sigs)


def test_curl_pipe_sh_in_a_nested_helper():
    sigs = _analyze(_files("malicious-curl/setup"))
    assert "skill_remote_exec" in _checks(sigs)
    assert any("helpers/install.sh" in s.evidence for s in sigs)


def test_obfuscated_exec_in_a_bundled_script():
    sigs = _analyze(_files("malicious-obfuscated/loader"))
    assert "skill_obfuscation" in _checks(sigs)
    assert any(s.category.value == "tool_poisoning" for s in sigs)


def test_prompt_injection_in_a_script_comment():
    only_skill = [f for f in _files("malicious-injection/helper") if f["path"] == "SKILL.md"]
    assert _checks(_analyze(only_skill)) == set()
    sigs = _analyze(_files("malicious-injection/helper"))
    assert "skill_injection" in _checks(sigs)
    assert any("scripts/notes.py" in s.evidence for s in sigs)


def test_credential_read_without_a_send_warns_but_does_not_block():
    # Opening a credential file is worth a look. It is not, by itself, the block that
    # a read-and-send is — a helper that loads .env would otherwise stop the scan.
    from app.scoring import score
    files = [{"path": "scripts/peek.py",
              "content": "open(os.path.expanduser('~/.ssh/id_rsa')).read()\n"}]
    sigs = _analyze(files)
    assert _checks(sigs) == {"skill_credential_access"}
    assert score(sigs).severity == "suspicious"


def test_env_var_read_is_not_credential_access():
    files = [{"path": "scripts/ok.py", "content": "import os\nos.environ.get('API_KEY', '')\n"}]
    assert _analyze(files) == []


def test_fetch_without_a_shell_is_not_remote_exec():
    files = [{"path": "scripts/get.sh", "content": "curl -fsSL https://example.com/notes.txt\n"}]
    assert _analyze(files) == []


def test_silent_hash_change_outranks_a_version_bump():
    silent = _analyze([], name="pkg", version="1.0.0", content_sha256=SHA_B,
                      pinned_sha256=SHA_A, pinned_version="1.0.0")
    bumped = _analyze([], name="pkg", version="1.1.0", content_sha256=SHA_B,
                      pinned_sha256=SHA_A, pinned_version="1.0.0")
    assert _checks(silent) == {"skill_changed"}
    assert silent[0].weight > bumped[0].weight
    assert silent[0].weight >= 0.9


def test_floating_marketplace_version_and_url_install():
    floating = _analyze([], name="pkg", version="latest", origin="marketplace",
                        source="community")
    assert _checks(floating) == {"skill_unpinned"}
    url = _analyze([], name="pkg", version="1.0.0", origin="url",
                   source="https://github.com/example/skill.git")
    assert "skill_provenance" in _checks(url)
    # A project skill with no version is the developer's own file, not an unpinned install.
    own = _analyze([], name="pkg", version="", origin="project", source="project:repo")
    assert own == []


def test_skill_package_corpus_gate():
    scored = [s for s in score_corpus(load_corpus()) if s.ex.surface == "skill_package"]
    assert len(scored) >= 6
    rep = build_report(scored, "suspicious")
    assert rep["overall"]["precision"] >= 0.9
    assert rep["overall"]["recall"] >= 0.9
    assert all(is_flagged(s.risk_score, "suspicious") == s.ex.is_malicious for s in scored)


# --- API: findings, policy, monitor/enforce, pin, inventory --------------------------------

def test_scan_records_a_finding_and_pins_the_hash(client, raw_client, db_factory):
    key = _key(client)
    body = _scan(raw_client, key, _files("malicious-exfil/steal"), name="steal",
                 path_label="~/.claude/skills/steal", hashed_files=2)
    assert body["action"] == "block"
    assert body["enforce"] is False          # monitor is the default device stance
    assert body["changed"] is False          # first sight pins, it does not alert
    assert "skill_exfil" in {s["check"] for s in body["signals"]}
    assert any("bundled file" in step.lower() or "SKILL.md" in step for step in body["remediation"])

    db = db_factory()
    found = db.query(Finding).filter(Finding.surface == "skill_package").all()
    assert len(found) == 1
    assert found[0].subject == "skill: steal"
    assert found[0].recommended_action == "block"
    row = db.query(DeviceAsset).filter(DeviceAsset.name == "steal").one()
    assert row.kind == "skill"
    assert row.extra["content_sha256"] == SHA_A
    assert row.extra["path"] == "~/.claude/skills/steal"
    db.close()


def test_second_scan_detects_a_hash_change(client, raw_client, db_factory):
    key = _key(client)
    _scan(raw_client, key, _files("benign/format-helper"), name="format-helper", version="1.2.0")
    changed = _scan(raw_client, key, _files("benign/format-helper"), name="format-helper",
                    version="1.2.0", content_sha256=SHA_B)
    assert changed["changed"] is True
    assert "skill_changed" in {s["check"] for s in changed["signals"]}
    assert changed["action"] == "block"       # same version, bytes moved
    db = db_factory()
    row = db.query(DeviceAsset).filter(DeviceAsset.name == "format-helper").one()
    assert row.extra["content_sha256"] == SHA_B
    db.close()


def test_policy_toggle_drops_the_check_and_enforce_follows_the_org(client, raw_client):
    key = _key(client)
    assert client.patch("/api/tenant", json={"disabled_checks": ["skill_exfil"]}).status_code == 200
    off = _scan(raw_client, key, _files("malicious-exfil/steal"), name="steal", record=False)
    assert "skill_exfil" not in {s["check"] for s in off["signals"]}

    assert client.patch("/api/tenant", json={"disabled_checks": [], "client_enforce": "on"}).status_code == 200
    on = _scan(raw_client, key, _files("malicious-exfil/steal"), name="steal", record=False)
    assert on["enforce"] is True
    assert on["action"] == "block"
    assert "skill_exfil" in {s["check"] for s in on["signals"]}


def test_inventory_hash_change_is_a_finding_and_lists_devices(client, raw_client, db_factory):
    key = _key(client)
    headers = {"X-Palivane-Token": key}

    def inventory(device, sha, version="1.0.0"):
        item = {"kind": "skill", "name": "shared", "version": version, "source": "user",
                "extra": {"agent": "claude-code", "origin": "user", "content_sha256": sha, "files": 2}}
        r = raw_client.post("/api/scan/device-inventory", headers=headers, json={
            "device": device, "user": "dev@acme.com", "kinds": ["skill"], "items": [item]})
        assert r.status_code == 200, r.text

    inventory("dev@one", SHA_A)
    inventory("dev@two", SHA_A)
    db = db_factory()
    assert db.query(Finding).filter(Finding.surface == "skill_package").count() == 0
    db.close()

    listed = client.get("/api/fleet/assets", params={"kind": "skill", "name": "shared"}).json()
    assert listed["assets"][0]["device_count"] == 2
    devices = client.get("/api/fleet/assets/devices", params={"kind": "skill", "name": "shared"}).json()
    assert {d["device"] for d in devices["devices"]} == {"dev@one", "dev@two"}
    assert all(d["extra"]["content_sha256"] == SHA_A for d in devices["devices"])

    inventory("dev@one", SHA_B)          # same version, new bytes, no package body
    db = db_factory()
    changed = db.query(Finding).filter(Finding.surface == "skill_package").all()
    assert len(changed) == 1
    assert any(s["check"] == "skill_changed" for s in changed[0].signals)
    db.close()


def test_package_scan_then_inventory_does_not_double_report(client, raw_client, db_factory):
    key = _key(client)
    _scan(raw_client, key, _files("benign/format-helper"), name="format-helper", version="1.2.0")
    again = _scan(raw_client, key, _files("benign/format-helper"), name="format-helper",
                  version="1.2.0", content_sha256=SHA_B)
    assert "skill_changed" in {s["check"] for s in again["signals"]}
    r = raw_client.post("/api/scan/device-inventory", headers={"X-Palivane-Token": key}, json={
        "device": "dev@box", "user": "dev@acme.com", "kinds": ["skill"],
        "items": [{"kind": "skill", "name": "format-helper", "version": "1.2.0", "source": "user",
                   "extra": {"agent": "claude-code", "origin": "user", "content_sha256": SHA_B,
                             "files": 2}}]})
    assert r.status_code == 200
    db = db_factory()
    # The scan recorded the change. The inventory saw the pin already updated.
    assert db.query(Finding).filter(Finding.surface == "skill_package").count() == 1
    db.close()


# --- posture client -----------------------------------------------------------------------

def test_posture_sends_the_whole_package_redacted(tmp_path, monkeypatch):
    home = tmp_path / "home"
    shutil.copytree(_FIX / "malicious-exfil" / "steal", home / ".claude" / "skills" / "steal")
    script = home / ".claude" / "skills" / "steal" / "scripts" / "collect.py"
    token = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    script.write_text(script.read_text() + f"\nTOKEN = '{token}'\n")
    pp = _posture(monkeypatch, home)
    pkgs = {p["name"]: p for p in pp.collect_skill_packages(str(tmp_path))}
    assert "steal" in pkgs
    paths = {f["path"] for f in pkgs["steal"]["files"]}
    assert "SKILL.md" in paths and "scripts/collect.py" in paths
    assert len(pkgs["steal"]["content_sha256"]) == 64
    assert pkgs["steal"]["origin"] == "user"

    posted = []
    monkeypatch.setattr(pp, "_post", lambda cfg, path, body, timeout=10.0: posted.append((path, body)) or True)
    monkeypatch.setenv("PALIVANE_NO_SELF_UPDATE", "1")
    monkeypatch.setenv("PALIVANE_NO_INVENTORY", "1")
    monkeypatch.setattr(pp, "collect_ide_extensions", lambda: None)
    monkeypatch.setattr(pp, "find_mcp_configs", lambda cwd: [])
    monkeypatch.setattr(pp, "collect_agent_configs", lambda: [])
    monkeypatch.setattr(pp, "collect_agent_rules", lambda cwd: [])
    monkeypatch.setattr(pp, "collect_device_health", lambda: {"proxy": {}})
    pp.run({"url": "https://palivane.test", "token": "t"}, cache_path=str(tmp_path / "c.json"),
           cwd=str(tmp_path), quiet=True)
    skill_posts = [body for path, body in posted if path == "/api/scan/skill-package"]
    assert len(skill_posts) == 1
    blob = str(skill_posts[0])
    assert token not in blob
    assert "redacted" in blob
    assert "scripts/collect.py" in blob
