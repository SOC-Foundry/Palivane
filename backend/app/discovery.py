"""Shadow-AI discovery: turn observed AI usage into an inventory.

Two intake paths feed one store (DiscoveredUsage):
  - record_capture(): called when a capture plane scored content bound for an AI tool, so
    we know the destination AND whether it carried sensitive data.
  - ingest_logs(): classifies AI usage from CASB / SWG / proxy / DNS logs — attribution
    only (no content), which is how you discover usage on unmanaged devices.

build_inventory() rolls the store up two ways — by tool and by team/department — and marks
each tool sanctioned/unsanctioned against the tenant's live allowlist. Unlike a log-only
tool, Palivane knows the *actual* sensitive data each tool received (sensitive_count), because
it inspects content at the capture planes — that's the exposure column competitors can't fill.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .ai_catalog import CATEGORY_LABEL, classify, classify_name
from .detectors.shadow_ai import _PERSONAL_EMAIL_DOMAINS
from .models import BrowserExtension, DiscoveredUsage, SaasAgent, TenantDomain, User


def _account_type(db, tenant_id, actor: str) -> str:
    """Classify the identity an actor used to reach an AI tool: corporate (email on one of
    the tenant's DNS-verified domains), personal (a free-mail domain), or unknown. Best
    proxy for personal-vs-corporate ACCOUNT without OAuth introspection — a sanctioned tool
    reached from a personal account is still shadow AI."""
    at = (actor or "").strip().lower()
    if "@" not in at:
        return "unknown"
    domain = at.rsplit("@", 1)[-1]
    if not domain:
        return "unknown"
    if domain in _PERSONAL_EMAIL_DOMAINS:
        return "personal"
    if tenant_id is not None and db.query(TenantDomain).filter(
            TenantDomain.tenant_id == tenant_id,
            TenantDomain.domain == domain).first() is not None:
        return "corporate"
    return "unknown"

_SENSITIVE = {"secret_leak", "pii_exposure", "phi_exposure", "source_code_leak", "confidential_data", "credential_at_rest"}


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _sanctioned_set(raw: str) -> set[str]:
    """Approved destinations, lowercased — names or domains, comma/newline separated."""
    out: set[str] = set()
    for part in (raw or "").replace("\n", ",").split(","):
        p = part.strip().lower()
        if p:
            out.add(p)
    return out


def _is_sanctioned(tool: str, domain: str, sanctioned: set[str]) -> bool:
    # Exact tool match, or exact/suffix domain match — NOT a bare substring (which would
    # let "ai" sanction "openai" or "corp.com" sanction "evilcorp.com.attacker.net").
    t, d = tool.lower(), (domain or "").lower()
    if t in sanctioned or (d and d in sanctioned):
        return True
    return any(s and (d == s or d.endswith("." + s)) for s in sanctioned)


def _directory_team(db, tenant_id, actor: str) -> str:
    """The team an IdP group mapping stamped on this actor, if they are a user here."""
    if not actor or "@" not in actor or tenant_id is None:
        return ""
    row = (db.query(User.team)
             .filter(User.tenant_id == tenant_id, User.email == actor)
             .first())
    return (row[0] or "").strip() if row else ""


def _upsert(db, tenant_id, actor, hit, *, source, inc=1, sensitive=False, risk=0, team="", when=None):
    """Increment (or create) the (actor, tool) row. Flushes a freshly-created row so a
    subsequent lookup in the same request sees it (no duplicate-insert on the unique key).

    A directory team (group mapping) wins over a team on the log line: Discovery groups
    by the team the IdP says the person is on."""
    actor_n = _norm(actor) or "unknown"
    directory = _directory_team(db, tenant_id, actor_n)
    if directory:
        team = directory
    row = (db.query(DiscoveredUsage)
             .filter(DiscoveredUsage.tenant_id == tenant_id,
                     DiscoveredUsage.actor == actor_n,
                     DiscoveredUsage.tool == hit["tool"])
             .one_or_none())
    when = when or _now()
    if row is None:
        # Org-first check BEFORE inserting: is this tool new to the whole org, not just
        # to this actor? That moment — shadow AI stops being shadow — is worth a page.
        org_first = (db.query(DiscoveredUsage.id)
                       .filter(DiscoveredUsage.tenant_id == tenant_id,
                               DiscoveredUsage.tool == hit["tool"]).first() is None)
        row = DiscoveredUsage(
            tenant_id=tenant_id, actor=actor_n, tool=hit["tool"], domain=hit["domain"],
            category=hit["category"], source=source, event_count=0, sensitive_count=0,
            max_risk=0, first_seen=when, last_seen=when, team=team or "",
        )
        db.add(row)
        db.flush()
        if org_first:
            from .models import Tenant
            t = db.get(Tenant, tenant_id)
            if t is not None and (t.alert_webhook or "").strip():
                from . import alerts
                try:
                    alerts.notify_new_tool(t.alert_webhook, hit["tool"],
                                           hit.get("category", ""), actor_n, source)
                except Exception:                                 # noqa: BLE001
                    pass                       # alerting is never allowed to sink ingest
    if not row.account_type:                # classify once; cheap, and stable per actor
        row.account_type = _account_type(db, tenant_id, actor_n)
    row.event_count = (row.event_count or 0) + inc
    if sensitive:
        row.sensitive_count = (row.sensitive_count or 0) + 1
    if risk and risk > (row.max_risk or 0):
        row.max_risk = risk
    if directory:
        row.team = directory
    elif team and not row.team:
        row.team = team
    if source == "capture":               # capture is higher-signal than a log line
        row.source = "capture"
    if when and (row.last_seen is None or when > row.last_seen):
        row.last_seen = when
    return row


def record_capture(db, tenant_id, actor, destination, tool_channel, signals, risk) -> None:
    """Record that a capture plane saw content go to an AI tool. Best-effort — never raises
    into the request path."""
    try:
        hit = classify(destination or "") or classify(tool_channel or "")
        if not hit:
            return
        cats = {s.get("category") for s in (signals or [])}
        sensitive = bool(cats & _SENSITIVE)
        _upsert(db, tenant_id, actor, hit, source="capture", sensitive=sensitive, risk=int(risk or 0))
        db.commit()
    except Exception:
        db.rollback()


def record_capture_client(db, tenant_id, actor, hit, signals, risk) -> None:
    """Record an MCP-surface capture whose tool is already resolved from the plane identity
    (ai_catalog.classify_client) rather than a destination domain. Best-effort — never raises
    into the request path. `hit` may be None (unrecognized plane), in which case we skip."""
    try:
        if not hit:
            return
        cats = {s.get("category") for s in (signals or [])}
        sensitive = bool(cats & _SENSITIVE)
        _upsert(db, tenant_id, actor, hit, source="capture", sensitive=sensitive, risk=int(risk or 0))
        db.commit()
    except Exception:
        db.rollback()


def ingest_logs(db, tenant_id, events) -> dict:
    """Classify AI usage from log events. Each event has .actor and one of
    .destination/.domain/.tool, plus optional .team, .count, .last_seen. Returns a summary."""
    matched = new_actors_tools = unknown = 0
    seen_before = {(r.actor, r.tool) for r in
                   db.query(DiscoveredUsage.actor, DiscoveredUsage.tool)
                     .filter(DiscoveredUsage.tenant_id == tenant_id).all()}
    tools: set[str] = set()
    for e in events:
        dest = getattr(e, "destination", "") or getattr(e, "domain", "") or getattr(e, "tool", "")
        hit = classify(dest)
        if not hit:
            unknown += 1
            continue
        matched += 1
        tools.add(hit["tool"])
        actor_n = _norm(getattr(e, "actor", "")) or "unknown"
        if (actor_n, hit["tool"]) not in seen_before:
            new_actors_tools += 1
            seen_before.add((actor_n, hit["tool"]))
        when = None
        ls = getattr(e, "last_seen", "") or ""
        if ls:
            try:
                when = datetime.fromisoformat(ls.replace("Z", "+00:00")).replace(tzinfo=None)
            except ValueError:
                when = None
        n = max(1, min(int(getattr(e, "count", 1) or 1), 100000))
        _upsert(db, tenant_id, actor_n, hit, source="log", inc=n,
                team=getattr(e, "team", "") or "", when=when)
    db.commit()
    return {"events": len(events), "matched": matched, "unrecognized": unknown,
            "tools_seen": sorted(tools), "new_pairs": new_actors_tools}


# OAuth scopes that give a third-party app broad reach into the SaaS tenant's data —
# an AI app holding these is reading mail/files/chat, not just a name/email.
_BROAD_SCOPE_MARKERS = ("mail", "gmail", "drive", "files.read", "files.readwrite",
                        "documents", "spreadsheets", "calendar", "contacts", "chat",
                        "channels:history", "im:history", "sites.read", "full_access")


def ingest_oauth_grants(db, tenant_id, grants) -> dict:
    """Discover AI tools reached via OAuth grants into a SaaS platform — the channel a
    proxy/extension can't see. Classify each granted app against the catalog; an AI app is
    recorded as discovered usage (source='oauth'), flagged as sensitive when it holds broad
    data scopes. Returns a summary."""
    matched = unknown = broad = 0
    for g in grants:
        name = (getattr(g, "app_name", "") or "").strip()
        hit = classify_name(name)
        if not hit:
            unknown += 1
            continue
        matched += 1
        scopes = [str(s).lower() for s in (getattr(g, "scopes", []) or [])]
        is_broad = any(any(m in s for m in _BROAD_SCOPE_MARKERS) for s in scopes)
        if is_broad:
            broad += 1
        actor_n = _norm(getattr(g, "user", "")) or "unknown"
        # A broad-scope AI grant is the sensitive case — it's actively reading SaaS data.
        _upsert(db, tenant_id, actor_n, hit, source="oauth",
                sensitive=is_broad, risk=70 if is_broad else 0)
    db.commit()
    return {"grants": len(grants), "ai_apps": matched, "broad_scope": broad, "unknown": unknown}


def _row_team(row) -> str:
    return (row.team or "").strip() or "Unassigned"


def build_inventory(db, tenant_id, sanctioned_raw: str, team: str = "") -> dict:
    """Roll the store up into the discovery inventory: summary + by-tool + by-team.

    `team` narrows the tool list and the summary to one team (case-insensitive, and
    "Unassigned" for rows with no team). The by-team rollup stays complete so the
    console can switch teams without a second query.
    """
    rows = db.query(DiscoveredUsage).filter(DiscoveredUsage.tenant_id == tenant_id).all()
    sanctioned = _sanctioned_set(sanctioned_raw)
    want = (team or "").strip().lower()

    tools: dict[str, dict] = {}
    teams: dict[str, dict] = {}
    visible: list = []
    for r in rows:
        san = _is_sanctioned(r.tool, r.domain, sanctioned)
        team_name = r.team or "Unassigned"
        in_filter = not want or team_name.lower() == want
        if in_filter:
            visible.append(r)
            t = tools.setdefault(r.tool, {
                "tool": r.tool, "category": r.category,
                "category_label": CATEGORY_LABEL.get(r.category, r.category),
                "domain": r.domain, "sanctioned": san, "users": set(), "events": 0,
                "sensitive_events": 0, "max_risk": 0, "sources": set(), "last_seen": "",
                "personal_users": set(), "corporate_users": set(),
            })
            t["users"].add(r.actor)
            if r.account_type == "personal":
                t["personal_users"].add(r.actor)
            elif r.account_type == "corporate":
                t["corporate_users"].add(r.actor)
            t["events"] += r.event_count or 0
            t["sensitive_events"] += r.sensitive_count or 0
            t["max_risk"] = max(t["max_risk"], r.max_risk or 0)
            t["sources"].add(r.source)
            ls = r.last_seen.isoformat() if r.last_seen else ""
            if ls > t["last_seen"]:
                t["last_seen"] = ls

        g = teams.setdefault(team_name, {
            "team": team_name, "users": set(), "tools": set(), "unsanctioned_tools": set(),
            "events": 0, "sensitive_events": 0, "max_risk": 0,
        })
        g["users"].add(r.actor)
        g["tools"].add(r.tool)
        if not san:
            g["unsanctioned_tools"].add(r.tool)
        g["events"] += r.event_count or 0
        g["sensitive_events"] += r.sensitive_count or 0
        g["max_risk"] = max(g["max_risk"], r.max_risk or 0)

    def _tool_risk(t):
        # Prioritize: unsanctioned + carried sensitive data + high peak severity.
        score = t["max_risk"]
        if not t["sanctioned"]:
            score += 25
        if t["sensitive_events"]:
            score += 20
        return min(100, score)

    tool_list = []
    for t in tools.values():
        t["user_count"] = len(t["users"])
        t["personal_user_count"] = len(t["personal_users"])
        t["corporate_user_count"] = len(t["corporate_users"])
        t["risk"] = _tool_risk(t)
        t["sources"] = sorted(t["sources"])
        del t["users"], t["personal_users"], t["corporate_users"]
        tool_list.append(t)
    tool_list.sort(key=lambda x: (not x["sanctioned"], x["risk"], x["events"]), reverse=True)

    team_list = []
    for g in teams.values():
        team_list.append({
            "team": g["team"], "user_count": len(g["users"]),
            "tool_count": len(g["tools"]), "unsanctioned_count": len(g["unsanctioned_tools"]),
            "events": g["events"], "sensitive_events": g["sensitive_events"], "max_risk": g["max_risk"],
        })
    team_list.sort(key=lambda x: (x["unsanctioned_count"], x["sensitive_events"], x["max_risk"]), reverse=True)

    unsanctioned = [t for t in tool_list if not t["sanctioned"]]
    # The Netskope-style headline: distinct actors reaching ANY tool via a personal account,
    # and the sharper risk — personal accounts on UNsanctioned tools.
    personal_actors = {r.actor for r in visible if r.account_type == "personal"}
    personal_on_unsanctioned = len([t for t in unsanctioned if t["personal_user_count"]])
    saas_agents = _saas_agent_rows(db, tenant_id)
    return {
        "summary": {
            "tools": len(tool_list),
            "unsanctioned_tools": len(unsanctioned),
            "users": len({r.actor for r in visible}),
            "sensitive_events": sum(t["sensitive_events"] for t in tool_list),
            "teams": len({(r.team or "Unassigned") for r in visible
                          if (r.team or "Unassigned") != "Unassigned"}),
            "personal_account_users": len(personal_actors),
            "personal_on_unsanctioned_tools": personal_on_unsanctioned,
            "saas_agents": len(saas_agents),
            "risky_saas_agents": sum(1 for a in saas_agents if a["risky"]),
        },
        "tools": tool_list,
        "teams": team_list,
        "saas_agents": saas_agents,
    }


def _saas_agent_rows(db, tenant_id) -> list[dict]:
    """Agents built in Copilot Studio and Agentforce. Not filtered by the team
    selector: an agent isn't attributed to a department."""
    rows = (db.query(SaasAgent).filter(SaasAgent.tenant_id == tenant_id)
              .order_by(SaasAgent.risky.desc(), SaasAgent.name).all())
    return [r.to_dict() for r in rows]


def _trim_connections(raw) -> list[dict]:
    out = []
    for c in (raw or [])[:40]:
        if not isinstance(c, dict):
            continue
        out.append({
            "kind": str(c.get("kind") or "")[:32],
            "name": str(c.get("name") or "")[:200],
            "access": str(c.get("access") or "unknown")[:16],
            "detail": str(c.get("detail") or "")[:200],
        })
    return out


def _trim_permissions(raw) -> list[dict]:
    out = []
    for p in (raw or [])[:6]:
        if not isinstance(p, dict):
            continue
        grants = [str(g)[:180] for g in (p.get("grants") or [])[:12] if g]
        out.append({
            "principal": str(p.get("principal") or "")[:320],
            "source": str(p.get("source") or "")[:300],
            "grants": grants,
        })
    return out


def _agent_text(agent: dict) -> str:
    """What the finding stores: the inventory facts, not a transcript of the agent."""
    lines = [
        f"platform: {agent.get('platform') or ''}",
        f"name: {agent.get('name') or ''}",
        f"owner: {agent.get('owner') or ''}",
        f"audience: {agent.get('audience_label') or agent.get('audience') or ''}",
        f"status: {agent.get('status') or ''}",
        "connections:",
    ]
    for c in _trim_connections(agent.get("connections")):
        lines.append(f"- {c['kind']} {c['name']} ({c['access']})")
    lines.append("inherited permissions:")
    for p in _trim_permissions(agent.get("permissions")):
        lines.append(f"- {p['principal']}: {p['source']}")
        for g in p["grants"]:
            lines.append(f"  - {g}")
    return "\n".join(lines)[:8000]


def record_saas_agents(db, tenant_id, platform: str, agents: list[dict],
                       environments: list[str]) -> dict:
    """Replace `platform`'s inventory for the environments this sync read completely,
    and run every agent through the findings path. An environment that failed or was
    truncated is absent from `environments`, so its previous rows stay."""
    from .detectors import AnalysisInput, Surface
    from .detectors.saas_agent import agent_is_risky
    from .service import run_analysis

    now = _now()
    env_set = {(e or "")[:255] for e in environments}
    existing = {(r.environment, r.external_id): r
                for r in db.query(SaasAgent).filter(
                    SaasAgent.tenant_id == tenant_id, SaasAgent.platform == platform)}
    seen: set[tuple[str, str]] = set()
    findings = 0
    risky = 0
    for agent in agents:
        env = (agent.get("environment") or "")[:255]
        eid = (agent.get("external_id") or "")[:128]
        if not eid or env not in env_set:
            continue
        seen.add((env, eid))
        row = existing.get((env, eid))
        if row is None:
            row = SaasAgent(tenant_id=tenant_id, platform=platform[:32],
                            environment=env, external_id=eid, first_seen=now)
            db.add(row)
            existing[(env, eid)] = row
        row.name = (agent.get("name") or "")[:255]
        row.owner = (agent.get("owner") or "")[:320]
        row.audience = (agent.get("audience") or "")[:16]
        row.audience_label = (agent.get("audience_label") or "")[:128]
        row.authentication = (agent.get("authentication") or "")[:128]
        row.status = (agent.get("status") or "")[:16]
        row.connections = _trim_connections(agent.get("connections"))
        row.permissions = _trim_permissions(agent.get("permissions"))
        row.risky = bool(agent_is_risky(agent))
        row.detail = (agent.get("detail") or "")[:512]
        row.last_seen = now
        if row.risky:
            risky += 1
        kept = dict(agent)
        kept["connections"] = row.connections
        kept["permissions"] = row.permissions
        result = run_analysis(
            AnalysisInput(
                content=_agent_text(kept),
                sender=(row.owner or "unknown")[:320],
                channel=platform[:64],
                subject=(row.name or "SaaS agent")[:200],
                surface=Surface.SAAS_AGENT,
                metadata={"saas_agent": {
                    "platform": platform, "external_id": eid, "name": row.name,
                    "owner": row.owner, "audience": row.audience, "status": row.status,
                    "connections": row.connections, "permissions": row.permissions,
                }},
            ),
            persist=True, db=db, tenant_id=tenant_id,
            persist_benign=False, use_judge=False, agent=(row.name or "")[:128])
        if result.get("finding_id") is not None:
            findings += 1
    removed = 0
    for key, row in list(existing.items()):
        if key[0] in env_set and key not in seen:
            db.delete(row)
            removed += 1
    db.commit()
    return {"agents": len(seen), "risky": risky, "findings": findings,
            "removed": removed, "environments": len(env_set)}


# --- browser extensions -------------------------------------------------------------------
# A second inventory beside the AI-tool one: what's installed in each browser running
# Palivane's extension (reported only once someone granted it the optional `management`
# permission). AI products are recognised by Web Store id in detectors/ext_guard.py.

def _tenant_filter(q, model, tenant_id):
    return q.filter(model.tenant_id == tenant_id) if tenant_id is not None \
        else q.filter(model.tenant_id.is_(None))


def record_browser_extensions(db, tenant_id, device: str, actor: str, extensions: list[dict]) -> int:
    """Replace `device`'s inventory with this report: upsert what's installed now and drop
    what isn't, so an uninstalled extension leaves the console too. Returns the row count."""
    now = _now()
    current = {}
    for e in extensions:
        eid = (e.get("id") or "").strip().lower()
        if eid:
            current[eid] = e
    rows = {r.ext_id: r for r in _tenant_filter(db.query(BrowserExtension), BrowserExtension,
                                                 tenant_id).filter(BrowserExtension.device == device)}
    for eid, row in rows.items():
        if eid not in current:
            db.delete(row)
    for eid, e in current.items():
        row = rows.get(eid)
        if row is None:
            row = BrowserExtension(tenant_id=tenant_id, device=device, ext_id=eid, first_seen=now)
            db.add(row)
        row.actor = _norm(actor)
        row.name = (e.get("name") or "")[:255]
        row.version = (e.get("version") or "")[:64]
        row.enabled = bool(e.get("enabled", True))
        row.install_type = (e.get("install_type") or "")[:32]
        row.host_access = (e.get("host_access") or "")[:32]
        row.last_seen = now
    db.commit()
    return len(current)


def build_browser_extension_inventory(db, tenant_id, sanctioned_raw: str) -> dict:
    """Roll the per-device rows up by extension id: how many browsers and people have it,
    whether it's an AI product and sanctioned, and the id the policy pack needs to block it."""
    from .detectors.ext_guard import classify_browser_extension
    rows = _tenant_filter(db.query(BrowserExtension), BrowserExtension, tenant_id).all()
    sanctioned = _sanctioned_set(sanctioned_raw)
    exts: dict[str, dict] = {}
    for r in rows:
        product = classify_browser_extension(r.ext_id)
        x = exts.setdefault(r.ext_id, {
            "id": r.ext_id, "name": r.name, "ai_product": product,
            "sanctioned": (r.ext_id in sanctioned or product.lower() in sanctioned) if product else None,
            "devices": set(), "enabled_devices": set(), "users": set(), "versions": set(),
            "install_types": set(), "all_sites": False, "last_seen": "",
        })
        x["devices"].add(r.device)
        if r.enabled:
            x["enabled_devices"].add(r.device)
        if r.actor:
            x["users"].add(r.actor)
        if r.version:
            x["versions"].add(r.version)
        if r.install_type:
            x["install_types"].add(r.install_type)
        x["all_sites"] = x["all_sites"] or r.host_access == "all sites"
        ls = r.last_seen.isoformat() if r.last_seen else ""
        if ls > x["last_seen"]:
            x["last_seen"], x["name"] = ls, r.name or x["name"]

    out = []
    for x in exts.values():
        users = sorted(x["users"])
        out.append({
            "id": x["id"], "name": x["name"], "ai_product": x["ai_product"],
            "sanctioned": x["sanctioned"], "device_count": len(x["devices"]),
            "enabled_count": len(x["enabled_devices"]), "user_count": len(users),
            "users": users[:50], "versions": sorted(x["versions"]),
            "install_types": sorted(x["install_types"]), "all_sites": x["all_sites"],
            "last_seen": x["last_seen"],
        })
    # Unsanctioned AI first, then sanctioned AI, then everything else; widest spread first.
    out.sort(key=lambda x: (bool(x["ai_product"]) and not x["sanctioned"], bool(x["ai_product"]),
                            x["device_count"]), reverse=True)
    ai = [x for x in out if x["ai_product"]]
    return {
        "summary": {
            "devices": len({r.device for r in rows}),
            "extensions": len(out),
            "ai_extensions": len(ai),
            "unsanctioned_ai": len([x for x in ai if not x["sanctioned"]]),
            "ai_users": len({r.actor for r in rows if r.actor and classify_browser_extension(r.ext_id)}),
        },
        "extensions": out,
    }
