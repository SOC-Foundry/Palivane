"""CycloneDX 1.7 AI-BOM of the inventory Palivane already stores.

The document is a point-in-time reading of rows the console already has. It does not scan
anything, and it does not invent a component for a plane that has not reported. What is
absent was not observed; it is not a proof that it is unused.

Each inventory class is a component or a service, marked with ``palivane:inventory`` so a
reader can group them without guessing from the name:

  device            endpoints that reported assets or browser extensions
  registered-agent  an agent identity issued in the console (``ag_`` token never included)
  coding-agent      a coding assistant seen on a device or in a sensor heartbeat
  ai-app            a tool in the shadow-AI discovery inventory
  browser-extension an AI product installed in a browser the extension reported
  skill / plugin    agent skills and plugins the posture scan recorded
  mcp-server        an MCP server declared on a device
  mcp-tool          an MCP tool name counted on the mcp heartbeat
  model             a model id seen on the LLM gateway (finding subject; never the prompt)
  passport          a capability passport (the signed token and its ``jti`` are not included)
  oauth-grant       a discovery row whose source is still ``oauth`` (a later capture
                    observation replaces that source, and the app remains an ai-app)
  warehouse-ai      Snowflake Cortex or Databricks, from a connector, a warehouse finding,
                    or discovery of that tool

OAuth scope lists are not kept after ingest. A grant that was flagged sensitive is one
whose scopes matched the broad-data markers at ingest time. Warehouse coverage is the
post-hoc connector described in ``docs/warehouse-ai-governance.md``: literal Snowflake
prompts and Databricks inference-table requests, not every call the warehouse made.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .config import settings

SPEC_VERSION = "1.7"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.7.schema.json"
MEDIA_TYPE = "application/vnd.cyclonedx+json"
_CAP = 2000

_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/+@-]{0,127}$")
_RESPONSE_MODEL = re.compile(r"^LLM response \(([^)]{1,128})\)$")
_HOST = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SKIP_MODELS = {"unknown", "llm", "model"}
_WAREHOUSE_TOOLS = {
    "snowflake-cortex": "snowflake",
    "snowflake cortex": "snowflake",
    "databricks": "databricks",
    "databricks (ai)": "databricks",
}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _z(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value, limit: int = 500) -> str:
    return " ".join(str(value).split())[:limit]


def _props(pairs: list[tuple[str, object]]) -> list[dict]:
    out = []
    for name, value in pairs:
        if value is None or value == "":
            continue
        if isinstance(value, bool):
            text = "true" if value else "false"
        else:
            text = _text(value)
            if not text:
                continue
        out.append({"name": name, "value": text})
    return out


def _slug(value: str) -> str:
    raw = re.sub(r"[^A-Za-z0-9._+-]+", "-", str(value)).strip("-").lower()
    return (raw[:180] or "item")


class _Refs:
    def __init__(self) -> None:
        self.used: set[str] = set()

    def claim(self, prefix: str, key: str) -> str:
        base = f"{prefix}:{_slug(key)}"
        ref = base
        n = 2
        while ref in self.used:
            ref = f"{base}-{n}"
            n += 1
        self.used.add(ref)
        return ref


def _supplier(name: str) -> str | None:
    n = (name or "").lower()
    if n.startswith(("gpt-", "gpt", "o1", "o3", "o4", "chatgpt")):
        return "OpenAI"
    if "claude" in n:
        return "Anthropic"
    if "gemini" in n:
        return "Google"
    if n.startswith("grok"):
        return "xAI"
    if "mistral" in n:
        return "Mistral"
    if "llama" in n:
        return "Meta"
    return None


def _take(items: list, kind: str, truncated: list[str]) -> list:
    if len(items) > _CAP:
        truncated.append(kind)
        return items[:_CAP]
    return items


def _component(refs: _Refs, prefix: str, key: str, *, ctype: str, name: str,
               inventory: str, description: str = "", **extra) -> dict:
    comp = {
        "type": ctype,
        "bom-ref": refs.claim(prefix, key),
        "name": _text(name, 255) or "unnamed",
    }
    if description:
        comp["description"] = _text(description, 1000)
    for field in ("version", "group", "publisher"):
        if extra.get(field):
            comp[field] = _text(extra[field], 255 if field != "version" else 1024)
    if extra.get("supplier"):
        comp["supplier"] = {"name": _text(extra["supplier"], 255)}
    props = [("palivane:inventory", inventory), *extra.get("props", [])]
    built = _props(props)
    if built:
        comp["properties"] = built
    if extra.get("external"):
        comp["externalReferences"] = extra["external"]
    if extra.get("model_card"):
        comp["modelCard"] = extra["model_card"]
    if extra.get("crypto"):
        comp["cryptoProperties"] = extra["crypto"]
    return comp


def _service(refs: _Refs, prefix: str, key: str, *, name: str, inventory: str,
             description: str, provider: str, classification: str, **extra) -> dict:
    svc = {
        "bom-ref": refs.claim(prefix, key),
        "name": _text(name, 255) or "unnamed",
        "description": _text(description, 1000),
        "provider": {"name": provider},
        "authenticated": True,
        "x-trust-boundary": True,
        "data": [{
            "flow": extra.get("flow") or "bi-directional",
            "classification": classification,
            "name": extra.get("data_name") or "prompts",
            "description": _text(extra.get("data_description") or "Prompts exchanged with this service.", 400),
        }],
    }
    if extra.get("trust_zone"):
        svc["trustZone"] = extra["trust_zone"]
    built = _props([("palivane:inventory", inventory), *extra.get("props", [])])
    if built:
        svc["properties"] = built
    return svc


def _website(domain: str) -> list[dict] | None:
    host = (domain or "").strip().lower()
    if host.startswith("https://"):
        host = host[8:]
    elif host.startswith("http://"):
        host = host[7:]
    host = host.split("/")[0]
    if not _HOST.match(host):
        return None
    return [{"url": f"https://{host}", "type": "website"}]


def _devices(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import BrowserExtension, DeviceAsset

    rolled: dict[str, dict] = {}

    def slot(name: str, actor: str, seen) -> dict:
        row = rolled.setdefault(name, {"actor": "", "seen": None, "kinds": {}})
        if seen and (row["seen"] is None or seen > row["seen"]):
            row["seen"] = seen
            if actor:
                row["actor"] = actor
        elif actor and not row["actor"]:
            row["actor"] = actor
        return row

    for asset in db.query(DeviceAsset).filter(DeviceAsset.tenant_id == tenant_id).all():
        if not asset.device:
            continue
        s = slot(asset.device, asset.actor or "", asset.last_seen)
        s["kinds"][asset.kind or "other"] = s["kinds"].get(asset.kind or "other", 0) + 1
    for ext in db.query(BrowserExtension).filter(BrowserExtension.tenant_id == tenant_id).all():
        if not ext.device:
            continue
        s = slot(ext.device, ext.actor or "", ext.last_seen)
        s["kinds"]["browser_extension"] = s["kinds"].get("browser_extension", 0) + 1

    names = sorted(rolled)
    out = []
    for name in _take(names, "devices", truncated):
        s = rolled[name]
        kind_props = [(f"palivane:count.{kind}", n) for kind, n in sorted(s["kinds"].items())]
        out.append(_component(
            refs, "device", name, ctype="device", name=name, inventory="device",
            description="Endpoint that reported AI assets or browser extensions to Palivane.",
            props=[("palivane:actor", s["actor"]), ("palivane:last-seen", _z(s["seen"])), *kind_props],
        ))
    return out


def _registered_agents(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import Agent

    rows = (db.query(Agent).filter(Agent.tenant_id == tenant_id)
            .order_by(Agent.name).all())
    out = []
    for agent in _take(rows, "registered-agent", truncated):
        out.append(_component(
            refs, "agent", f"{agent.id}:{agent.name}", ctype="application", name=agent.name,
            inventory="registered-agent",
            description="Agent identity registered in Palivane. The credential is not in this BOM.",
            props=[
                ("palivane:kind", agent.kind or ""),
                ("palivane:role", agent.role or ""),
                ("palivane:active", bool(agent.active)),
                ("palivane:oidc-subject", agent.oidc_subject or ""),
                ("palivane:last-seen", _z(agent.last_seen)),
            ],
        ))
    return out


def _coding_agents(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import DeviceAsset, SensorHeartbeat

    merged: dict[str, dict] = {}

    def slot(name: str) -> dict:
        return merged.setdefault(name, {
            "display": name, "versions": set(), "devices": set(), "sensors": 0, "seen": None,
        })

    for asset in (db.query(DeviceAsset)
                  .filter(DeviceAsset.tenant_id == tenant_id, DeviceAsset.kind == "agent").all()):
        if not asset.name:
            continue
        s = slot(asset.name.strip())
        if asset.version:
            s["versions"].add(asset.version)
        if asset.device:
            s["devices"].add(asset.device)
        if asset.last_seen and (s["seen"] is None or asset.last_seen > s["seen"]):
            s["seen"] = asset.last_seen
    for beat in db.query(SensorHeartbeat).filter(SensorHeartbeat.tenant_id == tenant_id).all():
        if not (beat.agent or "").strip():
            continue
        s = slot(beat.agent.strip())
        if beat.agent_version:
            s["versions"].add(beat.agent_version)
        s["sensors"] += 1
        if beat.last_seen and (s["seen"] is None or beat.last_seen > s["seen"]):
            s["seen"] = beat.last_seen

    names = sorted(merged, key=str.lower)
    out = []
    for name in _take(names, "coding-agent", truncated):
        s = merged[name]
        versions = sorted(s["versions"])
        sources = []
        if s["devices"]:
            sources.append("device")
        if s["sensors"]:
            sources.append("sensor")
        out.append(_component(
            refs, "coding-agent", name, ctype="application", name=name, inventory="coding-agent",
            version=versions[-1] if len(versions) == 1 else "",
            description="Coding assistant observed on a device inventory or a sensor heartbeat.",
            props=[
                ("palivane:sources", ",".join(sources)),
                ("palivane:versions", ",".join(versions)),
                ("palivane:devices", len(s["devices"])),
                ("palivane:sensors", s["sensors"]),
                ("palivane:last-seen", _z(s["seen"])),
            ],
        ))
    return out


def _named_assets(db: Session, tenant_id: int, refs: _Refs, truncated: list[str],
                  kind: str, ctype: str, prefix: str, description: str) -> list[dict]:
    from .models import DeviceAsset

    rolled: dict[str, dict] = {}
    for asset in (db.query(DeviceAsset)
                  .filter(DeviceAsset.tenant_id == tenant_id, DeviceAsset.kind == kind).all()):
        if not asset.name:
            continue
        s = rolled.setdefault(asset.name, {"versions": set(), "devices": set(), "seen": None})
        if asset.version:
            s["versions"].add(asset.version)
        if asset.device:
            s["devices"].add(asset.device)
        if asset.last_seen and (s["seen"] is None or asset.last_seen > s["seen"]):
            s["seen"] = asset.last_seen
    out = []
    for name in _take(sorted(rolled, key=str.lower), kind, truncated):
        s = rolled[name]
        versions = sorted(s["versions"])
        out.append(_component(
            refs, prefix, name, ctype=ctype, name=name, inventory=kind,
            version=versions[-1] if len(versions) == 1 else "",
            description=description,
            props=[
                ("palivane:versions", ",".join(versions)),
                ("palivane:devices", len(s["devices"])),
                ("palivane:last-seen", _z(s["seen"])),
            ],
        ))
    return out


def _mcp_servers(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import DeviceAsset

    rolled: dict[str, dict] = {}
    for asset in (db.query(DeviceAsset)
                  .filter(DeviceAsset.tenant_id == tenant_id, DeviceAsset.kind == "mcp_server").all()):
        if not asset.name:
            continue
        extra = asset.extra or {}
        s = rolled.setdefault(asset.name, {
            "versions": set(), "devices": set(), "seen": None,
            "transport": "", "host": "", "package": "", "command": "", "files": set(),
        })
        if asset.version:
            s["versions"].add(asset.version)
        if asset.device:
            s["devices"].add(asset.device)
        if asset.last_seen and (s["seen"] is None or asset.last_seen > s["seen"]):
            s["seen"] = asset.last_seen
            s["transport"] = _text(extra.get("transport") or "", 32)
            s["host"] = _text(extra.get("host") or "", 255)
            s["package"] = _text(extra.get("package") or "", 255)
            s["command"] = _text(extra.get("command") or "", 64)
        for src in extra.get("sources") or []:
            if isinstance(src, str) and src.strip():
                s["files"].add(_text(src, 255))
    out = []
    for name in _take(sorted(rolled, key=str.lower), "mcp-server", truncated):
        s = rolled[name]
        versions = sorted(s["versions"])
        out.append(_component(
            refs, "mcp-server", name, ctype="application", name=name, inventory="mcp-server",
            group="mcp", version=versions[-1] if len(versions) == 1 else "",
            description="MCP server declared in a device config. Arguments, environment, and URL paths are not stored.",
            props=[
                ("palivane:transport", s["transport"]),
                ("palivane:host", s["host"]),
                ("palivane:package", s["package"]),
                ("palivane:command", s["command"]),
                ("palivane:config-files", ",".join(sorted(s["files"]))),
                ("palivane:versions", ",".join(versions)),
                ("palivane:devices", len(s["devices"])),
                ("palivane:last-seen", _z(s["seen"])),
            ],
        ))
    return out


def _mcp_tools(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import SensorHeartbeat

    counts: dict[str, int] = {}
    seen: dict[str, datetime | None] = {}
    for beat in (db.query(SensorHeartbeat)
                 .filter(SensorHeartbeat.tenant_id == tenant_id, SensorHeartbeat.plane == "mcp").all()):
        names: dict[str, int] = {}
        if isinstance(beat.tools, dict):
            for name, n in beat.tools.items():
                if isinstance(name, str) and name.strip():
                    try:
                        names[name.strip()[:128]] = int(n or 0)
                    except (TypeError, ValueError):
                        names[name.strip()[:128]] = 0
        if (beat.tool or "").strip():
            names.setdefault(beat.tool.strip()[:128], int(beat.count or 0))
        for name, n in names.items():
            counts[name] = counts.get(name, 0) + max(n, 0)
            prev = seen.get(name)
            if beat.last_seen and (prev is None or beat.last_seen > prev):
                seen[name] = beat.last_seen
    out = []
    for name in _take(sorted(counts, key=str.lower), "mcp-tool", truncated):
        out.append(_component(
            refs, "mcp-tool", name, ctype="library", name=name, inventory="mcp-tool", group="mcp",
            description="MCP tool name counted on a sensor heartbeat. The heartbeat does not record which server exposed it.",
            props=[("palivane:calls", counts[name]), ("palivane:last-seen", _z(seen.get(name)))],
        ))
    return out


def _ai_apps(db: Session, tenant_id: int, sanctioned: str, refs: _Refs,
             truncated: list[str]) -> list[dict]:
    from .discovery import build_inventory

    inv = build_inventory(db, tenant_id, sanctioned or "")
    tools = sorted(inv.get("tools") or [], key=lambda t: (t.get("tool") or "").lower())
    out = []
    for tool in _take(tools, "ai-app", truncated):
        name = tool.get("tool") or ""
        if not name:
            continue
        out.append(_component(
            refs, "ai-app", name, ctype="application", name=name, inventory="ai-app",
            group=tool.get("category") or "",
            description=f"{tool.get('category_label') or 'AI application'} in the shadow-AI discovery inventory.",
            external=_website(tool.get("domain") or ""),
            props=[
                ("palivane:domain", tool.get("domain") or ""),
                ("palivane:sanctioned", bool(tool.get("sanctioned"))),
                ("palivane:users", tool.get("user_count") or 0),
                ("palivane:events", tool.get("events") or 0),
                ("palivane:sensitive-events", tool.get("sensitive_events") or 0),
                ("palivane:sources", ",".join(tool.get("sources") or [])),
                ("palivane:risk", tool.get("risk") or 0),
                ("palivane:last-seen", tool.get("last_seen") or ""),
            ],
        ))
    return out


def _browser_ai(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .detectors.ext_guard import classify_browser_extension
    from .models import BrowserExtension

    rolled: dict[str, dict] = {}
    for row in db.query(BrowserExtension).filter(BrowserExtension.tenant_id == tenant_id).all():
        product = classify_browser_extension(row.ext_id)
        if not product:
            continue
        s = rolled.setdefault(row.ext_id, {
            "name": product, "version": "", "devices": set(), "seen": None, "enabled": 0,
        })
        if row.device:
            s["devices"].add(row.device)
        if row.enabled:
            s["enabled"] += 1
        if row.version:
            s["version"] = row.version
        if row.last_seen and (s["seen"] is None or row.last_seen > s["seen"]):
            s["seen"] = row.last_seen
    out = []
    for ext_id in _take(sorted(rolled), "browser-extension", truncated):
        s = rolled[ext_id]
        out.append(_component(
            refs, "browser-ext", ext_id, ctype="application", name=s["name"],
            inventory="browser-extension", version=s["version"],
            description="AI browser extension reported by Palivane's extension.",
            props=[
                ("palivane:extension-id", ext_id),
                ("palivane:devices", len(s["devices"])),
                ("palivane:enabled-devices", s["enabled"]),
                ("palivane:last-seen", _z(s["seen"])),
            ],
        ))
    return out


def _model_key(subject: str) -> str:
    subject = (subject or "").strip()
    wrapped = _RESPONSE_MODEL.match(subject)
    if wrapped:
        subject = wrapped.group(1).strip()
    if not _MODEL_ID.match(subject) or subject.lower() in _SKIP_MODELS:
        return ""
    return subject


def _models(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import Finding

    rolled: dict[str, dict] = {}
    rows = (db.query(Finding.subject, func.count(Finding.id), func.max(Finding.last_seen))
            .filter(Finding.tenant_id == tenant_id, Finding.surface == "llm_io")
            .group_by(Finding.subject).all())
    for subject, n, seen in rows:
        key = _model_key(subject or "")
        if not key:
            continue
        s = rolled.setdefault(key, {"findings": 0, "seen": None})
        s["findings"] += int(n or 0)
        if seen and (s["seen"] is None or seen > s["seen"]):
            s["seen"] = seen
    out = []
    for name in _take(sorted(rolled, key=str.lower), "model", truncated):
        s = rolled[name]
        supplier = _supplier(name)
        card = {
            "modelParameters": {"task": "text-generation"},
            "properties": _props([
                ("palivane:observed-via", "llm-gateway"),
                ("palivane:task-source", "inferred-from-gateway"),
            ]),
        }
        out.append(_component(
            refs, "model", name, ctype="machine-learning-model", name=name, inventory="model",
            supplier=supplier,
            description="Model identifier observed on the Palivane LLM gateway. Weights, training data, and prompts are not in this BOM.",
            model_card=card,
            props=[("palivane:findings", s["findings"]), ("palivane:last-seen", _z(s["seen"]))],
        ))
    return out


def _passport_crypto(row, now: datetime) -> dict:
    live = row.revoked_at is None and (row.expires_at is None or row.expires_at > now)
    material = {"type": "token", "id": str(row.id), "state": "active" if live else "deactivated"}
    created = _z(row.issued_at)
    if created:
        material["creationDate"] = created
        material["activationDate"] = created
    expires = _z(row.expires_at)
    if expires:
        material["expirationDate"] = expires
    return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material}


def _passports(db: Session, tenant_id: int, refs: _Refs, truncated: list[str], now: datetime) -> list[dict]:
    from .models import Passport

    rows = (db.query(Passport).filter(Passport.tenant_id == tenant_id)
            .order_by(Passport.id).all())
    out = []
    for row in _take(rows, "passport", truncated):
        scope = row.scope or {}
        live = row.revoked_at is None and (row.expires_at is None or row.expires_at > now)
        out.append(_component(
            refs, "passport", str(row.id), ctype="cryptographic-asset",
            name=f"Capability passport for {row.agent_name or row.agent_id}",
            inventory="passport",
            description="Signed capability scope for one agent. The token and its jti are not included.",
            crypto=_passport_crypto(row, now),
            props=[
                ("palivane:agent", row.agent_name or ""),
                ("palivane:live", live),
                ("palivane:servers", ",".join(scope.get("servers") or [])),
                ("palivane:tools", ",".join(scope.get("tools") or [])),
                ("palivane:commands", ",".join(scope.get("commands") or [])),
                ("palivane:providers", ",".join(scope.get("providers") or [])),
                ("palivane:uses", row.uses or 0),
                ("palivane:note", row.note or ""),
                ("palivane:issued-by", row.issued_by or ""),
            ],
        ))
    return out


def _oauth_grants(db: Session, tenant_id: int, refs: _Refs, truncated: list[str]) -> list[dict]:
    from .models import DiscoveredUsage

    rows = (db.query(DiscoveredUsage)
            .filter(DiscoveredUsage.tenant_id == tenant_id, DiscoveredUsage.source == "oauth")
            .order_by(DiscoveredUsage.sensitive_count.desc(), DiscoveredUsage.tool, DiscoveredUsage.actor)
            .all())
    out = []
    for row in _take(rows, "oauth-grant", truncated):
        sensitive = bool(row.sensitive_count)
        out.append(_service(
            refs, "oauth-grant", f"{row.tool}:{row.actor}",
            name=f"{row.tool} grant for {row.actor or 'unknown'}",
            inventory="oauth-grant",
            provider=row.tool or "unknown",
            classification="confidential" if sensitive else "internal",
            description=("OAuth grant of an AI app into a SaaS tenant. Scope lists are not kept after "
                         "ingest; sensitive means the grant held a broad data scope when it was recorded. "
                         "A later capture observation replaces the source, and the app stays in the inventory."),
            data_name="saas data",
            data_description="Data the granted app can read from the SaaS tenant, plus prompts sent to it.",
            props=[
                ("palivane:actor", row.actor or ""),
                ("palivane:tool", row.tool or ""),
                ("palivane:domain", row.domain or ""),
                ("palivane:sensitive", sensitive),
                ("palivane:events", row.event_count or 0),
                ("palivane:account-type", row.account_type or ""),
                ("palivane:last-seen", _z(row.last_seen)),
            ],
        ))
    return out


def _warehouse(db: Session, tenant_id: int, refs: _Refs) -> list[dict]:
    from .models import DiscoveredUsage, Finding, SaasConnector

    platforms = {
        "snowflake": {"label": "Snowflake Cortex", "provider": "Snowflake", "functions": set(),
                      "findings": 0, "connectors": [], "events": 0, "seen": None},
        "databricks": {"label": "Databricks", "provider": "Databricks", "functions": set(),
                       "findings": 0, "connectors": [], "events": 0, "seen": None},
    }
    for conn in (db.query(SaasConnector)
                 .filter(SaasConnector.tenant_id == tenant_id,
                         SaasConnector.platform.in_(("snowflake", "databricks"))).all()):
        slot = platforms[conn.platform]
        slot["connectors"].append(conn)
    finding_rows = (db.query(Finding.subject, func.count(Finding.id), func.max(Finding.last_seen))
                    .filter(Finding.tenant_id == tenant_id, Finding.channel == "warehouse")
                    .group_by(Finding.subject).all())
    for subject, n, seen in finding_rows:
        subject = subject or ""
        if subject.startswith("Snowflake Cortex"):
            slot = platforms["snowflake"]
            fn = subject[len("Snowflake Cortex"):].strip().upper()
            if fn:
                slot["functions"].add(fn)
        elif "Databricks" in subject or subject.lower().startswith("databricks"):
            slot = platforms["databricks"]
        else:
            continue
        slot["findings"] += int(n or 0)
        if seen and (slot["seen"] is None or seen > slot["seen"]):
            slot["seen"] = seen
    for tool, events, seen in (db.query(DiscoveredUsage.tool, func.sum(DiscoveredUsage.event_count),
                                        func.max(DiscoveredUsage.last_seen))
                               .filter(DiscoveredUsage.tenant_id == tenant_id)
                               .group_by(DiscoveredUsage.tool).all()):
        key = _WAREHOUSE_TOOLS.get((tool or "").strip().lower())
        if not key:
            continue
        slot = platforms[key]
        slot["events"] += int(events or 0)
        if seen and (slot["seen"] is None or seen > slot["seen"]):
            slot["seen"] = seen

    out = []
    for key in ("snowflake", "databricks"):
        slot = platforms[key]
        if not slot["connectors"] and not slot["findings"] and not slot["events"]:
            continue
        labels = sorted({(c.label or c.platform) for c in slot["connectors"]})
        last_sync = max((c.last_sync_at for c in slot["connectors"] if c.last_sync_at), default=None)
        statuses = sorted({c.last_sync_status for c in slot["connectors"] if c.last_sync_status})
        if key == "snowflake":
            description = ("Snowflake Cortex usage observed by the read-only connector or by discovery. "
                           "Only literal prompts in QUERY_HISTORY are scored; a prompt read from a column "
                           "is not in the SQL, and the model id is not stored separately from the function name.")
            data_description = "Literal prompts extracted from Snowflake QUERY_HISTORY."
        else:
            description = ("Databricks Model Serving usage observed by the read-only connector or by discovery. "
                           "Prompts are read from an AI Gateway inference table when one is configured. "
                           "The served model id is not stored separately from the finding.")
            data_description = "Request prompts read from a Databricks inference table."
        out.append(_service(
            refs, "warehouse", key, name=slot["label"], inventory="warehouse-ai",
            provider=slot["provider"], classification="internal", trust_zone="warehouse",
            description=description, data_description=data_description,
            props=[
                ("palivane:platform", key),
                ("palivane:connectors", ",".join(labels)),
                ("palivane:connector-count", len(slot["connectors"])),
                ("palivane:last-sync", _z(last_sync)),
                ("palivane:last-sync-status", ",".join(statuses)),
                ("palivane:findings", slot["findings"]),
                ("palivane:functions", ",".join(sorted(slot["functions"]))),
                ("palivane:discovered-events", slot["events"]),
                ("palivane:last-seen", _z(slot["seen"])),
            ],
        ))
    return out


def _assemble(org: str, now: datetime, serial: str, components: list[dict], services: list[dict],
              truncated: list[str], root_ref: str, tool_ref: str) -> dict:
    ver = (settings.version or "").strip()
    tool = {
        "type": "application",
        "bom-ref": tool_ref,
        "name": "Palivane",
        "publisher": "Palivane",
        "description": "Generated this AI-BOM from the organization's Palivane inventory.",
    }
    if ver and ver != "dev":
        tool["version"] = ver[:1024]
    count_props = []
    for comp in components:
        kind = next((p["value"] for p in comp.get("properties") or [] if p["name"] == "palivane:inventory"), "")
        if kind:
            count_props.append(kind)
    for svc in services:
        kind = next((p["value"] for p in svc.get("properties") or [] if p["name"] == "palivane:inventory"), "")
        if kind:
            count_props.append(kind)
    totals: dict[str, int] = {}
    for kind in count_props:
        totals[kind] = totals.get(kind, 0) + 1
    child_refs = [c["bom-ref"] for c in components] + [s["bom-ref"] for s in services]
    bom = {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": _z(now),
            "lifecycles": [{"phase": "discovery"}],
            "tools": {"components": [tool]},
            "manufacturer": {"name": "Palivane"},
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": f"{org} AI inventory",
                "description": (
                    "Point-in-time inventory of AI agents, applications, models, MCP servers, "
                    "and related services observed by Palivane for this organization. A plane "
                    "that has not reported is absent, not proven unused. OAuth scope lists are "
                    "not retained after ingest. Warehouse entries are post-hoc monitoring of "
                    "Snowflake Cortex and Databricks."
                ),
                "properties": _props([
                    ("palivane:org", org),
                    ("palivane:spec", SPEC_VERSION),
                    *[(f"palivane:count.{kind}", n) for kind, n in sorted(totals.items())],
                    ("palivane:truncated", ",".join(truncated)),
                ]),
            },
        },
    }
    if components:
        bom["components"] = components
    if services:
        bom["services"] = services
    composition = {"aggregate": "incomplete", "bom-ref": "composition:inventory"}
    if child_refs:
        composition["assemblies"] = child_refs
        bom["dependencies"] = (
            [{"ref": root_ref, "dependsOn": child_refs}]
            + [{"ref": ref, "dependsOn": []} for ref in child_refs]
        )
    bom["compositions"] = [composition]
    return bom


def build_ai_bom(db: Session, tenant_id: int, *, org: str, sanctioned: str = "",
                 now: datetime | None = None, serial: str | None = None) -> dict:
    """A CycloneDX 1.7 document. ``serial`` and ``now`` are injectable so a test can freeze them."""
    now = now or _now()
    serial = serial or f"urn:uuid:{uuid.uuid4()}"
    org = _text(org or "org", 128) or "org"
    refs = _Refs()
    root_ref = refs.claim("inventory", org)
    tool_ref = refs.claim("tool", "palivane")
    truncated: list[str] = []
    components: list[dict] = []
    components += _devices(db, tenant_id, refs, truncated)
    components += _registered_agents(db, tenant_id, refs, truncated)
    components += _coding_agents(db, tenant_id, refs, truncated)
    components += _named_assets(
        db, tenant_id, refs, truncated, "skill", "application", "skill",
        "Agent skill recorded by the device posture inventory.")
    components += _named_assets(
        db, tenant_id, refs, truncated, "plugin", "application", "plugin",
        "Agent plugin recorded by the device posture inventory.")
    components += _ai_apps(db, tenant_id, sanctioned, refs, truncated)
    components += _browser_ai(db, tenant_id, refs, truncated)
    components += _mcp_servers(db, tenant_id, refs, truncated)
    components += _mcp_tools(db, tenant_id, refs, truncated)
    components += _models(db, tenant_id, refs, truncated)
    components += _passports(db, tenant_id, refs, truncated, now)
    services = _oauth_grants(db, tenant_id, refs, truncated) + _warehouse(db, tenant_id, refs)
    components.sort(key=lambda c: c["bom-ref"])
    services.sort(key=lambda s: s["bom-ref"])
    return _assemble(org, now, serial, components, services, truncated, root_ref, tool_ref)


def inventory_counts(bom: dict) -> dict[str, int]:
    """The ``palivane:count.*`` properties on the root component."""
    props = ((bom.get("metadata") or {}).get("component") or {}).get("properties") or []
    out = {}
    for prop in props:
        name = prop.get("name") or ""
        if name.startswith("palivane:count."):
            try:
                out[name.split(".", 1)[1]] = int(prop.get("value") or 0)
            except ValueError:
                continue
    return out


def appendix(bom: dict) -> dict:
    """The closeout's short appendix. The file itself is the evidence-pack attachment."""
    props = ((bom.get("metadata") or {}).get("component") or {}).get("properties") or []
    truncated = next((p.get("value") or "" for p in props if p.get("name") == "palivane:truncated"), "")
    return {
        "spec_version": SPEC_VERSION,
        "schema": SCHEMA_URL,
        "media_type": MEDIA_TYPE,
        "serial_number": bom.get("serialNumber") or "",
        "generated_at": ((bom.get("metadata") or {}).get("timestamp") or ""),
        "download": "/api/export/ai-bom",
        "attachment": "ai-bom.cdx.json",
        "counts": inventory_counts(bom),
        "truncated": [p for p in truncated.split(",") if p],
        "note": (
            "CycloneDX AI-BOM of the current inventory, not of this window: devices, "
            "registered and discovered agents, AI apps, MCP servers and tools, models seen "
            "on the gateway, capability passports, OAuth grants to AI apps, and Snowflake "
            "Cortex and Databricks usage. The evidence pack attaches that inventory as "
            "ai-bom.cdx.json. A class with no row was not observed."
        ),
    }


def dumps(bom: dict) -> str:
    import json
    return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
