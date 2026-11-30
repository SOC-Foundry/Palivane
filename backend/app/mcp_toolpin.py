"""Fleet-wide pin of an MCP server's tool list — the rug-pull check.

`palivane-mcp` pins the launcher binary on the device. That hash does not move when
the package behind npx/uvx is replaced, and a remote HTTP/SSE server has no binary
at all. This pins what the model is actually offered: each tool's name, description
and input schema.

The pin is one row per tenant, server and transport (local stdio vs remote HTTP),
not per device. The first catalog any device reports is the approval. A later
catalog with a different hash is a finding through the normal detector path
(`mcp_tool_pin`), and in enforce mode the server stays blocked until an admin
re-approves the new list. Every device that reports in is recorded on the row, so
the console shows the change once, for the whole fleet.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy.exc import IntegrityError

from .models import McpToolPin

_REMOTE = {"http", "sse", "streamable-http", "websocket"}
_DESC_MAX = 4000
_SCHEMA_MAX = 8000
_TOOLS_MAX = 200
_DEVICE_CAP = 40
_SIGNAL_CLIP = 1500
_FLEET_CLIP = 4000


def server_key(server: str) -> str:
    """Identity of a server for the pin: case-folded, no scheme or path."""
    s = (server or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/")[0].split("?")[0]
    if s.endswith("."):
        s = s[:-1]
    return s[:200]


def transport_class(transport: str) -> str:
    """`remote` for HTTP/SSE MCP, `local` for stdio and anything else with a name."""
    return "remote" if (transport or "").strip().lower() in _REMOTE else "local"


def _schema_value(schema) -> dict:
    if not isinstance(schema, dict):
        return {}
    try:
        raw = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return {}
    if len(raw.encode()) <= _SCHEMA_MAX:
        return json.loads(raw)
    return {"_oversize": hashlib.sha256(raw.encode()).hexdigest()}


def canonicalize(tools: list | None) -> list[dict]:
    """Sorted, bounded catalog. Key order in a schema does not count as a change;
    the description text does, including its whitespace."""
    out: list[dict] = []
    for t in tools or []:
        if not isinstance(t, dict):
            continue
        name = str(t.get("name") or "").strip()[:200]
        if not name:
            continue
        desc = t.get("description") if isinstance(t.get("description"), str) else ""
        if not isinstance(desc, str):
            desc = str(desc or "")
        desc = desc[:_DESC_MAX]
        schema = t.get("input_schema")
        if schema is None:
            schema = t.get("inputSchema")
        out.append({"name": name, "description": desc, "input_schema": _schema_value(schema)})
    out.sort(key=lambda t: (t["name"], t["description"],
                            json.dumps(t["input_schema"], sort_keys=True, separators=(",", ":"))))
    # Past this, a server is not a tool catalog anyone can review. The pin covers the
    # first 200 by name; canonicalize is idempotent on its own output.
    return out[:_TOOLS_MAX]


def _hash_canon(canon: list) -> str:
    blob = json.dumps(canon, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def pin_hash(tools: list | None) -> str:
    return _hash_canon(canonicalize(tools))


def _tool_key(t: dict) -> tuple:
    return (t["description"], json.dumps(t["input_schema"], sort_keys=True, separators=(",", ":")))


def diff_tools(before: list | None, after: list | None) -> dict:
    """Added, removed and changed tools. `before`/`after` may be raw or canonical."""
    b = canonicalize(before)
    a = canonicalize(after)

    def groups(rows: list[dict]) -> dict[str, list[dict]]:
        g: dict[str, list[dict]] = {}
        for t in rows:
            g.setdefault(t["name"], []).append(t)
        return g

    gb, ga = groups(b), groups(a)
    added: list[dict] = []
    removed: list[dict] = []
    changed: list[dict] = []
    for name in sorted(set(ga) - set(gb)):
        added.extend(ga[name])
    for name in sorted(set(gb) - set(ga)):
        removed.extend(gb[name])
    for name in sorted(set(ga) & set(gb)):
        bs = sorted(gb[name], key=_tool_key)
        as_ = sorted(ga[name], key=_tool_key)
        if [_tool_key(t) for t in bs] == [_tool_key(t) for t in as_]:
            continue
        n = min(len(bs), len(as_))
        for i in range(n):
            entry: dict = {"name": name}
            if bs[i]["description"] != as_[i]["description"]:
                entry["description"] = {"before": bs[i]["description"], "after": as_[i]["description"]}
            if bs[i]["input_schema"] != as_[i]["input_schema"]:
                entry["schema"] = {"before": bs[i]["input_schema"], "after": as_[i]["input_schema"]}
            if len(entry) > 1:
                changed.append(entry)
        removed.extend(bs[n:])
        added.extend(as_[n:])
    return {"added": added, "removed": removed, "changed": changed}


def _clip(text: str, n: int) -> str:
    text = text or ""
    return text if len(text) <= n else text[:n] + "…"


def _clip_schema(schema: dict, limit: int) -> dict:
    try:
        raw = json.dumps(schema or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return {}
    if len(raw) <= limit:
        return schema or {}
    return {"_truncated": True, "sha256": hashlib.sha256(raw.encode()).hexdigest()[:16]}


def _clip_tool(t: dict, n: int) -> dict:
    return {"name": t.get("name") or "", "description": _clip(t.get("description") or "", n),
            "input_schema": _clip_schema(t.get("input_schema") or {}, n)}


def _clip_change(c: dict, n: int) -> dict:
    out: dict = {"name": c.get("name") or ""}
    if "description" in c:
        out["description"] = {"before": _clip(c["description"].get("before") or "", n),
                              "after": _clip(c["description"].get("after") or "", n)}
    if "schema" in c:
        out["schema"] = {"before": _clip_schema(c["schema"].get("before") or {}, n),
                         "after": _clip_schema(c["schema"].get("after") or {}, n)}
    return out


def public_diff(diff: dict, pin_id: int | None, server: str, transport: str, clip: int) -> dict:
    def take(rows, n=20):
        return rows[:n]

    added, removed, changed = diff.get("added") or [], diff.get("removed") or [], diff.get("changed") or []
    return {
        "pin_id": pin_id,
        "server": server,
        "transport": transport,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": [_clip_tool(t, clip) for t in take(added)],
        "removed": [_clip_tool(t, clip) for t in take(removed)],
        "changed": [_clip_change(c, clip) for c in take(changed)],
    }


def summarize(server: str, transport: str, diff: dict) -> str:
    """One paragraph for the finding and the alert. The structured diff carries the rest."""
    where = "remote" if transport == "remote" else "local"

    def names(rows, key="name"):
        shown = ", ".join((r.get(key) or "") for r in rows[:8])
        extra = f" (+{len(rows) - 8} more)" if len(rows) > 8 else ""
        return f"{shown}{extra}" if shown else ""

    bits = []
    if diff["added"]:
        bits.append(f"added {len(diff['added'])} ({names(diff['added'])})")
    if diff["removed"]:
        bits.append(f"removed {len(diff['removed'])} ({names(diff['removed'])})")
    if diff["changed"]:
        bits.append(f"changed {len(diff['changed'])} ({names(diff['changed'])})")
    lead = f"The approved tool list for {where} MCP server '{server}' changed"
    lead += f": {'; '.join(bits)}." if bits else "."
    lines = [lead, "The pin is shared by every device in the org, so this was raised from whichever device reported the new list."]
    for c in diff["changed"][:4]:
        if "description" in c:
            lines.append(
                f"{c['name']} description was \"{_clip(c['description']['before'], 180)}\" "
                f"and is now \"{_clip(c['description']['after'], 180)}\".")
        if "schema" in c:
            lines.append(f"{c['name']} input schema changed.")
    for t in diff["added"][:3]:
        if t.get("description"):
            lines.append(f"New tool {t['name']}: \"{_clip(t['description'], 180)}\".")
    lines.append("Re-approve the new list in Fleet if the change is expected. "
                 "In enforce mode this server is blocked until then.")
    return " ".join(lines)[:2000]


def _fold(kind: str, key: str, digest: str) -> str:
    return f"toolpin:{kind}:{key}:{digest[:16]}"


def _signal(server: str, transport: str, diff: dict, detail: str, pin_id: int | None, fold: str) -> dict:
    return {
        "category": "mcp_tool_pin",
        "title": "MCP server tool list changed since it was approved",
        "detail": detail,
        "weight": 0.92,
        "confidence": 0.95,
        "detector": "mcp_guard",
        "evidence": f"server={server} transport={transport}"[:200],
        "check": "mcp_tool_pin",
        "fold": fold,
        "tool_diff": public_diff(diff, pin_id, server, transport, _SIGNAL_CLIP),
    }


def _touch_device(devices, actor: str, client: str, digest: str, match: bool, now: datetime) -> list:
    actor, client = (actor or "")[:320], (client or "")[:48]
    stamp = now.isoformat()
    out = []
    found = False
    for d in devices or []:
        if not isinstance(d, dict):
            continue
        if (d.get("actor") or "") == actor and (d.get("client") or "") == client:
            out.append({"actor": actor, "client": client, "hash": digest,
                        "match": bool(match), "last_seen": stamp})
            found = True
        else:
            out.append(dict(d))
    if not found:
        out.append({"actor": actor, "client": client, "hash": digest,
                    "match": bool(match), "last_seen": stamp})
    out.sort(key=lambda d: d.get("last_seen") or "", reverse=True)
    return out[:_DEVICE_CAP]


def _lookup(db, tenant_id: int, key: str, kind: str) -> McpToolPin | None:
    return (db.query(McpToolPin)
              .filter(McpToolPin.tenant_id == tenant_id,
                      McpToolPin.server == key,
                      McpToolPin.transport == kind)
              .one_or_none())


def _drift_payload(row: McpToolPin) -> dict:
    diff = diff_tools(row.tools or [], row.observed_tools or [])
    detail = summarize(row.server, row.transport, diff)
    fold = _fold(row.transport, row.server, row.observed_hash or "")
    return {
        "drifted": True,
        "meta": {
            "tool_pin_status": "mismatch",
            "tool_pin_on_list": False,
            "tool_pin_detail": detail,
            "tool_pin_diff": public_diff(diff, row.id, row.server, row.transport, _SIGNAL_CLIP),
            "tool_pin_fold": fold,
        },
        "signal": _signal(row.server, row.transport, diff, detail, row.id, fold),
    }


def consider(db, tenant_id: int | None, server: str, transport: str,
             tools: list | None, actor: str, client: str) -> dict:
    """Compare one report to the fleet pin. `tools is None` means this event carried
    no catalog (a tool call). An empty list is a real catalog.

    Returns {drifted, meta, signal?}. `meta` is merged into the detector input.
    The signal dict is attached to an enforce-mode tool-call verdict so the client
    can name the reason; the finding itself is raised only from a catalog report
    (`tool_pin_on_list`), through mcp_guard, so calls do not each become a finding.
    Commits the pin row. Never called for an unbound tenant."""
    empty = {"drifted": False, "meta": {}}
    if tenant_id is None:
        return empty
    key = server_key(server)
    if not key:
        return empty
    kind = transport_class(transport)
    row = _lookup(db, tenant_id, key, kind)
    if tools is None:
        if row is not None and row.status == "drifted":
            return _drift_payload(row)
        return empty

    catalog = canonicalize(tools)
    if not catalog and row is None:
        # Don't let a not-ready empty list become the approval the real list then "changes".
        return empty
    digest = _hash_canon(catalog)
    now = datetime.now(timezone.utc)
    if row is None:
        row = McpToolPin(
            tenant_id=tenant_id, server=key, transport=kind,
            pin_hash=digest, tools=catalog, status="pinned",
            observed_hash=digest, observed_tools=catalog,
            devices=_touch_device([], actor, client, digest, True, now),
            approved_by=(actor or "")[:320], created_at=now, approved_at=now, last_seen=now)
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            row = _lookup(db, tenant_id, key, kind)
            if row is None:
                raise
        else:
            return {"drifted": False, "meta": {"tool_pin_status": "new", "tool_pin_on_list": False}}

    match = digest == row.pin_hash
    diff = {} if match else diff_tools(row.tools or [], catalog)
    row.observed_hash = digest
    row.observed_tools = catalog
    row.last_seen = now
    row.status = "pinned" if match else "drifted"
    row.devices = _touch_device(row.devices, actor, client, digest, match, now)
    detail = "" if match else summarize(key, kind, diff)
    fold = "" if match else _fold(kind, key, digest)
    pin_id = row.id
    db.commit()
    if match:
        return {"drifted": False, "meta": {"tool_pin_status": "ok", "tool_pin_on_list": False}}
    sig = _signal(key, kind, diff, detail, pin_id, fold)
    return {
        "drifted": True,
        "meta": {
            "tool_pin_status": "mismatch",
            "tool_pin_on_list": True,
            "tool_pin_detail": detail,
            "tool_pin_diff": sig["tool_diff"],
            "tool_pin_fold": fold,
        },
        "signal": sig,
    }


def check_enabled(db, tenant_id: int | None, actor: str, channel: str, claimed: bool) -> bool:
    """Whether the mcp_tool_pin policy check is on for this actor. A disabled check
    still records the pin, but it does not block."""
    from .models import PolicyOverride, Tenant
    from .policies import parse_disabled, resolve_disabled
    if tenant_id is None:
        return True
    tenant = db.get(Tenant, tenant_id)
    base = parse_disabled(getattr(tenant, "disabled_checks", "") if tenant else "")
    overrides = (db.query(PolicyOverride).filter(PolicyOverride.tenant_id == tenant_id).all()
                 if tenant is not None else [])
    disabled, _ = resolve_disabled(base, actor or "", overrides,
                                   channel=channel or "", claimed=claimed)
    return "mcp_tool_pin" not in disabled


def approve(db, tenant_id: int, pin_id: int, by: str) -> dict | None:
    """Accept the latest reported catalog as the new pin. None when it isn't this tenant's."""
    row = (db.query(McpToolPin)
             .filter(McpToolPin.tenant_id == tenant_id, McpToolPin.id == pin_id)
             .one_or_none())
    if row is None:
        return None
    now = datetime.now(timezone.utc)
    if row.observed_hash:
        row.pin_hash = row.observed_hash
        row.tools = row.observed_tools or []
    row.status = "pinned"
    row.approved_by = (by or "")[:320]
    row.approved_at = now
    row.devices = _touch_matches(row.devices, row.pin_hash)
    db.commit()
    db.refresh(row)
    return to_dict(row)


def _touch_matches(devices, pin_hash: str) -> list:
    out = []
    for d in devices or []:
        if not isinstance(d, dict):
            continue
        d = dict(d)
        d["match"] = bool(pin_hash) and d.get("hash") == pin_hash
        out.append(d)
    return out


def to_dict(row: McpToolPin) -> dict:
    diff = None
    summary = ""
    if row.status == "drifted":
        raw = diff_tools(row.tools or [], row.observed_tools or [])
        diff = public_diff(raw, row.id, row.server, row.transport, _FLEET_CLIP)
        summary = summarize(row.server, row.transport, raw)
    devices = [d for d in (row.devices or []) if isinstance(d, dict)]
    return {
        "id": row.id,
        "server": row.server,
        "transport": row.transport,
        "status": row.status,
        "pin_hash": row.pin_hash or "",
        "observed_hash": row.observed_hash or "",
        "tool_count": len(row.tools or []),
        "observed_tool_count": len(row.observed_tools or []),
        "approved_by": row.approved_by or "",
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "devices": devices,
        "device_count": len(devices),
        "matching_devices": sum(1 for d in devices if d.get("match")),
        "diff": diff,
        "summary": summary,
    }


def list_pins(db, tenant_id: int) -> list[dict]:
    rows = db.query(McpToolPin).filter(McpToolPin.tenant_id == tenant_id).all()

    def _stamp(r: McpToolPin) -> float:
        return r.last_seen.timestamp() if r.last_seen else 0.0

    rows.sort(key=lambda r: (r.status != "drifted", -_stamp(r), r.server))
    return [to_dict(r) for r in rows]
