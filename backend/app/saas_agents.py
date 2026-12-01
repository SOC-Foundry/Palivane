"""Read-only inventory of agents employees build inside SaaS products.

Copilot Studio agents live in Dataverse (the `bot` table). Agentforce agents are
BotDefinition rows whose Type is InternalCopilot or ExternalCopilot. Both are pulled
with the same client-credentials helpers the Microsoft 365 and Salesforce connectors
already use, and only with GET / query calls.

Each agent records its maker, what it connects to (connectors, actions, knowledge
sources), and the permissions it inherits: a Copilot Studio connector runs as the
connection's owner, and an Agentforce action runs as the agent's user. A published
agent shared with the whole org (or, for Agentforce, outside it) that can write is
handed to the findings path.

ChatGPT Enterprise custom GPTs are not fetched. The published ChatGPT Admin API does
not list them. See docs/saas-agents.md. Nothing here has been run against a live
tenant; the tests mock the documented response shapes.
"""

from __future__ import annotations

import re
import urllib.parse
from collections import defaultdict

from .detectors.saas_agent import agent_is_risky

_MAX_ROWS = 2000
_SF_AGENT_API = "v64.0"   # BotVersion is 63.0+, GenAiPluginDefinition is 62.0+

# Documented bot.accesscontrolpolicy. 0 and 3 are anyone; 1 and 2 are a limited set.
_COPILOT_AUDIENCE = {
    0: ("org", "Any"),
    1: ("readers", "Agent readers"),
    2: ("group", "Group membership"),
    3: ("org", "Any (multi-tenant)"),
}
_COPILOT_AUTH = {
    0: "Unspecified",
    1: "None",
    2: "Integrated",
    3: "Custom Entra ID",
    4: "Generic OAuth2",
}
# botcomponent.componenttype values that carry the things an agent reaches.
_KNOWLEDGE = 16
_TOPIC_TYPES = {0, 9}
_ACTION_TYPES = {9, 15, 17}

_WRITE_WORDS = {"create", "update", "delete", "send", "post", "patch", "put",
                "write", "upload", "upsert", "insert", "remove"}
_READ_WORDS = {"get", "list", "search", "read", "query", "retrieve", "find", "fetch"}
_OP_ID = re.compile(r'(?i)["\']?operationId["\']?\s*[:=]\s*["\']([A-Za-z][A-Za-z0-9_.-]{0,80})')
_URL = re.compile(r"https://[^\s\"'<>]{8,200}")
_SF_ID = re.compile(r"^[A-Za-z0-9]{15,18}$")
_DV_HOST = re.compile(
    r"(?i)^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"
    r"\.(?:dynamics\.com|microsoftdynamics\.(?:us|de))$")

CHATGPT_GPT_UNSUPPORTED = (
    "ChatGPT Enterprise's published Admin API does not list custom GPTs. "
    "The documented workspace routes (https://api.chatgpt.com/v1) cover members, "
    "usage limits, compliance logs, app settings such as the SharePoint site "
    "allowlist, and triggering one Workspace Agent you already know the id of. "
    "None of them is an inventory of custom GPTs with their maker, actions, "
    "knowledge sources, or sharing. Palivane does not call an undocumented URL. "
    "This was checked against the public Admin API reference on 2026-11-30 and "
    "has not been validated against a live workspace. See docs/saas-agents.md."
)


def fetch_chatgpt_enterprise(creds: dict) -> list[dict]:
    """There is no documented custom-GPT inventory, so a sync can only say so."""
    raise _error(CHATGPT_GPT_UNSUPPORTED)


def classify_access(text: str) -> str:
    """Read or write, from a connector operation id or an Agentforce action name.

    'CreateItem' and 'Create Record' are writes; 'GetItems' and 'Query Records' are
    reads. Anything else stays unknown, and unknown never becomes a finding: a
    connector whose operation the API did not spell out is listed, not flagged."""
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text or "")
    words = re.sub(r"[^A-Za-z]+", " ", spaced).lower().split()
    if any(w in _WRITE_WORDS for w in words):
        return "write"
    if any(w in _READ_WORDS for w in words):
        return "read"
    return "unknown"


def _error(message: str):
    from .saas_connectors import ConnectorError
    return ConnectorError(message)


def _http(url: str, **kw) -> dict:
    from .saas_connectors import _http_json
    return _http_json(url, **kw)


def _clip(value, n: int) -> str:
    return (value or "").strip()[:n]


def _words_of(blob: str) -> list[str]:
    return [m.group(1) for m in _OP_ID.finditer((blob or "")[:100_000])]


def _stronger(a: str, b: str) -> str:
    rank = {"write": 2, "read": 1, "unknown": 0}
    return a if rank.get(a, 0) >= rank.get(b, 0) else b


# --- Copilot Studio (Dataverse) ----------------------------------------------------------

def _validate_dataverse_url(url: str) -> str:
    """The environment's instance URL, nothing else. Admin-supplied, so it has to be
    the Dataverse host Microsoft documents (https://<org>.crm[N].dynamics.com) before
    a bearer token is sent there."""
    raw = (url or "").strip()
    parts = urllib.parse.urlsplit(raw)
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or not host or parts.username or parts.password
            or parts.query or parts.fragment or parts.path not in ("", "/")):
        raise _error("environment_url must be an https Dataverse instance URL "
                     "(https://<org>.crm.dynamics.com) with no path or query")
    if not _DV_HOST.fullmatch(host):
        raise _error("environment_url must be the Dataverse instance URL "
                     "(it ends in .dynamics.com), not a custom domain")
    return f"https://{host}"


def _dataverse_urls(creds: dict) -> list[tuple[str, str]]:
    """(display, instance URL) for every environment to read.

    environment_url skips the Power Platform admin API, which needs the app
    registered as a tenant-wide management application. Without it, environments
    come from the documented list-environments call."""
    raw = (creds.get("environment_url") or "").replace("\n", ",")
    pasted = [p.strip() for p in raw.split(",") if p.strip()]
    if pasted:
        urls = [_validate_dataverse_url(p) for p in pasted]
        return [(urllib.parse.urlsplit(u).netloc, u) for u in urls]
    return _list_environments(creds)


def _list_environments(creds: dict) -> list[tuple[str, str]]:
    from .saas_connectors import ConnectorError, _microsoft_access_token
    try:
        token = _microsoft_access_token(
            creds, scope="https://api.bap.microsoft.com/.default", what="copilot_studio")
    except ConnectorError as e:
        raise _error("could not list Power Platform environments (" + str(e) + "). "
                     "Register the app as a Power Platform management application, "
                     "or set environment_url to each Dataverse instance URL.") from e
    url = ("https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/"
           "scopes/admin/environments?api-version=2020-10-01"
           "&$expand=properties.capacity,properties.addons")
    rows, _truncated = _odata(url, {"Authorization": f"Bearer {token}"})
    found: list[tuple[str, str]] = []
    for env in rows:
        props = env.get("properties") or {}
        meta = props.get("linkedEnvironmentMetadata") or {}
        instance = (meta.get("instanceUrl") or "").strip()
        if not instance or (meta.get("instanceState") or "Ready") != "Ready":
            continue
        if (props.get("databaseType") or "CommonDataService") not in ("", "CommonDataService"):
            continue
        try:
            instance = _validate_dataverse_url(instance)
        except Exception:
            continue
        display = props.get("displayName") or meta.get("friendlyName") or urllib.parse.urlsplit(instance).netloc
        found.append((str(display), instance))
    if not found:
        raise _error("no Ready Dataverse environment was visible to this app. "
                     "Set environment_url to the instance URL, or register the app "
                     "as a Power Platform management application.")
    return found


def _odata(url: str, headers: dict) -> tuple[list, bool]:
    rows: list = []
    seen: set[str] = set()
    truncated = False
    while url and url not in seen and len(rows) < _MAX_ROWS:
        seen.add(url)
        data = _http(url, headers=headers)
        rows.extend(data.get("value") or [])
        url = data.get("@odata.nextLink") or data.get("nextLink") or ""
        if len(rows) >= _MAX_ROWS and url:
            truncated = True
            break
    if len(rows) > _MAX_ROWS:
        truncated = True
    return rows[:_MAX_ROWS], truncated


def _dv_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "OData-MaxVersion": "4.0",
        "OData-Version": "4.0",
        "Prefer": 'odata.maxpagesize=200,odata.include-annotations="OData.Community.Display.V1.FormattedValue"',
    }


def _env_key(display: str, instance: str) -> str:
    host = urllib.parse.urlsplit(instance).netloc
    label = (display or host).strip()
    if not label or label == host:
        return host[:255]
    return f"{label[:180]} ({host})"[:255]


def _owner_email(record: dict, expand: str = "owninguser") -> str:
    user = record.get(expand) or {}
    if isinstance(user, dict):
        who = (user.get("internalemailaddress") or user.get("domainname")
               or user.get("fullname") or "")
        if who:
            return str(who)
    return str(record.get("_ownerid_value") or "")


def fetch_copilot_studio(creds: dict) -> dict:
    """One tenant's Copilot Studio agents. Returns agents, the environments read
    completely (safe to replace), and warnings for environments that were not."""
    from .saas_connectors import ConnectorError, _microsoft_access_token
    if not ((creds.get("tenant_id") or "").strip() and (creds.get("client_id") or "").strip()
            and creds.get("client_secret")):
        raise _error("copilot_studio needs tenant_id, client_id and client_secret")
    targets = _dataverse_urls(creds)
    agents: list[dict] = []
    replaced: list[str] = []
    warnings: list[str] = []
    truncated = False
    for display, instance in targets:
        key = _env_key(display, instance)
        try:
            scope = urllib.parse.urlsplit(instance).scheme + "://" + urllib.parse.urlsplit(instance).netloc + "/.default"
            token = _microsoft_access_token(creds, scope=scope, what="copilot_studio")
            hdrs = _dv_headers(token)
            base = instance.rstrip("/") + "/api/data/v9.2"
            bots, bot_cut = _odata(
                base + "/bots?$select=botid,name,schemaname,accesscontrolpolicy,"
                "authenticationmode,publishedon,componentstate,_ownerid_value"
                "&$expand=owninguser($select=internalemailaddress,fullname,domainname)",
                hdrs)
            components, comp_cut = _odata(
                base + "/botcomponents?$select=name,schemaname,componenttype,componentstate,"
                "data,content,_parentbotid_value"
                "&$expand=botcomponent_connectionreference($select=connectionreferenceid,"
                "connectionreferencedisplayname,connectionreferencelogicalname,connectorid)",
                hdrs)
            refs, ref_cut = _odata(
                base + "/connectionreferences?$select=connectionreferenceid,"
                "connectionreferencedisplayname,connectionreferencelogicalname,connectorid"
                "&$expand=owninguser($select=internalemailaddress,fullname)",
                hdrs)
        except ConnectorError as e:
            warnings.append(f"{key}: {str(e)[:180]}")
            continue
        if bot_cut or comp_cut or ref_cut:
            truncated = True
            warnings.append(f"{key}: inventory stopped at {_MAX_ROWS} rows; this environment was not replaced")
            agents.extend(_copilot_agents(bots, components, refs, key))
            continue
        agents.extend(_copilot_agents(bots, components, refs, key))
        replaced.append(key)
    if not replaced and warnings and not agents:
        raise _error("Copilot Studio inventory failed. " + " ".join(warnings[:4]))
    return {"agents": agents, "environments": replaced, "warnings": warnings[:8],
            "truncated": truncated}


def _copilot_agents(bots, components, refs, environment: str) -> list[dict]:
    by_id = {}
    for ref in refs:
        rid = ref.get("connectionreferenceid")
        if rid:
            by_id[rid] = ref
    by_bot: dict[str, list] = defaultdict(list)
    for comp in components:
        if comp.get("componentstate") in (2, 3):
            continue
        parent = comp.get("_parentbotid_value")
        if parent:
            by_bot[parent].append(comp)
    out = []
    for bot in bots:
        if bot.get("componentstate") in (2, 3):
            continue
        bid = str(bot.get("botid") or "")
        if not bid:
            continue
        state = bot.get("componentstate")
        if state == 0 or (state is None and bot.get("publishedon")):
            status = "published"
        elif state == 1:
            status = "unpublished"
        elif bot.get("publishedon"):
            status = "published"
        else:
            status = "unknown"
        audience, audience_label = _COPILOT_AUDIENCE.get(
            bot.get("accesscontrolpolicy"), ("unknown", "Unknown"))
        auth = _COPILOT_AUTH.get(bot.get("authenticationmode"), "Unknown")
        maker = _owner_email(bot)
        connections, owners = _copilot_connections(by_bot.get(bid, []), by_id)
        grants = [f"Authentication: {auth}", f"Who can use it: {audience_label}"]
        for ref_name, owner in owners[:8]:
            grants.append(f"Connection {ref_name} is owned by {owner}" if owner
                          else f"Connection {ref_name}: owner was not returned")
        principal = next((o for _n, o in owners if o), "") or maker
        agent = {
            "platform": "copilot_studio",
            "external_id": bid,
            "name": bot.get("name") or bot.get("schemaname") or bid,
            "owner": maker,
            "audience": audience,
            "audience_label": audience_label,
            "authentication": auth,
            "environment": environment,
            "status": status,
            "connections": connections[:40],
            "permissions": [{
                "principal": principal or maker or "unknown",
                "source": ("Connector actions run as the user who owns the connection "
                           "(the maker, unless the topic is built to use the signed-in user)."),
                "grants": grants[:12],
            }],
        }
        agent["detail"] = _risk_detail(agent)
        out.append(agent)
    return out


def _copilot_connections(components, refs_by_id) -> tuple[list[dict], list[tuple[str, str]]]:
    connections: list[dict] = []
    owners: list[tuple[str, str]] = []
    seen_conn: dict[str, dict] = {}
    for comp in components:
        ctype = comp.get("componenttype")
        blob = f"{comp.get('data') or ''}\n{comp.get('content') or ''}"
        ops = _words_of(blob)
        if ctype == _KNOWLEDGE:
            url = next(iter(_URL.findall(blob)), "")
            connections.append({
                "kind": "knowledge",
                "name": comp.get("name") or comp.get("schemaname") or "Knowledge source",
                "access": "read",
                "detail": url,
            })
            continue
        linked = []
        for ref in comp.get("botcomponent_connectionreference") or []:
            rid = ref.get("connectionreferenceid")
            full = refs_by_id.get(rid) or ref
            linked.append(full)
        if ctype in _TOPIC_TYPES or ctype in _ACTION_TYPES or linked or ops:
            for op in ops[:12]:
                connections.append({
                    "kind": "action",
                    "name": op,
                    "access": classify_access(op),
                    "detail": comp.get("name") or "",
                })
        access = "unknown"
        for op in ops:
            access = _stronger(access, classify_access(op))
        for ref in linked:
            name = (ref.get("connectionreferencedisplayname")
                    or ref.get("connectorid")
                    or ref.get("connectionreferencelogicalname")
                    or "connector")
            logical = ref.get("connectionreferencelogicalname") or name
            owner = _owner_email(ref)
            owners.append((logical, owner))
            current = seen_conn.get(logical)
            if current is None:
                current = {"kind": "connector", "name": str(name)[:200],
                           "access": access, "detail": ref.get("connectorid") or ""}
                seen_conn[logical] = current
                connections.append(current)
            else:
                current["access"] = _stronger(current["access"], access)
    return connections, owners


# --- Agentforce (Salesforce) -------------------------------------------------------------

def _sf_query(instance: str, token: str, soql: str) -> tuple[list, bool]:
    hdrs = {"Authorization": f"Bearer {token}"}
    url = (f"{instance}/services/data/{_SF_AGENT_API}/query?"
           + urllib.parse.urlencode({"q": soql}))
    rows: list = []
    truncated = False
    while url and len(rows) < _MAX_ROWS:
        data = _http(url, headers=hdrs)
        rows.extend(data.get("records") or [])
        nxt = data.get("nextRecordsUrl") or ""
        if nxt and not data.get("done", True) and len(rows) >= _MAX_ROWS:
            truncated = True
            break
        url = f"{instance}{nxt}" if nxt and not data.get("done", True) else ""
    return rows[:_MAX_ROWS], truncated


def _sf_optional(instance, token, soql, warnings, label) -> tuple[list, bool]:
    from .saas_connectors import ConnectorError
    try:
        return _sf_query(instance, token, soql)
    except ConnectorError as e:
        warnings.append(f"{label} could not be read ({str(e)[:160]})")
        return [], False


def _sf_get(rec, *path):
    cur = rec
    for part in path:
        if not isinstance(cur, dict):
            return ""
        cur = cur.get(part)
    return cur if isinstance(cur, str) else ""


def _sf_ids(values) -> list[str]:
    out = []
    for v in values:
        if v and _SF_ID.fullmatch(str(v)) and str(v) not in out:
            out.append(str(v))
    return out


def _in_clause(ids: list[str]) -> str:
    return ",".join(f"'{i}'" for i in ids)


def fetch_agentforce(creds: dict) -> dict:
    """Agentforce agents in one Salesforce org, plus the actions and the user they run as."""
    from .saas_connectors import _salesforce_access
    instance, token = _salesforce_access(creds)
    host = urllib.parse.urlsplit(instance).netloc or instance
    warnings: list[str] = []
    bots, bot_cut = _sf_query(instance, token, (
        "SELECT Id, DeveloperName, MasterLabel, Type, AgentType, BotUserId, "
        "BotUser.Username, BotUser.Name, BotUser.Profile.Name, "
        "CreatedBy.Username, CreatedBy.Name FROM BotDefinition WHERE IsDeleted = false"))
    versions, ver_cut = _sf_optional(instance, token, (
        "SELECT Id, BotDefinitionId, Status, VersionNumber FROM BotVersion "
        "WHERE IsDeleted = false"), warnings, "BotVersion")
    versions_failed = any(w.startswith("BotVersion") for w in warnings)
    planners, plan_cut = _sf_optional(instance, token, (
        "SELECT Id, DeveloperName, MasterLabel, LinkedBotVersionId "
        "FROM GenAiPlannerDefinition WHERE IsDeleted = false"), warnings, "Planners")
    plugins, plug_cut = _sf_optional(instance, token, (
        "SELECT Id, DeveloperName, MasterLabel, PlannerId FROM GenAiPluginDefinition "
        "WHERE IsDeleted = false"), warnings, "Topics")
    functions, fn_cut = _sf_optional(instance, token, (
        "SELECT Id, DeveloperName, MasterLabel, InvocationTarget, InvocationTargetType, "
        "PlannerId, PluginId FROM GenAiFunctionDefinition WHERE IsDeleted = false"),
        warnings, "Actions")
    user_ids = _sf_ids(b.get("BotUserId") for b in bots)
    assignments: list = []
    obj_perms: list = []
    asg_cut = obj_cut = False
    if user_ids:
        assignments, asg_cut = _sf_optional(instance, token, (
            "SELECT AssigneeId, PermissionSetId, PermissionSet.Label, PermissionSet.Name, "
            "PermissionSet.IsOwnedByProfile FROM PermissionSetAssignment WHERE AssigneeId IN ("
            + _in_clause(user_ids) + ")"), warnings, "Permission sets")
        set_ids = _sf_ids(a.get("PermissionSetId") for a in assignments)
        if set_ids:
            # ObjectPermissions is large. Cap in _sf_query; the summary says when it stopped.
            obj_perms, obj_cut = _sf_optional(instance, token, (
                "SELECT ParentId, SobjectType, PermissionsCreate, PermissionsEdit, "
                "PermissionsDelete FROM ObjectPermissions WHERE ParentId IN ("
                + _in_clause(set_ids[:100]) + ") AND (PermissionsCreate = true OR "
                "PermissionsEdit = true OR PermissionsDelete = true)"),
                warnings, "Object permissions")
    truncated = any((bot_cut, ver_cut, plan_cut, plug_cut, fn_cut, asg_cut, obj_cut))
    agents = _agentforce_agents(
        bots, versions, versions_failed, planners, plugins, functions,
        assignments, obj_perms, host)
    replaced = [] if truncated else [host]
    if truncated:
        warnings.append(f"inventory stopped at {_MAX_ROWS} rows; this org was not replaced")
    return {"agents": agents, "environments": replaced, "warnings": warnings[:8],
            "truncated": truncated}


def _agentforce_agents(bots, versions, versions_failed, planners, plugins, functions,
                       assignments, obj_perms, environment) -> list[dict]:
    active = set()
    version_to_bot = {}
    versions_by_bot: dict[str, list] = defaultdict(list)
    for v in versions:
        bid = v.get("BotDefinitionId")
        if not bid:
            continue
        versions_by_bot[bid].append(v)
        if v.get("Id"):
            version_to_bot[v["Id"]] = bid
        if v.get("Status") == "Active":
            active.add(bid)
    planner_to_bot = {}
    for p in planners:
        bot = version_to_bot.get(p.get("LinkedBotVersionId") or "")
        if bot and p.get("Id"):
            planner_to_bot[p["Id"]] = bot
    plugin_to_bot = {}
    topics: dict[str, list] = defaultdict(list)
    for plugin in plugins:
        bot = planner_to_bot.get(plugin.get("PlannerId") or "")
        if not bot:
            continue
        if plugin.get("Id"):
            plugin_to_bot[plugin["Id"]] = bot
        topics[bot].append({
            "kind": "topic",
            "name": plugin.get("MasterLabel") or plugin.get("DeveloperName") or "Topic",
            "access": "unknown",
            "detail": "",
        })
    actions: dict[str, list] = defaultdict(list)
    for fn in functions:
        bot = (planner_to_bot.get(fn.get("PlannerId") or "")
               or plugin_to_bot.get(fn.get("PluginId") or ""))
        if not bot:
            continue
        label = fn.get("MasterLabel") or fn.get("DeveloperName") or "Action"
        target = fn.get("InvocationTarget") or ""
        actions[bot].append({
            "kind": "action",
            "name": label,
            "access": classify_access(f"{label} {fn.get('DeveloperName') or ''} {target}"),
            "detail": target[:180],
        })
    perms_by_user = _permissions_by_user(assignments, obj_perms)
    out = []
    for rec in bots:
        typ = rec.get("Type") or ""
        if typ not in ("InternalCopilot", "ExternalCopilot") and not rec.get("AgentType"):
            continue
        bid = rec.get("Id") or ""
        if not bid:
            continue
        if typ == "InternalCopilot":
            audience, audience_label = "org", "Internal employee agent"
        elif typ == "ExternalCopilot":
            audience, audience_label = "external", "External-facing agent"
        else:
            audience, audience_label = "unknown", rec.get("AgentType") or typ or "Agent"
        if versions_failed:
            status = "unknown"
        elif bid in active:
            status = "active"
        else:
            status = "inactive"
        maker = (_sf_get(rec, "CreatedBy", "Username") or _sf_get(rec, "CreatedBy", "Name"))
        runner = (_sf_get(rec, "BotUser", "Username") or _sf_get(rec, "BotUser", "Name"))
        profile = _sf_get(rec, "BotUser", "Profile", "Name")
        grants = perms_by_user.get(rec.get("BotUserId") or "", [])
        if profile and f"Profile: {profile}" not in grants:
            grants = [f"Profile: {profile}", *grants]
        if not runner:
            grants = ["No agent user is set on this agent; inherited permissions could not be named.", *grants]
        connections = (actions.get(bid, []) + topics.get(bid, []))[:40]
        agent = {
            "platform": "agentforce",
            "external_id": bid,
            "name": rec.get("MasterLabel") or rec.get("DeveloperName") or bid,
            "owner": maker or runner,
            "audience": audience,
            "audience_label": audience_label,
            "authentication": "Agent user" if runner else "No agent user",
            "environment": environment,
            "status": status,
            "connections": connections,
            "permissions": [{
                "principal": runner or maker or "unknown",
                "source": ("Agentforce runs the agent's actions as its agent user, so each "
                           "action inherits that user's profile, permission sets, and sharing."),
                "grants": grants[:12],
            }],
        }
        agent["detail"] = _risk_detail(agent)
        out.append(agent)
    return out


def _permissions_by_user(assignments, obj_perms) -> dict[str, list[str]]:
    sets_for: dict[str, list] = defaultdict(list)
    for row in assignments:
        uid = row.get("AssigneeId")
        if uid:
            sets_for[uid].append(row)
    writes: dict[str, list] = defaultdict(list)
    for row in obj_perms:
        parent = row.get("ParentId")
        if not parent:
            continue
        ops = [name for name, flag in (
            ("create", row.get("PermissionsCreate")),
            ("edit", row.get("PermissionsEdit")),
            ("delete", row.get("PermissionsDelete"))) if flag]
        obj = row.get("SobjectType") or "object"
        if ops:
            writes[parent].append(f"{obj} ({', '.join(ops)})")
    out: dict[str, list[str]] = {}
    for uid, rows in sets_for.items():
        grants = []
        blobs: list[str] = []
        for row in rows:
            ps = row.get("PermissionSet") or {}
            if ps and not ps.get("IsOwnedByProfile"):
                label = ps.get("Label") or ps.get("Name")
                if label:
                    grants.append(f"Permission set: {label}")
            blobs.extend(writes.get(row.get("PermissionSetId") or "", []))
        if blobs:
            shown = blobs[:12]
            extra = len(blobs) - len(shown)
            text = "Write objects: " + "; ".join(shown)
            if extra > 0:
                text += f"; and {extra} more"
            grants.append(text[:500])
        out[uid] = grants[:12]
    return out


def _risk_detail(agent: dict) -> str:
    if agent_is_risky(agent):
        writes = [c.get("name") or "connector" for c in agent.get("connections") or []
                  if c.get("access") == "write"]
        return (f"Shared {agent.get('audience_label') or agent.get('audience')} "
                f"with write access via {', '.join(writes[:4])}.")[:512]
    if agent.get("status") in ("unpublished", "inactive"):
        return "Not published, so the sharing rule is not in effect."
    if agent.get("status") == "unknown":
        return "Publication state could not be read, so this was not flagged."
    return ""


def scan_copilot_studio(db, connector, creds: dict) -> dict:
    fetched = fetch_copilot_studio(creds)
    return _record(db, connector, "copilot_studio", fetched)


def scan_agentforce(db, connector, creds: dict) -> dict:
    fetched = fetch_agentforce(creds)
    return _record(db, connector, "agentforce", fetched)


def _record(db, connector, platform: str, fetched: dict) -> dict:
    from .discovery import record_saas_agents
    summary = record_saas_agents(
        db, connector.tenant_id, platform, fetched["agents"], fetched["environments"])
    if fetched.get("warnings"):
        summary["warnings"] = fetched["warnings"]
    if fetched.get("truncated"):
        summary["truncated"] = True
    summary["platform"] = platform
    return summary
