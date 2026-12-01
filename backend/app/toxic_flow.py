"""Toxic flow: an agent that can read untrusted content, reach private data, and send data out.

Snyk calls that combination a toxic flow and Noma a toxic combination (OWASP Agentic
ASI02 tool misuse and ASI03 privilege abuse). ``session_correlation`` scores the sequence
once it has happened. This scores the capability before that, from the two things that
are actually in force:

* tools the agent has been observed calling (a capped log on the agent, plus tool names
  on its existing mcp / agent_tools findings)
* live passport scopes, which the hook and the gateway enforce on every call

A role's allow-list is declared config and is not consulted. An empty passport dimension
allows everything, and a bare ``*`` does not invent a catalog of tools. The exception is
a named shell whose commands are unrestricted: that one grant can fetch a page, read a
secret, and send the result, and it is scored before any of those commands run.

The finding names the smallest passport change that drops one of the three legs. Ties
break toward cutting the outbound channel, then untrusted content, then private data.
An empty list allows everything, so a cut never recommends leaving a dimension blank.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

from . import config
from .authz import SHELL_TOOLS, command_parts, is_shell_tool
from .passports import decide_tool

CHECK = "toxic_flow"
TITLE = "Toxic tool combination"
_LEGS = ("untrusted", "private", "exfil")
# On a tie, cut the outbound channel first: it is the leg that lets data leave.
_PREFER = ("exfil", "untrusted", "private")
_CAP = 48
_SKIP_METHODS = {"initialize", "tools/list", "tools/list.result", "notifications/initialized"}
_PRIVATE_CATS = {"sensitive_resource_access", "secret_leak", "credential_at_rest",
                 "pii_exposure", "phi_exposure", "confidential_data", "source_code_leak",
                 "data_oversharing"}

_UNTRUSTED_TOOLS = frozenset({
    "webfetch", "web_fetch", "fetch", "fetch_url", "fetch_page", "browse_page", "browser",
    "browser_navigate", "web_search", "websearch", "search_web", "read_url", "http_get",
    "get_webpage", "open_url", "visit_page", "playwright", "puppeteer", "read_email",
    "get_email", "list_emails", "search_email", "get_messages", "list_messages",
    "read_channel", "get_thread", "fetch_messages", "slack_read", "get_slack_message",
    "get_slack_messages", "read_page", "load_url", "http_request",
})
_PRIVATE_TOOLS = frozenset({
    "read_file", "read", "get_file", "grep", "glob", "list_dir", "list_directory",
    "list_files", "query", "sql_query", "database_query", "database", "vault",
    "get_secret", "read_secret", "secrets", "printenv", "semantic_search",
    "codebase_search", "read_resource", "search_code", "read_document",
})
_EXFIL_TOOLS = frozenset({
    "send_email", "send_message", "post_message", "slack_post", "create_message",
    "webhook", "http_post", "http_put", "upload_file", "put_object", "post_slack",
    "send_slack", "create_gist", "send_webhook", "post_webhook", "write_url",
    "send_dm",
})
_KNOWN_TOOLS = _UNTRUSTED_TOOLS | _PRIVATE_TOOLS | _EXFIL_TOOLS

_EXFIL_HEADS = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync", "ftp",
    "sftp", "tftp", "iwr", "invoke-webrequest", "mail", "sendmail",
})
_UNTRUSTED_HEADS = frozenset({"curl", "wget", "lynx", "links", "w3m"})
_PRIVATE_HEADS = frozenset({"cat", "printenv", "env", "get-content"})

# Tokens of an MCP server name. ``files-mcp`` is private; ``slack`` can both read
# untrusted messages and post them. A bare ``*`` matches nothing here.
_SERVER = {
    "browser": {"untrusted"}, "fetch": {"untrusted"}, "search": {"untrusted"},
    "web": {"untrusted"}, "browse": {"untrusted"},
    "gmail": {"untrusted", "exfil"}, "outlook": {"untrusted", "exfil"},
    "slack": {"untrusted", "exfil"}, "email": {"untrusted", "exfil"},
    "teams": {"untrusted", "exfil"},
    "files": {"private"}, "file": {"private"}, "filesystem": {"private"}, "fs": {"private"},
    "vault": {"private"}, "secret": {"private"}, "secrets": {"private"},
    "database": {"private"}, "postgres": {"private"}, "mysql": {"private"},
    "s3": {"private", "exfil"}, "github": {"private", "exfil"}, "gitlab": {"private", "exfil"},
    "webhook": {"exfil"},
}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _enabled() -> bool:
    return bool(config.settings.toxic_flow)


def _norm_list(values) -> list[str]:
    out = []
    for v in values or []:
        s = str(v).strip().lower()
        if s and s not in out:
            out.append(s)
    return out


def _expand_tool(pattern: str) -> set[str]:
    """Concrete tool names a passport pattern grants. ``*`` grants none: an open list
    is not a catalog, and observed calls fill it in."""
    p = (pattern or "").strip().lower()
    if not p or p == "*":
        return set()
    if "*" not in p and "?" not in p:
        return {p}
    import fnmatch
    stem = re.sub(r"[*?]", "", p)
    if len(stem) < 3:
        return set()
    return {n for n in _KNOWN_TOOLS if fnmatch.fnmatch(n, p)}


def tool_legs(pattern: str) -> frozenset[str]:
    legs: set[str] = set()
    for name in _expand_tool(pattern):
        if name in _UNTRUSTED_TOOLS:
            legs.add("untrusted")
        if name in _PRIVATE_TOOLS:
            legs.add("private")
        if name in _EXFIL_TOOLS:
            legs.add("exfil")
    return frozenset(legs)


def _head_legs(head: str) -> frozenset[str]:
    legs: set[str] = set()
    if head in _EXFIL_HEADS:
        legs.add("exfil")
    if head in _UNTRUSTED_HEADS:
        legs.add("untrusted")
    if head in _PRIVATE_HEADS:
        legs.add("private")
    return frozenset(legs)


def command_legs(pattern: str) -> frozenset[str]:
    """Legs of one command glob. ``git *`` is not an exfil channel; ``curl *`` is both
    untrusted content (it can GET a page) and an outbound channel."""
    p = (pattern or "").strip().lower()
    if not p or p == "*":
        return frozenset()
    head = p.split()[0]
    if head.endswith(".exe"):
        head = head[:-4]
    head = head.split("/")[-1]
    if "*" in head or "?" in head:
        stem = re.sub(r"[*?]", "", head)
        if len(stem) < 3 or not head.startswith(stem):
            return frozenset()
        head = stem
    return _head_legs(head)


def server_legs(pattern: str) -> frozenset[str]:
    p = (pattern or "").strip().lower()
    if not p or set(p) <= set("*?"):
        return frozenset()
    legs: set[str] = set()
    for tok in re.split(r"[^a-z0-9]+", p):
        if tok:
            legs |= _SERVER.get(tok, set())
    return frozenset(legs)


def _allows_shell(pattern: str) -> bool:
    import fnmatch
    p = (pattern or "").strip().lower()
    if not p or p == "*":
        return False
    if "*" not in p and "?" not in p:
        return is_shell_tool(p)
    stem = re.sub(r"[*?]", "", p)
    if len(stem) < 3:
        return False
    return any(fnmatch.fnmatch(name, p) for name in SHELL_TOOLS)


def _commands_open(commands) -> bool:
    cmds = _norm_list(commands)
    return not cmds or any(c == "*" or c.startswith("* ") for c in cmds)


def _head_permitted(commands, head: str) -> bool:
    import fnmatch
    for c in commands:
        first = c.split()[0]
        if fnmatch.fnmatch(head, first) or fnmatch.fnmatch(f"{head} x", c):
            return True
    return False


def _permitted(passports, server: str, tool: str, heads: list[str]) -> bool:
    """True when no live passport is constraining the agent, or some live passport
    still allows this call. A denied call is not a capability."""
    if not passports:
        return True
    for p in passports:
        scope = p.get("scope") or {}
        if decide_tool(scope, server, tool, "")[0]:
            continue
        commands = _norm_list(scope.get("commands"))
        if heads and not _commands_open(commands) and not all(_head_permitted(commands, h) for h in heads):
            continue
        return True
    return False


def _passport_grants(p: dict) -> list[dict]:
    pid = p.get("id")
    scope = p.get("scope") or {}
    tools = _norm_list(scope.get("tools"))
    commands = _norm_list(scope.get("commands"))
    servers = _norm_list(scope.get("servers"))
    out = []
    open_cmd = _commands_open(commands)
    if open_cmd and any(_allows_shell(t) for t in tools):
        out.append({
            "key": f"p:{pid}:shell:*",
            "legs": {"untrusted", "private", "exfil"},
            "label": f"passport #{pid} allows a shell with unrestricted commands",
            "observed_legs": set(),
            "edit": {"action": "restrict", "dimension": "commands", "pattern": "*",
                     "passport_id": pid, "allow": []},
        })
    for t in tools:
        if open_cmd and _allows_shell(t):
            continue
        legs = tool_legs(t)
        if legs:
            out.append({
                "key": f"p:{pid}:tools:{t}", "legs": set(legs),
                "label": f"passport #{pid} tool '{t}'", "observed_legs": set(),
                "edit": {"action": "remove", "dimension": "tools", "pattern": t, "passport_id": pid},
            })
    if not open_cmd:
        for c in commands:
            legs = command_legs(c)
            if legs:
                out.append({
                    "key": f"p:{pid}:commands:{c}", "legs": set(legs),
                    "label": f"passport #{pid} command '{c}'", "observed_legs": set(),
                    "edit": {"action": "remove", "dimension": "commands", "pattern": c,
                             "passport_id": pid},
                })
    for s in servers:
        legs = server_legs(s)
        if legs:
            out.append({
                "key": f"p:{pid}:servers:{s}", "legs": set(legs),
                "label": f"passport #{pid} server '{s}'", "observed_legs": set(),
                "edit": {"action": "remove", "dimension": "servers", "pattern": s, "passport_id": pid},
            })
    return out


def _pieces(o: dict) -> list[dict]:
    tool, server = o.get("tool") or "", o.get("server") or ""
    heads = list(o.get("heads") or [])
    pieces = []
    named: set[str] = set()
    if tool:
        legs = set(tool_legs(tool))
        if legs:
            pieces.append({"dim": "tools", "pattern": tool, "legs": legs,
                           "label": f"observed tool {tool}"})
            named |= legs
    for h in heads:
        legs = set(command_legs(h))
        if legs:
            pieces.append({"dim": "commands", "pattern": h, "legs": legs,
                           "label": f"observed command {h}"})
            named |= legs
    if server:
        legs = set(server_legs(server))
        if legs:
            pieces.append({"dim": "servers", "pattern": server, "legs": legs,
                           "label": f"observed server {server}"})
            named |= legs
    if o.get("sensitive") and "private" not in named:
        pat = tool or server or "sensitive-path"
        dim = "tools" if tool or not server else "servers"
        pieces.append({"dim": dim, "pattern": pat, "legs": {"private"},
                       "label": f"observed {pat} reading a sensitive path"})
    return pieces


def _covers(grant: dict, dim: str, pattern: str) -> bool:
    import fnmatch
    e = grant["edit"]
    if e.get("passport_id") is None or e.get("dimension") != dim:
        return False
    gp = e.get("pattern") or ""
    if dim == "commands" and (gp == "*" or e.get("action") == "restrict"):
        return True
    if dim == "commands":
        first = gp.split()[0] if gp else ""
        return bool(first) and (fnmatch.fnmatch(pattern, first) or fnmatch.fnmatch(f"{pattern} x", gp))
    return fnmatch.fnmatch(pattern, gp)


def _grants(observations, passports) -> list[dict]:
    grants: list[dict] = []
    for p in passports:
        grants.extend(_passport_grants(p))
    extra: dict[str, dict] = {}
    for o in observations:
        if not _permitted(passports, o.get("server") or "", o.get("tool") or "", o.get("heads") or []):
            continue
        for piece in _pieces(o):
            covered: set[str] = set()
            for g in grants:
                if _covers(g, piece["dim"], piece["pattern"]):
                    covered |= set(g["legs"])
                    g["observed_legs"] |= set(piece["legs"]) & set(g["legs"])
            leftover = set(piece["legs"]) - covered
            if not leftover:
                continue
            key = f"obs:{piece['dim']}:{piece['pattern']}"
            if key in extra:
                extra[key]["legs"] |= leftover
                extra[key]["observed_legs"] |= leftover
            else:
                extra[key] = {
                    "key": key, "legs": set(leftover), "label": piece["label"],
                    "observed_legs": set(leftover),
                    "edit": {"action": "exclude", "dimension": piece["dim"],
                             "pattern": piece["pattern"], "passport_id": None},
                }
    grants.extend(extra.values())
    return grants


def _fill_shell_allows(grants, observations) -> None:
    safe = []
    for o in observations:
        for h in o.get("heads") or []:
            if h and not (set(command_legs(h)) & {"untrusted", "exfil"}) and h not in safe:
                safe.append(h)
    for g in grants:
        if g["edit"].get("action") == "restrict":
            g["edit"]["allow"] = safe[:12]


def _smallest(grants):
    present: set[str] = set()
    for g in grants:
        present |= set(g["legs"])
    if not set(_LEGS) <= present:
        return None
    best = None
    for leg in _PREFER:
        items = [g for g in grants if leg in g["legs"]]
        if items and (best is None or len(items) < best[0]):
            best = (len(items), leg, items)
    return best


def _noun(dim: str) -> str:
    return {"tools": "tool", "commands": "command", "servers": "server"}.get(dim, dim)


def _summary(leg: str, items, passports) -> str:
    names = {"exfil": "the outbound channel", "untrusted": "untrusted-content access",
             "private": "private-data access"}
    by_id = {p.get("id"): (p.get("scope") or {}) for p in passports}
    removed: dict[tuple, set] = {}
    for g in items:
        e = g["edit"]
        if e.get("action") == "remove" and e.get("passport_id") is not None:
            removed.setdefault((e["passport_id"], e["dimension"]), set()).add(e["pattern"])
    bits = []
    for g in items:
        e = g["edit"]
        if e["action"] == "remove":
            bits.append(f"remove {_noun(e['dimension'])} '{e['pattern']}' from passport #{e['passport_id']}")
        elif e["action"] == "restrict":
            allow = ", ".join(e.get("allow") or []) or "only the local commands this agent needs"
            bits.append(
                f"on passport #{e['passport_id']}, set commands to {allow} and leave "
                "curl, wget, nc, ssh, scp, and rsync off the list "
                "(an empty command list allows every command)")
        else:
            bits.append(f"do not allow {_noun(e['dimension'])} '{e['pattern']}'")
    notes = []
    for (pid, dim), pats in removed.items():
        current = _norm_list((by_id.get(pid) or {}).get(dim))
        keep = [p for p in current if p not in pats]
        if current and not keep:
            notes.append(
                f"Do not leave {dim} empty on passport #{pid} afterwards; an empty list allows everything.")
        elif keep:
            notes.append(f"Leave {', '.join(keep)} on passport #{pid} {dim}.")
    text = f"Drop {names[leg]}: " + "; ".join(bits) + "."
    if notes:
        text += " " + " ".join(notes)
    return text


def _safe_heads(observations) -> list[str]:
    safe = []
    for o in observations:
        for h in o.get("heads") or []:
            if h and not (set(command_legs(h)) & {"untrusted", "exfil"}) and h not in safe:
                safe.append(h)
    return safe


def _collect_scope(observations, passports, edits) -> dict:
    removed = set()
    restrict = False
    allows: list[str] = []
    for e in edits:
        if e.get("action") in ("remove", "exclude") and e.get("pattern") and e["pattern"] != "*":
            removed.add((e["dimension"], e["pattern"]))
        if e.get("action") == "restrict":
            restrict = True
            for a in e.get("allow") or []:
                if a and a not in allows:
                    allows.append(a)
    tools, commands, servers, providers = [], [], [], []

    def add(bucket, dim, pat):
        if not pat or pat == "*" or (dim, pat) in removed or pat in bucket:
            return
        bucket.append(pat)

    for p in passports:
        sc = p.get("scope") or {}
        for dim, bucket in (("tools", tools), ("commands", commands), ("servers", servers)):
            for pat in _norm_list(sc.get(dim)):
                add(bucket, dim, pat)
        for prov in _norm_list(sc.get("providers")):
            if prov not in providers:
                providers.append(prov)
    for o in observations:
        add(tools, "tools", o.get("tool") or "")
        add(servers, "servers", o.get("server") or "")
        for h in o.get("heads") or []:
            add(commands, "commands", h)
    if restrict:
        commands = list(allows)
    # An empty command list plus a shell is the trifecta again. Name the safe commands,
    # or drop the shell so the suggested scope does not re-open it.
    if any(_allows_shell(t) for t in tools) and _commands_open(commands):
        safe = _safe_heads(observations)
        if safe:
            commands = safe
        else:
            tools = [t for t in tools if not _allows_shell(t)]
    return {"servers": servers, "tools": tools, "commands": commands, "providers": providers}


def _harden(observations, scope: dict) -> dict:
    """The suggested scope is what we would issue. If it is still toxic, drop the
    cheapest remaining leg until it is not, or we run out of edits."""
    scope = {k: list(v) for k, v in scope.items()}
    for _ in range(6):
        grants = _grants(observations, [{"id": 0, "scope": scope}])
        choice = _smallest(grants)
        if choice is None:
            return scope
        _, _, items = choice
        changed = False
        for it in items:
            e = it["edit"]
            dim = e["dimension"]
            if e.get("action") == "restrict" or e.get("pattern") in ("*", ""):
                nxt = [t for t in scope.get("tools") or [] if not _allows_shell(t)]
                if nxt != scope.get("tools"):
                    scope["tools"] = nxt
                    changed = True
                allow = [a for a in (e.get("allow") or []) if a]
                if allow and scope.get("commands") != allow:
                    scope["commands"] = list(allow)
                    changed = True
                continue
            pat = e.get("pattern")
            cur = list(scope.get(dim) or [])
            if pat and pat in cur:
                scope[dim] = [p for p in cur if p != pat]
                changed = True
        if not changed:
            scope["tools"] = [t for t in scope.get("tools") or []
                              if not _allows_shell(t) and "exfil" not in tool_legs(t)]
            scope["commands"] = [c for c in scope.get("commands") or [] if "exfil" not in command_legs(c)]
            scope["servers"] = [s for s in scope.get("servers") or [] if "exfil" not in server_legs(s)]
            break
    return scope


def _exercised(grants) -> bool:
    seen = {leg: False for leg in _LEGS}
    for g in grants:
        if g["edit"].get("passport_id") is None:
            for leg in g["legs"]:
                seen[leg] = True
        else:
            for leg in g["observed_legs"]:
                seen[leg] = True
    return all(seen.values())


def _norm_obs(o: dict) -> dict:
    return {
        "server": str(o.get("server") or "").strip().lower(),
        "tool": str(o.get("tool") or "").strip().lower(),
        "heads": [str(h).strip().lower() for h in (o.get("heads") or []) if str(h).strip()],
        "sensitive": bool(o.get("sensitive")),
    }


def analyze(observations, passports) -> dict | None:
    """The toxic combination in these observations and live passports, or None.

    ``observations`` are ``{server, tool, heads, sensitive}``. ``passports`` are
    ``{id, scope}`` and only the ones still enforced. Role allow-lists are not an input.
    """
    obs = [_norm_obs(o) for o in (observations or [])]
    ports = [{"id": p.get("id"), "scope": p.get("scope") or {}} for p in (passports or [])]
    grants = _grants(obs, ports)
    _fill_shell_allows(grants, obs)
    choice = _smallest(grants)
    if choice is None:
        return None
    _, leg, items = choice
    items = sorted(items, key=lambda g: g["label"])
    edits = [dict(g["edit"]) for g in items]
    suggested = _harden(obs, _collect_scope(obs, ports, edits))
    exercised = _exercised(grants)
    severity, score = ("critical", 93) if exercised else ("high", 86)
    legs = {name: sorted(g["label"] for g in grants if name in g["legs"]) for name in _LEGS}
    signature = hashlib.sha256("\n".join(sorted(g["key"] for g in grants)).encode()).hexdigest()[:16]
    return {
        "toxic": True, "severity": severity, "score": score, "exercised": exercised,
        "legs": legs,
        "cut": {"leg": leg, "summary": _summary(leg, items, ports), "edits": edits,
                "suggested_scope": suggested},
        "signature": signature,
    }


def _heads(command: str) -> list[str]:
    if not (command or "").strip():
        return []
    try:
        parts = command_parts(command)
    except Exception:
        parts = []
    if not parts:
        parts = [command.strip()]
    out = []
    for part in parts:
        tok = (part.strip().split() or [""])[0].strip("'\"")
        tok = tok.split("/")[-1].lower()
        if tok.endswith(".exe"):
            tok = tok[:-4]
        if not re.match(r"^[a-z0-9][a-z0-9._+-]*$", tok):
            continue
        if tok not in out:
            out.append(tok)
        if len(out) >= 4:
            break
    return out


def _sensitive(text: str) -> bool:
    if not text or not text.strip():
        return False
    try:
        from .detectors.mcp_guard import _sensitive_path
        return _sensitive_path(text[:8000]) is not None
    except Exception:
        return False


def _uses(agent) -> list[dict]:
    raw = agent.tool_uses or []
    if not isinstance(raw, list):
        return []
    return [x for x in raw if isinstance(x, dict)]


def _note(agent, server: str, tool: str, heads: list[str], sensitive: bool) -> None:
    rows = _uses(agent)
    now = _now().isoformat(timespec="seconds")
    key = (server, tool, tuple(heads), bool(sensitive))
    for row in rows:
        got = (row.get("server") or "", row.get("tool") or "", tuple(row.get("heads") or []),
               bool(row.get("sensitive")))
        if got == key:
            row["n"] = int(row.get("n") or 0) + 1
            row["at"] = now
            agent.tool_uses = [dict(r) for r in rows]
            return
    rows.append({"server": server, "tool": tool, "heads": list(heads), "sensitive": bool(sensitive),
                 "n": 1, "at": now})
    if len(rows) > _CAP:
        rows.sort(key=lambda r: (int(r.get("n") or 0), r.get("at") or ""))
        rows = rows[-_CAP:]
    agent.tool_uses = [dict(r) for r in rows]


def _policy_on(db, tenant_id) -> bool:
    from .models import Tenant
    from .policies import parse_disabled
    tenant = db.get(Tenant, tenant_id) if tenant_id is not None else None
    if tenant is None:
        return False
    return CHECK not in parse_disabled(getattr(tenant, "disabled_checks", ""))


def _live(db, tenant_id, agent_id):
    from .models import Passport
    now = _now()
    return (db.query(Passport)
            .filter(Passport.tenant_id == tenant_id, Passport.agent_id == agent_id,
                    Passport.revoked_at.is_(None), Passport.expires_at > now)
            .all())


def _from_findings(db, tenant_id, agent_name, known_tools: set[str]) -> list[dict]:
    """Tool names already stored on findings, for agents observed before this log existed.
    Command arguments are not recovered from finding content."""
    from .models import Finding
    rows = (db.query(Finding.channel, Finding.signals, Finding.seen_count)
            .filter(Finding.tenant_id == tenant_id, Finding.agent == agent_name,
                    Finding.surface.in_(("mcp", "agent_tools")))
            .order_by(Finding.id.desc()).limit(200).all())
    out = []
    for channel, signals, seen in rows:
        tool = (channel or "").strip().lower()
        if not tool or tool in known_tools or tool == CHECK:
            continue
        cats = {s.get("category") for s in (signals or []) if isinstance(s, dict) and s.get("category")}
        if CHECK in cats:
            continue
        known_tools.add(tool)
        out.append({"server": "", "tool": tool, "heads": [], "sensitive": bool(cats & _PRIVATE_CATS),
                    "n": seen or 1})
    return out


def _fingerprint(tenant_id, agent: str) -> str:
    return hashlib.sha256(f"{tenant_id}|{agent}|toxic_flow".encode()).hexdigest()[:64]


def _signal(agent_name: str, result: dict) -> dict:
    legs = result["legs"]
    detail = (
        f"{agent_name} can read untrusted content, reach private data, and send data out. "
        f"Untrusted: {', '.join(legs['untrusted'])}. "
        f"Private: {', '.join(legs['private'])}. "
        f"Outbound: {', '.join(legs['exfil'])}. "
        "Together that is a toxic flow: untrusted content can instruct the agent to take the "
        "private data out, and this is scored before that sequence runs. "
        f"Smallest scope cut: {result['cut']['summary']}"
    )
    return {
        "category": CHECK, "title": TITLE, "detail": detail[:1800],
        "weight": 0.9, "confidence": 0.92 if result["exercised"] else 0.8,
        "detector": CHECK, "evidence": "untrusted + private + exfil", "check": CHECK,
    }


def _public(agent, result, finding) -> dict:
    return {
        "agent": agent.name, "agent_id": agent.id, "toxic": True,
        "severity": result["severity"], "score": result["score"],
        "exercised": result["exercised"], "legs": result["legs"], "cut": result["cut"],
        "signature": result["signature"],
        "finding_id": finding.id if finding is not None and finding.id else None,
        "finding_status": finding.status if finding is not None else "",
    }


def _alert(db, tenant_id, finding, signal) -> None:
    from .models import Tenant
    from .service import _dispatch_sinks
    tenant = db.get(Tenant, tenant_id)
    if tenant is None:
        return
    payload = {"risk_score": finding.risk_score, "severity": finding.severity,
               "recommended_action": finding.recommended_action, "signals": [signal],
               "finding_id": finding.id}
    try:
        _dispatch_sinks(tenant, payload, finding.subject, finding.sender, CHECK, db)
    except Exception:
        pass


def sync_agent(db, tenant_id, agent_name: str, alert: bool = False, bump: bool = False):
    """Recompute one agent's toxic flow and write or clear its finding. None when the
    combination is absent, the check is off, or the feature is disabled."""
    if not _enabled() or not agent_name or tenant_id is None or not _policy_on(db, tenant_id):
        return None
    from .models import Agent, Finding
    ag = (db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.name == agent_name)
          .one_or_none())
    if ag is None or not ag.active:
        return None
    obs = [{"server": (row.get("server") or "").lower(), "tool": (row.get("tool") or "").lower(),
            "heads": [str(h).lower() for h in (row.get("heads") or [])],
            "sensitive": bool(row.get("sensitive"))} for row in _uses(ag)]
    known = {o["tool"] for o in obs if o["tool"]}
    obs.extend(_from_findings(db, tenant_id, agent_name, known))
    ports = [{"id": r.id, "scope": r.scope or {}} for r in _live(db, tenant_id, ag.id)]
    result = analyze(obs, ports)
    fp = _fingerprint(tenant_id, agent_name)
    prior = (db.query(Finding).filter(Finding.tenant_id == tenant_id, Finding.fingerprint == fp)
             .order_by(Finding.id.desc()).first())
    if result is None:
        if prior is not None and prior.status != "dismissed":
            prior.status = "dismissed"
            origin = dict(prior.origin or {})
            origin["cleared"] = True
            prior.origin = origin
            db.commit()
        return None
    signal = _signal(agent_name, result)
    origin = {"kind": CHECK, "signature": result["signature"], "exercised": result["exercised"],
              "legs": result["legs"], "cut": result["cut"], "cleared": False}
    created = reopened = False
    now = _now()
    if prior is None:
        prior = Finding(
            tenant_id=tenant_id, fingerprint=fp, channel="agent", surface=CHECK,
            sender=agent_name, agent=agent_name, subject=f"toxic flow: {agent_name}",
            content="", risk_score=result["score"], severity=result["severity"],
            recommended_action="warn", ai_generated=False, attack_intent=False,
            signals=[signal], judge_used=False, origin=origin, status="open",
            seen_count=1, last_seen=now)
        db.add(prior)
        created = True
    else:
        same = (prior.origin or {}).get("signature") == result["signature"]
        if prior.status == "dismissed" and same:
            return _public(ag, result, prior)
        if prior.status == "dismissed":
            from . import review
            review.record_review(prior, "open")
            prior.status = "open"
            reopened = True
        prior.risk_score = result["score"]
        prior.severity = result["severity"]
        prior.recommended_action = "warn"
        prior.signals = [signal]
        prior.subject = f"toxic flow: {agent_name}"
        prior.origin = origin
        prior.last_seen = now
        if bump:
            prior.seen_count = (prior.seen_count or 1) + 1
    db.commit()
    db.refresh(prior)
    if alert and (created or reopened):
        _alert(db, tenant_id, prior, signal)
    return _public(ag, result, prior)


def observe(db, tenant_id, agent: str, server: str = "", tool: str = "", shell_command: str = "",
            args_text: str = "", resource: str = "", method: str = ""):
    """Record one tool call against the agent and rescore. Best-effort: a failure here
    must not change the capture verdict. Command arguments are not stored, only heads."""
    if not _enabled() or tenant_id is None or not agent:
        return None
    m = (method or "").strip().lower()
    if m.startswith("auth/") or m in _SKIP_METHODS:
        return None
    try:
        from .models import Agent
        ag = (db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.name == agent,
                                     Agent.active.is_(True)).one_or_none())
        if ag is None:
            return None
        tool_l = (tool or "").strip().lower()
        server_l = (server or "").strip().lower()
        cmd = shell_command if (shell_command or "").strip() else (args_text if is_shell_tool(tool_l) else "")
        heads = _heads(cmd)
        if not (tool_l or server_l or heads):
            return None
        sensitive = _sensitive("\n".join([shell_command or "", args_text or "", resource or ""]))
        _note(ag, server_l, tool_l, heads, sensitive)
        db.commit()
    except Exception:
        db.rollback()
        return None
    try:
        return sync_agent(db, tenant_id, agent, alert=True, bump=True)
    except Exception:
        db.rollback()
        return None


def listing(db, tenant_id) -> dict:
    """Every active agent's current toxic flow, recording findings as it goes."""
    if not _enabled():
        return {"enabled": False, "reason": "disabled", "flows": []}
    if not _policy_on(db, tenant_id):
        return {"enabled": False, "reason": "policy", "flows": []}
    from .models import Agent
    agents = (db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.active.is_(True))
              .order_by(Agent.name).all())
    flows = []
    for ag in agents:
        try:
            row = sync_agent(db, tenant_id, ag.name, alert=False, bump=False)
        except Exception:
            db.rollback()
            continue
        if row and row.get("toxic"):
            flows.append(row)
    return {"enabled": True, "reason": "", "flows": flows}
