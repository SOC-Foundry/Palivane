"""Human approval for high-impact agent actions.

A third verdict, `hold`, beside allow and deny. When an org's policy says a tool call
is a deploy, a delete, or a send of data outside the org (or matches a rule the org
wrote), the call does not run. Palivane opens an approval, messages the named approver
in Slack with Approve and Deny, and tells the agent to retry. The retry of that same
call passes once they approve. If nobody decides before the policy's timeout, the
org's fallback applies, and that fallback is deny unless the policy says otherwise.

The hook cannot wait for the person. Claude Code, Cursor, Codex, Gemini CLI and
Copilot each give a hook only seconds (and a stalled hook often fails open, so the
tool would run). The server returns `hold` immediately. The hook denies with
"pending approval, retry". Slack is told on a background thread so the verdict is not
waiting on the Slack API. See docs/human-approval.md.

A call that is already a block (a secret, a passport, a role) is not offered for
approval. Approval never widens what the passport allows.
"""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import urllib.parse
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

log = logging.getLogger("palivane.approvals")

KINDS = ("deploy", "delete", "external_send")
DEFAULT_TIMEOUT = 15 * 60
MIN_TIMEOUT = 60
MAX_TIMEOUT = 24 * 3600
DEFAULT_GRANT = 10 * 60
MIN_GRANT = 60
MAX_GRANT = 3600
APPROVAL_ACTION_ID = "palivane_approval"

_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}\.[^@\s]{2,24}$")
_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_SECRET = re.compile(
    r"(?i)(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_\-]{10,}|ghp_[A-Za-z0-9]{10,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|(?:api[_-]?key|token|secret|password)\s*[=:]\s*\S+)")
_URL_HOST = re.compile(r"https?://([^/\s:?#]+)", re.I)
_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SHELL_TOOLS = {
    "bash", "sh", "zsh", "shell", "run", "run_shell", "run_shell_command",
    "terminal", "exec", "powershell", "cmd", "command",
}
_TOOL_DEPLOY = re.compile(r"(?i)(?:^|_)(?:deploy|publish|rollout)(?:_|$)")
_TOOL_DELETE = re.compile(r"(?i)(?:^|_)(?:destroy|drop_table|drop_database|delete_stack|delete_database)(?:_|$)")
_TOOL_SEND = re.compile(r"(?i)(?:^|_)(?:send_email|send_message|post_message|upload_file|upload)(?:_|$)")

# Tests replace this so a hold never opens a thread against the process database.
_NOTIFIER = None  # set at the bottom, after _notify_job exists


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _blank() -> dict:
    return {"timeout_seconds": DEFAULT_TIMEOUT, "timeout_action": "deny",
            "grant_seconds": DEFAULT_GRANT, "internal_domains": [], "rules": []}


def clean_policy(raw) -> dict:
    """A policy safe to store and to enforce. Raises ValueError on anything else.
    None and {} are an org with no approval rules."""
    if raw is None:
        return _blank()
    if not isinstance(raw, dict):
        raise ValueError("approval_policy must be an object")
    out = _blank()
    if raw.get("timeout_seconds") not in (None, ""):
        try:
            timeout = int(raw.get("timeout_seconds"))
        except (TypeError, ValueError):
            raise ValueError("timeout_seconds must be a number of seconds")
        if not MIN_TIMEOUT <= timeout <= MAX_TIMEOUT:
            raise ValueError(f"timeout_seconds must be between {MIN_TIMEOUT} and {MAX_TIMEOUT}")
        out["timeout_seconds"] = timeout
    action = str(raw.get("timeout_action") or "deny").strip().lower()
    if action not in ("deny", "allow"):
        raise ValueError("timeout_action must be deny or allow")
    out["timeout_action"] = action
    if raw.get("grant_seconds") not in (None, ""):
        try:
            grant = int(raw.get("grant_seconds"))
        except (TypeError, ValueError):
            raise ValueError("grant_seconds must be a number of seconds")
        if not MIN_GRANT <= grant <= MAX_GRANT:
            raise ValueError(f"grant_seconds must be between {MIN_GRANT} and {MAX_GRANT}")
        out["grant_seconds"] = grant
    domains = []
    for d in raw.get("internal_domains") or []:
        d = str(d).strip().lower().lstrip(".")
        if d and d not in domains:
            domains.append(d[:253])
    out["internal_domains"] = domains[:50]
    rules_in = raw.get("rules") or []
    if not isinstance(rules_in, list):
        raise ValueError("approval rules must be a list")
    if len(rules_in) > 50:
        raise ValueError("at most 50 approval rules")
    rules = []
    seen = set()
    for i, rule in enumerate(rules_in):
        if not isinstance(rule, dict):
            raise ValueError(f"approval rule {i + 1} must be an object")
        kind = str(rule.get("kind") or "").strip().lower()
        if kind and kind not in KINDS:
            raise ValueError(f"unknown approval kind '{kind}' (deploy, delete, external_send)")
        tools = _globs(rule.get("tools"))
        commands = _globs(rule.get("commands"))
        if not kind and not tools and not commands:
            raise ValueError(f"approval rule {i + 1} matches nothing")
        approver = str(rule.get("approver") or "").strip().lower()
        if not _EMAIL.match(approver):
            raise ValueError(f"approval rule {i + 1} needs an approver email")
        rid = str(rule.get("id") or "").strip().lower()
        if rid and not _SLUG.match(rid):
            raise ValueError(f"approval rule id '{rid}' must be a short slug")
        if not rid:
            rid = kind or f"rule-{i + 1}"
        base, n = rid, 2
        while rid in seen:
            rid = f"{base}-{n}"
            n += 1
        seen.add(rid)
        rules.append({"id": rid, "kind": kind, "tools": tools, "commands": commands,
                      "approver": approver})
    out["rules"] = rules
    return out


def _globs(values) -> list[str]:
    out = []
    if not isinstance(values, (list, tuple)):
        return out
    for v in values:
        v = str(v).strip().lower()
        if v and v not in out:
            out.append(v[:200])
    return out[:20]


def load(db: Session, tenant_id: int | None) -> dict:
    """The org's policy, or an empty one. A stored value that no longer validates
    enforces nothing rather than raising on the tool-call path."""
    if tenant_id is None:
        return _blank()
    from .models import Tenant
    tenant = db.get(Tenant, tenant_id)
    raw = tenant.approval_policy if tenant is not None else None
    try:
        return clean_policy(raw or {})
    except ValueError:
        log.warning("ignoring invalid approval policy for tenant %s", tenant_id)
        return _blank()


def has_rules(db: Session, tenant_id: int | None) -> bool:
    return bool(load(db, tenant_id)["rules"])


def _argv(part: str) -> list[str]:
    toks = (part or "").strip().split()
    if toks and toks[0].lower() == "sudo":
        toks = toks[1:]
    while toks and _ENV.match(toks[0]):
        toks = toks[1:]
    if toks and toks[0].lower() in {"npx", "bunx"}:
        toks = [t for t in toks[1:] if t != "--" and not t.startswith("-")]
    return toks


def _is_deploy(argv: list[str]) -> bool:
    if not argv:
        return False
    b, rest = argv[0].lower(), [a.lower() for a in argv[1:]]
    sub = rest[0] if rest else ""
    if b in {"kubectl", "oc"} and sub in {"apply", "rollout", "scale", "set"}:
        return True
    if b == "helm" and sub in {"upgrade", "install"}:
        return True
    if b in {"terraform", "terragrunt", "tofu"} and sub == "apply":
        return True
    if b == "pulumi" and sub == "up":
        return True
    if b in {"docker", "podman"} and sub == "push":
        return True
    if b in {"npm", "pnpm"} and sub == "publish":
        return True
    if b == "yarn" and (sub == "publish" or (sub == "npm" and "publish" in rest)):
        return True
    if b == "twine" and sub == "upload":
        return True
    if b in {"serverless", "sls", "sam", "cdk", "wrangler", "fly", "flyctl", "vercel"} and sub in {"deploy", "publish"}:
        return True
    if b == "ansible-playbook":
        return True
    if b == "gcloud" and rest[:2] in (["run", "deploy"], ["app", "deploy"]):
        return True
    if b == "aws" and rest[:2] in (["cloudformation", "deploy"], ["ecs", "update-service"],
                                   ["lambda", "update-function-code"]):
        return True
    if b == "gh" and rest[:2] in (["workflow", "run"], ["release", "create"]):
        return True
    return False


def _is_rm_recursive(rest: list[str]) -> bool:
    for a in rest:
        if a == "--recursive":
            return True
        if a.startswith("-") and not a.startswith("--") and "r" in a[1:]:
            return True
    return False


def _is_delete(argv: list[str], raw: str) -> bool:
    if not argv:
        return False
    b, rest = argv[0].lower(), [a.lower() for a in argv[1:]]
    sub = rest[0] if rest else ""
    if b == "rm" and _is_rm_recursive(rest):
        return True
    if b in {"kubectl", "oc"} and sub == "delete":
        return True
    if b in {"terraform", "terragrunt", "tofu"} and sub == "destroy":
        return True
    if b == "pulumi" and sub == "destroy":
        return True
    if b == "helm" and sub in {"uninstall", "delete"}:
        return True
    if b == "aws" and rest[:2] in (["s3", "rm"], ["s3", "rb"]):
        return True
    if b == "git" and sub == "push" and any(
            a in {"-f", "--force", "--force-with-lease"} or a.startswith("--force=") for a in rest):
        return True
    sql = re.search(r"(?i)\b(?:drop\s+(?:table|database)|delete\s+from|truncate\s+table)\b", raw or "")
    if sql and (b in {"psql", "mysql", "sqlite3", "sqlcmd"}
                or re.match(r"(?i)\s*(?:drop|delete|truncate)\b", raw or "")):
        return True
    return False


def _internal(host: str, domains: list[str]) -> bool:
    host = (host or "").lower().strip("[]").rstrip(".")
    if not host or host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        return True
    if host.startswith(("127.", "10.", "192.168.", "169.254.", "0.0.0.0")) or host == "::1":
        return True
    m = re.match(r"^172\.(\d+)\.", host)
    if m and 16 <= int(m.group(1)) <= 31:
        return True
    for d in domains:
        if host == d or host.endswith("." + d):
            return True
    return False


def _sends_body(raw: str) -> bool:
    return bool(re.search(
        r"(?i)(?:--data(?:-binary|-raw|-urlencode)?(?:\s|=|$)|--upload-file|--post-file|"
        r"--form(?:\s|=|$)|(?:^|\s)-[A-Za-z]*[dFT](?:\s|$)|(?:^|\s)-X\s*(?:POST|PUT|PATCH)\b)",
        raw or ""))


def _is_external(argv: list[str], raw: str, domains: list[str]) -> bool:
    if not argv:
        return False
    b = argv[0].lower()
    if b in {"sendmail", "msmtp", "mail"}:
        return True
    if b in {"curl", "wget", "http", "httpie"} and _sends_body(raw):
        hosts = _URL_HOST.findall(raw or "")
        return bool(hosts) and any(not _internal(h, domains) for h in hosts)
    if b in {"scp", "rsync"}:
        hosts = re.findall(r"@([^\s:/]+)", raw or "")
        return bool(hosts) and any(not _internal(h, domains) for h in hosts)
    return False


def command_text(tool: str, shell_command: str, args_text: str) -> str:
    """The text that is the action, not the contents of a file the tool happens to carry.

    A shell tool's command counts. So does a short argument list (an MCP call whose
    command is a parameter). A long blob is a file body: a comment that mentions
    `kubectl apply` is not itself a deploy."""
    if (shell_command or "").strip():
        return shell_command
    tool_l = (tool or "").lower()
    args = args_text or ""
    shellish = tool_l in _SHELL_TOOLS or tool_l.endswith("_shell") or tool_l.endswith("-shell")
    if shellish or len(args) <= 400:
        return args
    return ""


def _parts(text: str) -> list[str]:
    if not (text or "").strip():
        return []
    try:
        from .authz import command_parts
        parts = command_parts(text)
    except Exception:  # noqa: BLE001
        parts = []
    return parts or [text]


def classify(tool: str, shell_command: str, args_text: str, domains: list[str] | None = None) -> set[str]:
    """Which built-in high-impact kinds this call is. Empty when it is ordinary work."""
    domains = domains or []
    kinds: set[str] = set()
    name = tool or ""
    if _TOOL_DEPLOY.search(name):
        kinds.add("deploy")
    if _TOOL_DELETE.search(name):
        kinds.add("delete")
    if _TOOL_SEND.search(name):
        kinds.add("external_send")
        hosts = _URL_HOST.findall(args_text or "")
        if hosts and all(_internal(h, domains) for h in hosts):
            kinds.discard("external_send")
    text = command_text(name, shell_command, args_text)
    for part in _parts(text):
        argv = _argv(part)
        if _is_deploy(argv):
            kinds.add("deploy")
        if _is_delete(argv, part):
            kinds.add("delete")
        if _is_external(argv, part, domains):
            kinds.add("external_send")
    return kinds


def _match_globs(value: str, patterns: list[str]) -> bool:
    import fnmatch
    v = (value or "").lower()
    return any(fnmatch.fnmatch(v, p) for p in patterns)


def matching_rule(rules: list[dict], kinds: set[str], tool: str, command: str) -> dict | None:
    """The first rule that names this call. A rule matches when every filter it sets matches."""
    hay = []
    if command:
        hay.append(command.lower())
        for part in _parts(command):
            hay.append(part.strip().lower())
            argv = _argv(part)
            if argv:
                hay.append(argv[0].lower())
    for rule in rules:
        if rule.get("kind") and rule["kind"] not in kinds:
            continue
        if rule.get("tools") and not _match_globs(tool, rule["tools"]):
            continue
        if rule.get("commands") and not any(_match_globs(h, rule["commands"]) for h in hay):
            continue
        if not rule.get("kind") and not rule.get("tools") and not rule.get("commands"):
            continue
        return rule
    return None


def mask(text: str, limit: int = 240) -> str:
    """A short excerpt safe to put in Slack and the audit trail."""
    cleaned = _SECRET.sub("«redacted»", " ".join((text or "").split()))
    if len(cleaned) > limit:
        return cleaned[:limit - 1] + "…"
    return cleaned


def fingerprint(tenant_id, actor: str, agent: str, tool: str, server: str,
                command: str, rule_id: str) -> str:
    norm = " ".join((command or "").split())[:4000]
    raw = "\n".join([str(tenant_id), (actor or "").lower(), (agent or "").lower(),
                     (tool or "").lower(), (server or "").lower(), norm, rule_id])
    return hashlib.sha256(raw.encode()).hexdigest()


def _view(row, stop: bool, message: str) -> dict:
    return {
        "id": row.id,
        "status": row.status,
        "kind": row.kind or "",
        "rule": row.rule_id or "",
        "approver": row.approver or "",
        "stop": stop,
        "message": message,
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
    }


def _pending_message(row) -> str:
    minutes = max(1, int(((row.expires_at - row.created_at).total_seconds() if row.expires_at and row.created_at else DEFAULT_TIMEOUT) // 60))
    fallback = "denies the call" if (row.timeout_action or "deny") == "deny" else "allows the call"
    return (f"Pending approval from {row.approver}. Retry this tool call after they approve "
            f"it in Slack. If nobody decides within {minutes} minutes, your organization's "
            f"policy {fallback}.")


def _denied_message(row) -> str:
    who = row.decided_by or row.approver or "the approver"
    return f"{who} denied this action. It will not run."


def _timeout_message(row) -> str:
    if (row.timeout_action or "deny") == "allow":
        return (f"Approval from {row.approver} was not received in time. Your organization's "
                f"policy allows the call.")
    return (f"Approval from {row.approver} was not received in time. Your organization's "
            f"policy denies this action.")


def _audit(db, tenant_id, actor, action, target, detail) -> None:
    from . import audit_log
    audit_log.record(db, tenant_id, actor or "", action, target, detail)


def _detail(row) -> dict:
    return {"id": row.id, "kind": row.kind or "", "rule": row.rule_id or "",
            "approver": row.approver or "", "tool": row.tool or "", "actor": row.actor or "",
            "summary": row.summary or "", "timeout_action": row.timeout_action or "deny"}


def _close_slot(row) -> None:
    row.dedupe_key = f"{row.fingerprint}:{row.id}"[:96]


def _live(row) -> bool:
    return bool(row) and row.dedupe_key == row.fingerprint


def _hold(row) -> dict:
    return {"action": "hold", "ask": False, "hold": _view(row, True, _pending_message(row))}


def _stop(row, message: str) -> dict:
    return {"action": "block", "ask": False, "hold": _view(row, True, message)}


def _release(db, row, scored_action: str) -> dict:
    """The retry may proceed. Recorded once, not on every identical retry in the window."""
    if row.released_at is None:
        row.released_at = _now()
        db.commit()
        _audit(db, row.tenant_id, row.decided_by or row.approver, "approval.allowed",
               str(row.id), _detail(row))
    return {"action": scored_action, "ask": False,
            "hold": _view(row, False, f"Approved by {row.decided_by or row.approver}.")}


def _apply_timeout(db, row, grant_seconds: int = DEFAULT_GRANT) -> dict:
    now = _now()
    row.status = "timed_out"
    row.decided_at = now
    row.decided_by = "policy"
    row.grant_until = now + timedelta(seconds=int(grant_seconds or DEFAULT_GRANT))
    db.commit()
    _audit(db, row.tenant_id, "policy", "approval.timeout", str(row.id),
           {**_detail(row), "fallback": row.timeout_action or "deny"})
    if (row.timeout_action or "deny") == "allow":
        return {"action": None, "ask": False, "hold": _view(row, False, _timeout_message(row))}
    return _stop(row, _timeout_message(row))


def _set_grant(row, policy: dict, now: datetime) -> None:
    row.grant_until = now + timedelta(seconds=int(policy.get("grant_seconds") or DEFAULT_GRANT))


def consider(db: Session, tenant_id: int | None, *, actor: str, agent: str, tool: str,
             server: str, shell_command: str, args_text: str, scored_action: str,
             finding_id: int | None = None, notify=None):
    """What to merge into a tool-call verdict, or None when this call is not held.

    None leaves the scored action alone. A returned dict may set action to `hold` or
    `block`, clear `ask` so a retry is not prompted twice, and attach `hold`.
    `scored_action == "block"` is never turned into an approval: a person is not asked
    to wave through a call Palivane has already refused.
    """
    if notify is None:
        notify = _ASYNC
    if tenant_id is None or scored_action == "block":
        return None
    policy = load(db, tenant_id)
    if not policy["rules"]:
        return None
    command = command_text(tool, shell_command, args_text)
    kinds = classify(tool, shell_command, args_text, policy["internal_domains"])
    rule = matching_rule(policy["rules"], kinds, tool, command)
    if rule is None:
        return None
    fp = fingerprint(tenant_id, actor, agent, tool, server, command, rule["id"])
    from .models import ActionApproval
    row = (db.query(ActionApproval)
             .filter(ActionApproval.tenant_id == tenant_id, ActionApproval.fingerprint == fp)
             .order_by(ActionApproval.id.desc())
             .first())
    now = _now()
    if row is not None and _live(row):
        if row.status == "pending":
            if row.expires_at and row.expires_at <= now:
                decided = _apply_timeout(db, row, policy["grant_seconds"])
                if decided.get("action") is None:
                    decided["action"] = scored_action
                return decided
            return _hold(row)
        if row.grant_until and row.grant_until > now:
            if row.status == "approved":
                return _release(db, row, scored_action)
            if row.status == "denied":
                return _stop(row, _denied_message(row))
            if row.status == "timed_out":
                if (row.timeout_action or "deny") == "allow":
                    return {"action": scored_action, "ask": False,
                            "hold": _view(row, False, _timeout_message(row))}
                return _stop(row, _timeout_message(row))
        _close_slot(row)
        db.commit()
    kind = rule["kind"] or next(iter(kinds), "")
    row = ActionApproval(
        tenant_id=tenant_id, dedupe_key=fp, fingerprint=fp, status="pending",
        kind=kind[:32], rule_id=(rule["id"] or "")[:64], approver=rule["approver"][:320],
        actor=(actor or "")[:320], agent=(agent or "")[:128], tool=(tool or "")[:128],
        server=(server or "")[:255], summary=mask(command or tool)[:300],
        timeout_action=policy["timeout_action"], created_at=now,
        expires_at=now + timedelta(seconds=policy["timeout_seconds"]),
        finding_id=finding_id)
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        row = (db.query(ActionApproval)
                 .filter(ActionApproval.tenant_id == tenant_id, ActionApproval.dedupe_key == fp)
                 .one_or_none())
        if row is not None and _live(row) and row.status == "pending":
            return _hold(row)
        return None
    db.refresh(row)
    _audit(db, tenant_id, actor or agent or "", "approval.requested", str(row.id), _detail(row))
    if notify is _ASYNC:
        _dispatch(row.id, tenant_id)
    elif notify:
        notify(row.id, tenant_id)
    return _hold(row)


# Sentinel: the production path notifies in the background. Tests pass their own callable
# or rely on the autouse patch of _NOTIFIER.
class _Async:
    pass


_ASYNC = _Async()


def merge_verdict(verdict: dict, decision: dict | None, approval_policy: bool) -> dict:
    """Fold an approval decision into the scored verdict. `approval_policy` tells a hook
    that later tool calls must be scanned inline, the way `enforce` does."""
    out = dict(verdict)
    out["approval_policy"] = bool(approval_policy)
    if not decision:
        return out
    if decision.get("action"):
        out["action"] = decision["action"]
    if "ask" in decision:
        out["ask"] = decision["ask"]
    if decision.get("hold"):
        out["hold"] = decision["hold"]
    return out


def _dispatch(approval_id: int, tenant_id: int) -> None:
    fn = _NOTIFIER
    if fn is None:
        return
    threading.Thread(target=fn, args=(approval_id, tenant_id), daemon=True).start()


def _notify_job(approval_id: int, tenant_id: int) -> None:
    from .database import SessionLocal, bind_tenant
    db = SessionLocal()
    try:
        bind_tenant(db, tenant_id)
        from .models import ActionApproval
        row = db.get(ActionApproval, approval_id)
        if row is not None and row.tenant_id == tenant_id and row.status == "pending":
            deliver(db, row)
    except Exception:  # noqa: BLE001
        log.exception("approval notify failed for %s", approval_id)
    finally:
        db.close()


_NOTIFIER = _notify_job


def approval_blocks(row) -> list[dict]:
    from .slack_remediation import sign_action
    what = row.kind or "high-impact action"
    summary = row.summary or row.tool or "a tool call"
    head = (f":raising_hand: *Approval needed* — {what} by {row.actor or 'an agent'}\n"
            f"`{summary}`")
    fields = {"id": row.id, "t": row.tenant_id}
    return [
        {"type": "section", "text": {"type": "mrkdwn", "text": head}},
        {"type": "context", "elements": [{"type": "mrkdwn",
            "text": f"Only {row.approver} can decide. The agent is waiting to retry."}]},
        {"type": "actions", "block_id": "palivane_approval", "elements": [
            _button("Approve", "approve", fields, sign_action, style="primary"),
            _button("Deny", "deny", fields, sign_action, style="danger",
                    confirm="Deny this action. The agent will not be allowed to run it."),
        ]},
    ]


def _button(label, action, fields, sign, style="", confirm="") -> dict:
    b = {"type": "button", "text": {"type": "plain_text", "text": label},
         "action_id": f"{APPROVAL_ACTION_ID}:{action}",
         "value": sign({**fields, "a": action})}
    if style:
        b["style"] = style
    if confirm:
        b["confirm"] = {"title": {"type": "plain_text", "text": label + "?"},
                        "text": {"type": "plain_text", "text": confirm},
                        "confirm": {"type": "plain_text", "text": label},
                        "deny": {"type": "plain_text", "text": "Cancel"}}
    return b


def deliver(db: Session, row) -> None:
    """DM the named approver. Never raises. The request stays pending either way,
    and the audit trail says whether Slack was reached."""
    try:
        _deliver(db, row)
    except Exception as e:  # noqa: BLE001
        log.exception("approval slack post failed")
        _mark_unnotified(db, row, str(e)[:200] or "slack post failed")


def _mark_unnotified(db, row, why: str) -> None:
    row.notify_error = (why or "slack post failed")[:200]
    db.commit()
    _audit(db, row.tenant_id, "policy", "approval.notify_failed", str(row.id),
           {**_detail(row), "error": row.notify_error})


def _deliver(db, row) -> None:
    from . import saas_connectors as sc
    from .models import SaasConnector
    conn = (db.query(SaasConnector)
              .filter(SaasConnector.tenant_id == row.tenant_id,
                      SaasConnector.platform == "slack_messages",
                      SaasConnector.active.is_(True))
              .order_by(SaasConnector.id.asc())
              .first())
    if conn is None:
        _mark_unnotified(db, row, "no slack connector")
        return
    bot = (sc.read_credentials(conn, db).get("bot_token") or "").strip()
    if not bot.startswith("xox"):
        _mark_unnotified(db, row, "slack connector has no bot token")
        return
    from .slack_remediation import _api
    uid = _slack_user(bot, row.approver)
    if not uid:
        _mark_unnotified(db, row, "approver not found in slack")
        return
    ok, why, opened = _api("conversations.open", bot, {"users": uid})
    dm = ((opened.get("channel") or {}).get("id") or "") if ok else ""
    if not dm:
        _mark_unnotified(db, row, why or "could not open a dm")
        return
    import json
    blocks = approval_blocks(row)
    ok, why, posted = _api("chat.postMessage", bot, {
        "channel": dm, "text": f"Approval needed: {row.summary or row.kind}",
        "blocks": json.dumps(blocks)})
    if not ok:
        _mark_unnotified(db, row, why or "chat.postMessage failed")
        return
    row.slack_channel = str(posted.get("channel") or dm)[:64]
    row.slack_ts = str(posted.get("ts") or "")[:32]
    row.notify_error = ""
    db.commit()
    _audit(db, row.tenant_id, "policy", "approval.notified", str(row.id),
           {**_detail(row), "slack_channel": row.slack_channel})


def _slack_user(bot: str, email: str) -> str:
    from .saas_connectors import _SLACK_API_BASE, ConnectorError, _http_json
    try:
        data = _http_json(f"{_SLACK_API_BASE}/users.lookupByEmail?"
                          + urllib.parse.urlencode({"email": email}),
                          headers={"Authorization": f"Bearer {bot}"})
    except ConnectorError:
        return ""
    if not data.get("ok"):
        return ""
    return str((data.get("user") or {}).get("id") or "")


def decide(db: Session, row, status: str, by: str, policy: dict | None = None) -> tuple[bool, str]:
    """Record an approver's choice. (ok, reason). A late click does not override a timeout."""
    if row is None:
        return False, "that approval no longer exists"
    now = _now()
    if row.status == "pending" and row.expires_at and row.expires_at <= now:
        _apply_timeout(db, row, (policy or load(db, row.tenant_id))["grant_seconds"])
        return False, "this request timed out, and the organization's policy already decided"
    if row.status != "pending":
        who = row.decided_by or "someone"
        return False, f"already decided ({row.status}) by {who}"
    if status not in ("approved", "denied"):
        return False, "unknown decision"
    policy = policy or load(db, row.tenant_id)
    row.status = status
    row.decided_at = now
    row.decided_by = (by or "")[:320]
    _set_grant(row, policy, now)
    db.commit()
    _audit(db, row.tenant_id, by or row.approver,
           "approval.approved" if status == "approved" else "approval.denied",
           str(row.id), _detail(row))
    return True, ""


def handle_slack_click(payload: dict, db_factory=None) -> None:
    """An Approve or Deny click. The clicker must be the named approver, matched by
    the email Slack has for them. Never raises."""
    from .database import SessionLocal
    from .slack_interactions import _clicker_email, _private, _respond
    from .slack_remediation import unsign_action

    response_url = payload.get("response_url", "")
    act = (payload.get("actions") or [{}])[0]
    fields = unsign_action(act.get("value", ""))
    if not fields or (act.get("action_id") or "").split(":", 1)[0] != APPROVAL_ACTION_ID:
        _private(response_url, "That button could not be verified, so nothing was changed.")
        return
    choice = fields.get("a", "")
    if choice not in ("approve", "deny"):
        _private(response_url, "Unknown action; nothing was changed.")
        return
    from .models import ActionApproval
    from .slack_events import _connector_for_team
    db = (db_factory or SessionLocal)()
    try:
        team = payload.get("team") or {}
        connector = _connector_for_team(db, team.get("id", ""), team.get("enterprise_id") or "",
                                        payload.get("api_app_id", ""))
        if connector is None:
            _private(response_url, "This request belongs to a workspace Palivane no longer scans.")
            return
        try:
            approval_id = int(fields.get("id"))
            tenant_id = int(fields.get("t"))
        except (TypeError, ValueError):
            _private(response_url, "That button could not be verified, so nothing was changed.")
            return
        if connector.tenant_id != tenant_id:
            _private(response_url, "This request belongs to a workspace Palivane no longer scans.")
            return
        row = db.get(ActionApproval, approval_id)
        if row is None or row.tenant_id != tenant_id:
            _private(response_url, "That approval no longer exists.")
            return
        from . import saas_connectors as sc
        creds = sc.read_credentials(connector, db)
        bot = (creds.get("bot_token") or "").strip()
        clicker = (payload.get("user") or {}).get("id", "")
        email = _clicker_email(bot, clicker) if bot and clicker else ""
        if not email or email != (row.approver or "").lower():
            _private(response_url, f"Only {row.approver} can decide this. Nothing was changed.")
            return
        status = "approved" if choice == "approve" else "denied"
        ok, why = decide(db, row, status, email)
        if not ok:
            _private(response_url, why[:1].upper() + why[1:] + ".")
            return
        word = "Approved" if status == "approved" else "Denied"
        line = f":white_check_mark: {word} by {email}" if status == "approved" else f":no_entry: {word} by {email}"
        blocks = [b for b in (payload.get("message") or {}).get("blocks") or [] if b.get("type") != "actions"]
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": line}]})
        _respond(response_url, {"replace_original": True,
                                "text": (payload.get("message") or {}).get("text", ""),
                                "blocks": blocks})
    except Exception:  # noqa: BLE001
        log.exception("approval click failed")
        db.rollback()
        _private(response_url, "Something went wrong; nothing was changed.")
    finally:
        db.close()
