"""Credential brokering: a passport exchanged for a short-lived upstream credential.

A capability passport says what an agent may do. Brokering is the other half: Palivane
mints the credential the agent will actually present upstream, so the agent never holds
a person's long-lived key. This is the opposite of token passthrough (the MCP
authorization spec forbids an MCP server from relaying a token that was not issued for
it). The agent presents its passport; Palivane mints a new credential whose scope and
lifetime are inside that passport, audits the mint, and can revoke it.

The first provider is GitHub. A GitHub App installation token can be limited to a
repository list and a permission set, lives for one hour, and is revoked with
DELETE /installation/token. AWS STS (via aws_wif) can set DurationSeconds, but a
session token cannot be revoked on its own; that provider is deliberately not in this
slice. See docs/credential-brokering.md.

Two switches, both off by default, have to be on before anything is minted:
PALIVANE_CREDENTIAL_BROKER for the deployment, and the org's credential_broker setting.
"""
from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone

import httpx
from fastapi import HTTPException
from sqlalchemy.orm import Session

from . import audit_log, crypto, logscrub
from .config import settings
from .models import BrokeredCredential, Tenant

log = logging.getLogger("palivane.broker")
logscrub.install()

API = "https://api.github.com"
_ACCEPT = "application/vnd.github+json"
_API_VERSION = "2022-11-28"

# Installation tokens last one hour and the API will not mint a shorter one. The
# passport must still be alive after that hour, plus a small clock-skew buffer, or
# we refuse before calling GitHub. The response is checked again: if GitHub's
# expires_at is later than the passport, the token is revoked and not returned.
GITHUB_TOKEN_TTL = 3600
CLOCK_SKEW = 120
MIN_PASSPORT_REMAINING = GITHUB_TOKEN_TTL + CLOCK_SKEW

_LEVEL = {"read": 1, "write": 2, "admin": 3}
_REPO = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$")
_PERM = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
_ORG = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}$")
_ID = re.compile(r"^[0-9]{1,20}$")
_INSTALLATION_TOKEN = re.compile(r"^ghs_[A-Za-z0-9_]{20,255}$")
# GitHub adds this to nearly every installation token. It is not a grant of
# repository contents; refusing it would make every mint fail.
_IMPLICIT = {("metadata", "read")}

_MAX_REPOS = 50
_MAX_PERMS = 40


class BrokerError(Exception):
    """A failure whose message is safe to return and to log. Never a token or a key."""

    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = detail
        super().__init__(detail)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _as_naive(value: datetime) -> datetime:
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _audit(db: Session, tenant_id: int, actor: str, action: str, target: str = "",
           detail: dict | None = None) -> None:
    audit_log.record(db, tenant_id, actor, action, target=target,
                     detail=logscrub.scrub_obj(detail or {}))


def _deny(db, tenant_id, actor, status, detail, **fields):
    _audit(db, tenant_id, actor, "credential.deny", target=str(fields.get("agent") or ""),
           detail={"provider": "github", "reason": detail, **fields})
    raise HTTPException(status_code=status, detail=detail)


def parse_app_key(pem: str) -> str:
    """An unencrypted RSA private key of at least 2048 bits, or 400. The error never
    quotes the PEM: cryptography's own messages sometimes do."""
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    raw = (pem or "").strip()
    if "PRIVATE KEY" not in raw:
        raise HTTPException(status_code=400, detail="github_app_key must be a PEM private key")
    try:
        key = load_pem_private_key(raw.encode(), password=None)
    except Exception:
        raise HTTPException(status_code=400,
                            detail="github_app_key must be an unencrypted PEM private key") from None
    if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
        raise HTTPException(status_code=400,
                            detail="github_app_key must be an RSA private key of at least 2048 bits")
    return raw if raw.endswith("\n") else raw + "\n"


def _clean_id(value: str, field: str) -> str:
    text = (value or "").strip()
    if text and not _ID.match(text):
        raise HTTPException(status_code=400, detail=f"{field} must be a numeric id")
    return text


def _clean_org(value: str) -> str:
    text = (value or "").strip().lower()
    if text and not _ORG.match(text):
        raise HTTPException(status_code=400, detail="github_org must be a GitHub organization login")
    return text


def _repo_list(values) -> list[str]:
    if not isinstance(values, (list, tuple)):
        raise HTTPException(status_code=400, detail="repositories must be a list of owner/name")
    out = []
    for raw in values:
        name = str(raw).strip().lower()
        if not _REPO.match(name):
            raise HTTPException(status_code=400, detail="repository must look like owner/name")
        if name not in out:
            out.append(name)
        if len(out) > _MAX_REPOS:
            raise HTTPException(status_code=400, detail=f"at most {_MAX_REPOS} repositories")
    return out


def _perm_map(raw) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise HTTPException(status_code=400,
                            detail="permissions must be an object of name to read, write, or admin")
    out = {}
    for key, level in raw.items():
        name = str(key).strip().lower()
        lvl = str(level).strip().lower()
        if not _PERM.match(name) or lvl not in _LEVEL:
            shown = logscrub.scrub(str(key))[:40]
            raise HTTPException(status_code=400,
                                detail=f"permission '{shown}' must be read, write, or admin")
        out[name] = lvl
        if len(out) > _MAX_PERMS:
            raise HTTPException(status_code=400, detail=f"at most {_MAX_PERMS} permissions")
    return out


def normalize_github_scope(gh) -> dict:
    """The passport's GitHub ceiling: exact repos and a permission map. Both required,
    so a typo cannot silently become 'no ceiling'."""
    if not isinstance(gh, dict):
        raise HTTPException(status_code=400,
                            detail="github scope must be an object with repos and permissions")
    repos = _repo_list(gh.get("repos") or [])
    perms = _perm_map(gh.get("permissions") or {})
    if not repos:
        raise HTTPException(status_code=400, detail="github scope needs at least one repository (owner/name)")
    if not perms:
        raise HTTPException(status_code=400, detail="github scope needs at least one permission")
    return {"repos": repos, "permissions": perms}


def permissions_within(asked: dict, ceiling: dict) -> str:
    """'' when every asked permission is at or below the ceiling. write does not
    satisfy a request for admin; admin does satisfy a request for read."""
    if not asked:
        return "permissions are required"
    for key, level in asked.items():
        if key not in ceiling:
            return f"permission '{key}' is outside the passport"
        if _LEVEL[level] > _LEVEL[ceiling[key]]:
            return f"permission '{key}' {level} exceeds the passport ({ceiling[key]})"
    return ""


def granted_permissions_ok(granted: dict, asked: dict) -> str:
    """'' when GitHub did not hand out more than we asked, aside from metadata:read."""
    if not isinstance(granted, dict):
        return "github did not report the token's permissions"
    for key, level in granted.items():
        name = str(key).strip().lower()
        lvl = str(level).strip().lower()
        if name in asked:
            if _LEVEL.get(lvl, 99) > _LEVEL[asked[name]]:
                return f"github granted {name}:{lvl}, which exceeds the request"
            continue
        if (name, lvl) in _IMPLICIT:
            continue
        return f"github granted {name}:{lvl}, which was not requested"
    return ""


def granted_repos(payload: dict, expected: set[str]) -> tuple[list[str], str]:
    """The repositories GitHub says the token can see, or a reason to throw it away.
    A subset of the request is kept. Anything else, including 'all', is not."""
    if payload.get("repository_selection") != "selected":
        return [], "github did not restrict the token to the requested repositories"
    repos = payload.get("repositories")
    if not isinstance(repos, list) or not repos:
        return [], "github did not name the repositories on the token"
    names = []
    for repo in repos:
        full = str((repo or {}).get("full_name") or "").strip().lower() if isinstance(repo, dict) else ""
        if full not in expected:
            shown = full if _REPO.match(full) else "an unrecognized repository"
            return [], f"github granted '{shown}', which was not requested"
        if full not in names:
            names.append(full)
    return names, ""


def app_jwt(app_id: str, private_key_pem: str, now: int | None = None) -> str:
    """A GitHub App JWT. exp is at most 10 minutes after iat; we stay inside that."""
    import time
    from authlib.jose import jwt
    issued = int(now if now is not None else time.time())
    token = jwt.encode(
        {"alg": "RS256"},
        {"iat": issued - 60, "exp": issued + 8 * 60, "iss": str(app_id)},
        private_key_pem,
    )
    return token.decode() if isinstance(token, bytes) else token


def _headers(bearer: str) -> dict:
    return {
        "Authorization": f"Bearer {bearer}",
        "Accept": _ACCEPT,
        "X-GitHub-Api-Version": _API_VERSION,
        "User-Agent": "palivane-broker",
    }


def _safe_message(response) -> str:
    try:
        data = response.json()
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    msg = data.get("message")
    if not isinstance(msg, str):
        return ""
    msg = logscrub.scrub(msg).strip()
    if not msg or "«redacted" in msg or len(msg) > 180:
        return ""
    return msg


def github_create_token(app_jwt_token: str, installation_id: str,
                        repositories: list[str], permissions: dict) -> dict:
    """POST /app/installations/{id}/access_tokens. The error never includes the body:
    a fault could echo the token we do not yet trust."""
    if not _ID.match(str(installation_id)):
        raise BrokerError(502, "github installation id is not numeric")
    url = f"{API}/app/installations/{installation_id}/access_tokens"
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            response = client.post(url, headers=_headers(app_jwt_token),
                                   json={"repositories": repositories, "permissions": permissions})
    except httpx.HTTPError:
        raise BrokerError(502, "github token request failed") from None
    if response.status_code >= 400:
        extra = _safe_message(response)
        detail = f"github refused the token request ({response.status_code})"
        if extra:
            detail = f"{detail}: {extra}"
        raise BrokerError(502, detail)
    try:
        data = response.json()
    except Exception:
        raise BrokerError(502, "github token response was not json") from None
    if not isinstance(data, dict) or not isinstance(data.get("token"), str):
        raise BrokerError(502, "github token response had no token")
    return data


def github_revoke_token(token: str) -> None:
    """DELETE /installation/token. 401 and 404 mean it is already dead."""
    if not token or len(token) > 300 or any(c in token for c in "\r\n\x00"):
        raise BrokerError(502, "refusing to send a malformed token to github")
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            response = client.delete(f"{API}/installation/token", headers=_headers(token))
    except httpx.HTTPError:
        raise BrokerError(502, "github revoke request failed") from None
    if response.status_code in (200, 202, 204, 401, 404):
        return
    extra = _safe_message(response)
    detail = f"github refused the revoke ({response.status_code})"
    raise BrokerError(502, f"{detail}: {extra}" if extra else detail)


def _revocable(token: str) -> bool:
    return bool(token) and len(token) <= 300 and not any(c in token for c in "\r\n\x00")


def present_token(authorization: str, x_palivane_token: str) -> str:
    """The passport on this request. When both headers are set, prefer the one that
    is actually a passport so a device key sent alongside it is not what we verify."""
    from . import passports
    found = []
    if authorization and authorization.lower().startswith("bearer "):
        found.append(authorization.split(" ", 1)[1].strip())
    if (x_palivane_token or "").strip():
        found.append(x_palivane_token.strip())
    for token in found:
        if passports.is_passport(token):
            return token
    return found[0] if found else ""


def apply_org_settings(tenant: Tenant, db: Session, *, enabled, app_id, installation_id,
                       org, private_key) -> bool:
    """Write the broker fields from a tenant PATCH. Returns whether outstanding
    credentials should be revoked. Validates before it mutates. Does not commit,
    except that sealing may mint the tenant's data key, which commits on its own."""
    invalidate = False
    new_app = _clean_id(app_id, "github_app_id") if app_id is not None else None
    new_inst = _clean_id(installation_id, "github_installation_id") if installation_id is not None else None
    new_org = _clean_org(org) if org is not None else None
    new_pem = None
    if private_key is not None:
        raw = private_key.strip()
        new_pem = parse_app_key(raw) if raw else ""
        invalidate = True
    if new_app is not None and new_app != (tenant.github_app_id or ""):
        invalidate = True
    if new_inst is not None and new_inst != (tenant.github_installation_id or ""):
        invalidate = True
    if new_org is not None and new_org != (tenant.github_org or ""):
        invalidate = True
    if enabled is False and tenant.credential_broker:
        invalidate = True
    if enabled is not None:
        tenant.credential_broker = bool(enabled)
    if new_app is not None:
        tenant.github_app_id = new_app
    if new_inst is not None:
        tenant.github_installation_id = new_inst
    if new_org is not None:
        tenant.github_org = new_org
    if private_key is not None:
        tenant.github_app_key = (crypto.seal_secret(crypto.tenant_dek(tenant, db), new_pem)
                                 if new_pem else "")
    return invalidate


def _configured(tenant: Tenant) -> bool:
    return bool((tenant.github_app_id or "").strip()
                and (tenant.github_installation_id or "").strip()
                and (tenant.github_org or "").strip()
                and (tenant.github_app_key or "").strip())


def _parse_expiry(raw) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise BrokerError(409, "github token had no expiry")
    try:
        parsed = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        raise BrokerError(409, "github token expiry was not a timestamp") from None
    return _as_naive(parsed)


def _reject_upstream(db, tenant_id, actor, token, reason, fields):
    """A token GitHub minted that we will not hand out. Revoke it first."""
    if _revocable(token):
        try:
            github_revoke_token(token)
            fields = {**fields, "revoked_upstream": True}
        except BrokerError as exc:
            _audit(db, tenant_id, actor, "credential.revoke_failed",
                   target=str(fields.get("agent") or ""),
                   detail={"provider": "github", "reason": exc.detail, **fields})
    _deny(db, tenant_id, actor, 409, reason, **fields)


def exchange_github(db: Session, presented: str, repositories, permissions) -> dict:
    """Mint a GitHub installation token inside the passport, or 4xx. The token is
    returned once, in this dict, and nowhere else."""
    from . import passports
    if not presented:
        raise HTTPException(status_code=401, detail="passport required")
    agent, row = passports.resolve(db, presented)
    actor = agent.name
    base = {"passport_id": row.id, "agent": actor}
    tenant = db.get(Tenant, row.tenant_id)
    if tenant is None:
        raise HTTPException(status_code=401, detail="unknown organization")
    if not settings.credential_broker_enabled:
        _deny(db, tenant.id, actor, 403, "credential brokering is disabled on this deployment", **base)
    if not tenant.credential_broker:
        _deny(db, tenant.id, actor, 403, "credential brokering is off for this organization", **base)
    if not _configured(tenant):
        _deny(db, tenant.id, actor, 409, "GitHub App is not configured", **base)
    ceiling = (row.scope or {}).get("github") or {}
    if not ceiling.get("repos") or not ceiling.get("permissions"):
        _deny(db, tenant.id, actor, 403, "this passport has no GitHub scope", **base)
    asked_repos = _repo_list(repositories)
    asked_perms = _perm_map(permissions)
    org = (tenant.github_org or "").strip().lower()
    for full in asked_repos:
        owner = full.split("/", 1)[0]
        if owner != org:
            _deny(db, tenant.id, actor, 403,
                  f"repository '{full}' is outside this organization's GitHub App", **base)
        if full not in set(ceiling["repos"]):
            _deny(db, tenant.id, actor, 403,
                  f"repository '{full}' is outside the passport", **base)
    too_wide = permissions_within(asked_perms, ceiling["permissions"])
    if too_wide:
        _deny(db, tenant.id, actor, 403, too_wide, **base)
    now = _now()
    passport_exp = _as_naive(row.expires_at) if row.expires_at else None
    if passport_exp is None or (passport_exp - now).total_seconds() < MIN_PASSPORT_REMAINING:
        _deny(db, tenant.id, actor, 409,
              "passport expires before a GitHub installation token would", **base)
    pem = crypto.unseal_secret(tenant.github_app_key, crypto.tenant_dek(tenant, db))
    if not pem:
        _deny(db, tenant.id, actor, 409, "GitHub App key could not be read", **base)
    try:
        assertion = app_jwt(tenant.github_app_id, pem)
    except Exception:
        raise HTTPException(status_code=409, detail="GitHub App key could not sign a request") from None
    finally:
        pem = ""
    short = [full.split("/", 1)[1] for full in asked_repos]
    try:
        payload = github_create_token(assertion, tenant.github_installation_id.strip(), short, asked_perms)
    except BrokerError as exc:
        _deny(db, tenant.id, actor, exc.status, exc.detail, **base)
    token = payload.get("token") or ""
    fields = {**base, "repositories": asked_repos, "permissions": asked_perms}
    if not _INSTALLATION_TOKEN.match(token):
        _reject_upstream(db, tenant.id, actor, token if _revocable(token) else "",
                         "github returned a token of an unexpected shape", fields)
    try:
        exp = _parse_expiry(payload.get("expires_at"))
    except BrokerError as exc:
        _reject_upstream(db, tenant.id, actor, token, exc.detail, fields)
    if exp <= now or exp > passport_exp:
        _reject_upstream(db, tenant.id, actor, token,
                         "github token outlives the passport", fields)
    why = granted_permissions_ok(payload.get("permissions"), asked_perms)
    if why:
        _reject_upstream(db, tenant.id, actor, token, why, fields)
    granted, why = granted_repos(payload, set(asked_repos))
    if why:
        _reject_upstream(db, tenant.id, actor, token, why, fields)
    # The passport may have been revoked while GitHub was minting. Re-read it.
    db.refresh(row)
    db.refresh(agent)
    if (row.revoked_at is not None or not agent.active or agent.tenant_id != row.tenant_id
            or not row.expires_at or _as_naive(row.expires_at) < exp):
        _reject_upstream(db, tenant.id, actor, token, "passport is no longer valid for this credential", fields)
    granted_perms = {str(k).lower(): str(v).lower() for k, v in (payload.get("permissions") or {}).items()}
    cred = BrokeredCredential(
        tenant_id=tenant.id, passport_id=row.id, agent_id=agent.id, agent_name=actor,
        provider="github", repositories=granted, permissions=granted_perms,
        token_sealed=crypto.seal_secret(crypto.tenant_dek(tenant, db), token),
        token_fp=hashlib.sha256(token.encode()).hexdigest(),
        issued_at=now, expires_at=exp,
    )
    try:
        db.add(cred)
        db.commit()
        db.refresh(cred)
    except Exception:
        db.rollback()
        if _revocable(token):
            try:
                github_revoke_token(token)
            except BrokerError:
                pass
        raise HTTPException(status_code=500, detail="could not record the credential") from None
    ttl = int((exp - _now()).total_seconds())
    _audit(db, tenant.id, actor, "credential.issue", target=actor, detail={
        "provider": "github", "credential_id": cred.id, "passport_id": row.id,
        "repositories": granted, "permissions": granted_perms,
        "expires_at": exp.isoformat(), "ttl_seconds": ttl, "token_fp": cred.token_fp,
    })
    log.info("issued github credential %s for %s", cred.id, actor)
    return {"token": token, "expires_in": ttl, "credential": cred.to_dict(_now())}


def listing(db: Session, tenant_id: int, include_ended: bool = False) -> list[dict]:
    q = db.query(BrokeredCredential).filter(BrokeredCredential.tenant_id == tenant_id)
    now = _now()
    if not include_ended:
        q = q.filter(BrokeredCredential.revoked_at.is_(None), BrokeredCredential.expires_at > now)
    rows = q.order_by(BrokeredCredential.issued_at.desc()).limit(500).all()
    return [r.to_dict(now) for r in rows]


def _load(db: Session, tenant_id: int, credential_id: int) -> BrokeredCredential:
    row = db.get(BrokeredCredential, credential_id)
    if row is None or row.tenant_id != tenant_id:
        raise HTTPException(status_code=404, detail="credential not found")
    return row


def _revoke_row(db: Session, row: BrokeredCredential, by: str, *, raise_on_fail: bool) -> None:
    if row.revoked_at is not None:
        return
    token = ""
    if row.token_sealed:
        tenant = db.get(Tenant, row.tenant_id)
        token = crypto.unseal_secret(row.token_sealed, crypto.tenant_dek(tenant, db) if tenant else None)
        if not token:
            row.revoke_error = "stored credential could not be read"
            db.commit()
            _audit(db, row.tenant_id, by, "credential.revoke_failed", target=row.agent_name, detail={
                "provider": "github", "credential_id": row.id, "passport_id": row.passport_id,
                "reason": row.revoke_error,
            })
            if raise_on_fail:
                raise HTTPException(status_code=409, detail=row.revoke_error)
            return
    if token:
        try:
            github_revoke_token(token)
        except BrokerError as exc:
            row.revoke_error = exc.detail[:200]
            db.commit()
            _audit(db, row.tenant_id, by, "credential.revoke_failed", target=row.agent_name, detail={
                "provider": "github", "credential_id": row.id, "passport_id": row.passport_id,
                "reason": row.revoke_error,
            })
            if raise_on_fail:
                raise HTTPException(status_code=502, detail=row.revoke_error)
            return
        finally:
            token = ""
    row.token_sealed = ""
    row.revoked_at = _now()
    row.revoked_by = (by or "")[:320]
    row.revoke_error = ""
    db.commit()
    _audit(db, row.tenant_id, by, "credential.revoke", target=row.agent_name, detail={
        "provider": "github", "credential_id": row.id, "passport_id": row.passport_id,
    })
    log.info("revoked github credential %s", row.id)


def revoke(db: Session, tenant_id: int, credential_id: int, by: str) -> BrokeredCredential:
    row = _load(db, tenant_id, credential_id)
    _revoke_row(db, row, by, raise_on_fail=True)
    db.refresh(row)
    return row


def _live(db: Session, tenant_id: int, **filters):
    now = _now()
    q = (db.query(BrokeredCredential)
         .filter(BrokeredCredential.tenant_id == tenant_id,
                 BrokeredCredential.revoked_at.is_(None),
                 BrokeredCredential.expires_at > now))
    for key, value in filters.items():
        q = q.filter(getattr(BrokeredCredential, key) == value)
    return q.all()


def revoke_for_passport(db: Session, tenant_id: int, passport_id: int, by: str) -> None:
    """Best-effort. A GitHub outage must not turn a passport revoke into a 500; the
    rows that fail stay live, with revoke_error set, so they can be retried."""
    try:
        rows = _live(db, tenant_id, passport_id=passport_id)
    except Exception:
        log.warning("could not list credentials for passport %s", passport_id)
        return
    for row in rows:
        try:
            _revoke_row(db, row, by, raise_on_fail=False)
        except Exception:
            log.warning("credential %s revoke failed", row.id)


def revoke_for_agent(db: Session, tenant_id: int, agent_id: int, by: str) -> None:
    try:
        rows = _live(db, tenant_id, agent_id=agent_id)
    except Exception:
        log.warning("could not list credentials for agent %s", agent_id)
        return
    for row in rows:
        try:
            _revoke_row(db, row, by, raise_on_fail=False)
        except Exception:
            log.warning("credential %s revoke failed", row.id)


def revoke_outstanding(db: Session, tenant_id: int, by: str) -> None:
    """Revoke every live credential for the org. Used when the GitHub App config
    changes or the org turns brokering off. Does not raise."""
    try:
        rows = _live(db, tenant_id)
    except Exception:
        log.warning("could not list credentials for tenant %s", tenant_id)
        return
    for row in rows:
        try:
            _revoke_row(db, row, by, raise_on_fail=False)
        except Exception:
            log.warning("credential %s revoke failed", row.id)
