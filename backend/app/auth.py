"""Authentication dependencies and the /api/auth + /api/users routes.

`get_current_user` turns a Bearer token into the authenticated `User` (loaded fresh
from the DB so deactivation/role changes take effect immediately). `require_admin`
gates user-management routes. Tenant isolation is enforced by callers scoping their
queries to `current_user.tenant_id`.
"""

from __future__ import annotations

import hmac
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from . import audit_log, oidc, saml, totp
from .config import settings
from . import crypto
from .crypto import decrypt, encrypt, seal
from .database import get_db
from .models import (
    CONSOLE_SCOPES,
    Agent, AgentRole, ApiKey, AuditLog, DiscoveredUsage, EnrollmentToken, Finding,
    GatewayUsage, LoginAttempt, PolicyOverride, Tenant, TenantOIDC, TenantSAML,
    TenantUpstream, User,
)
from .schemas import LaneConfig
from .schemas import (
    AgentCreate, AgentRoleIn, AgentTokenRequest, AgentUpdate, ApiKeyCreate, ApiKeyUpdate, EnrollmentTokenCreate, EnrollRequest, LoginRequest, MFACode, MFAVerify,
    DPAAccept, ForgotRequest, GroupMappingIn, OIDCConfig, ResetRequest, SAMLConfig, SignupRequest, TenantDelete, TenantUpdate,
    JudgeKeyConfig, UpstreamConfig, UserCreate, UserUpdate,
)
from .upstreams import PROVIDERS, forwards as upstream_forwards
from .security import (
    DUMMY_PASSWORD_HASH,
    TokenError,
    create_token,
    decode_token,
    generate_agent_token,
    generate_api_key,
    generate_enrollment_token,
    hash_password,
    hash_token,
    looks_like_api_key,
    needs_rehash,
    verify_password,
)

# Mutating routes a console_write API key may call. Everything not listed here is
# session-only no matter how privileged the key's user is — so a key can never change the
# org, touch users, or mint another key, which is what keeps a leaked key from being a
# self-renewing foothold. Matched against the request path with the {id} segment wild.
_KEY_WRITE_ALLOWLIST = (
    ("PATCH", re.compile(r"^/api/findings/\d+$")),
    ("POST", re.compile(r"^/api/discovery/connectors/\d+/sync$")),
    # The AI analyst only RECOMMENDS (it never applies an action), is off until an admin
    # enables it, and runs on the org's own LLM key. The MCP server's investigate_finding
    # calls this with a console_write key, which got a 403 while it was missing here.
    ("POST", re.compile(r"^/api/findings/\d+/investigate$")),
)


def _key_write_allowed(method: str, path: str) -> bool:
    return any(m == method and rx.match(path) for m, rx in _KEY_WRITE_ALLOWLIST)


def _naive_utc() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
    return s[:48] or "org"


def _unique_slug(db: Session, base: str) -> str:
    slug, n = base, 2
    while db.query(Tenant).filter(Tenant.slug == slug).first():
        slug, n = f"{base}-{n}", n + 1
    return slug


def _session_payload(user: User, tenant: Tenant) -> dict:
    token = create_token({"sub": str(user.id), "tenant_id": user.tenant_id,
                          "role": user.role, "tv": user.token_version})
    return {"access_token": token, "token_type": "bearer",
            "user": user.to_dict(), "tenant": tenant.to_dict()}

router = APIRouter(prefix="/api", tags=["auth"])


def authenticate_console_key(token: str, db: Session) -> ApiKey:
    """Credential half of console-key auth: is this a real, live, console-scoped key?

    Split out so the remote MCP endpoint (app/mcp_remote.py) can reuse it verbatim. That
    transport multiplexes every call over one POST, so it cannot use the route allowlist
    below — but it must not grow a second copy of the credential checks, which is how two
    authentication paths drift apart and one of them stops rejecting something.
    """
    from .database import bind_tenant, ensure_cross_tenant
    # The prefix is not tenant-scoped, so the lookup has to see every org. Bind as
    # soon as the key is known so the rest of the request is not cross-tenant.
    ensure_cross_tenant(db, "auth.api_key")
    key = (db.query(ApiKey)
           .filter(ApiKey.prefix == token[:11], ApiKey.active.is_(True))
           .first())
    if key is None or not hmac.compare_digest(key.token_hash, hash_token(token)):
        raise HTTPException(status_code=401, detail="invalid API key",
                            headers={"WWW-Authenticate": "Bearer"})
    if key.expires_at and key.expires_at < _naive_utc():
        raise HTTPException(status_code=401, detail="API key expired",
                            headers={"WWW-Authenticate": "Bearer"})
    if (key.scope or "ingest") not in CONSOLE_SCOPES:
        # Deliberately the same 401 an unknown key gets: an ingest key is simply not a
        # credential for this API, and saying "wrong scope" would confirm the key is real.
        raise HTTPException(status_code=401, detail="invalid API key",
                            headers={"WWW-Authenticate": "Bearer"})
    bind_tenant(db, key.tenant_id)
    return key


def user_for_console_key(key: ApiKey, db: Session) -> User:
    """The user half: resolve the key to the person it acts as, and stamp it used.

    Shared with the remote MCP endpoint for the same reason as above — a key that outlived
    its user must die on every surface, not just the ones that remembered to check.
    """
    user = db.get(User, key.user_id) if key.user_id else None
    if user is None or not user.active or user.tenant_id != key.tenant_id:
        # The key outlived the user it acts as (deactivated, deleted, or moved org).
        raise HTTPException(status_code=401,
                            detail="the user this API key acts as is no longer active")
    from .lifecycle import ensure_active
    ensure_active(db, key.tenant_id)
    try:                                   # best-effort last-used stamp, as the gateway does
        key.last_used_at = _naive_utc()
        db.commit()
    except Exception:
        db.rollback()
    from .database import bind_tenant
    bind_tenant(db, key.tenant_id)
    return user


def _user_for_api_key(request: Request, token: str, db: Session) -> User:
    """Console-key auth for the REST API: credential, then the write-route allowlist.

    Order is deliberate and unchanged — key checks, then the route gate, then the user —
    so a disallowed write on a key whose user was deactivated still answers 403 about the
    route rather than 401 about the user.
    """
    key = authenticate_console_key(token, db)
    method = request.method
    if method not in ("GET", "HEAD", "OPTIONS"):
        if key.scope != "console_write":
            raise HTTPException(status_code=403,
                                detail="this API key is read-only (scope console_read)")
        if not _key_write_allowed(method, request.url.path):
            raise HTTPException(
                status_code=403,
                detail="an API key cannot call this endpoint: org settings, user "
                       "management and key issuance require a signed-in session")
    user = user_for_console_key(key, db)
    request.state.api_key_id = key.id      # so audit entries can name the credential
    audit_log.note_credential(f"API key '{key.label or ''}' #{key.id}")
    return user


def get_current_user(
    request: Request,
    authorization: str = Header(default=""),
    db: Session = Depends(get_db),
) -> User:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="missing bearer token",
                            headers={"WWW-Authenticate": "Bearer"})
    if looks_like_api_key(token):
        user = _user_for_api_key(request, token, db)
        enforce_auditor_readonly(request, user)
        return user
    try:
        payload = decode_token(token)
    except TokenError as exc:
        raise HTTPException(status_code=401, detail=str(exc),
                            headers={"WWW-Authenticate": "Bearer"})
    # Public-demo sessions (app/demo.py) are read-only: browsing is fine, anything that
    # mutates is not — a shared demo org must look the same for the next visitor.
    if payload.get("demo") and request.method not in ("GET", "HEAD", "OPTIONS"):
        raise HTTPException(status_code=403,
                            detail="the demo is read-only. Sign up to work with your own data")
    if payload.get("demo"):
        from .demo import blocked_for_demo
        if blocked_for_demo(request.url.path):
            raise HTTPException(status_code=403,
                                detail="not part of the demo. Sign up to work with your own data")
    # Hand the claim to the handlers too, so /auth/me can tell the console it is looking at
    # sample data. The browser used to keep its own copy of this and the two could disagree.
    request.state.demo_session = bool(payload.get("demo"))
    # When this session was signed in, for the endpoints that want a recent sign-in.
    request.state.session_iat = int(payload.get("iat") or 0)
    user = user_for_session_payload(payload, db)
    enforce_auditor_readonly(request, user)
    return user


# Changing a second factor takes a recent sign-in, not just a live session. A stolen session
# could otherwise enrol its own authenticator (locking the owner out at their next sign-in)
# or switch MFA off. Asking for the password instead would shut out SSO users, who have none.
_STEP_UP_SECONDS = 600


def _require_recent_sign_in(request: Request) -> None:
    import time
    iat = getattr(request.state, "session_iat", 0) or 0
    if time.time() - iat > _STEP_UP_SECONDS:
        raise HTTPException(status_code=403,
                            detail="For your security, sign out and sign back in, then change "
                                   "two-factor settings within 10 minutes.")


def user_for_session_payload(payload: dict, db: Session) -> User:
    """The session half of JWT auth: a decoded token payload → its live, active user.

    Shared with the LLM gateway (app/gateway.py), which takes user JWTs too — a second copy
    of these checks is how one surface kept accepting MFA challenges and revoked sessions.
    """
    # Only a *session* token authenticates. Special-purpose tokens carry a `typ`
    # (MFA challenge, OIDC state) — they must NOT be accepted here, or a caller who
    # only passed the first factor could use the MFA challenge as a full session.
    if payload.get("typ"):
        raise HTTPException(status_code=401, detail="not a session token",
                            headers={"WWW-Authenticate": "Bearer"})
    from .database import bind_tenant, ensure_cross_tenant
    # The session token carries the tenant. Bind BEFORE the user lookup so RLS (and
    # the request guard) never see an unbound read of the users table. Tokens minted
    # before tenant_id was in the claim fall back to an audited cross-tenant read.
    try:
        tid = int(payload["tenant_id"]) if payload.get("tenant_id") is not None else None
    except (TypeError, ValueError):
        tid = None
    if tid is not None:
        bind_tenant(db, tid)
    else:
        ensure_cross_tenant(db, "auth.session")
    try:
        user = db.get(User, int(payload.get("sub", 0)))
    except (TypeError, ValueError):
        user = None
    if user is not None and tid is not None and user.tenant_id != tid:
        user = None
    if user is None or not user.active:
        raise HTTPException(status_code=401, detail="user not found or inactive")
    if int(payload.get("tv", 0)) != user.token_version:
        raise HTTPException(status_code=401, detail="session revoked, please sign in again")
    from .lifecycle import ensure_active
    ensure_active(db, user.tenant_id)
    # Scope the DB session to this tenant so RLS enforces isolation on everything the
    # request touches after auth (defense-in-depth with the app-level tenant_id filters).
    # Also clears a cross-tenant fallback used for a token that had no tenant_id.
    bind_tenant(db, user.tenant_id)
    return user


def sso_required(db: Session, tenant_id: int) -> bool:
    """The org has asked for SSO-only sign-in AND has an SSO protocol switched on to sign in
    with. Without the second half, deleting or disabling the IdP config would leave nobody
    able to sign in; with it, the setting simply lapses until SSO is back."""
    tenant = db.get(Tenant, tenant_id)
    if tenant is None or not tenant.sso_required:
        return False
    return bool(
        db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant_id,
                                    TenantOIDC.enabled.is_(True)).first()
        or db.query(TenantSAML).filter(TenantSAML.tenant_id == tenant_id,
                                       TenantSAML.enabled.is_(True)).first())


def non_sso_signin_allowed(db: Session, user: User) -> bool:
    """Password sign-in, password reset and Google sign-in, for this user. Admins always: a
    break-glass route for when the IdP itself is down or misconfigured, and admins are
    offboarded in the console rather than at the IdP."""
    return user.role == "admin" or not sso_required(db, user.tenant_id)


SSO_REQUIRED_DETAIL = ("Your organization signs in with SSO. Choose \"Sign in with SSO\" and "
                       "enter your organization.")


def require_admin(current: User = Depends(get_current_user)) -> User:
    if current.role != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return current


# An auditor may still change their own second factor and end their own sessions.
# Everything else that mutates is refused, including routes that only check
# require_analyst (finding status, investigation) or require_admin.
_AUDITOR_SELF_SERVICE = (
    ("POST", re.compile(r"^/api/auth/mfa/(setup|confirm|disable)$")),
    ("POST", re.compile(r"^/api/auth/logout-all$")),
)


def enforce_auditor_readonly(request: Request, user: User) -> None:
    """Auditors can read findings, the audit log, reports and settings. They cannot
    change policy, connectors, users, billing, or anything else. One gate, on every
    authenticated request, so a new mutating route is covered without a new check."""
    if user.role != "auditor":
        return
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if any(method == request.method and rx.fullmatch(request.url.path)
           for method, rx in _AUDITOR_SELF_SERVICE):
        return
    raise HTTPException(status_code=403, detail="auditor role is read-only")


def require_analyst(current: User = Depends(get_current_user)) -> User:
    """Org-wide reads (every finding, stats, the corpus): admins, analysts and auditors.
    A "member", the least-privilege role auto-provisioned users get, sees only their own
    findings (/api/my/findings) until an admin promotes them. Auditors pass this check
    and are then refused any write by enforce_auditor_readonly."""
    if current.role == "member":
        raise HTTPException(status_code=403,
                            detail="your role sees only your own findings; ask an admin for analyst access")
    return current


def require_admin_view(current: User = Depends(get_current_user)) -> User:
    """Read the admin surfaces an auditor reviews: settings, the audit log, reports,
    billing status. Analysts stay on findings. Writes stay on require_admin, and an
    auditor is refused every write before that check runs."""
    if current.role not in ("admin", "auditor"):
        raise HTTPException(status_code=403, detail="admin role required")
    return current


def require_session_admin(request: Request, current: User = Depends(require_admin)) -> User:
    """An admin signed in to the console, not an API key acting as one. For reads too broad
    to hand a long-lived credential (the full org export: users, keys, audit log, every
    finding): a read-only console key used to pull it, because require_admin accepts keys
    on GET."""
    if getattr(request.state, "api_key_id", None) is not None:
        raise HTTPException(status_code=403,
                            detail="this needs a signed-in admin session, not an API key")
    return current


@router.post("/auth/signup")
def signup(body: SignupRequest, request: Request, db: Session = Depends(get_db)):
    """Self-serve onboarding: create a new org (tenant) + its first admin, and log in.

    The first user of a new tenant is its admin; they then invite analysts via /api/users
    and configure the capture planes. Disabled when PALIVANE_ALLOW_SIGNUP=false.

    Domain capture: when the email's domain is claimed + verified by an existing tenant,
    no new org is created — the signup becomes a join request for that tenant (approved
    by its admin, or immediately when the domain has auto_approve)."""
    if not settings.allow_signup:
        raise HTTPException(status_code=403, detail="self-serve signup is disabled")
    from .database import allow_cross_tenant
    # Signup looks up claimed domains and existing accounts before any org exists
    # for this request. Audited; the new org is bound once it has an id.
    allow_cross_tenant(db, "auth.signup")

    from . import domains as domains_mod
    from .models import JoinRequest
    email = body.email.lower().strip()
    # Public endpoint — throttle org-creation abuse per IP (reuses the login limiter, so a
    # single source can't mass-create orgs or, once email is on, spam verification mails).
    ip = _client_ip(request)
    if _throttled(db, email, ip, kind="signup"):
        raise HTTPException(status_code=429,
                            detail="too many signups from here, try again later")
    db.add(LoginAttempt(email=email, ip=ip, kind="signup"))
    db.commit()
    claim = domains_mod.match_verified(db, email)
    if claim is not None:
        tenant = db.get(Tenant, claim.tenant_id)
        from . import email as email_mod
        org = tenant.name or tenant.slug
        exists = db.query(User).filter(User.tenant_id == claim.tenant_id,
                                       User.email == email).first() is not None
        pending = (not exists) and db.query(JoinRequest).filter(
            JoinRequest.tenant_id == claim.tenant_id, JoinRequest.email == email,
            JoinRequest.status == "pending").first() is not None
        if (exists or pending) and email_mod.enabled():
            # Answer exactly as a fresh request would, and tell the mailbox owner the rest:
            # a different reply here told anyone which addresses have accounts in the org.
            email_mod.send(
                email, f"Your Palivane account at {org}",
                (f"Someone (hopefully you) tried to sign up as {email} for the \"{org}\" "
                 "organization on Palivane. "
                 + ("That address already has an account: sign in, or reset the password from "
                    "the sign-in page." if exists else
                    "A request to join with that address is already waiting for an admin.")
                 + "\n\nIf this wasn't you, ignore this email."))
            return {"status": "confirm_email", "org": org}
        if exists:
            raise HTTPException(status_code=409,
                                detail="an account with that email already exists in "
                                       "your organization — sign in instead")
        req = (db.query(JoinRequest)
               .filter(JoinRequest.tenant_id == claim.tenant_id,
                       JoinRequest.email == email).first())
        if req is None:
            req = JoinRequest(tenant_id=claim.tenant_id, email=email,
                              password_hash=hash_password(body.password))
            db.add(req)
        elif req.status == "pending":
            raise HTTPException(status_code=409,
                                detail="a join request for that email is already "
                                       "awaiting approval")
        else:   # decided earlier — allow a fresh attempt with a fresh password
            req.status = "pending"
            req.password_hash = hash_password(body.password)
            req.email_verified = False
            req.decided_at = None
            req.decided_by = ""
        db.commit()
        db.refresh(req)

        from . import email as email_mod
        if email_mod.enabled():
            # Mailbox ownership isn't proven yet — park the request behind an emailed
            # confirm link. Even auto-approve waits for the click (that's the point).
            token = create_token({"typ": "join", "sub": str(req.id)}, ttl=86400)
            email_mod.send(
                email, f"Confirm your request to join {tenant.name or tenant.slug} on Palivane",
                f"Someone (hopefully you) asked to join the \"{tenant.name or tenant.slug}\" "
                f"organization on Palivane as {email}.\n\n"
                f"Confirm it here (link valid for 24 hours):\n"
                f"{email_mod.base_url()}/api/auth/join/confirm?token={token}\n\n"
                "If this wasn't you, ignore this email and nothing will happen.")
            return {"status": "confirm_email", "org": tenant.name or tenant.slug}
        if claim.auto_approve:
            user = domains_mod.approve(db, req, f"auto ({claim.domain})")
            return _session_payload(user, tenant)
        return {"status": "pending_approval", "org": tenant.name or tenant.slug}

    personal = body.plan == "personal"
    if not personal and len(body.org_name.strip()) < 2:
        raise HTTPException(status_code=422, detail="enter your organization's name")
    if personal and not body.org_name.strip():
        # "sam" from sam@example.com: a workspace for one person has the person's name.
        body.org_name = email.split("@", 1)[0].replace(".", " ").replace("_", " ").strip().title() or "Personal"
    slug = _unique_slug(db, _slugify(body.slug or body.org_name))
    # A hosted signup starts a full-featured trial; the source-available self-host path is
    # what stays free indefinitely (see app/plans.py).
    trial_days = settings.trial_days
    tenant = Tenant(
        slug=slug, name=body.org_name.strip() or slug,
        plan="personal" if personal else ("trial" if trial_days > 0 else "free"),
        trial_ends_at=(_naive_utc() + timedelta(days=trial_days)) if (trial_days > 0 and not personal) else None)
    db.add(tenant)
    db.commit()
    db.refresh(tenant)
    from . import email as email_mod
    verify = email_mod.enabled()   # require mailbox proof when we can send it
    user = User(tenant_id=tenant.id, email=email,
                password_hash=hash_password(body.password), role="admin",
                email_verified=not verify)
    db.add(user)
    db.commit()
    db.refresh(user)
    if verify:
        token = create_token({"typ": "email_verify", "sub": str(user.id),
                              "tenant_id": user.tenant_id}, ttl=86400)
        email_mod.send(
            email, "Verify your Palivane account",
            f"Welcome to Palivane. Confirm this address to activate your new organization "
            f"\"{tenant.name or tenant.slug}\" (link valid for 24 hours):\n\n"
            f"{email_mod.base_url()}/api/auth/verify?token={token}\n\n"
            "If you didn't sign up, ignore this email.")
        return {"status": "verify_email", "org": tenant.name or tenant.slug}
    return _session_payload(user, tenant)


def _client_ip(request: Request) -> str:
    """Best-effort client IP from a source the client can't forge (see config: the
    PALIVANE_CLIENT_IP_HEADER / PALIVANE_TRUSTED_PROXY_HOPS notes).

    The FIRST X-Forwarded-For entry is client-controlled — trusting it let anyone rotate a
    fake IP per request and walk straight past the per-IP login/signup throttles. Each
    trusted proxy appends the address it saw, so the client is the Nth entry from the RIGHT.
    """
    if settings.client_ip_header:
        ip = request.headers.get(settings.client_ip_header, "").strip()
        if ip:
            return ip
    peer = request.client.host if request.client else ""
    hops = settings.trusted_proxy_hops
    if hops <= 0:
        return peer
    hops_seen = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",")
                 if h.strip()]
    if len(hops_seen) >= hops:
        return hops_seen[-hops]
    return peer


_LOGIN_CANDIDATES = 10   # accounts sharing an email that a password is checked against


def _throttled(db: Session, email: str, ip: str, kind: str = "login",
               counting_this_one: bool = False) -> bool:
    """DB-backed brute-force check (shared across workers/replicas). Blocks if this email
    OR this IP has too many recent attempts of this `kind` (LoginAttempt.kind). Prunes rows
    past the window. `counting_this_one`: the caller already recorded the current attempt,
    so the limit is reached one row later."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=settings.login_window)
    db.query(LoginAttempt).filter(LoginAttempt.created_at < cutoff).delete()
    db.commit()
    by_email = db.query(LoginAttempt).filter(
        LoginAttempt.kind == kind, LoginAttempt.email == email,
        LoginAttempt.created_at >= cutoff).count()
    extra = 1 if counting_this_one else 0
    if by_email >= settings.login_max_fails + extra:
        return True
    if ip:
        by_ip = db.query(LoginAttempt).filter(
            LoginAttempt.kind == kind, LoginAttempt.ip == ip,
            LoginAttempt.created_at >= cutoff).count()
        if by_ip >= settings.login_ip_max_fails + extra:
            return True
    return False


@router.post("/auth/login")
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    from .database import allow_cross_tenant, bind_tenant
    # Email is unique per org, not globally. The password check has to see every
    # candidate; once one account opens, the session narrows to that org.
    allow_cross_tenant(db, "auth.login")
    email = body.email.lower().strip()
    ip = _client_ip(request)
    # Record the attempt BEFORE checking the password, then count it in: counted after, a
    # burst of parallel guesses all passed the check before any of them was recorded, and
    # got well past the limit. A correct password removes this row again.
    attempt = LoginAttempt(email=email, ip=ip)
    db.add(attempt)
    db.commit()
    if _throttled(db, email, ip, counting_this_one=True):
        raise HTTPException(status_code=429,
                            detail="too many failed attempts, try again later")

    q = db.query(User).filter(User.email == email, User.active.is_(True))
    if body.org.strip():
        # Tenant-scoped login (multi-tenant): resolve the org and pin the user to it.
        tenant = db.query(Tenant).filter(Tenant.slug == body.org.strip().lower()).first()
        q = q.filter(User.tenant_id == tenant.id) if tenant else q.filter(User.id == -1)
    # Email alone is unique only within a tenant. Which org to sign into is decided by the
    # password, never by the email: answering "ambiguous" for an email in several orgs told
    # anyone (no password needed) that the address existed elsewhere, and a throwaway signup
    # with someone's email turned their plain login into a 409. So the password is checked
    # against each candidate, padded to two so the time taken doesn't count them, and only a
    # caller whose password opens more than one account is asked to name the org. Verified
    # accounts sort first so unverified signups can't crowd out the real one. Up to
    # _LOGIN_CANDIDATES are checked, not two: whoever controls two orgs could add two
    # verified users with someone's email and push the real account out of a two-row window.
    # Only an email in more than two orgs pays for the extra checks.
    matches = q.order_by(User.email_verified.desc(), User.id).limit(_LOGIN_CANDIDATES).all()
    hashes = [u.password_hash for u in matches] + [DUMMY_PASSWORD_HASH] * (2 - len(matches))
    opened = [verify_password(body.password, h) for h in hashes]
    unlocked = [u for u, ok in zip(matches, opened) if ok]
    if len(unlocked) > 1:
        raise HTTPException(status_code=409,
                            detail="multiple organizations use this email, specify your org")
    user = unlocked[0] if unlocked else None
    if not user:
        raise HTTPException(status_code=401, detail="invalid credentials")   # attempt stays
    bind_tenant(db, user.tenant_id)
    db.delete(attempt)          # the password was right: not a failure
    db.commit()
    # After the password check, so only someone holding the password learns the org is SSO-only.
    if not non_sso_signin_allowed(db, user):
        raise HTTPException(status_code=403, detail=SSO_REQUIRED_DETAIL)

    from .lifecycle import ensure_active
    ensure_active(db, user.tenant_id)
    if not user.email_verified:
        raise HTTPException(status_code=403,
                            detail="verify your email first, check your inbox for the "
                                   "confirmation link")

    # Transparently upgrade legacy (PBKDF2) hashes to argon2id on successful login.
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)

    if user.mfa_enabled:
        # Password verified, but MFA is on — issue a short-lived challenge, not a session.
        # The failure count is NOT cleared here: mfa_verify throttles on these same rows, and
        # clearing them at the password step handed anyone holding the password a fresh
        # budget of TOTP guesses on every login. It clears once the second factor succeeds.
        db.commit()
        challenge = create_token({"typ": "mfa", "sub": str(user.id), "tv": user.token_version,
                                  "tenant_id": user.tenant_id}, ttl=300)
        return {"mfa_required": True, "challenge": challenge}

    # A completed sign-in clears this email's recent failures.
    db.query(LoginAttempt).filter(LoginAttempt.kind == "login",
                                  LoginAttempt.email == email).delete()
    db.commit()
    return _session_response(user)


def _session_response(user: User) -> dict:
    token = create_token({"sub": str(user.id), "tenant_id": user.tenant_id,
                          "role": user.role, "tv": user.token_version})
    return {"access_token": token, "token_type": "bearer", "user": user.to_dict()}


@router.post("/auth/forgot")
def forgot_password(body: ForgotRequest, request: Request, db: Session = Depends(get_db)):
    """Email a password-reset link. ALWAYS returns 200 with the same body — the response
    must not reveal whether an account exists. Reuses the login throttle so this can't be
    used as an email-spam cannon; throttled requests silently skip the send."""
    from . import email as email_mod
    from .database import allow_cross_tenant
    allow_cross_tenant(db, "auth.forgot")
    email_addr = body.email.lower().strip()
    ip = _client_ip(request)
    if not email_mod.enabled() or _throttled(db, email_addr, ip, kind="forgot"):
        return {"ok": True}
    db.add(LoginAttempt(email=email_addr, ip=ip, kind="forgot"))   # its own throttle window
    db.commit()

    q = db.query(User).filter(User.email == email_addr, User.active.is_(True))
    if body.org.strip():
        tenant = db.query(Tenant).filter(Tenant.slug == body.org.strip().lower()).first()
        q = q.filter(User.tenant_id == tenant.id) if tenant else q.filter(User.id == -1)
    for user in q.limit(5).all():   # one reset link per matching account (multi-org emails)
        tenant = db.get(Tenant, user.tenant_id)
        if tenant is None or tenant.status == "suspended":
            continue
        if not non_sso_signin_allowed(db, user):
            continue   # SSO-only org: there is no password to reset (same 200 either way)
        if not user.email_verified:
            # A signup nobody confirmed: whoever made it chose the org name and may not own the
            # address, so a reset mail would put a stranger's org name in a real inbox (and
            # login refuses the account until it is verified anyway).
            continue
        token = create_token({"typ": "pwreset", "sub": str(user.id),
                              "tv": user.token_version, "tenant_id": user.tenant_id}, ttl=1800)
        email_mod.send(
            user.email, "Reset your Palivane password",
            f"A password reset was requested for your Palivane account "
            f"({user.email}, organization \"{tenant.slug}\").\n\n"
            f"Reset it here (link valid for 30 minutes):\n"
            f"{email_mod.base_url()}/#reset={token}\n\n"
            "If you didn't request this, you can ignore this email — "
            "your password is unchanged.")
    return {"ok": True}


@router.post("/auth/reset")
def reset_password(body: ResetRequest, db: Session = Depends(get_db)):
    """Set a new password from a reset token. Bumps token_version, which both revokes
    every existing session and makes the link single-use (its `tv` no longer matches)."""
    try:
        payload = decode_token(body.token)
    except TokenError:
        raise HTTPException(status_code=400, detail="invalid or expired reset link")
    if payload.get("typ") != "pwreset":
        raise HTTPException(status_code=400, detail="invalid or expired reset link")
    from .database import bind_tenant, ensure_cross_tenant
    try:
        tid = int(payload["tenant_id"]) if payload.get("tenant_id") is not None else None
    except (TypeError, ValueError):
        tid = None
    if tid is not None:
        bind_tenant(db, tid)
    else:
        ensure_cross_tenant(db, "auth.reset")
    user = db.get(User, int(payload.get("sub", 0)))
    if user is None or not user.active or int(payload.get("tv", -1)) != user.token_version:
        raise HTTPException(status_code=400, detail="invalid or expired reset link")
    if not non_sso_signin_allowed(db, user):
        # A link issued before the org went SSO-only, or an invite: it must not set a password
        # nobody can use, and must not end the person's SSO sessions either.
        raise HTTPException(status_code=403, detail=SSO_REQUIRED_DETAIL)
    from .lifecycle import ensure_active
    ensure_active(db, user.tenant_id)
    user.password_hash = hash_password(body.password)
    user.token_version += 1
    revoke_oauth_grants(db, user)
    db.query(LoginAttempt).filter(LoginAttempt.kind == "login",
                                  LoginAttempt.email == user.email).delete()
    db.commit()
    audit_log.record(db, user.tenant_id, user.email, "user.password_reset", target=user.email)
    return {"ok": True}


@router.get("/auth/verify")
def verify_email(token: str, db: Session = Depends(get_db)):
    """Landing for the new-org signup verification link. Marks the mailbox proven and
    redirects to the console with a status fragment (it's opened from an inbox)."""
    from fastapi.responses import RedirectResponse
    from . import email as email_mod
    base = email_mod.base_url()
    try:
        payload = decode_token(token)
    except TokenError:
        return RedirectResponse(f"{base}/#verified=bad")
    if payload.get("typ") != "email_verify":
        return RedirectResponse(f"{base}/#verified=bad")
    from .database import bind_tenant, ensure_cross_tenant
    try:
        tid = int(payload["tenant_id"]) if payload.get("tenant_id") is not None else None
    except (TypeError, ValueError):
        tid = None
    if tid is not None:
        bind_tenant(db, tid)
    else:
        ensure_cross_tenant(db, "auth.verify")
    user = db.get(User, int(payload.get("sub", 0)))
    if user is None or not user.active:
        return RedirectResponse(f"{base}/#verified=bad")
    if not user.email_verified:
        user.email_verified = True
        db.commit()
        audit_log.record(db, user.tenant_id, user.email, "user.email_verified", target=user.email)
    return RedirectResponse(f"{base}/#verified=ok")


@router.post("/auth/mfa/verify")
def mfa_verify(body: MFAVerify, request: Request, db: Session = Depends(get_db)):
    """Second factor: exchange the login MFA challenge + a TOTP/recovery code for a session."""
    try:
        payload = decode_token(body.challenge)
    except TokenError:
        raise HTTPException(status_code=400, detail="invalid or expired MFA challenge")
    if payload.get("typ") != "mfa":
        raise HTTPException(status_code=400, detail="invalid MFA challenge")
    from .database import bind_tenant, ensure_cross_tenant
    try:
        tid = int(payload["tenant_id"]) if payload.get("tenant_id") is not None else None
    except (TypeError, ValueError):
        tid = None
    if tid is not None:
        bind_tenant(db, tid)
    else:
        ensure_cross_tenant(db, "auth.mfa")
    user = db.get(User, int(payload.get("sub", 0)))
    if user is None or not user.active or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="invalid credentials")
    if int(payload.get("tv", -1)) != user.token_version:
        # Issued before a logout-all / password reset: that first factor no longer counts.
        raise HTTPException(status_code=401, detail="invalid credentials")

    ip = _client_ip(request)
    if _throttled(db, user.email, ip):
        raise HTTPException(status_code=429, detail="too many attempts, try again later")

    ok = False
    step = totp.verify_step(decrypt(user.mfa_secret), body.code)
    if step is not None:
        # Reject a code from a step already used (replay within the validity window).
        if step > (user.mfa_last_step or 0):
            user.mfa_last_step = step
            ok = True
    else:
        remaining = totp.consume_recovery(user.mfa_recovery or [], body.code)
        if remaining is not None:
            user.mfa_recovery = remaining   # one-time use
            ok = True
    if not ok:
        db.add(LoginAttempt(email=user.email, ip=ip))
        db.commit()
        raise HTTPException(status_code=401, detail="invalid code")

    db.query(LoginAttempt).filter(LoginAttempt.kind == "login",
                                  LoginAttempt.email == user.email).delete()
    db.commit()
    return _session_response(user)


@router.get("/auth/me")
def me(request: Request, current: User = Depends(get_current_user),
       db: Session = Depends(get_db)):
    tenant = db.get(Tenant, current.tenant_id)
    # `demo` comes from the session token's own claim (app/demo.py mints it, and
    # get_current_user already enforces it as read-only), so it is true for as long as the
    # session is, across reloads and new tabs — which a client-side flag was not.
    return {"user": current.to_dict(), "tenant": tenant.to_dict() if tenant else None,
            "demo": bool(getattr(request.state, "demo_session", False))}


@router.post("/auth/logout-all")
def logout_all(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Revoke every existing session token for the current user (e.g. after a suspected
    compromise). Bumps token_version so all previously issued JWTs stop validating."""
    current.token_version = (current.token_version or 0) + 1
    revoke_oauth_grants(db, current)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "session.revoke_all")
    return {"revoked": True, "token_version": current.token_version}


@router.post("/auth/mfa/setup")
def mfa_setup(request: Request, current: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    """Begin TOTP enrollment: store a fresh secret (not yet active) and return it + the
    otpauth:// URI to add to an authenticator app. Confirm with a code to activate. Needs a
    recent sign-in (see _require_recent_sign_in); confirming the code needs nothing more,
    since only the person holding this setup's secret can produce one."""
    _require_recent_sign_in(request)
    if current.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled")
    secret = totp.generate_secret()
    current.mfa_secret = encrypt(secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": totp.provisioning_uri(secret, current.email)}


@router.post("/auth/mfa/confirm")
def mfa_confirm(body: MFACode, current: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Activate MFA by proving a code from the enrolled secret. Returns recovery codes ONCE.

    Refused once MFA is on: re-confirming used to mint a fresh set of recovery codes with no
    step-up, a quiet way for a live session to replace them. The code's time-step is
    recorded, so the code that confirmed can't then be replayed at sign-in."""
    if current.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled")
    secret = decrypt(current.mfa_secret)
    if not secret:
        raise HTTPException(status_code=400, detail="run MFA setup first")
    step = totp.verify_step(secret, body.code)
    if step is None:
        raise HTTPException(status_code=400, detail="invalid code")
    current.mfa_last_step = step
    codes = totp.generate_recovery_codes()
    current.mfa_recovery = [totp.hash_code(c) for c in codes]
    current.mfa_enabled = True
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "mfa.enable")
    return {"mfa_enabled": True, "recovery_codes": codes}


@router.post("/auth/mfa/disable")
def mfa_disable(body: MFACode, request: Request, current: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Turn off MFA — requires a recent sign-in plus a current TOTP or an unused recovery
    code. Wrong codes count toward the login throttle, so the code can't be guessed. Every
    other session ends (they may have been opened by whoever MFA was keeping out); this one
    continues on the fresh session token in the response."""
    _require_recent_sign_in(request)
    if not current.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not enabled")
    ip = _client_ip(request)
    if _throttled(db, current.email, ip):
        raise HTTPException(status_code=429, detail="too many attempts, try again later")
    # Same single-use rule as sign-in: a code from a time-step already used (to sign in, or
    # to confirm) doesn't count again.
    step = totp.verify_step(decrypt(current.mfa_secret), body.code)
    ok = (step is not None and step > (current.mfa_last_step or 0)) or \
        totp.consume_recovery(current.mfa_recovery or [], body.code) is not None
    if not ok:
        db.add(LoginAttempt(email=current.email, ip=ip))
        db.commit()
        raise HTTPException(status_code=400, detail="invalid code")
    current.mfa_enabled = False
    current.mfa_secret = ""
    current.mfa_recovery = []
    current.token_version = (current.token_version or 0) + 1
    # OAuth grants too, as logout-all and password reset do: a connected app approved by
    # whoever MFA was keeping out must not outlive the switch-off.
    revoke_oauth_grants(db, current)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "mfa.disable")
    return {"mfa_enabled": False, **_session_response(current)}


@router.get("/users")
def list_users(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    from .groups import group_labels
    rows = db.query(User).filter(User.tenant_id == current.tenant_id).all()
    users = []
    for u in rows:
        item = u.to_dict()
        item["groups"] = group_labels(db, u)
        users.append(item)
    return {"users": users}


@router.get("/group-mappings")
def list_group_mappings(current: User = Depends(require_admin_view),
                        db: Session = Depends(get_db)):
    """IdP group → role and team. Auditors can read the list; only an admin can change it."""
    from .models import GroupMapping
    rows = (db.query(GroupMapping)
              .filter(GroupMapping.tenant_id == current.tenant_id)
              .order_by(GroupMapping.label, GroupMapping.id)
              .all())
    return {"mappings": [r.to_dict() for r in rows]}


@router.post("/group-mappings")
def save_group_mapping(body: GroupMappingIn, current: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Create or update the mapping for one group (matched case-insensitively).

    Saving reapplies every directory user, so a role change takes effect without
    waiting for the next sign-in. The highest matching role wins; the default role
    is member.
    """
    from .groups import recompute_tenant
    from .models import GroupMapping
    label = body.group.strip()
    if not label:
        raise HTTPException(status_code=400, detail="group name is required")
    key = label.lower()
    row = (db.query(GroupMapping)
             .filter(GroupMapping.tenant_id == current.tenant_id,
                     GroupMapping.group_key == key)
             .first())
    if row is None:
        row = GroupMapping(tenant_id=current.tenant_id, group_key=key)
        db.add(row)
    row.label = label
    row.role = body.role
    row.team = (body.team or "").strip()
    recompute_tenant(db, current.tenant_id, actor=current.email)
    db.commit()
    db.refresh(row)
    audit_log.record(db, current.tenant_id, current.email, "groupmap.save",
                     target=label, detail={"role": row.role, "team": row.team or ""})
    return row.to_dict()


@router.delete("/group-mappings/{mapping_id}")
def delete_group_mapping(mapping_id: int, current: User = Depends(require_admin),
                         db: Session = Depends(get_db)):
    from .groups import recompute_tenant
    from .models import GroupMapping
    row = db.get(GroupMapping, mapping_id)
    if row is None or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="mapping not found")
    label = row.label or row.group_key
    db.delete(row)
    db.flush()
    recompute_tenant(db, current.tenant_id, actor=current.email)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "groupmap.delete", target=label)
    return {"deleted": True}


@router.get("/audit")
def list_audit(current: User = Depends(require_admin_view), db: Session = Depends(get_db),
               limit: int = Query(100, ge=1, le=500), action: str | None = None):
    """The tenant's admin audit trail (newest first). Optional `action` filter."""
    return {"entries": audit_log.recent(db, current.tenant_id, limit=limit, action=action)}


@router.post("/users")
def create_user(body: UserCreate, current: User = Depends(require_admin), db: Session = Depends(get_db)):
    email = body.email.lower().strip()
    exists = (
        db.query(User)
        .filter(User.tenant_id == current.tenant_id, User.email == email)
        .first()
    )
    if exists:
        raise HTTPException(status_code=409, detail="a user with that email already exists")
    from .metering import check_resource_quota
    check_resource_quota(db, current.tenant_id, "users",
                         db.query(User).filter(User.tenant_id == current.tenant_id).count())
    from . import email as email_mod
    invite = not body.password
    if invite and not email_mod.enabled():
        raise HTTPException(status_code=400,
                            detail="a password is required (email invites are not "
                                   "configured on this deployment)")
    if not invite and len(body.password) < 8:
        raise HTTPException(status_code=422, detail="password must be at least 8 characters")
    user = User(
        tenant_id=current.tenant_id, email=email,
        # Invited users get an unguessable placeholder; only the emailed set-password
        # link (below) can turn this into a usable login.
        password_hash=hash_password(body.password or secrets.token_urlsafe(32)),
        role=body.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    if invite and not non_sso_signin_allowed(db, user):
        # SSO-only org: nothing to set, the IdP is how they get in.
        tenant = db.get(Tenant, current.tenant_id)
        email_mod.send(
            email, f"You've been invited to {tenant.name or tenant.slug} on Palivane",
            f"{current.email} invited you to the \"{tenant.name or tenant.slug}\" "
            f"organization on Palivane as {body.role}.\n\n"
            f"Your organization signs in with SSO. Go to {email_mod.base_url()}, choose "
            f"\"Sign in with SSO\" and enter the organization \"{tenant.slug}\".\n\n"
            "If you weren't expecting this, you can ignore it.")
    elif invite:
        tenant = db.get(Tenant, current.tenant_id)
        token = create_token({"typ": "pwreset", "sub": str(user.id),
                              "tv": user.token_version}, ttl=259200)   # 3 days
        email_mod.send(
            email, f"You've been invited to {tenant.name or tenant.slug} on Palivane",
            f"{current.email} invited you to the \"{tenant.name or tenant.slug}\" "
            f"organization on Palivane as {body.role}.\n\n"
            f"Set your password to activate the account (link valid for 3 days):\n"
            f"{email_mod.base_url()}/#reset={token}\n\n"
            "If you weren't expecting this, you can ignore it.")
    audit_log.record(db, current.tenant_id, current.email, "user.create",
                     target=email, detail={"role": body.role, "invite": invite})
    return user.to_dict() | {"invited": invite}


def check_seat(db: Session, tenant_id: int) -> None:
    """403 when the org has no seat left for one more user (its users quota). Every path that
    creates a user calls it: admin invites and join approvals always did, while SSO
    auto-provisioning, Google domain auto-join and SCIM let an org grow past its plan."""
    from .metering import check_resource_quota
    check_resource_quota(db, tenant_id, "users",
                         db.query(User).filter(User.tenant_id == tenant_id).count())


def lock_admin_changes(db: Session, tenant_id: int) -> None:
    """Serialize changes that can remove an admin, per org, for the rest of the transaction.

    The last-admin check counts, then writes. Two admins deactivating each other at once
    both counted two and both went through, leaving none. Locking the org's row (Postgres)
    makes the second wait for the first and count again; SQLite ignores FOR UPDATE, so the
    callers also re-count after their write (_still_has_admin)."""
    db.query(Tenant.id).filter(Tenant.id == tenant_id).with_for_update().first()


def _still_has_admin(db: Session, tenant_id: int) -> None:
    """After an admin was removed (flushed, not committed): refuse if none is left."""
    db.flush()
    if _active_admin_count(db, tenant_id) < 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="cannot remove the last active admin")


def _active_admin_count(db: Session, tenant_id: int) -> int:
    return (
        db.query(User)
        .filter(User.tenant_id == tenant_id, User.role == "admin", User.active.is_(True))
        .count()
    )


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, current: User = Depends(require_admin),
                db: Session = Depends(get_db)):
    """Change a user's role (promote/demote) or login access (active). Admin only,
    same-tenant only. Guards against locking yourself out or removing the last admin."""
    user = db.get(User, user_id)
    if user is None or user.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="user not found")

    demoting = body.role is not None and body.role != "admin" and user.role == "admin"
    deactivating = body.active is False and user.active

    # You can't strip your own access — someone else must do it.
    if user.id == current.id:
        if demoting:
            raise HTTPException(status_code=400, detail="you cannot remove your own admin role")
        if deactivating:
            raise HTTPException(status_code=400, detail="you cannot deactivate your own account")

    # Never leave the tenant with zero active admins.
    # Only an ACTIVE admin counts: demoting a deactivated one removes no access, and used to
    # be refused whenever just one admin was active.
    removing_admin = user.active and (demoting or (deactivating and user.role == "admin"))
    if removing_admin:
        lock_admin_changes(db, current.tenant_id)
        if _active_admin_count(db, current.tenant_id) <= 1:
            raise HTTPException(status_code=400, detail="cannot remove the last active admin")

    if body.role is not None:
        user.role = body.role
        # A role chosen here stands until a mapped group matches again on sign-in
        # or the next SCIM sync.
        user.role_from_groups = False
    if body.active is not None:
        user.active = body.active
    if deactivating:
        # Deactivation closes every way in, not just fresh sign-ins: end live sessions and
        # revoke the person's API keys (what /offboard does, minus the audit framing).
        user.token_version = (user.token_version or 0) + 1
        revoke_user_keys(db, user)
    if removing_admin:
        _still_has_admin(db, current.tenant_id)
    db.commit()
    db.refresh(user)
    audit_log.record(db, current.tenant_id, current.email, "user.update",
                     target=user.email, detail={"role": user.role, "active": user.active})
    return user.to_dict()


def revoke_user_keys(db: Session, user: User) -> list[ApiKey]:
    """Deactivate every API key that acts as `user`, and their OAuth grants (caller commits).
    Both kinds of key they could hold: console keys bound by user_id, and capture keys
    (browser extension, palivane-connect) bound only by the actor they attribute to. Shared
    by offboarding, the admin `active: false` toggle and SCIM deactivation — a deactivated
    person's keys must not keep working on any of those paths."""
    email = (user.email or "").strip().lower()
    keys = db.query(ApiKey).filter(
        ApiKey.tenant_id == user.tenant_id,
        ApiKey.active.is_(True),
        or_(ApiKey.user_id == user.id,
            func.lower(ApiKey.actor) == email),
    ).all()
    for k in keys:
        k.active = False
    revoke_oauth_grants(db, user)
    return keys


def repoint_capture_keys(db: Session, tenant_id: int, old_email: str, new_email: str) -> int:
    """Move a renamed person's capture keys to their new address (caller commits).

    Capture keys are bound to a person only by `actor`, their email, which revoke_user_keys
    matches on. Left on the old address after a rename, deactivating or offboarding the
    person missed them and their browser extension kept capturing as them. Moving them also
    keeps a later account that is given the old address from inheriting them."""
    old = (old_email or "").strip().lower()
    if not old:
        return 0
    return (db.query(ApiKey)
              .filter(ApiKey.tenant_id == tenant_id, ApiKey.active.is_(True),
                      func.lower(ApiKey.actor) == old)
              .update({ApiKey.actor: new_email}, synchronize_session=False))


def revoke_oauth_grants(db: Session, user: User) -> int:
    """Revoke every live OAuth access/refresh token the user approved (remote MCP clients).
    OAuth tokens carry no `tv`, so wherever token_version is bumped to end sessions
    (logout-all, password reset, deactivation) this is what makes those grants end too."""
    from .models import OAuthToken
    return (db.query(OAuthToken)
              .filter(OAuthToken.user_id == user.id, OAuthToken.revoked_at.is_(None))
              .update({OAuthToken.revoked_at: _naive_utc()}, synchronize_session=False))


@router.post("/users/{user_id}/offboard")
def offboard_user(user_id: int, current: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    """Someone left: close every way in, in one action.

    `active: false` (PATCH /users/{id}, or SCIM) now also ends sessions and revokes the
    person's API keys, including the capture key their browser extension uses; this endpoint
    is the explicit, audited version of the same thing, with a guard for your own account.

    This is deliberately NOT a delete. Findings attribute by EMAIL STRING, not by user id, so
    removing the row would orphan nothing and erase nothing — the person's address stays in
    every finding, audit entry and discovery record. Keeping the user preserves the
    attribution that makes a six-month-old finding mean something, and keeps role history in
    the audit log. Erasing a person is a different job (rewrite the actor across every table)
    and should not hide behind a button that reads like offboarding.

    Reversible: reactivate the user and issue fresh keys. Revoked keys stay revoked.
    """
    user = db.get(User, user_id)
    if user is None or user.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="user not found")
    if user.id == current.id:
        raise HTTPException(status_code=400, detail="you cannot offboard your own account")
    if user.role == "admin":
        lock_admin_changes(db, current.tenant_id)
        if _active_admin_count(db, current.tenant_id) <= 1:
            raise HTTPException(status_code=400, detail="cannot remove the last active admin")

    user.active = False
    # Bumping token_version is what actually ends a live session: every JWT carries `tv` and
    # is checked against it on each request, so this logs them out everywhere at once rather
    # than waiting for expiry.
    user.token_version += 1

    keys = revoke_user_keys(db, user)
    if user.role == "admin":
        _still_has_admin(db, current.tenant_id)
    db.commit()

    audit_log.record(db, current.tenant_id, current.email, "user.offboard",
                     target=user.email,
                     detail={"sessions_revoked": True, "api_keys_revoked": len(keys),
                             "keys": [k.label or str(k.id) for k in keys]})
    return {"user": user.to_dict(), "sessions_revoked": True,
            "api_keys_revoked": len(keys),
            "note": ("Login disabled, sessions ended and keys revoked. Findings keep this "
                     "person's attribution on purpose — offboarding is not erasure.")}


@router.post("/extension/token")
def extension_token(device: str = "", redirect_host: str = "",
                    current: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    """Mint (or re-issue) a per-user, tenant-scoped capture key for the browser extension
    (self-serve / BYOD sign-in via the console). Any authenticated user can bind their own
    extension; attributed to their email for per-user findings, and revocable in the console
    like any API key. The console's /extension-connect page calls this after login/SSO and
    hands the token back to the extension via the OAuth redirect.

    Dedup: re-connecting the same device rotates that device's existing key in place instead
    of piling up a new row on every sign-in. `device` (browser deviceId / palivane-connect
    hostname) scopes the key so separate machines keep separate, independently-revocable keys.
    When it's absent there is nothing to tell machines apart, so a fresh key is minted rather
    than rotating a shared per-user one — rotating it silently killed every other machine's
    key the moment a second one connected."""
    # The connect page hands the key to a Chrome extension's callback host. Any extension
    # owns a <its-id>.chromiumapp.org, so a link to /extension-connect naming another
    # extension's callback would hand the user's key to it: with a published extension
    # configured, only its callback is accepted.
    host = (redirect_host or "").strip().lower()
    if host.endswith(".chromiumapp.org") and settings.extension_id \
            and host != f"{settings.extension_id.lower()}.chromiumapp.org":
        raise HTTPException(status_code=400, detail="that extension is not this deployment's")
    dev = (device or "").strip()[:64]
    label = f"capture:{dev}" if dev else "browser-extension"
    token, prefix, token_hash = generate_api_key()
    existing = None
    if dev:
        existing = (db.query(ApiKey)
                    .filter(ApiKey.tenant_id == current.tenant_id,
                            ApiKey.actor == current.email,
                            ApiKey.label == label,
                            ApiKey.active.is_(True))
                    .order_by(ApiKey.id.desc()).first())
    if existing is not None:
        # Rotate the same row: the old token stops working, the fresh one is handed back,
        # and the device keeps one key instead of accumulating.
        existing.prefix, existing.token_hash = prefix, token_hash
        key = existing
        action = "extension.reconnect"
    else:
        # A new key counts toward the org's API-key quota, as an admin-minted one does; this
        # path used to skip the check. Rotating an existing device's key adds none.
        from .metering import check_resource_quota
        check_resource_quota(db, current.tenant_id, "api_keys",
                             db.query(ApiKey).filter(ApiKey.tenant_id == current.tenant_id,
                                                     ApiKey.active.is_(True)).count())
        key = ApiKey(tenant_id=current.tenant_id, label=label,
                     actor=current.email, prefix=prefix, token_hash=token_hash)
        db.add(key)
        action = "extension.connect"
    db.commit()
    db.refresh(key)
    audit_log.record(db, current.tenant_id, current.email, action,
                     target=current.email)
    # upstream_forwards: whether gateway-routed Claude Code will reach a real model or the
    # inspection stub — palivane-connect relays this as a "set your provider key" warning.
    # enforce: the org's stance for the local capture planes (Settings → Enforcement) —
    # palivane-connect provisions it into the hooks it installs.
    tenant = db.get(Tenant, current.tenant_id)
    enforce = tenant.client_enforce if tenant and tenant.client_enforce is not None \
        else settings.client_enforce
    # Staged enforcement: a policy override for this user (any tool) beats the org stance.
    from .models import PolicyOverride
    from .policies import resolve_enforce
    overrides = (db.query(PolicyOverride)
                   .filter(PolicyOverride.tenant_id == current.tenant_id).all())
    enforce, _ = resolve_enforce(bool(enforce), current.email, overrides)
    return {"token": token, "actor": current.email, "tenant": current.tenant_id,
            "enforce": bool(enforce),
            "upstream_forwards": upstream_forwards("anthropic", current.tenant_id, db)}


@router.post("/apikeys")
def create_api_key(body: ApiKeyCreate, current: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """Mint a long-lived API key for a machine client (gateway/SIEM). The plaintext is
    returned ONCE — only its hash is stored."""
    from .metering import check_resource_quota
    check_resource_quota(db, current.tenant_id, "api_keys",
                         db.query(ApiKey).filter(ApiKey.tenant_id == current.tenant_id,
                                                 ApiKey.active.is_(True)).count())
    token, prefix, token_hash = generate_api_key()
    expires_at = None
    if body.expires_in_days:
        expires_at = _naive_utc() + timedelta(days=body.expires_in_days)
    # A console key acts as the admin minting it, so its reach is that person's role and it
    # dies with their account. An ingest key has no user identity at all (unchanged).
    user_id = current.id if body.scope in CONSOLE_SCOPES else None
    key = ApiKey(tenant_id=current.tenant_id, label=body.label, actor=body.actor,
                 prefix=prefix, token_hash=token_hash, expires_at=expires_at,
                 scope=body.scope, user_id=user_id, development=bool(body.development))
    db.add(key)
    db.commit()
    db.refresh(key)
    audit_log.record(db, current.tenant_id, current.email, "apikey.create",
                     target=body.label or body.actor,
                     detail={"scope": body.scope, **({"development": True} if body.development else {})})
    return {**key.to_dict(), "token": token}


@router.patch("/apikeys/{key_id}")
def update_api_key(key_id: int, body: ApiKeyUpdate, current: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """Mark a key as a development key, or stop. Its captures are still recorded, as
    dismissed/expected, and kept out of the queue, the alerts and the chain lookback
    (service.run_analysis). Audited: this is a decision to stop looking at a device."""
    key = db.get(ApiKey, key_id)
    if key is None or key.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="api key not found")
    key.development = bool(body.development)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "apikey.development",
                     target=key.label or key.actor or str(key_id),
                     detail={"development": key.development})
    return key.to_dict()


@router.get("/apikeys")
def list_api_keys(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(ApiKey).filter(ApiKey.tenant_id == current.tenant_id).all()
    return {"api_keys": [k.to_dict() for k in rows]}


@router.delete("/apikeys/{key_id}")
def revoke_api_key(key_id: int, current: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    key = db.get(ApiKey, key_id)
    if key is None or key.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="api key not found")
    key.active = False
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "apikey.revoke",
                     target=key.label or str(key_id))
    return {"id": key_id, "active": False}


# --- Agent identity (Phase 0: verifiable identity + attribution) ----------------------

def _assert_oidc_subject_free(db: Session, tenant_id: int, subject: str, exclude_id=None) -> None:
    """A workload OIDC subject maps a JWT to exactly one agent, so it must be unique within a
    tenant — otherwise auth would resolve to an arbitrary agent."""
    if not subject:
        return
    q = db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.oidc_subject == subject)
    if exclude_id is not None:
        q = q.filter(Agent.id != exclude_id)
    if q.first():
        raise HTTPException(status_code=409, detail=f"oidc_subject '{subject}' is already in use")


@router.post("/agents")
def create_agent(body: AgentCreate, current: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    """Register an AI agent and mint its `ag_…` identity token (returned ONCE — only the
    hash is stored). The agent presents this token on capture requests so its actions are
    attributed to it; role is reserved for the least-privilege phase."""
    if db.query(Agent).filter(Agent.tenant_id == current.tenant_id,
                              Agent.name == body.name.strip()).first():
        raise HTTPException(status_code=409, detail="an agent with that name already exists")
    _assert_oidc_subject_free(db, current.tenant_id, body.oidc_subject.strip())
    token, prefix, token_hash = generate_agent_token()
    agent = Agent(tenant_id=current.tenant_id, name=body.name.strip(), kind=body.kind,
                  role=body.role.strip(), oidc_subject=body.oidc_subject.strip(),
                  prefix=prefix, token_hash=token_hash)
    db.add(agent)
    db.commit()
    db.refresh(agent)
    audit_log.record(db, current.tenant_id, current.email, "agent.create", target=agent.name)
    return {**agent.to_dict(), "token": token}


@router.get("/agents")
def list_agents(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(Agent).filter(Agent.tenant_id == current.tenant_id).order_by(Agent.name).all()
    return {"agents": [a.to_dict() for a in rows]}


@router.post("/agents/{agent_id}/rotate")
def rotate_agent(agent_id: int, current: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    """Rotate an agent's token — issues a new `ag_…` (old one stops working immediately).
    A disabled agent stays disabled: rotating used to switch it back on without saying so.
    Re-enabling is its own decision (PATCH active)."""
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    token, prefix, token_hash = generate_agent_token()
    agent.prefix, agent.token_hash = prefix, token_hash
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "agent.rotate", target=agent.name)
    return {**agent.to_dict(), "token": token}


@router.patch("/agents/{agent_id}")
def update_agent(agent_id: int, body: AgentUpdate, current: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    """Assign (or clear) an agent's least-privilege role."""
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    if body.role is not None:
        role = body.role.strip()
        if role and not db.query(AgentRole).filter(AgentRole.tenant_id == current.tenant_id,
                                                   AgentRole.name == role).first():
            raise HTTPException(status_code=400, detail=f"no such role '{role}'")
        agent.role = role
        audit_log.record(db, current.tenant_id, current.email, "agent.role",
                         target=f"{agent.name}={role or '-'}")
    if body.deny is not None:
        agent.deny = ",".join(dict.fromkeys(x.strip() for x in body.deny if x.strip()))
    if body.oidc_subject is not None:
        sub = body.oidc_subject.strip()
        _assert_oidc_subject_free(db, current.tenant_id, sub, exclude_id=agent.id)
        if sub != (agent.oidc_subject or ""):
            audit_log.record(db, current.tenant_id, current.email, "agent.oidc_subject",
                             target=f"{agent.name}={sub or '-'}")
        agent.oidc_subject = sub
    if body.rate_limit is not None:
        agent.rate_limit = body.rate_limit
    if body.block_severity is not None:
        agent.block_severity = body.block_severity
    turned_off = False
    if body.active is not None and body.active != bool(agent.active):
        turned_off = body.active is False
        agent.active = body.active
        audit_log.record(db, current.tenant_id, current.email,
                         "agent.enable" if body.active else "agent.disable", target=agent.name)
    db.commit()
    if turned_off:
        from . import broker
        broker.revoke_for_agent(db, current.tenant_id, agent.id, current.email)
    return agent.to_dict()


@router.post("/agents/{agent_id}/token")
def mint_agent_token(agent_id: int, body: AgentTokenRequest,
                     current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Mint a short-lived agent session token (JWT, TTL <= 24h) for gateway calls.

    Lets the long-lived `ag_…` credential stay locked away (e.g. used only by a deploy
    system at startup) while the running workload holds a token that expires on its own —
    a leaked session token is worth minutes, not forever. Disabling the agent revokes all
    its session tokens immediately (the gateway re-checks `active` on every request)."""
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    if not agent.active:
        raise HTTPException(status_code=400, detail="agent is disabled")
    from .security import create_token
    token = create_token({"typ": "agent", "agent_id": agent.id, "tenant": agent.tenant_id},
                         ttl=body.ttl_minutes * 60)
    audit_log.record(db, current.tenant_id, current.email, "agent.token",
                     target=f"{agent.name} ttl={body.ttl_minutes}m")
    return {"token": token, "expires_in": body.ttl_minutes * 60, "agent": agent.name}


@router.delete("/agents/{agent_id}")
def disable_agent(agent_id: int, current: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    agent.active = False
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "agent.disable", target=agent.name)
    return {"id": agent_id, "active": False}


# --- Agent roles (least-privilege, Phase 1) ------------------------------------------

def _apply_role(role: AgentRole, body: AgentRoleIn) -> None:
    _j = lambda xs: ",".join(dict.fromkeys(s.strip() for s in xs if s.strip()))
    role.allow_tools = _j(body.allow_tools)
    role.allow_servers = _j(body.allow_servers)
    role.allow_commands = _j(body.allow_commands)
    role.deny = _j(body.deny)
    role.data_scopes = _j(body.data_scopes)
    role.default_allow = bool(body.default_allow)
    role.enforce = bool(body.enforce)


@router.post("/agent-roles")
def upsert_agent_role(body: AgentRoleIn, current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Create or update a least-privilege role (by name). enforce=false is monitor-only."""
    role = (db.query(AgentRole).filter(AgentRole.tenant_id == current.tenant_id,
                                       AgentRole.name == body.name.strip()).one_or_none())
    if role is None:
        role = AgentRole(tenant_id=current.tenant_id, name=body.name.strip())
        db.add(role)
    _apply_role(role, body)
    db.commit(); db.refresh(role)
    audit_log.record(db, current.tenant_id, current.email, "agentrole.upsert", target=role.name)
    return role.to_dict()


@router.get("/agent-roles")
def list_agent_roles(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(AgentRole).filter(AgentRole.tenant_id == current.tenant_id).order_by(AgentRole.name).all()
    return {"roles": [r.to_dict() for r in rows]}


@router.delete("/agent-roles/{role_id}")
def delete_agent_role(role_id: int, current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    role = db.get(AgentRole, role_id)
    if role is None or role.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="role not found")
    # Unassign it from any agents so their calls fall back to no-role (allowed).
    db.query(Agent).filter(Agent.tenant_id == current.tenant_id, Agent.role == role.name)\
        .update({Agent.role: ""})
    db.delete(role); db.commit()
    audit_log.record(db, current.tenant_id, current.email, "agentrole.delete", target=role.name)
    return {"ok": True}


# --- device enrollment (per-device self-registration) --------------------------------

@router.post("/enroll/tokens")
def create_enrollment_token(body: EnrollmentTokenCreate, current: User = Depends(require_admin),
                            db: Session = Depends(get_db)):
    """Mint an enrollment token. A device presents it once to POST /api/enroll and gets
    its own per-device API key — so machines self-register without embedding a shared key."""
    token, prefix, token_hash = generate_enrollment_token()
    expires_at = _naive_utc() + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    et = EnrollmentToken(tenant_id=current.tenant_id, label=body.label, prefix=prefix,
                         token_hash=token_hash, max_uses=body.max_uses, expires_at=expires_at)
    db.add(et)
    db.commit()
    db.refresh(et)
    audit_log.record(db, current.tenant_id, current.email, "enroll_token.create", target=body.label)
    return {**et.to_dict(), "token": token}


@router.get("/enroll/tokens")
def list_enrollment_tokens(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(EnrollmentToken).filter(EnrollmentToken.tenant_id == current.tenant_id).all()
    return {"enrollment_tokens": [t.to_dict() for t in rows]}


@router.delete("/enroll/tokens/{token_id}")
def revoke_enrollment_token(token_id: int, current: User = Depends(require_admin),
                            db: Session = Depends(get_db)):
    et = db.get(EnrollmentToken, token_id)
    if et is None or et.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="enrollment token not found")
    et.active = False
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "enroll_token.revoke", target=str(token_id))
    return {"id": token_id, "active": False}


@router.post("/enroll")
def enroll(body: EnrollRequest, db: Session = Depends(get_db)):
    """Device self-registration: present an enrollment token, receive a per-device API key.
    Public (no user auth) — the enrollment token is the credential. Returns an `ak_` key
    bound to the token's tenant and attributed to the device identity."""
    from .database import bind_tenant, ensure_cross_tenant
    ensure_cross_tenant(db, "auth.enroll")
    et = (
        db.query(EnrollmentToken)
        .filter(EnrollmentToken.prefix == body.token[:11], EnrollmentToken.active.is_(True))
        .first()
    )
    if et is None or not hmac.compare_digest(et.token_hash, hash_token(body.token)):
        raise HTTPException(status_code=401, detail="invalid enrollment token")
    if et.expires_at and et.expires_at < _naive_utc():
        raise HTTPException(status_code=401, detail="enrollment token expired")
    bind_tenant(db, et.tenant_id)

    # Atomically claim one use: a single conditional UPDATE gated on uses < max_uses, so
    # concurrent requests can't each pass a check-then-increment race and over-redeem a
    # (e.g. max_uses=1) token into many device keys.
    claimed = (
        db.query(EnrollmentToken)
        .filter(EnrollmentToken.id == et.id, EnrollmentToken.active.is_(True),
                (EnrollmentToken.max_uses.is_(None)) | (EnrollmentToken.uses < EnrollmentToken.max_uses))
        .update({EnrollmentToken.uses: EnrollmentToken.uses + 1}, synchronize_session=False)
    )
    if not claimed:
        db.rollback()
        raise HTTPException(status_code=401, detail="enrollment token exhausted")

    from .metering import check_resource_quota
    check_resource_quota(db, et.tenant_id, "api_keys",
                         db.query(ApiKey).filter(ApiKey.tenant_id == et.tenant_id,
                                                 ApiKey.active.is_(True)).count())
    token, prefix, token_hash = generate_api_key()
    # Attribute to the email-shaped user when the enroller supplied one (reconciles against
    # the SSO/email shadow set); else fall back to the device string. Label always names the
    # device so the key is traceable to a machine regardless.
    key = ApiKey(tenant_id=et.tenant_id, label=f"device:{body.device}",
                 actor=(body.user or body.device), prefix=prefix, token_hash=token_hash)
    db.add(key)
    db.commit()
    audit_log.record(db, et.tenant_id, body.device, "device.enroll", target=body.device)
    # ANTHROPIC_BASE_URL takes the bare origin — the Anthropic SDK appends /v1/messages
    # itself, so a "/v1" suffix here would double it into /v1/v1/messages (405). No suffix.
    return {"token": token, "actor": body.device, "base_url_suffix": ""}


@router.get("/enroll/check")
def enroll_check(x_palivane_token: str = Header(default=""), db: Session = Depends(get_db)):
    """Cheap liveness check for a device key (`ak_…`): 200 if still valid, 401 if revoked
    or rotated. Lets the CLI apiKeyHelper (palivane-reenroll) tell "my cached key is dead,
    re-enroll" from "still good" without spending a gateway/ingest call or burning quota."""
    from .gateway import _resolve_api_key
    principal = _resolve_api_key(x_palivane_token, db)   # raises 401 on a bad/expired key
    return {"ok": True, "actor": principal.actor}


# --- per-tenant upstream provider config (gateway billing isolation) -----------------

def _upstream_state(provider: str, tenant_id: int, db: Session) -> dict:
    row = (db.query(TenantUpstream)
           .filter(TenantUpstream.tenant_id == tenant_id, TenantUpstream.provider == provider)
           .first())
    return {
        "provider": provider,
        "base_url": row.base_url if row else "",
        "key_set": bool(row and row.key_encrypted),   # never return the key itself
        "effective": "tenant" if row and (row.base_url or row.key_encrypted) else "global",
        "forwards": upstream_forwards(provider, tenant_id, db),
    }


@router.get("/upstreams")
def list_upstreams(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """Per-tenant gateway upstreams. Shows base URL and whether a key is set (never the
    key), and whether the provider will forward (tenant config or global fallback)."""
    return {"upstreams": [_upstream_state(p, current.tenant_id, db) for p in PROVIDERS]}


@router.put("/upstreams/{provider}")
def set_upstream(provider: str, body: UpstreamConfig, current: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    """Set this org's own provider account for gateway forwarding (key stored encrypted).
    An empty `key` leaves the existing key untouched (e.g. to change only base_url)."""
    if provider not in PROVIDERS:
        raise HTTPException(status_code=404, detail=f"unknown provider (expected one of {', '.join(PROVIDERS)})")
    row = (db.query(TenantUpstream)
           .filter(TenantUpstream.tenant_id == current.tenant_id, TenantUpstream.provider == provider)
           .first())
    base = body.base_url.strip()
    if base:
        from .netguard import is_safe_url_static
        if not is_safe_url_static(base):
            raise HTTPException(status_code=400,
                                detail="base_url must be an https(s) URL to a public host "
                                       "(private/loopback/metadata addresses are blocked)")
    if provider in ("vertex", "bedrock"):
        from .upstreams import tenant_cloud_config_error
        if base:
            raise HTTPException(status_code=400, detail=f"{provider} takes a config, not a base_url")
        if body.key and (why := tenant_cloud_config_error(provider, body.key)):
            raise HTTPException(status_code=400, detail=why)
    if row is None:
        row = TenantUpstream(tenant_id=current.tenant_id, provider=provider)
        db.add(row)
    row.base_url = base
    if body.key:
        row.key_encrypted = crypto.seal_secret(crypto.dek_for(db, row.tenant_id), body.key)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "upstream.set", target=provider)
    return _upstream_state(provider, current.tenant_id, db)


@router.get("/upstreams/{provider}/lane")
def get_lane(provider: str, current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """This org's private lane for a provider, if any (never the key)."""
    if provider not in PROVIDERS:
        raise HTTPException(status_code=404, detail="unknown provider")
    from .models import TenantLane
    row = (db.query(TenantLane).filter(TenantLane.tenant_id == current.tenant_id,
                                       TenantLane.provider == provider).first())
    from .lanes import CLASSES
    return {"lane": row.to_dict() if row else None, "classes": list(CLASSES)}


@router.put("/upstreams/{provider}/lane")
def set_lane(provider: str, body: LaneConfig, current: User = Depends(require_admin),
             db: Session = Depends(get_db)):
    """Set the private lane: the endpoint requests carrying the chosen data classes go to,
    instead of being blocked. Key stored encrypted; an empty key keeps the existing one."""
    if provider not in PROVIDERS or provider in ("vertex", "bedrock"):
        raise HTTPException(status_code=404, detail="a lane needs an API-key provider (openai, anthropic, gemini, xai)")
    from .lanes import CLASSES
    from .models import TenantLane
    base = body.base_url.strip()
    if not base:
        raise HTTPException(status_code=400, detail="base_url is required")
    from .netguard import is_safe_url_static
    if not is_safe_url_static(base):
        raise HTTPException(status_code=400,
                            detail="base_url must be an https(s) URL to a public host "
                                   "(private/loopback/metadata addresses are blocked)")
    classes = [c for c in body.classes if c in CLASSES]
    if not classes:
        raise HTTPException(status_code=400, detail=f"pick at least one data class ({', '.join(CLASSES)})")
    row = (db.query(TenantLane).filter(TenantLane.tenant_id == current.tenant_id,
                                       TenantLane.provider == provider).first())
    if row is None:
        row = TenantLane(tenant_id=current.tenant_id, provider=provider)
        db.add(row)
    row.label, row.base_url, row.classes = body.label.strip(), base, ",".join(classes)
    if body.key:
        row.key_encrypted = crypto.seal_secret(crypto.dek_for(db, row.tenant_id), body.key)
    if not row.key_encrypted:
        db.rollback()
        raise HTTPException(status_code=400, detail="a key is required the first time")
    db.commit()
    db.refresh(row)
    audit_log.record(db, current.tenant_id, current.email, "lane.set", target=provider,
                     detail={"classes": classes, "label": row.label})
    return row.to_dict()


@router.delete("/upstreams/{provider}/lane")
def delete_lane(provider: str, current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Remove the lane: requests carrying its classes are blocked or allowed by policy again."""
    from .models import TenantLane
    row = (db.query(TenantLane).filter(TenantLane.tenant_id == current.tenant_id,
                                       TenantLane.provider == provider).first())
    if row is not None:
        db.delete(row)
        db.commit()
    audit_log.record(db, current.tenant_id, current.email, "lane.delete", target=provider)
    return {"ok": True}


@router.delete("/upstreams/{provider}")
def delete_upstream(provider: str, current: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """Remove this org's provider config; the gateway falls back to the global default."""
    row = (db.query(TenantUpstream)
           .filter(TenantUpstream.tenant_id == current.tenant_id, TenantUpstream.provider == provider)
           .first())
    if row is not None:
        db.delete(row)
        db.commit()
    audit_log.record(db, current.tenant_id, current.email, "upstream.delete", target=provider)
    return {"provider": provider, "effective": "global"}


# --- BYOK judge key (the org pays for its own judge inference) -----------------------

_JUDGE_BYOK_PROVIDERS = ("anthropic", "openai", "gemini")


def _judge_key_state(tenant) -> dict:
    # `health` is this key's live judge state (ok False = the org's key is failing and
    # its verdicts run on offline detectors only) — surfaced HERE, to the tenant,
    # because BYOK failures deliberately never page the operator. None until a scan
    # has exercised the key on this instance.
    health = None
    if tenant.judge_byok_key_encrypted:
        from .detectors.llm_judge import byok_health
        try:
            # no session in this helper, and none is needed: opening an existing DEK
            # takes only the KEK. (A minting call here would have raised NameError into
            # the except below and silently reported health as None.)
            key = crypto.unseal_secret(tenant.judge_byok_key_encrypted,
                                       crypto.tenant_dek_readonly(tenant))
            health = byok_health(tenant.judge_byok_provider or "", key,
                                 tenant.judge_byok_model or "")
        except Exception:
            health = None
    return {"provider": tenant.judge_byok_provider or "",
            "model": tenant.judge_byok_model or "",
            "key_set": bool(tenant.judge_byok_key_encrypted),
            "health": health}


@router.get("/judge-key")
def get_judge_key(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """This org's own judge API key config: provider, model, and whether a key is set
    (never the key). With a key set, the LLM judge runs for this org on its own bill —
    independent of the operator's judge and exempt from plan gating."""
    return _judge_key_state(db.get(Tenant, current.tenant_id))


@router.put("/judge-key")
def set_judge_key(body: JudgeKeyConfig, current: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    """Set the org's own judge key (stored encrypted, write-only). An empty `key`
    keeps the existing one (e.g. to change only provider/model — note a key minted for
    one provider won't authenticate against another)."""
    provider = (body.provider or "").strip().lower()
    if provider not in _JUDGE_BYOK_PROVIDERS:
        raise HTTPException(status_code=404,
                            detail=f"unknown provider (expected one of {', '.join(_JUDGE_BYOK_PROVIDERS)})")
    tenant = db.get(Tenant, current.tenant_id)
    tenant.judge_byok_provider = provider
    tenant.judge_byok_model = (body.model or "").strip()
    if body.key:
        tenant.judge_byok_key_encrypted = crypto.seal_secret(
            crypto.tenant_dek(tenant, db), body.key.strip())
    if not tenant.judge_byok_key_encrypted:
        raise HTTPException(status_code=400, detail="key is required (none stored yet)")
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "judge_key.set", target=provider)
    return _judge_key_state(tenant)


@router.delete("/judge-key")
def delete_judge_key(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Remove the org's own judge key; the judge reverts to the operator's global
    config (subject to plan gating), or off if the operator runs none."""
    tenant = db.get(Tenant, current.tenant_id)
    tenant.judge_byok_provider = ""
    tenant.judge_byok_key_encrypted = ""
    tenant.judge_byok_model = ""
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "judge_key.delete")
    return _judge_key_state(tenant)


# --- tenant settings & lifecycle (data control) --------------------------------------

_JUDGE = {"on": True, "off": False, "inherit": None}


@router.post("/scim/token")
def scim_token_mint(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Mint (or rotate) the org's SCIM 2.0 bearer token. Plaintext is returned exactly
    once — only its hash is stored. Point the IdP at /scim/v2 with this token."""
    from . import audit_log
    from .scim import mint_token
    tenant = db.get(Tenant, current.tenant_id)
    rotated = bool(tenant.scim_token_hash)
    token = mint_token(db, tenant)
    db.commit()
    audit_log.record(db, current.tenant_id, current.email,
                     "scim.token_rotated" if rotated else "scim.token_minted")
    return {"token": token, "base_url": "/scim/v2", "rotated": rotated}


@router.delete("/scim/token")
def scim_token_revoke(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Revoke the org's SCIM token — provisioning stops until a new one is minted."""
    from . import audit_log
    tenant = db.get(Tenant, current.tenant_id)
    tenant.scim_token_hash = ""
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "scim.token_revoked")
    return {"ok": True}


@router.patch("/tenant")
def update_tenant(body: TenantUpdate, current: User = Depends(require_admin),
                  db: Session = Depends(get_db)):
    """Org settings: display name, Claude-judge consent, and findings retention."""
    from .plans import require_feature
    tenant = db.get(Tenant, current.tenant_id)
    # Plan gates fire only when the request tries to ENABLE a gated feature (setting a
    # non-empty value) — clearing a leftover config is always allowed.
    if (body.alert_webhook or "").strip():
        require_feature(tenant, "alerts")
    if (body.siem_url or "").strip() or (body.siem_token or "").strip():
        require_feature(tenant, "siem")
    if (body.ticket_kind or "").strip() or (body.ticket_token or "").strip():
        require_feature(tenant, "alerts")
    if any((getattr(body, f) or "").strip() for f in
           ("siem_s3_bucket", "siem_s3_key_id", "siem_s3_secret", "siem_s3_role_arn")):
        require_feature(tenant, "s3_delivery")
    if body.archive_s3_enabled:
        require_feature(tenant, "s3_delivery")
    # Only setting the secret is gated. An org whose plan lapses keeps being scanned (capture
    # never stops, as on every plane): refusing Anthropic's requests instead would block every
    # prompt in an org whose hooks fail closed.
    if (body.inference_hook_secret or "").strip():
        require_feature(tenant, "inference_hooks")
    if body.name is not None:
        tenant.name = body.name.strip() or tenant.name
    if body.judge is not None:
        tenant.judge_enabled = _JUDGE[body.judge]
    if body.store_content is not None:
        tenant.store_content = _JUDGE[body.store_content]   # reuse on/off/inherit -> True/False/None
    if body.evidence_context is not None:
        tenant.evidence_context = _JUDGE[body.evidence_context]
    if body.ml_capture is not None:
        # Explicit consent flag for ML-corpus capture (no inherit; audit-logged below).
        tenant.ml_capture = body.ml_capture
    if body.weekly_report is not None:
        tenant.weekly_report = bool(body.weekly_report)
    if body.redact_mode is not None:
        tenant.redact_mode = _JUDGE[body.redact_mode]       # coaching mode (tri-state)
    if body.self_justify is not None:
        tenant.self_justify = _JUDGE[body.self_justify]     # justified-proceed (tri-state)
    if body.ask_on_warn is not None:
        tenant.ask_on_warn = _JUDGE[body.ask_on_warn]       # ASK verdict (tri-state)
    if body.gateway_tokenize is not None:
        tenant.gateway_tokenize = _JUDGE[body.gateway_tokenize]
    if body.redact_on_block is not None:
        tenant.redact_on_block = None if body.redact_on_block == "inherit" else body.redact_on_block
    if body.retention_days is not None:
        if body.retention_days < 0:
            raise HTTPException(status_code=400, detail="retention_days must be >= 0")
        tenant.retention_days = body.retention_days
    if body.rate_limit is not None:
        if body.rate_limit < 0:
            raise HTTPException(status_code=400, detail="rate_limit must be >= 0")
        tenant.rate_limit = body.rate_limit
    if body.ingest_rate_limit is not None:
        if body.ingest_rate_limit < 0:
            raise HTTPException(status_code=400, detail="ingest_rate_limit must be >= 0")
        tenant.ingest_rate_limit = body.ingest_rate_limit
    if body.mcp_allowed_servers is not None:
        tenant.mcp_allowed_servers = body.mcp_allowed_servers.strip()
    if body.ide_ext_allowed is not None:
        tenant.ide_ext_allowed = body.ide_ext_allowed.strip()
    if body.ide_ext_denylist is not None:
        tenant.ide_ext_denylist = body.ide_ext_denylist.strip()
    if body.dep_denylist is not None:
        tenant.dep_denylist = body.dep_denylist.strip()
    if body.alert_webhook is not None:
        webhook = body.alert_webhook.strip()
        if webhook:
            from .netguard import is_safe_url_static
            if not is_safe_url_static(webhook):
                raise HTTPException(status_code=400,
                                    detail="alert_webhook must be a public http(s) URL (no internal/loopback/metadata hosts)")
        tenant.alert_webhook = webhook
    if body.alert_min_severity is not None:
        if body.alert_min_severity not in ("low", "suspicious", "high", "critical"):
            raise HTTPException(status_code=400, detail="invalid alert_min_severity")
        tenant.alert_min_severity = body.alert_min_severity
    if body.alert_digest is not None:
        if body.alert_digest not in ("off", "hourly", "daily"):
            raise HTTPException(status_code=400, detail="invalid alert_digest")
        tenant.alert_digest = body.alert_digest
    # SIEM forwarding — SSRF-guarded at set time (early feedback) and again at send time.
    if body.siem_url is not None:
        siem = body.siem_url.strip()
        if siem:
            from .netguard import is_safe_url_static
            if not is_safe_url_static(siem):
                raise HTTPException(status_code=400,
                                    detail="siem_url must be a public http(s) URL (no internal/loopback/metadata hosts)")
        # The stored token was given for the old collector. Re-pointed at a different origin,
        # it would go to the new one with the next event, so it is dropped unless this same
        # request supplies one: whoever moves the URL must also hold the new collector's token.
        from urllib.parse import urlsplit
        def _origin(u: str) -> tuple:
            p = urlsplit(u or "")
            return (p.scheme.lower(), (p.hostname or "").lower(), p.port)
        if _origin(siem) != _origin(tenant.siem_url) and body.siem_token is None:
            tenant.siem_token = ""
        tenant.siem_url = siem
    if body.siem_token is not None:
        # Sealed at rest (enc:v1: tag) like other stored secrets; unsealed at send time.
        # Legacy plaintext rows keep working — unseal passes untagged values through.
        tenant.siem_token = crypto.seal_secret(crypto.tenant_dek(tenant, db),
                                               body.siem_token.strip())
    if body.ticket_kind is not None:
        if body.ticket_kind not in ("", "jira", "servicenow"):
            raise HTTPException(status_code=400, detail="invalid ticket_kind")
        tenant.ticket_kind = body.ticket_kind
        if not body.ticket_kind:   # switching ticketing off drops the credential too
            tenant.ticket_token = ""
            tenant.ticket_webhook_secret = ""
    if body.ticket_url is not None:
        url = body.ticket_url.strip().rstrip("/")
        if url:
            from .netguard import is_safe_url_static
            if not is_safe_url_static(url):
                raise HTTPException(status_code=400, detail="ticket_url must be a public https URL")
        tenant.ticket_url = url
    if body.ticket_user is not None:
        tenant.ticket_user = body.ticket_user.strip()
    if body.ticket_token is not None:
        tenant.ticket_token = (crypto.seal_secret(crypto.tenant_dek(tenant, db), body.ticket_token.strip())
                               if body.ticket_token.strip() else "")
    if body.ticket_project is not None:
        tenant.ticket_project = body.ticket_project.strip()
    if body.ticket_issue_type is not None:
        tenant.ticket_issue_type = body.ticket_issue_type.strip()
    if body.siem_min_severity is not None:
        if body.siem_min_severity not in ("low", "suspicious", "high", "critical"):
            raise HTTPException(status_code=400, detail="invalid siem_min_severity")
        tenant.siem_min_severity = body.siem_min_severity
    if body.siem_format is not None:
        if body.siem_format not in ("json", "splunk_hec", "cef"):
            raise HTTPException(status_code=400, detail="invalid siem_format")
        tenant.siem_format = body.siem_format
    # SIEM S3 delivery config (creds set only when a non-empty value is provided → write-only).
    if body.siem_s3_bucket is not None:
        tenant.siem_s3_bucket = body.siem_s3_bucket.strip()
    if body.siem_s3_prefix is not None:
        tenant.siem_s3_prefix = body.siem_s3_prefix.strip()
    if body.siem_s3_region is not None:
        tenant.siem_s3_region = body.siem_s3_region.strip()
    if body.siem_s3_key_id:
        tenant.siem_s3_key_id = body.siem_s3_key_id.strip()
    if body.siem_s3_secret:
        tenant.siem_s3_secret = crypto.seal_secret(crypto.tenant_dek(tenant, db),
                                                   body.siem_s3_secret.strip())  # sealed at rest
    if body.inference_hook_secret is not None:
        from .inference_hooks import secret_looks_valid
        new = body.inference_hook_secret.strip()
        if not new:
            tenant.inference_hook_secret = tenant.inference_hook_secret_prev = ""
        elif not secret_looks_valid(new):
            raise HTTPException(status_code=400, detail="An Inference hooks signing secret "
                                "starts with whsec_ followed by base64, as Anthropic shows it.")
        else:
            # Rotation keeps the old secret, because Anthropic can still send requests signed with it
            # for about a minute after the switch, plus whatever was in flight.
            tenant.inference_hook_secret_prev = tenant.inference_hook_secret or ""
            tenant.inference_hook_secret = crypto.seal_secret(crypto.tenant_dek(tenant, db), new)
            tenant.inference_hook_sig_failures = 0
    if body.siem_s3_role_arn is not None:
        arn = body.siem_s3_role_arn.strip()
        # Any AWS partition (aws / aws-us-gov / aws-cn), but it must be an IAM *role* —
        # a user/root ARN here would just fail at AssumeRole time with a worse message.
        if arn and not re.match(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+", arn):
            raise HTTPException(status_code=400,
                                detail="siem_s3_role_arn must be an IAM role ARN "
                                       "(arn:aws:iam::<account-id>:role/<name>)")
        if arn and not settings.role_delivery_principal:
            # AssumeRole needs an AWS identity for this deployment to be assumed *from*
            # (a static principal or the federated WIF role). With neither there is none,
            # so accepting the ARN would leave the tenant looking configured while nothing
            # can ever be delivered.
            raise HTTPException(status_code=400,
                                detail="Role-based S3 delivery is not available on this "
                                       "deployment. Use an access key pair instead.")
        if arn and not (tenant.siem_s3_external_id or "").strip():
            # First role config: store the external ID the customer's trust policy pins
            # (confused-deputy guard) — the same value GET /api/siem/s3/role-setup has been
            # showing them. Never regenerated on later saves — the trust policy references it.
            from . import siem_s3
            tenant.siem_s3_external_id = siem_s3.external_id(tenant)
        tenant.siem_s3_role_arn = arn    # "" clears -> static keys (if set) take over
    # Raw event archival (rides the S3 delivery config above; enabling is plan-gated).
    if body.archive_s3_enabled is not None:
        tenant.archive_s3_enabled = body.archive_s3_enabled
    if body.archive_s3_raw_content is not None:
        tenant.archive_s3_raw_content = body.archive_s3_raw_content
    if body.archive_s3_daily_mb is not None:
        if body.archive_s3_daily_mb < 0:
            raise HTTPException(status_code=400, detail="archive_s3_daily_mb must be >= 0")
        tenant.archive_s3_daily_mb = body.archive_s3_daily_mb
    if body.gateway_enforce is not None:
        tenant.gateway_enforce = _JUDGE[body.gateway_enforce]  # same tri-state mapping
    if body.share_signatures is not None:
        tenant.share_signatures = bool(body.share_signatures)
    if body.sso_required is not None:
        if body.sso_required:
            require_feature(tenant, "sso")
            if not (db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant.id,
                                                TenantOIDC.enabled.is_(True)).first()
                    or db.query(TenantSAML).filter(TenantSAML.tenant_id == tenant.id,
                                                   TenantSAML.enabled.is_(True)).first()):
                raise HTTPException(status_code=400,
                                    detail="turn on OIDC or SAML sign-in first, then require it")
        tenant.sso_required = bool(body.sso_required)
    if body.client_enforce is not None:
        tenant.client_enforce = _JUDGE[body.client_enforce]
    for sev_field in ("gateway_block_severity", "mcp_block_severity", "ci_block_severity"):
        val = getattr(body, sev_field)
        if val is not None:
            if val not in ("", "low", "suspicious", "high", "critical"):
                raise HTTPException(status_code=400, detail=f"invalid {sev_field}")
            setattr(tenant, sev_field, val)  # "" clears the override -> inherit global
    if body.sanctioned_ai_tools is not None:
        tenant.sanctioned_ai_tools = body.sanctioned_ai_tools.strip()
    if body.disabled_checks is not None:
        from .policies import VALID_KEYS
        bad = [k for k in body.disabled_checks if k not in VALID_KEYS]
        if bad:
            raise HTTPException(status_code=400, detail=f"unknown policy check(s): {', '.join(bad[:5])}")
        tenant.disabled_checks = ",".join(dict.fromkeys(k for k in body.disabled_checks if k in VALID_KEYS))
    if body.oversharing_rules is not None:
        tenant.oversharing_rules = body.oversharing_rules.strip()
    for _f in ("agent_oidc_issuer", "agent_oidc_jwks", "agent_oidc_audience"):
        _v = getattr(body, _f)
        if _v is not None:
            if _f != "agent_oidc_audience" and _v.strip():
                # The server fetches these (discovery, JWKS); refused at save like the webhook
                # and SIEM URLs, not first when an agent's token is checked.
                from .netguard import is_safe_url_static
                if not _v.strip().startswith("https://") or not is_safe_url_static(_v.strip()):
                    raise HTTPException(status_code=400,
                                        detail=f"{_f} must be a public https:// URL")
            setattr(tenant, _f, _v.strip())
    if body.agent_oidc_issuer is not None or body.agent_oidc_audience is not None:
        # An issuer is shared (every GitHub Actions org has the same one), so the audience is
        # what tells tenants' workload tokens apart. Two orgs trusting the same issuer AND
        # audience would each accept the other's tokens: refuse the second.
        iss, aud = (tenant.agent_oidc_issuer or "").strip(), (tenant.agent_oidc_audience or "").strip()
        if iss and aud and db.query(Tenant).filter(Tenant.id != tenant.id,
                                                   Tenant.agent_oidc_issuer == iss,
                                                   Tenant.agent_oidc_audience == aud).first():
            raise HTTPException(status_code=409,
                                detail="another org already trusts this workload issuer with this "
                                       "audience; use an audience unique to your org")
    if body.agent_attestation_enforce is not None:
        tenant.agent_attestation_enforce = bool(body.agent_attestation_enforce)
    if body.analyst_enabled is not None:
        tenant.analyst_enabled = bool(body.analyst_enabled)
    if body.block_tool_result_secrets is not None:
        tenant.block_tool_result_secrets = bool(body.block_tool_result_secrets)
    if body.tool_suppress is not None:
        cleaned = body.tool_suppress.strip()
        if any(":" not in seg for seg in cleaned.split(";") if seg.strip()):
            raise HTTPException(status_code=400,
                                detail="tool_suppress must be tool:category;tool:category")
        # A misspelled category was saved and silently suppressed nothing.
        from .detectors.base import Category
        known = {c.value for c in Category}
        unknown = sorted({c.strip() for seg in cleaned.split(";") if ":" in seg
                          for c in seg.split(":", 1)[1].split(",") if c.strip()} - known)
        if unknown:
            raise HTTPException(status_code=400,
                                detail=f"unknown category in tool_suppress: {', '.join(unknown)}")
        tenant.tool_suppress = cleaned
    if body.custom_pii_patterns is not None:
        # Validate each label=regex line with the SAME guard the scanner uses, so a pattern
        # that would be dropped at scan time (invalid, over-long, or a ReDoS footgun) is
        # rejected here with a clear message instead of silently never running.
        from .detectors.patterns import _safe_custom_regex
        for line in body.custom_pii_patterns.replace(";", "\n").splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            if _safe_custom_regex(line.partition("=")[2].strip()) is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"invalid or unsafe regex in custom_pii_patterns: {line[:60]}")
        tenant.custom_pii_patterns = body.custom_pii_patterns.strip()
    broker_invalidate = False
    if any(getattr(body, name) is not None for name in (
            "credential_broker", "github_app_id", "github_installation_id",
            "github_org", "github_app_key")):
        from . import broker
        broker_invalidate = broker.apply_org_settings(
            tenant, db, enabled=body.credential_broker, app_id=body.github_app_id,
            installation_id=body.github_installation_id, org=body.github_org,
            private_key=body.github_app_key)
    db.commit()
    db.refresh(tenant)
    if broker_invalidate:
        from . import broker
        broker.revoke_outstanding(db, current.tenant_id, current.email)
    # Unknown keys are accepted by the schema but never written. Report them rather than
    # dropping them in silence: a misspelled setting used to return 200 having changed
    # nothing, so the caller believed it applied — the same lookup-miss-as-success shape
    # that hid retired fleet clients and empty Actions variables.
    ignored = sorted(body.model_extra or {})
    changed = {k: v for k, v in body.model_dump(exclude_none=True).items()
               if k in TenantUpdate.model_fields}
    audit_log.record(db, current.tenant_id, current.email, "tenant.update",
                     detail={**changed, **({"ignored_fields": ignored} if ignored else {})})
    out = tenant.to_dict()
    if ignored:
        out["ignored_fields"] = ignored
    return out


_DELETE_STEP_UP_S = 15 * 60


@router.delete("/tenant")
def delete_tenant(body: TenantDelete, request: Request,
                  current: User = Depends(require_session_admin),
                  db: Session = Depends(get_db)):
    """Delete this organization and ALL its data (GDPR "delete my org"). Irreversible —
    the caller must pass the tenant slug as `confirm`, from a console session (not an API
    key) signed in within the last 15 minutes: a stolen or forgotten session can't wipe
    the org."""
    try:
        iat = int(decode_token(request.headers.get("authorization", "").split(" ", 1)[-1]).get("iat") or 0)
    except (TokenError, ValueError, TypeError):
        iat = 0
    if time.time() - iat > _DELETE_STEP_UP_S:
        raise HTTPException(status_code=403,
                            detail="sign in again to delete the organization (needs a sign-in "
                                   "from the last 15 minutes)")
    tenant = db.get(Tenant, current.tenant_id)
    if body.confirm != tenant.slug:
        raise HTTPException(status_code=400,
                            detail=f"to confirm deletion, pass confirm=\"{tenant.slug}\"")
    slug = tenant.slug
    # The cascade lives in lifecycle.purge_tenant so this endpoint and the operator CLI
    # share one definition of "every table that holds tenant data".
    from .lifecycle import purge_tenant
    counts = purge_tenant(db, tenant)
    return {"deleted_tenant": slug, "deleted": counts}


# --- data-processing agreement (compliance record) -----------------------------------

def _dpa_state(tenant: Tenant) -> dict:
    return {
        "current_version": settings.dpa_version,
        "version": tenant.dpa_version or "",
        "accepted_at": tenant.dpa_accepted_at.isoformat() if tenant.dpa_accepted_at else None,
        "accepted_by": tenant.dpa_accepted_by or "",
        "accepted": bool(tenant.dpa_accepted_at) and (tenant.dpa_version == settings.dpa_version),
    }


@router.get("/tenant/dpa")
def get_dpa(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """The org's DPA acceptance record + the current version it should accept."""
    return _dpa_state(db.get(Tenant, current.tenant_id))


@router.post("/tenant/dpa")
def accept_dpa(body: DPAAccept, current: User = Depends(require_admin),
               db: Session = Depends(get_db)):
    """Record that this admin accepted the data-processing agreement (compliance)."""
    tenant = db.get(Tenant, current.tenant_id)
    version = (body.version or settings.dpa_version).strip() or settings.dpa_version
    tenant.dpa_version = version
    tenant.dpa_accepted_at = _naive_utc()
    tenant.dpa_accepted_by = current.email
    db.commit()
    db.refresh(tenant)
    audit_log.record(db, current.tenant_id, current.email, "dpa.accept", detail={"version": version})
    return _dpa_state(tenant)


# --- per-tenant OIDC / SSO -----------------------------------------------------------

def _oidc_state(tenant_id: int, db: Session) -> dict:
    row = db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant_id).first()
    if row is None:
        return {"configured": False, "enabled": False}
    return {
        "configured": True,
        "issuer": row.issuer,
        "client_id": row.client_id,
        "secret_set": bool(row.client_secret_encrypted),   # never return the secret
        "enabled": row.enabled,
        "auto_provision": row.auto_provision,
        "allowed_domain": row.allowed_domain,
    }


@router.get("/oidc")
def get_oidc(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """This org's SSO config (issuer/client_id/flags; the secret is never returned)."""
    return _oidc_state(current.tenant_id, db)


def _check_idp_url(url: str, what: str, fetched: bool) -> None:
    """Refuse an IdP URL when it is saved, not first when someone tries to sign in: https only,
    and a URL the server itself fetches (OIDC discovery) must be public, the same check
    oidc._safe applies at fetch time. The SAML SSO URL is only where the browser is sent."""
    from urllib.parse import urlparse

    from .netguard import is_safe_url_static
    if urlparse(url).scheme != "https" or not urlparse(url).hostname:
        raise HTTPException(status_code=400, detail=f"the {what} must be an https:// URL")
    # Static (no DNS): a name that doesn't resolve right now is not a reason to refuse the
    # setting, and the fetch-time guard resolves and pins anyway.
    if fetched and not is_safe_url_static(url):
        raise HTTPException(status_code=400,
                            detail=f"the {what} must be a public address, not a private one")


@router.put("/oidc")
def set_oidc(body: OIDCConfig, current: User = Depends(require_admin),
             db: Session = Depends(get_db)):
    """Configure OpenID Connect SSO for this org. Empty client_secret keeps the existing
    one. Fields left unset (None) are unchanged."""
    from .plans import require_feature
    require_feature(db.get(Tenant, current.tenant_id), "sso")
    row = db.query(TenantOIDC).filter(TenantOIDC.tenant_id == current.tenant_id).first()
    if row is None:
        row = TenantOIDC(tenant_id=current.tenant_id)
        db.add(row)
    if body.issuer.strip():
        _check_idp_url(body.issuer.strip(), "issuer", fetched=True)
    row.issuer = body.issuer.strip() or row.issuer
    row.client_id = body.client_id.strip() or row.client_id
    if body.client_secret:
        row.client_secret_encrypted = crypto.seal_secret(
            crypto.dek_for(db, row.tenant_id), body.client_secret)
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.auto_provision is not None:
        row.auto_provision = body.auto_provision
    if body.allowed_domain is not None:
        row.allowed_domain = body.allowed_domain.strip().lower()
    if row.auto_provision and not (row.allowed_domain or "").strip():
        raise HTTPException(status_code=400,
                            detail="automatic sign-up needs an allowed email domain")
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "oidc.update",
                     detail={"enabled": row.enabled})
    return _oidc_state(current.tenant_id, db)


@router.delete("/oidc")
def delete_oidc(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.query(TenantOIDC).filter(TenantOIDC.tenant_id == current.tenant_id).first()
    if row is not None:
        db.delete(row)
        db.commit()
    audit_log.record(db, current.tenant_id, current.email, "oidc.delete")
    return {"configured": False, "enabled": False}


def _enabled_oidc(org: str, db: Session) -> tuple[Tenant, TenantOIDC]:
    # Deliberately NOT plan-gated (decided 2026-10-30): the sso feature gates CONFIGURING SSO
    # (set_oidc / set_saml), not signing in with it. An org that downgrades keeps a working
    # way in; gating here would lock out an org whose members only have SSO (sso_required,
    # SCIM-provisioned users with no password). Same for _enabled_saml.
    tenant = db.query(Tenant).filter(Tenant.slug == org.strip().lower()).first()
    if tenant is not None:
        from .database import bind_tenant
        bind_tenant(db, tenant.id)
    row = (db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant.id).first()
           if tenant else None)
    if row is None or not row.enabled or not (row.issuer and row.client_id):
        raise HTTPException(status_code=404, detail="SSO is not configured for this organization")
    return tenant, row


def _safe_return_to(rt: str) -> str:
    """A same-origin relative landing path for the extension/CLI connect flow, or "" if unsafe.
    The session token rides back in the redirect fragment, so an open redirect here would
    exfiltrate it — allow only the /extension-connect page, never an absolute URL, a
    protocol-relative //host, a scheme, or control chars."""
    rt = (rt or "").strip()
    if not rt.startswith("/extension-connect") or len(rt) > 1024:
        return ""
    # Legit values carry a URL-ENCODED redirect_uri (http%3A%2F%2F…), so a literal scheme,
    # protocol-relative //host, backslash, control char, or its own fragment is an attack.
    if (rt.startswith("//") or "\\" in rt or "://" in rt or "#" in rt
            or "\n" in rt or "\r" in rt or "\t" in rt):
        return ""
    return rt


def _public_origin(request: Request) -> str:
    """This deployment's own origin, for every URL an IdP is told or checks: the OIDC
    redirect_uri, the SAML SP entity ID, ACS and metadata. The configured public URL wins
    over the request, as in google_login._origin. Behind the edge Worker the request
    carries the Cloud Run origin (and http, since TLS ends upstream), which is neither the
    address the console tells admins to register nor one a Host header should get to pick.
    Falls back to the request only where no public URL is configured (local dev)."""
    return (settings.public_base_url or str(request.base_url)).rstrip("/")


# --- SSO browser binding + session handoff (shared by tenant OIDC and Google sign-in) --------

# The signed `state` proves we issued it, not that THIS browser started the flow: without a
# binding, an attacker can start a login with their own IdP account and hand the victim the
# callback URL, signing the victim into the attacker's account (login CSRF). A random nonce
# in a short-lived cookie, with only its hash in the state, ties the callback to the browser
# that began it.
SSO_BIND_COOKIE = "palivane_sso_bind"
_SSO_BIND_TTL = 600


def _sso_bind_hash(nonce: str) -> str:
    from hashlib import sha256
    return sha256(nonce.encode()).hexdigest()


def sso_bind_new() -> tuple[str, str]:
    """(cookie nonce, hash to embed in the signed state)."""
    nonce = secrets.token_urlsafe(24)
    return nonce, _sso_bind_hash(nonce)


def sso_bind_set(resp, request: Request, nonce: str) -> None:
    secure = (settings.public_base_url or str(request.base_url)).startswith("https")
    resp.set_cookie(SSO_BIND_COOKIE, nonce, max_age=_SSO_BIND_TTL, httponly=True,
                    samesite="lax", secure=secure, path="/api/auth")


def sso_bind_check(request: Request, payload: dict) -> None:
    """400 unless this browser holds the cookie whose hash the state carries."""
    nonce = request.cookies.get(SSO_BIND_COOKIE, "")
    want = str(payload.get("bind") or "")
    if not nonce or not want or not hmac.compare_digest(_sso_bind_hash(nonce), want):
        raise HTTPException(status_code=400,
                            detail="sign-in was not started from this browser, try again")


def sso_session_redirect(user: User, origin: str, return_to: str = "") -> RedirectResponse:
    """Finish an SSO/social sign-in: a session in the URL fragment — or, when the account
    has MFA on, an MFA challenge instead, exactly as password login does. An IdP proves the
    first factor only; skipping the second here made SSO a way around a user's MFA."""
    if user.mfa_enabled:
        challenge = create_token({"typ": "mfa", "sub": str(user.id), "tv": user.token_version,
                                  "tenant_id": user.tenant_id}, ttl=300)
        # Where the sign-in was headed (a connect flow) rides along, so the console can hand
        # the session on once the second factor is in; it used to be dropped here.
        from urllib.parse import quote
        back = _safe_return_to(return_to)
        resp = RedirectResponse(
            f"{origin}/#mfa_challenge={challenge}"
            + (f"&return_to={quote(back, safe='')}" if back else ""), status_code=303)
    else:
        token = create_token({"sub": str(user.id), "tenant_id": user.tenant_id,
                              "role": user.role, "tv": user.token_version})
        # Fragment, not query: keeps the token out of server/proxy logs. When a connect flow
        # asked for it, land back on /extension-connect so the token handback to the
        # extension/CLI completes instead of dead-ending on the console.
        resp = RedirectResponse(f"{origin}{_safe_return_to(return_to) or '/'}#sso_token={token}",
                                status_code=303)
    resp.delete_cookie(SSO_BIND_COOKIE, path="/api/auth")
    return resp


@router.get("/auth/oidc/{org}/login")
def oidc_login(org: str, request: Request, return_to: str = "", db: Session = Depends(get_db)):
    """Begin the SSO auth-code flow: redirect the browser to the tenant's IdP."""
    tenant, row = _enabled_oidc(org, db)
    try:
        meta = oidc.discover(row.issuer)
    except oidc.OIDCError as e:
        # An unreachable or misconfigured IdP is not our crash: say so, not a bare 500.
        raise HTTPException(status_code=502,
                            detail=f"{e}. Check the issuer URL in Settings -> SSO.")
    nonce = secrets.token_urlsafe(16)
    # Signed, self-expiring state — no server-side session store needed (multi-worker safe).
    # return_to carries the connect landing through the IdP round-trip (signed, so tamper-proof).
    bind_nonce, bind = sso_bind_new()
    state = create_token({"typ": "oidc_state", "org": tenant.slug, "nonce": nonce,
                          "bind": bind, "return_to": _safe_return_to(return_to)}, ttl=600)
    base = _public_origin(request)
    redirect_uri = f"{base}/api/auth/oidc/{tenant.slug}/callback"
    resp = RedirectResponse(oidc.authorize_url(meta, row.client_id, redirect_uri, state, nonce),
                            status_code=307)
    sso_bind_set(resp, request, bind_nonce)
    return resp


@router.get("/auth/oidc/{org}/callback")
def oidc_callback(org: str, request: Request, code: str = "", state: str = "",
                  db: Session = Depends(get_db)):
    """IdP redirect target: validate state, exchange the code, validate the ID token,
    map/provision the user, and hand a Palivane session back to the console (URL fragment)."""
    try:
        payload = decode_token(state)
    except TokenError:
        raise HTTPException(status_code=400, detail="invalid or expired SSO state")
    if payload.get("typ") != "oidc_state" or payload.get("org") != org.strip().lower():
        raise HTTPException(status_code=400, detail="SSO state mismatch")
    sso_bind_check(request, payload)

    tenant, row = _enabled_oidc(org, db)
    base = _public_origin(request)
    redirect_uri = f"{base}/api/auth/oidc/{tenant.slug}/callback"
    secret = crypto.unseal_secret(row.client_secret_encrypted, crypto.tenant_dek(tenant, db))
    try:
        meta = oidc.discover(row.issuer)
        tokens = oidc.exchange_code(meta, row.client_id, secret, code, redirect_uri)
        claims = oidc.validate_id_token(meta, row.issuer, row.client_id,
                                        tokens.get("id_token", ""), payload.get("nonce", ""))
    except oidc.OIDCError as e:
        raise HTTPException(status_code=401, detail=str(e))

    return _sso_complete(db, tenant, claims["email"], row.auto_provision,
                         row.allowed_domain, base, _safe_return_to(payload.get("return_to", "")),
                         groups=oidc.groups_from_claims(claims))


def _sso_complete(db: Session, tenant: Tenant, email: str, auto_provision: bool,
                  allowed_domain: str, base: str, return_to: str = "",
                  groups: list | None = None) -> RedirectResponse:
    """Shared SSO tail (OIDC + SAML): enforce domain, map/provision the user, mint a
    session, and hand it to the console via URL fragment."""
    from .lifecycle import ensure_active
    ensure_active(db, tenant.id)
    email = (email or "").lower().strip()
    if allowed_domain and not email.endswith("@" + allowed_domain):
        raise HTTPException(status_code=403, detail="email domain not permitted for this org")

    user = (db.query(User)
            .filter(User.tenant_id == tenant.id, User.email == email).first())
    if user is None:
        if not auto_provision:
            raise HTTPException(status_code=403, detail="no account for this email, ask an admin")
        if not allowed_domain:
            # Auto-provision without a domain lets anyone the identity provider will sign in
            # (a multi-tenant IdP: any of its users) join this org. Refused at save too.
            raise HTTPException(status_code=403,
                                detail="automatic sign-up needs an allowed email domain; ask an admin")
        check_seat(db, tenant.id)
        user = User(tenant_id=tenant.id, email=email,
                    password_hash=hash_password(secrets.token_urlsafe(32)), role="member")
        db.add(user)
        db.commit()
        db.refresh(user)
    elif not user.active:
        raise HTTPException(status_code=403, detail="account is disabled")

    # Groups are None when the IdP didn't assert any (password-less SSO with no
    # groups claim): the console role is left alone. A list, even empty, is the
    # directory's current membership.
    if groups is not None:
        from .groups import set_group_source
        set_group_source(db, user, "sso", groups, actor="sso")
        db.commit()

    # Build the token-bearing redirect from the CONFIGURED public origin when set, not the
    # client Host header — otherwise a spoofed Host would redirect the session token to an
    # attacker domain (open-redirect / token exfil). Fall back to request-derived base.
    origin = settings.public_base_url or base
    return sso_session_redirect(user, origin, return_to)


# --- per-tenant SAML SSO -------------------------------------------------------------

def _saml_state(tenant_id: int, db: Session) -> dict:
    row = db.query(TenantSAML).filter(TenantSAML.tenant_id == tenant_id).first()
    if row is None:
        return {"configured": False, "enabled": False}
    return {
        "configured": True, "idp_entity_id": row.idp_entity_id, "idp_sso_url": row.idp_sso_url,
        "cert_set": bool(row.idp_x509_cert), "enabled": row.enabled,
        "auto_provision": row.auto_provision, "allowed_domain": row.allowed_domain,
    }


@router.get("/saml")
def get_saml(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    return _saml_state(current.tenant_id, db)


@router.put("/saml")
def set_saml(body: SAMLConfig, current: User = Depends(require_admin),
             db: Session = Depends(get_db)):
    """Configure SAML SSO for this org (we're the SP). The IdP cert is public, not a secret."""
    from .plans import require_feature
    require_feature(db.get(Tenant, current.tenant_id), "sso")
    row = db.query(TenantSAML).filter(TenantSAML.tenant_id == current.tenant_id).first()
    if row is None:
        row = TenantSAML(tenant_id=current.tenant_id)
        db.add(row)
    row.idp_entity_id = body.idp_entity_id.strip() or row.idp_entity_id
    if body.idp_sso_url.strip():
        _check_idp_url(body.idp_sso_url.strip(), "IdP SSO URL", fetched=False)
    row.idp_sso_url = body.idp_sso_url.strip() or row.idp_sso_url
    if body.idp_x509_cert:
        row.idp_x509_cert = body.idp_x509_cert.strip()
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.auto_provision is not None:
        row.auto_provision = body.auto_provision
    if body.allowed_domain is not None:
        row.allowed_domain = body.allowed_domain.strip().lower()
    if row.auto_provision and not (row.allowed_domain or "").strip():
        raise HTTPException(status_code=400,
                            detail="automatic sign-up needs an allowed email domain")
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "saml.update",
                     detail={"enabled": row.enabled})
    return _saml_state(current.tenant_id, db)


@router.delete("/saml")
def delete_saml(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    row = db.query(TenantSAML).filter(TenantSAML.tenant_id == current.tenant_id).first()
    if row is not None:
        db.delete(row)
        db.commit()
    audit_log.record(db, current.tenant_id, current.email, "saml.delete")
    return {"configured": False, "enabled": False}


def _enabled_saml(org: str, db: Session):
    tenant = db.query(Tenant).filter(Tenant.slug == org.strip().lower()).first()
    if tenant is not None:
        from .database import bind_tenant
        bind_tenant(db, tenant.id)
    row = (db.query(TenantSAML).filter(TenantSAML.tenant_id == tenant.id).first()
           if tenant else None)
    if row is None or not row.enabled or not (row.idp_entity_id and row.idp_sso_url and row.idp_x509_cert):
        raise HTTPException(status_code=404, detail="SAML is not configured for this organization")
    return tenant, row


def _saml_req(request: Request, post_data: dict | None = None) -> dict:
    """The request as python3-saml sees it. Scheme and host come from _public_origin, not the
    request: the SDK checks a response's Destination against this URL, and the IdP sends the
    address it was given in our metadata, which is built from that same origin."""
    from urllib.parse import urlparse
    origin = urlparse(_public_origin(request))
    return {
        "https": "on" if origin.scheme == "https" else "off",
        "http_host": origin.netloc,
        "script_name": request.url.path,
        "get_data": dict(request.query_params),
        "post_data": post_data or {},
    }


def _saml_sp(base: str, slug: str) -> tuple[str, str]:
    return f"{base}/api/auth/saml/{slug}/metadata", f"{base}/api/auth/saml/{slug}/acs"


# The AuthnRequest ID this browser is waiting on, in a signed cookie. Unlike the OIDC bind
# cookie this one must be SameSite=None: the IdP returns the user with a cross-site POST, and
# Lax cookies are not sent on those. (Plain-http dev can't set None without Secure, so it
# falls back to Lax, which still works against an IdP on the same site, e.g. localhost.)
SAML_STATE_COOKIE = "palivane_saml_state"


def _saml_state_path(slug: str) -> str:
    return f"/api/auth/saml/{slug}"


def _saml_state_set(resp, request: Request, slug: str, request_id: str) -> None:
    secure = (settings.public_base_url or str(request.base_url)).startswith("https")
    state = create_token({"typ": "saml_state", "org": slug, "rid": request_id},
                         ttl=_SSO_BIND_TTL)
    resp.set_cookie(SAML_STATE_COOKIE, state, max_age=_SSO_BIND_TTL, httponly=True,
                    samesite="none" if secure else "lax", secure=secure,
                    path=_saml_state_path(slug))


def _saml_state_check(request: Request, slug: str) -> str:
    """The AuthnRequest ID this browser started for `slug`, or "" if it started none."""
    try:
        payload = decode_token(request.cookies.get(SAML_STATE_COOKIE, ""))
    except TokenError:
        return ""
    if payload.get("typ") != "saml_state" or payload.get("org") != slug:
        return ""
    return str(payload.get("rid") or "")


@router.get("/auth/saml/{org}/login")
def saml_login(org: str, request: Request, return_to: str = "", db: Session = Depends(get_db)):
    tenant, cfg = _enabled_saml(org, db)
    base = _public_origin(request)
    sp_entity, acs = _saml_sp(base, tenant.slug)
    # RelayState carries the connect landing back through the IdP; the ACS re-validates it.
    relay = _safe_return_to(return_to) or base
    try:
        url, request_id = saml.login_request(_saml_req(request), cfg, sp_entity, acs,
                                             relay_state=relay)
    except saml.SAMLError as e:
        raise HTTPException(status_code=500, detail=str(e))
    resp = RedirectResponse(url, status_code=302)
    _saml_state_set(resp, request, tenant.slug, request_id)
    return resp


@router.post("/auth/saml/{org}/acs")
async def saml_acs(org: str, request: Request, db: Session = Depends(get_db)):
    tenant, cfg = _enabled_saml(org, db)
    base = _public_origin(request)
    sp_entity, acs = _saml_sp(base, tenant.slug)
    form = await request.form()
    req = _saml_req(request, post_data={k: v for k, v in form.items()})
    return_to = _safe_return_to(str(form.get("RelayState") or ""))
    # Browser binding (the SAML twin of sso_bind_check): the response must answer the
    # AuthnRequest THIS browser started. A validly signed response is not enough on its own —
    # an attacker can fetch one for their own IdP account and auto-POST it from any page,
    # signing the victim into the attacker's session (login CSRF).
    request_id = _saml_state_check(request, tenant.slug)
    answered = saml.in_response_to(str(form.get("SAMLResponse") or ""))
    if not request_id or answered != request_id:
        if request_id or answered:
            raise HTTPException(status_code=400,
                                detail="sign-in was not started from this browser, try again")
        # Unsolicited (IdP-initiated, e.g. an Okta/Entra tile) and nothing started here: don't
        # trust it, restart as SP-initiated. The IdP session makes this a silent round-trip,
        # and that response carries InResponseTo, so a browser that drops the cookie gets the
        # 400 above instead of looping.
        from urllib.parse import quote
        q = f"?return_to={quote(return_to, safe='')}" if return_to else ""
        return RedirectResponse(f"{base}/api/auth/saml/{tenant.slug}/login{q}", status_code=303)
    try:
        result = saml.process_acs(req, cfg, sp_entity, acs, request_id=request_id)
    except saml.SAMLError as e:
        raise HTTPException(status_code=401, detail=str(e))
    # Replay protection: an assertion is single-use. The SDK verified signature/conditions but
    # not one-time use, so reject reuse of an assertion id we've already accepted for this
    # tenant. The unique constraint is the real guarantee (race-safe: two simultaneous POSTs
    # of the same assertion — one wins the insert, the other 401s).
    from datetime import datetime, timedelta, timezone

    from sqlalchemy.exc import IntegrityError

    from .models import UsedSamlAssertion
    aid = (result.get("assertion_id") or "").strip()
    if aid:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        db.query(UsedSamlAssertion).filter(UsedSamlAssertion.expires_at < now).delete()
        noa = result.get("not_on_or_after") or 0
        exp = datetime.utcfromtimestamp(noa) if noa else now + timedelta(minutes=10)
        db.add(UsedSamlAssertion(tenant_id=tenant.id, assertion_id=aid, expires_at=exp))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=401,
                                detail="SAML assertion already used (replay rejected)")
    resp = _sso_complete(db, tenant, result["email"], cfg.auto_provision, cfg.allowed_domain,
                         base, return_to,
                         groups=saml.groups_from_attributes(result.get("attributes") or {}))
    resp.delete_cookie(SAML_STATE_COOKIE, path=_saml_state_path(tenant.slug))
    return resp


@router.get("/auth/saml/{org}/metadata")
def saml_metadata(org: str, request: Request, db: Session = Depends(get_db)):
    from fastapi.responses import Response as _Resp
    tenant, cfg = _enabled_saml(org, db)
    base = _public_origin(request)
    sp_entity, acs = _saml_sp(base, tenant.slug)
    try:
        xml = saml.sp_metadata(cfg, sp_entity, acs)
    except saml.SAMLError as e:
        raise HTTPException(status_code=500, detail=str(e))
    return _Resp(content=xml, media_type="application/xml")


@router.get("/auth/sso/{org}/login")
def sso_login(org: str, request: Request, return_to: str = "", db: Session = Depends(get_db)):
    """Unified SSO entry: redirect to whichever protocol the org has enabled."""
    base = _public_origin(request)
    from urllib.parse import quote
    rt = _safe_return_to(return_to)
    q = f"?return_to={quote(rt, safe='')}" if rt else ""
    tenant = db.query(Tenant).filter(Tenant.slug == org.strip().lower()).first()
    if tenant:
        from .database import bind_tenant
        bind_tenant(db, tenant.id)
        o = db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant.id).first()
        if o and o.enabled:
            return RedirectResponse(f"{base}/api/auth/oidc/{tenant.slug}/login{q}", status_code=307)
        s = db.query(TenantSAML).filter(TenantSAML.tenant_id == tenant.id).first()
        if s and s.enabled:
            return RedirectResponse(f"{base}/api/auth/saml/{tenant.slug}/login{q}", status_code=307)
    raise HTTPException(status_code=404, detail="SSO is not configured for this organization")
