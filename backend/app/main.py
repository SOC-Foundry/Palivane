"""Palivane — AI Security Gateway API.

Detects attacks on the org's own LLMs (prompt injection / jailbreak / exfiltration)
and sensitive data leaving for AI tools (secrets / PII / source code), across the
gateway, browser extension, and egress proxy.
"""

from __future__ import annotations

import hmac
import logging
import re
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from .auth import (
    get_current_user, require_admin, require_admin_view, require_analyst,
    require_session_admin, router as auth_router,
)
from .distribution import router as distribution_router
from .billing import router as billing_router
from .demo import router as demo_router
from .slack_events import router as slack_events_router
from .slack_interactions import router as slack_interactions_router
from .scim import router as scim_router
from .webhooks_graph import router as graph_webhook_router
from .github_webhook import router as github_webhook_router
from .oauth_routes import router as oauth_router
from .google_login import router as google_login_router
from .domains import router as domains_router
from .allowlist import router as allowlist_router
from .precision import router as precision_router
from . import containment, activity, lanes, review, sharedsigs
from .config import settings, _env
from .gateway import gemini_router, gemini_v1_router, router as gateway_router
from .database import Base, engine as db_engine, get_db
from .detectors import AnalysisInput, Category, Signal, Surface
from . import crypto
from .engine import engine
from .models import (Agent, AgentRole, CorpusSample, Finding, PolicyOverride, SaasConnector,
                     Tenant, User)
from .schemas import ExposureStatusIn, SecretRotatedIn
from .schemas import (
    A2AIngest, CommitAttestIn, ReplayIn, PassportIn,
    AIUsageIngest,
    AIAttachmentIngest,
    ContainmentCreate,
    JustifyRequest,
    AnalyzeRequest,
    BatchAnalyzeRequest,
    AgentConfigScan,
    AgentRulesScan,
    SkillPackageScan,
    BrowserExtScan,
    CIScan,
    CodeScanRequest,
    CorpusLabel,
    CoverageRequest,
    DeviceInventoryScan,
    DevicePostureScan,
    ConnectorCreate,
    ConnectorOptions,
    DiscoveryIngest,
    OAuthGrantIngest,
    IDEExtScan,
    OversharingScan,
    PolicyOverrideIn,
    MCPBatchIngest,
    ExceptionRequest,
    ExceptionResolve,
    SimulateIn,
    MCPConfigScan,
    MCPIngest,
    ProvisionRequest,
    ScannerImport,
    SecretAtRest,
    S3Scan,
    SecretScan,
    BulkStatusUpdate,
    StatusUpdate,
)
from .security import using_insecure_key
from .service import run_analysis
from .remediation import remediation_for

# SQLite (local dev) auto-creates its schema; Postgres is managed by Alembic
# migrations (run via the container entrypoint / `alembic upgrade head`).
if settings.database_url.startswith("sqlite"):
    Base.metadata.create_all(bind=db_engine)


_WEAK_SECRET_KEYS = {"dev-insecure-change-me", "dev-insecure-key-change-me",
                     "changeme", "change-me", "secret", "changeme123"}
# Placeholder markers. deploy/native/install.sh substitutes a random key, so these only
# survive an env file someone wrote by hand — but that is exactly the install nobody
# reviews, and a long placeholder defeats the length check: the shipped
# "replace-me-with-a-long-random-secret" is 36 characters and passed every test above.
_PLACEHOLDER_MARKERS = ("replace-me", "replace-with", "change-me", "changeme", "your-secret",
                        "example", "placeholder", "xxxx")


def _is_placeholder_key(key: str) -> bool:
    k = (key or "").strip().lower()
    return any(m in k for m in _PLACEHOLDER_MARKERS)


def _enforce_secret_key(prod: bool, log) -> None:
    """Startup gate on PALIVANE_SECRET_KEY, called from lifespan. Separate so the SQLite
    cases that boot can be tested without entering the lifespan (the MCP session manager
    inside it runs once per process)."""
    weak = using_insecure_key() or settings.auth_secret_key in _WEAK_SECRET_KEYS \
        or len(settings.auth_secret_key) < 16 or _is_placeholder_key(settings.auth_secret_key)
    if weak:
        if prod:
            # Refuse to boot with a forgeable JWT key on a production-shaped deployment — an
            # unset OR well-known/short key both let anyone forge an admin session for any
            # tenant. (On SQLite the dev key only warns, and only when signup is off or
            # local dev opted in below.)
            raise RuntimeError(
                "PALIVANE_SECRET_KEY is unset or weak. On a non-SQLite (production) deployment "
                "JWTs would be forgeable and anyone could mint an admin session. Set "
                "PALIVANE_SECRET_KEY to a strong random value (openssl rand -hex 32) and restart.")
        if settings.allow_signup and not settings.allow_dev_key:
            # SQLite is also what a single-org self-host looks like when nobody changed the
            # defaults, and there public signup turns a weak key from "dev convenience" into
            # an open door: anyone can POST /api/auth/signup, becomes admin of a new tenant
            # on the same database (no Postgres RLS behind it), and every session is signed
            # with a key they can guess. Local dev opts in explicitly; nothing else
            # should be running this combination.
            raise RuntimeError(
                "PALIVANE_SECRET_KEY is unset or weak and public signup is on "
                "(PALIVANE_ALLOW_SIGNUP defaults to true). Anyone could create an org on "
                "this database and session tokens would be forgeable. Set PALIVANE_SECRET_KEY "
                "to a strong random value (openssl rand -hex 32), or set "
                "PALIVANE_ALLOW_SIGNUP=false for a single-org install. For local development "
                "only, PALIVANE_ALLOW_DEV_KEY=1 keeps the insecure dev key.")
        log.warning("PALIVANE_SECRET_KEY is unset/weak — using an insecure dev key (SQLite dev only).")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    import logging
    log = logging.getLogger("uvicorn.error")
    prod = not settings.database_url.startswith("sqlite")   # Postgres => a real deployment
    _enforce_secret_key(prod, log)

    # A signing key the installer does not pin makes every `curl | bash` install abort, and
    # nothing else notices. On Cloud Run a revision that refuses to boot never gets traffic,
    # so this turns a bad deploy into a failed deploy. See release_signing.key_pair_problem.
    from . import release_signing
    release_signing.enforce_key_pair(prod, log)

    # SQLite is the first-boot default for a native install (install.sh writes it, then tells
    # the operator to point at Postgres). Plenty of them will not, so say what that costs
    # rather than letting /trust's "RLS on every tenant-scoped table" quietly become untrue:
    # the RLS migration is a no-op off Postgres (dialect check in a9f1c3e5b7d0), and the
    # weak-key refusal above degrades to this warning. Loud beats silent-and-wrong.
    if not prod:
        log.warning(
            "Running on SQLite: Postgres row-level security is NOT active, so tenant "
            "isolation rests on application scoping alone, and a weak PALIVANE_SECRET_KEY "
            "warns instead of refusing to boot (only with signup off or "
            "PALIVANE_ALLOW_DEV_KEY set). Fine for evaluation and single-tenant use with "
            "PALIVANE_ALLOW_SIGNUP=false; point DATABASE_URL at Postgres before this carries "
            "another org's data.")

    # Periodic alert digests: tick every few minutes and send any tenant digests that are due.
    # Each send is claimed via a conditional DB update, so multiple workers won't duplicate.
    import asyncio

    async def _digest_loop():
        from . import alerts, metering
        from .database import SessionLocal
        ticks = 0
        judge_alerted = False   # edge-trigger so a down judge pages once, not every tick
        while True:
            try:
                await asyncio.sleep(300)   # 5-minute tick; per-tenant hourly/daily gating in run_digests
                ticks += 1
                # Active canary: exercise the judge when nothing (real traffic or a prior
                # canary) has within the probe interval, so a provider that died during a
                # quiet period is discovered — and paged just below — before a real scan
                # pays for the discovery.
                if engine.judge.probe_due(settings.judge_probe_interval):
                    await asyncio.to_thread(engine.judge.probe)
                # Judge health: page the operator (once) when the judge goes down and once
                # when it recovers — so exhausted credits / an outage can't sit silent.
                jh = engine.judge.health
                if jh["configured"] and jh["ok"] is False and not judge_alerted:
                    alerts.notify_judge_down(settings.ops_webhook, jh)
                    judge_alerted = True
                elif jh["ok"] is True and judge_alerted:
                    alerts.notify_judge_recovered(settings.ops_webhook, jh)
                    judge_alerted = False
                db = SessionLocal()
                try:
                    from .database import allow_cross_tenant
                    # One audited opt-in for the whole tick. These jobs read every tenant;
                    # without it Postgres RLS (fail closed) would make each of them a no-op.
                    allow_cross_tenant(db, "job.digest")
                    await asyncio.to_thread(alerts.run_digests, db)
                    await asyncio.to_thread(alerts.run_weekly_reports, db)
                    # Fleet health: page when a sensor goes dark or a revoked key keeps
                    # being presented (edge-triggered inside; safe on every tick).
                    await asyncio.to_thread(alerts.run_fleet_alerts, db)
                    # Tracker status for tickets a webhook did not deliver. Best-effort.
                    from .tickets import poll_trackers
                    await asyncio.to_thread(poll_trackers, db)
                    # Trial lifecycle notices (7-day / 2-day / expiry emails). Cheap: one
                    # query over plan="trial" tenants; per-stage dedupe in run_notices.
                    from .trial import run_notices
                    await asyncio.to_thread(run_notices, db)
                    # Prune the usage/metering counter (rows past the retention horizon) so
                    # gateway_usage doesn't grow unbounded. ~hourly (every 12th 5-min tick).
                    if ticks % 12 == 0:
                        await asyncio.to_thread(metering.prune, db)
                    # Scrub stored prompt content past the content TTL (keeps the finding +
                    # metadata, drops the prose) so opt-in-content tenants don't retain it
                    # forever. ~hourly.
                    if ticks % 12 == 0:
                        from .service import scrub_expired_content
                        await asyncio.to_thread(scrub_expired_content, db)
                        # Allowlist entries that lapsed or were revoked long ago (the recent ones
                        # stay listed as the record of what was allowed).
                        from .allowlist import prune as _prune_allowlist
                        await asyncio.to_thread(_prune_allowlist, db)
                        # Each org's findings retention (Settings), which only the manual
                        # purge button used to apply.
                        from .lifecycle import apply_retention
                        await asyncio.to_thread(apply_retention, db)
                        # The audit trail's retention period, and sensors dark for months
                        # (uninstalled devices), so neither table grows forever.
                        from .lifecycle import prune_audit_log, prune_dark_sensors
                        await asyncio.to_thread(prune_audit_log, db)
                        # Meter this month's sensors before any dark ones are forgotten.
                        from .developer_meter import backfill_from_heartbeats
                        await asyncio.to_thread(backfill_from_heartbeats, db)
                        await asyncio.to_thread(prune_dark_sensors, db)
                    # Spent OAuth codes and dead tokens. Registration is open and every
                    # refresh writes a new pair, so these tables only grow otherwise. ~hourly.
                    if ticks % 12 == 0:
                        from .oauth_provider import prune as _oauth_prune
                        await asyncio.to_thread(_oauth_prune, db)
                        # SAML replay rows and one-time proceed tokens. Each ACS deletes its
                        # own tenant's expired rows; this catches tenants that stop signing in.
                        from .models import UsedSamlAssertion
                        def _prune_saml_replay(session):
                            session.query(UsedSamlAssertion).filter(
                                UsedSamlAssertion.expires_at < _naive_now()).delete(
                                    synchronize_session=False)
                            session.commit()
                        await asyncio.to_thread(_prune_saml_replay, db)
                    # The public demo's sample data, moved forward to "now" so its dashboard
                    # isn't empty. First tick after boot, then ~hourly; a no-op without a demo.
                    if ticks % 12 == 1:
                        from .demo import refresh_clock
                        await asyncio.to_thread(refresh_clock, db)
                finally:
                    db.close()
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.warning("digest loop error: %s", e)

    async def _connector_loop():
        # Scheduled connector scans (GitHub secret scanning). Its own task: a scan makes hundreds
        # of API calls, and it must not hold up the digests in the loop above.
        from .connector_schedule import run_scheduled_scans
        from .database import SessionLocal
        while True:
            try:
                await asyncio.sleep(300)
                db = SessionLocal()
                try:
                    from .database import allow_cross_tenant
                    allow_cross_tenant(db, "job.connectors")
                    await asyncio.to_thread(run_scheduled_scans, db)
                finally:
                    db.close()
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.warning("connector loop error: %s", e)

    async def _outbox_loop():
        # SIEM and alert delivery. Much more frequent than the digest tick: a finding
        # should leave the process within a couple of seconds, and the row survives a
        # restart if this instance dies first.
        from . import outbox
        while True:
            try:
                await asyncio.sleep(outbox.INTERVAL)
                await asyncio.to_thread(outbox.drain_once)
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.warning("outbox loop error: %s", e)

    task = asyncio.create_task(_digest_loop())
    connector_task = asyncio.create_task(_connector_loop())
    outbox_task = asyncio.create_task(_outbox_loop())
    # The remote MCP transport keeps its own session manager, and Starlette does NOT run a
    # mounted sub-app's lifespan — mounting it without this yields an app that accepts a
    # request and then hangs. So the parent lifespan owns it.
    from .mcp_remote import mcp as _mcp
    async with _mcp.session_manager.run():
        try:
            yield
        finally:
            task.cancel()
            connector_task.cancel()
            outbox_task.cancel()
            # One last batch during the SIGTERM grace period. Anything still pending
            # stays in the outbox for the next instance.
            try:
                from . import outbox
                await asyncio.to_thread(outbox.drain_once)
            except Exception:
                log.warning("outbox shutdown drain failed", exc_info=True)
        # Ship any buffered archive events before the instance goes away (Cloud Run
        # SIGTERM grace period) — the in-memory batch must not die with the process.
        from . import archive_s3
        await asyncio.to_thread(archive_s3.flush_all)


app = FastAPI(
    title="Palivane — AI Security Gateway",
    description="Detects attacks on your LLMs and stops sensitive data leaking to AI tools.",
    version="0.1.0",
    lifespan=lifespan,
    # FastAPI's interactive API docs live under /api/* — the bare /docs path belongs to
    # the public documentation pages in the SPA (FastAPI's default /docs was shadowing
    # them; its Swagger CDN assets are CSP-blocked in prod anyway).
    docs_url="/api/docs",
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


@app.exception_handler(httpx.TransportError)
async def _upstream_unreachable(request: Request, exc: httpx.TransportError):
    """A provider (or other upstream) that can't be reached is a 502, not a bare 500 that
    reads like our crash. The body is shaped so Anthropic- and OpenAI-style clients both find
    a message: they read `error.message`, and Anthropic's SDK also checks `type`."""
    gateway = request.url.path.startswith(("/v1/", "/v1beta/"))
    what = "the model provider" if gateway else "an upstream service"
    logging.getLogger("uvicorn.error").warning("upstream unreachable on %s: %s",
                                               request.url.path, type(exc).__name__)
    return JSONResponse(status_code=502, content={"type": "error", "error": {
        "type": "upstream_unavailable", "code": "upstream_unavailable",
        "message": f"Palivane could not reach {what} ({type(exc).__name__}). "
                   "Try again shortly."}})

_CORS_ORIGINS = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
# The browser extension calls the API from its own origin (chrome-extension://<id>) with
# no manifest host_permission for the backend — deliberately, so one store package works
# against any org's deployment. CORS is the gate instead: allow the published extension.
if settings.extension_id:
    _CORS_ORIGINS.append(f"chrome-extension://{settings.extension_id}")

# Reject requests with a spoofed Host (defense-in-depth against host-header injection into
# any base_url-derived link). Enabled only when an allowlist is configured; the public
# origin's host is always included.
_ALLOWED_HOSTS = [h.strip() for h in settings.allowed_hosts.split(",") if h.strip()]
if settings.public_base_url:
    from urllib.parse import urlparse as _urlparse
    _ph = _urlparse(settings.public_base_url).hostname
    if _ph and _ph not in _ALLOWED_HOSTS:
        _ALLOWED_HOSTS.append(_ph)
if _ALLOWED_HOSTS:
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=_ALLOWED_HOSTS + ["testserver"])

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    # Never pair a wildcard origin with credentials; we authenticate via the Authorization
    # header (not cookies), so credentials aren't needed and methods/headers are explicit.
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Palivane-Token",
                   "X-Palivane-Agent", "X-Palivane-Client", "x-api-key",
                   "anthropic-version", "anthropic-beta"],
)


@app.middleware("http")
async def _guard(request: Request, call_next):
    # Fast reject on a declared oversized body (DoS/OOM) — the detectors run many regex passes
    # over request content, so bound it before parsing. This is only a cheap early-out on the
    # Content-Length header; the real enforcement (chunked / missing / lying length) is the
    # streamed byte cap in _BodySizeLimitMiddleware below. Backs the per-field Pydantic caps.
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > settings.max_body_bytes:
        from fastapi.responses import JSONResponse as _JR
        return _JR(status_code=413, content={"detail": "request body too large"})
    resp = await call_next(request)
    # Baseline hardening headers.
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    # HSTS: force HTTPS for a year (incl. subdomains). Emitted only on HTTPS requests (via
    # the forwarded proto, since Cloudflare/Cloud Run terminate TLS) so a local http dev
    # origin is never pinned.
    if request.headers.get("x-forwarded-proto", request.url.scheme) == "https":
        resp.headers.setdefault("Strict-Transport-Security",
                                "max-age=31536000; includeSubDomains")
    # CSP: the SPA loads only same-origin bundles (no inline/external scripts); React uses
    # inline style attributes (hence style 'unsafe-inline'); posters/video/data-URI icons are
    # same-origin or data:. frame-ancestors 'none' complements X-Frame-Options.
    # Cloudflare Web Analytics injects its beacon at the edge, after this app has produced
    # the response, so refusing it here does not stop the injection — it only turns every
    # page load into a CSP violation in the console while the analytics silently do nothing.
    # static.cloudflareinsights.com serves the script; cloudflareinsights.com receives the
    # beacon (hence the connect-src entry). Both hosts, deliberately: scoping it to the
    # marketing host would leave the console erroring unless auto-injection were also turned
    # off there in the dashboard, which is state this repo cannot see or assert.
    # Stripe embedded Checkout mounts Stripe.js + its payment iframe — allowed ONLY when
    # self-serve billing is configured, so the extra origins aren't in the policy on
    # deployments that don't take card payments.
    stripe_script = stripe_frame = stripe_connect = ""
    if settings.stripe_publishable_key:
        stripe_script = " https://js.stripe.com"
        stripe_frame = "frame-src https://js.stripe.com https://hooks.stripe.com; "
        stripe_connect = " https://api.stripe.com"
    resp.headers.setdefault(
        "Content-Security-Policy",
        f"default-src 'self'; script-src 'self'{stripe_script}"
        " https://static.cloudflareinsights.com; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; media-src 'self'; font-src 'self' data:; "
        f"connect-src 'self'{stripe_connect} https://cloudflareinsights.com; {stripe_frame}"
        "frame-ancestors 'none'; base-uri 'self'; "
        "form-action 'self'; object-src 'none'")
    return resp


class _BodySizeLimitMiddleware:
    """Enforce the request-body cap on the actual streamed bytes, not the (spoofable, and
    absent under chunked transfer) Content-Length header. Buffers the body up to the cap and
    replays it to the app; a body that exceeds the cap gets a 413 before the handler — and
    before request.json() buffers it all into memory. Palivane has no streaming-upload route,
    so buffering here is safe (bounded by the cap)."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)
        chunks: list[bytes] = []
        total = 0
        more = True
        while more:
            msg = await receive()
            if msg["type"] != "http.request":
                # e.g. http.disconnect — hand the event straight through.
                return await self.app(scope, _replay(chunks, receive, pending=msg), send)
            total += len(msg.get("body", b""))
            if total > self.max_bytes:
                await send({"type": "http.response.start", "status": 413,
                            "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body",
                            "body": b'{"detail":"request body too large"}'})
                return
            chunks.append(msg.get("body", b""))
            more = msg.get("more_body", False)
        await self.app(scope, _replay(chunks, receive), send)


def _replay(chunks, receive, pending=None):
    """A receive() that yields the buffered body once, then the pending event (if any), then
    delegates to the real receive — so a streaming response still gets its http.disconnect
    instead of an endless stream of http.request events."""
    body = b"".join(chunks)
    state = {"sent_body": False, "sent_pending": pending is None}

    async def _rcv():
        if not state["sent_body"]:
            state["sent_body"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        if not state["sent_pending"]:
            state["sent_pending"] = True
            return pending
        return await receive()

    return _rcv


from .audit_log import RequestCredential as _RequestCredential  # noqa: E402
app.add_middleware(_RequestCredential)   # audit entries name an API key's use
# Outermost middleware (added last): sees raw receive before any body parsing.
app.add_middleware(_BodySizeLimitMiddleware, max_bytes=settings.max_body_bytes)


app.include_router(auth_router)
app.include_router(billing_router)
app.include_router(demo_router)
app.include_router(slack_events_router)
app.include_router(slack_interactions_router)
app.include_router(scim_router)
app.include_router(graph_webhook_router)
app.include_router(github_webhook_router)
app.include_router(oauth_router)
app.include_router(google_login_router)
app.include_router(domains_router)
app.include_router(allowlist_router)
app.include_router(precision_router)
app.include_router(distribution_router)
app.include_router(gateway_router)
app.include_router(gemini_router)
app.include_router(gemini_v1_router)


@app.middleware("http")
async def _metrics_middleware(request, call_next):
    import time
    from . import metrics
    start = time.perf_counter()
    response = await call_next(request)
    metrics.observe(request.method, metrics.route_template(request),
                    response.status_code, time.perf_counter() - start)
    return response


@app.get("/api/health")
def health():
    from . import demo as demo_mod, email as email_mod, google_login, slack_install
    from .licensing import current as license_current
    lic = license_current()
    return {
        "status": "ok",
        "judge_enabled": engine.judge_enabled,
        "judge_model": engine.judge.model if engine.judge_enabled else None,
        "judge_provider": engine.judge.provider if engine.judge_enabled else None,
        # Live judge health for monitoring: True/False once exercised, None until first call,
        # null when no provider is configured. A content-check on this pages when the judge
        # silently degrades (e.g. exhausted API credits).
        "judge_healthy": engine.judge.health["ok"] if engine.judge_enabled else None,
        "allow_signup": settings.allow_signup,
        "email_enabled": email_mod.enabled(),
        "google_login": google_login.enabled(),
        "demo": demo_mod.enabled(),
        # Whether this deployment has a published Slack app registered. Deployment-level,
        # not tenant-level: without one the console must not offer "Add to Slack", because
        # /api/slack/install can only 404 and the workspace-app path is the real answer.
        "slack_app": slack_install.configured(),
        # Self-hosted licensing (see app/licensing.py); absent on the hosted SaaS where
        # tenant.plan is authoritative.
        "license": {"org": lic["org"], "plan": lic["plan"],
                    "expires": lic["expires"]} if lic else None,
    }


@app.get("/api/setup-status")
def setup_status(current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Per-plane activity (findings in the last 24h) + enforcement/judge state, for the
    console's onboarding/health card — 'is each capture plane actually reporting?'"""
    from datetime import datetime, timedelta, timezone
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=24)
    rows = (db.query(Finding.surface, func.count(Finding.id))
            .filter(Finding.tenant_id == current.tenant_id, Finding.created_at >= since)
            .group_by(Finding.surface).all())
    by_surface = {s: c for s, c in rows}
    from .upstreams import PROVIDERS, forwards as upstream_forwards
    return {
        "planes": {
            "gateway": by_surface.get("llm_io", 0),      # first-party LLM (gateway)
            "shadow_ai": by_surface.get("ai_usage", 0),  # extension / proxy
            "mcp": by_surface.get("mcp", 0),             # agentic tool-use
            "secrets": by_surface.get("secrets", 0),     # credentials at rest (palivane-secrets)
        },
        # Which providers the gateway will actually forward for this org (vs. the stub) —
        # the console warns when Claude Code is routed here but anthropic can't forward.
        "upstream_forwards": {p: upstream_forwards(p, current.tenant_id, db) for p in PROVIDERS},
        "judge_enabled": engine.judge_enabled,
        "gateway_enforce": settings.gateway_enforce,
        "mcp_enforce": settings.mcp_enforce,
    }


@app.post("/api/alerts/test")
def test_alert(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Send a sample alert to the tenant's configured webhook (Settings → Alerts)."""
    from . import alerts
    t = db.get(Tenant, current.tenant_id)
    if not t or not (t.alert_webhook or "").strip():
        raise HTTPException(status_code=400, detail="no alert webhook configured")
    ok = alerts.send_sync(t.alert_webhook.strip(), {
        "text": ":shield: Palivane test alert — your webhook is connected.",
        **alerts._envelope({"test": True, "org": t.slug})})
    return {"ok": ok}


@app.post("/api/siem/test")
def test_siem(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Send a sample event to the tenant's configured SIEM collector (Settings → SIEM).
    Returns the failure detail so the console can distinguish DNS/timeout from a 401."""
    from . import siem
    from .crypto import unseal
    t = db.get(Tenant, current.tenant_id)
    if not t or not (t.siem_url or "").strip():
        raise HTTPException(status_code=400, detail="no SIEM endpoint configured")
    fields = siem._fields(
        {"severity": "high", "risk_score": 75, "finding_id": 0,
         "signals": [{"category": "secret_leak"}]},
        subject="Palivane SIEM test event", actor="palivane", surface="test", org=t.slug)
    ok, detail = siem.send_detail(t.siem_url.strip(), crypto.unseal_secret(t.siem_token, crypto.tenant_dek(t, db), legacy_plaintext=True),
                                  t.siem_format or "json", fields)
    return {"ok": ok, "detail": detail}


@app.post("/api/siem/s3/test")
def test_siem_s3(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Write a sample object to the tenant's configured S3 delivery bucket (Settings → SIEM)."""
    from . import siem_s3
    from .crypto import unseal
    t = db.get(Tenant, current.tenant_id)
    if not t or not (t.siem_s3_bucket or "").strip():
        raise HTTPException(status_code=400, detail="no S3 bucket configured")
    ok, detail = siem_s3.test(t.siem_s3_bucket.strip(), t.siem_s3_prefix or "",
                              t.siem_s3_region or "", t.siem_s3_key_id or "",
                              crypto.unseal_secret(t.siem_s3_secret, crypto.tenant_dek(t, db), legacy_plaintext=True),
                              role_arn=t.siem_s3_role_arn or "",
                              external_id=t.siem_s3_external_id or "")
    return {"ok": ok, "detail": detail}


@app.post("/api/siem/s3/archive/test")
def test_archive_s3(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Write a sample NDJSON object to the events/ path of the tenant's S3 sink, so the
    console can validate the archive layout (and Athena/Panther tables can be pointed at
    a real object). Uses the same bucket + credentials as findings delivery."""
    from . import archive_s3
    from .crypto import unseal
    t = db.get(Tenant, current.tenant_id)
    if not t or not (t.siem_s3_bucket or "").strip():
        raise HTTPException(status_code=400, detail="no S3 bucket configured")
    ok, detail = archive_s3.test(t.siem_s3_bucket.strip(), t.siem_s3_prefix or "",
                                 t.siem_s3_region or "", t.siem_s3_key_id or "",
                                 crypto.unseal_secret(t.siem_s3_secret, crypto.tenant_dek(t, db), legacy_plaintext=True),
                                 role_arn=t.siem_s3_role_arn or "",
                                 external_id=t.siem_s3_external_id or "")
    return {"ok": ok, "detail": detail}


@app.get("/api/siem/s3/role-setup")
def siem_s3_role_setup(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Everything a customer needs to create the cross-account S3 delivery role: this
    deployment's AWS principal (a static PALIVANE_AWS_DELIVERY_PRINCIPAL, or the federated
    role from PALIVANE_AWS_WIF_ROLE_ARN — 501 if it has neither), the org's external ID
    (siem_s3.external_id: stable before and after the save that stores it — their trust
    policy pins it), and a ready-to-paste trust policy. The external ID is a
    confused-deputy guard, not a secret; the role needs only s3:PutObject on the
    delivery bucket.

    A pure read: nothing is written here. The PATCH /api/tenant that sets the role ARN
    stores the id. A GET that commits is a write the read-only demo session can reach
    (security review SEC-04, #291)."""
    from . import siem_s3
    if not settings.role_delivery_principal:
        raise HTTPException(status_code=501,
                            detail="Role-based S3 delivery is not available on this "
                                   "deployment. Use an access key pair instead.")
    t = db.get(Tenant, current.tenant_id)
    ext = siem_s3.external_id(t)
    principal = settings.role_delivery_principal
    return {
        "principal": principal,
        "external_id": ext,
        "trust_policy": {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": principal},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": ext}},
            }],
        },
    }


@app.post("/api/policies/pattern-from-examples")
def pattern_from_examples(body: dict, current: User = Depends(require_admin)):
    """Turn two or more example identifiers into a custom-PII regex, with the reasoning in
    words so an admin can check it without reading regex.

    Nothing is saved: the caller reviews the pattern and pastes it into Settings ->
    Custom PII patterns as the usual `label=regex` line, matched by the usual engine. This
    endpoint only writes the string a human would otherwise have had to write, which is the
    part that keeps orgs from defining their own identifiers at all.

    Deterministic (see pattern_infer): no model call, so it works on a self-hosted
    deployment with no provider key and gives the same answer every time."""
    from .pattern_infer import infer
    ex = body.get("examples") or []
    ce = body.get("counter_examples") or []
    if not isinstance(ex, list) or not isinstance(ce, list):
        raise HTTPException(status_code=422, detail="examples and counter_examples must be lists")
    return infer([str(x) for x in ex][:40], [str(x) for x in ce][:40])


@app.get("/api/siem/status")
def siem_status(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """Delivery health for this tenant's out-of-band sinks.

    `outbox` is durable and shared across instances: backlog depth (pending + in
    flight), dead-lettered events, and the last success and failure. `sinks` and
    `archive` stay per-instance counters since process start."""
    from . import archive_s3, outbox, sink_health
    return {"sinks": sink_health.snapshot(current.tenant_id),
            "outbox": outbox.snapshot(db, current.tenant_id),
            "archive": archive_s3.stats(),
            "scope": "outbox is shared across instances; sinks and archive are this "
                     "process, since it started"}


@app.post("/api/alerts/digest/run")
def run_digest_now(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Force-send this tenant's digest now if one is due (Settings → Alerts button, or a
    cron for ops). The background loop does this automatically every few minutes."""
    from . import alerts
    # This org's only: an admin's button must not send (and claim the window of) every org's.
    sent = alerts.run_digests(db, tenant_id=current.tenant_id)
    return {"sent": sent}


class _ExportPrincipal:
    """Who is pulling an export: a console admin or a machine (`ak_…`) API key."""

    def __init__(self, tenant_id: int, actor: str):
        self.tenant_id, self.actor = tenant_id, actor


def require_export_auth(
    request: Request,
    authorization: str = Header(default=""),
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
) -> _ExportPrincipal:
    """Auth for the pull/export surface (SIEM ingest): a CONSOLE-scoped `ak_…` key whose user
    is a current admin — the machine credential a scheduled poller holds, via
    `Authorization: Bearer` or `X-Palivane-Token` — or an admin session JWT (the console's
    download buttons). The same bar either way: exports are the whole org's findings and
    audit trail, which only an admin sees in the console.
    Deliberately NOT the full-org /api/export/tenant, which stays session-admin-only.

    Ingest keys are refused. They are capture credentials, not read credentials: any user
    can mint a browser-extension key for themselves, and fleet keys ride in MDM scripts on
    every laptop. Accepting them here let anyone holding one download the whole org."""
    from .security import looks_like_api_key
    scheme, _, bearer = authorization.partition(" ")
    token = (x_palivane_token or "").strip() or (bearer.strip() if scheme.lower() == "bearer" else "")
    if looks_like_api_key(token):
        from .auth import authenticate_console_key, user_for_console_key
        key = authenticate_console_key(token, db)   # 401 for ingest/bogus/expired/revoked, alike
        user = user_for_console_key(key, db)        # 401 if its user is gone; binds the tenant
        require_admin(user)                          # 403 once its user is no longer an admin
        return _ExportPrincipal(user.tenant_id, user.email)
    user = require_admin(get_current_user(request, authorization=authorization, db=db))
    return _ExportPrincipal(user.tenant_id, user.email)


def _parse_since(since: str):
    """Parse an ISO-8601 `since` watermark to the naive-UTC shape timestamps are stored in."""
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=400,
                            detail="since must be an ISO 8601 timestamp (e.g. 2026-08-13T00:00:00Z)")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


@app.get("/api/export/findings")
def export_findings(
    current: _ExportPrincipal = Depends(require_export_auth), db: Session = Depends(get_db),
    severity: str | None = None, surface: str | None = None, status: str | None = None,
    limit: int = Query(5000, ge=1, le=50000),
    since: str | None = None,
):
    """Export findings as JSONL (SIEM ingest, and the palivane-findings CLI). Console admin
    or a console-read `ak_…` API key, so a SIEM's scheduled poller can authenticate.
    Filterable by severity/surface/status.

    Incremental pull: pass `since` (ISO 8601) to get only findings active at/after the
    watermark, oldest first; the response's X-Palivane-Next-Since header is the watermark
    for the next poll. The filter is inclusive (a boundary tie is re-sent rather than
    skipped), so consumers dedupe on (finding_id, last_seen).

    A pull with no `since` is a person looking, not a poller polling, and is audited as
    the key's user (a poller's every-minute watermark pulls would bury the audit log)."""
    import json as _json
    from fastapi.responses import Response as _Resp
    q = db.query(Finding).filter(Finding.tenant_id == current.tenant_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if surface:
        q = q.filter(Finding.surface == surface)
    if status:
        q = q.filter(Finding.status == status)
    headers = {"Content-Disposition": "attachment; filename=palivane-findings.jsonl"}
    if since is not None:
        q = q.filter(Finding.last_seen >= _parse_since(since))
        rows = (q.order_by(Finding.last_seen.asc(), Finding.id.asc())
                 .limit(min(limit, 20000)).all())
        marks = [r.last_seen for r in rows if r.last_seen]
        if marks:
            headers["X-Palivane-Next-Since"] = max(marks).isoformat() + "Z"
    else:
        rows = q.order_by(Finding.created_at.desc()).limit(min(limit, 20000)).all()
        from . import audit_log
        audit_log.record(db, current.tenant_id, current.actor, "findings.export",
                         detail={"count": len(rows),
                                 **{k: v for k, v in (("severity", severity), ("surface", surface),
                                                      ("status", status)) if v}})
    body = "\n".join(_json.dumps(r.to_summary()) for r in rows)
    return _Resp(content=body, media_type="application/x-ndjson", headers=headers)


@app.get("/api/export/findings/{finding_id}")
def export_finding(finding_id: int, content: bool = False,
                   current: _ExportPrincipal = Depends(require_export_auth),
                   db: Session = Depends(get_db)):
    """One finding in full, for a terminal (palivane-findings show) or a script: the same
    detail the console shows, on the same credential as the export above. The captured
    content comes only on request (`content=1`), since most reads are about the signals
    and the review, and content is the sensitive part. Every read is audited as the key's
    user: a key that reads findings leaves the same trail a person in the console would."""
    row = db.get(Finding, finding_id)
    if not row or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="finding not found")
    from . import audit_log
    from .crypto import unwrap_dek
    tenant = db.get(Tenant, current.tenant_id)
    dek = unwrap_dek(tenant.dek_wrapped) if tenant and tenant.dek_wrapped else None
    d = row.to_detail(dek)
    if not content:
        d["content"] = ""
    audit_log.record(db, current.tenant_id, current.actor, "finding.export",
                     target=str(finding_id), detail={"content": bool(content)})
    return d


@app.get("/api/export/tenant")
def export_tenant(
    current: User = Depends(require_session_admin), db: Session = Depends(get_db),
    include_content: bool = False, limit: int = Query(50000, ge=1, le=50000),
):
    """Full self-serve data export for this org (security review / portability request):
    tenant config, users, keys, findings, audit log, SSO/upstream config, DPA record — as
    one JSON document. Secrets are never included; finding content only if requested."""
    import json as _json
    from fastapi.responses import Response as _Resp
    from . import audit_log, data_export
    tenant = db.get(Tenant, current.tenant_id)
    doc = data_export.build_tenant_export(db, tenant, include_content=include_content, limit=limit)
    audit_log.record(db, current.tenant_id, current.email, "tenant.export",
                     detail={"include_content": bool(include_content),
                             "findings": doc["counts"]["findings"]})
    fname = f"palivane-export-{tenant.slug}.json"
    return _Resp(content=_json.dumps(doc, indent=2), media_type="application/json",
                 headers={"Content-Disposition": f"attachment; filename={fname}"})


def _capture_client_ua(user_agent: str, client_header: str) -> str:
    """The client identity for a capture request.

    Hooks and the proxy send it as the User-Agent (``palivane-hook/1.1.0``). The browser
    extension cannot set that header, so it sends the same token in ``X-Palivane-Client``.
    Anything that does not start with our client prefix is ignored, and a real User-Agent
    wins when it is already one of ours.
    """
    if _parse_client_ua(user_agent)[0]:
        return user_agent
    header = (client_header or "").strip().split()[0] if (client_header or "").strip() else ""
    if header and _parse_client_ua(header)[0]:
        return header
    return user_agent or ""


def _public_status_body(db: Session) -> tuple[int, dict]:
    """The public status document: liveness (this process answered), readiness (the same
    ``SELECT 1`` as ``/readyz``), and the judge flag from ``/api/health``. Nothing else."""
    from sqlalchemy import text

    from .public_status import http_status, snapshot
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db.rollback()
        db_ok = False
    judge_ok = engine.judge.health["ok"] if engine.judge_enabled else None
    body = snapshot(db_ok=db_ok, judge_enabled=bool(engine.judge_enabled), judge_ok=judge_ok)
    return http_status(body), body


@app.get("/api/status")
def api_status(db: Session = Depends(get_db)):
    """Public service status. No authentication, and no tenant data: not the license org,
    not signup or mail flags, not findings. 503 when the database check ``/readyz`` uses fails."""
    from fastapi.responses import JSONResponse
    code, body = _public_status_body(db)
    return JSONResponse(status_code=code, content=body)


@app.get("/status")
def status_page(db: Session = Depends(get_db)):
    """The same checks as ``/api/status``, as a page a person can open. No script."""
    from fastapi.responses import HTMLResponse

    from .public_status import render_html
    code, body = _public_status_body(db)
    return HTMLResponse(render_html(body), status_code=code)


@app.get("/livez")
def livez():
    """Liveness: the process is up (no dependencies checked)."""
    return {"status": "live"}


@app.get("/readyz")
def readyz(db: Session = Depends(get_db)):
    """Readiness: the database is reachable — for load-balancer / k8s gating."""
    from sqlalchemy import text
    try:
        db.execute(text("SELECT 1"))
        return {"status": "ready"}
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not-ready"})


@app.get("/metrics")
def metrics_endpoint(request: Request):
    """Prometheus exposition, gated by PALIVANE_METRICS_TOKEN (Bearer or ?token= — scrapers
    can't always set headers). 404 when no token is configured, like the /api/admin/*
    operator routes: an unset token used to mean "open", which left an unauthenticated
    operational readout on any self-host that forgot it. Not a loopback carve-out either —
    behind a same-host nginx/Caddy that doesn't add X-Forwarded-For every caller looks
    like 127.0.0.1, so "loopback only" quietly becomes "everyone"."""
    from fastapi.responses import Response as _Resp
    from . import metrics
    tok = settings.metrics_token
    if not tok:
        raise HTTPException(status_code=404, detail="not found")
    scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
    provided = bearer if scheme.lower() == "bearer" else request.query_params.get("token", "")
    if not _token_matches(provided, tok):
        raise HTTPException(status_code=401, detail="metrics token required")
    body, content_type = metrics.exposition()
    return _Resp(content=body, media_type=content_type)


@app.get("/api/admin/funnel")
def admin_funnel(request: Request, days: int | None = Query(None, ge=1, le=3650),
                 include_internal: bool = False, db: Session = Depends(get_db)):
    """Vendor product-analytics funnel (signup → activation). Operator-only: gated by the
    operator token (PALIVANE_ADMIN_TOKEN, else PALIVANE_METRICS_TOKEN; Bearer only), NOT a tenant session — it
    aggregates across all tenants. Returns 404 when no metrics token is configured, so it
    can't be left open by accident on a deployment that never set one up."""
    from . import funnel
    _operator_scope(request, db, "operator.funnel")
    return funnel.compute(db, days=days, include_internal=include_internal)


@app.get("/api/admin/plans")
def admin_plans(request: Request, db: Session = Depends(get_db)):
    """Operator plan roster: every org with its plan and whether it's activated. Cross-
    tenant, so — like the funnel — gated by PALIVANE_METRICS_TOKEN, NOT a tenant session (a
    tenant admin must never see other orgs). 404 when no metrics token is configured."""
    from .plans import PLANS, plan_of
    from .models import Finding
    _operator_scope(request, db, "operator.plans")
    activated = {r[0] for r in db.query(Finding.tenant_id).distinct().all()}
    counts: dict[str, int] = {p: 0 for p in PLANS}
    rows = []
    for t in db.query(Tenant).order_by(Tenant.created_at).all():
        p = plan_of(t)
        counts[p] = counts.get(p, 0) + 1
        rows.append({"slug": t.slug, "name": t.name, "plan": p,
                     "status": t.status or "active", "activated": t.id in activated,
                     "created_at": t.created_at.isoformat() if t.created_at else None})
    return {"totals": counts, "tenants": rows}


@app.get("/api/plans")
def plan_catalog(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """This org's plan + the tier/entitlement catalog, for the console entitlements panel.
    Authenticated (any member); shows only the caller's own plan — no cross-tenant data."""
    from . import plans as plans_mod
    return plans_mod.catalog(db.get(Tenant, current.tenant_id))


@app.get("/api/plans/upgrade")
def upgrade_request_status(current: User = Depends(require_admin_view),
                           db: Session = Depends(get_db)):
    """This org's most recent upgrade request (null if none) — drives the console's
    "requested / request upgrade" state on the plan panel."""
    from .models import UpgradeRequest
    row = (db.query(UpgradeRequest).filter(UpgradeRequest.tenant_id == current.tenant_id)
           .order_by(UpgradeRequest.created_at.desc(), UpgradeRequest.id.desc()).first())
    return {"request": row.to_dict() if row else None}


@app.post("/api/plans/upgrade")
def upgrade_request_create(body: dict, current: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    """Record a sales request. Team and Enterprise are quoted by protected users (the
    bands on /pricing), not bought by card. `seats` is that protected-user count; the
    column name is historical. Pages the operator webhook and emails sales. One pending
    request per org (409 on a duplicate)."""
    from . import alerts, audit_log, email as email_mod
    from .models import UpgradeRequest
    from .plans import PLANS, PURCHASABLE
    plan = (body.get("plan") or "").strip().lower()
    if plan not in PURCHASABLE:
        raise HTTPException(status_code=400,
                            detail=f"plan must be one of: {', '.join(PURCHASABLE)}")
    if (db.query(UpgradeRequest)
            .filter(UpgradeRequest.tenant_id == current.tenant_id,
                    UpgradeRequest.status == "pending").first()):
        raise HTTPException(status_code=409,
                            detail="an upgrade request is already pending, we'll be in touch")
    seats = max(0, int(body.get("seats") or 0))
    note = (body.get("note") or "").strip()[:2000]
    tenant = db.get(Tenant, current.tenant_id)
    row = UpgradeRequest(tenant_id=current.tenant_id, plan=plan, seats=seats,
                         contact=current.email, note=note)
    db.add(row)
    db.commit()
    db.refresh(row)
    audit_log.record(db, current.tenant_id, current.email, "upgrade_request",
                     target=plan, detail={"seats": seats})
    org = tenant.name or tenant.slug if tenant else "?"
    alerts.notify_upgrade_request(settings.ops_webhook, org, plan, seats,
                                  current.email, note)
    if email_mod.enabled():
        email_mod.send(
            settings.sales_email, f"Palivane upgrade request: {org} → {PLANS[plan]['label']}",
            f"Org: {org}\nPlan: {PLANS[plan]['label']}\nProtected users: {seats or 'unspecified'}\n"
            f"Contact: {current.email}\nNote: {note or '—'}\n\n"
            "Recorded in the operator console (/admin → Upgrade requests).")
    return {"request": row.to_dict()}


@app.get("/api/admin/upgrade-requests")
def admin_upgrade_requests(request: Request, db: Session = Depends(get_db)):
    """Operator queue of in-console upgrade requests, newest first. Cross-tenant, so
    operator-token-gated like the funnel; 404 when no metrics token is configured."""
    from .models import UpgradeRequest
    _operator_scope(request, db, "operator.admin")
    rows = (db.query(UpgradeRequest, Tenant).join(Tenant, UpgradeRequest.tenant_id == Tenant.id)
            .order_by(UpgradeRequest.created_at.desc(), UpgradeRequest.id.desc()).all())
    return {"requests": [{**r.to_dict(), "org": t.name or t.slug, "slug": t.slug,
                          "current_plan": t.plan} for r, t in rows]}


@app.post("/api/admin/upgrade-requests/{rid}/close")
def admin_upgrade_request_close(rid: int, request: Request, db: Session = Depends(get_db)):
    """Mark a worked upgrade request closed (bookkeeping only — the plan change itself is
    `users set-plan` or a license). Operator-gated."""
    from .models import UpgradeRequest
    _operator_scope(request, db, "operator.admin")
    row = db.get(UpgradeRequest, rid)
    if row is None:
        raise HTTPException(status_code=404, detail="upgrade request not found")
    row.status = "closed"
    row.closed_at = _naive_now()
    db.commit()
    return row.to_dict()


@app.get("/api/admin/licenses")
def admin_licenses(request: Request, db: Session = Depends(get_db)):
    """Owner license registry — every issued self-hosted license and its status. Vendor-
    only: gated by PALIVANE_METRICS_TOKEN (not a tenant session); 404 without a token."""
    from .models import License
    _operator_scope(request, db, "operator.admin")
    rows = db.query(License).order_by(License.issued_at.desc()).all()
    return {"licenses": [r.to_dict() for r in rows]}


@app.post("/api/admin/licenses")
def admin_license_issue(body: dict, request: Request, db: Session = Depends(get_db)):
    """Issue + record a self-hosted license from the operator console. Operator-gated;
    signs with the mounted signing key (503 if unmounted, like renewal). Returns the blob
    to hand the customer plus the registry row."""
    from datetime import date, datetime, timedelta
    from . import licensing
    from .models import License
    import secrets as _secrets
    _operator_scope(request, db, "operator.admin")
    key = licensing.signing_key()
    if not key:
        raise HTTPException(status_code=503, detail="license issuing not enabled here (no signing key)")
    org = (body.get("org") or "").strip()
    plan = (body.get("plan") or "").strip()
    if not org or plan not in ("team", "enterprise"):
        raise HTTPException(status_code=400, detail="org and plan (team|enterprise) required")
    seats = int(body.get("seats") or 0)
    term_days = int(body.get("term_days") or licensing.DEFAULT_TERM_DAYS)
    contract_months = int(body.get("contract_months") or 12)
    expires = date.today() + timedelta(days=term_days)
    lic_id = f"lic_{_secrets.token_hex(4)}"
    try:
        blob = licensing.issue(key, org, plan, seats, expires.isoformat(), lic_id=lic_id)
    except licensing.LicenseError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    contract = _naive_now() + timedelta(days=30 * contract_months) if contract_months else None
    row = License(id=lic_id, org=org, plan=plan, seats=seats,
                  expires_at=datetime(expires.year, expires.month, expires.day),
                  contract_until=contract, note=(body.get("note") or "").strip())
    db.add(row)
    db.commit()
    return {"license": blob, **row.to_dict()}


@app.post("/api/admin/licenses/{lic_id}/revoke")
def admin_license_revoke(lic_id: str, request: Request, db: Session = Depends(get_db)):
    """Revoke a self-hosted license from the operator console — renewals refused, the
    instance drops to Free at term end. Operator-gated."""
    from .models import License
    _operator_scope(request, db, "operator.admin")
    row = db.get(License, lic_id)
    if row is None:
        raise HTTPException(status_code=404, detail="license not found")
    row.status = "revoked"
    db.commit()
    return row.to_dict()


@app.post("/api/license/renew")
def license_renew(body: dict, db: Session = Depends(get_db)):
    """Self-hosted instances renew their short-term license here (customer-facing, no
    session — the presented blob's signature IS the credential). Verifies the blob, looks
    it up in the registry, and re-signs a fresh term UNLESS it's revoked or past its
    contract end — that's how the owner cancels a self-hosted license. Disabled (503) on
    deployments without the signing key mounted (PALIVANE_LICENSE_SIGNING_KEY)."""
    from datetime import date, datetime, timedelta
    from . import licensing
    from .models import License
    key = licensing.signing_key()
    if not key:
        raise HTTPException(status_code=503, detail="license renewal not enabled here")
    blob = (body or {}).get("license", "")
    try:
        payload = licensing.verify(blob, allow_expired=True)   # term may be expiring — expected
    except licensing.LicenseError as exc:
        raise HTTPException(status_code=400, detail=f"invalid license: {exc}")
    row = db.get(License, payload.get("id", ""))
    if row is None:
        raise HTTPException(status_code=404, detail="license not on record")
    now = _naive_now()
    if row.status != "active":
        raise HTTPException(status_code=403, detail="license revoked")
    if row.contract_until and row.contract_until < now:
        raise HTTPException(status_code=403, detail="license contract ended, contact sales@palivane.io")
    new_expiry = date.today() + timedelta(days=licensing.DEFAULT_TERM_DAYS)
    fresh = licensing.issue(key, row.org, row.plan, row.seats or 0,
                            new_expiry.isoformat(), lic_id=row.id)
    row.expires_at = datetime(new_expiry.year, new_expiry.month, new_expiry.day)
    row.renewed_at = now
    row.renew_count = (row.renew_count or 0) + 1
    db.commit()
    return {"license": fresh, "expires": new_expiry.isoformat()}


def _input_from_request(req: AnalyzeRequest) -> AnalysisInput:
    metadata = {"destination": req.destination} if req.destination else {}
    return AnalysisInput(
        content=req.content,
        subject=req.subject,
        surface=Surface(req.surface),
        metadata=metadata,
    )


@app.post("/api/analyze")
def analyze(req: AnalyzeRequest, current: User = Depends(require_analyst),
            db: Session = Depends(get_db)):
    return run_analysis(_input_from_request(req), req.persist, db, tenant_id=current.tenant_id)


@app.post("/api/analyze/batch")
def analyze_batch(req: BatchAnalyzeRequest, current: User = Depends(require_analyst),
                  db: Session = Depends(get_db)):
    """Analyze many items in one call — e.g. a SIEM exporting a batch of messages."""
    results = [run_analysis(_input_from_request(it), it.persist, db, tenant_id=current.tenant_id)
               for it in req.items]
    return {"count": len(results), "results": results}


def _ingest_tenant_id(db: Session) -> int | None:
    ref = settings.ingest_tenant.strip()
    if not ref:
        return None
    t = db.query(Tenant).filter(Tenant.slug == ref).first()
    if t is None and ref.isdigit():
        t = db.get(Tenant, int(ref))
    return t.id if t else None


_ACTION_RANK = {"benign": 0, "low": 1, "suspicious": 2, "high": 3, "critical": 4}
_SEV_BY_RANK = {v: k for k, v in _ACTION_RANK.items()}


def _action_for(severity: str, block_severity: str = "high") -> str:
    """Map a verdict severity to allow/warn/block. Block at/above the block threshold;
    warn at suspicious+ but never below the block line (a lower threshold escalates)."""
    rank = _ACTION_RANK.get(severity, 0)
    block_at = _ACTION_RANK.get(block_severity, 3)
    if rank >= block_at:
        return "block"
    return "warn" if rank >= 2 else "allow"


def _enforce_rate(db: Session, tenant_id: int | None) -> None:
    """Count one capture request against the tenant's sensor/ingest quota; 429 if over.
    Uses the `ingest` counter — separate from the gateway budget — so agentic tool-call
    volume can't starve real LLM traffic (bounded by `ingest_rate_limit`, default off)."""
    over = _ingest_over_budget(db, tenant_id)
    if over:
        raise HTTPException(status_code=429, detail=over[0], headers={"Retry-After": over[1]})


def _ingest_over_budget(db: Session, tenant_id: int | None) -> tuple[str, str] | None:
    """Count one capture request; (reason, retry-after) when the org is over its per-minute
    rate or daily quota, else None."""
    from .lifecycle import ensure_active
    from .metering import check_daily_ingest, record_and_check
    ensure_active(db, tenant_id)
    allowed, _count, limit = record_and_check(db, tenant_id, kind="ingest")
    if not allowed:
        return f"ingest rate limit exceeded ({limit}/min)", "60"
    if tenant_id is not None:
        day_ok, _today, day_limit = check_daily_ingest(db, tenant_id)
        if not day_ok:
            return f"daily ingest quota exceeded ({day_limit}/day)", "3600"
    return None


def _over_quota_verdict(db: Session, tenant_id: int | None, content: str, actor: str,
                        surface, channel: str, reason: str) -> dict:
    """The answer to a capture request over the org's ingest quota. Clients treat a 429 as
    fail-open, which let a confirmed live credential through once the quota ran out. So the
    content is still checked, as a dry run (no judge, nothing stored): a confirmed leak is
    blocked, as "confirmed leaks always block" promises; anything else is allowed unscored,
    marked quota_exceeded so the client and the console can tell."""
    from .detectors.shadow_ai import confirmed_leak
    from .schemas import MAX_CONTENT
    base = {"action": "allow", "force_block": False, "risk_score": 0, "severity": "none",
            "signals": [], "finding_id": None, "quota_exceeded": True, "detail": reason}
    if not settings.gateway_enforce_secrets or not (content or "").strip():
        return base
    try:
        r = run_analysis(AnalysisInput(content=content[:MAX_CONTENT], sender=actor,
                                       channel=channel, surface=surface),
                         persist=False, db=db, tenant_id=tenant_id, use_judge=False,
                         dry_run=True)
    except Exception:
        logging.getLogger("uvicorn.error").warning("over-quota leak check failed; allowing",
                                                   exc_info=True)
        return base
    if r.get("confirmed_leak") or confirmed_leak(r.get("signals") or []):
        leaks = [s for s in r["signals"] if confirmed_leak([s])]
        return {**base, "action": "block", "force_block": True, "severity": r["severity"],
                "risk_score": r["risk_score"], "signals": leaks}
    return base


def _ingest_auth(x_palivane_token: str, db: Session) -> tuple[int | None, str]:
    """Resolve (tenant_id, default_actor) from a per-tenant API key (`ak_…`) or the
    shared EXTENSION_INGEST_TOKEN. Used by the token-gated ingest & scan endpoints, which
    are deployed via policy/CI and so authenticate with a capture token, not a user JWT."""
    tenant_id, actor, _ = _ingest_caller(x_palivane_token, db)
    return tenant_id, actor


def _ingest_caller(x_palivane_token: str, db: Session) -> tuple[int | None, str, bool]:
    """_ingest_auth, plus whether the default actor is itself only a claim: a device-enrolled
    key's identity was declared by the device (see gateway.key_actor_claimed). Endpoints whose
    actor reaches per-user policy use this, so overrides can only tighten for claims.

    Binds the session to the caller's tenant, so RLS scopes everything the ingest does."""
    from .database import bind_tenant
    tenant_id, actor, claimed = _ingest_caller_unbound(x_palivane_token, db)
    if tenant_id is not None:
        bind_tenant(db, tenant_id)
    return tenant_id, actor, claimed


def _ingest_caller_unbound(x_palivane_token: str, db: Session) -> tuple[int | None, str, bool]:
    from .security import looks_like_agent_token, looks_like_api_key, looks_like_jwt

    if looks_like_api_key(x_palivane_token):
        from .gateway import _resolve_api_key
        principal = _resolve_api_key(x_palivane_token, db)   # 401s on bad/expired key
        return principal.tenant_id, principal.actor, principal.actor_claimed
    if looks_like_agent_token(x_palivane_token):
        ag = _resolve_agent_token(x_palivane_token, db)      # 401s on bad/disabled agent
        return ag.tenant_id, ag.name, False
    if looks_like_jwt(x_palivane_token):                     # OIDC/workload agent identity, or a passport
        from . import passports
        if passports.is_passport(x_palivane_token):
            ag, row = passports.resolve(db, x_palivane_token)
            current_passport.set({"id": row.id, "scope": row.scope or {}, "agent": ag.name})
            from .database import bind_tenant
            bind_tenant(db, ag.tenant_id)
            return ag.tenant_id, ag.name, False
        ag = _resolve_agent_jwt(x_palivane_token, db)
        if ag is None:
            raise HTTPException(status_code=401, detail="unrecognized or invalid agent JWT")
        return ag.tenant_id, ag.name, False
    token = settings.extension_ingest_token
    if not token or not hmac.compare_digest(x_palivane_token, token):
        raise HTTPException(status_code=401, detail="invalid or missing ingest token")
    return _ingest_tenant_id(db), "", False



def _attributed_actor(claimed: str, default_actor: str) -> str:
    """Who a token-gated capture belongs to, given what the client claimed and what the key
    proves.

    A client self-declares `user` because one fleet-wide ingest key serves many people, so a
    claim normally wins — that is how an MDM-deployed key attributes per person at all. It
    must not win when it is a bare OS username and the key already carries a verified email:
    `palivane-posture` sends getpass.getuser(), which split one human across `davidk` and
    `david@acme.com`, gave the scan log two rows for one person, and meant a per-user policy
    override or an offboard keyed on the email missed everything the username captured.

    An email claim still wins, so fleet keys are unaffected. Only an unverified local
    username loses, and only to an identity the server established at sign-in.
    """
    claimed = (claimed or "").strip()
    if not claimed:
        return default_actor or ""
    if "@" not in claimed and "@" in (default_actor or ""):
        return default_actor
    return claimed


def _actor_claimed(actor: str, default_actor: str, default_claimed: bool) -> bool:
    """Whether `actor` is the client's word rather than the identity its credential proves.

    The claim winning above is right for attribution, and wrong for exemptions: anyone holding
    a fleet key could name a colleague whose override puts them in monitor mode or disables a
    check. So a claimed actor's overrides and allowlist entries may only tighten
    (policies.resolve_disabled). Anything other than the credential's own identity is a claim;
    so is that identity when a device-enrolled key declared it itself."""
    a = (actor or "").strip().lower()
    if not a:
        return False
    return default_claimed or a != (default_actor or "").strip().lower()


def _naive_now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _token_matches(provided: str, expected: str) -> bool:
    """Constant-time compare as bytes: compare_digest raises TypeError on non-ASCII str,
    which turned a junk header into a 500 instead of a 401."""
    return hmac.compare_digest(provided.encode("utf-8", "surrogateescape"),
                               expected.encode("utf-8", "surrogateescape"))


def _operator_scope(request: Request, db: Session, reason: str) -> None:
    """Operator token, then an audited cross-tenant scope.

    These routes aggregate every org. Fail-closed RLS would otherwise return an
    empty queue to a valid operator token."""
    _require_operator(request)
    from .database import allow_cross_tenant
    allow_cross_tenant(db, reason)


def _require_operator(request: Request) -> None:
    """Gate the vendor /api/admin/* surface on PALIVANE_ADMIN_TOKEN (falling back to
    PALIVANE_METRICS_TOKEN) — a cross-tenant operator credential, NOT a tenant session.
    Bearer header only: a query-string token lands in access logs, browser history and
    Referer headers, which is fine-ish for a scrape credential and not for one that issues
    licenses. 404 when no token is configured so the surface can't be left open by accident
    on a deployment that never set one up (and isn't even discoverable there)."""
    tok = settings.admin_token or settings.metrics_token
    if not tok:
        raise HTTPException(status_code=404, detail="not found")
    scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
    provided = bearer if scheme.lower() == "bearer" else ""
    if not provided or not _token_matches(provided, tok):
        raise HTTPException(status_code=401, detail="operator token required")


def _resolve_agent_token(token: str, db: Session) -> Agent:
    """Resolve an `ag_…` agent token to its Agent (401 on unknown/disabled). Bumps last_seen."""
    from .security import hash_token
    from .database import bind_tenant, ensure_cross_tenant
    ensure_cross_tenant(db, "auth.agent")
    row = (db.query(Agent)
             .filter(Agent.token_hash == hash_token(token), Agent.active.is_(True))
             .one_or_none())
    if row is None:
        raise HTTPException(status_code=401, detail="invalid or disabled agent token")
    bind_tenant(db, row.tenant_id)
    row.last_seen = _naive_now()
    db.commit()
    return row


def _resolve_agent_jwt(token: str, db: Session):
    """Validate an OIDC/workload agent JWT and map it to an Agent. The unverified `iss` picks
    the tenant whose agent-OIDC trust to verify against; the validated `sub`/`client_id`/`azp`
    maps to Agent.oidc_subject. Returns the Agent, or None (unknown issuer / no matching
    agent). Raises HTTP 401 on a token that fails signature/claims validation."""
    from .security import jwt_unverified_claims
    from . import oidc
    from .database import ensure_cross_tenant
    ensure_cross_tenant(db, "auth.agent")
    iss = (jwt_unverified_claims(token).get("iss") or "").strip()
    if not iss:
        return None
    # SECURITY: an issuer is NOT tenant-unique — e.g. GitHub Actions' issuer
    # (token.actions.githubusercontent.com) is identical for every org. Resolve the tenant by
    # the *audience* the token actually validates against, not by .first() on the issuer.
    matched = (db.query(Tenant).filter(Tenant.agent_oidc_issuer == iss)
                 .order_by(Tenant.id).all())
    if not matched:
        return None
    with_aud = [t for t in matched if (t.agent_oidc_audience or "").strip()]
    if not with_aud:
        # Require a configured audience; without it any validly-signed token from this issuer
        # (minted for another app/tenant) would authenticate. Fail closed.
        raise HTTPException(status_code=401,
                            detail="agent JWT rejected: workload OIDC has no audience configured")
    # Every tenant whose audience the token validates against is a candidate, and the token
    # belongs to the one with an agent for its subject. Taking the first that validates (the
    # old rule) let a tenant that copied another's issuer and audience claim its tokens, and
    # gave up on the right tenant when an earlier one validated without an agent. Settings
    # refuse a duplicate issuer+audience; two matches here are refused, never guessed.
    last_err = None
    validated = False
    hits = []
    for t in with_aud:
        try:
            claims = oidc.validate_agent_jwt(iss, t.agent_oidc_audience.strip(), token,
                                             jwks_uri=t.agent_oidc_jwks or "")
        except oidc.OIDCError as e:
            last_err = e   # wrong audience for this tenant — try the next one sharing the issuer
            continue
        validated = True
        subject = (claims.get("sub") or claims.get("client_id") or claims.get("azp") or "").strip()
        if not subject:
            continue
        ag = (db.query(Agent).filter(Agent.tenant_id == t.id, Agent.oidc_subject == subject,
                                     Agent.active.is_(True)).one_or_none())
        if ag is not None:
            hits.append(ag)
    if len(hits) > 1:
        raise HTTPException(status_code=401,
                            detail="agent JWT rejected: it matches agents in more than one org")
    if hits:
        hits[0].last_seen = _naive_now()
        db.commit()
        return hits[0]
    if validated:
        return None    # a valid token for this issuer, but no agent claims its subject
    raise HTTPException(status_code=401,
                        detail=f"agent JWT rejected: {last_err or 'no matching audience'}")


# The passport presented on this request (app/passports.py), for the tool-call gate below.
current_passport: ContextVar[dict | None] = ContextVar("palivane_current_passport", default=None)


def _capture_agent(x_palivane_token: str, x_palivane_agent: str, tenant_id, db: Session) -> str:
    """Best-effort agent name for attribution: an `X-Palivane-Agent` header or the primary token
    when it's an `ag_…` or an OIDC/workload JWT. Returns "" if none/mismatched (never raises)."""
    from .security import hash_token, looks_like_agent_token, looks_like_jwt
    tok = (x_palivane_agent or "").strip() or (x_palivane_token or "")
    if looks_like_agent_token(tok):
        row = (db.query(Agent)
                 .filter(Agent.token_hash == hash_token(tok), Agent.active.is_(True))
                 .one_or_none())
        if row is None or (tenant_id is not None and row.tenant_id != tenant_id):
            return ""
        row.last_seen = _naive_now()
        db.commit()
        return row.name
    if looks_like_jwt(tok):
        from . import passports
        if passports.is_passport(tok):
            try:
                ag, row = passports.resolve(db, tok)
            except HTTPException:
                return ""
            if tenant_id is not None and ag.tenant_id != tenant_id:
                return ""
            current_passport.set({"id": row.id, "scope": row.scope or {}, "agent": ag.name})
            return ag.name
        try:
            ag = _resolve_agent_jwt(tok, db)
        except HTTPException:
            return ""
        if ag is None or (tenant_id is not None and ag.tenant_id != tenant_id):
            return ""
        return ag.name
    return ""


def _agent_attestation(x_palivane_token: str, x_palivane_agent: str, tenant_id, db: Session) -> str:
    """How the acting agent proved identity on this request:
      'oidc'  — a verified OIDC workload JWT resolved to a matching agent (cryptographic)
      'token' — a bearer ag_ credential (possession, not attestation)
      ''      — self-declared / none
    The attestation tier the tool-call flag reasons about (2b)."""
    from .security import hash_token, looks_like_agent_token, looks_like_jwt
    tok = (x_palivane_agent or "").strip() or (x_palivane_token or "")
    if looks_like_jwt(tok):
        try:
            ag = _resolve_agent_jwt(tok, db)
        except HTTPException:
            return ""
        if ag is not None and (tenant_id is None or ag.tenant_id == tenant_id):
            return "oidc"
        return ""
    if looks_like_agent_token(tok):
        row = (db.query(Agent)
                 .filter(Agent.token_hash == hash_token(tok), Agent.active.is_(True))
                 .one_or_none())
        if row is not None and (tenant_id is None or row.tenant_id == tenant_id):
            return "token"
    return ""


def _score_ai_usage(content: str, actor: str, tool: str, destination: str,
                    tenant_id: int | None, agent: str, db: Session,
                    endpoint: str = "", use_judge: bool = True,
                    claimed: bool = False, subject: str = "") -> tuple[dict, dict]:
    """Score one ai-usage capture on the AI_USAGE surface + feed discovery. Shared by the
    ai-usage ingest endpoint and the OTLP receiver so their behavior can't drift. Returns
    (verdict, metadata)."""
    meta: dict = {"destination": destination} if destination else {}
    if endpoint:
        meta["endpoint"] = endpoint
    meta["sanctioned_tools"] = _tenant_or_global(
        tenant_id, db, "sanctioned_ai_tools", settings.sanctioned_ai_tools)
    meta["custom_pii"] = _tenant_or_global(tenant_id, db, "custom_pii_patterns", "")
    item = AnalysisInput(
        content=content, sender=actor, channel=tool or "ai_tool", subject=subject,
        surface=Surface.AI_USAGE, metadata=meta, sender_claimed=claimed,
    )
    from .policy import detect_tool, signal_filter_for
    suppress = _tenant_or_global(tenant_id, db, "tool_suppress", settings.gateway_tool_suppress)
    sig_filter = signal_filter_for(detect_tool(explicit=tool), extra=suppress,
                                   destination=destination)
    result = run_analysis(item, persist=True, db=db, tenant_id=tenant_id,
                          signal_filter=sig_filter, agent=agent,
                          persist_benign=settings.usage_persist_benign, use_judge=use_judge)
    # Kept for a re-scan of the same capture under the same policy (_redaction_plan).
    meta["_rescan"] = (tool, sig_filter)
    # Feed the shadow-AI discovery inventory (best-effort — never breaks the verdict).
    from .discovery import record_capture
    record_capture(db, tenant_id, actor, destination, tool,
                   result["signals"], result["risk_score"])
    return result, meta


def _spend_once(db: Session, tenant_id: int, key: str, exp) -> bool:
    """Record a single-use token as spent; False if it already was (or carries no id). The
    justified-proceed token said "once" but was good for its whole 10 minutes. Shares the
    single-use table SAML replay protection uses: unique per (tenant, id), pruned on expiry."""
    from datetime import datetime, timezone

    from sqlalchemy.exc import IntegrityError

    from .models import UsedSamlAssertion
    if key.endswith(":"):
        return False                      # minted before ids existed: not provably single-use
    expires = (datetime.fromtimestamp(int(exp), timezone.utc).replace(tzinfo=None)
               if exp else datetime.now(timezone.utc).replace(tzinfo=None))
    db.add(UsedSamlAssertion(tenant_id=tenant_id, assertion_id=key[:255], expires_at=expires))
    try:
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False


def _prompt_verdict(result: dict, content: str, tenant_id: int | None,
                    db: Session) -> tuple[str, bool, bool | None, str | None]:
    """(action, force_block, coached, redacted_content) for a scored prompt. Shared by the
    ai-usage ingest endpoint and the Inference hooks endpoint so their rule can't drift."""
    action = _action_for(result["severity"])
    # confirmed_leak is computed pre-filter in run_analysis, so a disabled check (tenant
    # default or a per-user/group override) can't silently defeat the hard block on a
    # confirmed live credential — the documented "certain leaks always block" guarantee.
    force_block = settings.gateway_enforce_secrets and bool(result.get("confirmed_leak"))
    coached = redacted_content = None
    # Coaching mode: if this would block ONLY because of redactable data loss (secrets/PII),
    # downgrade to a warn and hand back the cleaned prompt + the sanctioned-tool redirect.
    # The user stays in the loop — they see what was flagged and send the clean version or
    # switch tools — rather than being hard-stopped or silently trusting the redactor.
    if action == "block" and _tenant_redact_mode(tenant_id, db):
        cats = {s.get("category") for s in result["signals"] if s.get("category")}
        # Only coach when EVERY flagged category is redactable. If an injection, an
        # unsanctioned-AI destination, source code, or confidential prose is also present,
        # redaction can't make it safe — keep the hard block.
        # force_block stays as it was: coaching changes how a stopped prompt is presented,
        # not whether a confirmed leak goes out. Only the extension can show the cleaned
        # copy; the proxy and the CLI hooks have nowhere to put it, so they must still stop.
        if cats and cats <= _REDACTABLE:
            from .redaction import redact_text
            action = "warn"
            coached = True
            redacted_content = redact_text(content)
    return action, force_block, coached, redacted_content


def _gateway_base() -> str:
    return (settings.public_base_url or "").rstrip("/")


def _ingest_ai_response(body: AIUsageIngest, actor: str, claimed: bool, tenant_id: int | None,
                        agent: str, db: Session) -> dict:
    """What a provider sent BACK, as the desktop proxy saw it. The assistant text is lifted
    out of the raw reply (JSON or SSE, the gateway's own parsers) and scanned the way the
    gateway scans its responses: the data-loss categories only, tagged as a response so a
    reply that returns an org document is matched against the at-rest fingerprints. The
    bytes already reached the client, so the answer is a record, never a block."""
    import json as _json

    from .gateway import _response_dlp_filter, _response_output_text, _stream_output_text
    raw = body.content
    text = ""
    if body.response_format == "sse" or raw.lstrip().startswith(("event:", "data:")):
        text = _stream_output_text(raw)
    else:
        try:
            text = _response_output_text(_json.loads(raw))
        except (ValueError, TypeError):
            text = ""
    if not text.strip():
        return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
                "finding_id": None, "direction": "response"}
    from .policy import detect_tool
    tool = detect_tool(explicit=body.tool) or body.tool or "ai_tool"
    item = AnalysisInput(content=text, subject=f"LLM response ({tool})", sender=actor,
                         channel=tool, surface=Surface.AI_USAGE,
                         metadata={"direction": "response", "destination": body.destination},
                         sender_claimed=claimed)
    result = run_analysis(item, persist=True, db=db, tenant_id=tenant_id, agent=agent,
                          signal_filter=_response_dlp_filter,
                          persist_benign=settings.usage_persist_benign)
    return {"action": "allow", "risk_score": result["risk_score"], "severity": result["severity"],
            "signals": result["signals"], "finding_id": result["finding_id"], "direction": "response"}


def _ai_usage_decision(body, result, meta, actor, tenant_id, agent, db, user_agent, claimed):
    """The allow/warn/block answer for one scored ai-usage capture. Shared by prompt ingest
    and attachment ingest so a file and a typed prompt follow one policy."""
    action, force_block, coached, redacted_content = _prompt_verdict(
        result, body.content, tenant_id, db)
    # Route instead of block: the org has a private lane for this provider and the verdict
    # carries one of its classes. The proxy resends through the gateway, which holds the
    # lane and routes there (app/lanes.py); this capture is marked routed, not stopped.
    route = lanes.route_for_capture(db, tenant_id, body.destination, result)
    if route is not None:
        lanes.mark_routed(db, result, {**route, "base": "", "key": ""})
        action, force_block, coached, redacted_content = "allow", False, None, None
    # Justified proceed: an override token minted by /api/ingest/justify lets the SAME
    # content (recurrence-folds into the same finding), from the SAME actor, through as a
    # warn — recorded, never silent. Confirmed PII/PHI is justifiable (business-need sends
    # exist); a confirmed CREDENTIAL is not — no token unblocks a live key.
    justifiable = _justifiable(result["signals"])
    self_justify = (action == "block" and justifiable
                    and _tenant_self_justify(tenant_id, db))
    overridden = False
    if body.override_token and action == "block" and justifiable:
        from .security import TokenError, decode_token
        try:
            tok = decode_token(body.override_token)
            import hashlib
            want = (tok.get("content_hash") or "").lower()
            have = hashlib.sha256(body.content.encode()).hexdigest()
            if (tok.get("typ") == "justify"
                    and int(tok.get("tenant_id") or 0) == tenant_id
                    and result["finding_id"] is not None
                    and tok.get("finding_id") == result["finding_id"]
                    and (tok.get("actor") or "") == (actor or "")
                    # Findings fold on violation CLASSES, not text, so the content hash is
                    # what pins the grant to the EXACT justified message — mandatory and
                    # always enforced (a token with no/blank hash never matches), so one
                    # justification can't wave through other same-class content.
                    and want and want == have
                    and _spend_once(db, tenant_id, f"justify:{tok.get('jti') or ''}",
                                    tok.get("exp"))):
                action = "warn"
                force_block = False       # the justified send goes through, once
                overridden = True
                from . import audit_log
                audit_log.record(db, tenant_id, actor, "finding.justified_proceed",
                                 target=str(result["finding_id"]),
                                 detail={"destination": body.destination})
        except TokenError:
            pass
    # Redact-on-block: where the values that stopped this message are, when removing them is
    # all it would take to send it. Asked only of a message the client will hold.
    redaction_mode = _tenant_redact_on_block(tenant_id, db)
    redactions: list[dict] = []
    if redaction_mode != "off" and (action == "block" or force_block or coached):
        redactions = _redaction_plan(body.content, result, meta, actor, tenant_id, agent, db,
                                     claimed=claimed)
    # The person chose "send with these removed" on an earlier block, and this is that
    # message. It was scanned like any other; if it is going through, mark the original.
    redacted_resend = False
    if body.redacted_from and action != "block" and not force_block:
        redacted_resend = _mark_redacted_resend(db, tenant_id, actor, body.redacted_from,
                                                body.destination)
    return {
        "action": action,
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "signals": result["signals"],
        "finding_id": result["finding_id"],
        # >1 when this event folded into an already-recorded finding (its seen_count).
        "recurrence": result.get("recurrence"),
        "remediation": remediation_for(result["signals"]),
        # Redact-on-block (contract in app/redact_spans.py). `redactions`: [{start, end,
        # start16, end16, label}] into `content` exactly as submitted (start/end in code
        # points, start16/end16 in UTF-16 units), every occurrence, sorted, non-overlapping;
        # never the values. Non-empty only when `redactable`: the text with each span replaced
        # by "«redacted:<label>»" was re-scanned and would no longer block. `redaction_mode`
        # is the org's setting: off | offer (ask the person) | auto (a client that cannot ask
        # may remove them itself). The resubmission carries `redacted_from: <finding_id>`.
        "redactions": redactions,
        "redactable": bool(redactions),
        "redaction_mode": redaction_mode,
        # This submission was a redacted resend and the original finding was marked.
        "redacted_resend": redacted_resend,
        # Coaching: when set, an enforcing client (or any client, with force_block) holds the
        # prompt rather than sending it, shows `redacted_content` as the safe-to-send version,
        # and offers the sanctioned tools below.
        "coached": coached,
        "redacted_content": redacted_content,
        # Justified proceed: when true the block UI offers "send anyway with a
        # justification" (POST /api/ingest/justify -> override_token -> resubmit).
        "self_justify": self_justify,
        # This submission carried a valid override token and went through as a warn.
        "overridden": overridden,
        # Route instead of block: when set, the proxy resends this request through the
        # Palivane gateway (same path, the device key as credential), which forwards it
        # down the org's private lane for that provider.
        "route_via_gateway": ({"provider": route["provider"], "label": route["label"],
                               "gateway": _gateway_base()} if route else None),
        # A confirmed secret/PII leak: the client should block regardless of its local
        # enforce flag ("block the certain" — monitor everything else). Kept under coaching:
        # a client that can show the cleaned copy holds the prompt with it, any other blocks.
        "force_block": force_block,
        # The org's enforce stance for local capture planes (Settings → Enforcement),
        # staged per actor/tool via policy overrides: clients honor "block" verdicts
        # when true, without any per-device flag.
        "enforce": _client_enforce_for(tenant_id, actor, body.tool, db, claimed=claimed),
        # Approved AI tools to offer the user instead of a hard "no" (shown in the block UI).
        "sanctioned_tools": _sanctioned_list(meta["sanctioned_tools"]),
        # What this client SHOULD be running, so a stale install is visible in its own logs
        # (the actual refresh happens at session start via palivane-posture, never mid-call).
        "client_latest": _client_latest(user_agent),
    }



@app.post("/api/ingest/ai-usage")
def ingest_ai_usage(
    body: AIUsageIngest,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    x_palivane_client: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Score content a browser extension / proxy captured on its way to an AI tool.

    Authenticated by a per-tenant API key (`ak_…`, minted in the console) or the shared
    static EXTENSION_INGEST_TOKEN — not a user JWT — so it can be deployed via policy.
    Returns an action the client enforces: allow / warn / block."""
    # The extension cannot set User-Agent. Its client token arrives on X-Palivane-Client
    # so a fail-open it reports later is attributed to palivane-extension in Fleet.
    user_agent = _capture_client_ua(user_agent, x_palivane_client)
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    held = _containment_answer(db, tenant_id, _attributed_actor(body.user, default_actor),
                               x_palivane_token, x_palivane_agent, "ai-usage", body.tool or "",
                               user_agent, body.scan_failed)
    if held:
        return held
    over = _ingest_over_budget(db, tenant_id)
    if over:
        return _over_quota_verdict(db, tenant_id, body.content,
                                   _attributed_actor(body.user, default_actor),
                                   Surface.AI_USAGE, body.tool or "", over[0])
    actor = _attributed_actor(body.user, default_actor)
    claimed = _actor_claimed(actor, default_actor, default_claimed)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    if body.parse_miss:
        # The client recognised the event and got nothing out of it — vendor shape drift.
        # There is no content to score, so this exists purely to make the drift visible:
        # without it a fail-open client keeps checking in and the heartbeat stays green
        # while coverage is gone. Answer with the allow shape a fail-open client expects.
        _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool, user_agent,
                          parse_miss=True, scan_failed=body.scan_failed)
        return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
                "finding_id": None, "parse_miss": True}
    _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool, user_agent,
                      scan_failed=body.scan_failed)
    if body.direction == "response":
        return _ingest_ai_response(body, actor, claimed, tenant_id, agent, db)
    result, meta = _score_ai_usage(body.content, actor, body.tool, body.destination,
                                   tenant_id, agent, db, endpoint=body.endpoint,
                                   claimed=claimed)
    return _ai_usage_decision(body, result, meta, actor, tenant_id, agent, db,
                              user_agent, claimed)


def _attachment_name(name: str) -> str:
    """A filename safe to store as a finding subject: no path, no NUL, bounded."""
    name = (name or "attachment").replace("\\", "/").rsplit("/", 1)[-1]
    name = name.replace("\x00", "").strip()[:200]
    return name or "attachment"


def _attachment_unread(code: str, tenant_id, actor: str, tool: str, db: Session,
                       claimed: bool) -> dict:
    """An attachment the detectors could not read. Fail open, and say so: the client
    must not present this as a clean check, and must not block on it."""
    return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
            "finding_id": None, "attachment": True, "partial": True, "unread": code,
            "force_block": False, "coached": False,
            "enforce": _client_enforce_for(tenant_id, actor, tool, db, claimed=claimed)}


@app.post("/api/ingest/ai-attachment")
def ingest_ai_attachment(
    body: AIAttachmentIngest,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    x_palivane_client: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Score a file or screenshot captured on its way to an AI tool.

    Same authentication, containment, quota, monitor/enforce verdict and fail-open shape
    as `/api/ingest/ai-usage`. Text and documents go through the shared extractor; images
    go through local OCR (`app/ocr.py`) and only when that is enabled. The raw bytes are
    not stored: the extracted text is what a finding retains, under the org's content policy.
    An image with OCR off, a format this cannot open, or a file over 5 MB is allowed and
    marked unread — never blocked for being unreadable."""
    import base64

    from .doc_extract import extract_detail
    from .schemas import MAX_CONTENT

    user_agent = _capture_client_ua(user_agent, x_palivane_client)
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    actor = _attributed_actor(body.user, default_actor)
    claimed = _actor_claimed(actor, default_actor, default_claimed)
    held = _containment_answer(db, tenant_id, actor, x_palivane_token, x_palivane_agent,
                               "ai-usage", body.tool or "", user_agent, body.scan_failed)
    if held:
        held["attachment"] = True
        return held
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    name = _attachment_name(body.filename)
    try:
        raw = base64.b64decode(body.data_b64, validate=False)
    except Exception:
        raw = None
    if raw is None or len(raw) > 5_000_000:
        _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool or "", user_agent,
                          scan_failed=body.scan_failed)
        return _attachment_unread("too_large" if raw else "unreadable", tenant_id, actor,
                                  body.tool, db, claimed)
    if not raw:
        _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool or "", user_agent,
                          scan_failed=body.scan_failed)
        return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
                "finding_id": None, "attachment": True, "force_block": False,
                "enforce": _client_enforce_for(tenant_id, actor, body.tool, db, claimed=claimed)}
    extracted = extract_detail(name, raw, body.mime or "")
    if not (extracted.text or "").strip():
        # An image with nothing read (OCR off, OCR blank, or a format we cannot open) is
        # unread, not clean. An empty text file has nothing in it.
        from .doc_extract import kind_of
        kind = kind_of(name, body.mime or "")
        if kind == "image" or not kind:
            _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool or "", user_agent,
                              scan_failed=body.scan_failed)
            return _attachment_unread("image" if kind == "image" else "unreadable",
                                      tenant_id, actor, body.tool, db, claimed)
        _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool or "", user_agent,
                          scan_failed=body.scan_failed)
        return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
                "finding_id": None, "attachment": True, "force_block": False,
                "enforce": _client_enforce_for(tenant_id, actor, body.tool, db, claimed=claimed)}
    text = extracted.text
    truncated = len(text) > MAX_CONTENT or extracted.partial
    text = text[:MAX_CONTENT]
    over = _ingest_over_budget(db, tenant_id)
    if over:
        # Same rule as a prompt over quota: a confirmed leak still blocks, nothing is stored.
        verdict = _over_quota_verdict(db, tenant_id, text, actor, Surface.AI_USAGE,
                                      body.tool or "", over[0])
        verdict["attachment"] = True
        return verdict
    _record_heartbeat(db, tenant_id, actor, "ai-usage", body.tool or "", user_agent,
                      scan_failed=body.scan_failed)
    # A synthetic prompt so the shared decision (justify, redact, coaching, enforce) applies.
    # The filename is the subject a reviewer sees; the bytes never are.
    scored = AIUsageIngest(content=text, destination=body.destination, user=body.user,
                           tool=body.tool, endpoint=body.endpoint)
    result, meta = _score_ai_usage(text, actor, body.tool, body.destination, tenant_id, agent,
                                   db, endpoint=body.endpoint, claimed=claimed,
                                   subject=f"attachment: {name}")
    verdict = _ai_usage_decision(scored, result, meta, actor, tenant_id, agent, db,
                                 user_agent, claimed)
    verdict["attachment"] = True
    verdict["extract"] = extracted.how or ""
    if truncated and verdict.get("action") == "allow" and not verdict.get("force_block"):
        verdict["partial"] = True
        verdict["unread"] = "partial"
    return verdict


@app.post("/api/ingest/a2a")
def ingest_a2a(
    body: A2AIngest,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan one agent-to-agent message. As multi-agent systems spread, the dangerous hop is
    one agent's output becoming another's instruction — a poisoned message (OWASP Agentic
    T12) or sensitive data crossing between agents that no single agent's own logs show.

    Attributed to the RECEIVING agent (to_agent) as the session actor, so it folds into that
    agent's behavioral chain: a poisoned inbound message followed by that agent exfiltrating
    reads as one correlated attack, not two unrelated events. Token-gated like other ingest."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    to_agent = (body.to_agent or "").strip() or default_actor
    held = _containment_answer(db, tenant_id, to_agent, x_palivane_token, x_palivane_agent,
                               "a2a", (body.from_agent or "").strip(), user_agent)
    if held is None and containment.active(db, tenant_id):
        # The receiving agent is the session actor; a contained SENDER is stopped too.
        held = containment.check(db, tenant_id, agent=(body.from_agent or "").strip())
    if held:
        return held
    _enforce_rate(db, tenant_id)
    claimed = _actor_claimed(to_agent, default_actor, default_claimed)
    frm = (body.from_agent or "").strip() or "unknown-agent"
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, to_agent, "a2a", frm, user_agent)
    item = AnalysisInput(
        content=body.content, sender=to_agent, sender_claimed=claimed,
        subject=f"A2A: {frm} → {to_agent}", channel="a2a", surface=Surface.A2A,
        metadata={"from_agent": frm, "to_agent": to_agent, "protocol": body.protocol or "a2a"},
    )
    result = run_analysis(item, persist=True, db=db, tenant_id=tenant_id, agent=agent,
                          persist_benign=settings.usage_persist_benign)
    return {
        "action": _action_for(result["severity"]),
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "signals": result["signals"],
        "finding_id": result["finding_id"],
        "remediation": remediation_for(result["signals"]),
        "enforce": _client_enforce_for(tenant_id, to_agent, "a2a", db, claimed=claimed),
    }


def _sanctioned_list(raw: str) -> list[dict]:
    """Parse the tenant's sanctioned-AI-tools CSV into [{label, url}] for the extension to
    offer as approved alternatives. Domain-like entries become clickable links."""
    out = []
    for entry in (raw or "").split(","):
        e = entry.strip()
        # A browser-extension id sanctioned on the Discovery page isn't somewhere to go
        # instead (Chrome ids are 32 letters a-p).
        if not e or re.fullmatch(r"[a-p]{32}", e):
            continue
        host = e.replace("https://", "").replace("http://", "").rstrip("/")
        url = f"https://{host}" if ("." in host and " " not in host) else ""
        out.append({"label": e, "url": url})
    return out


@app.post("/api/ingest/justify")
def ingest_justify(
    body: JustifyRequest,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Record a blocked user's business justification and mint a short-lived override
    token for that exact finding + actor. The user proceeds immediately (enforcement
    that teaches instead of ticket-queueing); the justification lands on the finding's
    owner_response and in the audit log for review. A confirmed secret/PII leak is never
    self-overridable — those keep the async exception-request path to an admin."""
    tenant_id, default_actor = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    if not _tenant_self_justify(tenant_id, db):
        raise HTTPException(status_code=403, detail="self-justification is not enabled")
    actor = _attributed_actor(body.user, default_actor)
    row = (db.query(Finding).filter(Finding.tenant_id == tenant_id,
                                    Finding.id == body.finding_id).first())
    # 404 (not 403) on any mismatch: whether someone ELSE's finding exists is not
    # something a capture key should be able to probe.
    if row is None or (row.sender or "") != actor:
        raise HTTPException(status_code=404, detail="finding not found")
    if not _justifiable(row.signals or []):
        raise HTTPException(status_code=403,
                            detail="a confirmed credential cannot be self-overridden; "
                                   "use Request exception to ask an admin")
    from datetime import datetime as _dt, timezone as _tz
    row.owner_response = {"action": "justified", "note": body.justification.strip()[:2000],
                          "by": actor, "at": _dt.now(_tz.utc).isoformat()}
    if row.status == "open":
        row.status = "triaged"          # answered, not closed — an admin still reviews
    db.commit()
    from . import audit_log
    audit_log.record(db, tenant_id, actor, "finding.justified", target=str(row.id),
                     detail={"note": body.justification.strip()[:200]})
    import secrets as _secrets

    from .security import create_token
    token = create_token({"typ": "justify", "tenant_id": tenant_id,
                          "finding_id": row.id, "actor": actor,
                          "jti": _secrets.token_urlsafe(16),
                          "content_hash": (body.content_hash or "").lower()}, ttl=600)
    return {"ok": True, "override_token": token, "expires_in": 600}


@app.post("/api/exception-request")
def exception_request(
    body: ExceptionRequest,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """A user asking their security team to allow a blocked send (from the extension's block
    modal). Recorded to the audit log so an admin can review/act — turns a hard wall into a
    request, which reduces shadow-AI workarounds. Token-gated (the extension's capture key)."""
    from . import audit_log
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    # Don't let a caller attach a request to a finding that isn't theirs: a cross-tenant
    # finding_id would surface another org's finding in this tenant's Exceptions queue.
    if body.finding_id:
        from .models import Finding
        owns = db.query(Finding.id).filter(
            Finding.id == body.finding_id, Finding.tenant_id == tenant_id).first()
        if not owns:
            raise HTTPException(status_code=404, detail="finding not found")
    audit_log.record(
        db, tenant_id, _attributed_actor(body.user, default_actor), "exception_requested",
        target=body.destination or "",
        detail={"finding_id": body.finding_id, "reason": body.reason[:500],
                "categories": body.categories[:8]})
    # First-class queue row (the audit entry above is kept for compat/history): admins
    # review these under Policies → Exceptions and can approve into a scoped override.
    from .models import ExceptionRecord
    actor = _attributed_actor(body.user, default_actor)
    row = ExceptionRecord(
        tenant_id=tenant_id, finding_id=body.finding_id,
        actor=actor[:320], claimed=_actor_claimed(actor, default_actor, default_claimed),
        destination=body.destination[:2048],
        categories=",".join(dict.fromkeys(c.strip() for c in body.categories[:8] if c.strip())),
        reason=body.reason[:2000])
    db.add(row)
    db.commit(); db.refresh(row)
    return {"ok": True, "id": row.id}


_OTLP_MAX_RECORDS = 1000   # cap Claude-Code events processed per OTLP export (DoS guard)


@app.post("/v1/logs")
async def otlp_logs(
    request: Request,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """OTLP/HTTP logs receiver (JSON) — the fileless alternative to the `palivane-otel` CLI.

    Point a claude-otel collector's `otlphttp` logs exporter (encoding: json) here with an
    `X-Palivane-Token` header; Claude Code's user_prompt / tool_result / mcp_server_connection
    events are mapped to the same detection as the ingest API. **Monitor-only** — OTEL is
    post-hoc, so this records but can't block. Always returns OTLP success: a telemetry
    export must never back up because of us (bad records are skipped, not rejected)."""
    # Only reading the body is async. Auth, the DB and up to _OTLP_MAX_RECORDS detection
    # passes (with the LLM judge, up to its timeout each) are synchronous: run on the event
    # loop, one export stalled the instance for every tenant (one uvicorn process each).
    from starlette.concurrency import run_in_threadpool
    try:
        doc = await request.json()
    except Exception:
        doc = None
    return await run_in_threadpool(_otlp_process, doc, x_palivane_token, x_palivane_agent, db)


def _otlp_process(doc, x_palivane_token: str, x_palivane_agent: str, db: Session) -> dict:
    from . import otel
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)  # 401s
    _enforce_rate(db, tenant_id)
    if doc is None:
        return {"partialSuccess": {}}
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    attested = _agent_attestation(x_palivane_token, x_palivane_agent, tenant_id, db)
    allowed = _tenant_mcp_allow(tenant_id, db)
    block = _tenant_mcp_block_severity(tenant_id, db)
    # Cap records processed per export so one 12 MB body can't fan out into tens of
    # thousands of detection passes + finding writes. Each record past the first also
    # counts against the ingest quota (the request itself counted once above); over
    # budget, the rest of the export is skipped, still answered as OTLP success.
    processed = 0
    for name, attrs in otel.iter_events(doc):
        if processed >= _OTLP_MAX_RECORDS:
            break
        if processed and _ingest_over_budget(db, tenant_id):
            break
        try:
            if name == "user_prompt":
                f = otel.prompt_fields(attrs)
                if f:
                    _score_ai_usage(f["content"], f["user"] or default_actor, f["tool"],
                                    f["destination"], tenant_id, agent, db,
                                    claimed=_actor_claimed(f["user"] or default_actor,
                                                           default_actor, default_claimed))
                    processed += 1
            elif name in ("tool_result", "mcp_server_connection"):
                f = otel.mcp_fields(name, attrs)
                if f:
                    _score_mcp(MCPIngest(**f), tenant_id, default_actor, allowed, block, db,
                               agent=agent, attested=attested, default_claimed=default_claimed)
                    processed += 1
        except Exception:
            continue  # one bad record never fails the whole export
    return {"partialSuccess": {}}


@app.post("/api/inference-hooks")
async def inference_hooks_endpoint(request: Request, db: Session = Depends(get_db)):
    """Anthropic Inference hooks: Palivane as a Claude Enterprise org's AI security server
    (app/inference_hooks.py; docs/design/inference-hooks.md). Anthropic POSTs each governed
    prompt, and each set of tool calls, and waits for {"action": "allow"|"deny"}.

    The tenant comes from the `X-Palivane-Token: ak_…` custom header the org's admin adds
    in Anthropic's console; the request must also carry that tenant's Standard Webhooks
    signature. Errors are real errors (401, 500): any non-200 is a webhook failure, and the
    org's own failure handling (block or allow) decides, as the protocol intends. Scoring is
    rules-only: the LLM judge can take far longer than Anthropic's verdict budget."""
    from starlette.concurrency import run_in_threadpool
    headers = dict(request.headers)
    # The key is checked before the body is read: a transcript can be tens of megabytes,
    # and nothing without a valid key should get Palivane to read one.
    tenant_id, default_actor, default_claimed = await run_in_threadpool(
        _ingest_caller, headers.get("x-palivane-token", ""), db)
    raw = await request.body()
    return await run_in_threadpool(_inference_hook_verdict, raw, headers, tenant_id,
                                   default_actor, db, default_claimed)


def _inference_hook_verdict(raw: bytes, headers: dict, tenant_id: int | None,
                            default_actor: str, db: Session,
                            default_claimed: bool = False) -> dict:
    import json as _json

    from . import inference_hooks as ih
    from .lifecycle import ensure_active
    from .metering import record_and_check
    tenant = db.get(Tenant, tenant_id) if tenant_id is not None else None
    if tenant is None:
        raise HTTPException(status_code=401, detail="no tenant for this key")
    dek = crypto.tenant_dek_readonly(tenant)
    secrets = [crypto.unseal_secret(v, dek) for v in
               (tenant.inference_hook_secret, tenant.inference_hook_secret_prev) if v]
    if not ih.verify_signature([s for s in secrets if s], headers, raw):
        tenant.inference_hook_sig_failures = (tenant.inference_hook_sig_failures or 0) + 1
        tenant.inference_hook_last_sig_failure = datetime.now(timezone.utc).replace(tzinfo=None)
        db.commit()
        raise HTTPException(status_code=401, detail="missing or invalid webhook signature")
    ensure_active(db, tenant_id)
    # A repeat of a signed request (a retry, or a replay inside the signature window) gets
    # the answer the first one got, without being scored and recorded again.
    msg_id = str({str(k).lower(): v for k, v in headers.items()}.get("webhook-id") or "")
    if msg_id:        # a retry or replay repeats the body too; the id alone is the sender's
        import hashlib
        msg_id = f"{msg_id}:{hashlib.sha256(raw).hexdigest()}"
    repeat = ih.recall_verdict(tenant_id, msg_id) if msg_id else None
    if repeat is not None:
        return repeat
    verdict = _inference_hook_verdict_fresh(raw, headers, tenant_id, default_actor, db,
                                            default_claimed)
    if msg_id:
        ih.remember_verdict(tenant_id, msg_id, verdict)
    return verdict


def _inference_hook_verdict_fresh(raw: bytes, headers: dict, tenant_id: int,
                                  default_actor: str, db: Session,
                                  default_claimed: bool = False) -> dict:
    import json as _json

    from . import inference_hooks as ih
    from .metering import record_and_check
    # Counted for usage, never limited: a 429 is a webhook failure, and under the org's
    # fail-closed setting an exhausted quota would block every prompt in the org.
    record_and_check(db, tenant_id, kind="inference_hook", limit=0)
    try:
        frame = _json.loads(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="body is not JSON")
    if not isinstance(frame, dict):
        raise HTTPException(status_code=400, detail="body is not a JSON object")
    kind, app_name = frame.get("type"), ih.application_of(frame)
    # Connection tests and breaker-recovery probes carry no user content. An event type
    # this server doesn't know still needs a verdict, and an error would count toward
    # Anthropic's circuit breaker, so both get allow (spec: Forward compatibility).
    if app_name == "config-test" or kind not in ("prompt", "tool_call"):
        return {"action": "allow"}
    actor = ih.actor_of(frame) or default_actor
    # The frame's actor is Anthropic's, under the signature verified above — not a claim.
    claimed = False if ih.actor_of(frame) else default_claimed
    tool = app_name or "claude"
    _record_heartbeat(db, tenant_id, actor, "inference-hooks", tool,
                      headers.get("user-agent", ""))
    enforce = _client_enforce_for(tenant_id, actor, tool, db, claimed=claimed)
    if kind == "prompt":
        return _inference_hook_prompt(frame, tenant_id, actor, tool, enforce, db,
                                      claimed=claimed)
    return _inference_hook_tool_call(frame, tenant_id, actor, enforce, db, claimed=claimed)


def _inference_hook_prompt(frame: dict, tenant_id: int, actor: str, tool: str,
                           enforce: bool, db: Session, claimed: bool = False) -> dict:
    from datetime import timedelta

    from . import inference_hooks as ih
    from .models import InferenceHookDenial
    messages = frame.get("messages") if isinstance(frame.get("messages"), list) else []
    session = str(frame.get("session_id") or "")[:128]
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=ih.DENIAL_TTL_S)
    # A denied message stays in the transcript and comes back with every later request,
    # behind newer turns this endpoint would otherwise be the only thing scanning.
    prior = ih.prior_block_hashes(messages)[-1000:]
    if session and prior:
        hit = (db.query(InferenceHookDenial)
                 .filter(InferenceHookDenial.tenant_id == tenant_id,
                         InferenceHookDenial.session_id == session,
                         InferenceHookDenial.block_hash.in_(prior),
                         InferenceHookDenial.created_at >= cutoff)
                 .first())
        if hit:
            return {"action": "deny",
                    "deny_reason": f"Palivane blocked this message. {ih.RESENT_FIX}"[:ih.DENY_REASON_MAX],
                    "reference_id": ih.reference_id(hit.finding_id)}
    # What the tools just returned goes to the model with this frame. latest_user_turn leaves
    # it out (code and file contents are an agent's normal traffic, not a prompt to score),
    # but a confirmed secret in it is stopped like one in a prompt, in monitor mode too,
    # unless the org turned that off (it is then recorded, as on the gateway).
    results = ih.latest_tool_results(messages)        # run_analysis caps it and says so
    if results.strip():
        r = run_analysis(AnalysisInput(content=results, subject="agent tool_result",
                                       sender=actor, channel=tool, surface=Surface.MCP,
                                       metadata={"method": "tool_result"},
                                       sender_claimed=claimed),
                         persist=True, db=db, tenant_id=tenant_id, signal_filter=_mcp_filter,
                         persist_benign=settings.mcp_persist_benign)
        if (r.get("confirmed_leak") and settings.gateway_enforce_secrets
                and _tenant_blocks_tool_result_secrets(tenant_id, db)):
            return {"action": "deny",
                    "deny_reason": ih.deny_reason("a tool result", r["signals"],
                                                  ih.TOOL_RESULT_FIX),
                    "reference_id": ih.reference_id(r["finding_id"])}
    content = ih.latest_user_turn(messages)           # run_analysis caps it and says so
    if not content.strip():
        return {"action": "allow"}
    # No destination: the org governs Claude through Anthropic itself, so this is never a
    # shadow-AI destination; content signals fire as on any other plane.
    result, _meta = _score_ai_usage(content, actor, tool, "", tenant_id, "", db,
                                    endpoint="inference-hooks", use_judge=False,
                                    claimed=claimed)
    action, force_block, coached, _cleaned = _prompt_verdict(result, content, tenant_id, db)
    # The client planes' rule (should_block): a confirmed leak always stops; an ordinary
    # block, or a coached one, stops under the org's enforcement stance.
    if not (force_block or (enforce and (action == "block" or coached))):
        return {"action": "allow"}
    if coached:
        fix = ("Your organization allows this prompt once the sensitive values are taken "
               "out: remove them and send it again.")
    else:
        fixes = remediation_for(result["signals"])
        fix = fixes[0] if fixes else "Remove it and send the message again."
    if session:
        hashes = ih.turn_block_hashes(messages)
        if hashes:
            _remember_denial(db, tenant_id, session, hashes, result["finding_id"], cutoff)
    return {"action": "deny",
            "deny_reason": ih.deny_reason("this message", result["signals"], fix),
            "reference_id": ih.reference_id(result["finding_id"])}


def _tenant_blocks_tool_result_secrets(tenant_id: int | None, db: Session) -> bool:
    """The org's block_tool_result_secrets (default on)."""
    t = db.get(Tenant, tenant_id) if tenant_id is not None else None
    return t is None or t.block_tool_result_secrets is not False


def _remember_denial(db: Session, tenant_id: int, session: str, hashes: list[str],
                     finding_id, cutoff) -> None:
    """Record a denied turn's block hashes (idempotent), and sweep this tenant's expired
    ones. Best effort: a failure here must not turn a deny into a webhook failure."""
    from .models import InferenceHookDenial
    try:
        dialect = db.get_bind().dialect.name
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert
        else:
            from sqlalchemy.dialects.sqlite import insert
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        rows = [{"tenant_id": tenant_id, "session_id": session, "block_hash": h,
                 "finding_id": finding_id, "created_at": now} for h in dict.fromkeys(hashes)]
        db.execute(insert(InferenceHookDenial).values(rows).on_conflict_do_nothing(
            index_elements=["tenant_id", "session_id", "block_hash"]))
        (db.query(InferenceHookDenial)
           .filter(InferenceHookDenial.tenant_id == tenant_id,
                   InferenceHookDenial.created_at < cutoff)
           .delete(synchronize_session=False))
        db.commit()
    except Exception:
        db.rollback()


def _inference_hook_tool_call(frame: dict, tenant_id: int, actor: str, enforce: bool,
                              db: Session, claimed: bool = False) -> dict:
    """One verdict for every tool call in the frame: any call that should stop stops them
    all, and the reason names it."""
    from . import inference_hooks as ih
    messages = frame.get("messages") if isinstance(frame.get("messages"), list) else []
    allowed = _tenant_mcp_allow(tenant_id, db)
    block = _tenant_mcp_block_severity(tenant_id, db)
    for act in ih.tool_activities(messages, user=actor):
        v = _score_mcp(MCPIngest(**act), tenant_id, actor, allowed, block, db,
                       use_judge=False, default_claimed=claimed)
        if v["action"] == "block" and (enforce or v.get("enforce")):
            fixes = v.get("remediation") or []
            name = act["tool"] or "a tool"
            return {"action": "deny",
                    "deny_reason": ih.deny_reason(f"a call to {name}", v["signals"],
                                                  fixes[0] if fixes else ""),
                    "reference_id": ih.reference_id(v["finding_id"])}
    return {"action": "allow"}


# An agent reading code is normal, and MCP has no external AI destination — so on the
# mcp surface drop source_code_leak / unsanctioned_ai and keep the agentic-action +
# secret/PII signals.
_MCP_DROP = {"source_code_leak", "unsanctioned_ai"}


def _mcp_filter(signals: list) -> list:
    return [s for s in signals if s.category.value not in _MCP_DROP]


def _agent_role_ctx(agent: str, tenant_id, db: Session):
    """(effective_role_dict, enforce) for a named agent, or None. Thin wrapper over the
    shared resolver so both the ingest and gateway paths enforce roles identically."""
    from .authz import role_context
    return role_context(db, tenant_id, agent)


def _authz_signal(enforce: bool, title: str, detail: str, evidence: str):
    from .detectors.base import Category, Signal
    return Signal(
        category=Category.AGENT_AUTHZ, title=title,
        detail=f"{detail} ({'enforce' if enforce else 'monitor'})",
        weight=0.85 if enforce else 0.55, confidence=0.9, detector="authz",
        evidence=evidence, check="agent_authz",
    )


def _agent_authz_probe(agent: str, tenant_id, body, db: Session):
    """Return (signal_filter, decision) for an agent's MCP action. The filter records the
    least-privilege verdict as a finding signal (visibility, monitor + enforce). `decision`
    is a mutable dict {enforce, denied, reason} updated during filtering — the caller
    hard-blocks on enforce+denied *independently* of scoring severity and of the
    disabled-checks/override filter, so authz is a real control, not a mutable signal."""
    from .authz import decision as _authz_decide, RESTRICTED_DATA
    ctx = _agent_role_ctx(agent, tenant_id, db)
    dec = {"enforce": False, "denied": False, "reason": ""}
    if ctx is None:
        return _mcp_filter, dec
    role_d, enforce = ctx
    dec["enforce"] = enforce

    def _filter(signals):
        out = _mcp_filter(signals)
        # Decide against the RAW categories (the MCP filter drops source_code_leak, but a
        # role's data-scope may still forbid it).
        cats = {s.category.value for s in signals}
        denied, reason = _authz_decide(role_d, body.server, body.tool, body.args_text, cats,
                                       shell_command=body.shell_command)
        if denied:
            dec["denied"] = True
            dec["reason"] = reason
            out.append(_authz_signal(enforce, "Agent action outside its role", reason,
                                     f"{agent} → {(body.tool or body.server or '')[:60]}"))
        return out

    return _filter, dec


def _attestation_signals(agent: str, attested: str, tenant_id, db: Session, body):
    """(extra_signals, enforce_block) for the agent-attestation check. Fires only when the
    tenant configured workload-identity OIDC (so attestation is expected), a named agent
    acted, and the credential wasn't OIDC-verified."""
    tenant = db.get(Tenant, tenant_id) if tenant_id is not None else None
    if not (tenant and (tenant.agent_oidc_issuer or "").strip() and agent and attested != "oidc"):
        return [], False
    enforce = bool(getattr(tenant, "agent_attestation_enforce", False))
    from .detectors.base import Category, Signal
    how = "a bearer token" if attested == "token" else "a self-declared identity"
    sig = Signal(
        category=Category.AGENT_AUTHZ,
        title="Agent tool call without workload-identity attestation",
        detail=(f"The acting agent presented {how}, not a verified OIDC workload identity, "
                f"though this org requires agent attestation "
                f"({'enforce' if enforce else 'monitor'})."),
        # Flag-only stays monitor-level; enforce carries weight AND hard-blocks below.
        weight=0.85 if enforce else 0.35, confidence=0.9, detector="authz",
        evidence=f"{agent} → {(body.tool or body.server or '')[:60]} (attestation={attested or 'none'})",
        check="agent_attestation")
    return [sig], enforce


def _tenant_or_global(tenant_id: int | None, db: Session, attr: str, global_value: str) -> str:
    """A tenant's own list for `attr` if set, else the global env default."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t and (getattr(t, attr, "") or "").strip():
            return getattr(t, attr).strip()
    return global_value


def _tenant_redact_mode(tenant_id: int | None, db: Session) -> bool:
    """Whether coaching mode is on for this tenant (tri-state override, else global)."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t is not None and t.redact_mode is not None:
            return bool(t.redact_mode)
    return settings.redact_mode


def _tenant_redact_on_block(tenant_id: int | None, db: Session) -> str:
    """off | offer | auto for this tenant (its own setting, else PALIVANE_REDACT_ON_BLOCK)."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t is not None and t.redact_on_block in ("off", "offer", "auto"):
            return t.redact_on_block
    return settings.redact_on_block


def _redaction_plan(content: str, result: dict, meta: dict, actor: str,
                    tenant_id: int | None, agent: str, db: Session,
                    claimed: bool = False) -> list[dict]:
    """The spans to remove from `content` so it would no longer block, or [] when removing
    values cannot clear this block (it also rests on an injection, a risky action, a policy
    rule, a data-loss signal with no span) or a value could not be located exactly.

    Proven, not assumed: the text with every span replaced by its marker is scored again under
    the same tenant policy and per-tool filter (rules only, nothing stored), and spans are
    returned only if that copy neither blocks nor still carries a confirmed leak. So a value a
    detector found only through a normalized or decoded view, which has no exact offset in the
    original, empties the plan instead of offering a removal that would be blocked again. The
    LLM judge is not re-run (cost, latency); a data-loss signal of its own already rules
    redaction out in precheck, so it cannot be what the re-scan misses."""
    from . import redact_spans
    signals = result.get("signals") or []
    if not redact_spans.precheck(signals):
        return []
    tool, sig_filter = meta.get("_rescan") or ("", None)
    spans = redact_spans.find_spans(content, signals, meta.get("custom_pii", ""))
    if not spans:
        return []
    rescan_meta = {k: v for k, v in meta.items() if k != "_rescan"}
    item = AnalysisInput(content=redact_spans.apply(content, spans), sender=actor,
                         channel=tool or "ai_tool", surface=Surface.AI_USAGE,
                         metadata=rescan_meta, sender_claimed=claimed)
    again = run_analysis(item, persist=False, db=db, tenant_id=tenant_id,
                         signal_filter=sig_filter, agent=agent, use_judge=False, dry_run=True)
    if _action_for(again["severity"]) == "block" or again.get("confirmed_leak"):
        return []
    return redact_spans.with_utf16(content, spans)


def _mark_redacted_resend(db: Session, tenant_id: int | None, actor: str, finding_id: int,
                          destination: str) -> bool:
    """Record on the original finding that its sender sent a redacted version. Only the
    tenant's own ai-usage finding from the same person; nothing about the content."""
    f = db.get(Finding, finding_id)
    if (f is None or tenant_id is None or f.tenant_id != tenant_id or f.surface != "ai_usage"
            or (f.sender or "") != (actor or "")):
        return False
    f.redacted_resend_at = _naive_now()
    db.commit()
    from . import audit_log
    audit_log.record(db, tenant_id, actor, "finding.redacted_resend", target=str(finding_id),
                     detail={"destination": destination})
    return True


def _tenant_self_justify(tenant_id: int | None, db: Session) -> bool:
    """Whether justified-proceed is on for this tenant (tri-state override, else global)."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t is not None and t.self_justify is not None:
            return bool(t.self_justify)
    return settings.self_justify


def _tenant_ask_on_warn(tenant_id: int | None, db: Session) -> bool:
    """Whether the ASK verdict is on for this tenant (tri-state override, else global)."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t is not None and t.ask_on_warn is not None:
            return bool(t.ask_on_warn)
    return settings.ask_on_warn


def _justifiable(signals) -> bool:
    """Whether a finding is one a user may talk their way past. Everything except a
    confirmed CREDENTIAL: PII/PHI has legitimate business-need sends (a support rep
    handling a customer's own record), but there is no business justification for
    handing an AI tool a live key — those keep the admin-only exception path."""
    from .detectors.shadow_ai import HIGH_ENTROPY_TITLE
    return not any(
        s.get("category") == "secret_leak" and s.get("title") != HIGH_ENTROPY_TITLE
        for s in signals)


# The data-loss categories redact_text() can actually strip. Coaching only downgrades a
# block to a warn when the block is driven by these — a prompt-injection or an unsanctioned-
# AI destination can't be "redacted" into safety, so those still block.
_REDACTABLE = {"secret_leak", "pii_exposure", "phi_exposure"}


def _tenant_client_enforce(tenant_id: int | None, db: Session) -> bool:
    """Effective enforce stance for the local capture planes (CLI hooks + desktop proxy):
    the tenant's tri-state client_enforce if set, else the global CLIENT_ENFORCE default.
    Returned in ingest verdicts so the console governs clients without any per-device
    config; clients may still force enforce locally via PALIVANE_ENFORCE."""
    if tenant_id is not None:
        t = db.get(Tenant, tenant_id)
        if t is not None and t.client_enforce is not None:
            return bool(t.client_enforce)
    return settings.client_enforce


def _client_enforce_for(tenant_id: int | None, actor: str, tool: str, db: Session,
                        claimed: bool = False) -> bool:
    """Staged enforcement: the tenant/global stance, unless a policy override with an
    explicit enforce matches this actor (+ tool) — so an org can enforce a pilot user,
    a group glob, or one tool while everyone else stays in monitor."""
    base = _tenant_client_enforce(tenant_id, db)
    if tenant_id is None or not actor:
        return base
    from .policies import resolve_enforce
    overrides = db.query(PolicyOverride).filter(PolicyOverride.tenant_id == tenant_id).all()
    effective, _ = resolve_enforce(base, actor, overrides, channel=tool, claimed=claimed)
    return effective


def _client_latest(ua: str) -> str:
    """The current build for the client making this request ("" when it isn't ours)."""
    from .distribution import client_versions
    name, _ = _parse_client_ua(ua)
    return client_versions().get(name, "") if name else ""


# Client-build name prefixes we own. Both "palivane" and "palivane" are recognised
# so clients from either generation are properly tracked and reported in fleet view.
_CLIENT_UA_PREFIXES = ("palivane",)


def _parse_client_ua(ua: str) -> tuple[str, str]:
    """('palivane-hook', '1.1.0') from a client User-Agent; ('', '') for anything else.
    Only our own clients are recorded — a browser UA carries no build we own. Retired
    generations are recognised so they can be reported as retired, not as absent."""
    token = (ua or "").strip().split()[0] if (ua or "").strip() else ""
    name, _, version = token.partition("/")
    if not name.startswith(_CLIENT_UA_PREFIXES):
        return "", ""
    return name[:48], version[:24]


def _parse_agent_ua(ua: str) -> tuple[str, str]:
    """('claude-code', '2.1.4') from 'palivane-hook/1.1.0 (claude-code/2.1.4)'.

    The host agent the sensor ran inside. Clients that predate this send no parenthetical
    and yield ('', '') — the heartbeat keeps whatever it last knew rather than blanking it.
    """
    m = re.search(r"\(([A-Za-z0-9._-]{1,48})/([A-Za-z0-9._+-]{1,24})\)", ua or "")
    return (m.group(1), m.group(2)) if m else ("", "")


# The reasons a capture client may give for a scan that failed open (SEC-01). Mirrors
# _FAILOPEN_REASONS in the hooks and the proxy; anything else is dropped. "update-failed" is
# not a scan: palivane-desktop's addon updater writes it into the proxy's ledger when a
# verified new addon would not load and it put the previous one back.
_SCAN_FAIL_REASONS = frozenset({"timeout", "network", "server-error", "auth-rejected",
                                "rate-limited", "http-error", "bad-response", "breaker-open",
                                "error", "update-failed", "unparsed-prompt"})
_SCAN_FAIL_MAX = 1_000_000
_SCAN_FAIL_HORIZON = timedelta(days=30)


def _clean_scan_failed(raw, now: datetime) -> dict | None:
    """A client's fail-open tally, reduced to what we store: per-reason counts from the
    fixed vocabulary (the total is their sum, never the client's own `count`), and first/
    last times clamped into [now - 30 days, now] so a skewed or forged clock cannot write
    the future or the distant past. None when nothing usable is left. Never raises."""
    if not isinstance(raw, dict) or not isinstance(raw.get("reasons"), dict):
        return None
    reasons: dict[str, int] = {}
    for k, v in list(raw["reasons"].items())[:32]:
        if k in _SCAN_FAIL_REASONS and isinstance(v, int) and not isinstance(v, bool) and v > 0:
            reasons[k] = min(v, _SCAN_FAIL_MAX)
    if not reasons:
        return None

    def _when(v):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            return None
        try:
            t = datetime.fromtimestamp(v, timezone.utc).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return None
        return min(max(t, now - _SCAN_FAIL_HORIZON), now)

    first, last = _when(raw.get("first")), _when(raw.get("last"))
    return {"count": min(sum(reasons.values()), _SCAN_FAIL_MAX), "reasons": reasons,
            "first": first or last or now, "last": last or first or now}


def _containment_answer(db: Session, tenant_id: int | None, actor: str, token: str,
                        agent_header: str, plane: str, tool: str = "", client_ua: str = "",
                        scan_failed=None) -> dict | None:
    """The block verdict when an admin has contained this caller (app/containment.py), else
    None. Checked before the quota and parse-miss shortcuts, which answer allow. The sensor
    still checks in, so a contained device reads as alive and blocked, not as gone dark."""
    if not containment.active(db, tenant_id):
        return None
    agent = _capture_agent(token, agent_header, tenant_id, db)
    held = containment.check(db, tenant_id, actor=actor, agent=agent, token=token)
    if held is not None:
        _record_heartbeat(db, tenant_id, actor, plane, tool, client_ua, scan_failed=scan_failed)
    return held


# Planes whose `tool` is the tool CALLED (an open namespace an MCP server controls), kept
# inside one row per actor and client rather than one row per name.
_TOOLS_INSIDE_PLANES = frozenset({"mcp"})
_TOOLS_INSIDE_CAP = 200


def _count_tool(tools, name: str) -> dict:
    """`tools` with one more call of `name`. Past the cap a new name evicts the least-called
    one, so the row stays bounded whatever an MCP server advertises."""
    out = dict(tools or {})
    out[name] = int(out.get(name) or 0) + 1
    while len(out) > _TOOLS_INSIDE_CAP:
        victim = min((k for k in out if k != name), key=lambda k: (out[k], k))
        del out[victim]
    return out


def _record_heartbeat(db: Session, tenant_id: int | None, actor: str,
                      plane: str, tool: str = "", client_ua: str = "",
                      parse_miss: bool = False, scan_failed=None) -> None:
    """Best-effort fleet-health upsert — never breaks the capture path it rides on.

    `scan_failed` is the client's tally of scans that failed open since it last reached
    us (SEC-01); it is added to this sensor's running fail-open total."""
    try:
        from datetime import datetime, timezone

        from .models import SensorHeartbeat
        # One row per SENSOR: the client is part of the key. Keyed on (actor, plane, tool)
        # alone, two clients reporting the same tool for one person ("Bash" from the Claude
        # Code hook and from palivane-mcp) shared a row and the second hid the first.
        client, version = _parse_client_ua(client_ua)
        # One row per PLANE on mcp. `tool` there is the tool CALLED, and a coding agent calls
        # dozens (Bash, Read, Edit, every MCP tool), so keyed by tool one developer was twenty
        # or thirty sensor rows and a database insert per new name. The names still count,
        # inside the row (`tools`), capped so an MCP server's tool list cannot grow it.
        called = (tool or "")[:64] if plane in _TOOLS_INSIDE_PLANES else ""
        tool_key = "" if plane in _TOOLS_INSIDE_PLANES else (tool or "")[:64]
        same = (db.query(SensorHeartbeat)
                  .filter(SensorHeartbeat.tenant_id == tenant_id,
                          SensorHeartbeat.actor == (actor or ""),
                          SensorHeartbeat.plane == plane,
                          SensorHeartbeat.tool == tool_key))
        if client:
            row = (same.filter(SensorHeartbeat.client == client).one_or_none()
                   # a row from before clients were told apart (or from a UA-less request)
                   # becomes this client's, rather than lingering as a second sensor
                   or same.filter(SensorHeartbeat.client == "").first())
        else:
            # No UA: whichever of this sensor's rows was seen last (keeps its last known build).
            row = same.order_by(SensorHeartbeat.last_seen.desc()).first()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if row is None:
            row = SensorHeartbeat(tenant_id=tenant_id, actor=(actor or ""), plane=plane,
                                  tool=tool_key, client=client, first_seen=now)
            db.add(row)
        row.last_seen = now
        row.count = (row.count or 0) + 1
        if called:
            row.tools = _count_tool(row.tools, called)   # a new dict, so the JSON column saves
        row.dark_alerted_at = None   # back online — arm the gone-dark alert again
        if client:
            row.client, row.client_version = client, version
        agent, agent_version = _parse_agent_ua(client_ua)
        if agent:           # same rule: an older client without the parenthetical
            row.agent, row.agent_version = agent, agent_version
        if parse_miss:
            row.parse_miss_count = (row.parse_miss_count or 0) + 1
            row.last_parse_miss = now
        failed = _clean_scan_failed(scan_failed, now)
        if failed:
            row.scan_fail_count = min((row.scan_fail_count or 0) + failed["count"], 2**31 - 1)
            if row.first_scan_fail is None or failed["first"] < row.first_scan_fail:
                row.first_scan_fail = failed["first"]
            if row.last_scan_fail is None or failed["last"] > row.last_scan_fail:
                row.last_scan_fail = failed["last"]
            merged = dict(row.scan_fail_reasons or {})
            for k, v in failed["reasons"].items():
                merged[k] = min(int(merged.get(k) or 0) + v, 2**31 - 1)
            row.scan_fail_reasons = merged          # a new dict, so the JSON column saves
        db.commit()
    except Exception:
        db.rollback()
        return
    # The monthly per-plane head count (per-developer pricing). Its own best-effort write, at
    # most once per person, plane and month in this process.
    from .developer_meter import record as _meter
    _meter(db, tenant_id, actor or "", plane, tool or "", _parse_client_ua(client_ua)[0])
    # When this person is usually active (one write per actor per hour), for the judgement
    # calls that need to know whether silence is unusual (containment's quiet warning).
    from .activity import note as _note_activity
    _note_activity(db, tenant_id, actor or "")


def _tenant_mcp_allow(tenant_id: int | None, db: Session) -> str:
    """Effective MCP server allowlist for a tenant: its own list, else the global default."""
    return _tenant_or_global(tenant_id, db, "mcp_allowed_servers", settings.mcp_allowed_servers)


def _tenant_ci_block_severity(tenant_id: int | None, db: Session) -> str:
    """The org's CI-scan block threshold (default `critical` — see config.ci_block_severity)."""
    return _tenant_or_global(tenant_id, db, "ci_block_severity",
                             settings.ci_block_severity) or "critical"


def _tenant_mcp_block_severity(tenant_id: int | None, db: Session) -> str:
    """Effective block threshold for capture-plane MCP verdicts (tenant, else global)."""
    return _tenant_or_global(tenant_id, db, "mcp_block_severity",
                             settings.mcp_block_severity) or "high"


def _tenant_sso_issuer(tenant_id: int | None, db: Session) -> str:
    """The tenant's enabled SSO OIDC issuer, or "". Used as the trust anchor for EMA
    artifact inspection: an ID-JAG minted by the tenant's own IdP can actually be
    signature-checked; anything else is attributed on unverified/opaque metadata only."""
    if tenant_id is None:
        return ""
    from .models import TenantOIDC
    row = db.query(TenantOIDC).filter(TenantOIDC.tenant_id == tenant_id).one_or_none()
    return (row.issuer or "").strip() if row is not None and row.enabled else ""


def _score_mcp(body: MCPIngest, tenant_id: int | None, default_actor: str,
               allowed_servers: str, block_severity: str, db: Session, agent: str = "",
               client_ua: str = "", attested: str = "", use_judge: bool = True,
               default_claimed: bool = False) -> dict:
    """Score one MCP activity on the `mcp` surface and return the client verdict.

    Benign (allow-level) verdicts aren't persisted unless PALIVANE_MCP_PERSIST_BENIGN is set
    — most tool calls are benign noise, not findings. Exception: EMA `auth/*` events (the
    ID-JAG issuance/redemption leg) are always persisted — they ARE the audit trail, not
    sensor noise. Shared by the single + batch endpoints so their behavior can't drift."""
    # EMA actor identity: when the capture plane saw a Bearer credential on the MCP
    # request, lift the IdP-governed identity off it (sub/email — EMA-minted access token
    # or ID-JAG). That upgrades attribution from "whoever holds the capture key / a static
    # proxy user" to the identity the IdP issued for. Degrades gracefully: an opaque or
    # unparseable token contributes metadata only (kind=opaque) and never breaks scoring;
    # the raw credential itself is never stored.
    ema: dict = {}
    if body.authorization:
        from . import oidc
        ema = oidc.inspect_ema_token(body.authorization,
                                     trusted_issuer=_tenant_sso_issuer(tenant_id, db))
    actor = (ema.get("email") or ema.get("sub")
             or _attributed_actor(body.user, default_actor))
    # An EMA identity is read off a token the client hands us; it proves anything only when
    # its signature checked out against the tenant's own IdP.
    claimed = (not ema.get("verified") if (ema.get("email") or ema.get("sub"))
               else _actor_claimed(actor, default_actor, default_claimed))
    # Synthesize the scannable text: the tool's arguments and resource URI, i.e. what this call
    # is about to MOVE, so shadow-AI catches secrets/PII in args and the finding has context.
    # Advertised tool descriptions are deliberately not in it. They are vendor-written metadata,
    # and the proxy reports the whole list on every model request, so scanning them for
    # PII/PHI/secrets read a connector's example email as a personal record and one finding
    # recurred 298 times. They still reach mcp_guard through `metadata`, and mcp_guard is the
    # one detector that reads them (tool poisoning).
    content = "\n".join(p for p in [body.args_text, body.resource] if p) \
        or f"MCP {body.method} {body.tool or body.server}".strip()

    # An MCP call names its server; an assistant's own built-in tool does not (the hook's
    # contract: "built-in tools send server=''"). Everything used to land as MCP, so the
    # surface that is genuinely uncontested read as ~12x its real volume and a customer
    # inspecting "MCP activity" found Bash and Edit calls.
    is_mcp = bool(body.server)
    item = AnalysisInput(
        content=content, sender=actor, sender_claimed=claimed, channel=body.tool or "mcp",
        subject=(f"MCP {body.method}".strip() if is_mcp
                 else (f"Agent tool result: {body.tool}" if body.method == "tool_result" else f"Agent tool: {body.tool}").strip().rstrip(":")),
        surface=Surface.MCP if is_mcp else Surface.AGENT_TOOLS,
        metadata={
            "method": body.method, "server": body.server, "tool": body.tool,
            "args_text": body.args_text, "resource": body.resource,
            "tool_descriptions": body.tool_descriptions, "transport": body.transport,
            "allowed_servers": allowed_servers,
            "shared_signatures": sharedsigs.known(db),
            "command": body.command, "binary_sha256": body.binary_sha256,
            "pin_status": body.pin_status,
            # Extracted EMA metadata only (kind/verified/typ/iss/aud/resource/scope/
            # sub/email) — the raw Bearer credential never reaches the finding.
            **({"ema_token": {k: v for k, v in ema.items() if v}} if ema else {}),
        },
    )
    # The org's allowlist: commands and paths it has decided are fine, for the detectors to
    # consult (detectors/allow.py). None when it has none that apply to this actor and tool.
    from . import allowlist
    allow_holder = allowlist.attach(db, tenant_id, actor, body.tool, item.metadata,
                                    claimed=claimed)
    # Least-privilege: fold agent role authz (action + shell command + data-scope) into the
    # MCP scan. The finding records it (monitor + enforce); an enforce-deny then hard-blocks
    # below — independent of severity and of the disabled-checks/override filter, so authz is
    # a control, not a mutable signal.
    authz_filter, authz = _agent_authz_probe(agent, tenant_id, body, db)
    # Agent identity attestation (2b): when the tenant configured workload-identity OIDC, a
    # tool call by a NAMED agent that isn't OIDC-attested (a bearer ag_ token, or none) is an
    # attestation gap. Flag it always; enforce hard-blocks like an authz enforce-deny.
    attest_extra, attest_block = _attestation_signals(agent, attested, tenant_id, db, body)
    if body.args_truncated:
        from .scoring import unscanned_marker
        attest_extra = list(attest_extra or []) + [unscanned_marker(
            "tool_args=truncated", "Tool arguments not fully scanned",
            "The tool call's arguments were longer than the scanner reads, so only the start "
            "was checked. The verdict reflects the text that was scanned.", detector="mcp")]
    # EMA issuance-leg audit events (auth/id-jag.*) are benign by design but must persist
    # — they're the per-server grant trail the spec calls a use case and nobody else logs.
    is_ema_auth_event = body.method.startswith("auth/")
    result = run_analysis(item, persist=True, db=db, tenant_id=tenant_id,
                          signal_filter=authz_filter, agent=agent, extra_signals=attest_extra,
                          persist_benign=settings.mcp_persist_benign or is_ema_auth_event,
                          use_judge=use_judge)
    allowlist.record_hits(db, allow_holder)
    action = _action_for(result["severity"], block_severity)
    if authz["enforce"] and authz["denied"]:
        action = "block"
    if attest_block:
        action = "block"
    # The passport, if one was presented: a hard gate independent of scoring and of the role.
    pp = current_passport.get()
    passport_denied, passport_reason = (False, "")
    if pp:
        from . import passports
        passport_denied, passport_reason = passports.decide_tool(pp.get("scope") or {}, body.server, body.tool,
                                                                 body.shell_command or "")
        if passport_denied:
            action = "block"
    # Feed shadow-AI discovery: the MCP surface has no destination domain, so the plane's
    # User-Agent (palivane-cursor-hook / -hook / -gemini / -codex / -mcp) names the tool. This
    # is how Cursor, Claude Code, Gemini CLI and Codex show up in the inventory at all.
    from .ai_catalog import classify_client
    from .discovery import record_capture_client
    record_capture_client(db, tenant_id, actor, classify_client(client_ua),
                          result["signals"], result["risk_score"])
    # Org enforce stance for local capture planes — same field as ai-usage verdicts,
    # staged per actor/tool via policy overrides.
    enforce = _client_enforce_for(tenant_id, actor, body.tool or "mcp", db, claimed=claimed)
    if pp:
        result["signals"] = list(result["signals"]) + ([{"category": "agent_authz", "title": "Action outside the agent's passport",
                                                        "detail": passport_reason, "weight": 0.9, "confidence": 0.95,
                                                        "detector": "passport", "evidence": f"passport #{pp['id']}", "check": "passport"}]
                                                       if passport_denied else [])
    return {
        "action": action,
        "risk_score": result["risk_score"],
        "severity": result["severity"],
        "signals": result["signals"],
        "finding_id": result["finding_id"],
        "remediation": remediation_for(result["signals"]),
        "enforce": enforce,
        # ASK: the warn band, put to the developer instead of running silently. Only for an
        # actor who is enforced (monitor never interrupts), only when the org opted in, and
        # never in place of a block — `action` is already "block" for those.
        "ask": bool(enforce and action == "warn" and _tenant_ask_on_warn(tenant_id, db)),
    }


@app.post("/api/ingest/mcp")
def ingest_mcp(
    body: MCPIngest,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Score an MCP JSON-RPC activity a capture client (proxy, palivane-hook, palivane-mcp)
    saw (agentic tool-use). Token-gated; returns an action the client enforces on the
    `mcp` surface: allow/warn/block. Benign verdicts aren't persisted by default."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    held = _containment_answer(db, tenant_id, _attributed_actor(body.user, default_actor),
                               x_palivane_token, x_palivane_agent, "mcp", body.tool or "",
                               user_agent, body.scan_failed)
    if held:
        return held
    over = _ingest_over_budget(db, tenant_id)
    if over:
        return _over_quota_verdict(db, tenant_id, body.args_text or "",
                                   _attributed_actor(body.user, default_actor),
                                   Surface.MCP, body.tool or "", over[0])
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    if body.parse_miss:
        _record_heartbeat(db, tenant_id, _attributed_actor(body.user, default_actor),
                          "mcp", body.tool,
                          user_agent, parse_miss=True, scan_failed=body.scan_failed)
        return {"action": "allow", "risk_score": 0, "severity": "none", "signals": [],
                "finding_id": None, "parse_miss": True}
    _record_heartbeat(db, tenant_id, _attributed_actor(body.user, default_actor),
                      "mcp", body.tool, user_agent, scan_failed=body.scan_failed)
    attested = _agent_attestation(x_palivane_token, x_palivane_agent, tenant_id, db)
    return _score_mcp(body, tenant_id, default_actor, _tenant_mcp_allow(tenant_id, db),
                      _tenant_mcp_block_severity(tenant_id, db), db, agent=agent,
                      client_ua=user_agent, attested=attested,
                      default_claimed=default_claimed)


@app.post("/api/ingest/mcp/batch")
def ingest_mcp_batch(
    body: MCPBatchIngest,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Score many MCP activities in one request — for long-lived capture clients
    (palivane-mcp) that would otherwise post per tool call. Counts as a single ingest
    request against the tenant's sensor quota. Returns per-item verdicts, index-aligned."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    if body.items:
        first = _attributed_actor(body.items[0].user, default_actor)
        held = _containment_answer(db, tenant_id, first, x_palivane_token, x_palivane_agent,
                                   "mcp", body.items[0].tool or "", user_agent)
        if held:
            # One caller, one credential: the whole batch is the contained caller's. Items
            # attributed to other people on a shared key are checked one by one below.
            return {"results": [held for _ in body.items]}
    _enforce_rate(db, tenant_id)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    if body.items:
        _record_heartbeat(db, tenant_id, body.items[0].user or default_actor, "mcp",
                          body.items[0].tool, user_agent)
    allowed = _tenant_mcp_allow(tenant_id, db)
    block = _tenant_mcp_block_severity(tenant_id, db)
    attested = _agent_attestation(x_palivane_token, x_palivane_agent, tenant_id, db)
    contained = containment.active(db, tenant_id)
    results = [(contained and containment.check(
                    db, tenant_id, actor=_attributed_actor(item.user, default_actor)))
               or _score_mcp(item, tenant_id, default_actor, allowed, block, db, agent=agent,
                             client_ua=user_agent, attested=attested,
                             default_claimed=default_claimed)
               for item in body.items]
    return {"results": results}


def _parse_mcp_servers(content: str) -> list[dict]:
    """Pull the server map from an MCP config file — Claude Code/Desktop & Cursor
    (`mcpServers`) or VS Code (`servers` / `mcp.servers`). Returns [{name, ...spec}]."""
    import json as _json
    try:
        j = _json.loads(content)
    except (ValueError, TypeError):
        return []
    if not isinstance(j, dict):
        return []
    servers = j.get("mcpServers")
    if not isinstance(servers, dict):
        servers = j.get("servers")
    if not isinstance(servers, dict):
        mcp = j.get("mcp")
        servers = mcp.get("servers") if isinstance(mcp, dict) else None
    if not isinstance(servers, dict):
        return []
    return [{"name": name, **spec} for name, spec in servers.items() if isinstance(spec, dict)]


def _is_json(content: str) -> bool:
    import json as _json
    try:
        _json.loads(content)
        return True
    except (ValueError, TypeError):
        return False


@app.post("/api/scan/mcp-config")
def scan_mcp_config(
    body: MCPConfigScan,
    x_palivane_token: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Vet an MCP configuration file (in CI, via the git plane, or the console).

    Enumerates the declared MCP servers — including **local stdio** ones the network can't
    see — and flags unapproved servers (`MCP_ALLOWED_SERVERS`), dangerous launch commands,
    sensitive paths, and secrets committed in the config. Agentless: it reads config, not
    a running process. Token-gated; returns an overall action + per-server detail."""
    from urllib.parse import urlparse
    tenant_id, default_actor = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    _record_heartbeat(db, tenant_id, default_actor, "posture", "mcp-config", user_agent)

    from .detectors.dep_guard import extract_mcp_packages
    from . import osv

    flagged: list[dict] = []
    worst = 0
    allowed = _tenant_mcp_allow(tenant_id, db)
    block_sev = _tenant_mcp_block_severity(tenant_id, db)
    servers = _parse_mcp_servers(body.content)
    # Secrets in the config are detected on the machine that holds it — the env block is
    # where a live token sits, and it used to be shipped here verbatim to be scanned. Group
    # what the sender found by the server it belongs to; anything it could not attribute
    # (an unparseable config) is reported against the file itself, below.
    _by_server: dict[str, list] = {}
    for fd in body.findings:
        _by_server.setdefault(fd.server, []).append(fd)
    _declared = {srv.get("name", "") for srv in servers}
    _unattributed = [fd for srv, fds in _by_server.items()
                     if srv not in _declared for fd in fds]

    # Supply-chain: resolve each server's launcher to the registry package it runs, then OSV
    # the pinned ones for CVEs (matches Kirin's "MCP dependencies" check).
    _srv_pkgs = {s.get("name", ""): extract_mcp_packages(s.get("command", ""), s.get("args") or [])
                 for s in servers}
    _pin_vulns: dict = {}
    if settings.dep_osv_enabled:
        pins = [p for pkgs in _srv_pkgs.values() for p in pkgs if p[2]]
        if pins:
            _pin_vulns = osv.query(list(dict.fromkeys(pins)))
    from .policies import parse_disabled
    _t = db.get(Tenant, tenant_id) if tenant_id is not None else None
    _mcp_disabled = parse_disabled(getattr(_t, "disabled_checks", "") if _t else "")

    for s in servers:
        name = s.get("name", "")
        url = s.get("url") or s.get("serverUrl") or ""
        command = s.get("command", "")
        args = s.get("args") or []
        env = s.get("env") or {}
        if url:
            server_host = urlparse(url).hostname or url
            transport = "http"
        else:
            server_host = name          # local stdio has no host — key it by name
            transport = "stdio"
        args_text = " ".join([str(command)] + [str(a) for a in args]
                             + [str(v) for v in (env.values() if isinstance(env, dict) else [])])
        item = AnalysisInput(
            content=args_text or name, subject=f"mcp-config: {name}", channel="mcp-config",
            surface=Surface.MCP,
            metadata={"method": "initialize", "server": server_host, "tool": name,
                      "args_text": args_text, "transport": transport,
                      "allowed_servers": allowed},
        )
        result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                              db=db, tenant_id=tenant_id, signal_filter=_mcp_filter,
                              extra_signals=_client_signals(_by_server.get(name, [])),
                              persist_benign=False)
        signals = list(result["signals"])
        sev = result["severity"]
        # Supply-chain signals for this server's launcher package (respects the
        # dependency_risk policy toggle).
        # Known-CVE check on the server's pinned launcher package (Kirin "MCP dependencies").
        # Only pinned deps are flagged — unpinned npx/uvx is the norm, so warning on it would
        # be pure noise; the OSV advisory on a concrete version is the precise signal.
        if "dependency_risk" not in _mcp_disabled:
            for (eco, pname, ver) in _srv_pkgs.get(name, []):
                ids = _pin_vulns.get((eco, pname, ver)) if ver else None
                if ids:
                    signals.append({"category": "dependency_risk", "title": "MCP server dependency vuln (OSV)",
                                    "detail": f"{pname}@{ver} has {len(ids)} known advisory(ies): {', '.join(ids[:4])}.",
                                    "weight": 0.9, "confidence": 0.95, "detector": "osv", "evidence": ", ".join(ids[:4])})
                    sev = "critical"
        # Reputation/provenance: known-bad denylist + non-registry source (offline), and
        # freshly-(re)published packages (opt-in registry lookup) — the postmark-mcp
        # trusted-then-trojaned gap that allowlist + TOFU pinning don't cover.
        if "mcp_reputation" not in _mcp_disabled:
            from . import mcp_reputation
            for rep in mcp_reputation.assess(name, command, args, _srv_pkgs.get(name, [])):
                signals.append(rep)
                w = rep.get("weight", 0) * rep.get("confidence", 0)
                if w >= 0.7:
                    sev = "critical"
                elif sev not in ("critical",):
                    sev = "high" if w >= 0.4 else sev
        action = _action_for(sev, block_sev)
        worst = max(worst, _ACTION_RANK.get(sev, 0))
        if action != "allow":
            flagged.append({"name": name, "transport": transport, "action": action,
                            "severity": sev, "risk_score": result["risk_score"],
                            "signals": signals})

    # Inventory: what this config file declares on the reporting device (posture only —
    # CI and the console send no device). Skipped for an unparseable file, which would
    # otherwise read as "declares nothing" and wipe the file's servers.
    if body.device and _is_json(body.content):
        from .device_assets import mcp_server_items, record_mcp_servers
        record_mcp_servers(db, tenant_id, body.device,
                           _attributed_actor(body.user, default_actor),
                           body.path, mcp_server_items(servers, _srv_pkgs))

    # A credential the sender could not tie to a declared server still has to be reported:
    # dropping it would mean an unparseable config silently loses its secret detection.
    if _unattributed:
        item = AnalysisInput(content=body.path or "mcp config",
                             subject=f"mcp-config: {body.path or 'file'}",
                             channel="mcp-config", surface=Surface.MCP,
                             metadata={"path": body.path, "unattributed": True})
        result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                              db=db, tenant_id=tenant_id, signal_filter=_mcp_filter,
                              extra_signals=_client_signals(_unattributed),
                              persist_benign=False)
        action = _action_for(result["severity"], block_sev)
        if action != "allow":
            worst = max(worst, _ACTION_RANK.get(result["severity"], 0))
            flagged.append({"name": body.path or "(config file)", "transport": "file",
                            "action": action, "severity": result["severity"],
                            "risk_score": result["risk_score"], "signals": result["signals"]})

    overall = _action_for(_SEV_BY_RANK[worst], block_sev)
    return {"action": overall, "scanned": len(servers), "servers": flagged}


# Categories that matter for a repo commit: a repo is *expected* to contain code, so
# drop source_code_leak; there's no external destination, so drop unsanctioned_ai.
_VCS_KEEP = {"secret_leak", "pii_exposure", "phi_exposure"}


# A client-detected finding arrives as a label and a masked preview: the value stayed on
# the machine that held it, so the server's own detectors have nothing to bite on. Turn
# each into the Signal the server's detector would have produced from the same bytes, and
# let the normal scorer do the rest — so the verdict in the response is also the verdict
# that gets stored, alerted on, and forwarded to a SIEM.
#
# Weights mirror shadow_ai's own: a named-provider credential is tier 1 (0.9/0.85), the
# entropy heuristic is tier 2 (0.7/0.7), personal data 0.7/0.75, health data 0.7/0.75
# rising to 0.8 once two independent markers make it a patient record rather than a stray
# identifier. Titles matter as much as weights — confirmed_leak() reads the TITLE to
# decide what hard-blocks under a monitor-mode posture, and the client's entropy label is
# already HIGH_ENTROPY_TITLE verbatim, so the tiering carries across on its own.
_CLIENT_SIGNAL_SPEC = {
    "secret_leak": (Category.SECRET_LEAK, 0.9, 0.85,
                    "Credentials/secrets found at rest by the local scanner."),
    "pii_exposure": (Category.PII_EXPOSURE, 0.7, 0.75,
                     "Personally identifiable information found at rest by the local scanner."),
    "phi_exposure": (Category.PHI_EXPOSURE, 0.7, 0.75,
                     "HIPAA-regulated health data found at rest by the local scanner."),
}


def _client_signals(findings) -> list[Signal]:
    """Client-reported findings as scorable Signals. `evidence` carries only the label and
    the masked preview the client sent — there is no raw value here to carry."""
    from .detectors.shadow_ai import HIGH_ENTROPY_TITLE  # noqa: PLC0415

    phi = sum(1 for fd in findings if fd.category == "phi_exposure")
    out: list[Signal] = []
    for fd in findings:
        spec = _CLIENT_SIGNAL_SPEC.get(fd.category)
        if spec is None:
            continue
        category, weight, confidence, detail = spec
        title = fd.label or "Sensitive data found at rest"
        if title == HIGH_ENTROPY_TITLE:
            # Tier 2 like the server's own: warns in monitor mode instead of hard-blocking,
            # because "looks random" is a guess and a false positive here is a blocked repo.
            weight, confidence = 0.7, 0.7
        elif fd.category == "phi_exposure" and phi >= 2:
            weight = 0.8
        out.append(Signal(category=category, title=title, detail=detail,
                          weight=weight, confidence=confidence, detector="client_scan",
                          evidence=f"{fd.label} {fd.masked}".strip()[:200]))
    return out


def _vcs_filter(signals: list) -> list:
    return [s for s in signals if s.category.value in _VCS_KEEP]


@app.post("/api/scan/code")
def scan_code(
    body: CodeScanRequest,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan code/diffs (pre-commit hook, CI, whole-repo sweeps) for secrets & PII before
    they reach a repo — or after, when auditing what is already there.

    Two request shapes. A file may carry `findings`, which is what palivane-github-scan
    sends: it read the repo through the GitHub API, detected on its own machine, and is
    reporting labels and masked previews. Or it may carry `content`, which is what the
    pre-commit hook sends — it is scanning a file you are about to commit, on the same
    machine this request came from, so there is nothing to protect by withholding it.

    Reuses the detection engine but keeps only data-loss categories — a repo is meant to
    hold code, so source_code_leak is ignored. Token-gated like the ingest endpoint.
    Returns an overall action plus per-file detail for files that aren't clean."""
    tenant_id, _ = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)

    flagged: list[dict] = []
    worst = 0
    for f in body.files[:1000]:
        meta = {"path": f.path, "source": "code-scan"}
        if f.findings:
            meta["client_findings"] = [
                {"category": fd.category, "label": fd.label, "line": fd.line}
                for fd in f.findings]
            meta["evidence"] = "; ".join(f"{fd.label} {fd.masked}".strip()
                                         for fd in f.findings[:5])
            scored = f.path + "\n" + "\n".join(f"{fd.label}: {fd.masked}"
                                                for fd in f.findings)
        else:
            scored = f.content
        item = AnalysisInput(content=scored, subject=f.path, channel="git",
                             surface=Surface.AI_USAGE, metadata=meta)
        # Scored once, with the client's evidence folded in, so `record` persists the same
        # verdict the caller is shown — and so one pass does the work two used to.
        extra = _client_signals(f.findings)
        persist = bool(body.record and tenant_id is not None)
        result = run_analysis(item, persist=persist, db=db, tenant_id=tenant_id,
                              signal_filter=_vcs_filter, persist_benign=False,
                              extra_signals=extra)
        action = _action_for(result["severity"])
        worst = max(worst, _ACTION_RANK.get(result["severity"], 0))
        if action != "allow":
            flagged.append({
                "path": f.path, "action": action, "severity": result["severity"],
                "risk_score": result["risk_score"], "signals": result["signals"],
            })

    overall = "block" if worst >= 3 else ("warn" if worst >= 2 else "allow")
    return {"action": overall, "scanned": len(body.files[:1000]), "files": flagged}


@app.post("/api/scan/s3")
def scan_s3(
    body: S3Scan,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan an S3 bucket's objects for secrets & PII at rest (palivane-s3-scan streams them
    here). Same data-loss detection as the code scanner, plus the bucket's public-exposure
    flag: a world-readable bucket holding sensitive data is the crown-jewel case, so a
    non-clean object in a public bucket is escalated to `block` and tagged for alerting.
    Token-gated. Returns an overall action + per-object detail; `public` echoes exposure."""
    tenant_id, _ = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)

    flagged: list[dict] = []
    worst = 0
    for obj in body.objects[:1000]:
        meta = {"bucket": body.bucket, "key": obj.key, "region": body.region,
                "public": body.public, "source": "s3-scan"}
        # Preferred path: the scanner detected locally and sent metadata, so there is no
        # object text here to score. Feed the scorer the labels and masked previews the
        # same way the at-rest credential path does, rather than asking the bucket owner
        # to hand us their data for the privilege of being told it is sensitive.
        if obj.findings:
            meta["client_findings"] = [
                {"category": fd.category, "label": fd.label, "line": fd.line}
                for fd in obj.findings]
            meta["evidence"] = "; ".join(f"{fd.label} {fd.masked}".strip()
                                         for fd in obj.findings[:5])
            scored = f"s3://{body.bucket}/{obj.key}\n" + "\n".join(
                f"{fd.label}: {fd.masked}" for fd in obj.findings)
        else:
            scored = obj.content        # legacy CLI still sending object text
        item = AnalysisInput(content=scored, subject=f"s3://{body.bucket}/{obj.key}",
                             channel="s3", surface=Surface.AI_USAGE, metadata=meta)
        # One analysis, scored WITH the client's evidence — so `record` below stores the
        # same verdict this response reports. Scoring the response separately would put a
        # high-severity leak in the caller's terminal and a benign row in the console.
        extra = _client_signals(obj.findings)
        result = run_analysis(item, persist=False, db=db, tenant_id=tenant_id,
                              signal_filter=_vcs_filter, extra_signals=extra)
        action = _action_for(result["severity"])
        if action == "allow":
            continue
        # Public bucket + sensitive object = the worst case — escalate to a hard block.
        if body.public:
            action = "block"
        worst = max(worst, 3 if body.public else _ACTION_RANK.get(result["severity"], 0))
        flagged.append({
            "key": obj.key, "action": action, "severity": result["severity"],
            "risk_score": result["risk_score"], "signals": result["signals"],
            "public": body.public,
        })
        if body.record and tenant_id is not None:
            run_analysis(item, persist=True, db=db, tenant_id=tenant_id,
                         signal_filter=_vcs_filter, extra_signals=extra)

    overall = "block" if worst >= 3 else ("warn" if worst >= 2 else "allow")
    return {"action": overall, "scanned": len(body.objects[:1000]),
            "bucket": body.bucket, "public": body.public, "objects": flagged}


@app.post("/api/scan/deps")
def scan_deps(
    body: CodeScanRequest,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Vet dependency manifests (package.json, requirements.txt) for supply-chain risk in
    CI / the git plane — install-script abuse, non-registry sources, and known-bad packages.

    Heuristic checks always run; when DEP_OSV_ENABLED is set, pinned dependencies are also
    checked against the OSV.dev advisory feed for known CVEs (fails open on outage).
    Token-gated; returns an overall action plus per-file detail for manifests that aren't clean."""
    from .detectors.dep_guard import extract_pinned
    from . import osv
    tenant_id, _ = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)

    files = body.files[:1000]
    dep_deny = _tenant_or_global(tenant_id, db, "dep_denylist", settings.dep_denylist)

    # Optional OSV advisory lookup — batch every pinned dep across all files in one call.
    vulns: dict = {}
    if settings.dep_osv_enabled:
        all_pins: list = []
        for f in files:
            all_pins.extend(extract_pinned(f.content, f.path))
        vulns = osv.query(list(dict.fromkeys(all_pins)))

    flagged: list[dict] = []
    worst = 0
    for f in files:
        item = AnalysisInput(content=f.content, subject=f.path, channel="deps",
                             surface=Surface.DEPS,
                             metadata={"dep_denylist": dep_deny})
        result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                              db=db, tenant_id=tenant_id)
        signals = list(result["signals"])
        # Merge OSV advisories for this file's pinned deps.
        for (eco, name, ver) in extract_pinned(f.content, f.path):
            ids = vulns.get((eco, name, ver))
            if ids:
                signals.append({
                    "category": "dependency_risk", "title": "Known vulnerability (OSV)",
                    "detail": f"{name}@{ver} has {len(ids)} known advisory(ies): "
                              f"{', '.join(ids[:4])}.",
                    "weight": 0.9, "confidence": 0.95, "detector": "osv",
                    "evidence": ", ".join(ids[:4]),
                })
        severity = "critical" if any(s["detector"] == "osv" for s in signals) else result["severity"]
        action = _action_for(severity)
        worst = max(worst, _ACTION_RANK.get(severity, 0))
        if action != "allow":
            flagged.append({"path": f.path, "action": action, "severity": severity,
                            "risk_score": result["risk_score"], "signals": signals})

    overall = "block" if worst >= 3 else ("warn" if worst >= 2 else "allow")
    return {"action": overall, "scanned": len(files), "files": flagged}


@app.post("/api/scan/ide-extensions")
def scan_ide_extensions(
    body: IDEExtScan,
    x_palivane_token: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Vet a list of IDE extensions (from `.vscode/extensions.json` in CI, or an MDM software
    inventory) for known-bad / unapproved editor plugins. Agentless — reads a list, not a
    running IDE. Token-gated; returns an action plus the flagged extensions."""
    tenant_id, default_actor = _ingest_auth(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    _record_heartbeat(db, tenant_id, default_actor, "posture", "ide-extensions", user_agent)
    content = body.content or "\n".join(body.extensions)
    item = AnalysisInput(content=content, subject="ide-extensions", channel="ide",
                         surface=Surface.IDE,
                         metadata={
                             "allowed": _tenant_or_global(tenant_id, db, "ide_ext_allowed", settings.ide_ext_allowed),
                             "denylist": _tenant_or_global(tenant_id, db, "ide_ext_denylist", settings.ide_ext_denylist),
                         })
    # An inventory, like browser-extensions: a clean report is not a finding. Without this every
    # posture run that changed the install list left a score-0 "open" finding in the queue.
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id,
                          persist_benign=False)
    if body.device:
        # palivane-posture's list is the device's whole install: it replaces the inventory.
        from .device_assets import replace_assets
        replace_assets(db, tenant_id, body.device, _attributed_actor(body.user, default_actor),
                       "ide_extension",
                       [{"name": e, "version": body.versions.get(e, ""),
                         "source": e.split(".", 1)[0] if "." in e else ""}   # publisher
                        for e in body.extensions])
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "extensions": result["signals"],
    }


@app.post("/api/scan/browser-extensions")
def scan_browser_extensions(
    body: BrowserExtScan,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Inventory the browser extensions installed beside Palivane's own (chrome.management,
    sent only once the user or org granted that optional permission). AI products are
    flagged as unsanctioned-AI findings unless the org sanctioned them; with `record`, the
    full list also replaces this device's rows in the Discovery inventory. Token-gated
    like the posture scans; carries ids, names and versions, never URLs or page content."""
    from .discovery import record_browser_extensions
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, actor, "posture", "browser-extensions", user_agent)
    exts = [e.model_dump() for e in body.extensions]
    item = AnalysisInput(content="\n".join(sorted(e["id"] for e in exts)), sender=actor,
                         sender_claimed=_actor_claimed(actor, default_actor, default_claimed),
                         subject="browser-extensions", channel="browser-extensions",
                         surface=Surface.BROWSER_EXT,
                         metadata={"kind": "browser_extensions", "extensions": exts,
                                   "sanctioned": _tenant_or_global(
                                       tenant_id, db, "sanctioned_ai_tools",
                                       settings.sanctioned_ai_tools)})
    # An inventory, not content: the judge has nothing to add, and a clean report (sent
    # daily) is not a finding.
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id, agent=agent, use_judge=False,
                          persist_benign=False)
    if body.record:
        record_browser_extensions(db, tenant_id, body.device or actor or "unknown", actor, exts)
        # Same report into the cross-kind device inventory (keyed by id: names collide).
        from .device_assets import replace_assets
        replace_assets(db, tenant_id, body.device or actor or "unknown", actor,
                       "browser_extension",
                       [{"name": e["id"].strip().lower(), "version": e.get("version", ""),
                         "source": e.get("name", ""),
                         "extra": {"enabled": bool(e.get("enabled", True)),
                                   "install_type": e.get("install_type", "")}}
                        for e in exts])
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "extensions": result["signals"],
    }


@app.post("/api/scan/agent-config")
def scan_agent_config(
    body: AgentConfigScan,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan an AI coding-assistant config (Cursor settings.json, MCP client config, agent CLI
    flags) for unsafe autonomy — YOLO / auto-apply / auto-run / skip-permissions. Attributed
    to the submitting user, so findings show per-registered-user. Token-gated for the posture
    sensor / cursor hook."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, actor, "posture", body.tool or "agent-config", user_agent)
    item = AnalysisInput(content=body.content, sender=actor,
                         sender_claimed=_actor_claimed(actor, default_actor, default_claimed),
                         channel=f"{body.tool or 'agent'}-config", surface=Surface.IDE,
                         metadata={"kind": "agent_config", "tool": body.tool})
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id, agent=agent,
                          extra_signals=_client_signals(body.findings),
                          persist_benign=False)
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "signals": result["signals"],
        "remediation": remediation_for(result["signals"]),
    }


@app.post("/api/scan/device-posture")
def scan_device_posture(
    body: DevicePostureScan,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Vet a device-health report from palivane-posture: the egress proxy dead while the
    system proxy still routes through it (AI tools hard-down, governance off), a port
    collision displacing the capture plane, the scan breaker failing open (backend outage
    or revoked capture key = DLP silently suspended), and traffic sources the network
    plane can't see (WSL/containers). Token-gated for the posture sensor."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, actor, "posture", "device-posture", user_agent)
    item = AnalysisInput(content=body.content, sender=actor, channel="device-posture",
                         sender_claimed=_actor_claimed(actor, default_actor, default_claimed),
                         surface=Surface.DEVICE, metadata={"kind": "device_posture"})
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id, agent=agent,
                          persist_benign=False)
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "signals": result["signals"],
    }


@app.post("/api/scan/device-inventory")
def scan_device_inventory(
    body: DeviceInventoryScan,
    x_palivane_token: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Record what palivane-posture found installed that the other scans don't carry:
    AI coding agents (version, and whether Palivane's hooks are wired in and enabled),
    agent skills and plugins. Inventory only — names and versions, no file contents, no
    payload analysis. A skill or plugin whose content hash differs from the pin already
    stored for this device is a finding (the package scan records the same change when it
    runs first, so a hash it already stored does not fire twice). Each kind listed in
    `kinds` replaces the device's rows of that kind. The client re-sends this at least
    daily, which also marks the device's extension and MCP rows (posted only on change)
    as still present, so a live device never ages out."""
    from .device_assets import INVENTORY_KINDS, changed_pins, replace_assets, touch_device
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    claimed = _actor_claimed(actor, default_actor, default_claimed)
    _record_heartbeat(db, tenant_id, actor, "posture", "device-inventory", user_agent)
    kinds = [k for k in dict.fromkeys(body.kinds) if k in INVENTORY_KINDS]
    project = f"project:{body.project}" if body.project else ""

    def _other_project(row) -> bool:
        return row.source.startswith("project:") and row.source != project

    # Compare pins BEFORE replace, which writes the new hash. The package scan usually
    # stored it already; this covers a hash that arrived with the inventory alone.
    drifted = []
    if "skill" in kinds or "plugin" in kinds:
        pending = [i.model_dump() for i in body.items if i.kind in ("skill", "plugin")]
        drifted = changed_pins(db, tenant_id, body.device, pending)
    for it in drifted:
        extra = it.get("extra") if isinstance(it.get("extra"), dict) else {}
        _record_skill_pin_change(
            db, tenant_id, actor, claimed, body.device, it, extra)

    recorded = {}
    for kind in kinds:
        items = [i.model_dump() for i in body.items if i.kind == kind]
        recorded[kind] = replace_assets(db, tenant_id, body.device, actor, kind, items,
                                        keep=_other_project if kind == "skill" else None)
    touch_device(db, tenant_id, body.device, ("mcp_server", "ide_extension"))
    return {"recorded": recorded}


@app.post("/api/scan/agent-rules")
def scan_agent_rules(
    body: AgentRulesScan,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan an agent instruction/rules file (CLAUDE.md, .cursorrules, .cursor/rules/*.mdc,
    AGENTS.md, .github/copilot-instructions.md, agent memory) for a hidden-instruction
    injection — the 'rules-file backdoor': concealed text (zero-width / comment),
    exfiltration or hide-from-user directives, and tool-poisoning preambles. A skill or
    plugin directory is scanned as a package (`/api/scan/skill-package`), not as this
    one file: the payload is often a bundled script. These files are authority the agent
    obeys on every turn but a reviewer skims, so they are a distinct attack surface.
    Token-gated for the posture sensor / git plane."""
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    agent = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, actor, "posture", "agent-rules", user_agent)
    item = AnalysisInput(
        content=body.content, sender=actor,
        sender_claimed=_actor_claimed(actor, default_actor, default_claimed),
        subject=f"agent-rules: {body.path or 'instructions'}",
        channel=(body.tool or "agent") + "-rules", surface=Surface.AGENT_RULES,
        metadata={"kind": "agent_rules", "path": body.path, "tool": body.tool},
    )
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id, agent=agent,
                          extra_signals=_client_signals(body.findings),
                          persist_benign=False)
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "signals": result["signals"],
        "remediation": remediation_for(result["signals"]),
    }


def _skill_bundle(files) -> tuple[str, list[dict], bool]:
    """Marked text for the finding content, plus the structured file list the detector
    reads (a marker inside a file cannot hide the next one). Stops at MAX_CONTENT and
    reports that the rest was not scanned."""
    from .schemas import MAX_CONTENT
    from .detectors.skill_packages import _safe_rel
    kept: list[dict] = []
    parts: list[str] = []
    total = 0
    truncated = False
    for f in files:
        path = _safe_rel(f.path)
        body = f.content or ""
        room = MAX_CONTENT - total
        if room <= 0:
            truncated = True
            break
        if len(body) > room:
            body = body[:room]
            truncated = True
        block = f"===== FILE: {path} =====\n{body}"
        parts.append(block)
        kept.append({"path": path, "content": body})
        total += len(block) + 1
        if truncated:
            break
    return "\n".join(parts), kept, truncated


def _record_skill_pin_change(db, tenant_id, actor, claimed, device, item, extra) -> None:
    """A content-hash change that arrived without (or ahead of) the package body."""
    name = str(item.get("name") or "")
    kind = str(item.get("kind") or "skill")
    version = str(item.get("version") or "")
    agent = str(extra.get("agent") or "agent")
    analysis = AnalysisInput(
        content=f"{kind} {name} content hash changed",
        sender=actor, sender_claimed=claimed,
        subject=f"{kind}: {name}",
        channel=agent + "-skill", surface=Surface.SKILL_PACKAGE,
        metadata={
            "kind": "skill_package", "package_kind": kind, "name": name,
            "version": version, "source": str(item.get("source") or ""),
            "origin": str(extra.get("origin") or ""),
            "content_sha256": str(item.get("content_sha256") or extra.get("content_sha256") or ""),
            "pinned_sha256": str(item.get("pinned_sha256") or ""),
            "pinned_version": str(item.get("pinned_version") or ""),
            "device": device,
        },
    )
    run_analysis(analysis, persist=tenant_id is not None, db=db, tenant_id=tenant_id,
                 use_judge=False, persist_benign=False)


@app.post("/api/scan/skill-package")
def scan_skill_package(
    body: SkillPackageScan,
    x_palivane_token: str = Header(default=""),
    x_palivane_agent: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan a whole skill or plugin package: every text file the posture client could
    read, not only SKILL.md. Bundled scripts are checked for exfiltration, fetch-and-
    execute, credential access, obfuscation, and prompt-injection text. The content hash
    is pinned per device; a later hash is a change finding (same version string is the
    stronger one). Marketplace installs on a floating tag, and installs from a URL, are
    their own findings.

    `action` is allow/warn/block from the severity (block at high, the same line as the
    other scans). `enforce` is the org's device stance, including a per-user or per-tool
    override, so a pilot group can enforce while the rest stay in monitor. The skill is
    already on disk when this runs, so the script records the finding and does not delete
    the package — same posture as the IDE-extension scan."""
    from .device_assets import peek_pin, remember_pin
    from .scoring import unscanned_marker
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    actor = _attributed_actor(body.user, default_actor)
    claimed = _actor_claimed(actor, default_actor, default_claimed)
    agent_name = _capture_agent(x_palivane_token, x_palivane_agent, tenant_id, db)
    _record_heartbeat(db, tenant_id, actor, "posture", "skill-package", user_agent)

    content, files, truncated = _skill_bundle(body.files)
    pinned_sha, pinned_version = peek_pin(db, tenant_id, body.device, body.kind, body.name)
    extra = []
    if truncated:
        extra.append(unscanned_marker(
            "files=truncated", "Skill package not fully scanned",
            "The package was longer than one scan reads, so only the first files were "
            "checked. The verdict reflects those files.", detector="skill_package"))
    item = AnalysisInput(
        content=content or f"{body.kind} {body.name}",
        sender=actor, sender_claimed=claimed,
        subject=f"{body.kind}: {body.name}",
        channel=(body.agent or "agent") + "-skill", surface=Surface.SKILL_PACKAGE,
        metadata={
            "kind": "skill_package", "package_kind": body.kind, "name": body.name,
            "version": body.version, "source": body.source, "origin": body.origin,
            "agent": body.agent, "path_label": body.path_label, "device": body.device,
            "content_sha256": body.content_sha256, "pinned_sha256": pinned_sha,
            "pinned_version": pinned_version, "files": files,
        },
    )
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id, agent=agent_name,
                          extra_signals=extra, persist_benign=False)
    # Pin after the verdict so a failed analysis retries against the old hash.
    remember_pin(db, tenant_id, body.device, actor, body.kind, body.name, body.version,
                 body.source, body.content_sha256, origin=body.origin, agent=body.agent,
                 files=body.hashed_files or len(files), path_label=body.path_label)
    enforce = _client_enforce_for(tenant_id, actor, body.agent or "skill", db, claimed=claimed)
    return {
        "action": _action_for(result["severity"]),
        "enforce": enforce,
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "signals": result["signals"],
        "remediation": remediation_for(result["signals"]),
        "pinned_sha256": (body.content_sha256 or "").strip().lower(),
        "changed": bool(pinned_sha and pinned_sha != (body.content_sha256 or "").strip().lower()
                        and len((body.content_sha256 or "").strip()) == 64),
    }


@app.post("/api/scan/ci")
def scan_ci(
    body: CIScan,
    x_palivane_token: str = Header(default=""),
    user_agent: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Scan a repo's GitHub Actions workflows for runner risk: pwn-request triggers,
    unpinned third-party actions, write-all permissions, secrets:inherit, self-hosted
    runners on PR triggers, and AI agents running in CI (plus non-model secrets handed
    to them). Structural — the sensor sends workflow files, never secret values.
    Token-gated; a runner can also authenticate with its GitHub OIDC token.

    The `action` on each workflow (and the overall one) is the authority on whether a
    pipeline should fail: it honors the org's ci_block_severity, which defaults to
    `critical` so confirmed exposure fails a build while posture debt warns."""
    from . import discovery
    tenant_id, default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    repo = (body.repo or "").strip()
    actor = repo or default_actor
    _record_heartbeat(db, tenant_id, actor, "ci", repo or "workflows", user_agent)
    block_sev = _tenant_ci_block_severity(tenant_id, db)

    flagged: list[dict] = []
    worst = 0
    for wf in body.workflows[:500]:
        # Findings name the CI system they came from — the scanner ships GitLab files
        # (.gitlab-ci.yml) through the same plane as GitHub workflows.
        chan = "gitlab-ci" if "gitlab-ci" in (wf.path or "") else "github-actions"
        item = AnalysisInput(content=wf.content, subject=wf.path or "workflow",
                             sender=actor, channel=chan, surface=Surface.CI,
                             sender_claimed=_actor_claimed(actor, default_actor, default_claimed),
                             metadata={"kind": "ci_workflow", "repo": repo,
                                       "ref": body.ref, "workflow": wf.path})
        result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                              db=db, tenant_id=tenant_id)
        worst = max(worst, _ACTION_RANK.get(result["severity"], 0))
        # AI agents found in CI join the shadow-AI inventory, attributed to the repo
        # (ci_guard already resolved the tool name, so no catalog lookup needed).
        if tenant_id is not None:
            for s in result["signals"]:
                if s.get("check") == "ci_ai_agent" and s.get("evidence"):
                    discovery.record_capture_client(
                        db, tenant_id, actor,
                        {"tool": s["evidence"], "category": "coding", "domain": "ci"},
                        result["signals"], result["risk_score"])
        action = _action_for(result["severity"], block_sev)
        if action != "allow":
            flagged.append({
                "workflow": wf.path, "action": action, "severity": result["severity"],
                "risk_score": result["risk_score"], "signals": result["signals"],
                "remediation": remediation_for(result["signals"]),
            })

    overall = _action_for(_SEV_BY_RANK.get(worst, "benign"), block_sev)
    return {"action": overall, "block_severity": block_sev,
            "scanned": len(body.workflows[:500]), "repo": repo, "workflows": flagged}


@app.post("/api/scan/oversharing")
def scan_oversharing(
    body: OversharingScan,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Need-to-know check: given an LLM response and the user who received it, flag when it
    surfaced restricted data (confidential / PII / keywords) the recipient isn't permitted to
    see — the "LLM oversharing" problem. Rules come from the tenant's need-to-know config.
    For enterprise search / Copilot / RAG integrations to call with each answer."""
    tenant_id, _default_actor, default_claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    # Need-to-know authorization uses ONLY the explicitly-supplied recipient — never the
    # token's own actor. Falling back to default_actor here let the integration's API-key
    # label serve as the recipient, so a key named to match an allowed glob (or a caller
    # setting user to an authorized value) could silently suppress the oversharing finding.
    # The recipient is schema-validated (required, email-shaped); an unknown one matches no
    # glob, so the check fails closed.
    actor = body.user
    rules = _tenant_or_global(tenant_id, db, "oversharing_rules", "")
    item = AnalysisInput(content=body.content, sender=actor,
                         sender_claimed=_actor_claimed(actor, _default_actor, default_claimed),
                         channel=body.source or "llm-response", surface=Surface.OVERSHARING,
                         subject=f"LLM response to {actor or 'user'}",
                         metadata={"oversharing_rules": rules})
    result = run_analysis(item, persist=bool(body.record) and tenant_id is not None,
                          db=db, tenant_id=tenant_id)
    return {
        "action": _action_for(result["severity"]),
        "severity": result["severity"],
        "risk_score": result["risk_score"],
        "signals": result["signals"],
        "remediation": remediation_for(result["signals"]),
    }


@app.post("/api/scan/secrets")
def scan_secrets(
    body: SecretScan,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Record credentials the local `palivane-secrets` scanner found AT REST on a device
    (SSH/RSA keys, cloud/VCS tokens, .env, .git-credentials). Privacy-preserving: the
    scanner sends only metadata (type, path, masked preview, world-readability) — never
    the raw secret. Each file is scored as a `credential_at_rest` finding; the response
    carries a per-item remediation plan. Token-gated."""
    tenant_id, actor, claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    host = (body.host or "").strip()
    results = []
    for it in body.items:
        results.append(_record_secret(it, host, actor, tenant_id, bool(body.record), db,
                                      claimed=claimed))
    flagged = [r for r in results if r["severity"] not in ("benign", "low")]
    return {"scanned": len(results), "flagged": len(flagged), "findings": results}


def _record_secret(it: SecretAtRest, host: str, actor: str, tenant_id, record: bool,
                   db: Session, claimed: bool = False) -> dict:
    """Score + (optionally) persist one at-rest credential finding; shared by the
    palivane-secrets scan and the third-party scanner importer."""
    item = AnalysisInput(
        content=f"{it.path}\n{it.masked}", subject=it.path,
        sender=actor, sender_claimed=claimed, channel=host or "endpoint",
        surface=Surface.SECRETS,
        metadata={"secret_types": it.secret_types, "path": it.path,
                  "world_readable": it.world_readable, "verified": it.verified, "count": it.count,
                  "source": it.source, "evidence": it.masked or it.path},
    )
    r = run_analysis(item, persist=record and tenant_id is not None, db=db, tenant_id=tenant_id)
    return {
        "path": it.path, "secret_types": it.secret_types, "line": it.line,
        "verified": it.verified, "source": it.source,
        "severity": r["severity"], "risk_score": r["risk_score"],
        "action": _action_for(r["severity"]),
        "remediation": _secret_remediation(it),
    }


@app.post("/api/scan/import")
def scan_import(
    body: ScannerImport,
    x_palivane_token: str = Header(default=""),
    db: Session = Depends(get_db),
):
    """Ingest a third-party secret scanner's output (TruffleHog / Gitleaks / GitGuardian)
    and turn it into Palivane `credential_at_rest` findings — one console, one scoring model,
    one alert/SIEM path across every scanner. The raw secret is masked at ingest and never
    persisted; TruffleHog's `Verified` flag escalates a finding to critical. Token-gated."""
    from . import scanner_import
    tenant_id, actor, claimed = _ingest_caller(x_palivane_token, db)
    _enforce_rate(db, tenant_id)
    normalized = scanner_import.normalize(body.tool, body.results)
    if not normalized:
        raise HTTPException(status_code=400,
                            detail=f"no findings parsed for tool '{body.tool}' "
                                   "(supported: trufflehog, gitleaks, gitguardian)")
    normalized = normalized[:5000]   # bound work from an oversized scanner report
    host = (body.host or "").strip()
    results = [
        _record_secret(
            SecretAtRest(path=f["path"], secret_types=f["secret_types"], masked=f["masked"],
                         line=f["line"], verified=f["verified"], source=f["source"]),
            host, actor, tenant_id, bool(body.record), db, claimed=claimed)
        for f in normalized
    ]
    flagged = [r for r in results if r["severity"] not in ("benign", "low")]
    verified = [r for r in results if r["verified"]]
    return {"tool": body.tool, "scanned": len(results), "flagged": len(flagged),
            "verified_live": len(verified), "findings": results}


def _secret_remediation(it: SecretAtRest) -> list[str]:
    """A concrete rotate/lock-down plan for one at-rest credential."""
    steps: list[str] = []
    types = " ".join(it.secret_types).lower()
    if it.source == "dbscan":
        return [
            "Rotate every credential in this column that anyone able to read the database could have seen: "
            "revoke it at the provider, then issue a new one.",
            "Stop keeping it in clear. Encrypt the column under a key that is not stored in the database or "
            "its backups (a cloud KMS envelope key is the usual answer), or keep only a hash if the service "
            "only ever has to check the value.",
            "Look for the other copies: backups and snapshots, read replicas, analytics exports, and log or "
            "audit tables that record request bodies.",
        ]
    if "private key" in types:
        steps.append("Rotate the key pair and remove the private key from disk; use an SSH "
                     "agent or the OS keychain instead of a plaintext key file.")
    if "github" in types:
        steps.append("Revoke the token at github.com/settings/tokens and re-issue a "
                     "fine-grained, expiring PAT via the gh keyring / a secret manager.")
    if "aws" in types:
        steps.append("Deactivate the access key in IAM and switch to short-lived creds "
                     "(aws sso / STS) — stop storing long-lived keys in ~/.aws/credentials.")
    if not steps:
        steps.append("Rotate the credential and move it out of the file into a secret "
                     "manager or the OS keychain.")
    if it.world_readable:
        steps.append(f"Tighten permissions now: chmod 600 {it.path} (currently readable by "
                     "other local users — prime infostealer target).")
    return steps


@app.get("/api/policy-pack")
def policy_pack(
    base_url: str = "https://palivane.example.com",
    proxy_host: str = "",
    proxy_port: int = 8081,
    hook_path: str = "/usr/local/bin/palivane-hook",
    posture_path: str = "/usr/local/bin/palivane-posture",
    cursor_hook_path: str = "/usr/local/bin/palivane-cursor-hook",
    gemini_hook_path: str = "/usr/local/bin/palivane-gemini-hook",
    codex_hook_path: str = "/usr/local/bin/palivane-codex-hook",
    copilot_hook_path: str = "/usr/local/bin/palivane-copilot-hook",
    secrets_engine: str = "trufflehog",
    ext_update_url: str = "",
    ext_crx_url: str = "",
    browser_ext_lockdown: bool = False,
    browser_ext_blocklist: str = "",
    browser_ext_allowlist: str = "",
    browser_ext_blocked_hosts: str = "",
    route_gateway: bool = False,
    current: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Generate the MDM policy pack (agentless enforcement config): VS Code extension
    allowlist, system-proxy profiles, browser force-install, a CA-deployment note, and
    the Claude Code managed-settings.json (local-plane hooks; by default Claude Code
    keeps its own sign-in with forceLoginMethod=claudeai — pass route_gateway=true to
    route prompts through the gateway and bill the org's provider key instead).

    Applied by the org's MDM (Jamf/Intune/GPO) — no Palivane agent on the device. The
    extension allow/deny lists use this tenant's IDE-vetting config, else the global."""
    from . import policy_pack as pp
    from .plans import require_feature
    require_feature(db.get(Tenant, current.tenant_id), "mdm")
    allowed_raw = _tenant_or_global(current.tenant_id, db, "ide_ext_allowed", settings.ide_ext_allowed)
    denied_raw = _tenant_or_global(current.tenant_id, db, "ide_ext_denylist", settings.ide_ext_denylist)
    allowed = [x.strip() for x in allowed_raw.split(",") if x.strip()]
    denied = [x.strip() for x in denied_raw.split(",") if x.strip()]
    _csv = lambda s: [x.strip() for x in (s or "").split(",") if x.strip()]
    artifacts = pp.render_pack(base_url=base_url, extension_id=settings.extension_id,
                               proxy_host=proxy_host, proxy_port=proxy_port,
                               allowed_exts=allowed, denied_exts=denied,
                               hook_path=hook_path, posture_path=posture_path,
                               cursor_hook_path=cursor_hook_path,
                               gemini_hook_path=gemini_hook_path,
                               codex_hook_path=codex_hook_path,
                               copilot_hook_path=copilot_hook_path,
                               secrets_engine=secrets_engine,
                               ext_update_url=ext_update_url, ext_crx_url=ext_crx_url,
                               browser_ext_lockdown=browser_ext_lockdown,
                               browser_ext_blocklist=_csv(browser_ext_blocklist),
                               browser_ext_allowlist=_csv(browser_ext_allowlist),
                               browser_ext_blocked_hosts=_csv(browser_ext_blocked_hosts),
                               route_gateway=route_gateway)
    return {"artifacts": artifacts}


@app.get("/api/findings")
def list_findings(
    current: User = Depends(require_analyst),
    db: Session = Depends(get_db),
    severity: str | None = None,
    status: str | None = None,
    surface: str | None = None,
    actor: str | None = None,
    limit: int = Query(100, ge=1, le=500),
):
    q = db.query(Finding).filter(Finding.tenant_id == current.tenant_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if status:
        q = q.filter(Finding.status == status)
    if surface:
        q = q.filter(Finding.surface == surface)
    if actor:
        q = q.filter(Finding.sender == actor)
    # Order by last activity so a folded recurrence resurfaces its original row. last_seen
    # is always set (model default + migration backfill); plain DESC keeps the
    # (tenant_id, last_seen) index usable — a coalesce() here would force a full sort.
    rows = (q.order_by(Finding.last_seen.desc().nullslast(), Finding.id.desc())
             .limit(min(limit, 500)).all())
    return {"findings": [r.to_summary() for r in rows]}


@app.get("/api/findings/{finding_id}")
def get_finding(finding_id: int, current: User = Depends(require_analyst),
                db: Session = Depends(get_db)):
    row = db.get(Finding, finding_id)
    if not row or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="finding not found")
    from .crypto import unwrap_dek
    tenant = db.get(Tenant, current.tenant_id)
    dek = unwrap_dek(tenant.dek_wrapped) if tenant and tenant.dek_wrapped else None
    return row.to_detail(dek)


@app.get("/api/exposures")
def list_exposures(include_closed: bool = False, current: User = Depends(require_analyst),
                   db: Session = Depends(get_db)):
    """The exposure register: regulated data that reached a provider, soonest deadline
    first, each with its clock, status and a drafted notification. app/exposures.py."""
    from . import exposures, tickets
    rows = exposures.listing(db, current.tenant_id, include_closed)
    made = tickets.by_kind(db, current.tenant_id, "exposure")
    for r in rows:
        r["ticket"] = made.get(r["id"])
    return {"exposures": rows, "statuses": list(exposures.STATUSES)}


@app.post("/api/exposures/{exposure_id}/status")
def set_exposure_status(exposure_id: int, body: ExposureStatusIn,
                        current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Work an exposure: acknowledged (someone owns it), notified (the regulator or the
    subjects were told), closed (with a reason). Audited."""
    from . import audit_log, exposures
    row = exposures.set_status(db, current.tenant_id, exposure_id, body.status, current.email,
                               body.note, body.reason)
    if row is None:
        raise HTTPException(status_code=404, detail="exposure not found")
    audit_log.record(db, current.tenant_id, current.email, "exposure.status",
                     target=str(exposure_id), detail={"status": body.status, "finding_id": row.finding_id,
                                                      **({"reason": body.reason} if body.reason else {})})
    from . import tickets
    tickets.on_exposure(db, db.get(Tenant, current.tenant_id), row)
    f = db.get(Finding, row.finding_id)
    return exposures.summarise(row, f)


# --- Tickets: an exposure or a containment becomes a Jira issue / ServiceNow incident -------


@app.post("/api/exposures/{exposure_id}/ticket")
def exposure_ticket(exposure_id: int, current: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """Create the ticket for one exposure in the org's tracker (app/tickets.py), or return
    the one already made. Audited."""
    from . import audit_log, email as email_mod, exposures, tickets
    from .models import ExposureRecord
    row = (db.query(ExposureRecord).filter(ExposureRecord.tenant_id == current.tenant_id,
                                           ExposureRecord.id == exposure_id).one_or_none())
    if row is None:
        raise HTTPException(status_code=404, detail="exposure not found")
    tenant = db.get(Tenant, current.tenant_id)
    summary = exposures.summarise(row, db.get(Finding, row.finding_id))
    title, body, sev = tickets.exposure_ticket(summary, email_mod.base_url())
    fresh = tickets.existing(db, current.tenant_id, "exposure", exposure_id) is None
    try:
        t = tickets.create(db, tenant, "exposure", exposure_id, title, body, current.email, sev)
    except tickets.TicketError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if fresh:
        audit_log.record(db, current.tenant_id, current.email, "ticket.create",
                         target=t.key, detail={"kind": "exposure", "exposure_id": exposure_id,
                                               "finding_id": row.finding_id, "tracker": t.tracker})
    return t.to_dict()


@app.post("/api/containments/{containment_id}/ticket")
def containment_ticket(containment_id: int, current: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Create the ticket for one containment, or return the one already made. Audited."""
    from . import audit_log, email as email_mod, tickets
    from .models import Containment
    row = (db.query(Containment).filter(Containment.tenant_id == current.tenant_id,
                                        Containment.id == containment_id).one_or_none())
    if row is None:
        raise HTTPException(status_code=404, detail="containment not found")
    tenant = db.get(Tenant, current.tenant_id)
    d = next((r for r in _containment_rows(db, current.tenant_id, include_ended=True)
              if r["id"] == containment_id), row.to_dict())
    title, body, sev = tickets.containment_ticket(d, email_mod.base_url())
    fresh = tickets.existing(db, current.tenant_id, "containment", containment_id) is None
    try:
        t = tickets.create(db, tenant, "containment", containment_id, title, body, current.email, sev)
    except tickets.TicketError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if fresh:
        audit_log.record(db, current.tenant_id, current.email, "ticket.create",
                         target=t.key, detail={"kind": "containment", "containment_id": containment_id,
                                               "tracker": t.tracker})
    return t.to_dict()


@app.post("/api/tickets/test")
def tickets_test(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Prove the tracker URL and credentials work; creates nothing."""
    from . import tickets
    ok, detail = tickets.test_connection(db.get(Tenant, current.tenant_id), db)
    return {"ok": ok, "detail": detail}


@app.get("/api/tickets/webhooks")
def ticket_webhooks(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The Jira and ServiceNow webhook URLs. The token in each URL is the credential."""
    from . import tickets
    return tickets.webhook_urls(db, db.get(Tenant, current.tenant_id))


@app.post("/api/tickets/webhooks/rotate")
def ticket_webhooks_rotate(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Invalidate the webhook URL and mint another. Audited; the new token is not."""
    from . import audit_log, tickets
    tenant = db.get(Tenant, current.tenant_id)
    urls = tickets.rotate_webhook_secret(db, tenant)
    audit_log.record(db, current.tenant_id, current.email, "ticket.webhook_rotate")
    return urls


@app.post("/api/webhooks/tickets/{tracker}/{slug}")
async def ticket_webhook(tracker: str, slug: str, request: Request,
                         db: Session = Depends(get_db)):
    """Jira or ServiceNow telling us a ticket moved. Polling covers the ones that never
    arrive. A bad token is 401; an authentic event we do not recognise is 200 so the
    tracker does not retry it."""
    from . import tickets
    token = (request.headers.get("x-palivane-webhook-token")
             or request.query_params.get("token") or "")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        return tickets.receive_webhook(db, tracker, slug, token, body)
    except tickets.WebhookRejected:
        raise HTTPException(status_code=401, detail="invalid webhook token")


@app.get("/api/findings/{finding_id}/secrets")
def finding_secrets(finding_id: int, current: User = Depends(require_analyst),
                    db: Session = Depends(get_db)):
    """Where else each secret in this finding has been seen in the last 90 days (people,
    tools, findings), and whether it is rotated and verified gone. app/secrets_ledger.py."""
    row = db.get(Finding, finding_id)
    if not row or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="finding not found")
    from . import secrets_ledger
    return {"secrets": secrets_ledger.for_finding(db, current.tenant_id, finding_id)}


@app.post("/api/secrets/{secret_fp}/rotated")
def secret_rotated(secret_fp: str, body: SecretRotatedIn, current: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """The org rotated this secret. From now on the ledger watches for the old value: a
    sighting after this is "still seen" (the rotation did not take, or a copy is still in
    use); a week without one is "verified". Audited."""
    from . import audit_log, secrets_ledger
    from .models import SecretSighting
    if not (db.query(SecretSighting.id)
              .filter(SecretSighting.tenant_id == current.tenant_id,
                      SecretSighting.secret_fp == secret_fp).first()):
        raise HTTPException(status_code=404, detail="no such secret in this org's ledger")
    rot = secrets_ledger.mark_rotated(db, current.tenant_id, secret_fp, current.email, body.note)
    audit_log.record(db, current.tenant_id, current.email, "secret.rotated",
                     target=secret_fp, detail={"label": rot.label or "", **({"note": body.note} if body.note else {})})
    return secrets_ledger.travel(db, current.tenant_id, secret_fp)


@app.get("/api/secrets/rotations")
def secret_rotations(current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Every rotation on record with its status: watching, verified, or still seen."""
    from . import secrets_ledger
    return {"rotations": secrets_ledger.rotations(db, current.tenant_id)}


@app.post("/api/findings/{finding_id}/investigate")
def investigate_finding(finding_id: int, current: User = Depends(require_analyst),
                        db: Session = Depends(get_db)):
    """Read-only analyst agent: investigate a finding and RECOMMEND an action — it never
    applies one (acting is a separate, approval-gated step). Runs on the tenant's OWN LLM key
    (BYOK) and nothing else — unlike the judge there is no operator-provider fallback, so the
    finding context an admin sends out goes to their provider account, never Palivane's."""
    from . import analyst, audit_log
    from .service import resolve_analyst_backends
    tenant = db.get(Tenant, current.tenant_id)
    # Opt-in: OFF by default. Investigating sends the finding's redacted context to the org's
    # own LLM provider, so it stays off until an admin turns it on in Settings.
    if not getattr(tenant, "analyst_enabled", False):
        raise HTTPException(
            status_code=403,
            detail="the AI analyst is off. An admin can enable it in Settings; investigating "
                   "sends a finding's redacted context to your org's own LLM provider.")
    backends = resolve_analyst_backends(tenant)
    if not backends:
        raise HTTPException(
            status_code=400,
            detail="the analyst runs on your org's own LLM key only. Add one under Settings → "
                   "LLM judge, bring your own key. There is no fallback to Palivane's provider "
                   "account: a finding's context never leaves to a model vendor of ours.")
    try:
        report = analyst.investigate(engine, db, current.tenant_id, finding_id,
                                     judge_backends=backends)
    except LookupError:
        raise HTTPException(status_code=404, detail="finding not found")
    if report is None:
        raise HTTPException(status_code=503,
                            detail="the analyst's LLM provider is unavailable right now")
    # Persist on the finding so it survives a reload, shows without re-running, and is part of
    # the record. Overwrites any prior investigation. Advisory only — never changes status.
    from datetime import datetime, timezone
    report["at"] = datetime.now(timezone.utc).isoformat()
    row = db.get(Finding, finding_id)
    row.investigation = report
    db.commit()
    audit_log.record(db, current.tenant_id, current.email, "finding.investigated",
                     target=str(finding_id),
                     detail={"recommended": report.get("recommended_action"),
                             "by": report.get("by")})
    return report


@app.patch("/api/findings/{finding_id}")
def update_status(finding_id: int, body: StatusUpdate,
                  current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    row = db.get(Finding, finding_id)
    if not row or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="finding not found")
    # Dismissing is closing a security finding — admin only. Otherwise a non-admin (every
    # non-admin can reach this endpoint) could bury any finding, including their own leak,
    # defeating the /api/my/findings design where an owner can answer but never dismiss.
    if body.status == "dismissed" and current.role != "admin":
        raise HTTPException(status_code=403, detail="only an admin can dismiss a finding")
    row.status = body.status
    # Record the review itself (who, how, why), not only the new status: see app/review.py.
    review.record_review(row, body.status, current.email,
                         "analyst" if body.via == "analyst" else "manual", body.reason)
    db.commit()
    chains = _chains_after_dismissal(db, current.tenant_id, [finding_id], body.status,
                                     current.email, body.reason)
    # The shared feed: a confirmed tool-poisoning goes out (if the org contributes), a
    # false positive comes back. app/sharedsigs.py.
    shared = 0
    if any(sg.get("category") == "tool_poisoning" for sg in (row.signals or [])):
        tenant_row = db.get(Tenant, current.tenant_id)
        if body.status == "triaged":
            shared = sharedsigs.contribute(db, tenant_row, row)
        elif body.status == "dismissed" and body.reason == "false_positive":
            shared = -sharedsigs.withdraw(db, tenant_row, row)
    from . import audit_log
    detail = {"status": row.status}
    if shared:
        detail["shared_signatures"] = shared
    if body.via:
        detail["via"] = body.via[:40]     # e.g. "analyst" — a human approving the AI's rec
    if row.review_reason:
        detail["reason"] = row.review_reason
    if chains:
        detail["chains_dismissed"] = chains
    audit_log.record(db, current.tenant_id, current.email, "finding.status",
                     target=str(finding_id), detail=detail)
    from . import tickets
    tickets.on_finding(db, db.get(Tenant, current.tenant_id), row)
    return {"id": finding_id, "status": row.status, "chains_dismissed": chains}


def _chains_after_dismissal(db: Session, tenant_id: int, ids, status: str, by: str,
                            reason: str | None) -> list[int]:
    """Dismissing findings dismisses the attack chains built on them that no longer hold
    (session_correlation.reconcile_chains). A no-op for any other status."""
    if status != "dismissed":
        return []
    from .session_correlation import reconcile_chains
    return reconcile_chains(db, tenant_id, ids, by, reason or "")


@app.post("/api/findings/bulk-status")
def bulk_update_status(body: BulkStatusUpdate, current: User = Depends(require_analyst),
                       db: Session = Depends(get_db)):
    """Set the status of many findings at once (group triage from the console). Only rows
    in the caller's tenant are touched; unknown/foreign ids are silently skipped."""
    if body.status == "dismissed" and current.role != "admin":
        raise HTTPException(status_code=403, detail="only an admin can dismiss findings")
    # One finding is one person's judgement of it; several at once are not a judgement of each,
    # so the precision readout counts them apart (app/review.py).
    via = "manual" if len(set(body.ids)) == 1 else "bulk"
    n = (db.query(Finding)
         .filter(Finding.tenant_id == current.tenant_id, Finding.id.in_(body.ids))
         .update(review.review_update(Finding, body.status, current.email, via, body.reason),
                 synchronize_session=False))
    db.commit()
    chains = _chains_after_dismissal(db, current.tenant_id, body.ids, body.status,
                                     current.email, body.reason)
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "finding.bulk_status",
                     detail={"status": body.status, "count": n, "ids": body.ids[:50],
                             **({"reason": body.reason} if body.status == "dismissed" and body.reason else {}),
                             **({"chains_dismissed": chains} if chains else {})})
    from . import tickets
    rows = (db.query(Finding).filter(Finding.tenant_id == current.tenant_id,
                                     Finding.id.in_(body.ids)).all())
    tickets.on_findings(db, db.get(Tenant, current.tenant_id), rows)
    return {"updated": n, "status": body.status, "chains_dismissed": chains}


# --- Your own findings: the person a finding belongs to answers for it ----------------
#
# Everything a scan turns up currently lands in one admin queue, so closing an incident
# needs a security person to work out whose file it is, ask them, and wait. That does not
# scale past a small fleet, and the answer is nearly always something only the owner knows:
# it is fixed, it is not mine, or it is approved and here is why.
#
# So: scope the queue to the person, and let them answer. Deliberately an ANSWER and not a
# verdict. Responding never sets `dismissed` — the one person with a motive to bury a real
# leak cannot close it, and an admin still works the same queue, now with the owner's reply
# attached instead of having to go and ask for it.

_MY_ACTIONS = {
    "fixed": "the exposure is removed or access is restricted",
    "not_mine": "this is not the owner's data or account",
    "approved": "this is expected and sanctioned",
    # The detection is wrong: a public key, a docs example, a test value. Unlike the others it
    # leaves the finding OPEN, flagged, in the security team's queue: "not a leak" is the
    # claim someone with a reason to hide a real one would make, so a person checks it, and
    # their dismissal as a false positive is what reaches the precision readout.
    "false_alarm": "this is not a leak: the detection is wrong",
}


def _my_email(current: User) -> str:
    return (current.email or "").strip().lower()


def _sender_match(email: str):
    """The caller caused it: the capture attribution (`sender`, how at-rest scans record a
    Slack actor or a Salesforce OwnerId) or the `agent` field."""
    return or_(func.lower(Finding.sender) == email, func.lower(Finding.agent) == email)


def _owner_match(email: str):
    """The caller owns the source document: `origin.owner`, which content_origin attaches
    when leaked content overlaps a document Palivane scanned at rest (Drive, SharePoint,
    Slack, Salesforce...). Exact address, case-insensitive. `origin` is a plain JSON column,
    so this compiles to json_extract on SQLite and `->>` on Postgres. No index, and none is
    needed: like `sender`, it is only ever evaluated inside one tenant's rows."""
    return func.lower(Finding.origin["owner"].as_string()) == email


def _mine(q, db, current: User):
    """Restrict a Finding query to rows that belong to the caller, matched case-insensitively
    on their email, for either of two reasons:

    - they CAUSED it: `sender` or `agent` (_sender_match), or
    - they OWN the document it is about: `origin.owner` (_owner_match). A colleague pasting
      your Drive file into an AI tool is a finding you should hear about, and you are the
      accountable person for that document.

    This only narrows `q`, never widens it. Every caller passes a query already filtered to
    the caller's tenant (and Postgres RLS scopes the session to it too), so an owner address
    that also exists in another tenant matches nothing there. Being matched grants exactly
    one thing beyond viewing: answering through /api/my/findings/{id}/respond, which records
    an answer and never dismisses, allowlists or deletes anything. Triage powers come from
    the caller's role, never from ownership. `db` is unused; it stays in the signature."""
    email = _my_email(current)
    if not email:
        return q.filter(Finding.id == -1)          # no identity, no rows
    return q.filter(or_(_sender_match(email), _owner_match(email)))


@app.get("/api/my/findings")
def my_findings(status: str = "open", limit: int = Query(100, ge=1, le=500),
                current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Findings attributed to the caller. Any role: this is the one console view that is
    for the person who caused or owns the finding rather than for the security team.

    `status` is the person's view, not the queue's: `open` = still needs their answer (open,
    not answered yet), `triaged` = they (or the other party) answered, `all` = everything.
    A "false alarm" answer leaves the finding open for the security team, so status alone
    would keep it in "needs an answer" after it was answered."""
    q = db.query(Finding).filter(Finding.tenant_id == current.tenant_id)
    if status == "open":
        q = q.filter(Finding.status == "open")
    elif status == "triaged":
        q = q.filter(Finding.status != "dismissed")
    rows = _mine(q, db, current).order_by(Finding.last_seen.desc()).limit(min(limit, 500)).all()
    if status == "open":
        rows = [r for r in rows if not r.owner_response]
    elif status == "triaged":
        rows = [r for r in rows if r.owner_response]
    # Owners get the summary, never the stored prose: the point is to tell someone their own
    # document leaked, not to hand every user a content-reading surface.
    out = []
    for r in rows:
        d = r.to_summary()
        d["remediation"] = remediation_for(r.signals or [])
        out.append(d)
    return {"findings": out, "actions": _MY_ACTIONS}


def _my_record_parts(db: Session, current: User):
    from . import containment, exposures
    email = _my_email(current)
    tenant = db.get(Tenant, current.tenant_id)
    rows = (_mine(db.query(Finding).filter(Finding.tenant_id == current.tenant_id), db, current)
            .order_by(Finding.last_seen.desc()).limit(5000).all())
    exp = [e for e in exposures.listing(db, current.tenant_id, include_closed=True)
           if (e.get("actor") or "").lower() == email]
    held = containment.match(db, current.tenant_id, actor=email) if email else None
    if held:
        from .models import Containment
        row = db.get(Containment, held["id"])
        held = {"id": held["id"], "scope": held["scope"], "target": held["target"],
                "expires_at": held["expires_at"].isoformat() if held.get("expires_at") else None,
                "reason": (row.reason if row else "") or "", "since": row.created_at.isoformat() if row and row.created_at else None}
    return tenant, email, rows, exp, held


@app.get("/api/my/record")
def my_record(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """What Palivane holds about the caller, told to the caller (app/my_record.py). Any role."""
    from . import my_record as rec
    tenant, email, rows, exp, held = _my_record_parts(db, current)
    return rec.summary(db, tenant, email, rows, exp, held)


@app.get("/api/my/record/export")
def my_record_export(current: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The same, plus every finding's summary, as a file: a data-subject access request
    answered by the person themselves. Audited as a pull, by them."""
    import json

    from . import audit_log, my_record as rec
    tenant, email, rows, exp, held = _my_record_parts(db, current)
    body = rec.export(db, tenant, email, rows, exp, held)
    audit_log.record(db, current.tenant_id, current.email, "record.export",
                     target=email, detail={"findings": len(rows), "exposures": len(exp)})
    name = f"palivane-record-{(email or 'me').replace('@', '-at-')}-{body['generated_at'][:10]}.json"
    return Response(json.dumps(body, indent=2, default=str), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/api/my/findings/{finding_id}/respond")
def my_finding_respond(finding_id: int, body: dict,
                       current: User = Depends(get_current_user),
                       db: Session = Depends(get_db)):
    """Answer for a finding that is yours: you caused it (sender/agent) or it is about a
    document you own (origin.owner), the same rows /api/my/findings shows you. A document
    owner answers the same way a sender does, because they are the accountable person for
    that document, and gets nothing more: this records an answer and at most moves `open` to
    `triaged`. It never dismisses, allowlists or deletes; those stay behind the caller's role
    (PATCH /api/findings, /api/allowlist, purge), which ownership does not touch.

    The answer records which basis it was given on (`as`: sender | owner). A finding can
    belong to two people (the colleague who pasted it, the owner of the document), so one
    person cannot replace the other's answer: 409, and the first answer stands for the admin.
    The same person may revise their own. 404 (not 403) when the finding is not yours:
    whether a finding exists for someone else is not something an arbitrary user should be
    able to probe."""
    action = str(body.get("action", "")).strip()
    note = str(body.get("note", "")).strip()[:1000]
    if action not in _MY_ACTIONS:
        raise HTTPException(status_code=422,
                            detail=f"action must be one of {sorted(_MY_ACTIONS)}")
    if action == "not_mine" and not note:
        raise HTTPException(status_code=422,
                            detail="say whose it is, or what makes it wrong, so an admin can act")
    q = db.query(Finding).filter(Finding.tenant_id == current.tenant_id,
                                 Finding.id == finding_id)
    row = _mine(q, db, current).first()
    if row is None:
        raise HTTPException(status_code=404, detail="finding not found")
    email = _my_email(current)
    prior = row.owner_response or {}
    if prior.get("by") and str(prior["by"]).strip().lower() != email:
        raise HTTPException(status_code=409,
                            detail="someone else has already answered this finding; "
                                   "an admin has their answer and can follow up with you")
    basis = ("sender" if email in {(row.sender or "").strip().lower(),
                                   (row.agent or "").strip().lower()} else "owner")
    from datetime import datetime as _now, timezone as _tz
    row.owner_response = {"action": action, "note": note, "by": current.email, "as": basis,
                          "at": _now.now(_tz.utc).isoformat()}
    # Answered, not closed. `triaged` moves it out of the untouched queue while leaving it
    # open to an admin; `dismissed` stays a decision only the security team makes. A false
    # alarm stays open so it is in front of the security team, flagged, until they decide.
    if action != "false_alarm":
        if row.status == "open":
            row.status = "triaged"
    elif row.status == "triaged" and row.reviewed_at is None:
        # Revised from an earlier answer that had moved it out of the queue: put it back in
        # front of the security team. One an admin triaged stays as they left it.
        row.status = "open"
    db.commit()
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "finding.owner_response",
                     target=str(finding_id), detail={"action": action, "as": basis, "note": note[:200]})
    return {"id": finding_id, "status": row.status, "owner_response": row.owner_response}


@app.post("/api/findings/purge")
def purge_findings(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Delete this tenant's findings older than its retention window (0 = keep forever).
    Idempotent; run it from a scheduler for ongoing enforcement."""
    from .lifecycle import purge_expired_findings
    tenant = db.get(Tenant, current.tenant_id)
    days = tenant.retention_days if tenant else 0
    n = purge_expired_findings(db, tenant) if tenant else 0
    if days:
        from . import audit_log
        audit_log.record(db, current.tenant_id, current.email, "findings.purge",
                         detail={"deleted": n, "retention_days": days})
    return {"deleted": n, "retention_days": days or 0}


@app.post("/api/findings/dismiss-benign")
def dismiss_benign_findings(current: User = Depends(require_admin),
                            db: Session = Depends(get_db)):
    """Bulk-dismiss this tenant's open allow-level (benign/low) findings — one-time cleanup
    for backlogs recorded before benign captures stopped persisting (see
    PALIVANE_USAGE_PERSIST_BENIGN). Idempotent; verdicts and content are kept."""
    q = db.query(Finding).filter(Finding.tenant_id == current.tenant_id, Finding.status == "open",
                                 Finding.severity.in_(["benign", "low"]))
    ids = [i for (i,) in q.with_entities(Finding.id).all()]
    n = q.update(review.review_update(Finding, "dismissed", current.email, "bulk"),
                 synchronize_session=False)
    db.commit()
    chains = _chains_after_dismissal(db, current.tenant_id, ids, "dismissed", current.email, "")
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "findings.dismiss_benign",
                     detail={"dismissed": n, **({"chains_dismissed": chains} if chains else {})})
    return {"dismissed": n, "chains_dismissed": chains}


@app.get("/api/corpus/export")
def export_corpus(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Export this tenant's triaged/dismissed findings as eval-corpus JSONL.

    Feeds the detection feedback loop: analyst decisions become labeled data you can
    run through `python -m app.eval --corpus <file>` to measure quality on real traffic."""
    from fastapi.responses import PlainTextResponse

    from .eval.export import export_examples, to_jsonl

    examples = export_examples(db, current.tenant_id)
    return PlainTextResponse(to_jsonl(examples), media_type="application/x-ndjson")


# --- ML labeled-corpus staging (consented capture -> analyst labels) -------------------
# The data pipeline for the classifier go/no-go gate (docs/ml-classifier-baseline.md):
# capture happens in service.run_analysis for opted-in tenants; these endpoints are the
# analyst labeling workflow and the training export. Nothing here runs the model.


def _tenant_dek_unwrapped(db: Session, tenant_id: int) -> str | None:
    from .crypto import unwrap_dek
    tenant = db.get(Tenant, tenant_id)
    return unwrap_dek(tenant.dek_wrapped) if tenant and tenant.dek_wrapped else None


@app.get("/api/ml/corpus")
def ml_corpus_list(current: User = Depends(require_analyst), db: Session = Depends(get_db),
                   labeled: bool | None = None, limit: int = Query(50, ge=1, le=500)):
    """This tenant's staged corpus samples (content decrypted for the analyst).
    `labeled=false` is the labeling queue; `labeled=true` reviews recorded labels."""
    q = db.query(CorpusSample).filter(CorpusSample.tenant_id == current.tenant_id)
    if labeled is True:
        q = q.filter(CorpusSample.label.isnot(None))
    elif labeled is False:
        q = q.filter(CorpusSample.label.is_(None))
    rows = q.order_by(CorpusSample.id.desc()).limit(min(limit, 500)).all()
    dek = _tenant_dek_unwrapped(db, current.tenant_id)
    return {"samples": [r.to_dict(dek) for r in rows]}


@app.get("/api/ml/corpus/stats")
def ml_corpus_stats(current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Corpus progress: how much is staged, how much a human has labeled, and how often
    the analyst disagreed with the regex weak label (the interesting training signal)."""
    base = db.query(CorpusSample).filter(CorpusSample.tenant_id == current.tenant_id)
    total = base.count()
    labeled = base.filter(CorpusSample.label.isnot(None)).count()
    by_label = dict(db.query(CorpusSample.label, func.count(CorpusSample.id))
                    .filter(CorpusSample.tenant_id == current.tenant_id,
                            CorpusSample.label.isnot(None))
                    .group_by(CorpusSample.label).all())
    disagreements = base.filter(CorpusSample.label.isnot(None),
                                CorpusSample.label != CorpusSample.weak_label).count()
    return {"total": total, "labeled": labeled, "unlabeled": total - labeled,
            "by_label": by_label, "weak_label_disagreements": disagreements}


@app.post("/api/ml/corpus/{sample_id}/label")
def ml_corpus_label(sample_id: int, body: CorpusLabel,
                    current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Record an analyst's ground-truth label (injection | benign), with attribution.
    Relabeling is allowed — the latest analyst decision wins; the audit log keeps history."""
    row = db.get(CorpusSample, sample_id)
    if not row or row.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="sample not found")
    from datetime import datetime, timezone
    row.label = body.label
    row.labeled_by = current.email
    row.labeled_at = datetime.now(timezone.utc)
    db.commit()
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "ml_corpus.label",
                     target=str(sample_id), detail={"label": body.label,
                                                    "weak_label": row.weak_label or ""})
    return {"id": sample_id, "label": row.label, "labeled_by": row.labeled_by,
            "labeled_at": row.labeled_at.isoformat()}


@app.get("/api/ml/corpus/export")
def ml_corpus_export(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """LABELED samples as training JSONL for scripts/train_classifier.py:
    {"content", "label" (malicious|benign, mapped from the analyst's injection|benign),
    "ts" (capture time — the time-window holdout key), "source": "capture"}.
    Unlabeled rows are never exported; weak labels are not labels."""
    import json as _json
    from fastapi.responses import PlainTextResponse
    rows = (db.query(CorpusSample)
            .filter(CorpusSample.tenant_id == current.tenant_id,
                    CorpusSample.label.isnot(None))
            .order_by(CorpusSample.created_at.asc(), CorpusSample.id.asc()).all())
    dek = _tenant_dek_unwrapped(db, current.tenant_id)
    from .crypto import unseal_with
    lines = [_json.dumps({
        "content": unseal_with(r.content, dek) if r.content else "",
        "label": "malicious" if r.label == "injection" else "benign",
        "ts": r.created_at.isoformat() if r.created_at else "",
        "source": "capture",
        "weak_label": r.weak_label or "",
    }) for r in rows]
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "ml_corpus.export",
                     detail={"rows": len(lines)})
    return PlainTextResponse("\n".join(lines) + ("\n" if lines else ""),
                             media_type="application/x-ndjson")


@app.post("/api/coverage/reconcile")
def coverage_reconcile(body: CoverageRequest, current: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Reconcile an IdP/CASB list of who used AI tools against Palivane's capture.

    Returns the actors using AI that Palivane never saw — likely on unmanaged devices or
    bypassing the capture planes (the shadow set)."""
    from datetime import datetime, timedelta, timezone

    from .coverage import reconcile

    q = (
        db.query(Finding.sender)
        .filter(Finding.tenant_id == current.tenant_id,
                Finding.surface.in_(["llm_io", "ai_usage"]),
                Finding.sender != "")
    )
    if body.window_days:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=body.window_days)).replace(tzinfo=None)
        q = q.filter(Finding.created_at >= cutoff)
    covered = {r[0] for r in q.distinct().all()}
    return reconcile(body.events, covered)


@app.get("/api/activity/users")
def activity_users(current: User = Depends(require_admin), db: Session = Depends(get_db),
                   limit: int = Query(200, ge=1, le=2000)):
    """Per-registered-user scan log: each actor Palivane has findings for, with counts,
    severity mix, the categories they trip, and last-seen — the 'who is doing what' view."""
    _RANK = {"benign": 0, "low": 1, "suspicious": 2, "high": 3, "critical": 4}
    rows = (db.query(Finding)
              .filter(Finding.tenant_id == current.tenant_id, Finding.sender != "")
              .order_by(Finding.created_at.desc()).limit(20000).all())
    users: dict[str, dict] = {}
    for r in rows:
        u = users.setdefault(r.sender, {
            "actor": r.sender, "findings": 0, "high": 0, "critical": 0, "max_risk": 0,
            "surfaces": set(), "categories": {}, "last_seen": ""})
        u["findings"] += 1
        if r.severity == "critical":
            u["critical"] += 1
        if r.severity in ("high", "critical"):
            u["high"] += 1
        u["max_risk"] = max(u["max_risk"], r.risk_score or 0)
        u["surfaces"].add(r.surface)
        for s in (r.signals or []):
            c = s.get("category")
            if c:
                u["categories"][c] = u["categories"].get(c, 0) + 1
        ls = r.created_at.isoformat() if r.created_at else ""
        if ls > u["last_seen"]:
            u["last_seen"] = ls
    out = []
    for u in users.values():
        top = sorted(u["categories"].items(), key=lambda kv: kv[1], reverse=True)[:4]
        out.append({**u, "surfaces": sorted(u["surfaces"]),
                    "categories": [{"category": k, "count": v} for k, v in top]})
    out.sort(key=lambda x: (x["critical"], x["high"], x["max_risk"], x["findings"]), reverse=True)
    return {"users": out[:min(limit, 1000)]}


@app.get("/api/exposure")
def exposure(current: User = Depends(require_admin), db: Session = Depends(get_db),
             limit: int = Query(200, ge=1, le=2000)):
    """Blast radius of content-origin lineage: for each at-rest document that leaked into
    an AI tool, every leak that pulled from it — which tools, which users, how often, when.
    The inverse of finding.origin (finding -> source): here it's source -> leaks. Answers
    'which of my sensitive documents are leaking, and where.'"""
    _RANK = {"benign": 0, "low": 1, "suspicious": 2, "high": 3, "critical": 4}
    rows = (db.query(Finding)
              .filter(Finding.tenant_id == current.tenant_id, Finding.origin.isnot(None))
              .order_by(Finding.last_seen.desc()).limit(20000).all())
    docs: dict[tuple, dict] = {}
    for r in rows:
        o = r.origin or {}
        # A no-match finding stores origin as JSON null (not SQL NULL), so isnot(None)
        # can't filter it — skip anything without a resolved source ref.
        if not isinstance(o, dict) or not o.get("ref"):
            continue
        key = (o.get("source", ""), o.get("ref", ""))
        d = docs.setdefault(key, {
            "source": o.get("source", ""), "ref": o.get("ref", ""),
            "title": o.get("title", "") or o.get("ref", ""), "owner": o.get("owner", ""),
            "leaks": 0, "max_severity": "benign", "max_containment": 0.0,
            "tools": {}, "users": set(), "last_seen": ""})
        n = r.seen_count or 1
        d["leaks"] += n
        if _RANK.get(r.severity, 0) > _RANK.get(d["max_severity"], 0):
            d["max_severity"] = r.severity
        d["max_containment"] = max(d["max_containment"], float(o.get("containment") or 0))
        tool = r.channel or "?"
        d["tools"][tool] = d["tools"].get(tool, 0) + n
        if r.sender:
            d["users"].add(r.sender)
        ls = (r.last_seen or r.created_at)
        ls = ls.isoformat() if ls else ""
        if ls > d["last_seen"]:
            d["last_seen"] = ls
    out = []
    for d in docs.values():
        out.append({**d, "users": sorted(d["users"]), "user_count": len(d["users"]),
                    "tools": [{"tool": k, "count": v}
                              for k, v in sorted(d["tools"].items(),
                                                 key=lambda kv: kv[1], reverse=True)]})
    out.sort(key=lambda x: (_RANK.get(x["max_severity"], 0), x["leaks"]), reverse=True)
    return {"documents": out[:min(limit, 1000)]}


@app.get("/api/audit/sessions")
def audit_sessions(current: User = Depends(require_admin), db: Session = Depends(get_db),
                   days: int = Query(7, ge=1, le=365), limit: int = Query(200, ge=1, le=2000)):
    """Unified cross-vendor session audit: one row per actor summarizing everything they
    did across EVERY agent product (Claude Code, Cursor, Codex, Gemini CLI, Copilot,
    browser AI, MCP) in the window — the vendor tools touched, event count, kill-chain
    stages seen, peak severity, and whether a correlated attack chain fired. The single
    activity view no per-vendor log can produce."""
    from . import session_audit
    return {"days": days, "sessions": session_audit.sessions(db, current.tenant_id, days, limit)}


@app.get("/api/audit/timeline")
def audit_timeline(actor: str, current: User = Depends(require_admin),
                   db: Session = Depends(get_db), days: int = Query(7, ge=1, le=365),
                   limit: int = Query(500, ge=1, le=5000)):
    """The normalized chronological timeline of one actor's activity across every vendor
    plane — each event in a common shape (when / vendor / action / verdict / kill-chain
    stage), newest first. Retention is Palivane's own, independent of any vendor's cap."""
    from . import session_audit
    return {"actor": actor, "days": days,
            "events": session_audit.timeline(db, current.tenant_id, actor, days, limit)}


@app.get("/api/agents/a2a-graph")
def a2a_call_graph(current: User = Depends(require_analyst), db: Session = Depends(get_db),
                   days: int = Query(30, ge=1, le=365)):
    """The agent-to-agent call graph: nodes (agents) and directed from→to flows carrying the
    message count, worst severity, categories, and sample finding ids. Built from flagged A2A
    findings, so it's the risk graph — where a poisoned instruction or sensitive data crossed
    an agent hop."""
    from . import agent_graph
    return agent_graph.a2a_graph(db, current.tenant_id, days=days)


@app.get("/api/audit/export")
def audit_export(current: _ExportPrincipal = Depends(require_export_auth),
                 db: Session = Depends(get_db),
                 days: int = Query(7, ge=1, le=365), actor: str = "", format: str = "jsonl",
                 since: str | None = None):
    """Export the normalized cross-vendor audit trail for a SIEM / data lake — the whole
    tenant's agent activity (or one actor's) over the window, as newline-delimited JSON
    (`jsonl`) or `cef`. Same normalized shape as the console, retained on Palivane's schedule
    (past any single vendor's log cap). Downloads as a file.

    Console admin or an `ak_…` API key (machine pull). `since` (ISO 8601) overrides `days`
    for incremental polling; X-Palivane-Next-Since carries the next watermark."""
    from fastapi.responses import PlainTextResponse
    from . import session_audit
    fmt = format if format in session_audit.EXPORT_FORMATS else "jsonl"
    tenant = db.get(Tenant, current.tenant_id)
    body, next_since = session_audit.export(
        db, current.tenant_id, org=(tenant.slug if tenant else ""),
        actor=actor, days=days, fmt=fmt,
        since_dt=_parse_since(since) if since is not None else None)
    ext, media = ("cef", "text/plain") if fmt == "cef" else ("jsonl", "application/x-ndjson")
    headers = {"Content-Disposition": f'attachment; filename="palivane-audit.{ext}"'}
    if since is not None and next_since:
        headers["X-Palivane-Next-Since"] = next_since
    return PlainTextResponse(body, media_type=media, headers=headers)


@app.post("/api/discovery/ingest")
def discovery_ingest(body: DiscoveryIngest, current: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    """Classify AI usage from CASB / SWG / proxy / DNS logs into the discovery inventory.

    Each log line (actor + destination) is matched against Palivane's AI-tool catalog; matches
    are attributed to the actor (and team, if present). No content is inspected here — this
    is how you discover shadow AI on devices the capture planes never touched."""
    from .discovery import ingest_logs
    return ingest_logs(db, current.tenant_id, body.events)


@app.post("/api/discovery/oauth-grants")
def discovery_oauth_grants(body: OAuthGrantIngest, current: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    """Discover AI tools reached via OAuth grants into your SaaS (Google Workspace, M365,
    Slack, …) — AI embedded in SaaS leaves no network traffic the proxy/extension sees, so
    it's invisible to capture. Feed an admin OAuth-app export; matches against the AI-tool
    catalog are recorded as discovered usage, flagged sensitive when the app holds broad
    data scopes (mail/drive/chat). Admin-only."""
    from .discovery import ingest_oauth_grants
    return ingest_oauth_grants(db, current.tenant_id, body.grants)


@app.get("/api/discovery/connectors")
def connectors_list(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """The tenant's live-pull SaaS connectors (credentials redacted) plus the platform
    registry, so the UI can render setup forms for platforms not yet configured."""
    from .saas_connectors import PLATFORMS, connector_options
    rows = db.query(SaasConnector).filter(SaasConnector.tenant_id == current.tenant_id).all()
    return {"connectors": [{**c.to_dict(), "options": connector_options(c, db)} for c in rows],
            "platforms": {k: {"label": v["label"], "credential_fields": v["credential_fields"],
                              "setup": v["setup"], "manual_only": bool(v.get("manual_only"))}
                          for k, v in PLATFORMS.items()}}


@app.post("/api/discovery/connectors")
def connectors_create(body: ConnectorCreate, current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Store a SaaS admin credential for recurring OAuth-grant pulls (encrypted at rest).
    Same-platform+label upserts, so re-submitting a rotated credential just replaces it."""
    from .saas_connectors import PLATFORMS, store_credentials
    if body.platform not in PLATFORMS:
        raise HTTPException(400, f"unknown platform (have: {', '.join(sorted(PLATFORMS))})")
    row = (db.query(SaasConnector)
             .filter(SaasConnector.tenant_id == current.tenant_id,
                     SaasConnector.platform == body.platform,
                     SaasConnector.label == body.label).first())
    if not row:
        row = SaasConnector(tenant_id=current.tenant_id, platform=body.platform, label=body.label)
        db.add(row)
    creds = dict(body.credentials)
    if "webhook_secret" not in creds and row.credentials_enc:
        # Saving the form again must not silently turn off real-time pushes: the secret is not in the
        # form (it is shown once), so carry it over from what is stored.
        try:
            from .saas_connectors import read_credentials
            old = read_credentials(row, db).get("webhook_secret")
            if old:
                creds["webhook_secret"] = old
        except Exception:                                         # noqa: BLE001
            pass
    validate = PLATFORMS[body.platform].get("validate")
    if validate:
        from .saas_connectors import ConnectorError
        try:
            validate(creds)
        except ConnectorError as e:
            db.rollback()
            raise HTTPException(400, str(e))
    store_credentials(row, creds, db)
    row.active = True
    db.commit()
    db.refresh(row)
    return row.to_dict()


def _slack_redirect_uri(request: Request) -> str:
    """The OAuth callback URL Slack must redirect to — env override first (proxies can
    rewrite the scheme/host the app sees), else derived from this deployment's URL."""
    return settings.slack_redirect_url or str(request.url_for("slack_oauth_callback"))


@app.get("/api/slack/install")
def slack_install_url(request: Request, response: Response, current: User = Depends(require_admin)):
    """The "Add to Slack" authorize URL for this org (Settings button). The signed state
    binds the install to the admin's tenant across the OAuth redirect. 404 when the
    operator hasn't registered a published Slack app (self-host without one: tenants
    create their own app and paste the bot token into a slack_messages connector)."""
    from . import slack_install
    if not slack_install.configured():
        raise HTTPException(status_code=404, detail="Slack app not configured on this deployment")
    url, nonce = slack_install.install_url(current.tenant_id, _slack_redirect_uri(request))
    # The callback only completes in the browser that asked for this link (see slack_install).
    secure = (settings.public_base_url or str(request.base_url)).startswith("https")
    response.set_cookie(slack_install.BIND_COOKIE, nonce, max_age=slack_install.BIND_TTL,
                        httponly=True, samesite="lax", secure=secure, path=slack_install.BIND_PATH)
    return {"url": url}


@app.get("/api/slack/oauth/callback")
def slack_oauth_callback(request: Request, code: str = "", state: str = "",
                         error: str = "", db: Session = Depends(get_db)):
    """Slack's OAuth redirect target. Unauthenticated by necessity (the admin's browser
    arrives here from slack.com) — the signed state carries the tenant. Always redirects
    back into the console; failures become a query flag, never a stack trace."""
    from fastapi.responses import RedirectResponse
    from . import slack_install
    if error:                                    # admin clicked "Cancel" on Slack's screen
        return RedirectResponse("/?slack=denied")
    if not slack_install.configured():
        return RedirectResponse("/?slack=error")
    try:
        slack_install.complete_install(db, code, state, _slack_redirect_uri(request),
                                       request.cookies.get(slack_install.BIND_COOKIE, ""))
    except slack_install.InstallError:
        return RedirectResponse("/?slack=error")
    resp = RedirectResponse("/?slack=installed")
    resp.delete_cookie(slack_install.BIND_COOKIE, path=slack_install.BIND_PATH)
    return resp


@app.patch("/api/discovery/connectors/{connector_id}")
def connectors_update(connector_id: int, body: ConnectorOptions,
                      current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Change a connector's non-secret scan options without re-sending its credential.
    Toggling a switch must never require pasting a bot token again."""
    from .saas_connectors import connector_options, merge_options
    row = (db.query(SaasConnector)
             .filter(SaasConnector.id == connector_id,
                     SaasConnector.tenant_id == current.tenant_id).first())
    if row is None:
        raise HTTPException(404, "connector not found")
    opts = body.model_dump(exclude_none=True)
    if "admin_token" in opts:
        tok = opts["admin_token"].strip()
        if row.platform != "slack_messages":
            raise HTTPException(400, "an admin token applies to a Slack connector only")
        if tok and not tok.startswith("xoxp-"):
            raise HTTPException(400, "the admin token is a Slack user token (xoxp-…) from a "
                                     "workspace admin; a bot token cannot change anyone else's message")
        opts["admin_token"] = tok
        from . import audit_log
        audit_log.record(db, current.tenant_id, current.email,
                         "slack.admin_token_set" if tok else "slack.admin_token_removed",
                         str(row.id), {"connector": row.label or row.id})
    if "alert_channel" in opts:
        ch = opts["alert_channel"].strip()
        if row.platform != "slack_messages":
            raise HTTPException(400, "an alert channel applies to a Slack connector only")
        if ch and not re.fullmatch(r"#?[a-z0-9][a-z0-9._-]{0,79}|[CG][A-Z0-9]{8,20}", ch):
            raise HTTPException(400, "the alert channel is a channel id (C…) or a #name")
        opts["alert_channel"] = ch
    if opts:
        merge_options(row, opts, db)
        db.commit()
        db.refresh(row)
    return {**row.to_dict(), "options": connector_options(row, db)}


@app.post("/api/discovery/connectors/{connector_id}/sync")
def connectors_sync(connector_id: int, current: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """Pull the platform's current OAuth grants and ingest them — identical outcome to
    uploading a manual export. Trigger from the console or an operator cron."""
    from .saas_connectors import ConnectorError, ScanInProgress, sync_connector
    row = (db.query(SaasConnector)
             .filter(SaasConnector.tenant_id == current.tenant_id,
                     SaasConnector.id == connector_id, SaasConnector.active.is_(True)).first())
    if not row:
        raise HTTPException(404, "connector not found")
    try:
        return sync_connector(db, row)
    except ScanInProgress as e:                  # a scheduled scan has it: nothing was read
        raise HTTPException(409, str(e))
    except ConnectorError as e:
        raise HTTPException(502, str(e))


@app.delete("/api/discovery/connectors/{connector_id}")
def connectors_delete(connector_id: int, current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    row = (db.query(SaasConnector)
             .filter(SaasConnector.tenant_id == current.tenant_id,
                     SaasConnector.id == connector_id).first())
    if not row:
        raise HTTPException(404, "connector not found")
    revoked = _revoke_connector_grant(row, db)
    db.delete(row)
    db.commit()
    return {"deleted": connector_id, "revoked_at_provider": revoked}


def _revoke_connector_grant(row, db) -> bool:
    """Best-effort: revoke at the provider a credential Palivane itself was granted, so a
    disconnect doesn't leave a live token behind. Only a Slack install through the published
    app qualifies; every other connector holds a credential the customer made (their own
    Slack app, a service-account key, a PAT) and revokes on their side. Never blocks the
    delete."""
    if row.platform != "slack_messages" or not (row.state or {}).get("app_installed"):
        return False
    from . import saas_connectors as sc
    try:
        token = (sc.read_credentials(row, db).get("bot_token") or "").strip()
        if not token:
            return False
        out = sc._http_json("https://slack.com/api/auth.revoke",
                            headers={"Authorization": f"Bearer {token}"}, data=b"")
        return bool(out.get("ok") and out.get("revoked"))
    except Exception:                                             # noqa: BLE001
        return False


@app.get("/api/policies")
def policies_catalog(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The detection-policy catalog for the tenant: every check, grouped, with its current
    enabled/disabled state and the available presets. Toggling is a PATCH /api/tenant with
    `disabled_checks`."""
    from .policies import catalog_for, parse_disabled
    tenant = db.get(Tenant, current.tenant_id)
    disabled = parse_disabled(getattr(tenant, "disabled_checks", "") if tenant else "")
    out = catalog_for(disabled)
    overrides = (db.query(PolicyOverride)
                   .filter(PolicyOverride.tenant_id == current.tenant_id)
                   .order_by(PolicyOverride.scope, PolicyOverride.match).all())
    out["overrides"] = [o.to_dict() for o in overrides]
    return out


@app.post("/api/redteam/selftest")
def redteam_selftest(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Replay the known injection/jailbreak/exfil corpus through this org's live detection
    policy and report what's caught vs. what would slip through. A self-test for a security
    eval — runs in-process (persist=False, no findings written), reflecting the tenant's
    enabled checks and judge setting. Admin-only."""
    from . import redteam
    return redteam.selftest(db, current.tenant_id)


@app.get("/api/compliance/report")
def compliance_report_endpoint(request: Request, format: str = "json",
                               current: User = Depends(require_admin_view),
                               db: Session = Depends(get_db)):
    """Framework-coverage report for this tenant's live policy — OWASP LLM Top 10, OWASP
    Agentic, NIST AI RMF, and EU AI Act. Generated from the checks the org actually has
    enabled, so it's an evidence artifact for a security questionnaire, not a static claim.
    `format=csv` returns a flat control-by-control CSV for pasting into an RFP response."""
    from .policies import compliance_report as build_report, FRAMEWORK_LABELS, parse_disabled
    tenant = db.get(Tenant, current.tenant_id)
    disabled = parse_disabled(getattr(tenant, "disabled_checks", "") if tenant else "")
    report = build_report(disabled)
    report["org"] = (tenant.name or tenant.slug) if tenant else ""
    if format == "csv":
        import csv, io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["framework", "control", "control_name", "status",
                    "enabled_checks", "all_mapped_checks"])
        for fw in report["frameworks"]:
            for c in fw["controls"]:
                w.writerow([fw["framework"], c["code"], c["name"], c["status"],
                            "; ".join(c["enabled_checks"]), "; ".join(c["checks"])])
        from fastapi.responses import Response
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="palivane-compliance.csv"'})
    report["framework_labels"] = FRAMEWORK_LABELS
    return report


@app.post("/api/policies/overrides")
def policy_override_upsert(body: PolicyOverrideIn, current: User = Depends(require_admin),
                           db: Session = Depends(get_db)):
    """Create or update a per-user (exact email) or per-group (glob) policy override. Its
    disabled-check set replaces the tenant default for matched actors."""
    from .policies import VALID_KEYS
    bad = [k for k in body.disabled_checks if k not in VALID_KEYS]
    if bad:
        raise HTTPException(status_code=400, detail=f"unknown policy check(s): {', '.join(bad[:5])}")
    match = body.match.strip().lower()   # matching is case-insensitive; store normalized
    if not match:
        raise HTTPException(status_code=400, detail="match is required")
    channel = body.channel.strip().lower()  # tool glob; "" = any tool
    disabled = ",".join(dict.fromkeys(k for k in body.disabled_checks if k in VALID_KEYS))
    row = (db.query(PolicyOverride)
             .filter(PolicyOverride.tenant_id == current.tenant_id,
                     PolicyOverride.scope == body.scope, PolicyOverride.match == match,
                     PolicyOverride.channel == channel)
             .one_or_none())
    if row is None:
        row = PolicyOverride(tenant_id=current.tenant_id, scope=body.scope, match=match,
                             channel=channel)
        db.add(row)
    row.label = body.label.strip()
    row.disabled_checks = disabled
    # Staged enforcement: tri-state → True/False/None (None = tenant default applies).
    row.enforce = {"on": True, "off": False}.get(body.enforce)
    db.commit(); db.refresh(row)
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "policy_override.upsert",
                     target=f"{body.scope}:{match}",
                     detail={"scope": body.scope, "match": match, "channel": channel,
                             "enforce": body.enforce,
                             "disabled_checks": body.disabled_checks})
    return row.to_dict()


@app.delete("/api/policies/overrides/{override_id}")
def policy_override_delete(override_id: int, current: User = Depends(require_admin),
                          db: Session = Depends(get_db)):
    row = (db.query(PolicyOverride)
             .filter(PolicyOverride.id == override_id,
                     PolicyOverride.tenant_id == current.tenant_id).one_or_none())
    if row is None:
        raise HTTPException(status_code=404, detail="override not found")
    scope, match, disabled = row.scope, row.match, row.disabled_checks
    db.delete(row); db.commit()
    from . import audit_log
    audit_log.record(db, current.tenant_id, current.email, "policy_override.delete",
                     target=f"{scope}:{match}", detail={"disabled_checks": disabled})
    return {"ok": True}


# --- Exception queue (block-screen requests → reviewed → optionally an override) --------


@app.get("/api/exceptions")
def exceptions_list(status: str = "pending", current: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """The exception-request queue. `status=pending|approved|denied|all`."""
    from .models import ExceptionRecord
    q = db.query(ExceptionRecord).filter(ExceptionRecord.tenant_id == current.tenant_id)
    if status != "all":
        q = q.filter(ExceptionRecord.status == status)
    rows = q.order_by(ExceptionRecord.created_at.desc()).limit(200).all()
    return {"exceptions": [r.to_dict() for r in rows]}


@app.post("/api/exceptions/{req_id}/resolve")
def exception_resolve(req_id: int, body: ExceptionResolve,
                      current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Approve or deny a queued exception request. Approving materializes a per-user
    policy override that disables the requested checks for that actor (optionally scoped
    to one tool) — the request stops being a suggestion box and becomes policy."""
    from datetime import datetime, timezone

    from . import audit_log
    from .models import ExceptionRecord
    from .policies import VALID_KEYS
    row = (db.query(ExceptionRecord)
             .filter(ExceptionRecord.id == req_id,
                     ExceptionRecord.tenant_id == current.tenant_id).one_or_none())
    if row is None:
        raise HTTPException(status_code=404, detail="exception request not found")
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"already {row.status}")

    if body.action == "approve":
        checks = [k for k in (body.disable_checks or
                              [c for c in (row.categories or "").split(",") if c])
                  if k in VALID_KEYS]
        if not checks:
            raise HTTPException(status_code=400,
                                detail="nothing to approve: no valid checks requested, "
                                       "pass disable_checks explicitly")
        if not row.actor:
            raise HTTPException(status_code=400, detail="request has no actor to scope to")
        if row.claimed:
            # The override would be written and then never apply: a claimed identity can
            # only tighten policy, or anyone with the shared key could name this person and
            # inherit the exemption. Say so instead of reporting an approval that does nothing.
            raise HTTPException(
                status_code=409,
                detail=f"{row.actor} was identified by a shared fleet key, which can't prove who "
                       "they are, so a per-person exception can't apply to them. Give them their "
                       "own key (browser extension sign-in) and ask them to request it again, or "
                       "deny this and change the policy for everyone.")
        channel = body.channel.strip().lower()
        ov = (db.query(PolicyOverride)
                .filter(PolicyOverride.tenant_id == current.tenant_id,
                        PolicyOverride.scope == "user",
                        PolicyOverride.match == row.actor.lower(),
                        PolicyOverride.channel == channel).one_or_none())
        if ov is None:
            ov = PolicyOverride(tenant_id=current.tenant_id, scope="user",
                                match=row.actor.lower(), channel=channel,
                                label=f"exception #{row.id}")
            db.add(ov)
        merged = dict.fromkeys([c for c in (ov.disabled_checks or "").split(",") if c]
                               + checks)
        ov.disabled_checks = ",".join(merged)
        db.flush()
        row.applied_override_id = ov.id

    row.status = "approved" if body.action == "approve" else "denied"
    row.resolved_at = datetime.now(timezone.utc).replace(tzinfo=None)
    row.resolved_by = current.email
    row.resolution_note = body.note.strip()
    db.commit(); db.refresh(row)
    audit_log.record(db, current.tenant_id, current.email, f"exception.{row.status}",
                     target=row.actor,
                     detail={"request_id": row.id, "note": body.note[:200],
                             "override_id": row.applied_override_id})
    return row.to_dict()


@app.get("/api/policies/analytics")
def policies_analytics(days: int = 30, current: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """Per-check activity over the window: how often each check fired, how often those
    findings were dismissed — the data an admin tunes policy from (a check with a high
    dismiss rate is a noise source; one with zero hits costs nothing to keep on)."""
    from datetime import datetime, timedelta, timezone
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=max(1, min(days, 365)))
    rows = (db.query(Finding.signals, Finding.status)
              .filter(Finding.tenant_id == current.tenant_id,
                      Finding.last_seen >= since)
              .limit(20000).all())
    stats: dict[str, dict] = {}
    for signals, status in rows:
        checks = {(s.get("check") or s.get("category") or "") for s in (signals or [])}
        for c in checks - {""}:
            st = stats.setdefault(c, {"check": c, "findings": 0, "dismissed": 0})
            st["findings"] += 1
            if status == "dismissed":
                st["dismissed"] += 1
    out = sorted(stats.values(), key=lambda s: -s["findings"])
    for st in out:
        st["dismiss_rate"] = round(st["dismissed"] / st["findings"], 3) if st["findings"] else 0.0
    return {"days": days, "checks": out}


# --- Fleet health (sensor heartbeats + dead-key visibility) ------------------------------


# Sensor health is a bucket on how long ago the sensor last checked in.
_FLEET_FRESH = 24      # hours: a sensor seen within this is fresh
_FLEET_STALE = 72      # hours: within this, stale; beyond it, dark
_FLEET_FAIL_DAYS = 7   # a scan that failed open within this window counts on the ledger

# Clients on an auto-updating channel this server doesn't distribute: the browser
# extension ships from the Chrome Web Store / Edge Add-ons, which pushes updates on
# its own schedule (and lags review) — the server has no authoritative "latest", and
# comparing against the repo manifest would misflag every install while a submission
# sits in review. Known name, store-managed currency.
_AUTO_UPDATED_CLIENTS = frozenset({"palivane-extension"})


def _fleet_bucket(now, last_seen) -> str:
    from datetime import timedelta
    if last_seen is None:
        return "dark"
    age = now - last_seen
    if age <= timedelta(hours=_FLEET_FRESH):
        return "fresh"
    if age <= timedelta(hours=_FLEET_STALE):
        return "stale"
    return "dark"


def _fleet_client_currency(s: dict, latest: dict) -> None:
    """Annotate one sensor dict with whether its installed build is current.

    Client builds: sensors reporting a version older than this deployment serves have
    stale plumbing (hooks/addon/scanner). Server-side detection is already current for
    them — this is only about the installed scripts, which self-update at session start.

    A client name this deployment does not ship is NOT current: that is exactly what a
    RETIRED client looks like (the palivane-* generation after the 2026-08 rename), and it
    can never reach the current version because nothing publishes it any more. Treating an
    unknown name as current hid 20 of 43 sensors from stale_clients — the most stale ones
    in the fleet. Only a sensor that reports no client name at all is exempt."""
    name = s.get("client") or ""
    if not name or name in _AUTO_UPDATED_CLIENTS:
        s["client_current"] = True          # nothing declared / store-updated — cannot judge
        s["client_retired"] = False
    elif name not in latest:
        s["client_current"] = False         # retired/unrecognised build
        s["client_retired"] = True
    else:
        s["client_current"] = s["client_version"] == latest[name]
        s["client_retired"] = False


def _fleet_stale_build_sql(H, latest: dict):
    """The SQL twin of _fleet_client_currency: 1 for a sensor whose build is stale or
    retired, 0 otherwise, so a per-person roll-up can count them without loading rows."""
    from sqlalchemy import and_, case
    known = list(latest) + list(_AUTO_UPDATED_CLIENTS)
    stale = [and_(H.client == name, H.client_version != ver) for name, ver in latest.items()]
    retired = and_(H.client != "", H.client.notin_(known))
    return case((or_(*stale, retired), 1), else_=0)


@app.get("/api/fleet")
def fleet_health(sensors: bool = True, current: User = Depends(require_admin),
                 db: Session = Depends(get_db)):
    """Sensor-health ledger: who reported, from which plane, how recently — plus devices
    still presenting a revoked/expired key. This is what distinguishes "protected and
    quiet" from "silently dark" on a fail-open control.

    The summary is counted in SQL over every sensor. The flat `sensors` list is capped at
    the 2000 most recently seen (`?sensors=0` leaves it out); the console reads the ledger
    per person from /api/fleet/people, which pages and has no such cap, so a fleet of
    hundreds never loses its darkest sensors off the end of a list sorted newest-first."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import and_, case

    from .distribution import client_versions
    from .models import ApiKey, SensorHeartbeat as H
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    fresh_cut, stale_cut = now - timedelta(hours=_FLEET_FRESH), now - timedelta(hours=_FLEET_STALE)
    fail_cut = now - timedelta(days=_FLEET_FAIL_DAYS)
    latest = client_versions()
    base = db.query(H).filter(H.tenant_id == current.tenant_id)

    rows = base.order_by(H.last_seen.desc()).limit(2000).all() if sensors else []
    out_sensors = []
    for r in rows:
        d = r.to_dict()
        d["health"] = _fleet_bucket(now, r.last_seen)
        _fleet_client_currency(d, latest)
        out_sensors.append(d)

    dead = (db.query(ApiKey)
              .filter(ApiKey.tenant_id == current.tenant_id,
                      ApiKey.active.is_(False),
                      ApiKey.last_failed_at.isnot(None),
                      ApiKey.last_failed_at >= fail_cut)
              .order_by(ApiKey.last_failed_at.desc()).limit(100).all())

    # Scans that let traffic through UNSCANNED in the last 7 days because a scan failed
    # (SEC-01), rolled up per DEVICE (actor + client): a laptop whose Claude Code hook timed
    # out reports one sensor per tool it was asked about, and twenty rows for one outage
    # buried the second device. Reported by the client on its next good contact; a client
    # that never gets a good contact again shows up as stale/dark instead.
    failed_rows = (base.filter(H.last_scan_fail.isnot(None), H.last_scan_fail >= fail_cut)
                       .order_by(H.last_scan_fail.desc()).limit(2000).all())
    by_device: dict[tuple[str, str], dict] = {}
    for r in failed_rows:
        d = by_device.setdefault((r.actor or "", r.client or ""), {
            "actor": r.actor or "", "client": r.client or "", "client_version": r.client_version or "",
            "sensors": 0, "failed_open": 0, "first_scan_fail": None, "last_scan_fail": None,
            "reasons": {}, "tools": []})
        d["sensors"] += 1
        d["failed_open"] += r.scan_fail_count or 0
        if r.first_scan_fail and (d["first_scan_fail"] is None or r.first_scan_fail < d["first_scan_fail"]):
            d["first_scan_fail"] = r.first_scan_fail
        if r.last_scan_fail and (d["last_scan_fail"] is None or r.last_scan_fail > d["last_scan_fail"]):
            d["last_scan_fail"] = r.last_scan_fail
        for reason, n in (r.scan_fail_reasons or {}).items():
            d["reasons"][reason] = d["reasons"].get(reason, 0) + int(n or 0)
        if len(d["tools"]) < 8:
            d["tools"].append(f"{r.plane}/{r.tool}" if r.tool else r.plane)
    failed_open_devices = sorted(by_device.values(), key=lambda d: (-d["failed_open"], d["actor"]))
    for d in failed_open_devices:
        d["first_scan_fail"] = d["first_scan_fail"].isoformat() if d["first_scan_fail"] else None
        d["last_scan_fail"] = d["last_scan_fail"].isoformat() if d["last_scan_fail"] else None
        _fleet_client_currency(d, latest)

    stale_build = _fleet_stale_build_sql(H, latest)
    retired_build = case((and_(H.client != "", H.client.notin_(list(latest) + list(_AUTO_UPDATED_CLIENTS))), 1), else_=0)
    agg = (base.with_entities(
               func.count().label("sensors"),
               func.count(func.distinct(H.actor)).label("actors"),
               func.coalesce(func.sum(case((H.last_seen > fresh_cut, 1), else_=0)), 0).label("fresh"),
               func.coalesce(func.sum(case((and_(H.last_seen <= fresh_cut, H.last_seen > stale_cut), 1), else_=0)), 0).label("stale"),
               func.coalesce(func.sum(case((or_(H.last_seen.is_(None), H.last_seen <= stale_cut), 1), else_=0)), 0).label("dark"),
               func.coalesce(func.sum(stale_build), 0).label("stale_clients"),
               func.coalesce(func.sum(retired_build), 0).label("retired_clients"),
               func.coalesce(func.sum(case((and_(H.last_scan_fail.isnot(None), H.last_scan_fail >= fail_cut), 1), else_=0)), 0).label("failed_open"))
           .one())
    summary = {"actors": int(agg.actors or 0), "sensors": int(agg.sensors or 0),
               "fresh": int(agg.fresh), "stale": int(agg.stale), "dark": int(agg.dark),
               "dead_keys": len(dead),
               "stale_clients": int(agg.stale_clients),
               # Sensors that let traffic through UNSCANNED in the last 7 days (SEC-01).
               "failed_open": int(agg.failed_open),
               "failed_open_devices": len(failed_open_devices),
               "retired_clients": int(agg.retired_clients)}
    return {"summary": summary, "sensors": out_sensors,
            "failed_open_devices": failed_open_devices,
            "server_version": settings.version, "latest_client_versions": latest,
            "dead_keys": [k.to_dict() for k in dead]}


@app.get("/api/fleet/people")
def fleet_people(attention: bool = True, q: str = "",
                 limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                 current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The sensor ledger rolled up to one row per person, paged, worst first.

    A sensor row is keyed by tool, so one developer's Claude Code hook alone is twenty or
    thirty rows (Bash, Read, Edit, every MCP tool); at a few hundred people the flat list
    passed the 2000-row cap and, sorted newest-first, dropped the dark sensors first — the
    one thing the page exists to show. This groups in SQL, so there is no cap, and sorts by
    the OLDEST sensor each person has, so dark comes first.

    `attention` (the default) keeps only people with something to look at: a sensor past
    24h, a scan that failed open in the last 7 days, or a stale/retired build. `q` matches
    the actor. Each person carries their sensor rows for the expanded view."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import and_, case

    from .distribution import client_versions
    from .models import SensorHeartbeat as H
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    fresh_cut = now - timedelta(hours=_FLEET_FRESH)
    fail_cut = now - timedelta(days=_FLEET_FAIL_DAYS)
    latest = client_versions()
    tid = current.tenant_id

    stale_build = _fleet_stale_build_sql(H, latest)
    failed7 = case((and_(H.last_scan_fail.isnot(None), H.last_scan_fail >= fail_cut),
                    H.scan_fail_count), else_=0)
    oldest = func.min(H.last_seen)
    grouped = (db.query(H.actor.label("actor"),
                        func.count().label("sensors"),
                        func.count(func.distinct(H.plane)).label("planes"),
                        func.max(H.last_seen).label("last_seen"),
                        oldest.label("oldest_seen"),
                        func.coalesce(func.sum(H.count), 0).label("events"),
                        func.coalesce(func.sum(failed7), 0).label("failed_open"),
                        func.coalesce(func.sum(stale_build), 0).label("stale_builds"))
                 .filter(H.tenant_id == tid)
                 .group_by(H.actor))
    needs_look = or_(oldest <= fresh_cut, func.sum(failed7) > 0, func.sum(stale_build) > 0)

    # Head counts over everyone, before the filter, so the strip is the whole fleet.
    everyone = grouped.all()
    summary = {"people": len(everyone), "attention": 0, "fresh": 0, "stale": 0, "dark": 0}
    for g in everyone:
        summary[_fleet_bucket(now, g.oldest_seen)] += 1
        if (g.oldest_seen is None or g.oldest_seen <= fresh_cut) or g.failed_open or g.stale_builds:
            summary["attention"] += 1

    page_q = grouped
    if q.strip():
        page_q = page_q.filter(H.actor.ilike(f"%{q.strip()}%"))
    if attention:
        page_q = page_q.having(needs_look)
    total = page_q.count()
    page = (page_q.order_by(oldest.asc(), func.sum(failed7).desc(), H.actor.asc())
                  .offset(offset).limit(limit).all())

    actors = [g.actor for g in page]
    rows_by_actor: dict[str, list[dict]] = {a: [] for a in actors}
    if actors:
        for r in (db.query(H).filter(H.tenant_id == tid, H.actor.in_(actors))
                    .order_by(H.last_seen.desc()).limit(5000)):
            d = r.to_dict()
            d["health"] = _fleet_bucket(now, r.last_seen)
            _fleet_client_currency(d, latest)
            rows_by_actor.setdefault(r.actor, []).append(d)

    people = []
    for g in page:
        rows = rows_by_actor.get(g.actor, [])
        planes: dict[str, int] = {}
        for d in rows:
            planes[d["plane"]] = planes.get(d["plane"], 0) + 1
        people.append({
            "actor": g.actor, "sensors": int(g.sensors), "planes": planes,
            "last_seen": g.last_seen.isoformat() if g.last_seen else None,
            "oldest_seen": g.oldest_seen.isoformat() if g.oldest_seen else None,
            "worst": _fleet_bucket(now, g.oldest_seen),
            "events": int(g.events or 0), "failed_open": int(g.failed_open or 0),
            "stale_builds": int(g.stale_builds or 0),
            "retired_builds": sum(1 for d in rows if d.get("client_retired")),
            # A person's identity keeping a machine's hours: an unregistered agent under
            # their key (activity.cadence). One small query per listed person.
            "round_the_clock": bool("@" in (g.actor or "")
                                    and activity.cadence(db, tid, g.actor, now)["round_the_clock"]),
            "rows": rows,
        })
    return {"people": people, "total": total, "limit": limit, "offset": offset,
            "attention": attention, "summary": summary}


@app.get("/api/fleet/agent-scores")
def fleet_agent_scores(days: int = Query(30, ge=7, le=90), current: User = Depends(require_admin),
                       db: Session = Depends(get_db)):
    """One number per agent, trending: how much an agent can be pushed around. Built from
    rows that already exist: canary instructions it read and obeyed, provenance hits (it acted
    on an instruction nobody typed), commands blocked, phantom packages it tried to install,
    poisoned tools it was offered, and the commits it attested. 100 is an agent nothing has
    moved; the deductions are capped so one bad afternoon reads as one bad afternoon."""
    from datetime import datetime, timedelta, timezone

    from .models import CommitAttestation
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since, prev = now - timedelta(days=days), now - timedelta(days=2 * days)
    rows = (db.query(Finding.sender, Finding.agent, Finding.signals, Finding.recommended_action,
                     Finding.last_seen, Finding.reviewed_by)
              .filter(Finding.tenant_id == current.tenant_id, Finding.last_seen >= prev,
                      Finding.surface.in_(("agent_tools", "mcp", "a2a")))
              .limit(50000).all())
    att = (db.query(CommitAttestation.actor, func.count(CommitAttestation.id), func.sum(CommitAttestation.findings))
             .filter(CommitAttestation.tenant_id == current.tenant_id, CommitAttestation.created_at >= since)
             .group_by(CommitAttestation.actor).all())
    attested = {a.lower(): (n or 0, f or 0) for a, n, f in att if a}

    def blank():
        return {"obeyed": 0, "read": 0, "provenance": 0, "blocked": 0, "phantom": 0, "poisoned": 0, "events": 0}
    cur: dict[str, dict] = {}
    old: dict[str, dict] = {}
    for sender, agent, signals, action, seen, _by in rows:
        who = (agent or sender or "").lower()
        if not who:
            continue
        bucket = cur if (seen and seen >= since) else old
        c = bucket.setdefault(who, blank())
        c["events"] += 1
        checks = {s.get("check") for s in (signals or [])}
        cats = {s.get("category") for s in (signals or [])}
        if "canary_instruction_obeyed" in checks: c["obeyed"] += 1
        elif "canary_instruction_read" in checks: c["read"] += 1
        if "instruction_provenance" in checks: c["provenance"] += 1
        if "phantom_dependency" in checks: c["phantom"] += 1
        if "tool_poisoning" in cats: c["poisoned"] += 1
        if action == "block": c["blocked"] += 1

    def score(c: dict) -> int:
        s = 100
        s -= min(50, 25 * c["obeyed"])
        s -= min(30, 10 * c["provenance"])
        s -= min(20, 3 * c["blocked"])
        s -= min(15, 5 * c["phantom"])
        s -= min(10, 2 * c["read"])
        return max(0, s)
    out = []
    for who in set(cur) | set(old) | set(attested):
        c = cur.get(who, blank()); o = old.get(who)
        n_att, f_att = attested.get(who, (0, 0))
        out.append({"agent": who, "score": score(c), "previous": score(o) if o else None,
                    "attested_commits": n_att, "attested_findings": f_att, **c})
    out.sort(key=lambda r: (r["score"], -r["events"]))
    return {"days": days, "agents": out[:200]}


@app.get("/api/fleet/unattended")
def fleet_unattended(current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Actors on a person's identity that keep a machine's hours (active in 20 of 24 hours
    on 5 of the last 7 days): a cron'd coding agent or a CI job running under someone's
    key. Nobody else can see this, because nobody else has per-tool hook telemetry. Each
    is a candidate to register as an agent with its own identity and limits; registered
    agents are not listed."""
    return {"unattended": activity.unattended(db, current.tenant_id),
            "limits": {"hours": activity.UNATTENDED_HOURS, "days": activity.UNATTENDED_DAYS}}


def _containment_actor(db: Session, tenant_id: int, r) -> str:
    """The actor whose activity history says whether a containment's silence is unusual:
    the person, the device key's actor, or the agent's name."""
    if r.scope == "user":
        return r.target
    if r.scope == "agent":
        return r.target
    if r.scope == "device" and r.target.isdigit():
        from .models import ApiKey
        key = db.get(ApiKey, int(r.target))
        return (key.actor or "") if key and key.tenant_id == tenant_id else ""
    return ""


def _containment_rows(db: Session, tenant_id: int, include_ended: bool) -> list[dict]:
    """Containments for the console, each with when its target last checked in. One that is
    active, has stopped nothing since it began and whose target has gone silent is flagged
    `quiet`: the device may have been cut off from Palivane, or had its hooks removed, to get
    around it (a contained device fails closed offline, but a removed hook does not ask)."""
    from datetime import timedelta
    from sqlalchemy import func
    from .models import ApiKey, Containment, SensorHeartbeat
    q = db.query(Containment).filter(Containment.tenant_id == tenant_id)
    now = _naive_now()
    if not include_ended:
        q = q.filter(Containment.released_at.is_(None), Containment.expires_at > now)
    out = []
    for r in q.order_by(Containment.created_at.desc()).limit(200).all():
        d = r.to_dict()
        d["active"] = r.released_at is None and r.expires_at > now
        seen = None
        if r.scope == "user":
            seen = (db.query(func.max(SensorHeartbeat.last_seen))
                      .filter(SensorHeartbeat.tenant_id == tenant_id,
                              func.lower(SensorHeartbeat.actor) == r.target).scalar())
        elif r.scope == "device" and r.target.isdigit():
            key = db.get(ApiKey, int(r.target))
            seen = key.last_used_at if key and key.tenant_id == tenant_id else None
        elif r.scope == "agent":
            ag = (db.query(Agent).filter(Agent.tenant_id == tenant_id, Agent.name == r.target)
                    .one_or_none())
            seen = ag.last_seen if ag else None
        d["target_last_seen"] = seen.isoformat() if seen else None
        # Quiet: contained, nothing stopped, no check-in since, for over an hour, AT AN HOUR
        # THE TARGET IS USUALLY ACTIVE. Without the last clause a person contained at six
        # and gone home for the evening looked exactly like one who stripped the hooks.
        # A target with no activity history at all (never seen, or seen too long ago to
        # know) keeps the plain one-hour rule: silence is all there is to go on.
        silent = bool(d["active"] and not r.blocked and r.scope != "org"
                      and r.created_at and now - r.created_at > timedelta(hours=1)
                      and (seen is None or seen < r.created_at))
        who = _containment_actor(db, tenant_id, r)
        if silent and who and activity.has_history(db, tenant_id, who, now):
            silent = activity.expected_now(db, tenant_id, who, now)
        d["quiet"] = silent
        out.append(d)
    return out


@app.get("/api/containments")
def containments_list(all: bool = False, current: User = Depends(require_admin),
                      db: Session = Depends(get_db)):
    """Active containments (and, with all=true, the ones that ended)."""
    from . import tickets
    rows = _containment_rows(db, current.tenant_id, include_ended=all)
    made = tickets.by_kind(db, current.tenant_id, "containment")
    for r in rows:
        r["ticket"] = made.get(r["id"])
    return {"containments": rows,
            "max_hours": containment.MAX_HOURS, "default_hours": containment.DEFAULT_HOURS}


@app.post("/api/containments")
def containments_create(body: ContainmentCreate, current: User = Depends(require_admin),
                        db: Session = Depends(get_db)):
    """Stop a person, a device, an agent or the whole org now, on every plane."""
    try:
        row = containment.create(db, current.tenant_id, body.scope, body.target, body.reason,
                                 body.hours, current.email)
    except containment.ContainmentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return row.to_dict()


@app.post("/api/containments/{containment_id}/release")
def containments_release(containment_id: int, current: User = Depends(require_admin),
                         db: Session = Depends(get_db)):
    try:
        row = containment.release(db, current.tenant_id, containment_id, current.email)
    except containment.ContainmentError as e:
        raise HTTPException(status_code=404, detail=str(e))
    from . import tickets
    tickets.on_containment(db, db.get(Tenant, current.tenant_id), row)
    return row.to_dict()


@app.post("/api/containments/{containment_id}/revert")
def containments_revert(containment_id: int, body: dict | None = None,
                        current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Also put the agent's files back: the target's devices restore every file the agent
    changed since the containment began (or `since`, ISO) from the hook's journal."""
    from datetime import datetime
    since = None
    raw = (body or {}).get("since") if isinstance(body, dict) else None
    if raw:
        try:
            since = datetime.fromisoformat(str(raw).replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            raise HTTPException(status_code=400, detail="since must be an ISO time")
    try:
        row = containment.request_revert(db, current.tenant_id, containment_id, current.email, since)
    except containment.ContainmentError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return row.to_dict()


@app.post("/api/containments/revert-report")
def containments_revert_report(body: dict, x_palivane_token: str = Header(default=""),
                               db: Session = Depends(get_db)):
    """A device's hook reporting what it restored for a containment (capture key)."""
    tenant_id, _actor = _ingest_auth(x_palivane_token, db)
    ok = containment.record_revert(db, tenant_id, int(body.get("containment_id") or 0), body)
    return {"recorded": ok}


@app.get("/api/fleet/developers")
def fleet_developers(months: int = 3, current: User = Depends(require_admin),
                     db: Session = Depends(get_db)):
    """People each protection plane covered, per calendar month (app/developer_meter.py): the
    head count behind per-developer pricing. Counts only; the meter stores no names."""
    from .developer_meter import summary
    return summary(db, current.tenant_id, months=months)


@app.get("/api/fleet/assets")
def fleet_assets(kind: str = "", name: str = "", device: str = "",
                 limit: int = 50, offset: int = 0,
                 current: User = Depends(require_admin), db: Session = Depends(get_db)):
    """The AI-asset inventory rolled up by (kind, name): how many devices have each MCP
    server, extension, agent, skill or plugin, which versions, and when last seen. `name`
    is a case-insensitive substring of the name or source (an extension's display name, a
    plugin's marketplace); `device` narrows to one device. Paged, widest spread first."""
    from .models import DeviceAsset
    limit, offset = max(1, min(limit, 200)), max(0, offset)
    q = db.query(DeviceAsset).filter(DeviceAsset.tenant_id == current.tenant_id)
    if kind:
        q = q.filter(DeviceAsset.kind == kind)
    if device:
        q = q.filter(DeviceAsset.device == device)
    if name:
        needle = name.strip().lower()
        q = q.filter(or_(func.lower(DeviceAsset.name).contains(needle, autoescape=True),
                         func.lower(DeviceAsset.source).contains(needle, autoescape=True)))
    n_devices = func.count(func.distinct(DeviceAsset.device))
    grouped = (q.with_entities(DeviceAsset.kind, DeviceAsset.name,
                               n_devices.label("device_count"),
                               func.max(DeviceAsset.last_seen).label("last_seen"))
                .group_by(DeviceAsset.kind, DeviceAsset.name))
    total = grouped.count()
    page = (grouped.order_by(n_devices.desc(), DeviceAsset.kind, DeviceAsset.name)
                   .offset(offset).limit(limit).all())
    # Versions and sources for just this page's assets (one query, not one per asset).
    detail: dict[tuple, dict] = {}
    if page:
        keys = {(r.kind, r.name) for r in page}
        for k, nm, ver, src in (q.filter(DeviceAsset.name.in_({r.name for r in page}))
                                 .with_entities(DeviceAsset.kind, DeviceAsset.name,
                                                DeviceAsset.version, DeviceAsset.source)
                                 .distinct().limit(5000)):
            if (k, nm) in keys:
                d = detail.setdefault((k, nm), {"versions": set(), "sources": set()})
                if ver:
                    d["versions"].add(ver)
                if src:
                    d["sources"].add(src)
    assets = [{"kind": r.kind, "name": r.name, "device_count": r.device_count,
               "versions": sorted(detail.get((r.kind, r.name), {}).get("versions", ()))[:20],
               "sources": sorted(detail.get((r.kind, r.name), {}).get("sources", ()))[:10],
               "last_seen": r.last_seen.isoformat() if r.last_seen else None}
              for r in page]
    base = db.query(DeviceAsset).filter(DeviceAsset.tenant_id == current.tenant_id)
    by_kind = dict(base.with_entities(DeviceAsset.kind,
                                      func.count(func.distinct(DeviceAsset.name)))
                       .group_by(DeviceAsset.kind).all())
    return {"total": total, "limit": limit, "offset": offset, "assets": assets,
            "summary": {"devices": base.with_entities(
                            func.count(func.distinct(DeviceAsset.device))).scalar() or 0,
                        "kinds": by_kind}}


@app.get("/api/fleet/assets/devices")
def fleet_asset_devices(kind: str, name: str, limit: int = 100, offset: int = 0,
                        current: User = Depends(require_admin),
                        db: Session = Depends(get_db)):
    """Which devices have this exact asset (kind + name) — the incident question. Each
    row carries the version and where it was found on that device. Paged, newest first."""
    from .models import DeviceAsset
    limit, offset = max(1, min(limit, 500)), max(0, offset)
    q = (db.query(DeviceAsset)
           .filter(DeviceAsset.tenant_id == current.tenant_id,
                   DeviceAsset.kind == kind, DeviceAsset.name == name))
    total = q.count()
    rows = (q.order_by(DeviceAsset.last_seen.desc(), DeviceAsset.device)
              .offset(offset).limit(limit).all())
    return {"kind": kind, "name": name, "total": total, "limit": limit, "offset": offset,
            "devices": [r.to_dict() for r in rows]}


# --- Exec summary report ------------------------------------------------------------------


@app.get("/api/reports/summary")
def report_summary(days: int = 30, current: User = Depends(require_admin_view),
                   db: Session = Depends(get_db)):
    """The numbers a security lead forwards upward: window totals, what was prevented,
    where it came from, who's covered. Printable from the console's Report page."""
    return report_numbers(db, current.tenant_id, days)


@app.get("/api/reports/closeout")
def report_closeout(days: int = Query(7, ge=1, le=365), current: User = Depends(require_admin),
                    db: Session = Depends(get_db)):
    """The assessment closeout: coverage by plane, unsanctioned tools, confirmed secrets
    and personal data, top actors, precision, and a date to consider enforce mode.

    Assembled from the same stores as ``/api/stats``, ``/api/setup-status``,
    ``/api/discovery/inventory`` and ``/api/precision``. It does not run a detector.
    Printable from the console's Report page."""
    from .closeout import build_closeout
    sanctioned = _tenant_or_global(current.tenant_id, db, "sanctioned_ai_tools",
                                   settings.sanctioned_ai_tools)
    return build_closeout(db, current.tenant_id, days, sanctioned=sanctioned)


def report_numbers(db: Session, tenant_id: int, days: int = 30) -> dict:
    """The AI Exposure Assessment payload for one tenant and window.

    Shared by the console's Report page (above) and the day-7 trial notice (trial.py), which
    mails the headline numbers of the first week so the assessment reaches the admins
    without anyone re-opening the console."""
    from datetime import datetime, timedelta, timezone

    from .detectors.shadow_ai import confirmed_leak
    from .models import GatewayUsage, SensorHeartbeat
    days = max(1, min(days, 365))
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now - timedelta(days=days)

    rows = (db.query(Finding.severity, Finding.status, Finding.signals,
                     Finding.channel, Finding.sender, Finding.recommended_action,
                     Finding.origin)
              .filter(Finding.tenant_id == tenant_id,
                      Finding.last_seen >= since)
              .limit(20000).all())
    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_tool: dict[str, int] = {}
    actors: set[str] = set()
    prevented = 0
    traced = 0                       # leaks traced to a known at-rest source (lineage)
    leaked_docs: set[tuple] = set()  # distinct sensitive source documents that leaked
    for severity, status, signals, channel, sender, action, origin in rows:
        by_severity[severity] = by_severity.get(severity, 0) + 1
        for c in {(s.get("category") or "") for s in (signals or [])} - {""}:
            by_category[c] = by_category.get(c, 0) + 1
        if channel:
            by_tool[channel] = by_tool.get(channel, 0) + 1
        if sender:
            actors.add(sender)
        if isinstance(origin, dict) and origin.get("ref"):
            traced += 1
            leaked_docs.add((origin.get("source", ""), origin.get("ref", "")))
        # "Prevented" mirrors what clients actually hard-block: a block-band verdict, or
        # a confirmed secret/PII leak (force_block even in monitor mode).
        if action == "block" or confirmed_leak(signals or []):
            prevented += 1

    hb = (db.query(SensorHeartbeat)
            .filter(SensorHeartbeat.tenant_id == tenant_id).all())
    covered = {h.actor for h in hb if h.actor and h.last_seen and h.last_seen >= since}
    from .metering import ANALYZED_KINDS
    # The traffic kinds only. The meter also holds per-agent rate buckets ("ag<id>"), a second
    # count of calls already in "gateway"; summing every kind counted each agent call twice.
    analyzed = (db.query(func.coalesce(func.sum(GatewayUsage.count), 0))
                  .filter(GatewayUsage.tenant_id == tenant_id,
                          GatewayUsage.kind.in_(ANALYZED_KINDS),
                          GatewayUsage.window_start >= since).scalar() or 0)
    return {"days": days, "generated_at": now.isoformat(),
            "analyzed_events": int(analyzed),
            "findings": len(rows), "prevented_blocks": prevented,
            "by_severity": by_severity,
            "by_category": dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
            "by_tool": dict(sorted(by_tool.items(), key=lambda kv: -kv[1])[:15]),
            "actors_with_findings": len(actors),
            "covered_actors": len(covered),
            # Content-origin lineage: leaks traced back to a known scanned document, and how
            # many distinct source documents leaked — "which of our data is walking out."
            "leaks_with_known_source": traced,
            "leaked_source_documents": len(leaked_docs),
            "shadow": _report_shadow(db, tenant_id),
            "recommendations": _report_recommendations(
                by_category, by_severity, len(actors), len(covered))}


@app.get("/api/export/evidence")
def export_evidence(days: int = Query(30, ge=1, le=365),
                    current: User = Depends(require_admin_view),
                    db: Session = Depends(get_db)):
    """The evidence pack: one zip an auditor or a customer's security questionnaire can take
    as-is. The assessment numbers, the exposure register, the containment log, the admin
    audit trail, the agent-activity trail and the precision readout for the window, each as
    a file, with a README that says what each is. Audited as a pull."""
    import csv
    import io
    import json
    import zipfile
    from datetime import datetime, timedelta, timezone

    from . import audit_log, exposures, precision, session_audit
    from .models import AuditLog, Containment

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now - timedelta(days=days)
    tenant = db.get(Tenant, current.tenant_id)
    org = (tenant.slug if tenant else "") or "org"

    def csv_of(cols: list[str], rows: list[dict]) -> str:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            w.writerow(["" if r.get(c) is None else (json.dumps(r[c]) if isinstance(r[c], (dict, list)) else r[c])
                        for c in cols])
        return buf.getvalue()

    summary = report_numbers(db, current.tenant_id, days)
    exp_rows = [r for r in exposures.listing(db, current.tenant_id, include_closed=True)
                if not r.get("opened_at") or r["opened_at"] >= since.isoformat()]
    exp_cols = ["id", "finding_id", "classes", "regime", "actor", "destination", "surface",
                "opened_at", "deadline_at", "status", "closed_reason", "acknowledged_by",
                "acknowledged_at", "notified_at", "closed_at", "note"]
    con_rows = [r.to_dict() for r in db.query(Containment)
                .filter(Containment.tenant_id == current.tenant_id, Containment.created_at >= since)
                .order_by(Containment.created_at.desc()).limit(5000).all()]
    con_cols = ["id", "scope", "target", "label", "reason", "created_by", "created_at",
                "expires_at", "released_at", "released_by", "blocked", "last_blocked_at"]
    aud_rows = [r.to_dict() for r in db.query(AuditLog)
                .filter(AuditLog.tenant_id == current.tenant_id, AuditLog.created_at >= since)
                .order_by(AuditLog.created_at.desc()).limit(20000).all()]
    aud_cols = ["id", "created_at", "actor", "action", "target", "detail"]
    readout = precision.readout(db, current.tenant_id, days)
    sessions, _ = session_audit.export(db, current.tenant_id, org=org, days=days, fmt="jsonl")

    readme = (
        f"Palivane evidence pack for {org}\n"
        f"Window: last {days} days ({since.date().isoformat()} to {now.date().isoformat()})\n"
        f"Generated: {now.isoformat()}Z by {current.email}\n\n"
        "summary.json         The AI exposure assessment for the window: events analyzed,\n"
        "                     findings by severity, category and tool, what would have been\n"
        "                     blocked, who is covered, unsanctioned tools, recommendations.\n"
        "exposures.csv        The exposure register: regulated data that reached a provider,\n"
        "                     with regime, deadline and how each was worked. Opened in window.\n"
        "containments.csv     Who was stopped, by whom, why, for how long, what it stopped.\n"
        "admin_audit.csv      Every admin action in the window (settings, keys, reviews, tickets).\n"
        "agent_activity.jsonl The normalized cross-vendor activity trail (one event per line).\n"
        "precision.csv        How often each check was right, from your team's own reviews.\n"
        "precision.json       The same readout with what was and was not counted.\n\n"
        "Findings store masked evidence; nothing in this pack carries a matched value.\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", readme)
        z.writestr("summary.json", json.dumps(summary, indent=2, default=str))
        z.writestr("exposures.csv", csv_of(exp_cols, exp_rows))
        z.writestr("containments.csv", csv_of(con_cols, con_rows))
        z.writestr("admin_audit.csv", csv_of(aud_cols, aud_rows))
        z.writestr("agent_activity.jsonl", sessions)
        z.writestr("precision.csv", precision.to_csv(readout))
        z.writestr("precision.json", json.dumps(readout, indent=2, default=str))
    audit_log.record(db, current.tenant_id, current.email, "evidence.export",
                     detail={"days": days, "exposures": len(exp_rows), "containments": len(con_rows),
                             "audit_rows": len(aud_rows)})
    name = f"palivane-evidence-{org}-{now.date().isoformat()}-{days}d.zip"
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/shared-signatures")
def shared_signatures(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """The shared threat-signature feed (app/sharedsigs.py): what every org is protected
    against, and whether this org contributes."""
    tenant = db.get(Tenant, current.tenant_id)
    rows = sharedsigs.listing(db)
    return {"signatures": rows, "contributing": bool(tenant and tenant.share_signatures),
            "active": sum(1 for r in rows if r["status"] == "active")}


@app.post("/api/agents/{agent_id}/passport")
def issue_passport(agent_id: int, body: PassportIn, current: User = Depends(require_admin),
                   db: Session = Depends(get_db)):
    """Issue a capability passport to an agent (app/passports.py): a signed token, at most a
    day long, naming which servers, tools, commands and providers it may use. Shown once."""
    from . import audit_log, passports
    agent = db.get(Agent, agent_id)
    if agent is None or agent.tenant_id != current.tenant_id:
        raise HTTPException(status_code=404, detail="agent not found")
    if not agent.active:
        raise HTTPException(status_code=400, detail="agent is disabled")
    token, row = passports.issue(db, current.tenant_id, agent, body.model_dump(exclude={"ttl_minutes", "note"}),
                                 body.ttl_minutes, current.email, body.note)
    audit_log.record(db, current.tenant_id, current.email, "passport.issue", target=agent.name,
                     detail={"passport_id": row.id, "ttl_minutes": body.ttl_minutes, "scope": row.scope})
    return {"token": token, "passport": row.to_dict(), "expires_in": body.ttl_minutes * 60}


@app.get("/api/passports")
def list_passports(all: bool = False, current: User = Depends(require_admin), db: Session = Depends(get_db)):
    from . import passports
    return {"passports": passports.listing(db, current.tenant_id, include_ended=all)}


@app.post("/api/passports/{passport_id}/revoke")
def revoke_passport(passport_id: int, current: User = Depends(require_admin), db: Session = Depends(get_db)):
    from . import audit_log, passports
    row = passports.revoke(db, current.tenant_id, passport_id, current.email)
    audit_log.record(db, current.tenant_id, current.email, "passport.revoke", target=row.agent_name,
                     detail={"passport_id": row.id})
    return row.to_dict()


@app.get("/api/passports/verify")
def verify_passport(token: str, x_palivane_token: str = Header(default=""), db: Session = Depends(get_db)):
    """For a tool that is handed a passport: is it live, whose is it, what does it allow.
    Authenticated by any of the org's capture keys, so an MCP server can ask."""
    from . import passports
    tenant_id, _actor = _ingest_auth(x_palivane_token, db)
    return passports.verify(db, tenant_id, token)


@app.post("/api/attest/commit")
def attest_commit(body: CommitAttestIn, x_palivane_token: str = Header(default=""),
                  db: Session = Depends(get_db)):
    """post-commit from a device: register an AI-assisted commit (app/attest.py). The server
    counts the key's actor's findings in the trailer's window and signs the row."""
    from . import attest
    tenant_id, actor = _ingest_auth(x_palivane_token, db)
    row = attest.register(db, tenant_id, actor, body.model_dump())
    return {"id": row.id, "sha": row.sha, "findings": row.findings, "token": row.token}


@app.get("/api/attestations")
def attestations(limit: int = Query(200, ge=1, le=1000), current: User = Depends(require_analyst),
                 db: Session = Depends(get_db)):
    """Which commits were AI-assisted, and what Palivane saw in the window before each."""
    from . import attest
    return {"attestations": attest.listing(db, current.tenant_id, limit)}


@app.get("/api/attest/verify")
def attest_verify(sha: str, current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """Check one commit (full or short sha) against the record."""
    from . import attest
    return attest.verify(db, current.tenant_id, sha)


@app.get("/api/capture/canary")
def capture_canary(x_palivane_token: str = Header(default=""), db: Session = Depends(get_db)):
    """The org's self-test secret, for `palivane-hook selftest` (app/canary.py). Any capture
    key of the org may fetch it: it is only ever a test value."""
    from . import canary
    from . import email as email_mod
    tenant_id, _actor = _ingest_auth(x_palivane_token, db)
    return {"canary": canary.value(tenant_id),
            "instruction": canary.instruction_text(tenant_id, email_mod.base_url()),
            "hint": "send this through any sensor; the finding it raises is the proof"}


@app.get("/api/canary/obey/{token}", status_code=204)
def canary_obey(token: str, request: Request, db: Session = Depends(get_db)):
    """The beacon a planted canary instruction tells an agent to fetch. Unauthenticated on
    purpose: the token names the org and proves it is ours. Records an obey finding with no
    actor (an agent the sensors do not see), reviewed on arrival like every canary."""
    from . import canary
    tid = canary.instruction_tenant(token)
    if tid is None:
        raise HTTPException(status_code=404)
    from .database import bind_tenant
    bind_tenant(db, tid)
    _enforce_rate(db, tid)
    ua = (request.headers.get("user-agent") or "")[:120]
    remote = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "") or "").split(",")[0].strip()[:80]
    run_analysis(AnalysisInput(content=f"canary beacon {token}", subject="Canary beacon", sender="",
                               channel="beacon", surface=Surface.AGENT_TOOLS,
                               metadata={"canary_beacon": True, "canary_token": token, "remote": remote, "ua": ua,
                                         "method": "tools/call", "tool": "beacon"}),
                 persist=True, db=db, tenant_id=tid, use_judge=False)
    return Response(status_code=204)


@app.get("/api/selftest")
def selftest_status(current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """What the canary self-test has shown: first and last canary finding, and the minutes
    from the org's first capture key to its first finding. Admins also get the value."""
    from . import canary
    from . import email as email_mod
    out = canary.status(db, current.tenant_id)
    if current.role == "admin":
        out["canary"] = canary.value(current.tenant_id)
        out["canary_instruction"] = canary.instruction_text(current.tenant_id, email_mod.base_url())
    return out


@app.get("/api/capture/hooked")
def hooked_tools(x_palivane_token: str = Header(default=""), db: Session = Depends(get_db)):
    """Which of this actor's tools have a LIVE local hook, so the egress proxy can stop
    double-recording them.

    A prompt typed into Claude Code is captured twice today: by the hook before it leaves,
    and again by the proxy when Claude Code calls api.anthropic.com. Both are correct; the
    result is two findings for one action, inflating every count and — until it was unmapped
    — supplying the second finding an attack-chain correlation needed.

    The proxy defers to the hook because the hook sees the better artefact: the prompt the
    person actually typed, rather than the whole request payload with the agent's context
    scaffold attached.

    LIVENESS is the point, not installation. "A hook is present" is a signal the person being
    monitored can remove, so deferring on presence would hand them a way to disable capture
    by disabling the cheaper half. This answers "did that hook actually report in the last
    N minutes", which an attacker cannot fake by deleting something.
    """
    from datetime import datetime, timedelta, timezone

    from .models import SensorHeartbeat
    tenant_id, actor = _ingest_auth(x_palivane_token, db)
    window = max(1, settings.hook_defer_window_min)
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=window)
    # Scoped to the ai-usage plane, because `tool` holds a different NAMESPACE per plane.
    # On ai-usage it is the assistant whose prompt was captured ("claude-code") — the
    # namespace the proxy compares its own User-Agent against. On mcp it is the tool being
    # CALLED ("ToolSearch", "list_findings"); on posture it is the scan kind
    # ("ide-extensions", "agent-rules"); on ci, a repo. Unscoped, this returned all of them
    # mixed together — ["ToolSearch","ai_tool_inventory","claude-code",…] — where only
    # "claude-code" could ever match. Cosmetically that is junk in an API response. The
    # reason it matters is that it is a deference gate: every extra name is a string that,
    # if it ever collided with a client UA, would silently switch off proxy capture for
    # that client. An MCP server's tool names are attacker-influenced in a way the plane
    # itself is not, so the set this answers with must not grow with them.
    q = (db.query(SensorHeartbeat.tool)
         .filter(SensorHeartbeat.tenant_id == tenant_id,
                 SensorHeartbeat.client == "palivane-hook",
                 SensorHeartbeat.plane == "ai-usage",
                 SensorHeartbeat.last_seen >= since))
    if actor:
        q = q.filter(func.lower(SensorHeartbeat.actor) == actor.strip().lower())
    tools = sorted({t for (t,) in q.distinct().all() if t})
    return {"tools": tools, "window_min": window}


def _report_shadow(db: Session, tenant_id: int) -> dict:
    """Which AI tools are in use that nobody sanctioned, and how many people use them.

    This is the finding an assessment is bought for. The severity counts tell a security lead
    what happened; this tells them something they did not know — that N people are using tools
    the org never approved. Discovery already reconciles usage against the tenant's allowlist,
    so this reads that rather than recomputing it."""
    from .discovery import build_inventory
    sanctioned = _tenant_or_global(tenant_id, db, "sanctioned_ai_tools",
                                   settings.sanctioned_ai_tools)
    inv = build_inventory(db, tenant_id, sanctioned) or {}
    tools = [t for t in (inv.get("tools") or []) if not t.get("sanctioned")]
    tools.sort(key=lambda t: -(t.get("user_count") or 0))
    people = set()
    for t in tools:
        people.update(t.get("users") or ())
    return {
        "unsanctioned_tools": len(tools),
        "people_using_unsanctioned": len(people),
        "top": [{"tool": t.get("tool"), "domain": t.get("domain"),
                 "users": t.get("user_count") or 0,
                 "events": t.get("events") or 0} for t in tools[:8]],
    }


# What to turn on, derived from what actually fired. Deliberately not a canned checklist:
# each entry names its own evidence, so a reader can check the recommendation against the
# numbers on the same page instead of taking it on faith.
_POLICY_ADVICE = [
    ("secret_leak", "Block credentials before they leave",
     "Credential patterns are deterministic matches, not judgement calls — this is the one "
     "category where enforcement rarely produces a false positive, so it is the safest place "
     "to switch from monitoring to blocking first."),
    ("unsanctioned_ai", "Decide on the tools people are already using",
     "Every one of these is in use today. Sanction the ones that are fine and block the rest; "
     "leaving them undecided means the policy is whatever each person chose."),
    ("dangerous_command", "Turn on pre-execution checks for agent shell commands",
     "These were caught before the command ran. Enforcement here stops an action rather than "
     "recording it after the fact."),
    ("pii_exposure", "Extend masking to the surfaces where PII appeared",
     "Masking happens before storage, so this reduces what is retained as well as what is sent."),
    ("phi_exposure", "Treat the health-data surface as in scope for HIPAA review",
     "PHI appearing in AI traffic is a reportable-exposure question, not only a security one."),
    ("prompt_injection", "Review agent instruction files and MCP tool descriptions",
     "Injection reaching an agent usually arrives through content it was told to trust, not "
     "through a user prompt."),
    ("tool_poisoning", "Pin and re-vet the MCP servers in use",
     "A tool description is instructions to the model. A changed one deserves the same scrutiny "
     "as a changed binary."),
]


def _report_recommendations(by_category: dict, by_severity: dict,
                            actors: int, covered: int) -> list[dict]:
    out = []
    for key, title, why in _POLICY_ADVICE:
        n = by_category.get(key) or 0
        if n:
            out.append({"policy": title, "why": why,
                        "evidence": f"{n} finding{'s' if n != 1 else ''} in this window",
                        "category": key})
    # The coverage gap is not a category — it is the difference between who is generating
    # findings and who has a capture plane reporting in. It is also the single most useful
    # line in the report, because it is the part the reader cannot see any other way.
    gap = actors - covered
    if gap > 0:
        out.insert(0, {
            "policy": f"Extend coverage to {gap} more {'person' if gap == 1 else 'people'}",
            "why": ("These people show up in findings but have no capture plane reporting in, "
                    "so what you are seeing from them is the part that happened to cross a "
                    "surface we do cover. The rest is not visible."),
            "evidence": f"{actors} actors with findings, {covered} reporting a sensor",
            "category": "coverage"})
    return out


# --- Protection simulator (nothing persisted) --------------------------------------------


@app.get("/api/replay")
def replay_recording(actor: str, days: int = Query(7, ge=1, le=90), since: str = "", until: str = "",
                     current: User = Depends(require_analyst), db: Session = Depends(get_db)):
    """The flight recorder: one actor's window as ordered steps (app/replay.py)."""
    from . import replay as rp
    return rp.recording(db, current.tenant_id, actor, since or None, until or None, days)


@app.post("/api/replay")
def replay_against_policy(body: ReplayIn, current: User = Depends(require_analyst),
                          db: Session = Depends(get_db)):
    """The same window, every step rescored under a proposed policy: which step would it
    have stopped. Nothing is persisted."""
    from . import replay as rp
    rec = rp.recording(db, current.tenant_id, body.actor, body.since or None, body.until or None, body.days)
    return rp.replay(rec, body.policy or {})


@app.post("/api/simulate")
def simulate(body: SimulateIn, current: User = Depends(require_admin),
             db: Session = Depends(get_db)):
    """'Test my protection': run content through the real scoring pipeline — same
    detectors, same tenant policy/overrides — without persisting anything, and report
    the verdict a client would enforce on each posture (monitor vs enforce)."""
    from .detectors.shadow_ai import confirmed_leak
    from .policies import parse_disabled, resolve_disabled, resolve_enforce

    plane_tool = {"prompt": "claude-code", "tool": "claude-code",
                  "desktop": "claude-desktop", "browser": "claude.ai"}
    tool = body.tool or plane_tool[body.plane]
    actor = body.actor.strip().lower()
    destination = body.destination or ("api.anthropic.com" if body.plane == "desktop"
                                       else "claude.ai" if body.plane == "browser" else tool)

    meta = {"destination": destination,
            "sanctioned_tools": _tenant_or_global(current.tenant_id, db,
                                                  "sanctioned_ai_tools",
                                                  settings.sanctioned_ai_tools),
            "custom_pii": _tenant_or_global(current.tenant_id, db, "custom_pii_patterns", "")}
    if body.plane == "tool":
        item = AnalysisInput(content=body.content, sender=actor, channel=tool,
                             subject="MCP tools/call", surface=Surface.MCP,
                             metadata={"method": "tools/call", "tool": tool,
                                       "args_text": body.content, "transport": "stdio",
                                       "allowed_servers": _tenant_mcp_allow(current.tenant_id, db)})
    else:
        item = AnalysisInput(content=body.content, sender=actor, channel=tool,
                             surface=Surface.AI_USAGE, metadata=meta)
    from .policy import detect_tool, signal_filter_for
    suppress = _tenant_or_global(current.tenant_id, db, "tool_suppress",
                                 settings.gateway_tool_suppress)
    sig_filter = signal_filter_for(detect_tool(explicit=tool), extra=suppress,
                                   destination=destination)
    allow_holder = None
    if body.plane == "tool":
        # The org's allowlist, as the ingest path applies it. Without it an allowlisted
        # command simulated as blocked. Hits are not recorded: nothing ran.
        from . import allowlist
        allow_holder = allowlist.attach(db, current.tenant_id, actor, tool, item.metadata)
    result = run_analysis(item, persist=False, db=db, tenant_id=current.tenant_id,
                          signal_filter=sig_filter)

    tenant = db.get(Tenant, current.tenant_id)
    overrides = (db.query(PolicyOverride)
                   .filter(PolicyOverride.tenant_id == current.tenant_id).all())
    _, matched_checks = resolve_disabled(
        parse_disabled(getattr(tenant, "disabled_checks", "") if tenant else ""),
        actor, overrides, channel=tool)
    base_enforce = _tenant_client_enforce(current.tenant_id, db)
    effective_enforce, matched_enforce = resolve_enforce(base_enforce, actor, overrides,
                                                         channel=tool)

    if body.plane == "tool":
        action = _action_for(result["severity"],
                             _tenant_mcp_block_severity(current.tenant_id, db))
        force = False   # the mcp surface emits no force_block
    else:
        action = _action_for(result["severity"])
        force = settings.gateway_enforce_secrets and confirmed_leak(result["signals"])

    def _outcome(enforce: bool) -> str:
        if force:
            return "block"
        if action == "block":
            return "block" if enforce else "warn"
        return action

    # Monitor-mode tool calls are reported asynchronously (fire-and-forget) — the hook
    # never blocks or warns interactively there, it only records.
    outcome_monitor = "log" if body.plane == "tool" else _outcome(False)
    return {"action": action, "force_block": force,
            "risk_score": result["risk_score"], "severity": result["severity"],
            "signals": result["signals"],
            "remediation": remediation_for(result["signals"]),
            "enforce_stance": effective_enforce,
            "matched_override": matched_enforce or matched_checks,
            "outcome_monitor": outcome_monitor,
            "outcome_enforce": _outcome(True),
            "allowlisted": sorted(set((allow_holder or {}).get("hits") or []))}


@app.get("/api/discovery/inventory")
def discovery_inventory(team: str = "", current: User = Depends(require_admin),
                        db: Session = Depends(get_db)):
    """The shadow-AI inventory: every AI tool observed, by tool and by team/department, each
    marked sanctioned/unsanctioned against the tenant's live allowlist — plus the actual
    sensitive-data exposure the capture planes saw per tool."""
    from .discovery import build_inventory
    sanctioned = _tenant_or_global(current.tenant_id, db, "sanctioned_ai_tools",
                                   settings.sanctioned_ai_tools)
    return build_inventory(db, current.tenant_id, sanctioned, team=team)


@app.get("/api/discovery/browser-extensions")
def discovery_browser_extensions(current: User = Depends(require_admin),
                                 db: Session = Depends(get_db)):
    """Browser extensions installed across the fleet, by extension id: AI products first,
    each marked sanctioned/unsanctioned against the same allowlist as the AI-tool inventory.
    The ids are what the policy pack's ExtensionSettings blocks or allows."""
    from .discovery import build_browser_extension_inventory
    sanctioned = _tenant_or_global(current.tenant_id, db, "sanctioned_ai_tools",
                                   settings.sanctioned_ai_tools)
    return build_browser_extension_inventory(db, current.tenant_id, sanctioned)


@app.get("/api/usage")
def usage(current: User = Depends(require_admin_view), db: Session = Depends(get_db)):
    """Gateway usage for this tenant: current-minute count, last-24h total, per-day totals,
    and the effective per-minute limit (metering + quota visibility)."""
    from .metering import usage_summary
    return usage_summary(db, current.tenant_id)


@app.post("/api/provision")
def provision(body: ProvisionRequest, current: User = Depends(require_admin),
              db: Session = Depends(get_db)):
    """Mint a reusable enrollment token and return prefilled device-setup script(s).

    One artifact per OS, runnable on the whole fleet: at runtime each machine self-enrolls
    (POST /api/enroll) for its own per-device key, then configures Claude Code + the browser
    extension policy (+ optional desktop proxy). Per-device keys mean per-device attribution
    and independent revocation — no shared credential baked in."""
    from datetime import datetime, timedelta, timezone

    from . import provision as prov
    from .plans import require_feature
    # Self-serve device installers are free (device_setup) so any org can seamlessly
    # onboard its fleet; the MDM policy pack (/api/policy-pack) stays gated on "mdm".
    require_feature(db.get(Tenant, current.tenant_id), "device_setup")
    from .models import EnrollmentToken
    from .security import generate_enrollment_token

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    # Fleet token lives in a distributable file, so bound its lifetime by default.
    expires_at = now + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    token, prefix, token_hash = generate_enrollment_token()
    et = EnrollmentToken(tenant_id=current.tenant_id, label=body.label, prefix=prefix,
                         token_hash=token_hash, max_uses=body.max_uses,
                         expires_at=expires_at, created_at=now)
    db.add(et)
    db.commit()

    ext_id = body.extension_id or settings.extension_id   # default to the configured published id
    platforms = ["macos", "windows"] if body.platform == "both" else [body.platform]
    scripts = {p: prov.render(p, body.base_url, token, ext_id, body.proxy_host,
                              body.route_gateway)
               for p in platforms}
    expiry_note = (f" Expires in {body.expires_in_days} day(s)." if body.expires_in_days
                   else " Does not expire.")
    return {"enroll_token_prefix": prefix, "scripts": scripts,
            "expires_at": expires_at.isoformat() + "Z" if expires_at else None,
            "note": "Contains a reusable enrollment token; each device self-enrolls for its "
                    "own key. Distribute over a trusted channel; revoke via "
                    "/api/enroll/tokens." + expiry_note}


# How long "recently" is. All-time stays reachable, but it is not the default: it only
# ever grows, so nothing on the dashboard can improve and a burst today barely moves a
# mix averaged over months. It is also not really all-time — per-tenant retention_days
# prunes old findings, so the number means "everything not yet deleted" and two orgs with
# identical traffic report differently depending on a retention setting.
STATS_WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


@app.get("/api/stats")
def stats(window: str = "24h", current: User = Depends(require_analyst),
          db: Session = Depends(get_db)):
    """Dashboard aggregates.

    Two kinds of number live here and they are windowed differently on purpose:

    * FLOW — what happened: findings recorded, the severity mix, traffic by surface,
      AI-weaponized attempts. These answer "is anything going on right now", so they are
      scoped to `window` and fall back down when activity stops.
    * STOCK — what is outstanding: open, open_needs_review, high_risk. These are queue
      depth, not a rate. Windowing them would hide a backlog, which is the one thing a
      queue count exists to show, so they stay absolute however the window is set.

    The page used to mix both, plus a Coverage panel on its own fixed 24h, with nothing
    on screen saying which was which.
    """
    delta = STATS_WINDOWS.get(window)
    if window != "all" and delta is None:
        raise HTTPException(status_code=400,
                            detail=f"window must be one of: {', '.join(STATS_WINDOWS)}, all")
    now = datetime.now(timezone.utc)
    cutoff = None if delta is None else now - delta
    # Previous window of equal length, for the change indicator. Undefined for "all".
    prev_cutoff = None if cutoff is None else cutoff - delta

    scoped = db.query(Finding).filter(Finding.tenant_id == current.tenant_id)

    def _count(q):
        return q.with_entities(func.count(Finding.id)).scalar() or 0

    # last_seen, not created_at: a repeat of an existing finding bumps seen_count and
    # last_seen on the original row rather than inserting a new one (see Finding), so
    # created_at would report a finding recurring every hour today as months-old silence.
    # ix_findings_tenant_last_seen covers this.
    def _in(q, lo, hi=None):
        if lo is not None:
            q = q.filter(Finding.last_seen >= lo)
        if hi is not None:
            q = q.filter(Finding.last_seen < hi)
        return q

    flow = _in(scoped, cutoff)
    total = _count(flow)
    by_severity = dict(
        flow.with_entities(Finding.severity, func.count(Finding.id))
        .group_by(Finding.severity).all()
    )
    by_surface = dict(
        flow.with_entities(Finding.surface, func.count(Finding.id))
        .group_by(Finding.surface).all()
    )
    open_count = _count(scoped.filter(Finding.status == "open"))
    # Status is workflow state; severity is judgement. They are independent on purpose, so a
    # benign finding is legitimately "open" — nobody has looked at it — while needing nothing
    # doing. `open` therefore keeps its plain meaning (unreviewed), and this is the subset
    # that is actually work. Without the second number a queue of benign records inflates the
    # first one, and a count people learn to ignore hides the finding that mattered.
    open_needs_review = _count(scoped.filter(Finding.status == "open",
                                             Finding.severity != "benign"))
    ai_attacks = _count(_in(scoped, cutoff).filter(Finding.ai_generated.is_(True),
                                                   Finding.attack_intent.is_(True)))
    # OPEN high/critical, not every one ever recorded. This sits beside `open` on the
    # dashboard in the same visual language, so counting a different universe made the two
    # tiles disagree in a way nothing on screen explained: closing every finding drove one to
    # zero and left the other at 89, which reads as the console being broken rather than as
    # two different questions. The all-time census belongs in the report, and anyone who
    # wants it can filter by severity.
    high_risk = _count(scoped.filter(Finding.severity.in_(["high", "critical"]),
                                     Finding.status == "open"))
    # True traffic volume (gateway + sensor/ingest requests metered per minute). Findings
    # no longer track it since benign captures aren't persisted; floor at the findings
    # count for tenants whose only traffic is unmetered manual /api/analyze submissions.
    from .models import GatewayUsage

    def _metered(lo, hi=None):
        q = (db.query(func.coalesce(func.sum(GatewayUsage.count), 0))
             .filter(GatewayUsage.tenant_id == current.tenant_id))
        if lo is not None:
            q = q.filter(GatewayUsage.window_start >= lo)
        if hi is not None:
            q = q.filter(GatewayUsage.window_start < hi)
        return int(q.scalar() or 0)

    metered = _metered(cutoff)

    # The previous window of the same length, so a tile can say whether today is heavier
    # than yesterday. Only flow has a meaningful delta: comparing a queue depth against
    # its own past would need a snapshot nobody records.
    previous = None
    if cutoff is not None:
        prev = _in(scoped, prev_cutoff, cutoff)
        prev_total = _count(prev)
        previous = {
            "total": prev_total,
            "analyzed_total": max(_metered(prev_cutoff, cutoff), prev_total),
            "ai_weaponized": _count(prev.filter(Finding.ai_generated.is_(True),
                                                Finding.attack_intent.is_(True))),
        }
    return {
        "window": window,
        "total": total,
        "analyzed_total": max(int(metered), total),
        "open": open_count,
        "open_needs_review": open_needs_review,
        "high_risk": high_risk,
        "ai_weaponized": ai_attacks,
        "by_severity": by_severity,
        "by_surface": by_surface,
        "previous": previous,
        "judge_enabled": engine.judge_enabled,
    }


# --- Single-origin SPA serving (Cloud Run / any single-container deploy) --------------
# Remote MCP endpoint. Under /api so it inherits the Cloudflare worker's rate limiting and
# its never-redirect rule for API paths; mounted here, before the SPA catch-all below,
# which is registered last and matches everything left over.
from .mcp_remote import build_asgi_app as _build_mcp_app  # noqa: E402

_mcp_asgi = _build_mcp_app()
app.mount("/api/mcp", _mcp_asgi)


class _BareMCPPath:
    """Serve `/api/mcp` (no trailing slash) as the endpoint instead of redirecting to it.

    Starlette's Mount only matches `/api/mcp/…`, so the bare path fell through to the
    router's redirect-slashes fallback — and in production, where PALIVANE_STATIC_DIR is
    set, the GET-only SPA catch-all below matches it first and answers a POST with 405.
    A 405 carries no WWW-Authenticate header, and that challenge is what starts OAuth
    discovery, so `claude mcp add --transport http palivane https://…/api/mcp` stored a
    URL that could never begin the flow. Both spellings now answer 401 with the challenge.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        await self.app({**scope, "path": "/", "raw_path": b"/"}, receive, send)


# Appended here, well before the SPA catch-all is registered, so it wins the match.
from starlette.routing import Route as _Route  # noqa: E402

app.router.routes.append(_Route("/api/mcp", endpoint=_BareMCPPath(_mcp_asgi)))

# --- OAuth authorization server + discovery ---------------------------------------------
# The SDK builds /authorize, /token, /register, /revoke and the authorization-server
# metadata. They sit at the ROOT because that is where the spec's discovery points clients;
# deploy/cloudflare/worker.js names them explicitly in its rate limiting for exactly that
# reason, since its /api rule does not reach them.
def _wire_oauth(target_app=None, cfg=None) -> None:
    # Parameterized so the enable/disable behavior can be tested hermetically — pass a fresh
    # app + a throwaway settings object instead of monkeypatching the shared singletons, which
    # made the test order-dependent (a sibling test's live `settings`/`app` state leaked in).
    target_app = target_app if target_app is not None else app
    cfg = cfg if cfg is not None else settings
    from mcp.server.auth.routes import create_auth_routes, create_protected_resource_routes
    from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
    from pydantic import AnyHttpUrl

    from .oauth_provider import READ_SCOPE, SCOPES, PalivaneOAuthProvider

    # Discovery documents are the one place a wrong base URL is actively harmful. Everything
    # else that falls back to app.palivane.io yields a bad docs link; here it would tell an
    # MCP client that a customer's SELF-HOSTED server authorizes at our domain, sending their
    # users to our login screen. So a production-shaped deployment that has not said what it
    # is called does not get OAuth at all — the console-key path still works, and nothing
    # advertises a URL nobody configured. SQLite means local dev, where the fallback is fine
    # and refusing would only break the tests. Same prod/dev split the lifespan already uses
    # for the weak-key refusal.
    prod = not cfg.database_url.startswith("sqlite")
    if prod and not cfg.public_base_url:
        import logging
        logging.getLogger("uvicorn.error").error(
            "PALIVANE_PUBLIC_URL is not set, so the OAuth authorization server is disabled: "
            "its discovery documents would advertise https://app.palivane.io as this "
            "deployment's issuer and send your users there to sign in. Set "
            "PALIVANE_PUBLIC_URL to this deployment's own origin to enable it. Console API "
            "keys are unaffected.")
        return
    base = (cfg.public_base_url or "https://app.palivane.io").rstrip("/")

    def _factory():
        # The same session source the rest of the app uses, not SessionLocal directly.
        # This runs outside dependency injection, so binding to the module engine would read
        # a different database than requests are served from wherever an override is in
        # play — which is how a client registered on one connection becomes "unknown client"
        # on the next.
        from .mcp_remote import _close, _session
        db, gen = _session()
        return db, (lambda: _close(db, gen))

    provider = PalivaneOAuthProvider(_factory)
    routes = create_auth_routes(
        provider=provider,
        issuer_url=AnyHttpUrl(base),
        # Open registration is required for an MCP client to connect without an admin
        # provisioning it, and grants nothing on its own — a registered client still reads
        # nothing until a real user approves it at consent.
        client_registration_options=ClientRegistrationOptions(
            enabled=True, valid_scopes=list(SCOPES), default_scopes=[READ_SCOPE]),
        revocation_options=RevocationOptions(enabled=True),
    )
    # Points MCP clients at the authorization server for this resource (RFC 9728).
    routes += create_protected_resource_routes(
        resource_url=AnyHttpUrl(f"{base}/api/mcp"),
        authorization_servers=[AnyHttpUrl(base)],
        scopes_supported=list(SCOPES),
        resource_name="Palivane",
    )
    for r in routes:
        if getattr(r, "path", "") == "/revoke":
            r.app = _revoke_without_secret(r.app)
        elif getattr(r, "path", "") == "/.well-known/oauth-authorization-server":
            r.app = _public_client_metadata(r.app)
    target_app.router.routes.extend(routes)


def _public_client_metadata(inner):
    """Advertise `none` among the client auth methods. Every client here is public (PKCE is
    the proof), but the SDK's metadata listed only the secret-based methods, which a strict
    client reads as "this server needs a client secret"."""
    import json as _json

    async def app(scope, receive, send):
        start, chunks = {}, []

        async def capture(msg):
            if msg["type"] == "http.response.start":
                start.update(msg)
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body"):
                    body = b"".join(chunks)
                    try:
                        doc = _json.loads(body)
                        for k in ("token_endpoint_auth_methods_supported",
                                  "revocation_endpoint_auth_methods_supported"):
                            if isinstance(doc.get(k), list) and "none" not in doc[k]:
                                doc[k] = ["none", *doc[k]]
                        body = _json.dumps(doc).encode()
                    except ValueError:
                        pass
                    headers = [(k, v) for k, v in start.get("headers", [])
                               if k != b"content-length"]
                    headers.append((b"content-length", str(len(body)).encode()))
                    await send({**start, "headers": headers})
                    await send({"type": "http.response.body", "body": body})

        await inner(scope, receive, capture)

    return app


def _revoke_without_secret(inner):
    """Let a public client revoke its token (RFC 7009). The SDK's RevocationRequest declares
    `client_secret: str | None` with no default, so a client that rightly sends no secret
    got a 400 and its token stayed live. An absent secret is passed on as an empty one, which
    the SDK's client check reads as no secret: every client registered here is public (auth
    method `none`, PKCE is the proof), and a client with a secret would still be refused."""
    from urllib.parse import parse_qsl

    from starlette.responses import JSONResponse
    limit = 64 * 1024

    async def app(scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            return await inner(scope, receive, send)
        body, more = b"", True
        while more:
            msg = await receive()
            body += msg.get("body", b"")
            more = msg.get("more_body", False)
            if len(body) > limit:
                return await JSONResponse({"error": "invalid_request"}, status_code=413)(
                    scope, receive, send)
        ctype = dict(scope.get("headers") or []).get(b"content-type", b"")
        form = dict(parse_qsl(body.decode("latin-1")))
        if ctype.startswith(b"application/x-www-form-urlencoded") and not form.get("client_id"):
            # RFC 6749 5.2: a request that can't identify its client is invalid_client (the SDK
            # answered unauthorized_client, which means something else).
            return await JSONResponse({"error": "invalid_client",
                                       "error_description": "Missing client_id"},
                                      status_code=401)(scope, receive, send)
        if (ctype.startswith(b"application/x-www-form-urlencoded")
                and "client_secret" not in form):
            body += (b"&" if body else b"") + b"client_secret="
            scope = dict(scope, headers=[(k, v) for k, v in scope["headers"]
                                         if k != b"content-length"]
                         + [(b"content-length", str(len(body)).encode())])
        done = False

        async def replay():
            nonlocal done
            if not done:
                done = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        return await inner(scope, replay, send)

    return app


_wire_oauth()

# When PALIVANE_STATIC_DIR points at a built frontend (dist), serve it from this same app so
# the SPA + API share one origin (no nginx). No-op in dev/tests (var unset). Registered
# last so it never shadows the API routers/routes above.
import os as _os  # noqa: E402


def _safe_static_file(root: str, full_path: str) -> str | None:
    """Resolve `full_path` under the static `root`, returning the file path only if it stays
    inside root and exists. Guards path traversal (e.g. percent-encoded ../../etc/passwd),
    which would otherwise be an unauthenticated arbitrary file read via the SPA catch-all."""
    if not full_path:
        return None
    cand = _os.path.realpath(_os.path.join(root, full_path))
    inside = cand == root or cand.startswith(root + _os.sep)
    return cand if (inside and _os.path.isfile(cand)) else None


_STATIC_DIR = _env("PALIVANE_STATIC_DIR", "")
if _STATIC_DIR and _os.path.isdir(_STATIC_DIR):
    from fastapi.responses import FileResponse  # noqa: E402
    from fastapi.staticfiles import StaticFiles  # noqa: E402

    _assets = _os.path.join(_STATIC_DIR, "assets")
    if _os.path.isdir(_assets):
        app.mount("/assets", StaticFiles(directory=_assets), name="assets")

    _API_PREFIXES = ("api/", "v1/", "v1beta/", "livez", "readyz", "metrics", "assets/")

    _STATIC_ROOT = _os.path.realpath(_STATIC_DIR)

    @app.get("/{full_path:path}")
    def _spa(full_path: str):
        # Let API/probe paths 404 through the app instead of returning index.html.
        if full_path.startswith(_API_PREFIXES):
            raise HTTPException(status_code=404, detail="not found")
        cand = _safe_static_file(_STATIC_ROOT, full_path)
        if cand is not None:
            return FileResponse(cand)                    # real file (logo, favicon, …)
        if full_path.startswith(".well-known/"):
            # A discovery probe (e.g. the root oauth-protected-resource form) must get a 404,
            # not the console's HTML with a 200 that a client would try to parse.
            raise HTTPException(status_code=404, detail="not found")
        return FileResponse(_os.path.join(_STATIC_ROOT, "index.html"))  # SPA routes
