"""Persistence model: a Finding is one analyzed item plus its verdict."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

from .database import Base
from .signal_summary import top_signals


def _audit_redact(detail):
    from .audit_log import redact
    return redact(detail)


def _judge_opt_in() -> bool:
    from .config import settings
    return bool(settings.judge_opt_in)


def _url_origin(url: str | None) -> str:
    """scheme://host[:port] of a URL, nothing that could carry a credential; "" if unset."""
    from urllib.parse import urlparse
    try:
        u = urlparse((url or "").strip())
        host = u.hostname or ""
        return f"{u.scheme}://{host}{f':{u.port}' if u.port else ''}" if host else ""
    except ValueError:
        return ""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Tenant(Base):
    """An organization. Owns its users and findings; the unit of data isolation."""

    __tablename__ = "tenants"

    id = Column(Integer, primary_key=True, index=True)
    slug = Column(String(64), unique=True, index=True, nullable=False)
    name = Column(String(256), default="")
    created_at = Column(DateTime, default=_utcnow)
    # Per-tenant Claude-judge consent: None = inherit global, True/False = force on/off.
    # The judge ships content to Anthropic, so an org can opt out for data-residency.
    judge_enabled = Column(Boolean, nullable=True, default=None)
    # BYOK judge: the org's own judge API key (encrypted, write-only). When set, the
    # judge runs for this tenant on THEIR key and bill — independent of the operator's
    # judge capacity and exempt from the plan gate (they're paying for the inference).
    judge_byok_provider = Column(String(16), default="")   # anthropic | openai | gemini
    judge_byok_key_encrypted = Column(Text, default="")
    judge_byok_model = Column(String(128), default="")     # empty = provider default
    # Delete this tenant's findings older than N days (0 = keep forever).
    retention_days = Column(Integer, default=0)
    # Gateway requests allowed per minute for this org (0 = inherit global default).
    rate_limit = Column(Integer, default=0)
    # Sensor/ingest requests per minute (capture planes), counted separately from the
    # gateway so agentic tool-call volume can't starve real LLM traffic (0 = inherit global).
    ingest_rate_limit = Column(Integer, default=0)
    # Resource quotas (0 = inherit the PALIVANE_QUOTA_* global). Operator-set only — not
    # writable through the tenant API, or orgs could raise their own caps.
    quota_users = Column(Integer, default=0)
    quota_api_keys = Column(Integer, default=0)
    quota_ingest_per_day = Column(Integer, default=0)
    # Self-serve billing (app/billing.py): the Stripe customer this org maps to, and its
    # live subscription (empty = none). Plan changes ride the webhook, never the client.
    stripe_customer_id = Column(String(64), default="")
    stripe_subscription_id = Column(String(64), default="")
    # Approved MCP server hosts for this org (comma-separated). Empty = inherit the global
    # MCP_ALLOWED_SERVERS; a non-empty list flags MCP activity to any server not on it.
    mcp_allowed_servers = Column(String(1024), default="")
    # Supply-chain allow/deny lists (comma-separated). Empty = inherit the global env default.
    ide_ext_allowed = Column(String(2048), default="")
    ide_ext_denylist = Column(String(2048), default="")
    dep_denylist = Column(String(2048), default="")
    # Alerting: POST high/critical findings to this webhook (Slack-compatible {"text":…}).
    alert_webhook = Column(String(1024), default="")
    alert_min_severity = Column(String(16), default="high")
    # Digest mode: "off" = real-time per finding; "hourly"/"daily" = batch alertable findings
    # into a rollup (criticals still fire real-time). alert_digest_last tracks the window.
    alert_digest = Column(String(16), default="off")
    alert_digest_last = Column(DateTime, nullable=True)
    # Weekly exec report by email (to the org's admins): findings by severity, newly
    # discovered AI tools, top actors. weekly_report_last is the send-window claim.
    weekly_report = Column(Boolean, default=False)
    weekly_report_last = Column(DateTime, nullable=True)
    # A delivered week whose mail failed for SOME admins: who's left, and the report itself, so
    # those few get it on a later run. {"to": [...], "body": "...", "tries": n}; None = nothing
    # pending. Cleared when they're all reached, after _WEEKLY_RETRIES, or by the next report.
    weekly_report_retry = Column(JSON, nullable=True)
    # SIEM forwarding: push findings >= siem_min_severity to a collector (Splunk HEC / generic
    # HTTP / CEF). Vendor-neutral — the SIEM specifics are the customer's URL + token + format.
    siem_url = Column(String(1024), default="")
    # Bearer / HEC token: write-only via the API and sealed at rest (crypto.seal, enc:v1:
    # tag). Width covers a 1024-char raw token after Fernet + base64 expansion.
    siem_token = Column(String(2048), default="")
    siem_min_severity = Column(String(16), default="high")
    siem_format = Column(String(16), default="json")  # json | splunk_hec | cef
    # Ticketing (app/tickets.py): an exposure or a containment becomes a Jira issue or a
    # ServiceNow incident in the org's own tracker. The token (Jira API token / ServiceNow
    # password) is write-only and sealed at rest like siem_token.
    ticket_kind = Column(String(16), default="")        # "" | jira | servicenow
    ticket_url = Column(String(1024), default="")       # https://acme.atlassian.net
    ticket_user = Column(String(320), default="")       # Jira account email / ServiceNow user
    ticket_token = Column(String(2048), default="")
    ticket_project = Column(String(64), default="")     # Jira project key / ServiceNow table
    ticket_issue_type = Column(String(64), default="")  # Jira issue type (default Task)
    # Webhook credential for tracker → Palivane status (app/tickets.py). Sealed at rest.
    # The admin copies a URL that carries it; polling is the fallback when it never arrives.
    ticket_webhook_secret = Column(String(2048), default="")
    # SIEM/data-lake delivery to S3 (independent of the HTTP push above): batched-ish per-
    # finding JSON objects to a bucket a Panther S3 log source / Athena / Snowflake can ingest.
    siem_s3_bucket = Column(String(255), default="")
    siem_s3_prefix = Column(String(255), default="")
    siem_s3_region = Column(String(32), default="")
    siem_s3_key_id = Column(String(128), default="")   # AWS access key id (write-only via API)
    # AWS secret access key: write-only via the API and sealed at rest (crypto.seal).
    siem_s3_secret = Column(String(512), default="")
    # Cross-account delivery via STS AssumeRole — the preferred auth over static keys
    # (no long-lived secret stored; the customer can revoke by editing their trust
    # policy). The customer's role trusts this deployment's AWS principal
    # (PALIVANE_AWS_DELIVERY_PRINCIPAL), scoped by a per-tenant external ID (generated
    # server-side; a confused-deputy guard, not a secret). Role takes precedence over
    # the key pair when both are set.
    siem_s3_role_arn = Column(String(512), default="")
    siem_s3_external_id = Column(String(64), default="")
    # Anthropic Inference hooks (app/inference_hooks.py): the org's Standard Webhooks signing
    # secret (whsec_…), sealed at rest and write-only. `prev` keeps the one it replaced so
    # requests Anthropic signed just before a rotation still verify.
    inference_hook_secret = Column(String(512), default="")
    inference_hook_secret_prev = Column(String(512), default="")
    # Rejected-signature tally, so a wrong secret shows in Settings before blocking is on.
    # Written only on a failure, never on the hot path.
    inference_hook_sig_failures = Column(Integer, default=0)
    inference_hook_last_sig_failure = Column(DateTime, nullable=True)
    # Raw event archival to the same S3 sink (archive_s3.py): EVERY analyzed event (benign
    # included) as NDJSON micro-batches under <prefix>/<naming>/events/… — the audit-trail
    # complement to the findings feed above. Content ships redacted unless the org opts
    # into raw prose; daily_mb caps bytes/day (0 = the PALIVANE_ARCHIVE_DAILY_MB default).
    archive_s3_enabled = Column(Boolean, default=False, nullable=False)
    archive_s3_raw_content = Column(Boolean, default=False, nullable=False)
    archive_s3_daily_mb = Column(Integer, default=0, nullable=False)
    # Per-tenant policy posture (each org picks its own monitor/enforce stance; empty/None
    # = inherit the global env default, same tri-state pattern as judge_enabled).
    gateway_enforce = Column(Boolean, nullable=True, default=None)
    gateway_block_severity = Column(String(16), default="")
    # Local capture planes (CLI hooks + desktop egress proxy): the org's monitor/enforce
    # stance, returned to clients in ingest verdicts and provisioned at connect time.
    # None = inherit the global CLIENT_ENFORCE env default (monitor).
    client_enforce = Column(Boolean, nullable=True, default=None)
    # Coaching mode (tri-state, None = inherit global PALIVANE_REDACT_MODE). On = a
    # redactable data-loss block becomes a warn showing the cleaned prompt + a sanctioned-
    # tool redirect, keeping the user in the loop instead of a hard stop.
    redact_mode = Column(Boolean, nullable=True, default=None)
    # Self-service justification (tri-state, None = inherit global PALIVANE_SELF_JUSTIFY).
    # On = a blocked user may record a business justification and proceed immediately —
    # the justification lands on the finding (owner_response) and in the audit log, so
    # enforcement teaches instead of ticket-queueing. Confirmed secret/PII leaks
    # (force_block) are NEVER self-overridable.
    self_justify = Column(Boolean, nullable=True, default=None)
    # ASK verdict (tri-state, None = inherit global PALIVANE_ASK_ON_WARN). On = a tool call
    # that lands in the warn band is put to the developer for approval rather than running
    # silently. Never softens a block, and only reaches an actor who is in enforce.
    ask_on_warn = Column(Boolean, nullable=True, default=None)
    # SCIM 2.0 provisioning: SHA-256 of the org's bearer token (plaintext shown once at
    # mint; minting again rotates). Empty = SCIM is off for the org.
    scim_token_hash = Column(String(64), default="")
    # The org's IdP is the only way in for non-admins: no password sign-in or reset, no Google
    # sign-in. Effective only while OIDC or SAML is enabled (auth.sso_required), and admins
    # keep their password as break-glass, so a broken IdP config can't lock the org out.
    sso_required = Column(Boolean, nullable=False, default=False)
    # Contribute confirmed poisoned tool descriptions / servers to the shared feed
    # (app/sharedsigs.py). Consumption is always on; this is the opt-in to give back.
    share_signatures = Column(Boolean, nullable=False, default=False)
    # A confirmed secret in what an agent's tool returned (a file read, command output) is
    # stopped before it reaches the model, in monitor mode too, on the gateway and the
    # Inference hooks. Default on; an org whose repos keep fake vendor keys in fixtures can
    # turn it off, and those results are then scored and recorded but not stopped.
    block_tool_result_secrets = Column(Boolean, nullable=False, default=True)
    # Per-org gateway tokenization (tri-state; NULL inherits GATEWAY_TOKENIZE). Separate
    # from the global because turning it on changes what a provider receives, so it has to
    # be possible to pilot on one org rather than all of them at once.
    gateway_tokenize = Column(Boolean, nullable=True, default=None)
    # Redact-on-block (NULL inherits PALIVANE_REDACT_ON_BLOCK, default "offer"): what a client
    # may do when a message is blocked ONLY for values it can remove (secrets, personal data).
    #   off   - no redaction spans are returned; the block stands as it is
    #   offer - spans are returned and the client offers "send with these removed"
    #   auto  - as offer, and a client that cannot ask the person may remove them itself
    # Distinct from coaching (redact_mode above), which turns such a block into a warning that
    # shows a cleaned copy; the two compose (see main._redaction_plan).
    redact_on_block = Column(String(8), nullable=True, default=None)
    # Block threshold for capture-plane verdicts (/api/ingest/mcp action). Empty = global.
    mcp_block_severity = Column(String(16), default="")
    # Block threshold for CI-runner scans (/api/scan/ci action -> palivane-ci-scan exit code).
    # Empty = inherit the global CI_BLOCK_SEVERITY, which defaults to `critical`: confirmed
    # exposure (pwn-request, secrets handed to an agent) fails a build, while posture debt
    # (unpinned actions, write-all) warns — a gate on pre-existing debt gets switched off.
    ci_block_severity = Column(String(16), default="")
    # Org-approved AI destinations (comma-separated hosts). Empty = inherit global.
    sanctioned_ai_tools = Column(String(2048), default="")
    # Per-tool signal suppression ("tool:category;tool:category"). Empty = inherit global.
    tool_suppress = Column(String(2048), default="")
    # Org-specific PII / confidential patterns ("label=regex" per line): customer IDs,
    # account numbers, MRNs, project codenames. Applied on top of the built-in PII set.
    custom_pii_patterns = Column(String(4096), default="")
    # Detection checks the admin has turned OFF (comma-separated policy keys). Empty = all on.
    disabled_checks = Column(String(2048), default="")
    # Need-to-know rules for oversharing detection ("category|kw:word = allowed_glob,…" per
    # line): flags an LLM response returning restricted data to an unauthorized recipient.
    oversharing_rules = Column(String(4096), default="")
    # Agent workload identity (OIDC): trust JWTs from this issuer as agent credentials.
    # jwks is optional (discovered from the issuer when blank); audience is validated if set.
    agent_oidc_issuer = Column(String(512), default="")
    agent_oidc_jwks = Column(String(512), default="")
    agent_oidc_audience = Column(String(255), default="")
    # When agent OIDC is configured, block tool calls whose agent isn't OIDC-attested (a
    # bearer ag_ token or none). Off = flag only. Meaningless without agent_oidc_issuer.
    agent_attestation_enforce = Column(Boolean, default=False, nullable=False)
    # Opt-in for the read-only AI analyst. OFF by default: investigating a finding sends its
    # redacted context out, so it stays off until an admin turns it on. It also needs a BYOK
    # judge key — the analyst has no operator-provider fallback (service.resolve_analyst_backends).
    analyst_enabled = Column(Boolean, default=False, nullable=False)
    # Credential brokering (app/broker.py). Off until an admin opts in, and still inert
    # unless PALIVANE_CREDENTIAL_BROKER is set on the deployment. The GitHub App private
    # key is sealed and write-only; the id, installation and org are not secrets.
    credential_broker = Column(Boolean, nullable=False, default=False)
    github_app_id = Column(String(20), default="")
    github_installation_id = Column(String(20), default="")
    github_org = Column(String(128), default="")
    github_app_key = Column(Text, default="")
    # Data-processing agreement acceptance (compliance record; history in the audit log).
    dpa_version = Column(String(32), default="")
    dpa_accepted_at = Column(DateTime, nullable=True)
    dpa_accepted_by = Column(String(320), default="")
    # Lifecycle: "active" | "suspended". Suspension is operator-set (CLI) and blocks
    # logins, sessions, ingest, and the gateway without touching any data.
    status = Column(String(16), default="active", nullable=False)
    # Licensing tier: "free" | "team" | "enterprise" (see app/plans.py). Operator-set
    # only — upgrades are sales-led; there is no API for an org to raise its own plan.
    plan = Column(String(16), default="free", nullable=False)
    # When a hosted trial lapses (plan="trial"). NULL = no clock: that is every
    # self-hosted/free tenant, and an operator can clear it to extend a trial indefinitely.
    trial_ends_at = Column(DateTime, nullable=True)
    # Highest trial-lifecycle notice already emailed ("" | d7 | d2 | expired) — the dedupe
    # marker for app/trial.py, claimed via conditional update so workers can't double-send.
    trial_notice = Column(String(16), default="", nullable=False)
    # Persist raw prompt prose in this tenant's findings? None = inherit the global default
    # (PALIVANE_STORE_CONTENT, off). Off = metadata-only (verdict + signals + redacted
    # evidence, no natural-language content).
    store_content = Column(Boolean, nullable=True, default=None)
    # Keep a short MASKED excerpt around each match on this tenant's findings (the evidence
    # view: app/excerpts.py)? None = inherit: on when the global PALIVANE_EVIDENCE_CONTEXT is on
    # or when this tenant stores prompt content anyway (the excerpt is then no new data class).
    # Off = verdict, signals and label-only evidence, nothing quoted from the text.
    evidence_context = Column(Boolean, nullable=True, default=None)
    # Per-tenant data key (DEK) wrapped by the master KEK — content is enc:v2: sealed under
    # it. Generated lazily on first content store. Dropping this revokes the tenant's content.
    dek_wrapped = Column(Text, default="")
    # Consented ML-corpus capture (docs/ml-classifier-baseline.md): stage a sample of this
    # tenant's scanned gateway prompts for analyst labeling. Deliberately NOT tri-state —
    # consent to contribute prompt prose must be an explicit per-tenant opt-in, never
    # inherited from a global default. Off unless the org turns it on.
    ml_capture = Column(Boolean, default=False)

    def to_dict(self) -> dict:
        from .config import settings as _settings   # late: test_config.py rebinds it
        from .plans import PLANS, features_of, plan_of, trial_days_left
        return {"id": self.id, "slug": self.slug, "name": self.name,
                "status": self.status or "active",
                "plan": plan_of(self),
                "plan_label": PLANS[plan_of(self)]["label"],
                # Non-null only on a hosted trial — drives the console's countdown banner.
                "trial_ends_at": self.trial_ends_at.isoformat() if self.trial_ends_at else None,
                "trial_days_left": trial_days_left(self),
                # Client-side hints for the console (lock badges); the API is the authority.
                "plan_features": features_of(self),
                "store_content": self.store_content,
                "evidence_context": self.evidence_context,
                "ml_capture": bool(self.ml_capture),
                "judge_enabled": self.judge_enabled, "retention_days": self.retention_days,
                # What "inherit" means here: off until switched on (opt-in deployments).
                "judge_opt_in": _judge_opt_in(),
                "rate_limit": self.rate_limit, "ingest_rate_limit": self.ingest_rate_limit or 0,
                "mcp_allowed_servers": self.mcp_allowed_servers or "",
                "ide_ext_allowed": self.ide_ext_allowed or "",
                "ide_ext_denylist": self.ide_ext_denylist or "",
                "dep_denylist": self.dep_denylist or "",
                # alert_webhook can embed a secret (Slack token in the URL) — write-only,
                # like siem_token; expose only whether one is configured.
                "alert_webhook_set": bool((self.alert_webhook or "").strip()),
                "alert_min_severity": self.alert_min_severity or "high",
                "alert_digest": self.alert_digest or "off",
                "weekly_report": bool(self.weekly_report),
                # siem_token is write-only — never returned; expose whether one is set.
                # siem_url is write-only too: a collector URL can carry its token in the query
                # or path, and this dict reaches every analyst (/api/auth/me), the org export
                # and the demo login. Only where it points (scheme://host) is shown.
                "siem_url_set": bool((self.siem_url or "").strip()),
                "siem_url_host": _url_origin(self.siem_url),
                "siem_min_severity": self.siem_min_severity or "high",
                "siem_format": self.siem_format or "json",
                "siem_s3_bucket": self.siem_s3_bucket or "",
                "siem_s3_prefix": self.siem_s3_prefix or "",
                "siem_s3_region": self.siem_s3_region or "",
                # Role-based delivery config is not secret (the ARN names the customer's
                # own role; the external ID only guards confused-deputy) — returned so
                # the console can render it, unlike the write-only key pair.
                "siem_s3_role_arn": self.siem_s3_role_arn or "",
                "siem_s3_external_id": self.siem_s3_external_id or "",
                # creds are write-only; expose only whether S3 delivery is fully
                # configured (a role this deployment can actually assume, or the full
                # static key pair).
                "siem_s3_configured": bool((self.siem_s3_bucket or "").strip()
                                           and (((self.siem_s3_role_arn or "").strip()
                                                 and _settings.role_delivery_principal)
                                                or ((self.siem_s3_key_id or "").strip()
                                                    and (self.siem_s3_secret or "").strip()))),
                "archive_s3_enabled": bool(self.archive_s3_enabled),
                "archive_s3_raw_content": bool(self.archive_s3_raw_content),
                "archive_s3_daily_mb": self.archive_s3_daily_mb or 0,
                "siem_token_set": bool((self.siem_token or "").strip()),
                # Ticketing: the token is write-only; the rest is plain config the console edits.
                "ticket_kind": self.ticket_kind or "",
                "ticket_url_host": _url_origin(self.ticket_url),
                "ticket_user": self.ticket_user or "",
                "ticket_project": self.ticket_project or "",
                "ticket_issue_type": self.ticket_issue_type or "",
                "ticket_token_set": bool((self.ticket_token or "").strip()),
                "ticket_configured": bool((self.ticket_kind or "") in ("jira", "servicenow")
                                          and (self.ticket_url or "").strip()
                                          and (self.ticket_token or "").strip()),
                # Inference hooks secrets are write-only: only whether each slot is set.
                "inference_hook_secret_set": bool((self.inference_hook_secret or "").strip()),
                "inference_hook_prev_secret_set": bool((self.inference_hook_secret_prev or "").strip()),
                "inference_hook_sig_failures": self.inference_hook_sig_failures or 0,
                "inference_hook_last_sig_failure": (self.inference_hook_last_sig_failure.isoformat()
                                                    if self.inference_hook_last_sig_failure else None),
                "gateway_enforce": self.gateway_enforce,
                "client_enforce": self.client_enforce,
                "redact_mode": self.redact_mode,
                "self_justify": self.self_justify,
                "ask_on_warn": self.ask_on_warn,
                "scim_enabled": bool(self.scim_token_hash),
                "sso_required": bool(self.sso_required),
                "share_signatures": bool(self.share_signatures),
                "block_tool_result_secrets": self.block_tool_result_secrets is not False,
                "gateway_tokenize": self.gateway_tokenize,
                "redact_on_block": self.redact_on_block,
                "gateway_block_severity": self.gateway_block_severity or "",
                "mcp_block_severity": self.mcp_block_severity or "",
                "ci_block_severity": self.ci_block_severity or "",
                "sanctioned_ai_tools": self.sanctioned_ai_tools or "",
                "custom_pii_patterns": self.custom_pii_patterns or "",
                "tool_suppress": self.tool_suppress or "",
                "disabled_checks": [c for c in (self.disabled_checks or "").split(",") if c],
                "oversharing_rules": self.oversharing_rules or "",
                "agent_oidc_issuer": self.agent_oidc_issuer or "",
                "agent_oidc_jwks": self.agent_oidc_jwks or "",
                "agent_oidc_audience": self.agent_oidc_audience or "",
                "agent_attestation_enforce": bool(self.agent_attestation_enforce),
                "analyst_enabled": bool(self.analyst_enabled),
                "credential_broker": bool(self.credential_broker),
                # Whether this deployment will mint at all. The org flag above is the
                # other half; both are off by default.
                "credential_broker_enabled": bool(_settings.credential_broker_enabled),
                "github_app_id": self.github_app_id or "",
                "github_installation_id": self.github_installation_id or "",
                "github_org": self.github_org or "",
                "github_app_key_set": bool((self.github_app_key or "").strip()),
                "dpa_version": self.dpa_version or "",
                "dpa_accepted_at": self.dpa_accepted_at.isoformat() if self.dpa_accepted_at else None,
                "dpa_accepted_by": self.dpa_accepted_by or ""}


class User(Base):
    """A member of a tenant. role is admin, analyst, auditor, or member."""

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "email", name="uq_user_tenant_email"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    email = Column(String(320), index=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    # admin (manage the org) | analyst (triage findings) | auditor (read-only) |
    # member (own findings only). New directory accounts start as member.
    role = Column(String(32), default="analyst")
    active = Column(Boolean, default=True)
    # Mailbox proven. Default True (existing/CLI-created/invited users are trusted); a
    # self-serve NEW-ORG signup is created False when the email plane is on and can't log
    # in until the emailed verify link is clicked. False blocks login.
    email_verified = Column(Boolean, default=True, nullable=False)
    # Bumped to revoke all of this user's existing session tokens ("log out everywhere").
    token_version = Column(Integer, default=0, nullable=False)
    # MFA (TOTP): secret is encrypted at rest; recovery codes stored as sha256 hashes.
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    mfa_secret = Column(Text, default="")
    mfa_recovery = Column(JSON, default=list)
    # Highest accepted TOTP time-step — a code at/below this is a replay and is refused.
    mfa_last_step = Column(Integer, default=0, nullable=False)
    # Directory team (Okta/Entra group mapping). Discovery stamps this onto the
    # actor's usage rows so the inventory can filter and group by team.
    team = Column(String(128), default="", nullable=False)
    # Groups last asserted per channel: {"sso": [...], "scim_attr": [...]}.
    # SCIM Groups membership lives in scim_group_members, not here.
    group_sources = Column(JSON, default=dict)
    # Set when a group mapping last chose this role, so leaving every mapped
    # group returns the user to member. A console role change clears it.
    role_from_groups = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=_utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "tenant_id": self.tenant_id,
            "email": self.email,
            "role": self.role,
            "active": self.active,
            "mfa_enabled": self.mfa_enabled,
            "team": self.team or "",
            "role_from_groups": bool(self.role_from_groups),
        }


class GroupMapping(Base):
    """One IdP group → console role and optional Discovery team, per tenant.

    `group_key` is the lowercased name or id the IdP sends (Okta group name, Entra
    display name or object id). `label` is what the admin typed.
    """

    __tablename__ = "group_mappings"
    __table_args__ = (UniqueConstraint("tenant_id", "group_key", name="uq_groupmap_tenant_key"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    group_key = Column(String(512), nullable=False)
    label = Column(String(512), default="", nullable=False)
    role = Column(String(32), default="member", nullable=False)  # admin|analyst|auditor|member
    team = Column(String(128), default="", nullable=False)
    created_at = Column(DateTime, default=_utcnow)

    def to_dict(self) -> dict:
        return {"id": self.id, "group": self.label or self.group_key,
                "role": self.role or "member", "team": self.team or ""}


class ScimGroup(Base):
    """A group pushed by an IdP's SCIM client. Membership is scim_group_members."""

    __tablename__ = "scim_groups"
    __table_args__ = (UniqueConstraint("tenant_id", "display_name", name="uq_scimgroup_tenant_name"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    display_name = Column(String(512), nullable=False)
    external_id = Column(String(512), default="", nullable=False)
    created_at = Column(DateTime, default=_utcnow)


class ScimGroupMember(Base):
    """One user in one SCIM group. tenant_id is denormalized so RLS can see the row."""

    __tablename__ = "scim_group_members"
    __table_args__ = (UniqueConstraint("group_id", "user_id", name="uq_scim_member"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    group_id = Column(Integer, ForeignKey("scim_groups.id"), index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=False)


# What an api_key is allowed to reach. Historically every key was an ingest credential for
# the gateway/SIEM planes, and NOTHING more — so the console API deliberately refused them.
# Adding console access to that same credential type would have silently promoted every key
# already in the field into an admin-capable one, so the capability is a scope, every
# pre-existing row is grandfathered to "ingest", and only the two console_* scopes are
# accepted by get_current_user.
API_KEY_SCOPES = ("ingest", "console_read", "console_write")
CONSOLE_SCOPES = ("console_read", "console_write")


class ApiKey(Base):
    """A long-lived machine credential. `scope` decides which plane it can reach: "ingest"
    (the original: gateway + SIEM, never the console API) or console_read/console_write —
    see API_KEY_SCOPES. A console key also carries `user_id`: it acts AS that user, so every
    existing per-role authz check applies to it unchanged instead of being re-derived here.
    Only the hash is stored."""

    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    label = Column(String(128), default="")
    # "ingest" (default, and what every pre-scope key is) | "console_read" | "console_write".
    scope = Column(String(32), default="ingest", nullable=False)
    # The user a console key acts as — its role gates what the key can do. NULL for ingest
    # keys, which have no user identity at all.
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    prefix = Column(String(16), index=True, nullable=False)
    token_hash = Column(String(64), nullable=False)
    actor = Column(String(320), default="")  # identity to attribute findings to
    active = Column(Boolean, default=True)
    # A DEVELOPMENT key: its traffic is someone working on detection (fixtures, the hook
    # source, a workflow that pipes base64 into bash). What it captures is recorded, so
    # coverage and the precision readout stay honest, but as `dismissed`/`expected` by the
    # key, kept out of the queue, the alerts and the attack-chain lookback. Set on the key
    # in the console (Connections), never claimed by the client.
    development = Column(Boolean, default=False, nullable=False, server_default="0")
    created_at = Column(DateTime, default=_utcnow)
    last_used_at = Column(DateTime, nullable=True)
    # Stamped when a client presents this key AFTER it was revoked/expired — the fleet
    # view surfaces these as "device still presenting a dead key" (otherwise a rotated
    # device fails open silently and looks identical to a healthy quiet one).
    last_failed_at = Column(DateTime, nullable=True)
    # Fleet alerting: when the "device still presenting a dead key" alert went out for
    # this key (once per key, not per sweep). See alerts.run_fleet_alerts.
    dead_alerted_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "label": self.label, "prefix": self.prefix,
            "actor": self.actor, "active": self.active,
            "development": bool(self.development),
            "scope": self.scope or "ingest", "user_id": self.user_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
            "last_failed_at": self.last_failed_at.isoformat() if self.last_failed_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


class EnrollmentToken(Base):
    """A tenant-scoped token a device presents once to self-register and receive its own
    per-device API key. Only the hash is stored; supports expiry and a max-use cap."""

    __tablename__ = "enrollment_tokens"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    label = Column(String(128), default="")
    prefix = Column(String(16), index=True, nullable=False)
    token_hash = Column(String(64), nullable=False)
    active = Column(Boolean, default=True)
    max_uses = Column(Integer, nullable=True)   # None = unlimited
    uses = Column(Integer, default=0)
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "label": self.label, "prefix": self.prefix,
            "active": self.active, "max_uses": self.max_uses, "uses": self.uses,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


class TenantDomain(Base):
    """An email domain claimed by a tenant (verified via DNS TXT). Once verified, a
    self-serve signup whose email matches routes to a JoinRequest for this tenant instead
    of creating a duplicate single-user org. `domain` is globally unique — first verified
    claim wins. Free-mail domains (gmail etc.) can never be claimed."""

    __tablename__ = "tenant_domains"
    __table_args__ = (UniqueConstraint("domain", name="uq_tenant_domain"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    domain = Column(String(255), nullable=False)          # lowercase, no leading dot
    token = Column(String(64), nullable=False)            # value of the DNS TXT record
    verified = Column(Boolean, default=False, nullable=False)
    # Approve matching join requests automatically (domain ownership is proven, but the
    # requester's control of the mailbox is NOT — leave off unless that risk is acceptable).
    auto_approve = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=_utcnow)
    verified_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "domain": self.domain, "verified": self.verified,
            "auto_approve": self.auto_approve, "token": self.token,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "verified_at": self.verified_at.isoformat() if self.verified_at else None,
        }


class JoinRequest(Base):
    """A signup that matched a claimed domain: the would-be user's email + chosen password
    (hash only), parked until a tenant admin approves. Approval creates the User with the
    stored hash — no email round-trip needed (there is no outbound email plane yet)."""

    __tablename__ = "join_requests"
    __table_args__ = (UniqueConstraint("tenant_id", "email", name="uq_join_tenant_email"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    email = Column(String(320), nullable=False)
    password_hash = Column(String(256), nullable=False)
    status = Column(String(16), default="pending", nullable=False)  # pending|approved|denied
    # True once the requester clicked the emailed confirm link — i.e. mailbox ownership is
    # proven. Stays False (and is shown to the approving admin) when email is disabled.
    email_verified = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=_utcnow)
    decided_at = Column(DateTime, nullable=True)
    decided_by = Column(String(320), default="")

    def to_dict(self) -> dict:
        return {
            "id": self.id, "email": self.email, "status": self.status,
            "email_verified": self.email_verified,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "decided_by": self.decided_by,
        }


class TenantUpstream(Base):
    """Per-tenant LLM provider config for the gateway — so each org's allowed calls
    forward with *its own* provider account/key (billing isolation in multi-tenant SaaS).
    The key is stored encrypted; falls back to the global env config when absent."""

    __tablename__ = "tenant_upstreams"
    __table_args__ = (UniqueConstraint("tenant_id", "provider", name="uq_upstream_tenant_provider"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    provider = Column(String(32), nullable=False)   # openai | anthropic | gemini
    base_url = Column(String(512), default="")
    key_encrypted = Column(Text, default="")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class AuditLog(Base):
    """A security-relevant admin action, for the per-tenant audit trail (who did what,
    when). Append-only; scoped to a tenant."""

    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    created_at = Column(DateTime, default=_utcnow, index=True)
    actor = Column(String(320), default="")     # who performed it (user email)
    action = Column(String(64), default="")      # e.g. user.create, oidc.update
    target = Column(String(320), default="")     # what it affected (email/provider/label)
    detail = Column(JSON, default=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "actor": self.actor, "action": self.action,
            # Redacted on read too, for any row written before redaction existed.
            "target": self.target, "detail": _audit_redact(self.detail or {}),
        }


class GatewayUsage(Base):
    """Per-tenant, per-minute request counter, split by `kind` (gateway vs sensor ingest)
    so high-volume agentic capture never starves the gateway budget. Doubles as the
    rate-limit window (count this minute vs the tenant's limit for that kind) and the
    metering source. One row per tenant per minute per kind; old rows pruned."""

    __tablename__ = "gateway_usage"
    __table_args__ = (UniqueConstraint("tenant_id", "window_start", "kind",
                                       name="uq_usage_tenant_window_kind"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    window_start = Column(DateTime, index=True, nullable=False)  # minute-truncated
    kind = Column(String(16), default="gateway", nullable=False)  # "gateway" | "ingest"
    count = Column(Integer, default=0, nullable=False)


class TenantOIDC(Base):
    """Per-tenant OpenID Connect (SSO) config. One IdP per tenant; client secret stored
    encrypted. `auto_provision` creates an analyst on first SSO login; `allowed_domain`
    optionally restricts which email domains may sign in."""

    __tablename__ = "tenant_oidc"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), unique=True, index=True, nullable=False)
    issuer = Column(String(512), default="")
    client_id = Column(String(512), default="")
    client_secret_encrypted = Column(Text, default="")
    enabled = Column(Boolean, default=False)
    auto_provision = Column(Boolean, default=False)  # safe default: don't auto-create accounts unless opted in
    allowed_domain = Column(String(256), default="")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class TenantSAML(Base):
    """Per-tenant SAML 2.0 SSO config (we're the SP). One IdP per tenant."""

    __tablename__ = "tenant_saml"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), unique=True, index=True, nullable=False)
    idp_entity_id = Column(String(512), default="")
    idp_sso_url = Column(String(512), default="")
    idp_x509_cert = Column(Text, default="")     # IdP signing cert (public; not a secret)
    enabled = Column(Boolean, default=False)
    auto_provision = Column(Boolean, default=False)  # safe default: don't auto-create accounts unless opted in
    allowed_domain = Column(String(256), default="")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class LoginAttempt(Base):
    """A failed login, for brute-force throttling. DB-backed so the limit holds across
    workers/replicas (multi-tenant SaaS). Rows are pruned past the throttle window.

    `kind` keeps the other public endpoints that share the table (signup, password-reset
    requests, demo sessions) in their own budget: counted together, twenty demo visits from
    an office's one address locked everyone behind it out of login."""

    __tablename__ = "login_attempts"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(320), index=True, nullable=False)
    ip = Column(String(64), index=True, default="")
    created_at = Column(DateTime, default=_utcnow, index=True)
    kind = Column(String(16), nullable=False, default="login")   # login | signup | forgot | demo


class Finding(Base):
    __tablename__ = "findings"
    # The console queue's hot path: newest activity first within a tenant.
    __table_args__ = (Index("ix_findings_tenant_last_seen", "tenant_id", "last_seen"),
                      # the precision readout reads "reviewed in the last N days" per tenant
                      Index("ix_findings_tenant_reviewed", "tenant_id", "reviewed_at"))

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)

    # Submitted content
    channel = Column(String(32), default="llm")
    surface = Column(String(32), default="llm_io", index=True)  # llm_io | ai_usage
    sender = Column(String(512), default="")
    subject = Column(String(1024), default="")
    agent = Column(String(128), default="", index=True)  # resolved AI-agent identity, if any
    content = Column(Text, default="")

    # Verdict
    risk_score = Column(Integer, default=0, index=True)
    severity = Column(String(32), default="benign", index=True)
    recommended_action = Column(String(32), default="allow")
    ai_generated = Column(Boolean, default=False, index=True)
    attack_intent = Column(Boolean, default=False, index=True)

    # Full signal breakdown
    signals = Column(JSON, default=list)
    judge_used = Column(Boolean, default=False)

    # Analyst workflow
    status = Column(String(32), default="open", index=True)  # open | triaged | dismissed

    # Recurrence folding: repeats of the same event signature (same actor/tool/signals)
    # bump seen_count/last_seen on the first row instead of piling up new open rows.
    fingerprint = Column(String(64), default="", index=True)
    seen_count = Column(Integer, default=1)
    last_seen = Column(DateTime, default=_utcnow)
    # Content-origin match (app/content_origin.py): when leaked prompt content overlaps a
    # document Palivane scanned at rest, the source is attached here —
    # {source, ref, title, owner, containment}. Empty when no origin matched.
    origin = Column(JSON, default=None)
    # What the person this finding belongs to said about it: {action, note, by, as, at}, where
    # `as` is "sender" (they caused it) or "owner" (it is about a document they own, per
    # origin.owner). Written only through /api/my/findings/{id}/respond, which requires the
    # caller to BE that person. An answer, not a verdict: responding never dismisses a
    # finding, so a real leak cannot be closed by the one person with a reason to want it closed.
    owner_response = Column(JSON, default=None)
    # The read-only analyst agent's last investigation of this finding: {summary, assessment,
    # related_activity, recommended_action, rationale, confidence, by, at}. Persisted so it
    # survives a reload and is part of the record; overwritten on re-investigation. Advisory —
    # it never changes status on its own (a human applies the recommendation).
    investigation = Column(JSON, default=None)
    # The evidence view: a masked excerpt around each match, as JSON text ("" = none stored),
    # sealed like `content` when encryption is on. A column of its own, not a key inside
    # `signals`, so it cannot ride into a list row, an alert, a SIEM or S3-lake payload or the
    # analyst's prompt by construction (all of which read `signals`), and so the content TTL can
    # clear it with one UPDATE. Written only when the tenant opted in (service._stored_context).
    evidence_context = Column(Text, default="")
    # Who reviewed this finding, how, and why (app/review.py): what the precision readout is built
    # on, because `status` alone cannot say whether a dismissal was a false positive, expected
    # behavior or a cleared queue. Written only by a person acting on the finding; a reopen clears
    # them. NULL on a finding reviewed before they existed, which the readout reports as not
    # counted rather than guessing.
    reviewed_at = Column(DateTime, nullable=True)
    reviewed_by = Column(String(320), default="")
    review_via = Column(String(16), default="")          # manual | analyst | bulk
    review_reason = Column(String(24), default="")       # dismissed only
    # The person chose "send with these removed" on this block, and the edited message went
    # out (app/main.py ingest_ai_usage, `redacted_from`). When it last happened; never content.
    redacted_resend_at = Column(DateTime, nullable=True)

    def to_summary(self) -> dict:
        return {
            "id": self.id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "seen_count": self.seen_count or 1,
            "categories": sorted({s.get("category", "") for s in (self.signals or [])} - {""}),
            # The strongest signals (title + redacted evidence) so a list row can show *what*
            # matched, not just the category buckets — same summary the alerts use.
            "top_signals": top_signals(self.signals, 3),
            "channel": self.channel,
            "surface": self.surface,
            "sender": self.sender,
            "subject": self.subject,
            "agent": self.agent or "",
            "risk_score": self.risk_score,
            "severity": self.severity,
            "recommended_action": self.recommended_action,
            "ai_generated": self.ai_generated,
            "attack_intent": self.attack_intent,
            "status": self.status,
            "judge_used": self.judge_used,
            # Where leaked content came from, when matched to a scanned document.
            "origin": self.origin or None,
            # The owner's own answer, if they have given one. On the summary as well as the
            # detail so an admin sees "already answered" while triaging the queue, rather
            # than opening each row to find out.
            "owner_response": self.owner_response or None,
            # The person sent a version of this message with the flagged values removed.
            "redacted_resend_at": (self.redacted_resend_at.isoformat()
                                   if self.redacted_resend_at else None),
        }

    def to_detail(self, dek: str | None = None) -> dict:
        """`dek` is the tenant's unwrapped data key, needed to open enc:v2: content;
        legacy enc:v1: content decrypts without it. content_retained reflects whether any
        prose was stored (false under the metadata-only policy)."""
        from . import excerpts
        from .crypto import unseal_with
        d = self.to_summary()
        d["content"] = unseal_with(self.content, dek) if self.content else ""
        d["content_retained"] = bool(self.content)
        # The evidence view: each signal carries its masked excerpt as `context` when one was
        # stored. Detail only; a summary (list row, owner view, analyst, sinks) never has it.
        entries = excerpts.loads(unseal_with(self.evidence_context, dek)) if self.evidence_context else []
        d["context_retained"] = bool(entries)
        # Who decided and why: detail only, never the summary the analyst's prompt is built from
        # (it would hand a reviewer's address to the LLM provider).
        d["review"] = ({"at": self.reviewed_at.isoformat(), "by": self.reviewed_by or "",
                        "via": self.review_via or "", "reason": self.review_reason or ""}
                       if self.reviewed_at else None)
        d["signals"] = excerpts.merge(self.signals or [], entries)
        d["investigation"] = self.investigation or None
        return d


class CorpusSample(Base):
    """One consented, sampled prompt from the live scan path, staged for analyst labeling —
    the raw material for the ML classifier's REAL training corpus (the go/no-go gate in
    docs/ml-classifier-baseline.md requires consented captures, analyst labels, and a
    time-windowed holdout before any model ships).

    Rows exist only for tenants that explicitly opted in (Tenant.ml_capture). Content is
    treated exactly like Finding content: redacted per PALIVANE_REDACT_FINDINGS and sealed
    under the tenant's DEK when PALIVANE_ENCRYPT_FINDINGS is on. The regex engine's verdict
    rides along as a WEAK label only; `label` starts NULL (= unlabeled) and is set solely by
    a human analyst, with attribution. Unlabeled rows age out with the content TTL —
    unreviewed prose is exposure, not data."""

    __tablename__ = "corpus_samples"
    # created_at is the time-window holdout key (train on old windows, eval on new ones),
    # so the hot queries are (tenant, created_at) scans and the unlabeled queue.
    __table_args__ = (Index("ix_corpus_tenant_created", "tenant_id", "created_at"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    created_at = Column(DateTime, default=_utcnow, index=True)
    channel = Column(String(64), default="")         # tool that sent the prompt
    surface = Column(String(32), default="llm_io")
    content = Column(Text, default="")               # redacted + sealed like Finding.content
    # The regex engine's verdict at capture time — a weak label and a drift reference,
    # never ground truth (that would just re-teach the model the regexes).
    regex_severity = Column(String(16), default="")
    regex_score = Column(Integer, default=0)
    weak_label = Column(String(16), default="")      # injection | benign (from regex verdict)
    # Analyst ground truth. NULL = unlabeled (the labeling queue); set only by a human.
    label = Column(String(16), nullable=True, default=None)   # injection | benign
    labeled_by = Column(String(320), default="")
    labeled_at = Column(DateTime, nullable=True)

    def to_dict(self, dek: str | None = None) -> dict:
        """`dek` is the tenant's unwrapped data key (needed for enc:v2: content)."""
        from .crypto import unseal_with
        return {"id": self.id,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "channel": self.channel or "", "surface": self.surface or "llm_io",
                "content": unseal_with(self.content, dek) if self.content else "",
                "regex_severity": self.regex_severity or "",
                "regex_score": self.regex_score or 0,
                "weak_label": self.weak_label or "",
                "label": self.label,
                "labeled_by": self.labeled_by or "",
                "labeled_at": self.labeled_at.isoformat() if self.labeled_at else None}


class DiscoveredUsage(Base):
    """One (actor, AI tool) pair Palivane has observed — the substrate for shadow-AI
    discovery. Rows come from two sources:
      - `capture`: a capture plane (extension / gateway / proxy) actually saw content go
        to this tool, so we also know whether it carried sensitive data.
      - `log`: a CASB / SWG / proxy / DNS log line said this actor reached this tool. No
        content, so it's attribution only.
    Upserted (counts incremented) rather than one row per event, so the table stays small.
    Sanctioned/unsanctioned is NOT stored — it's derived at query time from the tenant's
    allowlist, so changing the policy re-classifies the whole inventory instantly."""

    __tablename__ = "discovered_usage"
    __table_args__ = (UniqueConstraint("tenant_id", "actor", "tool", name="uq_usage_actor_tool"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    actor = Column(String(320), default="", index=True)   # normalized (lowercased) user id
    team = Column(String(128), default="")                # department/team, if known
    tool = Column(String(128), default="", index=True)    # canonical AI tool name
    domain = Column(String(255), default="")              # catalog domain matched
    category = Column(String(32), default="")             # assistant | coding | meeting | …
    source = Column(String(16), default="log")            # log | capture
    event_count = Column(Integer, default=0)
    sensitive_count = Column(Integer, default=0)          # events that carried sensitive data
    max_risk = Column(Integer, default=0)                 # peak risk score seen (capture)
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow, index=True)
    # Whether the actor reached the tool under a CORPORATE identity (email on a tenant-
    # verified domain) or a PERSONAL one (free-mail) — the Netskope-style distinction. A
    # sanctioned tool used from a personal account is still shadow AI. "" / "unknown" when
    # the actor isn't an email or the domain isn't classifiable.
    account_type = Column(String(16), default="")         # corporate | personal | unknown


class BrowserExtension(Base):
    """One extension installed in one browser, as Palivane's extension last reported it
    (chrome.management, only after the user or org granted the optional permission). Each
    report replaces that device's rows, so an uninstalled extension drops out. Which ones
    are AI, and whether the org sanctioned them, is derived at query time like
    DiscoveredUsage's sanctioned flag. Inventory only: no URLs, no page content."""

    __tablename__ = "browser_extensions"
    __table_args__ = (UniqueConstraint("tenant_id", "device", "ext_id",
                                       name="uq_browser_ext_device"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    device = Column(String(128), default="", index=True)  # the extension's per-install id
    actor = Column(String(320), default="", index=True)
    ext_id = Column(String(64), default="", index=True)   # Chrome Web Store id
    name = Column(String(255), default="")
    version = Column(String(64), default="")
    enabled = Column(Boolean, default=True)
    install_type = Column(String(32), default="")         # normal | admin | development | sideload | other
    host_access = Column(String(32), default="")          # "all sites" | "N hosts" | "none"
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow, index=True)


class DeviceAsset(Base):
    """One AI asset present on one device — an MCP server, IDE or browser extension,
    installed coding agent, agent skill or plugin — as that device last reported it. The
    question this answers is "which devices have X" when X turns out to be compromised.

    Written by the posture scans (device_assets.py): each report REPLACES the device's set
    for the kind it covers, so an uninstalled item drops out. Metadata only — names,
    versions, publishers; never file contents. Rows age out with the device on the
    PALIVANE_SENSOR_FORGET_DAYS clock (lifecycle.prune_dark_sensors)."""

    __tablename__ = "device_assets"
    __table_args__ = (UniqueConstraint("tenant_id", "device", "kind", "name",
                                       name="uq_device_asset"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    device = Column(String(128), default="", index=True)  # posture: user@host; browser: install id
    actor = Column(String(320), default="", index=True)   # who the device reports as
    kind = Column(String(32), default="", index=True)     # mcp_server | ide_extension | browser_extension | agent | skill | plugin
    name = Column(String(255), default="", index=True)
    version = Column(String(64), default="")
    source = Column(String(255), default="")              # config file / publisher / scope
    extra = Column(JSON, nullable=True)
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow, index=True)

    def to_dict(self) -> dict:
        return {"device": self.device, "actor": self.actor, "kind": self.kind,
                "name": self.name, "version": self.version, "source": self.source,
                "extra": self.extra or {},
                "first_seen": self.first_seen.isoformat() if self.first_seen else None,
                "last_seen": self.last_seen.isoformat() if self.last_seen else None}


class Agent(Base):
    """A verifiable AI-agent identity within a tenant (Phase 0: identity + attribution; role
    is carried for the future least-privilege phase). Authenticates with an `ag_…` token
    (only the hash is stored) — a per-agent credential distinct from the human/tenant."""

    __tablename__ = "agents"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_agent_tenant_name"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    name = Column(String(128), nullable=False)          # "billing-bot"
    kind = Column(String(16), default="service")        # service | interactive
    role = Column(String(64), default="")               # reserved for Phase 1 authz
    prefix = Column(String(16), index=True, default="")
    token_hash = Column(String(64), default="")
    oidc_subject = Column(String(320), default="", index=True)  # JWT sub/client_id -> this agent
    deny = Column(String(1024), default="")             # per-agent extra deny globs (tightens the role)
    # Per-agent gateway policy (Phase 1): its own req/min budget (0 = inherit the tenant's)
    # and a block-severity override — the STRICTER of agent vs tenant applies.
    rate_limit = Column(Integer, default=0)
    block_severity = Column(String(16), default="")
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "kind": self.kind, "role": self.role or "",
                "prefix": self.prefix, "active": self.active,
                "oidc_subject": self.oidc_subject or "",
                "deny": [x.strip() for x in (self.deny or "").split(",") if x.strip()],
                "rate_limit": self.rate_limit or 0,
                "block_severity": self.block_severity or "",
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "last_seen": self.last_seen.isoformat() if self.last_seen else None}


class AgentRole(Base):
    """A least-privilege role for AI agents (Phase 1). Allow-lists are globs matched against
    the MCP server / tool an agent calls; `deny` wins over allow; `default_allow` is the
    posture when no allow-list matches (default: deny). `enforce=False` = monitor (log a
    would-deny finding but let it through); `enforce=True` = block the action.

    Where the tenant's IdP governs MCP server access via EMA, `allow_servers` is a
    tightening overlay on the IdP's connection grants, not the primary gate — see the
    precedence note in authz.py and docs/mcp-ema-integration.md."""

    __tablename__ = "agent_roles"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_agentrole_tenant_name"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    name = Column(String(64), nullable=False)
    allow_tools = Column(String(2048), default="")     # comma-sep globs (MCP tool names)
    allow_servers = Column(String(2048), default="")   # comma-sep globs (MCP servers)
    allow_commands = Column(String(2048), default="")  # comma-sep globs (shell commands)
    deny = Column(String(2048), default="")            # comma-sep globs (explicit denies)
    data_scopes = Column(String(512), default="")      # data categories the agent may access
    default_allow = Column(Boolean, default=False)     # posture when nothing matches
    enforce = Column(Boolean, default=False)           # False = monitor, True = block
    created_at = Column(DateTime, default=_utcnow)

    @staticmethod
    def _list(raw: str) -> list[str]:
        return [x.strip().lower() for x in (raw or "").split(",") if x.strip()]

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name,
                "allow_tools": self._list(self.allow_tools),
                "allow_servers": self._list(self.allow_servers),
                "allow_commands": self._list(self.allow_commands),
                "deny": self._list(self.deny),
                "data_scopes": self._list(self.data_scopes),
                "default_allow": bool(self.default_allow), "enforce": bool(self.enforce)}


class PolicyOverride(Base):
    """A per-user or per-group override of the tenant's detection policy.

    scope='user'  -> `match` is an exact actor email (case-insensitive).
    scope='group' -> `match` is a glob against the actor (e.g. '*@contractors.acme.com',
                     'alice@*', '*intern*'), so a "group" is a matching rule — it works for
                     any actor, not only registered users.

    `disabled_checks` fully REPLACES the tenant default for a matched actor (predictable:
    what you see is that actor's exact check set). A user override beats any group override;
    among groups the most specific pattern wins."""

    __tablename__ = "policy_overrides"
    __table_args__ = (UniqueConstraint("tenant_id", "scope", "match", "channel",
                                       name="uq_override_scope_match"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    scope = Column(String(8), default="user")     # user | group
    match = Column(String(320), default="")       # email (user) or glob pattern (group)
    channel = Column(String(64), default="")      # tool/channel glob ("" = any tool)
    label = Column(String(128), default="")       # friendly name, e.g. "Contractors"
    disabled_checks = Column(String(2048), default="")
    # Staged enforcement: an explicit monitor/enforce stance for the matched actor/tool.
    # None = no opinion (the tenant/global client_enforce applies); True/False force it.
    # Lets an org enforce a pilot user, group glob, or single tool while everyone else
    # stays in monitor.
    enforce = Column(Boolean, nullable=True, default=None)
    created_at = Column(DateTime, default=_utcnow)

    def to_dict(self) -> dict:
        return {"id": self.id, "scope": self.scope, "match": self.match,
                "channel": self.channel or "", "label": self.label,
                "enforce": self.enforce,
                "disabled_checks": [c for c in (self.disabled_checks or "").split(",") if c]}


class AllowEntry(Base):
    """A command or a path an org has decided is fine, for a limited time.

    The point of the expiry is that a suppression nobody revisits is how a detector rots: every
    entry needs one, it is capped, and a lapsed entry simply stops applying (the row stays, for the
    record, until the hourly prune). `kind='command'` is compared with one whole shell statement and
    `kind='path'` with a glob over a flagged path (see detectors/allow.py for exactly what each can
    and cannot say). `actor` and `tool` narrow it ('' = anyone / any tool). `hit_count` and
    `last_hit_at` say whether it is still doing anything: they move only when the entry silenced
    something a rule would have flagged."""

    __tablename__ = "allow_entries"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    kind = Column(String(8), default="command")            # command | path
    pattern = Column(String(512), default="")
    actor = Column(String(320), default="")                # "" = anyone
    tool = Column(String(64), default="")                  # "" = any tool
    reason = Column(String(512), default="")
    created_by = Column(String(320), default="")
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, nullable=False, index=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(320), default="")
    finding_id = Column(Integer, nullable=True)            # the finding it was created from, if any
    hit_count = Column(Integer, default=0)
    last_hit_at = Column(DateTime, nullable=True)

    def status(self, now: datetime | None = None) -> str:
        now = now or _utcnow().replace(tzinfo=None)   # stored columns are naive UTC
        if self.revoked_at is not None:
            return "revoked"
        return "expired" if self.expires_at <= now else "active"

    def to_dict(self, now: datetime | None = None) -> dict:
        now = now or _utcnow().replace(tzinfo=None)
        left = (self.expires_at - now).total_seconds() if self.expires_at else 0
        return {"id": self.id, "kind": self.kind, "pattern": self.pattern,
                "actor": self.actor or "", "tool": self.tool or "", "reason": self.reason or "",
                "created_by": self.created_by or "",
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "expires_in_days": round(left / 86400, 1),
                "status": self.status(now),
                "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
                "revoked_by": self.revoked_by or "",
                "finding_id": self.finding_id,
                "hit_count": self.hit_count or 0,
                "last_hit_at": self.last_hit_at.isoformat() if self.last_hit_at else None}


class SaasConnector(Base):
    """A stored credential for pulling OAuth-grant inventories live from a SaaS platform's
    admin API (Google Workspace, M365, Slack, …) — the recurring version of the one-shot
    POST /api/discovery/oauth-grants ingest. Credentials are encrypted at rest (crypto.encrypt);
    only a redacted summary ever leaves the API."""

    __tablename__ = "saas_connectors"
    __table_args__ = (UniqueConstraint("tenant_id", "platform", "label",
                                       name="uq_connector_tenant_platform_label"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    platform = Column(String(32), nullable=False)        # google_workspace | … (registry key)
    label = Column(String(128), default="")              # "prod workspace"
    credentials_enc = Column(Text, default="")           # encrypted JSON, platform-specific
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=_utcnow)
    last_sync_at = Column(DateTime, nullable=True)
    last_sync_status = Column(String(16), default="")    # ok | error | ""
    last_sync_detail = Column(String(512), default="")   # summary counts or the error
    # When the scan that holds this connector started (NULL: none does). The lock is kept apart
    # from last_sync_at, which is written only when a scan finishes, so a second instance cannot
    # claim a connector mid-scan and an older scan cannot write its time and cursor over a newer
    # one's (saas_connectors.claim_sync and sync_connector, #298).
    sync_claimed_at = Column(DateTime, nullable=True)
    # Incremental-scan watermark for content-scanning connectors (JSON; e.g. Slack keeps
    # a per-channel last-message-ts map so each sync pulls only new messages). Empty for
    # grant-inventory connectors, which are stateless snapshots.
    sync_state = Column(Text, default="")

    @property
    def state(self) -> dict:
        import json
        try:
            return json.loads(self.sync_state or "{}")
        except ValueError:
            return {}

    @state.setter
    def state(self, value: dict) -> None:
        import json
        self.sync_state = json.dumps(value)


    def to_dict(self) -> dict:
        return {"id": self.id, "platform": self.platform, "label": self.label or "",
                "active": self.active, "configured": bool(self.credentials_enc),
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "last_sync_at": self.last_sync_at.isoformat() if self.last_sync_at else None,
                "last_sync_status": self.last_sync_status or "",
                "last_sync_detail": self.last_sync_detail or "",
                # Scan options are filled in by the API, which has the session needed to
                # unwrap the tenant-sealed credential blob they live in. Empty here rather
                # than wrong: a property on this model would get "" from unseal_secret and
                # silently report every option as off.
                "options": {}}


class ContentFingerprint(Base):
    """A shingle sketch of a document Palivane scanned at rest (Drive/SharePoint/Slack/…),
    so leaked prompt content can be matched back to its source — see app/content_origin.py.
    `shingles` is a JSON list of sampled 64-bit shingle hashes (as strings); one row per
    (tenant, source, ref), updated in place on re-scan."""

    __tablename__ = "content_fingerprints"
    __table_args__ = (UniqueConstraint("tenant_id", "source", "ref",
                                       name="uq_fingerprint_tenant_source_ref"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    source = Column(String(32), default="")      # gdrive | sharepoint | slack | salesforce
    ref = Column(String(512), default="")        # stable id/path within the source
    title = Column(String(512), default="")      # human name (file name, channel)
    owner = Column(String(320), default="")      # last modifier / owner email
    shingles = Column(JSON, default=list)         # sampled shingle hashes (strings)
    # True when the source document's own at-rest scan tripped a data-loss category —
    # i.e. the doc itself holds secrets/PII. A leak matching a KNOWN-sensitive doc gets a
    # larger severity boost than one matching a merely-known doc. No manual labeling: the
    # scan that fingerprints the doc already knows whether it was sensitive.
    sensitive = Column(Boolean, default=False)
    updated_at = Column(DateTime, default=_utcnow, index=True)


# --- OAuth 2.1 authorization server (remote MCP) -----------------------------------------
# Palivane is its own authorization server because it is its own identity provider: users,
# roles and tenants live here, and there is no external IdP every tenant shares. The MCP SDK
# supplies the protocol (PKCE verification, code exchange, metadata, DCR); these tables and
# the provider in oauth_provider.py supply persistence and the consent binding.
#
# Nothing here is reachable yet — the routes are not wired. Storage and the provider land
# first so the token mechanics can be reviewed before a browser can reach any of it.

class OAuthClient(Base):
    """A client registered through Dynamic Client Registration (RFC 7591).

    Open registration is required by MCP clients and is NOT an access grant: registering
    only says "this software exists and these are its redirect URIs". Nothing can be read
    until a real user approves it at consent, and the token that results carries that
    user's identity and no more.
    """

    __tablename__ = "oauth_clients"

    id = Column(Integer, primary_key=True)
    client_id = Column(String(64), unique=True, index=True, nullable=False)
    # Public clients (the MCP case) authenticate with PKCE and hold no secret; the column
    # stays for confidential clients rather than being assumed absent.
    client_secret_hash = Column(String(64), default="")
    client_name = Column(String(200), default="")
    # Exact-match allowlist. Never prefix- or wildcard-matched: a loose redirect_uri check
    # is the classic way authorization codes get delivered to an attacker.
    redirect_uris = Column(Text, default="")          # newline-separated, exact match
    scope = Column(String(200), default="")
    created_at = Column(DateTime, default=_utcnow, index=True)


class OAuthCode(Base):
    """A one-time authorization code, bound to the user who approved it."""

    __tablename__ = "oauth_codes"

    id = Column(Integer, primary_key=True)
    code_hash = Column(String(64), unique=True, index=True, nullable=False)
    client_id = Column(String(64), index=True, nullable=False)
    # WHO approved. The whole point of the consent step: a code — and the token it becomes
    # — can only ever read what this user can read.
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    redirect_uri = Column(Text, default="")
    # S256 only. `plain` is accepted by the spec and defeats the purpose, so it is refused.
    code_challenge = Column(String(128), default="")
    scopes = Column(String(200), default="")
    expires_at = Column(DateTime, index=True)          # ~60s: a code is a handoff, not a token
    used_at = Column(DateTime, nullable=True)          # single use; replay must fail
    created_at = Column(DateTime, default=_utcnow)


class OAuthToken(Base):
    """An issued access or refresh token. Stored hashed, like every other credential here."""

    __tablename__ = "oauth_tokens"

    id = Column(Integer, primary_key=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    kind = Column(String(8), default="access")         # access | refresh
    client_id = Column(String(64), index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), index=True, nullable=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    scopes = Column(String(200), default="")
    expires_at = Column(DateTime, index=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)


class InferenceHookDenial(Base):
    """A user message an Inference hooks prompt frame was denied for. Anthropic resends the
    whole transcript on every request and a denied message stays in it until the user
    edits it out, but Palivane scans only the latest user turn, so without this the next
    message would carry the denied content to the model unscanned. Keyed on a hash of the
    block, never the content; rows expire (inference_hooks.DENIAL_TTL)."""

    __tablename__ = "inference_hook_denials"
    __table_args__ = (UniqueConstraint("tenant_id", "session_id", "block_hash",
                                       name="uq_inference_hook_denial"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    session_id = Column(String(128), default="", index=True)
    block_hash = Column(String(64), default="")
    finding_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)


class SensorHeartbeat(Base):
    """Last-seen per (actor, plane, tool, client) — the fleet-health ledger.

    Every capture-plane call (ai-usage, mcp, posture scans) upserts its row, so the
    console can distinguish "protected and quiet" from "silently dark" (hooks fail open
    by design — without this, a revoked key or uninstalled hook looks identical to a
    healthy device that just isn't sending anything)."""

    __tablename__ = "sensor_heartbeats"
    __table_args__ = (UniqueConstraint("tenant_id", "actor", "plane", "tool", "client",
                                       name="uq_heartbeat_sensor"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    actor = Column(String(320), default="")   # who the sensor reports as (key actor/user)
    plane = Column(String(32), default="")    # ai-usage | mcp | posture | ci
    # NAMESPACE VARIES BY PLANE — this is not one vocabulary, and reading it as one was a
    # bug. ai-usage: the assistant captured ("claude-code"). mcp: the tool CALLED
    # ("ToolSearch"). posture: the scan kind ("ide-extensions"). ci: a repo. a2a: the
    # sending agent. Always filter by plane before comparing this against anything.
    tool = Column(String(64), default="")
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow, index=True)
    count = Column(Integer, default=0)
    # On the mcp plane the row is one per (actor, client) and the tools CALLED are counted
    # here, {name: count}, capped (main._record_heartbeat): keyed by tool, one coding agent
    # was twenty or thirty rows. Empty on every other plane.
    tools = Column(JSON, default=dict)
    # Client build the sensor last reported (parsed from its User-Agent, e.g.
    # "palivane-hook/1.1.0"). Lets the console spot devices running stale plumbing —
    # server-side detection updates instantly, but installed scripts don't.
    client = Column(String(48), default="")           # palivane-hook | palivane-proxy | …
    client_version = Column(String(24), default="")
    # The HOST agent the sensor ran inside, from the parenthetical of our own UA
    # ("palivane-hook/1.1.0 (claude-code/2.1.4)"). client_version says whether OUR plumbing
    # is current; this says which vendor build was live — the difference between "a hook
    # broke" and "Claude Code 2.1.4 broke it", which is the difference between an afternoon
    # and a week when a shape changes under us.
    agent = Column(String(48), default="")
    agent_version = Column(String(24), default="")
    # Shape drift. A hook that fires on a recognized event and extracts nothing is the one
    # failure this table cannot otherwise see: fail-open means the sensor keeps checking in,
    # so last_seen stays green while coverage is silently gone. Worse than going dark,
    # because dark pages someone.
    parse_miss_count = Column(Integer, default=0)
    last_parse_miss = Column(DateTime, nullable=True)
    # Scans that FAILED OPEN (SEC-01). Every capture client lets the user through when a
    # scan cannot complete (timeout, network, 5xx, rejected key, breaker open) — that is
    # deliberate — but each such pass is a moment the sensor was not a sensor. Clients
    # count them locally and report the tally on their next successful request; this is
    # the running total for the sensor, since `first_scan_fail`, latest `last_scan_fail`,
    # and a JSON {reason: count} breakdown. Never any content.
    scan_fail_count = Column(Integer, default=0)
    first_scan_fail = Column(DateTime, nullable=True)
    last_scan_fail = Column(DateTime, nullable=True)
    scan_fail_reasons = Column(JSON, default=dict)
    # Fleet alerting (alerts.run_fleet_alerts): when this sensor's gone-dark alert went
    # out. NULL = not alerted; cleared when a heartbeat resumes so a NEW dark episode
    # pages again (edge-triggered, not every sweep).
    dark_alerted_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {"actor": self.actor, "plane": self.plane, "tool": self.tool,
                "agent": self.agent or "", "agent_version": self.agent_version or "",
                "parse_miss_count": self.parse_miss_count or 0,
                "last_parse_miss": self.last_parse_miss.isoformat() if self.last_parse_miss else None,
                "scan_fail_count": self.scan_fail_count or 0,
                "first_scan_fail": self.first_scan_fail.isoformat() if self.first_scan_fail else None,
                "last_scan_fail": self.last_scan_fail.isoformat() if self.last_scan_fail else None,
                "scan_fail_reasons": dict(self.scan_fail_reasons or {}),
                "first_seen": self.first_seen.isoformat() if self.first_seen else None,
                "last_seen": self.last_seen.isoformat() if self.last_seen else None,
                "count": self.count, "tools": dict(self.tools or {}),
                "client": self.client or "", "client_version": self.client_version or ""}



class DeveloperActivity(Base):
    """Who used which protection plane in a calendar month: one row per (tenant, month, kind,
    person), written the first time that person's sensor reports in that month
    (app/developer_meter.py). The meter behind per-developer pricing, kept apart from
    sensor_heartbeats because a heartbeat holds only its LAST contact and is pruned once a
    device goes dark, so last month cannot be counted from it afterwards.

    `identity` is a keyed hash of the person (a CI row: of the repository), never the name:
    this table outlives the sensors it counts. An empty identity is a report that named
    nobody (a shared ingest key with no user), counted so the gap is visible."""

    __tablename__ = "developer_activity"
    __table_args__ = (UniqueConstraint("tenant_id", "month", "kind", "identity",
                                       name="uq_developer_activity"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    month = Column(String(7), default="", index=True)      # "2026-11", UTC
    # agent | desktop | browser | claude_enterprise | ci
    kind = Column(String(24), default="", index=True)
    identity = Column(String(40), default="")
    first_seen = Column(DateTime, default=_utcnow)


class ActorHours(Base):
    """When an actor is usually active: a count per hour of the week (UTC slot 0..167),
    with the last time that slot was seen. Written once per actor per hour from the
    sensor heartbeats (app/activity.py); read by containment's quiet warning."""

    __tablename__ = "actor_hours"
    __table_args__ = (UniqueConstraint("tenant_id", "actor", "slot", name="uq_actor_hours_slot"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    actor = Column(String(320), default="", nullable=False, index=True)   # lowercased
    slot = Column(Integer, default=0, nullable=False)                     # weekday*24 + hour
    count = Column(Integer, default=0, nullable=False)
    last_at = Column(DateTime, nullable=True)


class InstructionTaint(Base):
    """An actor received instruction-shaped content from an untrusted source (a tool result,
    advertised tool descriptions, another agent's message), for a window. app/provenance.py."""

    __tablename__ = "instruction_taints"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    actor = Column(String(320), default="", nullable=False, index=True)   # lowercased
    source = Column(String(320), default="", nullable=False)
    finding_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, index=True)
class SecretSighting(Base):
    """One secret value (as a keyed fingerprint, never the value) seen in one finding: who,
    which surface and tool, when. app/secrets_ledger.py."""

    __tablename__ = "secret_sightings"
    __table_args__ = (UniqueConstraint("tenant_id", "secret_fp", "finding_id", name="uq_secret_sighting"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    secret_fp = Column(String(32), default="", nullable=False, index=True)
    label = Column(String(64), default="")
    finding_id = Column(Integer, nullable=True, index=True)
    actor = Column(String(320), default="")
    surface = Column(String(32), default="")
    channel = Column(String(64), default="")
    seen_at = Column(DateTime, default=_utcnow, index=True)


class SecretRotation(Base):
    """A secret the org says it rotated: when, by whom, and when the old value was last
    verified gone (not seen for a week after the rotation). app/secrets_ledger.py."""

    __tablename__ = "secret_rotations"
    __table_args__ = (UniqueConstraint("tenant_id", "secret_fp", name="uq_secret_rotation"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    secret_fp = Column(String(32), default="", nullable=False)
    label = Column(String(64), default="")
    rotated_at = Column(DateTime, default=_utcnow)
    rotated_by = Column(String(320), default="")
    note = Column(String(500), default="")
    verified_at = Column(DateTime, nullable=True)


class TenantLane(Base):
    """A private upstream per provider for the data classes the org will not send to the
    default one; the gateway routes those requests here instead of blocking. app/lanes.py."""

    __tablename__ = "tenant_lanes"
    __table_args__ = (UniqueConstraint("tenant_id", "provider", name="uq_tenant_lane_provider"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    provider = Column(String(32), nullable=False)        # openai | anthropic | gemini | xai
    label = Column(String(128), default="")
    base_url = Column(String(512), default="")
    key_encrypted = Column(Text, default="")
    classes = Column(String(256), default="")            # comma-separated data classes
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)

    def to_dict(self) -> dict:
        return {"provider": self.provider, "label": self.label or "", "base_url": self.base_url or "",
                "key_set": bool(self.key_encrypted),
                "classes": [c for c in (self.classes or "").split(",") if c]}
class ExposureRecord(Base):
    """Regulated data that reached a provider: one row per finding whose personal or health
    data actually left, with the regime, its deadline, and the status a person works it
    through. app/exposures.py."""

    __tablename__ = "exposure_register"
    __table_args__ = (UniqueConstraint("tenant_id", "finding_id", name="uq_exposure_finding"),)

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    finding_id = Column(Integer, nullable=False)
    classes = Column(String(128), default="")          # comma-separated regulated classes
    regime = Column(String(64), default="")
    actor = Column(String(320), default="")
    destination = Column(String(128), default="")
    surface = Column(String(32), default="")
    opened_at = Column(DateTime, default=_utcnow)
    deadline_at = Column(DateTime, index=True)
    status = Column(String(16), default="open")        # open | acknowledged | notified | closed
    note = Column(String(1000), default="")
    acknowledged_by = Column(String(320), default="")
    acknowledged_at = Column(DateTime, nullable=True)
    notified_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    closed_reason = Column(String(32), default="")


class Containment(Base):
    """An admin's "stop this now" on a person, a device, an agent or the whole org
    (app/containment.py). While active, every capture decision for the target answers block
    and the gateway refuses its model calls. It always ends: at `expires_at`, or earlier when
    someone releases it. Rows are kept after they end, as the record of who stopped what,
    why, and for how long."""

    __tablename__ = "containments"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    scope = Column(String(16), default="")          # user | device | agent | org
    # user: the email (lowercased); device: the enrollment key's id; agent: the agent's name;
    # org: "*".
    target = Column(String(320), default="")
    label = Column(String(320), default="")         # what the console shows (key label, ...)
    reason = Column(String(500), default="")
    created_by = Column(String(320), default="")
    created_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, index=True)
    released_at = Column(DateTime, nullable=True, index=True)
    released_by = Column(String(320), default="")
    # What it stopped: decisions refused while active, and the last one. A containment that
    # never stops anything again and whose target went quiet is worth a look (the device may
    # have been cut off from Palivane on purpose).
    blocked = Column(Integer, default=0)
    last_blocked_at = Column(DateTime, nullable=True)
    # Undo: put the agent's files back from this moment. The device's hook does it from its
    # journal when it sees revert_since in the containment answer, and reports here.
    revert_since = Column(DateTime, nullable=True)
    revert_by = Column(String(320), default="")
    reverts = Column(JSON, nullable=True)

    def to_dict(self) -> dict:
        return {"id": self.id, "scope": self.scope, "target": self.target, "label": self.label,
                "revert_since": self.revert_since.isoformat() if self.revert_since else None,
                "revert_by": self.revert_by or "", "reverts": self.reverts or [],
                "reason": self.reason, "created_by": self.created_by,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "released_at": self.released_at.isoformat() if self.released_at else None,
                "released_by": self.released_by, "blocked": self.blocked or 0,
                "last_blocked_at": self.last_blocked_at.isoformat() if self.last_blocked_at else None}


class ExceptionRecord(Base):
    """A block-screen exception request with review state.

    The old flow only wrote an audit row; this makes it a first-class queue an admin can
    approve (which materializes a scoped PolicyOverride) or deny — the block screen's
    "request exception" button becomes a real workflow instead of a suggestion box."""

    __tablename__ = "exception_requests"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=True)
    finding_id = Column(Integer, nullable=True)
    actor = Column(String(320), default="")
    destination = Column(String(2048), default="")
    categories = Column(String(512), default="")   # CSV of signal categories/checks
    reason = Column(String(2000), default="")
    status = Column(String(16), default="pending", index=True)  # pending|approved|denied
    created_at = Column(DateTime, default=_utcnow)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(320), default="")
    resolution_note = Column(String(512), default="")
    applied_override_id = Column(Integer, nullable=True)  # PolicyOverride created on approve
    # The actor was the client's claim (a fleet key's per-request user), not what the key
    # proves. A per-person override can't relax policy for a claim (policies.resolve_disabled),
    # so such a request can't be approved into one: saying "approved" would change nothing.
    claimed = Column(Boolean, nullable=False, default=False)

    def to_dict(self) -> dict:
        return {"id": self.id, "finding_id": self.finding_id, "actor": self.actor,
                "destination": self.destination,
                "categories": [c for c in (self.categories or "").split(",") if c],
                "reason": self.reason, "status": self.status,
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
                "resolved_by": self.resolved_by,
                "resolution_note": self.resolution_note,
                "applied_override_id": self.applied_override_id,
                "claimed": bool(self.claimed)}


class License(Base):
    """Vendor-issued self-hosted license registry (issuance is otherwise stateless — the
    signed WDN1 blob verifies offline). This table is the OWNER's record: what was issued,
    to whom, and whether it's still honored. Under the short-term + renewal model the
    signed blob is short-lived; the customer's instance renews against /api/license/renew,
    which consults this table — so setting status='revoked' (or letting `contract_until`
    pass) stops renewals and the instance drops to Free when its current term expires.

    Lives on the SaaS DB (the vendor operates it); unrelated to any tenant row — the `org`
    is just the licensee label baked into the blob."""

    __tablename__ = "licenses"

    id = Column(String(32), primary_key=True)       # lic_… (also embedded in the blob)
    org = Column(String(320), nullable=False)         # licensee name
    plan = Column(String(16), nullable=False)         # team | enterprise
    seats = Column(Integer, default=0)
    issued_at = Column(DateTime, default=_utcnow)
    expires_at = Column(DateTime, nullable=False)     # current term end (the blob's expiry)
    contract_until = Column(DateTime, nullable=True)  # hard stop: renewals refused past this
    status = Column(String(16), default="active", nullable=False)   # active | revoked
    renewed_at = Column(DateTime, nullable=True)
    renew_count = Column(Integer, default=0)
    note = Column(String(512), default="")

    def to_dict(self) -> dict:
        return {"id": self.id, "org": self.org, "plan": self.plan, "seats": self.seats or 0,
                "status": self.status or "active",
                "issued_at": self.issued_at.isoformat() if self.issued_at else None,
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "contract_until": self.contract_until.isoformat() if self.contract_until else None,
                "renewed_at": self.renewed_at.isoformat() if self.renewed_at else None,
                "renew_count": self.renew_count or 0, "note": self.note or ""}


class UpgradeRequest(Base):
    """An org's in-console "we want to buy" record — the sales-led upgrade path until a
    billing provider exists. One pending request per tenant (the console shows its state
    instead of the form); the operator works the queue at /admin and closes rows there.
    Closing is bookkeeping only — the actual plan change stays `users set-plan` / a license."""

    __tablename__ = "upgrade_requests"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    plan = Column(String(16), nullable=False)          # team | enterprise
    seats = Column(Integer, default=0)                 # 0 = unspecified
    contact = Column(String(320), default="")          # requester's email (reply-to)
    note = Column(String(2000), default="")
    status = Column(String(16), default="pending", nullable=False)   # pending | closed
    created_at = Column(DateTime, default=_utcnow)
    closed_at = Column(DateTime, nullable=True)

    def to_dict(self) -> dict:
        return {"id": self.id, "plan": self.plan, "seats": self.seats or 0,
                "contact": self.contact or "", "note": self.note or "",
                "status": self.status or "pending",
                "created_at": self.created_at.isoformat() if self.created_at else None,
                "closed_at": self.closed_at.isoformat() if self.closed_at else None}


class UsedSamlAssertion(Base):
    """Single-use record of an accepted SAML assertion, for replay protection. python3-saml
    validates signature/audience/conditions but not one-time use, so a captured valid
    SAMLResponse could be re-POSTed within its NotOnOrAfter window. We cache the assertion id
    per tenant until it expires and reject reuse; rows are pruned once past expiry.
    Also holds other single-use token ids, prefixed by kind (`justify:<jti>`, see
    main._spend_once)."""
    __tablename__ = "used_saml_assertions"
    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, index=True)
    assertion_id = Column(String(255))
    expires_at = Column(DateTime, index=True)
    __table_args__ = (UniqueConstraint("tenant_id", "assertion_id",
                                       name="uq_used_saml_assertion"),)


class Ticket(Base):
    """A ticket Palivane created in the org's tracker for one exposure or containment
    (app/tickets.py). One per (kind, ref_id): the tracker is asked once, and the console
    shows the link instead of a second Create button. `status` follows the tracker
    (open | resolved) and is kept in step both ways: a webhook or a poll when the
    tracker moves, a push when Palivane does."""

    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    kind = Column(String(16), default="")       # exposure | containment
    ref_id = Column(Integer, nullable=False)    # the exposure's or containment's id
    tracker = Column(String(16), default="")    # jira | servicenow
    key = Column(String(64), default="")        # PROJ-123 / INC0010042
    url = Column(String(1024), default="")
    external_id = Column(String(64), default="")  # Jira issue id / ServiceNow sys_id
    status = Column(String(16), default="open")  # open | resolved
    external_status = Column(String(64), default="")  # the tracker's own status name
    synced_at = Column(DateTime, nullable=True)
    created_by = Column(String(320), default="")
    created_at = Column(DateTime, default=_utcnow)
    __table_args__ = (UniqueConstraint("tenant_id", "kind", "ref_id", name="uq_ticket_ref"),)

    def to_dict(self) -> dict:
        return {"id": self.id, "kind": self.kind, "ref_id": self.ref_id, "tracker": self.tracker,
                "key": self.key, "url": self.url, "status": self.status or "open",
                "external_status": self.external_status or "",
                "created_by": self.created_by,
                "synced_at": self.synced_at.isoformat() if self.synced_at else None,
                "created_at": self.created_at.isoformat() if self.created_at else None}


class CommitAttestation(Base):
    """A commit a device registered as AI-assisted (app/attest.py): what the agent did in the
    repo before it, and how many findings Palivane raised for that person in the window."""

    __tablename__ = "commit_attestations"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    sha = Column(String(64), nullable=False)
    repo = Column(String(300), default="")
    branch = Column(String(120), default="")
    author = Column(String(320), default="")
    actor = Column(String(320), default="")      # the capture key's actor: who the findings belong to
    subject = Column(String(200), default="")
    agent = Column(String(120), default="")
    tool_calls = Column(Integer, default=0)
    files = Column(Integer, default=0)
    blocked = Column(Integer, default=0)
    findings = Column(Integer, default=0)
    finding_ids = Column(JSON, nullable=True)
    window_start = Column(DateTime, nullable=True)
    window_end = Column(DateTime, nullable=True)
    token = Column(String(64), default="")
    created_at = Column(DateTime, default=_utcnow, index=True)
    __table_args__ = (UniqueConstraint("tenant_id", "sha", name="uq_attest_sha"),)

    def to_dict(self) -> dict:
        iso = lambda d: d.isoformat() if d else None
        return {"id": self.id, "sha": self.sha, "repo": self.repo, "branch": self.branch,
                "author": self.author, "actor": self.actor, "subject": self.subject, "agent": self.agent,
                "tool_calls": self.tool_calls or 0, "files": self.files or 0, "blocked": self.blocked or 0,
                "findings": self.findings or 0, "finding_ids": self.finding_ids or [],
                "window_start": iso(self.window_start), "window_end": iso(self.window_end),
                "token": self.token, "created_at": iso(self.created_at)}


class SharedSignature(Base):
    """A confirmed poisoned tool description or MCP server, shared across every org
    (app/sharedsigs.py). Global on purpose: no tenant_id, no RLS, nothing that names an org;
    reporters are keyed handles, the sample is a masked excerpt."""

    __tablename__ = "shared_signatures"

    id = Column(Integer, primary_key=True)
    kind = Column(String(24), default="")          # tool_description | mcp_server
    digest = Column(String(64), nullable=False, unique=True)
    sample = Column(String(200), default="")
    reporters = Column(JSON, nullable=True)        # keyed tenant handles
    reports = Column(Integer, default=0)
    status = Column(String(16), default="active", index=True)  # active | retracted
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)


class SecretReach(Base):
    """What one leaked credential can reach (app/reach.py), keyed by the ledger's fingerprint.
    The value itself is never stored; the assessment was made while it was in memory."""

    __tablename__ = "secret_reach"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    secret_fp = Column(String(64), nullable=False)
    label = Column(String(64), default="")
    kind = Column(String(24), default="")        # cloud | source | chat | provider | payments | test | unknown
    scope = Column(String(500), default="")
    severity = Column(String(16), default="medium")
    source = Column(String(16), default="static")  # static | aws
    detail = Column(JSON, nullable=True)
    checked_at = Column(DateTime, nullable=True)
    __table_args__ = (UniqueConstraint("tenant_id", "secret_fp", name="uq_secret_reach_fp"),)

    def to_dict(self) -> dict:
        return {"kind": self.kind, "scope": self.scope, "severity": self.severity, "source": self.source,
                "detail": self.detail or {}, "checked_at": self.checked_at.isoformat() if self.checked_at else None}


class Passport(Base):
    """A capability passport issued to an agent (app/passports.py): the scope the token
    carries, when it expires, whether it was revoked, how often it was presented."""

    __tablename__ = "passports"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    agent_id = Column(Integer, nullable=False)
    agent_name = Column(String(128), default="")
    jti = Column(String(32), nullable=False, unique=True)
    scope = Column(JSON, nullable=True)        # {servers, tools, commands, providers}: globs
    note = Column(String(200), default="")
    issued_by = Column(String(320), default="")
    issued_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True, index=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(320), default="")
    uses = Column(Integer, default=0)
    last_used_at = Column(DateTime, nullable=True)

    def to_dict(self, now=None) -> dict:
        iso = lambda d: d.isoformat() if d else None
        live = self.revoked_at is None and (self.expires_at is None or (now is None) or self.expires_at > now)
        return {"id": self.id, "agent_id": self.agent_id, "agent": self.agent_name, "scope": self.scope or {},
                "note": self.note or "", "issued_by": self.issued_by or "", "issued_at": iso(self.issued_at),
                "expires_at": iso(self.expires_at), "revoked_at": iso(self.revoked_at), "revoked_by": self.revoked_by or "",
                "uses": self.uses or 0, "last_used_at": iso(self.last_used_at), "live": live}


class BrokeredCredential(Base):
    """A short-lived upstream credential minted from a passport (app/broker.py).

    The token itself is sealed and wiped on revoke. This row is the audit anchor and
    the handle an admin revokes; `to_dict` never includes the token or its hash.
    """

    __tablename__ = "brokered_credentials"

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    passport_id = Column(Integer, nullable=False, index=True)
    agent_id = Column(Integer, nullable=False, index=True)
    agent_name = Column(String(128), default="")
    provider = Column(String(16), default="github")
    repositories = Column(JSON, nullable=True)
    permissions = Column(JSON, nullable=True)
    token_sealed = Column(Text, default="")
    token_fp = Column(String(64), default="")
    issued_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True, index=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(String(320), default="")
    revoke_error = Column(String(200), default="")

    def to_dict(self, now=None) -> dict:
        iso = lambda d: d.isoformat() if d else None
        live = self.revoked_at is None and (self.expires_at is None or now is None or self.expires_at > now)
        return {"id": self.id, "provider": self.provider or "github", "passport_id": self.passport_id,
                "agent_id": self.agent_id, "agent": self.agent_name or "",
                "repositories": self.repositories or [], "permissions": self.permissions or {},
                "issued_at": iso(self.issued_at), "expires_at": iso(self.expires_at),
                "revoked_at": iso(self.revoked_at), "revoked_by": self.revoked_by or "",
                "revoke_error": self.revoke_error or "", "live": live}


class DeliveryOutbox(Base):
    """One SIEM or alert delivery waiting to be sent.

    Capture inserts the row in the same transaction as the finding and returns. A
    lifespan loop claims rows, delivers them, and retries with backoff. `dead` is the
    dead-letter state: the event is kept so Settings can show it, and it is not sent
    again. The payload is the event itself — never the webhook URL or the SIEM token.
    Those are read from the tenant at send time, so a rotated credential applies to
    anything still queued.
    """

    __tablename__ = "delivery_outbox"
    __table_args__ = (
        Index("ix_delivery_outbox_due", "status", "next_attempt_at"),
    )

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    sink = Column(String(16), nullable=False)          # alert | siem_http | siem_s3
    payload = Column(JSON, nullable=True)
    status = Column(String(16), nullable=False, default="pending")  # pending|inflight|delivered|dead
    attempts = Column(Integer, nullable=False, default=0)
    next_attempt_at = Column(DateTime, nullable=True, index=True)
    last_error = Column(String(300), default="")
    claimed_by = Column(String(128), default="")
    claimed_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
    delivered_at = Column(DateTime, nullable=True)


class DeliveryCursor(Base):
    """Durable per-tenant, per-sink delivery summary.

    Delivered outbox rows are pruned, so "last success" cannot be a max() over them
    forever. This row is updated in the same transaction as the outcome and is what
    GET /api/siem/status reports after a restart.
    """

    __tablename__ = "delivery_cursors"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sink", name="uq_delivery_cursor_sink"),
    )

    id = Column(Integer, primary_key=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    sink = Column(String(16), nullable=False)
    last_success_at = Column(DateTime, nullable=True)
    last_failure_at = Column(DateTime, nullable=True)
    last_error = Column(String(300), default="")
    dead_count = Column(Integer, nullable=False, default=0)


class CrossTenantAudit(Base):
    """A record that some session was explicitly allowed to see every tenant.

    No tenant_id: the row is written before a tenant is known (login) and the table
    is not under the tenant RLS policy. High-frequency reasons (API-key resolution,
    the outbox loop) are recorded once per process; login and operator actions are
    recorded every time.
    """

    __tablename__ = "cross_tenant_audit"

    id = Column(Integer, primary_key=True)
    reason = Column(String(120), nullable=False, index=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
