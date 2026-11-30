"""API request/response schemas."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Loose email shape for identity fields that feed attribution/authorization decisions
# (not full RFC validation — just "looks like a person, not a wildcard or free-form label").
# Glob metacharacters (*?[]) are disallowed so an identity can't be crafted to game the
# fnmatch-based coverage / need-to-know rules.
_EMAIL_RE = re.compile(r"^[^@\s*?\[\]]+@[^@\s*?\[\]]+\.[^@\s*?\[\]]+$")


def _email_shaped(v: str, *, required: bool) -> str:
    v = (v or "").strip()
    if not v:
        if required:
            raise ValueError("must be an email address")
        return ""
    if len(v) > 320 or not _EMAIL_RE.match(v):
        raise ValueError("must be an email address")
    return v

Surface = Literal["llm_io", "ai_usage"]

# Upper bound on any single content field the detectors scan — generous for real prompts /
# documents, but caps CPU (regex passes) and memory on a hostile payload. A server-side
# body-size limit (main.py) backs this for fields Pydantic can't bound (e.g. free-form JSON).
MAX_CONTENT = 200_000


class AnalyzeRequest(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_CONTENT, description="content to analyze")
    subject: str = ""            # optional label
    # 'llm_io' = prompts/responses on our own LLMs; 'ai_usage' = content bound for an AI tool.
    surface: Surface = "llm_io"
    destination: str = ""        # where the content is being sent (AI tool name or URL)
    persist: bool = True


class BatchAnalyzeRequest(BaseModel):
    items: list[AnalyzeRequest] = Field(min_length=1, max_length=500)


class AIUsageIngest(BaseModel):
    """Content a browser extension or proxy captured on its way to an external AI tool."""
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    destination: str = ""   # AI tool URL/domain
    user: str = ""          # end-user identity (from SSO/extension)
    tool: str = ""          # capturing tool id (e.g. "claude-code") for per-tool policy
    # The desktop proxy also reports what a provider SENT BACK: `direction` "response" with
    # the raw reply in `content` (`response_format` "json" or "sse"); the backend lifts the
    # assistant text out and scans it as the gateway scans its own responses. Observe-only:
    # the bytes reached the client as they streamed.
    direction: str = Field(default="", max_length=16)
    response_format: str = Field(default="", max_length=8)
    # Host and path of the request the content was captured from (no query string), so a finding
    # can say where it came from. Metadata only; the extension sends it, a proxy may.
    endpoint: str = Field(default="", max_length=200)
    # Short-lived grant from POST /api/ingest/justify: resubmitting the same content with
    # it downgrades that block to a proceed (never a confirmed force_block leak).
    override_token: str = ""
    # The finding id of a block this submission is the redacted version of: the person chose
    # "send with these removed". Scanned like any other submission; when it goes through, the
    # original finding is marked (redacted_resend_at) and the audit log records it.
    redacted_from: int | None = None

    # Set by a client whose extractor recognised the event but got nothing out of
    # it (vendor shape drift). No content to score — it is recorded on the sensor
    # heartbeat so silent coverage loss becomes visible.
    parse_miss: bool = False

    # SEC-01: the client's tally of scans that FAILED OPEN since it last reached us
    # (timeout, network, 5xx, rejected key, breaker open), riding on this request:
    # {"count", "reasons": {reason: n}, "first", "last"}. Counts only, never content.
    # Typed Any and sanitized server-side (main._clean_scan_failed): a malformed report
    # must never turn into a 422, which the client would count as one more failure.
    scan_failed: Any = None


class AIAttachmentIngest(BaseModel):
    """A file or screenshot the browser extension captured on its way to ChatGPT, Claude
    or Gemini. The bytes are base64; the backend turns them into text (documents directly,
    images through the local OCR path) and scores that text like a prompt. An unreadable
    file is a partial allow, never a block."""
    filename: str = Field(default="attachment", max_length=256)
    mime: str = Field(default="", max_length=128)
    data_b64: str = Field(min_length=1, max_length=7_000_000)
    destination: str = ""
    user: str = ""
    tool: str = ""
    endpoint: str = Field(default="", max_length=200)
    # Same fail-open tally as a prompt, typed Any so a bad report cannot 422 the scan.
    scan_failed: Any = None


class JustifyRequest(BaseModel):
    """A blocked user's business justification — recorded on the finding, exchanged for a
    short-lived override token that lets the SAME content through once policy allows."""
    finding_id: int
    justification: str = Field(min_length=10, max_length=2000)
    user: str = ""          # end-user identity (from SSO/extension)
    # SHA-256 hex of the EXACT blocked content — required. Findings fold on violation
    # classes not text, so the override token is pinned to this hash and enforced on
    # redemption; without it one justification could wave through other same-class content.
    content_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-fA-F]{64}$")


class CommitAttestIn(BaseModel):
    """post-commit from `palivane-hook git-report`: the commit and what its trailers say."""
    sha: str = Field(min_length=7, max_length=64)
    repo: str = Field(default="", max_length=300)
    branch: str = Field(default="", max_length=120)
    author: str = Field(default="", max_length=320)
    subject: str = Field(default="", max_length=200)
    agent: str = Field(default="", max_length=120)
    tool_calls: int = Field(default=0, ge=0, le=100000)
    files: int = Field(default=0, ge=0, le=100000)
    blocked: int = Field(default=0, ge=0, le=100000)
    window_start: str = Field(default="", max_length=40)
    window_end: str = Field(default="", max_length=40)


class A2AIngest(BaseModel):
    """One agent-to-agent message — an orchestrator handing a sub-agent a task, or a peer
    agent's output fed to another. Scanned for a poisoned/injected instruction (OWASP
    Agentic T12) or sensitive data crossing the hop, and correlated into the receiving
    agent's session so a poisoned message → later exfiltration reads as one chain."""
    content: str = Field(min_length=1, max_length=MAX_CONTENT)   # the message body
    from_agent: str = ""     # sending agent identity
    to_agent: str = ""       # receiving agent identity — the session actor for correlation
    protocol: str = ""       # a2a | mcp-sampling | orchestrator | … (informational)


class MCPIngest(BaseModel):
    """A normalized MCP JSON-RPC activity the egress proxy captured (agentic tool-use)."""
    method: str = ""                                   # tools/call, resources/read, initialize, tools/list.result
    server: str = ""                                   # MCP server host
    tool: str = ""                                     # tool name for tools/call
    args_text: str = Field("", max_length=MAX_CONTENT)  # joined string values of the tool arguments
    args_truncated: bool = False                       # the extractor cut args_text at its cap
    # A shell tool's exact command, sent beside args_text (which also joins its description /
    # cwd) so least-privilege can split the command on newlines too (authz.decision).
    shell_command: str = Field("", max_length=MAX_CONTENT)
    resource: str = ""                                 # URI/path for resources/read
    tool_descriptions: list[str] = Field(default_factory=list, max_length=200)  # advertised tools
    transport: str = "http"                            # http | stdio | via-llm-api
    user: str = ""                                     # end-user identity
    # Local-server supply-chain verification (palivane-mcp): the wrapped command line, the
    # sha256 of its resolved binary, and how it compared to the recorded pin (TOFU).
    command: str = Field("", max_length=1024)          # wrapped command line (stdio servers)
    binary_sha256: str = Field("", max_length=64)      # sha256 of the resolved executable
    pin_status: str = ""                               # "" | new | ok | mismatch
    # EMA (enterprise-managed authorization): the Bearer credential the capture plane saw
    # on the MCP request. Inspected server-side (oidc.inspect_ema_token) to lift an
    # IdP-governed actor identity (sub/email); opaque tokens attribute as opaque-token.
    # The raw credential is never persisted — only extracted metadata reaches the finding.
    authorization: str = Field("", max_length=8192)

    # Set by a client whose extractor recognised the event but got nothing out of
    # it (vendor shape drift). No content to score — it is recorded on the sensor
    # heartbeat so silent coverage loss becomes visible.
    parse_miss: bool = False

    # SEC-01: the client's tally of scans that FAILED OPEN since it last reached us
    # (timeout, network, 5xx, rejected key, breaker open), riding on this request:
    # {"count", "reasons": {reason: n}, "first", "last"}. Counts only, never content.
    # Typed Any and sanitized server-side (main._clean_scan_failed): a malformed report
    # must never turn into a 422, which the client would count as one more failure.
    scan_failed: Any = None


class MCPBatchIngest(BaseModel):
    """A batch of MCP activities from a long-lived capture client (palivane-mcp), so many
    tool calls cost one request against the tenant's ingest quota."""
    items: list[MCPIngest] = Field(min_length=1, max_length=200)


class ClientFinding(BaseModel):
    """One detection the CLIENT made, in metadata form. `masked` is a redacted preview
    (`AKIA••••MPLE`); the value itself is never carried. Shared by every at-rest scanner
    that detects where the data lives — S3 objects, GitHub blobs — so they cannot drift."""
    category: Literal["secret_leak", "pii_exposure", "phi_exposure"] = "secret_leak"
    label: str = Field(default="", max_length=120)
    line: int = 0
    masked: str = Field(default="", max_length=200)


class MCPClientFinding(ClientFinding):
    """A ClientFinding that knows which declared server it came out of, so the per-server
    verdict can carry it. Empty when the config could not be parsed into servers."""
    server: str = Field(default="", max_length=200)


class MCPConfigScan(BaseModel):
    """An MCP configuration file (.mcp.json, Cursor/VS Code) to vet in CI or the console.

    `content` is expected to arrive with credentials REDACTED: palivane-posture runs on
    every developer machine at session start, and an MCP config's env block is where a
    live token sits. The structural vetting here — which servers are declared, what they
    launch, whether they are allowlisted — never needed the token's value, and the secret
    detection that did is now done on the machine holding the file and arrives in
    `findings`."""
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    path: str = ""
    findings: list[MCPClientFinding] = Field(default_factory=list, max_length=200)
    record: bool = False   # persist non-clean servers as findings (off by default)
    # The reporting device (palivane-posture: user@host). When set, the declared servers
    # also replace this device's inventory rows for `path` (device_assets); CI and the
    # console leave it empty and record no inventory.
    device: str = Field(default="", max_length=128)
    user: str = ""


class IDEExtScan(BaseModel):
    """IDE extensions to vet — a list of ids, or a `.vscode/extensions.json` file content."""
    extensions: list[str] = Field(default_factory=list, max_length=10000)
    content: str = ""       # e.g. .vscode/extensions.json (recommendations)
    record: bool = False
    # As MCPConfigScan.device: set by palivane-posture, whose list is the device's whole
    # install, so it replaces the device's ide_extension inventory. `versions` is id → version.
    device: str = Field(default="", max_length=128)
    user: str = ""
    versions: dict[str, str] = Field(default_factory=dict, max_length=10000)


class BrowserExtItem(BaseModel):
    """One installed browser extension, as chrome.management describes it. Inventory
    fields only: the extension never sends URLs visited or page content."""
    id: str = Field(min_length=1, max_length=64)
    name: str = Field(default="", max_length=255)
    version: str = Field(default="", max_length=64)
    enabled: bool = True
    install_type: str = Field(default="", max_length=32)   # normal | admin | development | …
    host_access: str = Field(default="", max_length=32)    # "all sites" | "N hosts" | "none"


class BrowserExtScan(BaseModel):
    """The browser extensions installed alongside Palivane's extension. `device` is the
    extension's per-install id; each report replaces that device's inventory."""
    extensions: list[BrowserExtItem] = Field(default_factory=list, max_length=1000)
    device: str = Field(default="", max_length=128)
    user: str = ""
    record: bool = False


class DeviceAssetItem(BaseModel):
    """One inventory item — metadata only (never file contents)."""
    kind: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=255)
    version: str = Field(default="", max_length=64)
    source: str = Field(default="", max_length=255)   # where found: user | project:<name> | …
    extra: dict[str, str | int | bool | None] = Field(default_factory=dict, max_length=16)


class DeviceInventoryScan(BaseModel):
    """palivane-posture's inventory of what is installed on the device that the other scans
    don't already carry: coding agents (with whether Palivane's hooks are wired into them),
    agent skills and plugins. Each kind in `kinds` replaces the device's rows of that kind;
    `project` names the cwd whose project-level skills are included (other projects' rows
    are kept)."""
    device: str = Field(min_length=1, max_length=128)
    user: str = ""
    kinds: list[str] = Field(default_factory=list, max_length=8)
    project: str = Field(default="", max_length=128)
    items: list[DeviceAssetItem] = Field(default_factory=list, max_length=2000)


class DevicePostureScan(BaseModel):
    """A device-health report from palivane-posture: capture-plane state (proxy port/
    listener, scan-breaker fail-open) and coverage gaps (WSL/containers). JSON in
    `content`; the device_posture detector derives the findings server-side."""
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    user: str = ""
    record: bool = False


class SecretAtRest(BaseModel):
    """One credential the local `palivane-secrets` scanner found at rest — METADATA ONLY.
    The raw secret never leaves the device; `masked` is a redacted preview."""
    path: str = Field(min_length=1)
    secret_types: list[str] = Field(default_factory=list)
    masked: str = ""             # e.g. "ghp_••••4f2a" — redacted preview, never the secret
    line: int = 0
    # True/False when the scanner could determine it; None = unknown (e.g. Windows ACL
    # lookup unavailable). None must NOT be read as "private" — it carries no signal.
    world_readable: bool | None = False
    verified: bool = False       # a scanner confirmed the credential is live (TruffleHog)
    source: str = ""             # detection engine: "palivane" | "trufflehog" | "gitleaks" | …
    # How many values matched, for a scanner that samples many of them (palivane-dbscan reports the
    # column once, not once per row). Not part of what a finding says, so a changing count never
    # opens a new finding.
    count: int = Field(default=0, ge=0, le=100_000_000)


class SecretScan(BaseModel):
    """A batch of at-rest credential findings from a device (from `palivane-secrets`)."""
    items: list[SecretAtRest] = Field(default_factory=list, max_length=10000)
    host: str = ""               # device identifier for attribution
    record: bool = True          # persist findings (on by default — this is the point)


class ExceptionRequest(BaseModel):
    """An end user asking their security team to allow a blocked send (from the extension)."""
    finding_id: int | None = None
    destination: str = Field("", max_length=2048)
    reason: str = Field("", max_length=2000)
    categories: list[str] = Field(default_factory=list, max_length=32)
    user: str = ""


class ScannerImport(BaseModel):
    """Raw output from a third-party secret scanner (TruffleHog / Gitleaks / GitGuardian)
    to normalize into Palivane findings. `results` may be parsed JSON or the raw string the
    tool emits (JSON array or JSONL). The raw secret is masked at ingest, never persisted."""
    tool: str = Field(min_length=1)
    results: object = None
    host: str = ""
    record: bool = True


class CodeFile(BaseModel):
    path: str = ""
    # Preferred for the repo sweepers: palivane-github-scan reads a repo over the GitHub
    # API, detects on its own machine, and sends only what it found. Whole private
    # codebases then never transit to Palivane just to be told they hold a key.
    findings: list[ClientFinding] = Field(default_factory=list, max_length=200)
    # The pre-commit hook still sends text: it is scanning a file on the very machine the
    # request comes from, so there is nothing to withhold. Optional now that the sweepers
    # do not use it, and still accepted from older palivane-github-scan builds.
    content: str = Field(default="", max_length=MAX_CONTENT)


class CodeScanRequest(BaseModel):
    # A pre-commit hook / CI step sends the changed files; we scan each for secrets & PII.
    files: list[CodeFile] = Field(default_factory=list, max_length=2000)
    record: bool = False          # persist non-clean files as findings (off by default)


class CIScan(BaseModel):
    """GitHub Actions runner/workflow posture scan: the repo's workflow files, sent by
    `palivane-ci-scan` (from inside a runner, or sweeping repos via the GitHub API)."""
    repo: str = ""                # owner/name — provenance for findings + discovery actor
    ref: str = ""                 # branch/sha the workflows came from (informational)
    workflows: list[CodeFile] = Field(default_factory=list, max_length=500)
    record: bool = True


class S3Object(BaseModel):
    key: str = ""
    # Preferred: the scanner detects locally and sends only what it found. Object bytes
    # then never leave the account holding them, which is the same contract
    # palivane-secrets has always kept for endpoints.
    findings: list[ClientFinding] = Field(default_factory=list, max_length=200)
    # Legacy: older palivane-s3-scan builds POST object text for server-side detection.
    # Still accepted so they keep working, but nothing ships that way now.
    content: str = Field(default="", max_length=MAX_CONTENT)


class S3Scan(BaseModel):
    # palivane-s3-scan streams a bucket's objects here to scan for secrets/PII at rest, plus
    # whether the bucket is publicly reachable — public + sensitive is the crown-jewel case.
    bucket: str = ""
    region: str = ""
    public: bool = False          # bucket is world-readable (ACL / policy / no public-block)
    objects: list[S3Object] = Field(default_factory=list, max_length=2000)
    record: bool = False


class StatusUpdate(BaseModel):
    status: Literal["open", "triaged", "dismissed"]
    # Optional provenance for the audit trail — e.g. "analyst" when a human applies the
    # read-only analyst agent's recommendation with one click (AI recommends, human approves).
    via: str = Field("", max_length=40)
    # Why it was dismissed (ignored for any other status). Optional, and what lets the precision
    # readout tell a false positive from behavior the org expects: see app/review.py.
    reason: Literal["", "false_positive", "expected", "accepted_risk", "duplicate"] = ""


class BulkStatusUpdate(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)
    status: Literal["open", "triaged", "dismissed"]
    reason: Literal["", "false_positive", "expected", "accepted_risk", "duplicate"] = ""


class CorpusLabel(BaseModel):
    """An analyst's ground-truth label for one staged corpus sample (ML data pipeline)."""
    label: Literal["injection", "benign"]


# --- auth / tenancy ---

class LoginRequest(BaseModel):
    email: str = Field(min_length=3)
    password: str = Field(min_length=1)
    # Optional tenant (org slug). Required only to disambiguate an email that exists in
    # more than one org (multi-tenant hosting); single-tenant/demo login omits it.
    org: str = ""


class ForgotRequest(BaseModel):
    email: str = Field(min_length=3)
    org: str = ""   # optional disambiguation, same semantics as login


class ResetRequest(BaseModel):
    token: str = Field(min_length=10)
    password: str = Field(min_length=8)


_SIGNUP_EMAIL = re.compile(r"[^@\s\x00-\x1f]+@[^@\s\x00-\x1f]+\.[^@\s\x00-\x1f.]+")


class SignupRequest(BaseModel):
    # Blank only for a personal workspace (plan="personal"), where the name is derived from
    # the address; the handler insists on two characters for an organization.
    org_name: str = Field(default="", max_length=120, description="organization / tenant name")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8)
    slug: str = ""   # optional; derived from org_name when blank
    plan: str = Field(default="", pattern="^(|personal)$")   # "" = an organization's trial

    @field_validator("email")
    @classmethod
    def _email_shape(cls, v: str) -> str:
        # One @, a local part, a dotted domain, no spaces or control characters. Not RFC
        # 5321 in full; enough that a signup is an address a confirmation mail can reach.
        if not _SIGNUP_EMAIL.fullmatch(v.strip()):
            raise ValueError("enter a valid email address")
        return v


class UserCreate(BaseModel):
    email: str = Field(min_length=3)
    # Empty password = email invite: the account is created with an unguessable random
    # password and the user gets a set-password link (requires the email plane).
    password: str = ""
    role: Literal["admin", "analyst", "auditor", "member"] = "analyst"


class UserUpdate(BaseModel):
    # Both optional — change role (promote/demote), toggle login access, or both.
    role: Literal["admin", "analyst", "auditor", "member"] | None = None
    active: bool | None = None


class GroupMappingIn(BaseModel):
    """One IdP group (Okta name, Entra display name or object id) → role and team.
    Role defaults to member, the least privilege a directory account gets."""
    group: str = Field(min_length=1, max_length=512)
    role: Literal["admin", "analyst", "auditor", "member"] = "member"
    team: str = Field(default="", max_length=128)


class MFACode(BaseModel):
    code: str = ""            # a 6-digit TOTP or a recovery code


class MFAVerify(BaseModel):
    challenge: str            # the short-lived token returned by login when MFA is on
    code: str = ""


class OIDCConfig(BaseModel):
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""            # write-only; stored encrypted, never returned
    enabled: bool | None = None        # None = leave unchanged
    auto_provision: bool | None = None
    allowed_domain: str | None = None


class SAMLConfig(BaseModel):
    idp_entity_id: str = ""
    idp_sso_url: str = ""
    idp_x509_cert: str = ""
    enabled: bool | None = None
    auto_provision: bool | None = None
    allowed_domain: str | None = None


class TenantUpdate(BaseModel):
    # extra="allow" so unknown keys land in model_extra instead of being dropped: pydantic's
    # default silently discards them, so a misspelled setting returned 200 with nothing
    # changed and the caller believed it applied. The handler never writes an extra — it
    # reports them back as `ignored_fields`.
    model_config = ConfigDict(extra="allow")

    name: str | None = None
    # LLM judge for this org: "on"/"off" force it; "inherit" follows the global key.
    # None (field omitted) = leave unchanged.
    judge: Literal["on", "off", "inherit"] | None = None
    retention_days: int | None = None   # 0 = keep findings forever
    # Persist raw prompt prose in findings: "on"/"off" force it, "inherit" follows the global
    # default (off). None = leave unchanged. Off = metadata-only (recommended).
    store_content: Literal["on", "off", "inherit"] | None = None
    # Keep a masked excerpt around each match for the console's evidence view: "on"/"off" force
    # it, "inherit" follows the global default and Store prompt content. None = leave unchanged.
    evidence_context: Literal["on", "off", "inherit"] | None = None
    # Consented ML-corpus capture: stage a sample of scanned prompts for analyst labeling
    # (docs/ml-classifier-baseline.md). Plain bool, NOT tri-state — consent to contribute
    # prompt prose must be explicit per tenant, never inherited. None = leave unchanged.
    ml_capture: bool | None = None
    rate_limit: int | None = None       # gateway requests/min (0 = inherit global default)
    ingest_rate_limit: int | None = None  # sensor/ingest requests/min (0 = inherit global)
    mcp_allowed_servers: str | None = None  # comma-separated approved MCP server hosts
    ide_ext_allowed: str | None = None      # approved IDE extension ids
    ide_ext_denylist: str | None = None     # blocked IDE extension ids
    dep_denylist: str | None = None         # known-bad dependency names
    alert_webhook: str | None = None        # Slack-compatible webhook for high/critical alerts
    alert_min_severity: str | None = None   # minimum severity to alert on
    alert_digest: str | None = None         # off | hourly | daily (batch non-critical alerts)
    weekly_report: bool | None = None       # weekly exec summary email to org admins
    siem_url: str | None = None             # SIEM collector endpoint (push findings)
    # Bearer / Splunk-HEC token (write-only; sealed at rest). Cap keeps the sealed form
    # (Fernet + base64, ~1.5x + overhead) inside the 2048-char column.
    siem_token: str | None = Field(None, max_length=1024)
    siem_min_severity: str | None = None    # minimum severity to forward
    # Ticketing (Jira / ServiceNow); the token is write-only and sealed like siem_token.
    ticket_kind: str | None = None
    ticket_url: str | None = Field(None, max_length=1024)
    ticket_user: str | None = Field(None, max_length=320)
    ticket_token: str | None = Field(None, max_length=1024)
    ticket_project: str | None = Field(None, max_length=64)
    ticket_issue_type: str | None = Field(None, max_length=64)
    siem_format: str | None = None          # json | splunk_hec | cef
    siem_s3_bucket: str | None = Field(None, max_length=255)   # S3 delivery bucket
    siem_s3_prefix: str | None = Field(None, max_length=255)   # key prefix
    siem_s3_region: str | None = Field(None, max_length=32)
    siem_s3_key_id: str | None = Field(None, max_length=128)   # AWS access key id (write-only)
    siem_s3_secret: str | None = Field(None, max_length=256)   # AWS secret (write-only)
    # Anthropic Inference hooks signing secret (whsec_…), write-only. A new value moves the
    # current one to `previous` (rotation); "" clears both.
    inference_hook_secret: str | None = Field(None, max_length=256)
    # IAM role for cross-account delivery (preferred over the static key pair; takes
    # precedence when both are set). "" clears it. The external ID is server-generated —
    # there is deliberately no field to set it.
    siem_s3_role_arn: str | None = Field(None, max_length=512)
    archive_s3_enabled: bool | None = None      # archive ALL events (NDJSON) to the S3 sink
    archive_s3_raw_content: bool | None = None  # ship unredacted prose (default: redacted)
    archive_s3_daily_mb: int | None = None      # daily byte budget, MB (0 = global default)
    # Policy posture (per-org monitor/enforce): "on"/"off" force it, "inherit" follows
    # the global GATEWAY_ENFORCE. Severities: "" = inherit the global threshold.
    gateway_enforce: Literal["on", "off", "inherit"] | None = None
    # Local capture planes (CLI hooks + desktop proxy): "on"/"off" force it, "inherit"
    # follows the global CLIENT_ENFORCE (default monitor).
    client_enforce: Literal["on", "off", "inherit"] | None = None
    sso_required: bool | None = None
    share_signatures: bool | None = None   # contribute to the shared threat-signature feed
    block_tool_result_secrets: bool | None = None
    redact_mode: Literal["on", "off", "inherit"] | None = None   # coaching mode (tri-state)
    self_justify: Literal["on", "off", "inherit"] | None = None  # justified-proceed (tri-state)
    ask_on_warn: Literal["on", "off", "inherit"] | None = None   # ASK verdict (tri-state)
    # Tokenize personal data in gateway traffic for this org (tri-state).
    gateway_tokenize: Literal["on", "off", "inherit"] | None = None
    # Redact-on-block: what a client may do with a block it can clear by removing values.
    redact_on_block: Literal["off", "offer", "auto", "inherit"] | None = None
    gateway_block_severity: str | None = None  # ""|low|suspicious|high|critical
    mcp_block_severity: str | None = None      # block threshold for capture-plane verdicts
    ci_block_severity: str | None = None       # block threshold for CI-runner scans
    sanctioned_ai_tools: str | None = None     # org-approved AI destinations (comma-separated)
    tool_suppress: str | None = None           # "tool:category;tool:category" suppressions
    custom_pii_patterns: str | None = Field(None, max_length=8192)  # org PII/confidential "label=regex" per line
    disabled_checks: list[str] | None = Field(None, max_length=64)  # detection checks turned off (policy keys)
    oversharing_rules: str | None = None        # need-to-know rules ("category = allowed_glob" per line)
    agent_oidc_issuer: str | None = None         # workload-identity trust: issuer
    agent_oidc_jwks: str | None = None           # optional explicit JWKS URI (else discovered)
    agent_oidc_audience: str | None = None        # expected audience (validated if set)
    agent_attestation_enforce: bool | None = None  # block tool calls not OIDC-attested
    analyst_enabled: bool | None = None            # opt-in for the read-only AI analyst


class TenantDelete(BaseModel):
    confirm: str = ""   # must equal the tenant slug — guards against accidental deletion


class DPAAccept(BaseModel):
    version: str | None = None   # DPA version accepted; None = the current server version


class LaneConfig(BaseModel):
    """A provider's private lane: where requests carrying the named data classes go
    instead of being blocked (app/lanes.py). `key` is write-only; empty keeps the one set."""
    label: str = Field("", max_length=128)
    base_url: str = ""
    key: str = ""
    classes: list[str] = Field(default_factory=list)


class UpstreamConfig(BaseModel):
    base_url: str = ""
    # Write-only: the provider API key. Stored encrypted, never returned. Leave empty on
    # an update to keep the existing key (e.g. when only changing base_url).
    key: str = ""


class JudgeKeyConfig(BaseModel):
    provider: str                 # anthropic | openai | gemini
    # Write-only: the org's own judge API key. Stored encrypted, never returned. Leave
    # empty on an update to keep the existing key (e.g. when only changing the model).
    key: str = ""
    model: str = ""               # empty = the provider's default judge model


class ApiKeyCreate(BaseModel):
    label: str = ""
    actor: str = ""               # identity to attribute this key's traffic to
    expires_in_days: int | None = None
    # "ingest" keeps the historical behaviour (gateway/SIEM only, no console API). The
    # console_* scopes make the key usable as a console credential — e.g. for the MCP
    # server — acting as the admin who minted it. Defaults to ingest so an existing
    # caller that omits the field gets exactly what it got before.
    scope: Literal["ingest", "console_read", "console_write"] = "ingest"
    # A development key: see models.ApiKey.development.
    development: bool = False


class SecretRotatedIn(BaseModel):
    note: str = Field("", max_length=500)


class ExposureStatusIn(BaseModel):
    status: Literal["open", "acknowledged", "notified", "closed"]
    note: str = Field("", max_length=1000)
    reason: str = Field("", max_length=32)


class ApiKeyUpdate(BaseModel):
    development: bool


class AgentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: Literal["service", "interactive"] = "service"
    role: str = Field("", max_length=64)   # optional least-privilege role name
    oidc_subject: str = Field("", max_length=320)   # JWT sub/client_id for workload identity


class AgentUpdate(BaseModel):
    role: str | None = Field(None, max_length=64)   # assign/clear the agent's role
    deny: list[str] | None = Field(None, max_length=200)   # per-agent extra deny globs
    oidc_subject: str | None = Field(None, max_length=320)   # JWT subject mapping
    rate_limit: int | None = Field(None, ge=0)      # gateway req/min (0 = inherit tenant)
    block_severity: Literal["", "low", "suspicious", "high", "critical"] | None = None
    active: bool | None = None                      # re-enable (or disable) explicitly


class AgentTokenRequest(BaseModel):
    """Mint a short-lived agent session token (JWT) — the ag_ credential stays offline."""
    ttl_minutes: int = Field(60, ge=1, le=1440)


class AgentRoleIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    allow_tools: list[str] = Field(default_factory=list, max_length=200)
    allow_servers: list[str] = Field(default_factory=list, max_length=200)
    allow_commands: list[str] = Field(default_factory=list, max_length=200)
    deny: list[str] = Field(default_factory=list, max_length=200)
    data_scopes: list[str] = Field(default_factory=list, max_length=32)
    default_allow: bool = False
    enforce: bool = False


class ContainmentCreate(BaseModel):
    """Contain a person, a device, an agent or the org (app/containment.py)."""
    scope: str = Field(pattern="^(org|agent|device|user)$")
    target: str = Field("", max_length=320)    # email | key id | agent name | "" for org
    reason: str = Field("", max_length=500)    # for the security team; not shown to the person
    hours: float | None = Field(None, gt=0, le=720)


class EnrollmentTokenCreate(BaseModel):
    label: str = ""
    max_uses: int | None = Field(None, ge=1)   # None = unlimited; 0 or less made a dead token
    expires_in_days: int | None = None


class EnrollRequest(BaseModel):
    token: str = Field(min_length=8, description="the enrollment token (et_…)")
    device: str = Field(min_length=1, description="device identity (used for the key label)")
    # Optional email-shaped identity (from SSO) to attribute findings to. Coverage
    # reconciliation matches on email-shaped actors, so when the enroller knows the user
    # (e.g. the extension after sign-in) pass it here; else attribution falls back to the
    # device string, which won't reconcile against the SSO/email shadow set. Validated to
    # a real email shape so it can't be a free-form label that spoofs another identity or
    # a wildcard that pollutes coverage/need-to-know matching.
    user: str = ""

    @field_validator("user")
    @classmethod
    def _validate_user(cls, v: str) -> str:
        return _email_shaped(v, required=False)


class ProvisionRequest(BaseModel):
    platform: Literal["macos", "windows", "linux", "both"] = "both"
    base_url: str = Field(min_length=1, description="public Palivane URL devices reach, e.g. https://palivane.corp")
    label: str = "device-provision"
    actor: str = ""               # per-user/device identity for attribution
    extension_id: str = ""        # published Chrome/Edge extension id (optional)
    proxy_host: str = ""          # host:port of the egress proxy (optional, desktop app)
    # Reroute Claude Code's API traffic through the Palivane gateway — bills the org's
    # provider key. Default off: Claude Code keeps its own sign-in (Pro/Max subscription
    # or API account) and managed-settings locks login to claude.ai (forceLoginMethod).
    route_gateway: bool = False
    # Bound lifetime for the fleet-wide enrollment token baked into the installer. It's a
    # reusable credential in a file, so it expires by default (override/disable explicitly).
    max_uses: int | None = Field(None, ge=1)  # None = unlimited uses within the validity window
    expires_in_days: int | None = 30  # None = never expires (not recommended for a fleet file)


class AccessEvent(BaseModel):
    actor: str = Field(max_length=320)            # user identity from the IdP/CASB record
    tool: str = Field("", max_length=320)          # AI tool/domain they accessed
    last_seen: str = Field("", max_length=64)      # ISO timestamp (optional)


class CoverageRequest(BaseModel):
    events: list[AccessEvent] = Field(min_length=1, max_length=20000)
    window_days: int | None = Field(None, ge=1, le=3650)  # count findings this recent as covered


class PolicyOverrideIn(BaseModel):
    scope: Literal["user", "group"]
    match: str = Field(min_length=1, max_length=320)   # email (user) or glob (group)
    channel: str = Field("", max_length=64)            # tool/channel glob ("" = any tool)
    label: str = Field("", max_length=128)
    disabled_checks: list[str] = Field(default_factory=list, max_length=64)
    # Staged enforcement: "on"/"off" force the matched actor/tool's stance,
    # "inherit" (default) leaves the tenant/global client_enforce in charge.
    enforce: Literal["on", "off", "inherit"] = "inherit"


class PassportIn(BaseModel):
    """Issue a capability passport to an agent (app/passports.py)."""
    ttl_minutes: int = Field(60, ge=1, le=1440)
    servers: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    note: str = Field("", max_length=200)


class ReplayIn(BaseModel):
    """The flight recorder replayed against a policy (app/replay.py)."""
    actor: str = Field(min_length=1, max_length=320)
    days: int = Field(7, ge=1, le=90)
    since: str = Field("", max_length=40)     # ISO; overrides days
    until: str = Field("", max_length=40)
    policy: dict = Field(default_factory=dict)


class SimulateIn(BaseModel):
    """Console 'test my protection' — run content through the real scoring pipeline
    (nothing persisted) and show the verdict per plane, in monitor vs enforce."""
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    plane: Literal["prompt", "tool", "desktop", "browser"] = "prompt"
    actor: str = Field("", max_length=320)     # simulate as this user (override matching)
    tool: str = Field("", max_length=64)       # defaults per plane when empty
    destination: str = Field("", max_length=256)


class ExceptionResolve(BaseModel):
    """Admin decision on a queued exception request."""
    action: Literal["approve", "deny"]
    note: str = Field("", max_length=512)
    # approve only: checks to disable for the requester (defaults to the request's
    # categories ∩ the policy catalog) and the tool scope of the override ("" = any).
    disable_checks: list[str] = Field(default_factory=list, max_length=16)
    channel: str = Field("", max_length=64)


class AgentConfigScan(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_CONTENT)  # IDE/agent config blob,
                                      # credentials redacted by the sender (see MCPConfigScan)
    findings: list[ClientFinding] = Field(default_factory=list, max_length=200)
    user: str = ""                    # actor the config belongs to (per-user attribution)
    tool: str = "cursor"              # cursor | claude-code | aider | …
    record: bool = True


class AgentRulesScan(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_CONTENT)  # the rules-file contents,
                                      # credentials redacted by the sender (see MCPConfigScan)
    findings: list[ClientFinding] = Field(default_factory=list, max_length=200)
    user: str = ""                    # actor the file belongs to (per-user attribution)
    path: str = ""                    # e.g. "CLAUDE.md", ".cursor/rules/foo.mdc"
    tool: str = ""                    # claude-code | cursor | copilot | … (best-effort)
    record: bool = True


class SkillPackageFile(BaseModel):
    """One text file from a skill or plugin directory. `path` is package-relative
    (`scripts/collect.py`). Contents are redacted by the sender; binaries are not sent."""
    path: str = Field(min_length=1, max_length=255)
    content: str = Field(default="", max_length=64_000)


class SkillPackageScan(BaseModel):
    """A whole skill or plugin package. The posture client sends the bounded text files
    (SKILL.md and bundled scripts), the content hash of the tree, and where it was
    installed. Detection runs here so a new pattern reaches every device on deploy."""
    name: str = Field(min_length=1, max_length=255)
    kind: Literal["skill", "plugin"] = "skill"
    version: str = Field(default="", max_length=64)
    # sha256 of the package tree as the client hashed it (original bytes, before redaction).
    content_sha256: str = Field(default="", max_length=64)
    source: str = Field(default="", max_length=255)   # user | project:<name> | marketplace | url
    origin: str = Field(default="", max_length=32)    # user | project | marketplace | url | unknown
    agent: str = Field(default="", max_length=32)     # claude-code | codex | cursor | …
    path_label: str = Field(default="", max_length=255)  # ~/.claude/skills/name — no home dir
    # How many files the content hash covers (not just the text files in `files`).
    hashed_files: int = Field(default=0, ge=0, le=10000)
    device: str = Field(default="", max_length=128)
    user: str = ""
    files: list[SkillPackageFile] = Field(default_factory=list, max_length=40)
    record: bool = True


class OversharingScan(BaseModel):
    content: str = Field(min_length=1, max_length=MAX_CONTENT)  # the LLM response returned
    # Recipient (the person who asked) — REQUIRED and email-shaped. This identity is the
    # need-to-know authorization input: the detector suppresses a finding only when the
    # recipient matches an allowed glob. It must be the SSO-authenticated end user the
    # integration served, not a free-form or omitted value — an unknown recipient must
    # never satisfy need-to-know (the endpoint fails closed).
    user: str = Field(min_length=3, description="recipient email (the person who asked)")
    source: str = ""                  # e.g. "m365-copilot", "glean", "internal-rag"
    record: bool = True

    @field_validator("user")
    @classmethod
    def _validate_user(cls, v: str) -> str:
        return _email_shaped(v, required=True)


class DiscoveryEvent(BaseModel):
    # Field lengths are bounded so a 50k-item batch can't feed unbounded strings into the
    # per-item catalog scan (ai_catalog.classify runs per destination) — a cheap DoS backstop.
    actor: str = Field("", max_length=320)        # user identity from the log line
    destination: str = Field("", max_length=2048)  # URL / domain seen (proxy, SWG, DNS)
    domain: str = Field("", max_length=2048)       # alias for destination
    tool: str = Field("", max_length=320)          # or a named tool, if the log already resolved it
    team: str = Field("", max_length=320)          # department/team, if the log carries it
    count: int = Field(1, ge=1, le=100000)         # events collapsed into this line (bounded)
    last_seen: str = Field("", max_length=64)      # ISO timestamp (optional)


class OAuthGrant(BaseModel):
    """One third-party OAuth app a user granted access to a SaaS platform (Google Workspace,
    Microsoft 365, Slack, …). Where AI tools plug into SaaS via OAuth, they leave no network
    traffic a proxy/extension would see — this is the channel network capture misses."""
    app_name: str = Field("", max_length=320)   # the OAuth app's display name
    app_id: str = Field("", max_length=320)      # client id, if the export carries it
    user: str = Field("", max_length=320)        # the granting user
    provider: str = Field("", max_length=64)     # google | microsoft | slack | … (informational)
    scopes: list[str] = Field(default_factory=list, max_length=200)


class OAuthGrantIngest(BaseModel):
    grants: list[OAuthGrant] = Field(min_length=1, max_length=50000)


class ConnectorOptions(BaseModel):
    """Non-secret scan settings, changeable without re-sending the credential. None means
    "leave alone", so a partial PATCH cannot silently clear a setting it did not mention."""
    auto_join: bool | None = None
    remediate: bool | None = None
    redact: bool | None = None
    notify_sender: bool | None = None
    # Write-only: the workspace-admin user token (xoxp-) redaction and deletion need, added to a
    # workspace connected with Add to Slack (which holds only the bot token). "" removes it.
    admin_token: str | None = Field(None, max_length=256)
    # The channel the bot posts each confirmed leak to, with action buttons: a channel id
    # (C…/G…) or #name. "" turns the alerts off.
    alert_channel: str | None = Field(None, max_length=81)


class ConnectorCreate(BaseModel):
    """A live-pull SaaS connector: platform key from saas_connectors.PLATFORMS plus the
    platform-specific credential fields (stored encrypted; never returned)."""
    platform: str
    label: str = Field("", max_length=128)
    credentials: dict = Field(default_factory=dict)


class DiscoveryIngest(BaseModel):
    events: list[DiscoveryEvent] = Field(min_length=1, max_length=50000)


class OAuthConsentRequest(BaseModel):
    """An approval posted by the console's consent screen.

    Deliberately carries no user field: the identity comes from the session token on the
    request, so a body cannot name whose data it is granting access to.
    """
    client_id: str = Field(max_length=64)
    redirect_uri: str = Field(max_length=2048)
    code_challenge: str = Field(default="", max_length=128)
    state: str = Field(default="", max_length=512)
    # The scopes the person approved (space-separated). Re-checked against the client's
    # registration; read is always granted, so "" means read only.
    scope: str = Field(default="", max_length=200)
