"""Live OAuth-grant pulls from SaaS admin APIs — the recurring version of the one-shot
POST /api/discovery/oauth-grants ingest.

Where AI tools plug into SaaS via OAuth they leave no traffic a proxy or extension can see;
the grant inventory lives in each platform's admin API. A SaasConnector row stores a
platform credential (encrypted at rest); sync_connector() pulls the current grants and runs
them through the same ingest_oauth_grants() path as a manual export, so live pulls and
one-shot uploads land identically in discovery.

Platform registry: PLATFORMS maps a key to its fetch function + the credential fields the
UI should collect. Each fetcher is fetch(creds) -> [{app_name, app_id, user, provider,
scopes}]; the ingest classifies every app against the catalog, so fetchers pull the whole
grant inventory and do not pre-filter for AI. Live fetchers: Google Workspace (service
account with domain-wide delegation), Microsoft 365 / Entra ID (Graph client credentials),
Slack (org-admin token), Salesforce (connected-app client credentials). Notion is
registered manual-only — its public API has no grant-enumeration surface (see fetch_notion).
"""
from __future__ import annotations

import html as html_lib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from authlib.jose import jwt

from .config import settings
from .crypto import decrypt, encrypt
from .discovery import ingest_oauth_grants
from .schemas import OAuthGrant

_log = logging.getLogger("palivane.saas")

_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_ADMIN_BASE = "https://admin.googleapis.com/admin/directory/v1"
_GOOGLE_SCOPES = ("https://www.googleapis.com/auth/admin.directory.user.readonly "
                  "https://www.googleapis.com/auth/admin.directory.user.security")
_MAX_USERS_PER_SYNC = 2000   # bounds sync runtime on huge tenants; truncation is reported


class ConnectorError(Exception):
    """A sync failed in a way the admin needs to see (bad credential, API denial).

    `retry_at` is set when the platform said when it may be asked again (a rate limit's
    Retry-After or X-RateLimit-Reset), as epoch seconds; None when it did not say."""

    def __init__(self, message: str = "", *, retry_at: float | None = None):
        super().__init__(message)
        self.retry_at = retry_at


class ScanInProgress(ConnectorError):
    """Another scan holds this connector (claim_sync). Nothing was read and the row is untouched."""


_RETRY_AT_MAX = 6 * 3600     # a header further out than this is wrong, not a plan


def _retry_at(status: int, headers) -> float | None:
    """When a rate-limited request may be made again, from the response's own headers.

    GitHub (and most APIs) send one of two: a secondary or abuse limit answers with Retry-After
    (seconds, or an HTTP date), and the hourly limit answers 403/429 with X-RateLimit-Remaining: 0
    and X-RateLimit-Reset (epoch seconds). Without either the caller has to guess, so None says
    exactly that. Only a 403 or 429 is a rate limit: a 503's Retry-After is an outage hint."""
    if status not in (403, 429):
        return None
    now = time.time()
    when = None
    ra = (headers.get("retry-after") or "").strip()
    if ra:
        try:
            when = now + max(0.0, float(ra))
        except ValueError:
            try:
                from email.utils import parsedate_to_datetime
                when = parsedate_to_datetime(ra).timestamp()
            except (TypeError, ValueError, IndexError):
                when = None
    reset = (headers.get("x-ratelimit-reset") or "").strip()
    if when is None and reset and (status == 429 or (headers.get("x-ratelimit-remaining") or "").strip() == "0"):
        try:
            when = float(reset)
        except ValueError:
            when = None
    if when is None:
        return None
    return min(max(when, now), now + _RETRY_AT_MAX)


def _http_json(url: str, *, headers: dict | None = None, data: bytes | None = None,
               timeout: int = 20) -> dict:
    # Route through the SSRF-guarded, IP-pinned client (same guard the gateway uses): admin-
    # supplied bases (e.g. a Salesforce instance URL) can't reach internal/metadata hosts, and
    # redirects aren't followed — so a 3xx can't smuggle the bearer token to another host.
    # A rate-limited answer carries when to come back (Retry-After / X-RateLimit-Reset) in the
    # error's retry_at, so a scan can record when it may resume instead of guessing. Nothing here
    # sleeps: this runs inside a request or a scheduled scan with a wall-clock budget. #298
    import httpx

    from . import netguard
    req = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        r = netguard.safe_urlopen(req, timeout=timeout)
        return json.loads(r.content.decode("utf-8"))
    except httpx.HTTPStatusError as e:
        detail = e.response.text[:200]
        status = e.response.status_code
        raise ConnectorError(
            f"HTTP {status} from {urllib.parse.urlparse(url).netloc}: {detail}",
            retry_at=_retry_at(status, e.response.headers))
    except (httpx.HTTPError, OSError, ValueError) as e:
        raise ConnectorError(f"request failed: {e}")


# --- Google Workspace ------------------------------------------------------------------

def _google_access_token(creds: dict, scopes: str = _GOOGLE_SCOPES,
                         sub: str = "") -> str:
    """Service-account JWT grant (RFC 7523) with domain-wide delegation. `sub` is who
    the token acts as — the admin by default (Admin SDK / Drive reads); the Gmail scan
    passes each mailbox owner in turn, which is how DWD is designed to be used."""
    sa = creds.get("service_account_json") or {}
    if isinstance(sa, str):                      # UI may store the key file as a string
        try:
            sa = json.loads(sa)
        except ValueError:
            raise ConnectorError("service_account_json is not valid JSON")
    sub = (sub or creds.get("admin_email") or "").strip()
    if not sa.get("client_email") or not sa.get("private_key") or not sub:
        raise ConnectorError("google_workspace needs service_account_json (client_email, "
                             "private_key) and admin_email")
    now = int(time.time())
    assertion = jwt.encode(
        {"alg": "RS256"},
        {"iss": sa["client_email"], "sub": sub, "scope": scopes,
         "aud": _GOOGLE_TOKEN_URL, "iat": now, "exp": now + 3600},
        sa["private_key"])
    body = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": assertion.decode() if isinstance(assertion, bytes) else assertion,
    }).encode()
    tok = _http_json(_GOOGLE_TOKEN_URL, data=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    if not tok.get("access_token"):
        # Log the provider's error body for diagnosis, but don't fold it into the raised
        # message — it gets persisted on the connector and surfaced via the API.
        _log.warning("OAuth token exchange returned no access_token: %s", tok)
        raise ConnectorError("token exchange failed (no access_token returned)")
    return tok["access_token"]


def fetch_google_workspace(creds: dict) -> list[dict]:
    """Pull every user's third-party OAuth tokens from the Admin SDK. Returns normalized
    grant dicts; raises ConnectorError on auth/API failure."""
    token = _google_access_token(creds)
    hdrs = {"Authorization": f"Bearer {token}"}

    users: list[str] = []
    page = ""
    while len(users) < _MAX_USERS_PER_SYNC:
        q = {"customer": "my_customer", "maxResults": "500",
             "projection": "basic", "viewType": "admin_view"}
        if page:
            q["pageToken"] = page
        data = _http_json(f"{_GOOGLE_ADMIN_BASE}/users?{urllib.parse.urlencode(q)}", headers=hdrs)
        users += [u.get("primaryEmail", "") for u in data.get("users", []) if u.get("primaryEmail")]
        page = data.get("nextPageToken", "")
        if not page:
            break
    truncated = bool(page)

    grants: list[dict] = []
    for email in users[:_MAX_USERS_PER_SYNC]:
        data = _http_json(f"{_GOOGLE_ADMIN_BASE}/users/{urllib.parse.quote(email)}/tokens",
                          headers=hdrs)
        for t in data.get("items", []):
            grants.append({"app_name": t.get("displayText", ""),
                           "app_id": t.get("clientId", ""),
                           "user": email, "provider": "google",
                           "scopes": t.get("scopes", []) or []})
    if truncated:
        grants.append({"app_name": f"__truncated_at_{_MAX_USERS_PER_SYNC}_users__",
                       "app_id": "", "user": "", "provider": "google", "scopes": []})
    return grants


# --- Microsoft 365 / Entra ID -----------------------------------------------------------

_MS_LOGIN_BASE = "https://login.microsoftonline.com"
_MS_GRAPH_BASE = "https://graph.microsoft.com/v1.0"


def _microsoft_access_token(creds: dict, scope: str = "https://graph.microsoft.com/.default",
                            what: str = "microsoft_365") -> str:
    """Client-credentials grant against the tenant's v2.0 token endpoint.

    The Microsoft 365 grant pull uses Graph (`Application.Read.All` + `Directory.Read.All`).
    Copilot Studio uses the same app and a different resource: the Power Platform admin
    API, then each Dataverse environment. `scope` is that resource's `/.default`."""
    tenant = (creds.get("tenant_id") or "").strip()
    client_id = (creds.get("client_id") or "").strip()
    secret = creds.get("client_secret") or ""
    if not tenant or not client_id or not secret:
        raise ConnectorError(f"{what} needs tenant_id, client_id and client_secret")
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials", "client_id": client_id,
        "client_secret": secret, "scope": scope,
    }).encode()
    tok = _http_json(f"{_MS_LOGIN_BASE}/{urllib.parse.quote(tenant)}/oauth2/v2.0/token",
                     data=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    if not tok.get("access_token"):
        # Log the provider's error body for diagnosis, but don't fold it into the raised
        # message — it gets persisted on the connector and surfaced via the API.
        _log.warning("OAuth token exchange returned no access_token: %s", tok)
        raise ConnectorError("token exchange failed (no access_token returned)")
    return tok["access_token"]


def fetch_microsoft_365(creds: dict) -> list[dict]:
    """Enumerate the tenant's OAuth footprint from Microsoft Graph: servicePrincipals for
    app identity, oauth2PermissionGrants for delegated (user-consented) grants, and each
    service principal's appRoleAssignments for application (app-only) grants. Note: the
    ingest grant shape carries no timestamp, so grant times (where Graph has them) are not
    propagated."""
    token = _microsoft_access_token(creds)
    hdrs = {"Authorization": f"Bearer {token}"}

    # Service principals: object id -> {appId, displayName, appRoles}. appRoles lets us
    # resolve application-grant role GUIDs to names (e.g. Mail.Read) when the resource SP
    # is in the page we saw.
    sps: dict[str, dict] = {}
    url = (f"{_MS_GRAPH_BASE}/servicePrincipals?"
           + urllib.parse.urlencode({"$select": "id,appId,displayName,appRoles",
                                     "$top": "999"}))
    while url and len(sps) < _MAX_USERS_PER_SYNC:
        data = _http_json(url, headers=hdrs)
        for sp in data.get("value", []):
            if sp.get("id"):
                sps[sp["id"]] = sp
        url = data.get("@odata.nextLink", "")
    truncated = bool(url)
    role_names = {sp_id: {r.get("id"): r.get("value") for r in (sp.get("appRoles") or [])}
                  for sp_id, sp in sps.items()}

    users: dict[str, str] = {}   # principal object id -> UPN (cached; falls back to the id)

    def _upn(pid: str) -> str:
        if not pid:
            return ""
        if pid not in users:
            try:
                u = _http_json(f"{_MS_GRAPH_BASE}/users/{urllib.parse.quote(pid)}"
                               "?$select=userPrincipalName", headers=hdrs)
                users[pid] = u.get("userPrincipalName") or pid
            except ConnectorError:      # deleted user / non-user principal
                users[pid] = pid
        return users[pid]

    grants: list[dict] = []

    # Delegated grants: one row per (client app, consenting principal).
    url = f"{_MS_GRAPH_BASE}/oauth2PermissionGrants?%24top=999"
    while url:
        data = _http_json(url, headers=hdrs)
        for g in data.get("value", []):
            sp = sps.get(g.get("clientId") or "", {})
            who = _upn(g.get("principalId") or "") if g.get("consentType") == "Principal" else ""
            grants.append({"app_name": sp.get("displayName", "") or "",
                           "app_id": sp.get("appId", "") or "",
                           "user": who, "provider": "microsoft",
                           "scopes": (g.get("scope") or "").split()})
        url = data.get("@odata.nextLink", "")

    # Application grants: app roles assigned *to* each client SP, one row per client app
    # with its resolved role names combined (falls back to the role GUID).
    for sp_id, sp in sps.items():
        roles: list[str] = []
        url = (f"{_MS_GRAPH_BASE}/servicePrincipals/{urllib.parse.quote(sp_id)}"
               "/appRoleAssignments?%24top=999")
        while url:
            data = _http_json(url, headers=hdrs)
            for a in data.get("value", []):
                r = (role_names.get(a.get("resourceId") or "", {}).get(a.get("appRoleId"))
                     or a.get("appRoleId") or "")
                if r and r not in roles:
                    roles.append(r)
            url = data.get("@odata.nextLink", "")
        if roles:
            grants.append({"app_name": sp.get("displayName", "") or "",
                           "app_id": sp.get("appId", "") or "",
                           "user": "", "provider": "microsoft", "scopes": roles})

    if truncated:
        grants.append({"app_name": f"__truncated_at_{_MAX_USERS_PER_SYNC}_service_principals__",
                       "app_id": "", "user": "", "provider": "microsoft", "scopes": []})
    return grants


# --- Slack -------------------------------------------------------------------------------

_SLACK_API_BASE = "https://slack.com/api"

# Slack signals failure with HTTP 200 + ok:false; map the usual errors to actions.
_SLACK_ERROR_HINTS = {
    "invalid_auth": "token is invalid or revoked — reissue the org-admin user token",
    "not_authed": "no token was accepted — check admin_token",
    "token_revoked": "token was revoked — reissue the org-admin user token",
    "missing_scope": "token lacks admin.apps:read — reinstall the admin app with that scope",
    "not_an_admin": "token's user is not an org admin",
    "feature_not_enabled": "admin.apps.* needs an Enterprise Grid org",
    "team_not_found": "team_id does not match a workspace in this org",
}


def fetch_slack(creds: dict) -> list[dict]:
    """Enumerate org-approved Slack apps and their scopes via admin.apps.approved.list
    (org-admin user token with admin.apps:read; Enterprise Grid). Slack's admin API lists
    apps at org/workspace approval level, not per-granting-user, so `user` is empty."""
    token = (creds.get("admin_token") or "").strip()
    if not token:
        raise ConnectorError("slack needs admin_token (org-admin user token with the "
                             "admin.apps:read scope)")
    team = (creds.get("team_id") or "").strip()
    hdrs = {"Authorization": f"Bearer {token}"}

    grants: list[dict] = []
    cursor = ""
    while True:
        q = {"limit": "100"}
        if team:
            q["team_id"] = team
        if cursor:
            q["cursor"] = cursor
        data = _http_json(f"{_SLACK_API_BASE}/admin.apps.approved.list?"
                          + urllib.parse.urlencode(q), headers=hdrs)
        if not data.get("ok"):
            err = data.get("error", "unknown_error")
            hint = _SLACK_ERROR_HINTS.get(err, "see https://docs.slack.dev/reference/methods/admin.apps.approved.list")
            raise ConnectorError(f"Slack API error {err}: {hint}")
        for entry in data.get("approved_apps", []):
            app = entry.get("app") or {}
            grants.append({"app_name": app.get("name", "") or "",
                           "app_id": app.get("id", "") or "",
                           "user": "", "provider": "slack",
                           "scopes": [s.get("name", "") for s in (entry.get("scopes") or [])
                                      if s.get("name")]})
        cursor = (data.get("response_metadata") or {}).get("next_cursor", "")
        if not cursor:
            break
    return grants


# --- Slack message scanning (collab-surface DLP) ------------------------------------------
#
# Where fetch_slack inventories which AI apps are INSTALLED, this scans what the AI can
# READ: message content in the channels the scan bot is invited to, run through the same
# PII/PHI/secret engine as every other plane (Surface.COLLAB — Slack AI, bots, and MCP
# Slack servers all read this content). Cursor-incremental: connector.sync_state keeps a
# per-channel last-message-ts high-water mark, so each sync pulls only new messages.
# Rules-only (use_judge=False): a 2000-message backfill must not fan out 2000 LLM calls.

_MAX_MESSAGES_PER_SYNC = 2000     # bounds one sync; the cursor resumes where it stopped
_SCAN_LOOKBACK_SECS = 7 * 86400   # first sync reaches back a week, then cursor-incremental

# --- shared files ---------------------------------------------------------------------
# A regulated record is as likely to be a pasted CSV, an exported spreadsheet or a
# screenshot as a typed message. doc_extract turns all three into text — plain text
# directly, OOXML and PDF by container, images through the opt-in local OCR — and returns
# "" for what it genuinely cannot open, which is counted and reported rather than passed
# over in silence. A file it only partly read (a PDF stream that would not inflate) is
# scanned for what it did read and counted as partial, so it is not reported clean either.
_MAX_FILE_BYTES = 5_000_000       # per file; larger ones are counted as skipped
_MAX_FILE_BYTES_PER_SYNC = 50_000_000


def _slack_pages(url_base: str, params: dict, hdrs: dict, list_key: str):
    """Iterate a cursor-paginated Slack list method, yielding items. Raises ConnectorError
    on Slack's in-band (HTTP 200 + ok:false) errors."""
    cursor = ""
    while True:
        q = dict(params)
        if cursor:
            q["cursor"] = cursor
        data = _http_json(f"{url_base}?{urllib.parse.urlencode(q)}", headers=hdrs)
        if not data.get("ok"):
            err = data.get("error", "unknown_error")
            raise ConnectorError(f"Slack API error {err} from {url_base.rsplit('/', 1)[-1]}")
        yield from data.get(list_key, [])
        cursor = (data.get("response_metadata") or {}).get("next_cursor", "")
        if not cursor:
            break


def _slack_actor(cache: dict, user_id: str, hdrs: dict) -> str:
    """Slack user id -> email (users:read.email), falling back to real name / the id.
    Cached per sync — a channel's messages share a handful of authors."""
    if user_id in cache:
        return cache[user_id]
    try:
        data = _http_json(f"{_SLACK_API_BASE}/users.info?"
                          + urllib.parse.urlencode({"user": user_id}), headers=hdrs)
        prof = (data.get("user") or {}).get("profile") or {} if data.get("ok") else {}
        actor = prof.get("email") or (data.get("user") or {}).get("real_name") or user_id
    except ConnectorError:
        actor = user_id
    cache[user_id] = actor
    return actor


def _slack_file_name(f: dict) -> str:
    """A filename doc_extract can read an extension off, even when Slack omits one."""
    name = f.get("name") or f.get("title") or f.get("id") or "file"
    ftype = (f.get("filetype") or "").lower()
    return name if "." in name else (f"{name}.{ftype}" if ftype else name)


def _slack_readable_file(f: dict) -> bool:
    """Whether anything here can read this attachment. Checked before the download, so a
    scan of a channel full of .doc files costs no bandwidth."""
    from .doc_extract import kind_of
    kind = kind_of(_slack_file_name(f), f.get("mimetype") or "")
    if kind != "image":
        return bool(kind)
    from .ocr import ocr_enabled
    return ocr_enabled()              # an image is only readable when OCR is on and installed


# Where Slack serves workspace files. The bot token goes nowhere else: an external or
# remote file (files.remote.add, a Drive link share) carries a url_private on whatever
# host its creator chose.
_SLACK_FILE_HOSTS = ("files.slack.com", "files.slack-gov.com")


def _slack_file_url(f: dict) -> str:
    """The file's download URL, or "" when it isn't a Slack-hosted file we can send the
    bot token to."""
    if f.get("is_external") or f.get("mode") in ("external", "tombstone", "hidden_by_limit"):
        return ""
    url = f.get("url_private_download") or f.get("url_private") or ""
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    if u.scheme != "https" or u.port not in (None, 443) or u.username or u.password \
            or (u.hostname or "").lower() not in _SLACK_FILE_HOSTS:
        return ""
    return url


def _slack_file_text(f: dict, hdrs: dict) -> tuple[str, str, bool]:
    """(text, how, partial) for an attachment. Best-effort by design: one unreadable or
    expired file must not sink a whole workspace scan."""
    url = _slack_file_url(f)
    if not url:
        return "", "", False
    try:
        raw = _http_fetch_capped(url, hdrs, _MAX_FILE_BYTES)   # SSRF-guarded, capped
    except ConnectorError:
        return "", "", False
    from .doc_extract import extract_detail
    return tuple(extract_detail(_slack_file_name(f), raw, f.get("mimetype") or ""))


def _slack_channels(hdrs: dict, auto_join: bool, join_errors: dict | None = None) -> tuple[list[dict], int]:
    """The channels to scan, and how many the bot joined to get there. A channel it could not
    join is counted in `join_errors` by Slack's reason (missing_scope when the install predates
    channels:join): skipped silently, "Scan every public channel" read as working when it
    joined nothing.

    Default is what the bot was invited to. With auto_join it also enumerates every
    public channel in the workspace and joins the ones it is not in, which is the closest
    a bot token gets to Enterprise Grid's org-wide view. PRIVATE channels and DMs stay
    invite-only whatever this is set to: no bot scope grants entry to a private
    conversation, only Slack's Discovery API does, and that is Enterprise Grid.
    """
    if not auto_join:
        return list(_slack_pages(f"{_SLACK_API_BASE}/users.conversations",
                                 {"types": "public_channel,private_channel", "limit": "200"},
                                 hdrs, "channels")), 0
    joined = 0
    by_id: dict[str, dict] = {}
    for ch in _slack_pages(f"{_SLACK_API_BASE}/conversations.list",
                           {"types": "public_channel", "exclude_archived": "true",
                            "limit": "200"}, hdrs, "channels"):
        cid = ch.get("id", "")
        if not cid:
            continue
        by_id[cid] = ch
        if not ch.get("is_member"):
            # Joining posts a visible "joined the channel" line, which is why this is
            # opt-in. Best-effort: a channel that refuses (archived mid-scan, admin-only
            # membership) is simply left unscanned rather than failing the sync.
            try:
                r = _http_json(f"{_SLACK_API_BASE}/conversations.join",
                               headers={**hdrs, "Content-Type": "application/x-www-form-urlencoded"},
                               data=urllib.parse.urlencode({"channel": cid}).encode())
                if r.get("ok"):
                    joined += 1
                else:
                    by_id.pop(cid, None)
                    if join_errors is not None:
                        why = str(r.get("error") or "unknown")[:40]
                        join_errors[why] = join_errors.get(why, 0) + 1
            except ConnectorError as e:
                by_id.pop(cid, None)
                if join_errors is not None:
                    join_errors["request_failed"] = join_errors.get("request_failed", 0) + 1
    # Private channels are only ever the ones somebody invited the bot to.
    for ch in _slack_pages(f"{_SLACK_API_BASE}/users.conversations",
                           {"types": "private_channel", "limit": "200"}, hdrs, "channels"):
        if ch.get("id"):
            by_id.setdefault(ch["id"], ch)
    return list(by_id.values()), joined


# Deleting a message is the only remediation Slack allows below Enterprise Grid, and only
# to a workspace ADMIN's user token: chat.delete with a bot token can remove nothing but the
# bot's own posts, and chat.update refuses to touch a message the caller did not author on
# every plan. So "redact the SSN and keep the sentence" is genuinely Grid-only; this is
# delete-or-nothing, and it is named that way in the console rather than dressed up as
# redaction.
_REMEDIATE_MIN_RANK = 3           # high | critical — the confirmed-leak tier
_SEV_RANK = {"benign": 0, "low": 1, "suspicious": 2, "high": 3, "critical": 4}


def _slack_delete(channel: str, ts: str, admin_token: str) -> tuple[bool, str]:
    """Delete one message with a workspace-admin user token. Returns (deleted, error)."""
    try:
        r = _http_json(f"{_SLACK_API_BASE}/chat.delete",
                       headers={"Authorization": f"Bearer {admin_token}",
                                "Content-Type": "application/x-www-form-urlencoded"},
                       data=urllib.parse.urlencode({"channel": channel, "ts": ts}).encode())
    except ConnectorError as e:
        return False, str(e)
    return (True, "") if r.get("ok") else (False, r.get("error", "unknown"))


def _remediation_enabled(db, connector, creds: dict) -> str:
    """The admin token to delete with, or "" if remediation must not run.

    Every gate is checked here rather than at the call site, because the failure that
    matters is deleting a customer's message when something was misconfigured, not failing
    to delete one."""
    if not creds.get("remediate"):
        return ""
    token = (creds.get("admin_token") or "").strip()
    if not token.startswith("xoxp-"):
        return ""                 # a bot token cannot delete anyone else's message
    from .models import Tenant
    from .plans import has_feature
    tenant = db.get(Tenant, connector.tenant_id)
    return token if (tenant is not None and has_feature(tenant, "remediation")) else ""


def _ts(m: dict) -> float:
    try:
        return float(m.get("ts") or 0)
    except (TypeError, ValueError):
        return 0.0


def _slack_user_msg(m: dict) -> bool:
    """A human-authored message with text (not a bot, join, or edit-without-text)."""
    return not m.get("subtype") and bool(m.get("user")) and bool((m.get("text") or "").strip())


def _slack_window(fetch, oldest: str, latest: str | None, budget: int) -> tuple[list, str | None]:
    """One history window (oldest, latest) — both exclusive, as Slack treats them — cut to
    `budget` user messages. History arrives newest-first, so a cut keeps the NEWEST ones.
    Returns (messages oldest-first, cut): `cut` is the exclusive upper bound of the older,
    unscanned remainder, or None when the window was read to its end."""
    msgs, more = fetch(oldest, latest)
    window: list[dict] = []
    last = None
    for m in msgs:
        if len(window) >= budget and _slack_user_msg(m):
            return sorted(window, key=_ts), min(window, key=_ts)["ts"]
        last = m.get("ts") or last
        if _slack_user_msg(m):
            window.append(m)
    return sorted(window, key=_ts), (last if more and last else None)


def _slack_scan_conversation(cid: str, marks: dict, gaps: dict, default_oldest: str,
                             budget: int, fetch, scan) -> tuple[int, bool]:
    """Scan one conversation within `budget` messages; returns (scanned, work_left).

    New messages first: the watermark advances to the newest one scanned. When a window
    does not fit, the older, unscanned part is remembered as a backfill gap
    [oldest, latest) in `gaps[cid]` rather than holding the watermark back — holding it
    back meant a busy channel rescanned the same newest page forever and never reached its
    older messages. Leftover budget then drains gaps, newest first, page by page.
    `fetch(oldest, latest)` -> (newest-first messages, more_pages_beyond_these)."""
    pending = [list(g) for g in gaps.get(cid) or []]
    lo = marks.get(cid, default_oldest)
    window, cut = _slack_window(fetch, lo, None, budget)
    for m in window:
        scan(m)
    used = len(window)
    if window:
        marks[cid] = window[-1]["ts"]
    if cut:
        pending.append([lo, cut])
    while pending and used < budget:
        gap = pending[-1]
        try:
            window, cut = _slack_window(fetch, gap[0], gap[1], budget - used)
        except ConnectorError:
            break                 # keep the gap; the next sync retries it
        for m in window:
            scan(m)
        used += len(window)
        if cut and float(cut) < float(gap[1]):
            gap[1] = cut
        else:
            pending.pop()         # gap read to its end (or made no progress)
    if pending:
        gaps[cid] = pending
    else:
        gaps.pop(cid, None)
    return used, bool(pending)


def _rotate(convs: list[dict], resume_at: str) -> list[dict]:
    """Start where the last budget-truncated sync stopped, so conversations after a busy
    one are not starved by it on every sync."""
    for k, c in enumerate(convs):
        if resume_at and c.get("id") == resume_at:
            return convs[k:] + convs[:k]
    return convs


def scan_slack_messages(db, connector, creds: dict) -> dict:
    """Scan new Slack messages and their text attachments for PII/PHI/secrets, persisting
    findings on the collab surface.

    Covers the channels the bot is a member of; with creds["auto_join"] it also joins and
    scans every public channel in the workspace. Private channels and DMs remain
    invite-only on any plan below Enterprise Grid.

    Returns {channels, messages, findings, joined?, files?, files_skipped?, files_partial?,
    truncated?} for last_sync_detail."""
    token = (creds.get("bot_token") or "").strip()
    if not token:
        raise ConnectorError("slack_messages needs bot_token (xoxb-… with channels:read, "
                             "groups:read, channels:history, groups:history, users:read, "
                             "users:read.email, files:read; plus channels:join to scan "
                             "public channels it was not invited to)")
    hdrs = {"Authorization": f"Bearer {token}"}
    from .detectors import AnalysisInput, Surface
    from .models import Tenant
    from .service import run_analysis

    tenant = db.get(Tenant, connector.tenant_id)
    custom_pii = (getattr(tenant, "custom_pii_patterns", "") or "") if tenant else ""
    state = connector.state
    marks: dict[str, str] = dict(state.get("channels") or {})
    default_oldest = f"{time.time() - _SCAN_LOOKBACK_SECS:.6f}"

    join_errors: dict[str, int] = {}
    channels, joined = _slack_channels(hdrs, bool(creds.get("auto_join")), join_errors)
    channels = _rotate(channels, state.get("resume_at", ""))
    gaps: dict[str, list] = {k: v for k, v in (state.get("backfill") or {}).items()}
    from . import slack_remediation
    # Any action switched on and allowed: redact/delete need the admin token, notify the bot.
    remediating = bool(slack_remediation.admin_token(db, connector, creds)
                       or creds.get("notify_sender") or (creds.get("alert_channel") or "").strip())

    users: dict[str, str] = {}
    scanned = findings = deleted = delete_failed = 0
    redacted = redact_failed = notified = notify_failed = 0
    files_scanned = files_skipped = files_partial = file_bytes = 0
    truncated = False
    resume_at = ""
    cid = where = ""

    def scan(m: dict) -> None:
        nonlocal scanned, findings, deleted, delete_failed, files_scanned, files_skipped, \
            files_partial, file_bytes, redacted, redact_failed, notified, notify_failed
        actor = _slack_actor(users, m["user"], hdrs)
        result = run_analysis(
            AnalysisInput(content=m["text"], sender=actor, channel="slack",
                          subject=where, surface=Surface.COLLAB,
                          metadata={"custom_pii": custom_pii}),
            persist=True, db=db, tenant_id=connector.tenant_id,
            persist_benign=False, use_judge=False)
        # Attachments are scanned as their own findings, so a clean message carrying a
        # customer export is not reported as clean. Subject names the file, so triage
        # points at the thing to delete rather than at the sentence beside it.
        for fo in (m.get("files") or []):
            if file_bytes >= _MAX_FILE_BYTES_PER_SYNC:
                files_skipped += 1
                continue
            if not _slack_readable_file(fo) or int(fo.get("size") or 0) > _MAX_FILE_BYTES:
                files_skipped += 1        # binary/oversize: counted, never guessed at
                continue
            body, how, partial = _slack_file_text(fo, hdrs)
            if not body.strip():
                files_skipped += 1
                continue
            file_bytes += len(body)
            files_scanned += 1
            files_partial += partial
            fname = _slack_file_name(fo)
            if run_analysis(
                    AnalysisInput(content=body, sender=actor, channel="slack",
                                  subject=f"{where}: {fname}", surface=Surface.COLLAB,
                                  metadata={"custom_pii": custom_pii, "slack_file": fname,
                                            # how the text was recovered, so a finding
                                            # off a screenshot is distinguishable from
                                            # one off a message during triage
                                            "extracted_via": how,
                                            **({"extraction": "partial"} if partial else {})}),
                    persist=True, db=db, tenant_id=connector.tenant_id,
                    persist_benign=False, use_judge=False).get("finding_id") is not None:
                findings += 1
        # Fingerprint substantial messages so a later leak can be traced to the
        # thread it was lifted from. store_fingerprint no-ops on short text, so
        # one-liners ("lunch?") never create rows — only real content does.
        from . import content_origin
        content_origin.store_fingerprint(
            db, connector.tenant_id, "slack", f"{cid}:{m['ts']}",
            where, actor, m["text"],
            sensitive=result.get("finding_id") is not None)
        scanned += 1
        if result.get("finding_id") is not None:
            findings += 1
            # Remediation (app/slack_remediation.py): only a message this scan just flagged,
            # only at the confirmed-leak tier, every action audit-logged before it counts.
            if remediating:
                r = slack_remediation.remediate(
                    db, connector, creds, channel=cid, where=where, ts=m["ts"],
                    user_id=m.get("user", ""), actor=actor, text=m["text"], result=result)
                redacted += r["redacted"]
                deleted += r["deleted"]
                notified += r["notified"]
                redact_failed += "redact" in r["failed"]
                delete_failed += "delete" in r["failed"]
                notify_failed += "notify" in r["failed"]

    for ch in channels:
        cid, cname = ch.get("id", ""), ch.get("name", "")
        if not cid:
            continue
        remaining = _MAX_MESSAGES_PER_SYNC - scanned
        if remaining <= 0:
            truncated, resume_at = True, cid
            break
        where = f"#{cname}" if cname else cid
        _, left = _slack_scan_conversation(
            cid, marks, gaps, default_oldest, remaining,
            lambda lo, hi: (_slack_pages(f"{_SLACK_API_BASE}/conversations.history",
                                         {"channel": cid, "limit": "200", "oldest": lo,
                                          **({"latest": hi} if hi else {})},
                                         hdrs, "messages"), False),
            scan)
        if left:
            truncated = True

    connector.state = {**state, "channels": marks, "backfill": gaps, "resume_at": resume_at}
    summary = {"channels": len(channels), "messages": scanned, "findings": findings}
    if joined:
        summary["joined"] = joined
    if join_errors:
        summary["join_failed"] = join_errors     # {slack reason: channels}
    if files_scanned:
        summary["files"] = files_scanned
    if deleted:
        summary["deleted"] = deleted
    if redacted:
        summary["redacted"] = redacted
    if notified:
        summary["notified"] = notified
    # Failures are surfaced, because a remediation that silently stopped working reads exactly
    # like a workspace with nothing left to remediate.
    for k, v in (("delete_failed", delete_failed), ("redact_failed", redact_failed),
                 ("notify_failed", notify_failed)):
        if v:
            summary[k] = v
    if files_skipped:
        # Surfaced, not swallowed: "12 attachments unreadable" is the honest way to say
        # that PDFs, Office documents and images are not covered.
        summary["files_skipped"] = files_skipped
    if files_partial:
        # Scanned, but only in part: a clean result on these is not a clean file.
        summary["files_partial"] = files_partial
    if truncated:
        summary["truncated"] = True   # budget hit; the cursor resumes next sync
    return summary


# --- Slack Discovery API (Enterprise Grid) ------------------------------------------------
# The bot-token scanner above only sees channels the bot is in. On Enterprise Grid an Org
# Owner can enable the Discovery API (email Slack) and install an app with discovery:read;
# that token reads EVERY conversation org-wide, public + private + DMs + group DMs. It is
# the customer's own key, not a Slack partnership. Read-only: no deletion (that needs
# discovery:write). NOTE: built and unit-tested against a mocked Discovery API; not yet
# verified against a live Grid org, so the connector setup text flags it provisional.

_MAX_CONVERSATIONS_PER_SYNC = 5000


def scan_slack_discovery(db, connector, creds: dict) -> dict:
    """Scan every conversation in an Enterprise Grid org (public, private, DMs, group DMs)
    for PII/PHI/secrets via the Discovery API, persisting findings on the collab surface.
    Per-conversation watermarks in connector.state make each sync incremental (first sync
    reaches back 7 days). A conversation the token cannot read is skipped, not fatal."""
    token = (creds.get("discovery_token") or "").strip()
    if not token.startswith("xox"):
        raise ConnectorError("slack_discovery needs discovery_token — an Enterprise Grid "
                             "token with the discovery:read scope (Org Owner enables the "
                             "Discovery API and installs the app org-wide).")
    hdrs = {"Authorization": f"Bearer {token}"}
    from .detectors import AnalysisInput, Surface
    from .models import Tenant
    from .service import run_analysis
    from . import content_origin

    tenant = db.get(Tenant, connector.tenant_id)
    custom_pii = (getattr(tenant, "custom_pii_patterns", "") or "") if tenant else ""
    state = connector.state
    marks: dict[str, str] = dict(state.get("conversations") or {})
    default_oldest = f"{time.time() - _SCAN_LOOKBACK_SECS:.6f}"

    # Enumerate conversations org-wide. discovery.conversations.list is offset-paginated
    # (not cursor), so it can't reuse _slack_pages.
    convs: list[dict] = []
    offset = ""
    while len(convs) < _MAX_CONVERSATIONS_PER_SYNC:
        q = {"limit": "1000"}
        if offset:
            q["offset"] = offset
        data = _http_json(f"{_SLACK_API_BASE}/discovery.conversations.list?"
                          + urllib.parse.urlencode(q), headers=hdrs)
        if not data.get("ok"):
            err = data.get("error", "unknown_error")
            hint = _SLACK_ERROR_HINTS.get(err, "")
            raise ConnectorError(f"Slack Discovery error {err}"
                                 + (f" — {hint}" if hint else ""))
        convs += data.get("channels", [])
        offset = data.get("offset", "")
        if not offset:
            break

    def _where(ch: dict) -> str:
        name = ch.get("name", "")
        if ch.get("is_im"):
            return "DM"
        if ch.get("is_mpim"):
            return "group DM"
        if ch.get("is_private"):
            return f"private #{name}" if name else "private channel"
        return f"#{name}" if name else (ch.get("id") or "conversation")

    users: dict[str, str] = {}
    scanned = findings = skipped = 0
    truncated = False
    resume_at = ""
    gaps: dict[str, list] = {k: v for k, v in (state.get("backfill") or {}).items()}
    cid = where = ""

    def scan(m: dict) -> None:
        nonlocal scanned, findings
        actor = _slack_actor(users, m["user"], hdrs)
        result = run_analysis(
            AnalysisInput(content=m["text"], sender=actor, channel="slack",
                          subject=where, surface=Surface.COLLAB,
                          metadata={"custom_pii": custom_pii, "via": "discovery"}),
            persist=True, db=db, tenant_id=connector.tenant_id,
            persist_benign=False, use_judge=False)
        content_origin.store_fingerprint(
            db, connector.tenant_id, "slack", f"{cid}:{m['ts']}", where, actor,
            m["text"], sensitive=result.get("finding_id") is not None)
        scanned += 1
        if result.get("finding_id") is not None:
            findings += 1

    for ch in _rotate(convs, state.get("resume_at", "")):
        cid = ch.get("id", "")
        if not cid:
            continue
        remaining = _MAX_MESSAGES_PER_SYNC - scanned
        if remaining <= 0:
            truncated, resume_at = True, cid
            break
        team = ch.get("team_id") or ch.get("team") or ""
        where = _where(ch)

        def fetch(lo, hi, cid=cid, team=team):
            # One page per call. A full page (has_more) is reported back and the remainder
            # becomes a backfill gap read on by `latest`, so the watermark never jumps past
            # older messages that were never fetched.
            hq = {"channel": cid, "limit": "200", "oldest": lo}
            if hi:
                hq["latest"] = hi
            if team:
                hq["team"] = team
            data = _http_json(f"{_SLACK_API_BASE}/discovery.conversations.history?"
                              + urllib.parse.urlencode(hq), headers=hdrs)
            if not data.get("ok"):
                raise ConnectorError(data.get("error", "unknown_error"))
            return data.get("messages", []), bool(data.get("has_more"))

        try:
            _, left = _slack_scan_conversation(cid, marks, gaps, default_oldest, remaining,
                                               fetch, scan)
        except ConnectorError:
            skipped += 1                  # a conversation this token can't open — not fatal
            continue
        if left:
            truncated = True

    connector.state = {**state, "conversations": marks, "backfill": gaps,
                       "resume_at": resume_at}
    summary = {"conversations": len(convs), "messages": scanned, "findings": findings}
    if skipped:
        summary["skipped"] = skipped
    if truncated:
        summary["truncated"] = True
    return summary


# --- Salesforce --------------------------------------------------------------------------

_SF_API_VERSION = "v60.0"


def _salesforce_access(creds: dict) -> tuple[str, str]:
    """Connected-app client-credentials grant against the org's My Domain token endpoint.
    Returns (instance_url, access_token)."""
    instance = (creds.get("instance_url") or "").strip().rstrip("/")
    client_id = (creds.get("client_id") or "").strip()
    secret = creds.get("client_secret") or ""
    if not instance or not client_id or not secret:
        raise ConnectorError("salesforce needs instance_url (https://<mydomain>.my.salesforce.com), "
                             "client_id and client_secret of a connected app with the "
                             "client-credentials flow enabled")
    if not instance.startswith("http"):
        instance = f"https://{instance}"
    body = urllib.parse.urlencode({"grant_type": "client_credentials",
                                   "client_id": client_id,
                                   "client_secret": secret}).encode()
    tok = _http_json(f"{instance}/services/oauth2/token", data=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    if not tok.get("access_token"):
        # Log the provider's error body for diagnosis, but don't fold it into the raised
        # message — it gets persisted on the connector and surfaced via the API.
        _log.warning("OAuth token exchange returned no access_token: %s", tok)
        raise ConnectorError("token exchange failed (no access_token returned)")
    return (tok.get("instance_url") or instance).rstrip("/"), tok["access_token"]


def fetch_salesforce(creds: dict) -> list[dict]:
    """Query the OauthToken sObject for third-party app grants: one row per (connected app,
    user) token. Salesforce does not expose per-token OAuth scopes on OauthToken, so
    `scopes` is empty and broad-scope flagging never triggers for this platform. The
    connected app's run-as user needs API Enabled + Manage Users (to read OauthToken)."""
    instance, token = _salesforce_access(creds)
    hdrs = {"Authorization": f"Bearer {token}"}
    soql = "SELECT AppName, AppMenuItemId, User.Username FROM OauthToken"
    url = (f"{instance}/services/data/{_SF_API_VERSION}/query?"
           + urllib.parse.urlencode({"q": soql}))
    grants: list[dict] = []
    while url:
        data = _http_json(url, headers=hdrs)
        for rec in data.get("records", []):
            grants.append({"app_name": rec.get("AppName", "") or "",
                           "app_id": rec.get("AppMenuItemId", "") or "",
                           "user": ((rec.get("User") or {}).get("Username") or ""),
                           "provider": "salesforce", "scopes": []})
        nxt = data.get("nextRecordsUrl", "")
        url = f"{instance}{nxt}" if (nxt and not data.get("done", True)) else ""
    return grants


# --- Salesforce content scanning ---------------------------------------------------------
#
# Distinct from fetch_salesforce (grant inventory): this reads record CONTENT — the free-text
# fields where customer PII and secrets actually accumulate — and runs it through the engine
# on the collab surface, same as Slack/Drive/SharePoint. SOQL is watermark-incremental on
# LastModifiedDate, oldest-first so the cursor only advances past records actually scanned.
# The object set is configurable (creds["objects"]); the defaults are the two objects that
# hold sensitive free text in almost every org.

_MAX_RECORDS_PER_SYNC = 2000
# Each target: which sObject, which text fields to scan, an optional field to title the
# finding, and the relationship path to the actor to attribute it to.
_DEFAULT_SF_OBJECTS = [
    {"sobject": "Case", "fields": ["Subject", "Description"],
     "title": "Subject", "actor": "LastModifiedBy.Username"},
    {"sobject": "FeedItem", "fields": ["Body"],
     "title": None, "actor": "CreatedBy.Username"},
]


def _sf_path(rec: dict, dotted: str) -> str:
    """Walk a SOQL relationship path (e.g. 'LastModifiedBy.Username') through the nested
    record dicts Salesforce returns; '' when any hop is missing."""
    cur = rec
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return ""
        cur = cur.get(part)
    return cur if isinstance(cur, str) else ""


def scan_salesforce_records(db, connector, creds: dict) -> dict:
    """Scan changed Salesforce records (Cases, Chatter posts by default) for PII/PHI/
    secrets, and fingerprint them for content-origin. Watermark-incremental per sObject on
    LastModifiedDate. Record text AND attached files (ContentVersion) — a support case's
    attachment is where the customer's own export ends up."""
    instance, token = _salesforce_access(creds)
    hdrs = {"Authorization": f"Bearer {token}"}
    custom_pii = _tenant_custom_pii(db, connector)
    state = connector.state
    marks: dict[str, str] = dict(state.get("sf_objects") or {})
    targets = creds.get("objects") or _DEFAULT_SF_OBJECTS
    default_since = datetime.fromtimestamp(
        time.time() - _SCAN_LOOKBACK_SECS, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    scanned = findings = 0
    truncated = False
    for t in targets:
        if scanned >= _MAX_RECORDS_PER_SYNC:
            truncated = True
            break
        sobject = t["sobject"]
        text_fields = t["fields"]
        actor_path = t.get("actor") or ""
        title_field = t.get("title")
        # Deduped SELECT: Id + watermark + actor relationship + content/title fields.
        select = ["Id", "LastModifiedDate"]
        for f in ([actor_path] if actor_path else []) + text_fields + \
                ([title_field] if title_field else []):
            if f and f not in select:
                select.append(f)
        watermark = marks.get(sobject) or default_since
        soql = (f"SELECT {', '.join(select)} FROM {sobject} "
                f"WHERE LastModifiedDate > {watermark} ORDER BY LastModifiedDate ASC")
        url = (f"{instance}/services/data/{_SF_API_VERSION}/query?"
               + urllib.parse.urlencode({"q": soql}))
        mark = watermark
        over = False
        while url and not over:
            data = _http_json(url, headers=hdrs)
            for rec in data.get("records", []):
                if scanned >= _MAX_RECORDS_PER_SYNC:
                    over = True
                    break
                content = "\n".join(str(rec.get(f) or "") for f in text_fields).strip()
                rid = rec.get("Id", "")
                if not content or not rid:
                    mark = rec.get("LastModifiedDate") or mark   # nothing to scan, still advance
                    continue
                actor = _sf_path(rec, actor_path) if actor_path else ""
                title = (title_field and str(rec.get(title_field) or "")) or f"{sobject} {rid}"
                hit = _scan_blob(db, connector, custom_pii, content=content, sender=actor,
                                 subject=f"{sobject}: {title}"[:200], channel="salesforce")
                if hit:
                    findings += 1
                from . import content_origin
                content_origin.store_fingerprint(db, connector.tenant_id, "salesforce",
                                                 f"{sobject}:{rid}", title, actor, content,
                                                 sensitive=hit)
                scanned += 1
                mark = rec.get("LastModifiedDate") or mark
            nxt = data.get("nextRecordsUrl", "")
            url = f"{instance}{nxt}" if (nxt and not data.get("done", True)) else ""
        marks[sobject] = mark
        if over:
            truncated = True

    # Attachments. Salesforce record TEXT was covered; the files attached to those records
    # never were, and a support case's attachment is where the customer's actual export
    # ends up. ContentVersion is the modern file object; IsLatest keeps it to current
    # versions rather than rescanning every revision.
    files_scanned, files_skipped, files_partial, file_findings, files_mark = (
        _scan_salesforce_files(
        db, connector, custom_pii, instance, hdrs,
        marks.get("__files__") or default_since, _MAX_RECORDS_PER_SYNC - scanned))
    marks["__files__"] = files_mark
    findings += file_findings

    connector.state = {**state, "sf_objects": marks}
    summary = {"records": scanned, "findings": findings, "objects": len(targets)}
    if files_scanned:
        summary["files"] = files_scanned
    if files_skipped:
        summary["files_skipped"] = files_skipped
    if files_partial:
        summary["files_partial"] = files_partial
    if truncated:
        summary["truncated"] = True
    return summary


def _scan_salesforce_files(db, connector, custom_pii, instance: str, hdrs: dict,
                           since: str, budget: int) -> tuple[int, int, int, int, str]:
    """Scan ContentVersion file bodies changed since `since`.

    Returns (scanned, skipped, partial, findings, new watermark). Best-effort: an org whose
    profile cannot read ContentVersion should keep getting its record scan, not lose the
    whole sync to a permissions error."""
    if budget <= 0:
        return 0, 0, 0, 0, since
    soql = ("SELECT Id, Title, FileExtension, ContentSize, LastModifiedDate, FileType, "
            "OwnerId FROM ContentVersion WHERE IsLatest = true "
            f"AND LastModifiedDate > {since} ORDER BY LastModifiedDate ASC")
    url = (f"{instance}/services/data/{_SF_API_VERSION}/query?"
           + urllib.parse.urlencode({"q": soql}))
    scanned = skipped = partial = findings = 0
    mark = since
    try:
        data = _http_json(url, headers=hdrs)
    except ConnectorError:
        return 0, 0, 0, 0, since         # no ContentVersion access — records still scanned
    for rec in data.get("records", [])[:budget]:
        cid, title = rec.get("Id", ""), rec.get("Title") or "file"
        ext = (rec.get("FileExtension") or "").lower()
        name = f"{title}.{ext}" if ext and not title.lower().endswith(f".{ext}") else title
        if not cid:
            continue
        if not _readable_doc(name, "") or int(rec.get("ContentSize") or 0) > _MAX_FILE_BYTES:
            skipped += 1
            mark = rec.get("LastModifiedDate") or mark
            continue
        try:
            text, part = _fetch_doc_text(
                f"{instance}/services/data/{_SF_API_VERSION}/sobjects/ContentVersion/"
                f"{cid}/VersionData", hdrs, name, "")
        except ConnectorError:
            skipped += 1
            mark = rec.get("LastModifiedDate") or mark
            continue
        if not text.strip():
            skipped += 1        # downloaded but unreadable: counted, never called clean
            mark = rec.get("LastModifiedDate") or mark
            continue
        hit = _scan_blob(db, connector, custom_pii, content=text,
                         sender=rec.get("OwnerId") or "",
                         subject=f"Salesforce file: {name}"[:200], channel="salesforce",
                         partial=part)
        partial += part
        if hit:
            findings += 1
        from . import content_origin
        content_origin.store_fingerprint(db, connector.tenant_id, "salesforce",
                                         f"ContentVersion:{cid}", name,
                                         rec.get("OwnerId") or "", text, sensitive=hit)
        scanned += 1
        mark = rec.get("LastModifiedDate") or mark
    return scanned, skipped, partial, findings, mark


# --- Notion (manual export only) ---------------------------------------------------------

def fetch_notion(creds: dict) -> list[dict]:
    """Notion has no admin API for enumerating a workspace's installed third-party
    integrations or their OAuth grants: the public API is scoped to a single integration's
    own token, the SCIM API covers users/groups only, and the Enterprise audit log is a
    UI/SIEM export, not a grant inventory (verified Aug 2026). Registered so the platform
    is visible in the UI, but a sync can only point at the manual path."""
    raise ConnectorError(
        "Notion's public API has no endpoint that lists a workspace's installed "
        "integrations or OAuth grants — live pulls are not possible. Export the list from "
        "Settings & members -> Connections and upload it via POST /api/discovery/oauth-grants.")




# --- Google Drive / SharePoint content scanning -------------------------------------------
#
# Same shape as Slack message scanning: pull what changed since the watermark, run it
# through run_analysis on the collab surface, advance the cursor only past content
# actually scanned. Rules-only (use_judge=False) — a first sync over a big library must
# not fan out thousands of LLM calls. Only text-extractable content is scanned; Office
# binaries (docx/xlsx) and PDFs are skipped in v1 (no extractor dependency).

_MAX_FILES_PER_SYNC = 300          # bounds one sync; the cursor resumes where it stopped
_MAX_CONTENT_BYTES = 256 * 1024    # scan the first 256KB of a file — enough for DLP
_MAX_FILE_BYTES = 8 * 1024 * 1024  # skip anything larger outright

_GDRIVE_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
_GDRIVE_BASE = "https://www.googleapis.com/drive/v3"
# Google-native types export to text; everything else must already be text-shaped.
_GDRIVE_EXPORT = {
    "application/vnd.google-apps.document": "text/plain",
    "application/vnd.google-apps.spreadsheet": "text/csv",
    "application/vnd.google-apps.presentation": "text/plain",
}
_TEXTY_EXT = (".txt", ".md", ".csv", ".json", ".yaml", ".yml", ".log", ".env", ".conf",
              ".ini", ".cfg", ".xml", ".html", ".py", ".js", ".ts", ".java", ".go",
              ".rb", ".sql", ".sh", ".ps1", ".tf", ".tfvars", ".pem", ".key")


def _texty(mime: str, name: str) -> bool:
    if mime.startswith("text/") or mime in ("application/json", "application/xml"):
        return True
    return (name or "").lower().endswith(_TEXTY_EXT)


def _http_fetch_capped(url: str, headers: dict, cap: int) -> bytes:
    """GET a (possibly redirecting) content URL through the SSRF-guarded client, capping the
    read. Redirects are followed but every hop is IP-validated by the pinned transport, and
    httpx strips the Authorization header on a cross-host redirect — so a download URL that
    bounces to a CDN still works, while one aimed at an internal host is refused."""
    import httpx

    from . import netguard
    try:
        with netguard.safe_client(timeout=30, follow_redirects=True) as c:
            with c.stream("GET", url, headers=headers) as r:
                r.raise_for_status()
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf.extend(chunk)
                    if len(buf) >= cap:
                        return bytes(buf[:cap])
                return bytes(buf)
    except httpx.HTTPStatusError as e:
        raise ConnectorError(f"HTTP {e.response.status_code} fetching content")
    except (httpx.HTTPError, OSError) as e:
        raise ConnectorError(f"content fetch failed: {e}")


def _http_text(url: str, headers: dict, cap: int = _MAX_CONTENT_BYTES) -> str:
    """GET a (possibly redirecting) content URL, decode best-effort, cap the read."""
    return _http_fetch_capped(url, headers, cap).decode("utf-8", errors="replace")


def _http_bytes(url: str, headers: dict, cap: int = _MAX_CONTENT_BYTES) -> bytes:
    """The same fetch, undecoded — a PDF or a .xlsx has to reach the extractor intact."""
    return _http_fetch_capped(url, headers, cap)


def _readable_doc(name: str, mime: str) -> bool:
    """Whether anything can read this file. Checked BEFORE the download, so a library full
    of .doc files or (with OCR off) screenshots costs no bandwidth."""
    from .doc_extract import kind_of
    kind = kind_of(name, mime)
    if kind != "image":
        return bool(kind)
    from .ocr import ocr_enabled
    return ocr_enabled()


def _fetch_doc_text(url: str, headers: dict, name: str, mime: str) -> tuple[str, bool]:
    """Download a document library file and return (readable text, partial).

    Drive and SharePoint both hand back bytes: a Word file, a PDF, a screenshot. Fetch
    undecoded and let doc_extract decide the tier, rather than the old behaviour of
    decoding everything as utf-8 — which turned a .docx into replacement characters and a
    scan of it into a confident "clean". `partial` is the extractor admitting it read only
    some of the file; the caller counts it beside the unreadable ones."""
    from .doc_extract import extract_detail
    text, _how, partial = extract_detail(name, _http_bytes(url, headers), mime)
    return text, partial


def _scan_blob(db, connector, custom_pii: str, *, content: str, sender: str,
               subject: str, channel: str, partial: bool = False) -> bool:
    """One document through the engine on the collab surface. True when it made a finding.
    `partial` marks a finding made on a file the extractor read only in part."""
    from .detectors import AnalysisInput, Surface
    from .service import run_analysis
    result = run_analysis(
        AnalysisInput(content=content, sender=sender, channel=channel, subject=subject,
                      surface=Surface.COLLAB,
                      metadata={"custom_pii": custom_pii,
                                **({"extraction": "partial"} if partial else {})}),
        persist=True, db=db, tenant_id=connector.tenant_id,
        persist_benign=False, use_judge=False)
    return result.get("finding_id") is not None


def _tenant_custom_pii(db, connector) -> str:
    from .models import Tenant
    tenant = db.get(Tenant, connector.tenant_id)
    return (getattr(tenant, "custom_pii_patterns", "") or "") if tenant else ""


_GDRIVE_CHANNEL_TTL_MS = 24 * 3600 * 1000   # Drive caps changes.watch channels at ~a day


def _ensure_gdrive_channel(db, connector, hdrs: dict) -> dict:
    """Keep one Drive changes.watch channel alive per connector so edits scan on write
    (the webhook just triggers this connector's normal incremental sync). Drive caps
    channel lifetime at about a day, so between infrequent syncs realtime may lapse back
    to pull-only — renewed on every sync and surfaced when creation fails."""
    if not settings.public_base_url:
        return {}
    from .security import create_token
    ch = dict(connector.state.get("gdrive_channel") or {})
    now_ms = int(time.time() * 1000)
    if ch.get("exp", 0) - now_ms > 6 * 3600 * 1000:
        return {}                            # comfortably alive
    try:
        start = _http_json(f"{_GDRIVE_BASE}/changes/startPageToken?supportsAllDrives=true",
                           headers=hdrs)
        page = start.get("startPageToken", "")
        if ch.get("id") and ch.get("resource_id"):
            try:                             # stop the old channel; best-effort
                _http_json("https://www.googleapis.com/drive/v3/channels/stop",
                           headers={**hdrs, "Content-Type": "application/json"},
                           data=json.dumps({"id": ch["id"],
                                            "resourceId": ch["resource_id"]}).encode())
            except ConnectorError:
                pass
        import uuid
        cid = uuid.uuid4().hex
        exp = now_ms + _GDRIVE_CHANNEL_TTL_MS
        resp = _http_json(
            f"{_GDRIVE_BASE}/changes/watch?pageToken={urllib.parse.quote(page)}"
            "&supportsAllDrives=true&includeItemsFromAllDrives=true",
            headers={**hdrs, "Content-Type": "application/json"},
            data=json.dumps({
                "id": cid, "type": "web_hook",
                "address": f"{settings.public_base_url}/api/webhooks/gdrive",
                "token": create_token({"typ": "gdrive_watch",
                                       "connector_id": connector.id}, ttl=7 * 86400),
                "expiration": str(exp),
            }).encode())
        connector.state = {**connector.state, "gdrive_channel": {
            "id": cid, "resource_id": resp.get("resourceId", ""),
            "exp": int(resp.get("expiration") or exp)}}
        return {"watch_renewed": 1}
    except ConnectorError:
        return {"watch_errors": 1}           # surfaced: silent = realtime quietly off


def scan_gdrive_files(db, connector, creds: dict) -> dict:
    """Scan changed Google Drive files (shared drives + the impersonated user's My Drive)
    for PII/PHI/secrets. Watermark-incremental on modifiedTime; oldest-first so the
    cursor only ever moves past files actually scanned."""
    token = _google_access_token(creds, scopes=_GDRIVE_SCOPE)
    hdrs = {"Authorization": f"Bearer {token}"}
    state = connector.state
    watermark = state.get("modified_after") or datetime.fromtimestamp(
        time.time() - _SCAN_LOOKBACK_SECS, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    custom_pii = _tenant_custom_pii(db, connector)

    scanned = findings = skipped = partial = 0
    truncated = False
    page = ""
    mark = watermark
    while True:
        q = {"q": f"modifiedTime > '{watermark}' and trashed = false",
             "orderBy": "modifiedTime",
             "corpora": "allDrives", "includeItemsFromAllDrives": "true",
             "supportsAllDrives": "true", "pageSize": "100",
             "fields": "nextPageToken,files(id,name,mimeType,modifiedTime,size,"
                       "owners(emailAddress),lastModifyingUser(emailAddress))"}
        if page:
            q["pageToken"] = page
        data = _http_json(f"{_GDRIVE_BASE}/files?{urllib.parse.urlencode(q)}", headers=hdrs)
        for f in data.get("files", []):
            if scanned >= _MAX_FILES_PER_SYNC:
                truncated = True
                break
            fid, name = f.get("id", ""), f.get("name", "")
            mime = f.get("mimeType", "")
            if not fid:
                continue
            # A Google-native doc exports to clean text, which beats parsing its binary
            # equivalent. Everything else — the uploaded PDFs, Word files and screenshots
            # that make up most of a real Drive — goes through the extractor.
            export = _GDRIVE_EXPORT.get(mime)
            if not export and (not _readable_doc(name, mime)
                               or int(f.get("size") or 0) > _MAX_FILE_BYTES):
                skipped += 1
                mark = f.get("modifiedTime") or mark   # skipped files still pass the cursor
                continue
            part = False
            try:
                if export:
                    text = _http_text(f"{_GDRIVE_BASE}/files/{fid}/export"
                                      f"?mimeType={urllib.parse.quote(export)}", hdrs)
                else:
                    text, part = _fetch_doc_text(
                        f"{_GDRIVE_BASE}/files/{fid}?alt=media&supportsAllDrives=true",
                        hdrs, name, mime)
            except ConnectorError:
                skipped += 1                            # unexportable/permission-denied file
                mark = f.get("modifiedTime") or mark
                continue
            if not text.strip():
                skipped += 1        # downloaded but unreadable: counted, never called clean
                mark = f.get("modifiedTime") or mark
                continue
            sender = ((f.get("lastModifyingUser") or {}).get("emailAddress")
                      or ((f.get("owners") or [{}])[0]).get("emailAddress") or "")
            hit = _scan_blob(db, connector, custom_pii, content=text, sender=sender,
                             subject=name, channel="gdrive", partial=part)
            partial += part
            if hit:
                findings += 1
            # Fingerprint every scanned doc (benign ones are valid origins too) so a later
            # leak of this content can be traced back here; sensitive= flags docs whose own
            # scan tripped a data-loss category, for a stronger match-time severity boost.
            from . import content_origin
            content_origin.store_fingerprint(db, connector.tenant_id, "gdrive", fid,
                                             name, sender, text, sensitive=hit)
            scanned += 1
            mark = f.get("modifiedTime") or mark
        if truncated:
            break
        page = data.get("nextPageToken", "")
        if not page:
            break

    connector.state = {**state, "modified_after": mark}
    summary = {"files": scanned, "skipped": skipped, "findings": findings,
               **_ensure_gdrive_channel(db, connector, hdrs)}
    if partial:
        summary["partial"] = partial    # scanned in part: not the same as clean
    if truncated:
        summary["truncated"] = True
    return summary


_GRAPH_BASE = "https://graph.microsoft.com/v1.0"
_MAX_SITES_PER_SYNC = 50


def _scan_drive(db, connector, hdrs: dict, custom_pii: str, did: str, dname: str,
                deltas: dict, *, scanned: int = 0) -> tuple[int, int, int, int, bool]:
    """One drive's delta pass (shared by the full sync and the change-notification
    webhook). Mutates `deltas` in place; keeps the OLD delta link on budget overrun so
    the unscanned changes rescan next pass. Returns (scanned, findings, skipped, partial,
    over)."""
    findings = skipped = partial = 0
    url = deltas.get(did) or f"{_GRAPH_BASE}/drives/{did}/root/delta"
    new_link, over = "", False
    while url:
        data = _http_json(url, headers=hdrs)
        for item in data.get("value", []):
            fobj = item.get("file") or {}
            if not fobj:
                continue                       # folders / deleted markers
            if scanned >= _MAX_FILES_PER_SYNC:
                over = True
                break
            name = item.get("name", "")
            mime = fobj.get("mimeType", "")
            if (not _readable_doc(name, mime)
                    or int(item.get("size") or 0) > _MAX_FILE_BYTES):
                skipped += 1
                continue
            try:
                text, part = _fetch_doc_text(f"{_GRAPH_BASE}/drives/{did}/items/"
                                       f"{item.get('id')}/content", hdrs, name, mime)
            except ConnectorError:
                skipped += 1
                continue
            if not text.strip():
                skipped += 1    # downloaded but unreadable: counted, never called clean
                continue
            sender = (((item.get("lastModifiedBy") or {}).get("user") or {})
                      .get("email") or "")
            subject = f"{dname or 'library'}/{name}"
            hit = _scan_blob(db, connector, custom_pii, content=text, sender=sender,
                             subject=subject, channel="sharepoint", partial=part)
            partial += part
            if hit:
                findings += 1
            from . import content_origin
            content_origin.store_fingerprint(db, connector.tenant_id, "sharepoint",
                                             item.get("id", ""), subject, sender, text,
                                             sensitive=hit)
            scanned += 1
        if over:
            break
        new_link = data.get("@odata.deltaLink", "")
        url = data.get("@odata.nextLink", "")
    if not over and new_link:
        deltas[did] = new_link
    return scanned, findings, skipped, partial, over


# Graph change-notification subscriptions: max lifetime for driveItem resources is ~30
# days; we take 28 and renew during any sync with less than a week left. clientState is a
# signed token binding the connector, so the public webhook can authenticate and route a
# notification without a lookup table.
_GRAPH_SUB_DAYS = 28
_GRAPH_SUB_RENEW_DAYS = 7


def _ensure_graph_subscriptions(db, connector, hdrs: dict, drives: list[dict]) -> dict:
    """Create/renew one change subscription per drive so edits scan on write instead of
    on the next cron. No-op without a public URL (Graph must reach the webhook). Failures
    are counted, never fatal — the pull sync remains the safety net."""
    if not settings.public_base_url:
        return {}
    from .security import create_token
    notification_url = f"{settings.public_base_url}/api/webhooks/graph"
    state = connector.state
    subs: dict[str, dict] = dict(state.get("graph_subs") or {})
    by_drive = {v.get("drive"): (k, v) for k, v in subs.items()}
    now = datetime.now(timezone.utc)
    created = renewed = errors = 0
    for drive in drives:
        did = drive.get("id", "")
        if not did:
            continue
        existing = by_drive.get(did)
        try:
            if existing:
                sub_id, meta = existing
                exp = datetime.fromisoformat((meta.get("exp") or "").replace("Z", "+00:00"))
                if (exp - now).days > _GRAPH_SUB_RENEW_DAYS:
                    continue
                new_exp = (now + timedelta(days=_GRAPH_SUB_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
                _http_json(f"{_GRAPH_BASE}/subscriptions/{sub_id}",
                           headers={**hdrs, "Content-Type": "application/json",
                                    "X-HTTP-Method-Override": "PATCH"},
                           data=json.dumps({"expirationDateTime": new_exp}).encode())
                subs[sub_id] = {**meta, "exp": new_exp}
                renewed += 1
                continue
            exp = (now + timedelta(days=_GRAPH_SUB_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
            body = {
                "changeType": "updated",
                "notificationUrl": notification_url,
                "resource": f"/drives/{did}/root",
                "expirationDateTime": exp,
                "clientState": create_token({"typ": "graph_sub",
                                             "connector_id": connector.id},
                                            ttl=60 * 86400),
            }
            resp = _http_json(f"{_GRAPH_BASE}/subscriptions",
                              headers={**hdrs, "Content-Type": "application/json"},
                              data=json.dumps(body).encode())
            sid = resp.get("id", "")
            if sid:
                subs[sid] = {"drive": did, "name": drive.get("name", ""), "exp": exp}
                created += 1
        except ConnectorError:
            errors += 1                     # webhook unreachable / permission missing
    connector.state = {**state, "graph_subs": subs}
    out = {}
    if created:
        out["subs_created"] = created
    if renewed:
        out["subs_renewed"] = renewed
    if errors:
        out["subs_errors"] = errors        # surfaced: silent = "realtime quietly off"
    return out


def scan_sharepoint_files(db, connector, creds: dict) -> dict:
    """Scan changed files in SharePoint document libraries via Graph delta queries.
    Per-drive deltaLinks in connector.state make every sync incremental; a drive whose
    budget runs out keeps its old link (its changes rescan next sync — recurrences fold).
    Each sync also creates/renews Graph change subscriptions per drive, so between crons
    an edited file is scanned the moment Graph notifies /api/webhooks/graph."""
    token = _microsoft_access_token(creds)
    hdrs = {"Authorization": f"Bearer {token}"}
    state = connector.state
    deltas: dict[str, str] = dict(state.get("deltas") or {})
    custom_pii = _tenant_custom_pii(db, connector)

    sites, url = [], f"{_GRAPH_BASE}/sites?search=*&$top=50"
    while url and len(sites) < _MAX_SITES_PER_SYNC:
        data = _http_json(url, headers=hdrs)
        sites += data.get("value", [])
        url = data.get("@odata.nextLink", "")

    drives: list[dict] = []
    for site in sites[:_MAX_SITES_PER_SYNC]:
        sid = site.get("id", "")
        if not sid:
            continue
        try:
            dd = _http_json(f"{_GRAPH_BASE}/sites/{sid}/drives", headers=hdrs)
        except ConnectorError:
            continue                              # site without accessible libraries
        drives += dd.get("value", [])

    scanned = findings = skipped = partial = 0
    truncated = False
    for drive in drives:
        did = drive.get("id", "")
        if not did:
            continue
        if scanned >= _MAX_FILES_PER_SYNC:
            truncated = True
            break
        scanned, f2, s2, p2, over = _scan_drive(db, connector, hdrs, custom_pii, did,
                                                drive.get("name", "library"), deltas,
                                                scanned=scanned)
        findings += f2
        skipped += s2
        partial += p2
        if over:
            truncated = True

    sub_stats = _ensure_graph_subscriptions(db, connector, hdrs, drives)
    connector.state = {**connector.state, "deltas": deltas}
    summary = {"sites": len(sites), "drives": len(drives), "files": scanned,
               "skipped": skipped, "findings": findings, **sub_stats}
    if partial:
        summary["partial"] = partial
    if truncated:
        summary["truncated"] = True
    return summary


# --- Microsoft Teams message scanning -----------------------------------------------------
# Channel messages via per-channel Graph delta queries (incremental after the first sync,
# which looks back a week). Graph's channel-message delta covers only ROOT messages, so each
# root that comes through the window also has its thread replies pulled — a reply landing on
# a thread whose root is older than the window is not seen until that root changes again;
# that limit is documented in the setup text rather than papered over. 1:1/group chats are
# opt-in per named user via the (metered, licensed) Teams export API. Files shared in Teams
# live in SharePoint/OneDrive and are covered by the sharepoint_files connector.

_MAX_TEAMS_PER_SYNC = 100      # bounds team enumeration on huge tenants
_MAX_REPLIES_PER_ROOT = 100    # replies pulled per newly-seen thread root
_MAX_CHAT_USERS = 50           # bounds the opt-in per-user chat pull

_TAG_RE = re.compile(r"<[^>]+>")


def _teams_text(body: dict | None) -> str:
    """chatMessage.body -> plain text (Graph message bodies are usually HTML)."""
    content = (body or {}).get("content") or ""
    if (body or {}).get("contentType", "").lower() == "html":
        content = html_lib.unescape(_TAG_RE.sub(" ", content))
    return content.strip()


def _teams_upn(cache: dict, uid: str, hdrs: dict) -> str:
    """Resolve a Teams user id to a UPN (cached; falls back to the id for deleted users)."""
    if not uid:
        return ""
    if uid not in cache:
        try:
            u = _http_json(f"{_GRAPH_BASE}/users/{urllib.parse.quote(uid)}"
                           "?$select=userPrincipalName", headers=hdrs)
            cache[uid] = u.get("userPrincipalName") or uid
        except ConnectorError:
            cache[uid] = uid
    return cache[uid]


def _chat_where(cache: dict, chat_id: str, hdrs: dict) -> str:
    """A triageable subject for a chat message: the chat's topic when it has one, else its
    type ("1:1 chat" / "group chat"). Cached per chat; a failed lookup degrades to the id."""
    if not chat_id:
        return "Teams chat"
    if chat_id not in cache:
        try:
            c = _http_json(f"{_GRAPH_BASE}/chats/{urllib.parse.quote(chat_id)}"
                           "?$select=topic,chatType", headers=hdrs)
            topic = (c.get("topic") or "").strip()
            cache[chat_id] = (f"chat: {topic}" if topic
                              else {"oneOnOne": "1:1 chat"}.get(c.get("chatType"), "group chat"))
        except ConnectorError:
            cache[chat_id] = f"chat {chat_id[:24]}"
    return cache[chat_id]


def scan_teams_messages(db, connector, creds: dict) -> dict:
    """Scan Microsoft Teams channel messages (and opted-in users' chats) for PII/PHI/
    secrets, persisting findings on the collab surface. Per-channel deltaLinks in
    connector.state make every sync incremental; a channel whose budget runs out keeps its
    old link (its changes rescan next sync — recurrences fold).

    Returns {teams, channels, messages, findings, skipped?, chats?, chat_errors?,
    truncated?} for last_sync_detail."""
    token = _microsoft_access_token(creds)
    hdrs = {"Authorization": f"Bearer {token}"}
    from .detectors import AnalysisInput, Surface
    from .service import run_analysis
    from . import content_origin

    custom_pii = _tenant_custom_pii(db, connector)
    state = connector.state
    deltas: dict[str, str] = dict(state.get("teams_deltas") or {})
    since = (datetime.now(timezone.utc)
             - timedelta(seconds=_SCAN_LOOKBACK_SECS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    users: dict[str, str] = {}
    scanned = findings = skipped = 0
    truncated = False

    def _scan_msg(m: dict, where: str) -> int | None:
        """One chatMessage through the engine. 1 = finding, 0 = scanned clean,
        None = not user content (system events, bots, deleted, empty bodies)."""
        nonlocal findings
        if m.get("messageType") != "message" or m.get("deletedDateTime"):
            return None
        u = (m.get("from") or {}).get("user") or {}
        text = _teams_text(m.get("body"))
        if not u.get("id") or not text:
            return None
        actor = _teams_upn(users, u["id"], hdrs) or u.get("displayName", "")
        result = run_analysis(
            AnalysisInput(content=text, sender=actor, channel="teams", subject=where,
                          surface=Surface.COLLAB, metadata={"custom_pii": custom_pii}),
            persist=True, db=db, tenant_id=connector.tenant_id,
            persist_benign=False, use_judge=False)
        hit = result.get("finding_id") is not None
        content_origin.store_fingerprint(db, connector.tenant_id, "teams",
                                         m.get("id", ""), where, actor, text, sensitive=hit)
        if hit:
            findings += 1
        return 1 if hit else 0

    # Teams-provisioned groups (a Team is a group with the Team provisioning option).
    teams: list[dict] = []
    url = (f"{_GRAPH_BASE}/groups?"
           + urllib.parse.urlencode({
               "$filter": "resourceProvisioningOptions/Any(x:x eq 'Team')",
               "$select": "id,displayName", "$top": "999"}))
    while url and len(teams) < _MAX_TEAMS_PER_SYNC:
        data = _http_json(url, headers=hdrs)
        teams += data.get("value", [])
        url = data.get("@odata.nextLink", "")
    if url:
        truncated = True

    channels_seen = 0
    for team in teams[:_MAX_TEAMS_PER_SYNC]:
        tid, tname = team.get("id", ""), team.get("displayName", "team")
        if not tid:
            continue
        if scanned >= _MAX_MESSAGES_PER_SYNC:
            truncated = True
            break
        try:
            chans = _http_json(f"{_GRAPH_BASE}/teams/{tid}/channels",
                               headers=hdrs).get("value", [])
        except ConnectorError:
            continue                     # archived team / channels not accessible
        for ch in chans:
            cid, cname = ch.get("id", ""), ch.get("displayName", "channel")
            if not cid:
                continue
            channels_seen += 1
            if scanned >= _MAX_MESSAGES_PER_SYNC:
                truncated = True
                break
            key = f"{tid}:{cid}"
            url = deltas.get(key) or (
                f"{_GRAPH_BASE}/teams/{tid}/channels/{cid}/messages/delta?"
                + urllib.parse.urlencode({"$filter": f"lastModifiedDateTime gt {since}"}))
            where = f"{tname}/#{cname}"
            new_link, over = "", False
            while url:
                data = _http_json(url, headers=hdrs)
                for m in data.get("value", []):
                    if scanned >= _MAX_MESSAGES_PER_SYNC:
                        over = True
                        break
                    got = _scan_msg(m, where)
                    if got is None:
                        skipped += 1
                        continue
                    scanned += 1
                    # Delta returns only thread roots — pull this root's replies while it
                    # is in the window, bounded so one megathread cannot eat the sync.
                    if not m.get("replyToId") and m.get("id"):
                        rurl = (f"{_GRAPH_BASE}/teams/{tid}/channels/{cid}/messages/"
                                f"{urllib.parse.quote(m['id'])}/replies?%24top=50")
                        pulled = 0
                        while rurl and pulled < _MAX_REPLIES_PER_ROOT and not over:
                            try:
                                rd = _http_json(rurl, headers=hdrs)
                            except ConnectorError:
                                break    # replies denied ≠ channel scan failed
                            for r in rd.get("value", []):
                                if scanned >= _MAX_MESSAGES_PER_SYNC:
                                    over = True
                                    break
                                rgot = _scan_msg(r, where)
                                if rgot is None:
                                    skipped += 1
                                    continue
                                scanned += 1
                                pulled += 1
                            rurl = "" if over else rd.get("@odata.nextLink", "")
                if over:
                    break
                new_link = data.get("@odata.deltaLink", "")
                url = data.get("@odata.nextLink", "")
            if over:
                truncated = True         # keep the OLD delta link: rescan, don't skip
            elif new_link:
                deltas[key] = new_link

    # Opt-in 1:1/group chat coverage for named users, via the (licensed, possibly metered)
    # Teams export API. Both parties to a chat surface the same messages, so ids are
    # deduped within the sync; the watermark only advances for a user fully scanned.
    raw_chat_users = creds.get("chat_users") or []
    if isinstance(raw_chat_users, str):
        raw_chat_users = [u.strip() for u in raw_chat_users.split(",")]
    chat_users = [u for u in raw_chat_users if u][:_MAX_CHAT_USERS]
    chat_marks: dict[str, str] = dict(state.get("chat_marks") or {})
    chats_scanned = chat_errors = 0
    if chat_users:
        chat_names: dict[str, str] = {}
        seen_ids: set[str] = set()
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for upn in chat_users:
            q = urllib.parse.urlencode(
                {"$filter": f"lastModifiedDateTime gt {chat_marks.get(upn) or since}",
                 "$top": "50"})
            url = (f"{_GRAPH_BASE}/users/{urllib.parse.quote(upn)}/chats/getAllMessages?{q}"
                   + (f"&model={urllib.parse.quote(str(creds['chat_model']))}"
                      if creds.get("chat_model") else ""))
            over = False
            try:
                while url:
                    data = _http_json(url, headers=hdrs)
                    for m in data.get("value", []):
                        mid = m.get("id", "")
                        if mid and mid in seen_ids:
                            continue     # the other party already surfaced this message
                        seen_ids.add(mid)
                        if scanned >= _MAX_MESSAGES_PER_SYNC:
                            over = True
                            break
                        got = _scan_msg(m, _chat_where(chat_names, m.get("chatId", ""), hdrs))
                        if got is None:
                            skipped += 1
                            continue
                        scanned += 1
                        chats_scanned += 1
                    url = "" if over else data.get("@odata.nextLink", "")
            except ConnectorError:
                # Per-user licensing/permission failures must not discard the channel
                # results already scanned — counted and surfaced instead.
                chat_errors += 1
                continue
            if over:
                truncated = True
            else:
                chat_marks[upn] = now_iso

    connector.state = {**state, "teams_deltas": deltas, "chat_marks": chat_marks}
    summary = {"teams": len(teams), "channels": channels_seen,
               "messages": scanned, "findings": findings}
    if skipped:
        summary["skipped"] = skipped
    if chats_scanned:
        summary["chats"] = chats_scanned
    if chat_errors:
        # Surfaced, because a chat pull that silently stopped working reads exactly like
        # users with nothing to say.
        summary["chat_errors"] = chat_errors
    if truncated:
        summary["truncated"] = True
    return summary


# --- Outlook sent-mail scanning ------------------------------------------------------------
# The M365 counterpart of the Gmail scanner: same Entra app registration as the other
# Microsoft connectors, application permission Mail.Read, walking each user's Sent Items.

def _outlook_text(msg: dict) -> str:
    body = msg.get("body") or {}
    content = str(body.get("content") or "")
    if str(body.get("contentType", "")).lower() == "html":
        content = html_lib.unescape(_TAG_RE.sub(" ", content))
    return content.strip()


def scan_outlook_messages(db, connector, creds: dict) -> dict:
    """Scan every user's SENT mail (Outlook/Exchange Online) for PII/PHI/secrets on the
    collab surface. Watermark-incremental per mailbox on sentDateTime; a mailbox Graph
    refuses (unlicensed, disabled) is counted in mail_errors, never fatal."""
    from .detectors import AnalysisInput, Surface
    from .service import run_analysis
    from . import content_origin

    token = _microsoft_access_token(creds)
    hdrs = {"Authorization": f"Bearer {token}"}
    custom_pii = _tenant_custom_pii(db, connector)
    state = connector.state
    marks: dict[str, str] = dict(state.get("mailboxes") or {})
    default_after = (datetime.now(timezone.utc)
                     - timedelta(seconds=_SCAN_LOOKBACK_SECS)).strftime("%Y-%m-%dT%H:%M:%SZ")

    users: list[str] = []
    url = (f"{_GRAPH_BASE}/users?"
           + urllib.parse.urlencode({"$select": "userPrincipalName", "$top": "999"}))
    while url and len(users) < _MAX_MAIL_USERS_PER_SYNC:
        data = _http_json(url, headers=hdrs)
        users += [u.get("userPrincipalName", "") for u in data.get("value", [])
                  if u.get("userPrincipalName")]
        url = data.get("@odata.nextLink", "")
    truncated = bool(url)

    scanned = findings = skipped = mail_errors = 0
    att_budget = _MAX_FILE_BYTES_PER_SYNC
    for user in users[:_MAX_MAIL_USERS_PER_SYNC]:
        if scanned >= _MAX_MESSAGES_PER_SYNC:
            truncated = True
            break
        after = marks.get(user) or default_after
        q = urllib.parse.urlencode({
            "$filter": f"sentDateTime gt {after}", "$orderby": "sentDateTime asc",
            "$top": str(_MAX_MESSAGES_PER_MAILBOX),
            "$select": "subject,toRecipients,sentDateTime,body,hasAttachments"})
        try:
            data = _http_json(f"{_GRAPH_BASE}/users/{urllib.parse.quote(user)}"
                              f"/mailFolders/SentItems/messages?{q}", headers=hdrs)
        except ConnectorError:
            mail_errors += 1                 # unlicensed/disabled mailbox
            continue
        over = bool(data.get("@odata.nextLink"))
        newest = ""
        for m in data.get("value", []):
            if scanned >= _MAX_MESSAGES_PER_SYNC:
                over = True
                break
            text = _outlook_text(m)
            if m.get("hasAttachments") and m.get("id"):
                try:
                    atts = _http_json(f"{_GRAPH_BASE}/users/{urllib.parse.quote(user)}"
                                      f"/messages/{m['id']}/attachments", headers=hdrs)
                    for a in atts.get("value", []):
                        ctype = str(a.get("contentType") or "")
                        if (not ctype.startswith("text/")
                                or int(a.get("size") or 0) > _MAX_FILE_BYTES
                                or att_budget <= 0):
                            skipped += 1     # binary/oversize: counted, never clean
                            continue
                        import base64
                        try:
                            blob = base64.b64decode(a.get("contentBytes") or "").decode(
                                "utf-8", "replace")
                        except (ValueError, TypeError):
                            skipped += 1
                            continue
                        att_budget -= len(blob)
                        text += f"\n[attachment {a.get('name', '')}]\n{blob}"
                except ConnectorError:
                    skipped += 1
            if not text.strip():
                skipped += 1
                continue
            to = ", ".join((r.get("emailAddress") or {}).get("address", "")
                           for r in (m.get("toRecipients") or [])[:3])
            subj = m.get("subject") or "(no subject)"
            where = f"to {to.split(',')[0].strip() or 'unknown'}: {subj}"[:300]
            result = run_analysis(
                AnalysisInput(content=text, sender=user, channel="outlook", subject=where,
                              surface=Surface.COLLAB,
                              metadata={"custom_pii": custom_pii, "recipients": to[:500]}),
                persist=True, db=db, tenant_id=connector.tenant_id,
                persist_benign=False, use_judge=False)
            hit = result.get("finding_id") is not None
            content_origin.store_fingerprint(db, connector.tenant_id, "outlook",
                                             m.get("id", ""), where, user, text,
                                             sensitive=hit)
            if hit:
                findings += 1
            scanned += 1
            newest = max(newest, str(m.get("sentDateTime") or ""))
        if over:
            truncated = True                 # cursor stays; rescan folds
        elif newest:
            marks[user] = newest

    connector.state = {**state, "mailboxes": marks}
    summary = {"users": len(users), "messages": scanned, "findings": findings}
    if skipped:
        summary["skipped"] = skipped
    if mail_errors:
        summary["mail_errors"] = mail_errors
    if truncated:
        summary["truncated"] = True
    return summary


# --- Gmail sent-mail scanning --------------------------------------------------------------
# Outbound email is the leak surface (what LEFT the org), so the scan covers each user's
# SENT mail — body text plus text attachments — via the same service-account +
# domain-wide-delegation credential the other Google connectors use, impersonating each
# mailbox owner in turn (that is what DWD is for). Watermark-incremental per user.

_GMAIL_BASE = "https://gmail.googleapis.com/gmail/v1"
_GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
_MAX_MAIL_USERS_PER_SYNC = 200
_MAX_MESSAGES_PER_MAILBOX = 100


def _gmail_header(payload: dict, name: str) -> str:
    for h in (payload.get("headers") or []):
        if str(h.get("name", "")).lower() == name.lower():
            return str(h.get("value") or "")
    return ""


def _b64url(data: str) -> str:
    import base64
    pad = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + pad).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return ""


def _gmail_text(payload: dict, hdrs: dict, user: str, mid: str,
                budget: list[int]) -> tuple[str, int]:
    """The message's readable text: walk the MIME tree, take text/plain and
    (tag-stripped) text/html bodies, and fetch text-shaped attachments while the
    per-sync byte budget lasts. Returns (text, attachments_skipped)."""
    parts_text: list[str] = []
    skipped = 0

    def walk(part: dict) -> None:
        nonlocal skipped
        mime = str(part.get("mimeType") or "")
        body = part.get("body") or {}
        fname = part.get("filename") or ""
        if mime.startswith("multipart/"):
            for sub in (part.get("parts") or []):
                walk(sub)
            return
        if fname:                                 # attachment
            if not mime.startswith("text/") or int(body.get("size") or 0) > _MAX_FILE_BYTES:
                skipped += 1                      # binary/oversize: counted, never clean
                return
            att_id = body.get("attachmentId")
            if not att_id or budget[0] <= 0:
                skipped += 1
                return
            try:
                att = _http_json(f"{_GMAIL_BASE}/users/me/messages/{mid}/attachments/"
                                 f"{att_id}", headers=hdrs)
            except ConnectorError:
                skipped += 1
                return
            text = _b64url(att.get("data") or "")
            budget[0] -= len(text)
            if text.strip():
                parts_text.append(f"[attachment {fname}]\n{text}")
            else:
                skipped += 1
            return
        if mime.startswith("text/"):
            text = _b64url((body.get("data") or ""))
            if mime == "text/html":
                text = html_lib.unescape(_TAG_RE.sub(" ", text))
            if text.strip():
                parts_text.append(text)

    walk(payload)
    return "\n".join(parts_text).strip(), skipped


def scan_gmail_messages(db, connector, creds: dict) -> dict:
    """Scan every user's SENT mail for PII/PHI/secrets on the collab surface.
    Per-mailbox watermarks in connector.state keep each sync incremental (first sync
    looks back 7 days); a mailbox the delegation cannot open (suspended user, scope
    not granted) is counted in mail_errors, never allowed to sink the sync."""
    from .detectors import AnalysisInput, Surface
    from .service import run_analysis
    from . import content_origin

    admin_hdrs = {"Authorization": f"Bearer {_google_access_token(creds)}"}
    custom_pii = _tenant_custom_pii(db, connector)
    state = connector.state
    marks: dict[str, int] = dict(state.get("mailboxes") or {})
    default_after = int(time.time()) - _SCAN_LOOKBACK_SECS

    users: list[str] = []
    page = ""
    while len(users) < _MAX_MAIL_USERS_PER_SYNC:
        q = {"customer": "my_customer", "maxResults": "500",
             "projection": "basic", "viewType": "admin_view"}
        if page:
            q["pageToken"] = page
        data = _http_json(f"{_GOOGLE_ADMIN_BASE}/users?{urllib.parse.urlencode(q)}",
                          headers=admin_hdrs)
        users += [u.get("primaryEmail", "") for u in data.get("users", [])
                  if u.get("primaryEmail")]
        page = data.get("nextPageToken", "")
        if not page:
            break
    users_truncated = bool(page)

    scanned = findings = skipped = mail_errors = 0
    att_budget = [_MAX_FILE_BYTES_PER_SYNC]
    truncated = users_truncated
    for user in users[:_MAX_MAIL_USERS_PER_SYNC]:
        if scanned >= _MAX_MESSAGES_PER_SYNC:
            truncated = True
            break
        try:
            token = _google_access_token(creds, _GMAIL_SCOPE, sub=user)
        except ConnectorError:
            mail_errors += 1                  # delegation refused for this mailbox
            continue
        hdrs = {"Authorization": f"Bearer {token}"}
        after = marks.get(user) or default_after
        try:
            listing = _http_json(
                f"{_GMAIL_BASE}/users/me/messages?"
                + urllib.parse.urlencode({"q": f"in:sent after:{after}",
                                          "maxResults": str(_MAX_MESSAGES_PER_MAILBOX)}),
                headers=hdrs)
        except ConnectorError:
            mail_errors += 1
            continue
        ids = [m.get("id") for m in (listing.get("messages") or []) if m.get("id")]
        over = bool(listing.get("nextPageToken"))
        msgs = []
        for mid in ids:
            if scanned + len(msgs) >= _MAX_MESSAGES_PER_SYNC:
                over = True
                break
            try:
                msgs.append(_http_json(f"{_GMAIL_BASE}/users/me/messages/{mid}?format=full",
                                       headers=hdrs))
            except ConnectorError:
                skipped += 1
        # Oldest-first so the watermark only moves past mail actually scanned.
        newest_scanned = 0
        for m in sorted(msgs, key=lambda x: int(x.get("internalDate") or 0)):
            payload = m.get("payload") or {}
            to = _gmail_header(payload, "To") or _gmail_header(payload, "Cc")
            subj = _gmail_header(payload, "Subject") or "(no subject)"
            text, att_skipped = _gmail_text(payload, hdrs, user, m.get("id", ""),
                                            att_budget)
            skipped += att_skipped
            if not text:
                skipped += 1
                continue
            where = f"to {to.split(',')[0].strip() or 'unknown'}: {subj}"[:300]
            result = run_analysis(
                AnalysisInput(content=text, sender=user, channel="gmail", subject=where,
                              surface=Surface.COLLAB,
                              metadata={"custom_pii": custom_pii, "recipients": to[:500]}),
                persist=True, db=db, tenant_id=connector.tenant_id,
                persist_benign=False, use_judge=False)
            hit = result.get("finding_id") is not None
            content_origin.store_fingerprint(db, connector.tenant_id, "gmail",
                                             m.get("id", ""), where, user, text,
                                             sensitive=hit)
            if hit:
                findings += 1
            scanned += 1
            newest_scanned = max(newest_scanned, int(m.get("internalDate") or 0) // 1000)
        if over:
            truncated = True                  # cursor stays put; rescan folds
        elif newest_scanned:
            marks[user] = newest_scanned

    connector.state = {**state, "mailboxes": marks}
    summary = {"users": len(users), "messages": scanned, "findings": findings}
    if skipped:
        summary["skipped"] = skipped
    if mail_errors:
        # Surfaced: a delegation that quietly stopped working reads exactly like a
        # company that stopped emailing.
        summary["mail_errors"] = mail_errors
    if truncated:
        summary["truncated"] = True
    return summary


def _scan_snowflake(db, connector, creds):
    from .warehouse_ai import scan_snowflake_cortex   # lazy: keeps cryptography/JWT off the hot path
    return scan_snowflake_cortex(db, connector, creds)


def _scan_databricks(db, connector, creds):
    from .warehouse_ai import scan_databricks
    return scan_databricks(db, connector, creds)


def _scan_github(db, connector, creds):
    from .github_secrets import scan_github_secrets
    return scan_github_secrets(db, connector, creds)


def _github_interval(creds, default):
    from .github_secrets import scan_interval_secs
    return scan_interval_secs(creds, default)


def _github_validate(creds):
    from .github_secrets import validate_options
    validate_options(creds)


def _scan_copilot_studio(db, connector, creds):
    from .saas_agents import scan_copilot_studio
    return scan_copilot_studio(db, connector, creds)


def _scan_agentforce(db, connector, creds):
    from .saas_agents import scan_agentforce
    return scan_agentforce(db, connector, creds)


def _fetch_chatgpt_enterprise(creds):
    from .saas_agents import fetch_chatgpt_enterprise
    return fetch_chatgpt_enterprise(creds)


PLATFORMS: dict[str, dict] = {
    "github_secrets": {
        "label": "GitHub secret scanning",
        "scan": _scan_github,
        "schedule_secs": 3600,       # syncs on its own every hour (app/connector_schedule.py) ...
        "interval_for": _github_interval,   # ... unless the connector sets scan_every_minutes
        "validate": _github_validate,       # refuses settings that would scan nothing (connectors_create)
        "credential_fields": ["token", "org", "include", "exclude", "exclude_paths", "history_days",
                              "max_repos", "scan_every_minutes", "branches", "max_branches", "api_url"],
        "setup": "A READ-ONLY fine-grained personal access token (or GitHub App installation token) "
                 "with Contents: Read and Metadata: Read on the repositories to cover; it only "
                 "ever calls GET endpoints. `org` is the organization (or user) whose repositories "
                 "to scan; leave it empty to scan everything the token can see. `include` and "
                 "`exclude` are comma-separated repository names or globs; `exclude_paths` is a list of "
                 "path globs inside a repository to leave unread (read like a .gitignore: `fixtures/`, "
                 "`**/testdata/**`, `*.md`, `docs/**`), which also saves the API calls; `history_days` (default "
                 "90) is how far back commits are read for secrets that were committed and removed; "
                 "`max_repos` (default 200); `scan_every_minutes` (5 to 1440, default 60) is how often it "
                 "scans on its own; `branches` is `default` (default) or `all`, which also reads the "
                 "commits on every other branch that are not on the default branch, up to "
                 "`max_branches` (default 50) per repository; `api_url` only for GitHub Enterprise "
                 "Server. Each sync scans the default branch's files once, then the added lines of "
                 "every new commit, and spends as much of GitHub's hourly quota as it can without "
                 "running it out. "
                 "Findings name the repository, path, line and commit with a MASKED preview; the "
                 "secret and the surrounding code are never stored. A secret removed from the code "
                 "is still a finding, because it stays in git history until it is rotated.",
    },
    "snowflake": {
        "label": "Snowflake Cortex",
        "scan": _scan_snowflake,
        "credential_fields": ["account", "user", "private_key", "passphrase"],
        "setup": "Read-only key-pair (JWT) service account. Grant a role USAGE_VIEWER + "
                 "GOVERNANCE_VIEWER (or IMPORTED PRIVILEGES on the SNOWFLAKE db) so it can read "
                 "ACCOUNT_USAGE.QUERY_HISTORY. `account` is the account identifier (or set "
                 "`host`); `private_key` is the PEM (`passphrase` optional). Each sync scores "
                 "the LITERAL prompts in Cortex/AI_* calls for secrets/PII/confidential data — "
                 "post-hoc monitoring (~45-min lag); a prompt sourced from a column is counted "
                 "but not scored (its text isn't in the SQL).",
    },
    "databricks": {
        "label": "Databricks (Model Serving)",
        "scan": _scan_databricks,
        "credential_fields": ["host", "client_id", "client_secret", "warehouse_id",
                              "inference_table"],
        "setup": "Read-only OAuth service principal (client_id/client_secret). Enable an AI "
                 "Gateway INFERENCE TABLE on the model-serving endpoint(s) so request/response "
                 "payloads are logged to a Unity Catalog Delta table; set `inference_table` to "
                 "it (e.g. main.ai.payload_logging) and `warehouse_id` to a SQL warehouse the "
                 "SP can use. Grant the SP USE CATALOG/SCHEMA + SELECT on that table. Each sync "
                 "scores the prompts in logged requests for secrets/PII/confidential data — "
                 "post-hoc monitoring. Without an inference table there's nothing to read "
                 "(system.query.history statement text is redacted by default).",
    },
    "google_workspace": {
        "label": "Google Workspace",
        "fetch": fetch_google_workspace,
        "credential_fields": ["service_account_json", "admin_email"],
        "setup": "Service account with domain-wide delegation; grant it the "
                 "admin.directory.user.readonly and admin.directory.user.security scopes "
                 "in Admin Console, and set admin_email to the admin it impersonates.",
    },
    "microsoft_365": {
        "label": "Microsoft 365 / Entra ID",
        "fetch": fetch_microsoft_365,
        "credential_fields": ["tenant_id", "client_id", "client_secret"],
        "setup": "Entra ID app registration with a client secret and admin-consented "
                 "*application* Graph permissions Application.Read.All and "
                 "Directory.Read.All. Reads servicePrincipals, oauth2PermissionGrants "
                 "(delegated consents) and appRoleAssignments (app-only grants).",
    },
    "slack": {
        "label": "Slack",
        "fetch": fetch_slack,
        "credential_fields": ["admin_token", "team_id"],
        "setup": "Org-admin user token with the admin.apps:read scope (Enterprise Grid). "
                 "team_id is optional — set it to limit the pull to one workspace. Lists "
                 "org-approved apps and their scopes via admin.apps.approved.list.",
    },
    "slack_messages": {
        "label": "Slack message scanning",
        "scan": scan_slack_messages,
        "credential_fields": ["bot_token", "admin_token"],
        "setup": "Bot token (xoxb-…) with channels:read, groups:read, channels:history, "
                 "groups:history, users:read, users:read.email, files:read — plus "
                 "channels:join to cover public channels nobody invited it to. Every sync "
                 "pulls messages newer than the per-channel cursor (first sync looks back "
                 "7 days), reads text attachments, and runs both through PII/PHI/secret "
                 "detection on the collab surface — findings alert and export like any "
                 "other plane. Detection is rules-only (no LLM judge). admin_token is "
                 "OPTIONAL and Enterprise-only: a workspace-admin USER token (xoxp-…) that "
                 "lets a confirmed leak be deleted from Slack. Leave it empty for "
                 "detection only.",
    },
    "gdrive_files": {
        "label": "Google Drive scanning",
        "scan": scan_gdrive_files,
        "credential_fields": ["service_account_json", "admin_email"],
        "setup": "Service account with domain-wide delegation, granted the "
                 "https://www.googleapis.com/auth/drive.readonly scope in Admin Console; "
                 "admin_email is the user it impersonates (their My Drive + all shared "
                 "drives they can see are scanned). Watermark-incremental on modifiedTime "
                 "(first sync looks back 7 days). Google Docs/Sheets/Slides are exported "
                 "as text; plain text is read directly; PDFs and Word/Excel/PowerPoint "
                 "files are extracted; images are read when OCR is enabled on the "
                 "deployment. Anything nothing can open (pre-2007 Office, encrypted PDFs) "
                 "is counted as skipped, never as clean. Rules-only detection on the "
                 "collab surface.",
    },
    "slack_discovery": {
        "label": "Slack Discovery (Enterprise Grid — private channels & DMs)",
        "scan": scan_slack_discovery,
        "credential_fields": ["discovery_token"],
        "setup": "Enterprise Grid only, and no Palivane Slack app is involved. Your Org "
                 "Owner enables the Discovery API (email exports@slack.com), creates an "
                 "INTERNAL app in your own org (or reuses one) with the discovery:read "
                 "scope, installs it org-wide, and pastes that token here. It is entirely "
                 "your own key — not our app and not a Slack partnership. This reads "
                 "EVERY conversation in the org "
                 "(public, private, DMs, group DMs), watermark-incremental per "
                 "conversation (first sync looks back 7 days), on the collab surface. "
                 "Read-only (no deletion). Use this INSTEAD of the bot-token connector on "
                 "Grid, where the bot can't see private channels or DMs. Note: built and "
                 "unit-tested against the Discovery API's documented shape but not yet "
                 "verified against a live Grid org — pilot before relying on it.",
    },
    "gmail_messages": {
        "label": "Gmail sent-mail scanning",
        "scan": scan_gmail_messages,
        "credential_fields": ["service_account_json", "admin_email"],
        "setup": "Same service account + domain-wide delegation as the other Google "
                 "connectors, with scopes admin.directory.user.readonly (to enumerate "
                 "mailboxes) and gmail.readonly granted in Admin Console; admin_email is "
                 "the admin it impersonates for the directory read. Every sync walks each "
                 "user's SENT mail — outbound is the leak surface — newer than the "
                 "per-mailbox watermark (first sync looks back 7 days), reads the message "
                 "body plus text attachments, and runs them through PII/PHI/secret "
                 "detection on the collab surface. Binary/oversize attachments are "
                 "counted as skipped, never as clean; mailboxes the delegation cannot "
                 "open are counted in mail_errors. Detection only, rules-only — nothing "
                 "is quarantined or recalled.",
    },
    "outlook_messages": {
        "label": "Outlook sent-mail scanning",
        "scan": scan_outlook_messages,
        "credential_fields": ["tenant_id", "client_id", "client_secret"],
        "setup": "Same Entra app registration shape as the other Microsoft connectors, "
                 "with admin-consented *application* Graph permissions Mail.Read + "
                 "User.Read.All. Every sync walks each user's Sent Items — outbound is "
                 "the leak surface — newer than the per-mailbox watermark (first sync "
                 "looks back 7 days), reads the body plus text attachments, and runs "
                 "them through PII/PHI/secret detection on the collab surface. "
                 "Binary/oversize attachments are counted as skipped, never clean; "
                 "unlicensed mailboxes land in mail_errors. Detection only.",
    },
    "sharepoint_files": {
        "label": "SharePoint / OneDrive scanning",
        "scan": scan_sharepoint_files,
        "credential_fields": ["tenant_id", "client_id", "client_secret"],
        "setup": "Entra ID app registration with admin-consented *application* Graph "
                 "permissions Sites.Read.All + Files.Read.All. Scans document libraries "
                 "across SharePoint sites via Graph delta queries (fully incremental "
                 "after the first sync). Text-shaped files are scanned; Office binaries "
                 "and PDFs are skipped. Rules-only detection on the collab surface.",
    },
    "teams_messages": {
        "label": "Microsoft Teams message scanning",
        "scan": scan_teams_messages,
        "credential_fields": ["tenant_id", "client_id", "client_secret"],
        "setup": "Entra ID app registration (same shape as the other Microsoft "
                 "connectors) with admin-consented *application* Graph permissions "
                 "ChannelMessage.Read.All, Group.Read.All, Channel.ReadBasic.All and "
                 "User.Read.All. ChannelMessage.Read.All is a Microsoft protected API — "
                 "request access for the app registration via Microsoft's protected-APIs "
                 "form (one-time, per app). Every sync walks each team's channels via "
                 "Graph delta queries (fully incremental after the first sync, which "
                 "looks back 7 days) and scans message text plus thread replies for "
                 "PII/PHI/secrets on the collab surface — a reply to a thread whose root "
                 "left the window is only seen when that root changes again. Files shared "
                 "in Teams live in SharePoint/OneDrive: pair this with the SharePoint / "
                 "OneDrive scanning connector to cover them. Optional: a `chat_users` "
                 "credential entry (comma-separated UPNs) also scans those users' 1:1 and "
                 "group chats via the Teams export API — needs Chat.Read.All (also "
                 "protected) and a `chat_model` entry of A or B per your licensing "
                 "(without it Graph runs in evaluation mode with a low monthly cap). "
                 "Rules-only detection.",
    },
    "salesforce": {
        "label": "Salesforce",
        "fetch": fetch_salesforce,
        "credential_fields": ["instance_url", "client_id", "client_secret"],
        "setup": "Connected app with the client-credentials flow enabled; instance_url is "
                 "the org's My Domain (https://<mydomain>.my.salesforce.com). The run-as "
                 "user needs API Enabled + Manage Users to read the OauthToken sObject. "
                 "Salesforce does not expose per-token scopes, so scope-based risk "
                 "flagging is unavailable here.",
    },
    "copilot_studio": {
        "label": "Microsoft Copilot Studio agents",
        "scan": _scan_copilot_studio,
        "credential_fields": ["tenant_id", "client_id", "client_secret", "environment_url"],
        "setup": "Read-only inventory of agents built in Copilot Studio. Same Entra app "
                 "shape as the Microsoft 365 connector (tenant_id, client_id, client_secret). "
                 "No Graph permission is required. In each Power Platform environment, create "
                 "an application user for this app and give it a security role with "
                 "Organization-level Read on Bot (agent), Bot Component, Connection Reference "
                 "and User. environment_url is optional: one or more Dataverse instance URLs "
                 "(https://<org>.crm.dynamics.com), comma-separated. Leave it empty to list "
                 "environments from the Power Platform admin API, which needs the app "
                 "registered as a management application (tenant-wide, broader than the "
                 "Dataverse role). Discovery only: GET calls, nothing is changed. An agent "
                 "shared with anyone that has a write connector is raised as a finding. "
                 "Built against the documented Dataverse and list-environments APIs and not "
                 "yet run against a live tenant — see docs/saas-agents.md.",
    },
    "agentforce": {
        "label": "Salesforce Agentforce agents",
        "scan": _scan_agentforce,
        "credential_fields": ["instance_url", "client_id", "client_secret"],
        "setup": "Read-only inventory of Agentforce agents. Same connected app as the "
                 "Salesforce grant connector (client-credentials flow; instance_url is the "
                 "org's My Domain). The run-as user needs API Enabled and Read on "
                 "BotDefinition, BotVersion, GenAiPlannerDefinition, GenAiPluginDefinition "
                 "and GenAiFunctionDefinition, plus View Setup and Configuration to read "
                 "the agent user's permission sets and object permissions. Queries only "
                 "(API v64.0). An active agent shared with the org or outside it, with a "
                 "write action, is raised as a finding. Built against the documented "
                 "sObject reference and not yet run against a live org — see "
                 "docs/saas-agents.md.",
    },
    "chatgpt_enterprise": {
        "label": "ChatGPT Enterprise custom GPTs",
        "fetch": _fetch_chatgpt_enterprise,
        "credential_fields": [],
        "manual_only": True,
        "setup": "The published ChatGPT Admin API does not list custom GPTs (maker, "
                 "actions, knowledge, sharing). Documented workspace routes cover members, "
                 "usage limits, compliance logs and app settings, not a GPT inventory, so "
                 "there is no live pull and no credential to store. Checked against the "
                 "public Admin API reference on 2026-11-30; not validated against a live "
                 "workspace. See docs/saas-agents.md.",
    },
    "salesforce_content": {
        "label": "Salesforce content scanning",
        "scan": scan_salesforce_records,
        "credential_fields": ["instance_url", "client_id", "client_secret"],
        "setup": "Same connected app as the Salesforce grant connector (client-credentials "
                 "flow; instance_url is the org's My Domain). The run-as user needs API "
                 "Enabled plus read access to the scanned objects. Scans record free-text "
                 "for PII/secrets on the collab surface — Cases (Subject, Description) and "
                 "Chatter posts by default; override with an `objects` credential entry "
                 "([{sobject, fields, title, actor}]) to scan custom objects. Watermark-"
                 "incremental on LastModifiedDate (first sync looks back 7 days). "
                 "Attached files (ContentVersion, latest version only) are scanned too: "
                 "text, PDFs, Office, RTF and OpenDocument documents, plus images when OCR is enabled. An org "
                 "whose run-as user cannot read ContentVersion keeps its record scan. Rules-only.",
    },
    "notion": {
        "label": "Notion (manual export only)",
        "fetch": fetch_notion,
        "credential_fields": [],
        "manual_only": True,
        "setup": "Notion's public API cannot enumerate a workspace's installed "
                 "integrations or OAuth grants — there is no live pull. Export "
                 "Settings & members -> Connections and upload it via "
                 "POST /api/discovery/oauth-grants instead.",
    },
}


# --- sync -------------------------------------------------------------------------------

def store_credentials(connector, credentials: dict, db=None) -> None:
    """Seal connector credentials under the owning tenant's key when a session is given.
    These are the most dangerous secrets the product holds (a Google Workspace entry is a
    domain-wide-delegation service-account key), so they should not share one key across
    tenants. Without a session the global key is still used, and reads handle both."""
    from . import crypto
    dek = crypto.dek_for(db, getattr(connector, "tenant_id", None)) if db is not None else None
    connector.credentials_enc = crypto.seal_secret(dek, json.dumps(credentials))


def read_credentials(connector, db=None) -> dict:
    """The connector's decrypted credential blob (also carries non-secret options)."""
    from . import crypto
    dek = crypto.dek_for(db, getattr(connector, "tenant_id", None)) if db is not None else None
    return json.loads(crypto.unseal_secret(connector.credentials_enc, dek) or "{}")


# Non-secret scan options live inside the (encrypted) credential blob, so they need no
# column — but only these keys may ever be read back out to the API. A bot token must not
# reach the console through this door.
PUBLIC_OPTIONS = ("auto_join", "remediate", "redact", "notify_sender")


def connector_options(connector, db=None) -> dict:
    """The connector's non-secret options. Needs the session: the blob is sealed under the
    tenant's own key, and unsealing without it returns "" rather than raising."""
    try:
        creds = read_credentials(connector, db)
    except Exception:                                             # noqa: BLE001
        return {}
    out = {k: bool(creds.get(k)) for k in PUBLIC_OPTIONS}
    if connector.platform == "slack_messages":
        out["admin_token"] = bool((creds.get("admin_token") or "").startswith("xoxp-"))   # whether, never the token
        out["alert_channel"] = (creds.get("alert_channel") or "").strip()
    if connector.platform == "github_secrets":
        out["webhook_secret"] = bool(creds.get("webhook_secret"))    # only whether it is set, never the secret
    return out


def merge_options(connector, options: dict, db=None) -> None:
    """Update non-secret settings in place, leaving the secrets alone. Toggling a switch
    must never require the operator to paste their bot token again — that is how a token
    ends up in a browser autofill or a support ticket."""
    creds = read_credentials(connector, db)
    creds.update(options)
    store_credentials(connector, creds, db)


# How long a claim holds a connector. Longer than the longest scan (connector_schedule's
# SCAN_MAX_SECS, 480s, plus a batch of requests that started just before it): a scan stops at
# its own clock, so a claim older than this belongs to a process that died mid-scan.
SYNC_CLAIM_SECS = 600


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def claim_sync(db, connector_id: int, now: datetime, due_before: datetime | None = None) -> bool:
    """Take the connector for one scan. True for exactly one caller: the one whose conditional
    update of sync_claimed_at matches (none held, or the holder's claim is stale). With
    `due_before` it must also be due: last finished at or before that time.

    The claim used to be last_sync_at itself, which is also when the last scan finished, so a
    scan that outlived the interval could be claimed again mid-scan (#298). The two are apart
    now: the claim is sync_claimed_at, and last_sync_at is written when a scan completes."""
    from sqlalchemy import or_

    from .models import SaasConnector
    q = (db.query(SaasConnector)
         .filter(SaasConnector.id == connector_id, SaasConnector.active.is_(True),
                 or_(SaasConnector.sync_claimed_at.is_(None),
                     SaasConnector.sync_claimed_at <= now - timedelta(seconds=SYNC_CLAIM_SECS))))
    if due_before is not None:
        q = q.filter(or_(SaasConnector.last_sync_at.is_(None), SaasConnector.last_sync_at <= due_before))
    n = q.update({SaasConnector.sync_claimed_at: now}, synchronize_session=False)
    db.commit()
    return n == 1


def _finish_sync(db, connector, claimed_at: datetime, finished_at: datetime,
                 status: str | None, detail: str | None) -> bool:
    """Write a scan's outcome (when it finished, its status, its cursor) and let the claim go, but
    only while this scan still holds the claim. False when it does not: its claim went stale and a
    newer scan took the connector, and that scan's time and cursor are newer than anything this
    one could write, so this one's are dropped (findings it recorded are kept; a repeat folds
    into the same finding).

    The write is one conditional UPDATE, and the in-memory row is expired rather than committed:
    committing the row is how a slow scan used to put an older last_sync_at and an older cursor
    back over a newer one (#298)."""
    from .models import SaasConnector
    values = {SaasConnector.last_sync_at: finished_at, SaasConnector.sync_claimed_at: None,
              SaasConnector.sync_state: connector.sync_state}
    if status is not None:
        values[SaasConnector.last_sync_status] = status
        values[SaasConnector.last_sync_detail] = (detail or "")[:512]
    cid = connector.id
    with db.no_autoflush:
        n = (db.query(SaasConnector)
             .filter(SaasConnector.id == cid, SaasConnector.sync_claimed_at == claimed_at)
             .update(values, synchronize_session=False))
    db.expire(connector)                          # discard the in-memory copy; it reloads what was written
    db.commit()
    if n != 1:
        _log.warning("connector %s: its scan outlived its claim and a newer scan took over; "
                     "this scan's cursor was not saved", cid)
    return n == 1


def sync_connector(db, connector, *, claimed_at: datetime | None = None,
                   stamp=None) -> dict:
    """Run one connector sync: grant-inventory pull (`fetch` platforms) or content scan
    (`scan` platforms, e.g. Slack message scanning), and record it on the row: last_sync_at
    (when it FINISHED), status, detail and the scan's cursor.

    The scan holds a claim on the connector for its whole run. The scheduler claims before it
    calls this and passes `claimed_at`; any other caller (an admin's Scan now, a Drive
    notification) is claimed here, and a connector another scan holds raises ScanInProgress
    without touching the row. The outcome is written only if the claim is still this scan's
    (_finish_sync). `stamp(summary, finished_at)` lets the scheduler record a different
    last_sync_at for a scan that stopped at its budget, so it comes due again soon."""
    if connector.id is None:
        db.flush()
    if claimed_at is None:
        claimed_at = _utcnow()
        if not claim_sync(db, connector.id, claimed_at):
            raise ScanInProgress("a scan of this connector is already running; try again when it finishes")
        db.refresh(connector)                     # the newest cursor, written by whichever scan finished last
    try:
        summary = _run_sync(db, connector)
    except ConnectorError as e:
        _finish_sync(db, connector, claimed_at, _utcnow(), "error", str(e))
        raise
    except Exception:
        # Not the admin's problem to read (status and detail stay as they were), but the claim is
        # let go and the time recorded, so the scheduler waits an interval rather than retrying
        # a crash every tick.
        db.rollback()
        _finish_sync(db, connector, claimed_at, _utcnow(), None, None)
        raise
    finished = _utcnow()
    _finish_sync(db, connector, claimed_at, stamp(summary, finished) if stamp else finished,
                 "ok", json.dumps(summary))
    return summary


def _run_sync(db, connector) -> dict:
    """The sync itself; sync_connector records the outcome and commits."""
    from . import crypto
    creds = json.loads(
        crypto.unseal_secret(connector.credentials_enc,
                             crypto.dek_for(db, connector.tenant_id)) or "{}")
    spec = PLATFORMS[connector.platform]
    if "scan" in spec:
        # Content scanner: persists findings itself (and advances its own cursor).
        return spec["scan"](db, connector, creds)
    fetched = spec["fetch"](creds)
    # the sentinel row reports truncation without polluting discovery
    truncated = any(g["app_name"].startswith("__truncated_") for g in fetched)
    grants = [OAuthGrant(**g) for g in fetched
              if not g["app_name"].startswith("__truncated_")]
    summary = ingest_oauth_grants(db, connector.tenant_id, grants)
    if truncated:
        summary["truncated"] = True
    return summary
