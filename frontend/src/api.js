const BASE = "/api";
const TOKEN_KEY = "palivane_token";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}
export function setToken(t) {
  if (t) localStorage.setItem(TOKEN_KEY, t);
  else localStorage.removeItem(TOKEN_KEY);
}

// Notified when a request is rejected for auth reasons, so the UI can log out.
let onUnauthorized = () => {};
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

async function req(path, opts = {}) {
  const headers = { "content-type": "application/json", ...(opts.headers || {}) };
  const token = getToken();
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(BASE + path, { ...opts, headers });
  if (res.ok) return res.json();

  // Prefer the server's own explanation. FastAPI puts it in `detail`, a string for our
  // HTTPExceptions, a list for 422 validation errors (its first message is shown).
  const body = await res.text();
  let detail = "";
  try {
    const parsed = JSON.parse(body);
    if (typeof parsed.detail === "string") detail = parsed.detail;
    else if (Array.isArray(parsed.detail) && typeof parsed.detail[0]?.msg === "string") {
      detail = parsed.detail[0].msg.replace(/^Value error, /, "");
    }
  } catch { /* not JSON, fall through to the raw body */ }

  if (res.status === 401) {
    // Distinguish a dead session from a refused sign-in. A 401 while holding a token means
    // the token is no longer good; a 401 with no token in hand is a failed login attempt,
    // and calling that "session expired" hides the real reason (wrong password, unknown
    // email) and sends people off debugging their session instead of their credentials.
    if (token) {
      setToken(null);
      onUnauthorized();
      throw new Error(detail || "session expired, please sign in again");
    }
    throw new Error(detail || "invalid credentials");
  }
  throw new Error(detail || `${res.status}: ${body}`);
}

// Raw (non-JSON) downloads: same bearer header and the same dead-session handling as req(),
// so an expired token on a CSV/export click logs the user out instead of failing silently.
async function rawFetch(path) {
  const token = getToken();
  const res = await fetch(BASE + path, { headers: token ? { authorization: `Bearer ${token}` } : {} });
  if (res.status === 401 && token) {
    setToken(null);
    onUnauthorized();
    throw new Error("session expired, please sign in again");
  }
  return res;
}

export const api = {
  health: () => req("/health"),
  investigateFinding: (id) => req(`/findings/${id}/investigate`, { method: "POST" }),
  a2aGraph: (days = 30) => req(`/agents/a2a-graph?days=${days}`),
  login: (email, password, org = "") =>
    req("/auth/login", { method: "POST", body: JSON.stringify({ email, password, org }) }),
  mfaVerify: (challenge, code) =>
    req("/auth/mfa/verify", { method: "POST", body: JSON.stringify({ challenge, code }) }),
  mfaSetup: () => req("/auth/mfa/setup", { method: "POST" }),
  mfaConfirm: (code) => req("/auth/mfa/confirm", { method: "POST", body: JSON.stringify({ code }) }),
  mfaDisable: (code) => req("/auth/mfa/disable", { method: "POST", body: JSON.stringify({ code }) }),
  signup: (org_name, email, password, plan = "") =>
    req("/auth/signup", { method: "POST", body: JSON.stringify({ org_name, email, password, plan }) }),
  forgot: (email, org = "") =>
    req("/auth/forgot", { method: "POST", body: JSON.stringify({ email, org }) }),
  resetPassword: (token, password) =>
    req("/auth/reset", { method: "POST", body: JSON.stringify({ token, password }) }),
  me: () => req("/auth/me"),
  myFindings: (status = "open") => req(`/my/findings?status=${encodeURIComponent(status)}`),
  // Your record: what Palivane holds about the signed-in person, and its export.
  myRecord: () => req("/my/record"),
  exportMyRecord: async () => {
    const res = await rawFetch("/my/record/export");
    if (!res.ok) throw new Error(`${res.status}`);
    const name = (res.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "palivane-record.json";
    return { blob: await res.blob(), name };
  },
  respondToMyFinding: (id, action, note) =>
    req(`/my/findings/${id}/respond`, { method: "POST", body: JSON.stringify({ action, note }) }),
  patternFromExamples: (examples, counter_examples) =>
    req("/policies/pattern-from-examples",
        { method: "POST", body: JSON.stringify({ examples, counter_examples }) }),
  domains: () => req("/domains"),
  claimDomain: (domain) => req("/domains", { method: "POST", body: JSON.stringify({ domain }) }),
  verifyDomain: (id) => req(`/domains/${id}/verify`, { method: "POST" }),
  updateDomain: (id, payload) =>
    req(`/domains/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  deleteDomain: (id) => req(`/domains/${id}`, { method: "DELETE" }),
  joinRequests: () => req("/join-requests"),
  approveJoin: (id) => req(`/join-requests/${id}/approve`, { method: "POST" }),
  denyJoin: (id) => req(`/join-requests/${id}/deny`, { method: "POST" }),
  users: () => req("/users"),
  groupMappings: () => req("/group-mappings"),
  saveGroupMapping: (payload) =>
    req("/group-mappings", { method: "POST", body: JSON.stringify(payload) }),
  deleteGroupMapping: (id) => req(`/group-mappings/${id}`, { method: "DELETE" }),
  createUser: (payload) =>
    req("/users", { method: "POST", body: JSON.stringify(payload) }),
  updateUser: (id, payload) =>
    req(`/users/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  offboardUser: (id) => req(`/users/${id}/offboard`, { method: "POST" }),
  createApiKey: (payload) =>
    req("/apikeys", { method: "POST", body: JSON.stringify(payload) }),
  apiKeys: () => req("/apikeys"),
  deleteApiKey: (id) => req(`/apikeys/${id}`, { method: "DELETE" }),
  // { development: bool }: a development key's captures are recorded as dismissed/expected.
  updateApiKey: (id, payload) =>
    req(`/apikeys/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  enrollTokens: () => req("/enroll/tokens"),
  deleteEnrollToken: (id) => req(`/enroll/tokens/${id}`, { method: "DELETE" }),
  // OAuth authorization-server surface. `req` already prefixes /api, so these paths must
  // not repeat it.
  oauthPending: (clientId, redirectUri, scope = "") =>
    req(`/oauth/pending?client_id=${encodeURIComponent(clientId)}`
        + `&redirect_uri=${encodeURIComponent(redirectUri)}`
        + `&scope=${encodeURIComponent(scope)}`),
  oauthConsent: (payload) =>
    req("/oauth/consent", { method: "POST", body: JSON.stringify(payload) }),
  oauthGrants: () => req("/oauth/grants"),
  revokeOauthGrant: (clientId, userId) =>
    req(`/oauth/grants/${encodeURIComponent(clientId)}${userId != null ? `?user_id=${userId}` : ""}`,
        { method: "DELETE" }),
  provision: (payload) =>
    req("/provision", { method: "POST", body: JSON.stringify(payload) }),
  policyPack: (params = {}) => {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
    return req("/policy-pack" + (q ? `?${q}` : ""));
  },
  coverageReconcile: (events) =>
    req("/coverage/reconcile", { method: "POST", body: JSON.stringify({ events }) }),
  activityUsers: () => req("/activity/users"),
  exposure: () => req("/exposure"),
  agents: () => req("/agents"),
  // The shared threat-signature feed (app/sharedsigs.py).
  sharedSignatures: () => req("/shared-signatures"),
  // AI-assisted commits registered by `palivane-hook git-report` (app/attest.py).
  attestations: () => req("/attestations"),
  agentCreate: (payload) => req("/agents", { method: "POST", body: JSON.stringify(payload) }),
  agentRotate: (id) => req(`/agents/${id}/rotate`, { method: "POST" }),
  agentDelete: (id) => req(`/agents/${id}`, { method: "DELETE" }),
  agentUpdate: (id, payload) => req(`/agents/${id}`, { method: "PATCH", body: JSON.stringify(payload) }),
  agentToken: (id, ttl) => req(`/agents/${id}/token`, { method: "POST", body: JSON.stringify({ ttl_minutes: ttl }) }),
  // Capability passports (app/passports.py): issue, list, revoke.
  issuePassport: (id, payload) => req(`/agents/${id}/passport`, { method: "POST", body: JSON.stringify(payload) }),
  passports: (all = false) => req(`/passports${all ? "?all=1" : ""}`),
  revokePassport: (id) => req(`/passports/${id}/revoke`, { method: "POST" }),
  agentRoles: () => req("/agent-roles"),
  agentRoleUpsert: (payload) => req("/agent-roles", { method: "POST", body: JSON.stringify(payload) }),
  agentRoleDelete: (id) => req(`/agent-roles/${id}`, { method: "DELETE" }),
  policies: () => req("/policies"),
  complianceReport: () => req("/compliance/report"),
  redteamSelftest: () => req("/redteam/selftest", { method: "POST" }),
  complianceCsv: async () => {
    const res = await rawFetch("/compliance/report?format=csv");
    if (!res.ok) throw new Error(`${res.status}`);
    return res.text();
  },
  policyOverrideUpsert: (payload) =>
    req("/policies/overrides", { method: "POST", body: JSON.stringify(payload) }),
  policyOverrideDelete: (id) =>
    req(`/policies/overrides/${id}`, { method: "DELETE" }),
  precision: (days = 30) => req(`/precision?${new URLSearchParams({ days })}`),
  precisionCsv: async (days = 30) => {
    const res = await rawFetch(`/precision?${new URLSearchParams({ days, format: "csv" })}`);
    if (!res.ok) throw new Error(`${res.status}`);
    return res.text();
  },
  allowlist: (status = "all") => req(`/allowlist?${new URLSearchParams({ status })}`),
  allowlistAdd: (payload) => req("/allowlist", { method: "POST", body: JSON.stringify(payload) }),
  allowlistRenew: (id, days) =>
    req(`/allowlist/${id}/renew`, { method: "POST", body: JSON.stringify({ expires_in_days: days }) }),
  allowlistRevoke: (id) => req(`/allowlist/${id}/revoke`, { method: "POST" }),
  // Fleet health: the summary strip, scans failed open per device and dead keys. The
  // flat sensor list is capped server-side; the console reads the ledger per person from
  // fleetPeople, so it asks for the summary without it.
  fleet: (params = {}) => {
    const q = new URLSearchParams(params).toString();
    return req("/fleet" + (q ? `?${q}` : ""));
  },
  // People's identities keeping a machine's hours: unregistered agents under someone's key.
  fleetUnattended: () => req("/fleet/unattended"),
  // One number per agent: how much it can be pushed around, from the rows that already exist.
  fleetAgentScores: (days = 30) => req(`/fleet/agent-scores?days=${days}`),
  // One row per person, paged, worst first: { attention, q, limit, offset }.
  fleetPeople: (params = {}) => {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null)).toString();
    return req("/fleet/people" + (q ? `?${q}` : ""));
  },
  // Containment: stop a person / device / agent / the org on every plane (app/containment.py).
  containments: (all = false) => req("/containments" + (all ? "?all=true" : "")),
  contain: (payload) => req("/containments", { method: "POST", body: JSON.stringify(payload) }),
  releaseContainment: (id) => req(`/containments/${id}/release`, { method: "POST" }),
  fleetDevelopers: (months = 3) => req(`/fleet/developers?months=${months}`),
  // AI-asset inventory: { kind, name (substring), device, limit, offset }.
  fleetAssets: (params = {}) => {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v != null)).toString();
    return req("/fleet/assets" + (q ? `?${q}` : ""));
  },
  fleetAssetDevices: (kind, name, params = {}) =>
    req(`/fleet/assets/devices?${new URLSearchParams({ kind, name, ...params })}`),
  simulate: (payload) =>
    req("/simulate", { method: "POST", body: JSON.stringify(payload) }),
  exceptions: (status = "pending") =>
    req(`/exceptions?${new URLSearchParams({ status })}`),
  exceptionResolve: (id, payload) =>
    req(`/exceptions/${id}/resolve`, { method: "POST", body: JSON.stringify(payload) }),
  policyAnalytics: (days = 30) =>
    req(`/policies/analytics?${new URLSearchParams({ days })}`),
  reportSummary: (days = 30) =>
    req(`/reports/summary?${new URLSearchParams({ days })}`),
  // The trial closeout: coverage, unsanctioned tools, confirmed secrets and personal
  // data, top actors, precision, and a date to consider enforce. Same window as the report.
  reportCloseout: (days = 7) =>
    req(`/reports/closeout?${new URLSearchParams({ days })}`),
  discoveryInventory: (team = "") =>
    req("/discovery/inventory" + (team ? `?team=${encodeURIComponent(team)}` : "")),
  discoveryBrowserExtensions: () => req("/discovery/browser-extensions"),
  discoveryIngest: (events) =>
    req("/discovery/ingest", { method: "POST", body: JSON.stringify({ events }) }),
  stats: (window = "24h") => req(`/stats?window=${encodeURIComponent(window)}`),
  setupStatus: () => req("/setup-status"),
  // The canary self-test: first and last canary finding, minutes to first finding.
  selftest: () => req("/selftest"),
  analyze: (payload) =>
    req("/analyze", { method: "POST", body: JSON.stringify(payload) }),
  findings: (params = {}) => {
    const q = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v != null && v !== "")
    ).toString();
    return req("/findings" + (q ? `?${q}` : ""));
  },
  finding: (id) => req(`/findings/${id}`),
  // The exposure register: regulated data that reached a provider, with the clock.
  exposures: (includeClosed = false) => req("/exposures" + (includeClosed ? "?include_closed=1" : "")),
  setExposureStatus: (id, payload) =>
    req(`/exposures/${id}/status`, { method: "POST", body: JSON.stringify(payload) }),
  // Tickets: an exposure or a containment becomes a Jira issue / ServiceNow incident.
  exposureTicket: (id) => req(`/exposures/${id}/ticket`, { method: "POST" }),
  containmentTicket: (id) => req(`/containments/${id}/ticket`, { method: "POST" }),
  // Undo: the target's devices put the agent's files back from when the containment began.
  containmentRevert: (id) => req(`/containments/${id}/revert`, { method: "POST", body: JSON.stringify({}) }),
  testTickets: () => req("/tickets/test", { method: "POST" }),
  ticketWebhooks: () => req("/tickets/webhooks"),
  rotateTicketWebhooks: () => req("/tickets/webhooks/rotate", { method: "POST" }),
  // The evidence pack: a zip of the assessment, registers, audit trails and precision readout.
  // CycloneDX 1.7 AI-BOM of the current inventory (devices, agents, MCP, models, …).
  exportAiBom: async () => {
    const res = await rawFetch("/export/ai-bom");
    if (!res.ok) throw new Error(`${res.status}`);
    const name = (res.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1]
                 || "palivane-ai-bom.cdx.json";
    return { blob: await res.blob(), name };
  },
  exportEvidence: async (days = 30) => {
    const res = await rawFetch(`/export/evidence?days=${days}`);
    if (!res.ok) throw new Error(`${res.status}`);
    const name = (res.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1]
                 || `palivane-evidence-${days}d.zip`;
    return { blob: await res.blob(), name };
  },
  // Where else each secret in a finding travelled, and its rotation status.
  findingSecrets: (id) => req(`/findings/${id}/secrets`),
  secretRotated: (fp, note = "") =>
    req(`/secrets/${fp}/rotated`, { method: "POST", body: JSON.stringify({ note }) }),
  setStatus: (id, status, via = "", reason = "") =>
    req(`/findings/${id}`, { method: "PATCH", body: JSON.stringify({ status, via, reason }) }),
  bulkStatus: (ids, status, reason = "") =>
    req("/findings/bulk-status", { method: "POST", body: JSON.stringify({ ids, status, reason }) }),

  // --- admin settings ---
  updateTenant: (payload) =>
    req("/tenant", { method: "PATCH", body: JSON.stringify(payload) }),
  extensionToken: (device = "", redirectHost = "") => {
    const q = new URLSearchParams();
    if (device) q.set("device", device);
    if (redirectHost) q.set("redirect_host", redirectHost);   // the server pins the extension
    const qs = q.toString();
    return req(`/extension/token${qs ? `?${qs}` : ""}`, { method: "POST" });
  },
  testAlert: () => req("/alerts/test", { method: "POST" }),
  testSiem: () => req("/siem/test", { method: "POST" }),
  testSiemS3: () => req("/siem/s3/test", { method: "POST" }),
  testArchiveS3: () => req("/siem/s3/archive/test", { method: "POST" }),
  siemStatus: () => req("/siem/status"),
  connectors: () => req("/discovery/connectors"),
  syncConnector: (id) => req(`/discovery/connectors/${id}/sync`, { method: "POST" }),
  updateConnector: (id, options) => req(`/discovery/connectors/${id}`,
                                        { method: "PATCH", body: JSON.stringify(options) }),
  createConnector: (platform, label, credentials) =>
    req("/discovery/connectors", { method: "POST", body: JSON.stringify({ platform, label, credentials }) }),
  enableGithubWebhook: (id) => req(`/discovery/connectors/${id}/github-webhook`, { method: "POST" }),
  disableGithubWebhook: (id) => req(`/discovery/connectors/${id}/github-webhook`, { method: "DELETE" }),
  deleteConnector: (id) => req(`/discovery/connectors/${id}`, { method: "DELETE" }),
  slackInstallUrl: () => req("/slack/install"),
  exportFindings: async () => {
    const res = await rawFetch("/export/findings");
    if (!res.ok) throw new Error(`${res.status}`);
    return res.text();
  },
  exportTenant: async (includeContent = false) => {
    const res = await rawFetch(`/export/tenant?include_content=${includeContent ? "true" : "false"}`);
    if (!res.ok) throw new Error(`${res.status}`);
    return res.text();
  },
  dpa: () => req("/tenant/dpa"),
  acceptDpa: (version) => req("/tenant/dpa", { method: "POST", body: JSON.stringify({ version: version || null }) }),
  deleteTenant: (confirm) => req("/tenant", { method: "DELETE", body: JSON.stringify({ confirm }) }),
  usage: () => req("/usage"),
  planCatalog: () => req("/plans"),
  demoLogin: () => req("/auth/demo", { method: "POST" }),
  billing: () => req("/billing"),
  billingPortal: () => req("/billing/portal", { method: "POST" }),
  upgradeRequest: () => req("/plans/upgrade"),
  requestUpgrade: (plan, seats, note) =>
    req("/plans/upgrade", { method: "POST", body: JSON.stringify({ plan, seats, note }) }),
  audit: (params = {}) => {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
    return req("/audit" + (q ? `?${q}` : ""));
  },
  upstreams: () => req("/upstreams"),
  setUpstream: (provider, payload) =>
    req(`/upstreams/${provider}`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteUpstream: (provider) => req(`/upstreams/${provider}`, { method: "DELETE" }),
  // The provider's private lane: where requests carrying chosen data classes go instead of being blocked.
  lane: (provider) => req(`/upstreams/${provider}/lane`),
  setLane: (provider, payload) =>
    req(`/upstreams/${provider}/lane`, { method: "PUT", body: JSON.stringify(payload) }),
  deleteLane: (provider) => req(`/upstreams/${provider}/lane`, { method: "DELETE" }),
  auditSessions: (days = 7) => req(`/audit/sessions?days=${days}`),
  // The flight recorder: an actor's window as steps, and the same window under another policy.
  replayRecording: (actor, days = 7) => req(`/replay?actor=${encodeURIComponent(actor)}&days=${days}`),
  replayPolicy: (actor, days, policy) => req("/replay", { method: "POST", body: JSON.stringify({ actor, days, policy }) }),
  auditTimeline: (actor, days = 7) =>
    req(`/audit/timeline?actor=${encodeURIComponent(actor)}&days=${days}`),
  // Downloads the normalized cross-vendor audit as a file (jsonl | cef), raw text, not JSON.
  downloadAudit: async (days = 7, format = "jsonl") => {
    const res = await rawFetch(`/audit/export?days=${days}&format=${format}`);
    if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `palivane-audit.${format === "cef" ? "cef" : "jsonl"}`;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
  },
  judgeKey: () => req("/judge-key"),
  setJudgeKey: (payload) => req("/judge-key", { method: "PUT", body: JSON.stringify(payload) }),
  deleteJudgeKey: () => req("/judge-key", { method: "DELETE" }),
  oidc: () => req("/oidc"),
  setOidc: (payload) => req("/oidc", { method: "PUT", body: JSON.stringify(payload) }),
  deleteOidc: () => req("/oidc", { method: "DELETE" }),
  saml: () => req("/saml"),
  setSaml: (payload) => req("/saml", { method: "PUT", body: JSON.stringify(payload) }),
  deleteSaml: () => req("/saml", { method: "DELETE" }),
  scimTokenMint: () => req("/scim/token", { method: "POST" }),
  scimTokenRevoke: () => req("/scim/token", { method: "DELETE" }),
  logoutAll: () => req("/auth/logout-all", { method: "POST" }),
};
