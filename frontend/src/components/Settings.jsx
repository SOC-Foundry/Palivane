import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, setToken } from "../api.js";
import { viewToPath } from "../route.js";
import GroupMappings from "./GroupMappings.jsx";

const PROVIDERS = { openai: "OpenAI", anthropic: "Anthropic", gemini: "Gemini", xai: "xAI (Grok)",
                    vertex: "Claude on Vertex AI", bedrock: "Claude on Bedrock" };

function judgeValue(t) {
  return t?.judge_enabled === true ? "on" : t?.judge_enabled === false ? "off" : "inherit";
}

function enforceValue(t) {
  return t?.gateway_enforce === true ? "on" : t?.gateway_enforce === false ? "off" : "inherit";
}

function clientEnforceValue(t) {
  return t?.client_enforce === true ? "on" : t?.client_enforce === false ? "off" : "inherit";
}

const SEVERITIES = ["low", "suspicious", "high", "critical"];

// What an ask covers depends on where blocking starts: it is the band from suspicious up to
// the MCP block severity. Tool-call scores are mostly 0 or 60+, so at the default (high) that
// band is narrow, and blocking only at critical is what makes `high` an ask.
const APPROVAL_KINDS = new Set(["deploy", "delete", "external_send"]);

function formatApprovalRules(rules) {
  return (rules || []).map((r) => {
    const bits = [];
    const tools = r.tools || [];
    const commands = r.commands || [];
    if (r.kind && !tools.length && !commands.length) bits.push(r.kind);
    else {
      if (r.kind) bits.push(`kind:${r.kind}`);
      tools.forEach((t) => bits.push(`tool:${t}`));
      commands.forEach((c) => bits.push(`command:${c}`));
    }
    return `${bits.join(" ")} ${r.approver || ""}`.trim();
  }).join("\n");
}

function parseApprovalRules(text) {
  const rules = [];
  for (const raw of String(text || "").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    const email = parts[parts.length - 1];
    if (!email.includes("@")) throw new Error(`Approval rule needs an approver email: ${line}`);
    const spec = parts.slice(0, -1);
    if (!spec.length) throw new Error(`Approval rule needs an action: ${line}`);
    const rule = { kind: "", tools: [], commands: [], approver: email };
    for (const tok of spec) {
      if (tok.startsWith("tool:")) rule.tools.push(tok.slice(5));
      else if (tok.startsWith("command:")) rule.commands.push(tok.slice(8));
      else if (tok.startsWith("kind:")) rule.kind = tok.slice(5);
      else if (APPROVAL_KINDS.has(tok)) rule.kind = tok;
      else throw new Error(`Unknown approval match "${tok}". Use deploy, delete, external_send, tool:… or command:….`);
    }
    if (!rule.kind && !rule.tools.length && !rule.commands.length) {
      throw new Error(`Approval rule matches nothing: ${line}`);
    }
    rules.push(rule);
  }
  return rules;
}

function approvalPolicyFromOrg(org) {
  const domains = String(org.approval_domains || "").split(/[,\s]+/).map((d) => d.trim()).filter(Boolean);
  return {
    timeout_seconds: Number(org.approval_timeout) || 900,
    timeout_action: org.approval_timeout_action === "allow" ? "allow" : "deny",
    grant_seconds: Number(org.approval_grant) || 600,
    internal_domains: domains,
    rules: parseApprovalRules(org.approval_rules),
  };
}

function askBandNote(blockSeverity) {
  const s = blockSeverity || "high";
  const label = blockSeverity || "high (default)";
  if (s === "critical") return `With MCP block severity at ${label}, it asks on suspicious and high and blocks critical.`;
  if (s === "high") return `With MCP block severity at ${label}, it asks on suspicious only, which few tool calls score. Set critical to ask on high too.`;
  return `With MCP block severity at ${label}, everything from suspicious up already blocks, so nothing asks.`;
}

// What an ok GitHub scan left unread, from its summary. last_sync_detail is the scan's summary as
// JSON (github_secrets.scan_github_secrets), cut at 512 characters by sync_connector, so a long
// one is not valid JSON and the counts are read out of the text instead. `skipped` counts
// repositories, commits and files GitHub would not give (a 403, an empty repository, a commit that
// never loaded); `files_skipped` counts files changed in a commit that could not be read. Without
// this the row said "last scan" and a token that could read almost nothing looked clean (#296).
function githubScanNotes(detail) {
  let s = null;
  try { s = JSON.parse(detail || ""); } catch { s = null; }
  const count = (k) => {
    if (s && typeof s === "object") return Number(s[k]) || 0;
    const m = new RegExp(`"${k}": (\\d+)`).exec(detail || "");
    return m ? Number(m[1]) : 0;
  };
  const resume = s && typeof s === "object" ? s.resume_after : (/"resume_after": "([^"]+)"/.exec(detail || "") || [])[1];
  const notes = [];
  if (count("skipped")) notes.push(`${count("skipped")} skipped (not readable)`);
  if (count("files_skipped")) notes.push(`${count("files_skipped")} file(s) not read`);
  if (resume) notes.push(`rate limited, resumes ${new Date(resume).toLocaleTimeString()}`);
  return notes.length ? ` · ${notes.join(" · ")}` : "";
}

// Writing a regex is the reason most orgs never define their own identifiers, so this
// writes it from examples instead. Inference is deterministic and server-side (see
// app/pattern_infer.py); this is only the form and the review step. Nothing saves until
// the admin has seen the pattern, read what it means in words, and pressed Add.
function PatternBuilder({ onAdd }) {
  const [open, setOpen] = useState(false);
  const [label, setLabel] = useState("");
  const [examples, setExamples] = useState("");
  const [counters, setCounters] = useState("");
  const [res, setRes] = useState(null);
  const [busy, setBusy] = useState(false);
  const lines = (s) => s.split("\n").map((x) => x.trim()).filter(Boolean);

  async function build() {
    setBusy(true);
    try { setRes(await api.patternFromExamples(lines(examples), lines(counters))); }
    catch (e) { setRes({ ok: false, error: String(e.message || e) }); }
    finally { setBusy(false); }
  }
  if (!open) {
    return <button type="button" className="ghost-btn slim" onClick={() => setOpen(true)}>
      Build one from examples →</button>;
  }
  return (
    <div className="field-wide" style={{ border: "1px solid var(--line)", borderRadius: 8, padding: 12 }}>
      <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <label style={{ flex: "1 1 180px" }}>Name it
          <input placeholder="Customer ID" value={label} onChange={(e) => setLabel(e.target.value)} /></label>
        <label style={{ flex: "1 1 220px" }}>Examples (one per line, at least two)
          <textarea rows={3} placeholder={"CUST-4821-A\nCUST-9930-B"}
                    value={examples} onChange={(e) => setExamples(e.target.value)} /></label>
        <label style={{ flex: "1 1 220px" }}>Should NOT match (optional)
          <textarea rows={3} placeholder={"ORD-4821-A"}
                    value={counters} onChange={(e) => setCounters(e.target.value)} /></label>
      </div>
      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
        <button type="button" className="ghost-btn slim" onClick={build} disabled={busy}>
          {busy ? "Working…" : "Build pattern"}</button>
        <button type="button" className="ghost-btn slim" onClick={() => { setOpen(false); setRes(null); }}>
          Close</button>
      </div>
      {res && !res.ok && <p className="muted" style={{ marginTop: 10 }}>{res.error}
        {res.false_hits?.length ? ` (also matched: ${res.false_hits.join(", ")})` : ""}</p>}
      {res?.ok && (
        <div style={{ marginTop: 10 }}>
          <code>{res.regex}</code>
          <p className="muted" style={{ margin: "6px 0" }}>Matches {res.explain}.</p>
          <button type="button" className="primary-btn slim"
                  onClick={() => { onAdd(`${label.trim() || "Custom PII"}=${res.regex}`);
                                   setRes(null); setExamples(""); setCounters(""); setLabel(""); }}>
            Add to patterns</button>
        </div>
      )}
    </div>
  );
}

// --- Sections ---------------------------------------------------------------------------
// Settings used to be one page of fifteen cards, and a setting was hard to find: the
// suppression field sat about four screens down, inside a card called "Organization" that
// also held the org's name, its retention and its whole enforcement policy. The cards are
// grouped here, the nav shows one group at a time, and the id is the URL
// (/app/settings/<id>), so a section can be linked, bookmarked and reached with the back
// button. `words` are what people call things the cards do not (SSO, Splunk, 2FA...); only
// the search reads them.
const SECTIONS = [
  { id: "plan", label: "Plan & usage",
    words: "billing subscription trial upgrade seats stripe checkout usage budget requests" },
  { id: "organization", label: "Organization",
    words: "name privacy store prompt content retention rate limit llm judge analyst" },
  { id: "policy", label: "Policy",
    words: "enforcement enforce block monitor severity coaching justify tokenize sanctioned approved allowlist denylist suppress suppression pii regex pattern oversharing mcp ide extension dependency" },
  { id: "integrations", label: "Alerts & integrations",
    words: "alert webhook email digest slack siem splunk sentinel s3 data lake bucket" },
  { id: "gateway", label: "Gateway & keys",
    words: "upstream provider openai anthropic gemini bedrock vertex api key byok judge" },
  { id: "access", label: "Sign-in & security",
    words: "sso saml oidc okta entra scim provisioning group mapping team role auditor mfa 2fa totp session logout password" },
  { id: "data", label: "Data & compliance",
    words: "dpa gdpr export delete organization compliance" },
];
const SECTION_IDS = new Set(SECTIONS.map((s) => s.id));
const DEFAULT_SECTION = SECTIONS[0].id;

// Every section stays mounted and the inactive ones are `hidden`, so a half-typed field in
// one is still there after a look at another, and the search can find a field in any of them.
function Section({ id, active, children }) {
  return <div className="settings-section" data-settings-section={id} hidden={active !== id}>{children}</div>;
}

// The words of a label or heading itself, not those of the controls and notes inside it.
function ownText(el) {
  return Array.from(el.childNodes).filter((n) => n.nodeType === 3).map((n) => n.textContent)
    .join(" ").replace(/\s+/g, " ").trim();
}

// What can be searched for is whatever is on the page, so the index is read from the rendered
// cards (field labels and headings) rather than kept as a list that would drift from them.
function findSettings(root, query) {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!root || !tokens.length || tokens.join("").length < 2) return [];
  const fields = [];
  root.querySelectorAll("[data-settings-section] label, [data-settings-section] h2, [data-settings-section] h3")
    .forEach((el) => {
      const text = ownText(el);
      const low = text.toLowerCase();
      if (!text || !tokens.every((t) => low.includes(t))) return;
      const section = el.closest("[data-settings-section]").dataset.settingsSection;
      const card = el.closest(".settings-card")?.querySelector("h2");
      fields.push({ el, text, section, card: card ? ownText(card) : "",
                    rank: low.startsWith(tokens[0]) ? 0 : 1 });
    });
  fields.sort((a, b) => a.rank - b.rank);   // stable: page order within a rank
  const seen = new Set(fields.map((f) => f.section));
  const sections = SECTIONS
    .filter((s) => !seen.has(s.id) && tokens.every((t) => `${s.label} ${s.words}`.toLowerCase().includes(t)))
    .map((s) => ({ el: null, text: s.label, section: s.id, card: "" }));
  return [...fields.slice(0, 8), ...sections.slice(0, 3)];
}

function SettingsNav({ section, go, bodyRef }) {
  const [q, setQ] = useState("");
  const hits = useMemo(() => findSettings(bodyRef.current, q), [q, bodyRef]);
  const searching = q.trim().length >= 2;

  function pick(hit) {
    setQ("");
    go(hit.section);
    if (!hit.el) return;
    // The section is un-hidden on the next render; scroll once it has a box to scroll to.
    setTimeout(() => {
      const target = hit.el.tagName === "LABEL" ? hit.el : (hit.el.closest(".settings-card") || hit.el);
      target.scrollIntoView({ block: "center", behavior: "smooth" });
      hit.el.querySelector?.("input, select, textarea")?.focus({ preventScroll: true });
      target.classList.add("settings-found");
      setTimeout(() => target.classList.remove("settings-found"), 2200);
    }, 40);
  }

  return (
    <nav className="settings-nav" aria-label="Settings sections">
      <div className="settings-search">
        <input type="search" value={q} placeholder="Find a setting" aria-label="Find a setting"
               onChange={(e) => setQ(e.target.value)}
               onKeyDown={(e) => {
                 if (e.key === "Escape") setQ("");
                 if (e.key === "Enter" && hits[0]) { e.preventDefault(); pick(hits[0]); }
               }} />
        {searching && (
          <ul className="settings-results">
            {hits.length === 0 && <li className="settings-noresult">Nothing matches &ldquo;{q.trim()}&rdquo;.</li>}
            {hits.map((h, i) => (
              <li key={i}>
                <button type="button" onClick={() => pick(h)}>
                  <span>{h.text}</span>
                  <span className="settings-trail">
                    {SECTIONS.find((s) => s.id === h.section).label}{h.card && h.card !== h.text ? ` › ${h.card}` : ""}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <ul className="settings-tabs">
        {SECTIONS.map((s) => (
          <li key={s.id}>
            <a href={viewToPath("settings", null, s.id)} className={s.id === section ? "on" : ""}
               aria-current={s.id === section ? "page" : undefined}
               onClick={(e) => {
                 if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;   // let "open in new tab" through
                 e.preventDefault();
                 go(s.id);
                 window.scrollTo({ top: 0 });
               }}>{s.label}</a>
          </li>
        ))}
      </ul>
    </nav>
  );
}

export default function Settings({ tenant, currentUser, onTenant, onLogout, section: sectionProp = null, onSection, readOnly = false }) {
  const [msg, setMsg] = useState(null);       // { ok, text }
  const flash = (text, ok = true) => { setMsg({ ok, text }); setTimeout(() => setMsg(null), 3000); };
  const err = (e) => flash(String(e.message || e).replace(/^\d+:\s*/, ""), false);

  // The visible section comes from the URL (App owns the route); an unknown one falls
  // back to the first.
  const section = SECTION_IDS.has(sectionProp) ? sectionProp : DEFAULT_SECTION;
  const go = (id, opts) => onSection?.(id, opts);
  const bodyRef = useRef(null);

  // Licensing plan (display hints only, the API enforces the gates).
  const plan = tenant?.plan || "free";
  // plan_label comes from the server so "Trial expired" / "Free (self-hosted)" read
  // correctly instead of being title-cased from the raw key.
  const planLabel = tenant?.plan_label || (plan.charAt(0).toUpperCase() + plan.slice(1));
  const trialLeft = tenant?.trial_days_left;   // null unless on a hosted trial
  const can = (f) => (tenant?.plan_features || []).includes(f);
  const NEEDS = { alerts: "Team", mdm: "Team", sso: "Enterprise", siem: "Enterprise", s3_delivery: "Enterprise" };
  const PlanLock = ({ need }) => can(need) ? null : (
    <p className="muted" style={{ marginTop: 2 }}>🔒 {NEEDS[need]} plan feature, request an
      upgrade under Plan &amp; usage to enable.</p>
  );

  // --- Organization ---
  const [org, setOrgState] = useState({
    name: tenant?.name || "", judge: judgeValue(tenant),
    store_content: tenant?.store_content === true ? "on" : tenant?.store_content === false ? "off" : "inherit",
    evidence_context: tenant?.evidence_context === true ? "on" : tenant?.evidence_context === false ? "off" : "inherit",
    retention_days: tenant?.retention_days ?? 0, rate_limit: tenant?.rate_limit ?? 0,
    ingest_rate_limit: tenant?.ingest_rate_limit ?? 0,
    mcp_allowed_servers: tenant?.mcp_allowed_servers || "",
    ide_ext_allowed: tenant?.ide_ext_allowed || "",
    ide_ext_denylist: tenant?.ide_ext_denylist || "",
    dep_denylist: tenant?.dep_denylist || "",
    gateway_enforce: enforceValue(tenant),
    client_enforce: clientEnforceValue(tenant),
    redact_mode: tenant?.redact_mode === true ? "on" : tenant?.redact_mode === false ? "off" : "inherit",
    self_justify: tenant?.self_justify === true ? "on" : tenant?.self_justify === false ? "off" : "inherit",
    ask_on_warn: tenant?.ask_on_warn === true ? "on" : tenant?.ask_on_warn === false ? "off" : "inherit",
    approval_timeout: tenant?.approval_policy?.timeout_seconds ?? 900,
    approval_timeout_action: tenant?.approval_policy?.timeout_action === "allow" ? "allow" : "deny",
    approval_grant: tenant?.approval_policy?.grant_seconds ?? 600,
    approval_domains: (tenant?.approval_policy?.internal_domains || []).join(", "),
    approval_rules: formatApprovalRules(tenant?.approval_policy?.rules),
    gateway_tokenize: tenant?.gateway_tokenize === true ? "on"
      : tenant?.gateway_tokenize === false ? "off" : "inherit",
    redact_on_block: tenant?.redact_on_block || "inherit",
    gateway_block_severity: tenant?.gateway_block_severity || "",
    mcp_block_severity: tenant?.mcp_block_severity || "",
    ci_block_severity: tenant?.ci_block_severity || "",
    sanctioned_ai_tools: tenant?.sanctioned_ai_tools || "",
    tool_suppress: tenant?.tool_suppress || "",
    custom_pii_patterns: tenant?.custom_pii_patterns || "",
    oversharing_rules: tenant?.oversharing_rules || "",
    analyst_enabled: tenant?.analyst_enabled === true,
    block_tool_result_secrets: tenant?.block_tool_result_secrets !== false,
  });
  const setField = (k) => (e) => setOrgState((o) => ({ ...o, [k]: e.target.value }));

  async function saveOrg(e) {
    e.preventDefault();
    try {
      const t = await api.updateTenant({
        name: org.name, judge: org.judge, store_content: org.store_content,
        evidence_context: org.evidence_context,
        retention_days: Number(org.retention_days), rate_limit: Number(org.rate_limit),
        ingest_rate_limit: Number(org.ingest_rate_limit),
        mcp_allowed_servers: org.mcp_allowed_servers,
        ide_ext_allowed: org.ide_ext_allowed,
        ide_ext_denylist: org.ide_ext_denylist,
        dep_denylist: org.dep_denylist,
        gateway_enforce: org.gateway_enforce,
        client_enforce: org.client_enforce,
        redact_mode: org.redact_mode,
        self_justify: org.self_justify,
        ask_on_warn: org.ask_on_warn,
        approval_policy: approvalPolicyFromOrg(org),
        gateway_tokenize: org.gateway_tokenize,
        redact_on_block: org.redact_on_block,
        gateway_block_severity: org.gateway_block_severity,
        mcp_block_severity: org.mcp_block_severity,
        ci_block_severity: org.ci_block_severity,
        sanctioned_ai_tools: org.sanctioned_ai_tools,
        tool_suppress: org.tool_suppress,
        custom_pii_patterns: org.custom_pii_patterns,
        oversharing_rules: org.oversharing_rules,
        analyst_enabled: org.analyst_enabled,
        block_tool_result_secrets: org.block_tool_result_secrets,
      });
      onTenant?.(t);
      flash("Organization settings saved.");
    } catch (e) { err(e); }
  }

  // --- Alerts & integrations ---
  const [alertCfg, setAlertCfg] = useState({
    webhook: "", min: tenant?.alert_min_severity || "high",
    digest: tenant?.alert_digest || "off", webhookSet: !!tenant?.alert_webhook_set,
    weekly: !!tenant?.weekly_report,
  });
  async function saveAlerts() {
    try {
      const payload = { alert_min_severity: alertCfg.min, alert_digest: alertCfg.digest,
                        weekly_report: alertCfg.weekly };
      if (alertCfg.webhook) payload.alert_webhook = alertCfg.webhook;   // write-only; only if changed
      const t = await api.updateTenant(payload);
      onTenant?.(t); setAlertCfg((a) => ({ ...a, webhook: "", webhookSet: !!t.alert_webhook_set }));
      flash("Alerts saved.");
    } catch (e) { err(e); }
  }
  async function testAlert() {
    try { const r = await api.testAlert(); flash(r.ok ? "Test alert sent." : "Webhook unreachable.", !!r.ok); }
    catch (e) { err(e); }
  }

  // --- SIEM forwarding ---
  const [siemCfg, setSiemCfg] = useState({
    url: "", token: "", min: tenant?.siem_min_severity || "high",
    format: tenant?.siem_format || "json",
    tokenSet: !!tenant?.siem_token_set,
    // The URL is write-only (it can carry a token): only whether it's set and its host come back.
    urlSet: !!tenant?.siem_url_set, urlHost: tenant?.siem_url_host || "",
  });
  async function saveSiem(clearUrl = false) {
    try {
      const payload = { siem_min_severity: siemCfg.min, siem_format: siemCfg.format };
      if (clearUrl) payload.siem_url = "";
      else if (siemCfg.url) payload.siem_url = siemCfg.url;     // write-only; only send if changed
      if (siemCfg.token) payload.siem_token = siemCfg.token;   // write-only; only send if changed
      const t = await api.updateTenant(payload);
      onTenant?.(t); setSiemCfg((s) => ({ ...s, url: "", token: "", tokenSet: !!t.siem_token_set,
                                           urlSet: !!t.siem_url_set,
                                           urlHost: t.siem_url_host || "" }));
      flash(clearUrl ? "SIEM forwarding removed." : "SIEM saved.");
    } catch (e) { err(e); }
  }
  // --- Ticketing (Jira / ServiceNow) ---
  const [ticketCfg, setTicketCfg] = useState({
    kind: tenant?.ticket_kind || "", url: "", user: tenant?.ticket_user || "", token: "",
    project: tenant?.ticket_project || "", issueType: tenant?.ticket_issue_type || "",
    tokenSet: !!tenant?.ticket_token_set, urlHost: tenant?.ticket_url_host || "",
  });
  const [ticketHooks, setTicketHooks] = useState(null);
  useEffect(() => {
    if (!tenant?.ticket_configured) { setTicketHooks(null); return; }
    api.ticketWebhooks().then(setTicketHooks).catch(() => setTicketHooks(null));
  }, [tenant?.ticket_configured, tenant?.ticket_kind]);
  async function saveTickets(off = false) {
    try {
      const payload = off ? { ticket_kind: "" } : {
        ticket_kind: ticketCfg.kind, ticket_user: ticketCfg.user,
        ticket_project: ticketCfg.project, ticket_issue_type: ticketCfg.issueType,
      };
      if (!off && ticketCfg.url) payload.ticket_url = ticketCfg.url;      // write-only; only if changed
      if (!off && ticketCfg.token) payload.ticket_token = ticketCfg.token; // write-only; only if changed
      const t = await api.updateTenant(payload);
      onTenant?.(t);
      setTicketCfg((s) => ({ ...s, kind: t.ticket_kind || "", url: "", token: "",
                             tokenSet: !!t.ticket_token_set, urlHost: t.ticket_url_host || "" }));
      flash(off ? "Ticketing switched off." : "Ticketing saved.");
    } catch (e) { err(e); }
  }
  async function testTickets() {
    try {
      const r = await api.testTickets();
      flash(r.ok ? r.detail : `Tracker test failed: ${r.detail}`, !!r.ok);
    } catch (e) { err(e); }
  }
  // --- Shared threat signatures ---
  const [shared, setShared] = useState(null);
  useEffect(() => { api.sharedSignatures().then(setShared).catch(() => setShared({ signatures: [], active: 0, contributing: false })); }, []);
  async function saveShare(on) {
    try {
      const t = await api.updateTenant({ share_signatures: on });
      onTenant?.(t); setShared((s) => ({ ...(s || {}), contributing: !!t.share_signatures }));
      flash(on ? "Your confirmed tool-poisoning findings now feed every org's defences."
               : "Contribution switched off. You still receive the feed.");
    } catch (e) { err(e); }
  }
  // --- Anthropic Inference hooks (Claude Enterprise) ---
  const [ihSecret, setIhSecret] = useState("");
  const [ihKey, setIhKey] = useState("");
  const ihEndpoint = `${window.location.origin}/api/inference-hooks`;
  async function saveSsoRequired(on) {
    try {
      const t = await api.updateTenant({ sso_required: on });
      onTenant?.(t);
      flash(on ? "SSO is now required. Non-admins sign in through your identity provider."
               : "Password and Google sign-in are allowed again.");
    } catch (e) { err(e); }
  }
  async function saveIhSecret(value) {
    try {
      const t = await api.updateTenant({ inference_hook_secret: value });
      onTenant?.(t); setIhSecret("");
      flash(value ? "Signing secret saved. The previous one keeps working through the switch."
                  : "Inference hooks secrets cleared.");
    } catch (e) { err(e); }
  }
  async function createIhKey() {
    try {
      const k = await api.createApiKey({ label: "Anthropic Inference hooks" });
      setIhKey(k.token);
    } catch (e) { err(e); }
  }
  async function testSiem() {
    try {
      const r = await api.testSiem();
      flash(r.ok ? "Test event sent to SIEM." : `SIEM send failed: ${r.detail || "endpoint unreachable"}`, !!r.ok);
      loadSinkHealth();
    } catch (e) { err(e); }
  }

  // --- Sink delivery health (per-instance counters + last error, from /api/siem/status) ---
  const [sinkHealth, setSinkHealth] = useState(null);
  const loadSinkHealth = useCallback(async () => {
    try { setSinkHealth(await api.siemStatus()); } catch { /* non-admin or older API */ }
  }, []);
  const SinkHealth = ({ sink, label = "Delivery health" }) => {
    const s = sinkHealth?.sinks?.[sink];
    if (!s) return null;
    if (!s.attempted) return (
      <p className="muted" style={{ marginTop: 6, fontSize: 12 }}>{label}: no deliveries
         attempted yet (since this instance started).</p>
    );
    const ok = !s.last_error_at || (s.last_ok && s.last_ok > s.last_error_at);
    return (
      <p className="muted" style={{ marginTop: 6, fontSize: 12 }}>
        {label}: {s.ok} delivered · {s.failed} failed{" "}
        {ok ? <span style={{ color: "var(--ok, #2e7d32)" }}>✓ last delivery succeeded{s.last_ok ? ` (${s.last_ok})` : ""}</span>
            : <span style={{ color: "var(--danger, #c62828)" }}>✗ last error {s.last_error_at}: {s.last_error}</span>}
      </p>
    );
  };
  const OutboxLine = ({ sink, label }) => {
    const q = sinkHealth?.outbox;
    const s = sink ? q?.by_sink?.[sink] : q;
    if (!s) return null;
    const when = (v) => (v ? ` (${v})` : "");
    return (
      <p className="muted" style={{ marginTop: 6, fontSize: 12 }}>
        {label || "Delivery queue"}: {s.backlog ?? 0} waiting
        {" · "}
        <span style={{ color: "var(--ok, #2e7d32)" }}>
          last success{s.last_success ? when(s.last_success) : ": none yet"}
        </span>
        {" · "}
        <span style={{ color: s.dead ? "var(--danger, #c62828)" : "inherit" }}>
          {s.dead || 0} failed
          {s.last_error ? ` — ${s.last_failure || ""} ${s.last_error}` : ""}
        </span>
      </p>
    );
  };

  // --- SIEM S3 / data-lake delivery ---
  const [s3Cfg, setS3Cfg] = useState({
    bucket: tenant?.siem_s3_bucket || "", prefix: tenant?.siem_s3_prefix || "",
    region: tenant?.siem_s3_region || "", keyId: "", secret: "",
    configured: !!tenant?.siem_s3_configured,
    archive: !!tenant?.archive_s3_enabled, archiveRaw: !!tenant?.archive_s3_raw_content,
  });
  async function saveS3() {
    try {
      const payload = { siem_s3_bucket: s3Cfg.bucket, siem_s3_prefix: s3Cfg.prefix, siem_s3_region: s3Cfg.region,
                        archive_s3_enabled: s3Cfg.archive, archive_s3_raw_content: s3Cfg.archiveRaw };
      if (s3Cfg.keyId) payload.siem_s3_key_id = s3Cfg.keyId;    // write-only; only send if changed
      if (s3Cfg.secret) payload.siem_s3_secret = s3Cfg.secret;
      const t = await api.updateTenant(payload);
      onTenant?.(t);
      setS3Cfg((s) => ({ ...s, keyId: "", secret: "", configured: !!t.siem_s3_configured,
                         archive: !!t.archive_s3_enabled, archiveRaw: !!t.archive_s3_raw_content }));
      flash("S3 delivery saved.");
    } catch (e) { err(e); }
  }
  async function testS3() {
    try {
      const r = await api.testSiemS3();
      flash(r.ok ? "Test object written to S3." : `S3 write failed: ${r.detail || "check config"}`, !!r.ok);
      loadSinkHealth();
    } catch (e) { err(e); }
  }
  async function testArchive() {
    try {
      const r = await api.testArchiveS3();
      flash(r.ok ? "Test object written under events/." : `S3 write failed: ${r.detail || "check config"}`, !!r.ok);
      loadSinkHealth();
    } catch (e) { err(e); }
  }
  function _download(text, name, type) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = document.createElement("a");
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
  }
  async function exportFindings() {
    try { _download(await api.exportFindings(), "palivane-findings.jsonl", "application/x-ndjson"); }
    catch (e) { err(e); }
  }

  // --- Slack scanning (collab-surface DLP via the published Slack app) ---
  const [slackConns, setSlackConns] = useState([]);
  const [slackAdminDraft, setSlackAdminDraft] = useState({});
  const [slackAlertDraft, setSlackAlertDraft] = useState({});
  // Whether THIS deployment has a published Slack app registered. Without one there is no
  // "Add to Slack" to offer: /api/slack/install can only 404, and the honest answer is the
  // workspace-app route. Null until known, so the button never flashes in and out.
  const [slackApp, setSlackApp] = useState(null);
  useEffect(() => {
    api.health().then((h) => setSlackApp(!!h.slack_app)).catch(() => setSlackApp(false));
  }, []);
  const loadSlack = useCallback(async () => {
    try {
      const r = await api.connectors();
      setSlackConns((r.connectors || []).filter((c) => c.platform === "slack_messages"));
    } catch { /* older API or non-admin */ }
  }, []);
  async function addToSlack() {
    try { const { url } = await api.slackInstallUrl(); window.location.href = url; }
    catch { flash("No published Slack app on this deployment, create a workspace app and register its bot token as a slack_messages connector.", false); }
  }
  async function setSlackAutoJoin(id, on) {
    try {
      const c = await api.updateConnector(id, { auto_join: on });
      setSlackConns((cs) => cs.map((x) => (x.id === id ? c : x)));
      flash(on ? "Palivane will join and scan every public channel on the next scan."
               : "Auto-join off. Only channels the bot was invited to are scanned.");
    } catch (e) { err(e); }
  }
  // Remediation switches (backend app/slack_remediation.py). One PATCH per change; the
  // message says what will happen from now on.
  const SLACK_ACTION_MSG = {
    remediate: [`Confirmed leaks will be DELETED from Slack (the fallback when redaction is also on). `
                + `Every deletion is written to the audit log.`,
                "Deletion off."],
    redact: ["Confirmed leaks will be REDACTED in Slack where your org has the Discovery API "
             + "(Enterprise Grid): the values are replaced, the rest of the message stays. Without it, "
             + "deletion is the fallback if it is on.", "Redaction off."],
    notify_sender: ["The person who posted a confirmed leak gets a private message from the Palivane "
                    + "bot saying what was found (never the value) and what happened to it.",
                    "Sender notices off."],
  };
  async function setSlackAction(id, key, on) {
    try {
      const c = await api.updateConnector(id, { [key]: on });
      setSlackConns((cs) => cs.map((x) => (x.id === id ? c : x)));
      flash(SLACK_ACTION_MSG[key][on ? 0 : 1]);
    } catch (e) { err(e); }
  }
  async function setSlackAlertChannel(id, channel) {
    try {
      const c = await api.updateConnector(id, { alert_channel: channel.trim() });
      setSlackConns((cs) => cs.map((x) => (x.id === id ? c : x)));
      setSlackAlertDraft((d) => { const n = { ...d }; delete n[id]; return n; });
      flash(channel.trim() ? `Confirmed leaks will be posted to ${channel.trim()} with action buttons. `
                             + "Invite the Palivane bot if the channel is private."
                           : "Slack alerts with buttons off.");
    } catch (e) { err(e); }
  }
  async function setSlackAdminToken(id, token) {
    try {
      const c = await api.updateConnector(id, { admin_token: token });
      setSlackConns((cs) => cs.map((x) => (x.id === id ? c : x)));
      setSlackAdminDraft((d) => ({ ...d, [id]: "" }));
      flash(token ? "Admin token saved. It is stored encrypted and never shown again." : "Admin token removed.");
    } catch (e) { err(e); }
  }
  async function syncSlack(id) {
    try {
      const s = await api.syncConnector(id);
      const joinedTxt = s.joined ? ` Joined ${s.joined} channel(s).` : "";
      const failed = Object.entries(s.join_failed || {});
      const failTxt = failed.length
        ? ` Could not join ${failed.reduce((n, [, c]) => n + c, 0)} channel(s): ${failed.map(([w, c]) => `${w} (${c})`).join(", ")}`
          + (s.join_failed.missing_scope ? ". Reinstall with Add to Slack so the bot gets channels:join." : ".")
        : "";
      flash(`Scanned ${s.messages} message(s) across ${s.channels} channel(s), ${s.findings} finding(s).${joinedTxt}${failTxt}`,
            !failed.length);
      loadSlack();
    } catch (e) { err(e); }
  }
  // --- GitHub secret scanning (a read-only token, one connector per organization) ---
  const [ghConns, setGhConns] = useState([]);
  const [ghDraft, setGhDraft] = useState({ token: "", org: "", exclude: "", exclude_paths: "", history_days: "90", scan_every_minutes: "60", branches: "default" });
  const [ghBusy, setGhBusy] = useState("");
  const loadGithub = useCallback(async () => {
    try {
      const r = await api.connectors();
      setGhConns((r.connectors || []).filter((c) => c.platform === "github_secrets"));
    } catch { /* older API or non-admin */ }
  }, []);
  async function addGithub(e) {
    e.preventDefault();
    if (!ghDraft.token.trim()) return;
    setGhBusy("save");
    try {
      const { token, org, exclude, exclude_paths, history_days, scan_every_minutes, branches } = ghDraft;
      await api.createConnector("github_secrets", org.trim() || "github", {
        token: token.trim(), org: org.trim(), exclude: exclude.trim(), exclude_paths: exclude_paths.trim(),
        history_days: Number(history_days) || 90,
        scan_every_minutes: Math.max(5, Number(scan_every_minutes) || 60), branches });
      setGhDraft({ token: "", org: "", exclude: "", exclude_paths: "", history_days: "90", scan_every_minutes: "60", branches: "default" });   // the token never lingers in the form
      flash("GitHub connected. Hit Scan now to read the repositories; it keeps scanning on its own after that.");
      loadGithub();
    } catch (e2) { err(e2); } finally { setGhBusy(""); }
  }
  async function scanGithub(id) {
    setGhBusy(`scan-${id}`);
    try {
      const s = await api.syncConnector(id);
      flash(`Read ${s.repos} repo(s), ${s.blobs} file(s) and ${s.commits} commit(s): ${s.findings} finding(s).`
            + (s.skipped ? ` ${s.skipped} skipped (not readable).` : "")
            + (s.truncated ? " More to read; it carries on at the next scan." : ""));
      loadGithub();
    } catch (e2) { err(e2); loadGithub(); } finally { setGhBusy(""); }
  }
  // Real-time pushes: the secret comes back once, here, and is gone from the page when it is dismissed.
  const [ghHook, setGhHook] = useState(null);       // { id, url, secret }
  async function enableGithubHook(id) {
    if (ghConns.find((c) => c.id === id)?.options?.webhook_secret
        && !window.confirm("Make a new secret? The webhook in GitHub stops working until you paste it in.")) return;
    try {
      const h = await api.enableGithubWebhook(id);
      setGhHook({ id, url: h.url, secret: h.secret });
      loadGithub();
    } catch (e2) { err(e2); }
  }
  async function disableGithubHook(id) {
    try { await api.disableGithubWebhook(id); setGhHook(null); loadGithub();
          flash("Real-time pushes off. Scheduled scans carry on."); } catch (e2) { err(e2); }
  }
  async function removeGithub(id) {
    if (!window.confirm("Stop scanning this GitHub organization? Findings already recorded stay.")) return;
    try { await api.deleteConnector(id); loadGithub(); } catch (e2) { err(e2); }
  }
  useEffect(() => {   // OAuth callback lands back here with ?slack=<result>
    const p = new URLSearchParams(window.location.search).get("slack");
    if (p) {
      flash(p === "installed" ? "Slack workspace connected, invite the bot to the channels to scan, then hit Scan now."
        : p === "denied" ? "Slack install was cancelled." : "Slack install failed, try again.",
        p === "installed");
      go("integrations", { replace: true });
      window.history.replaceState({}, "", window.location.pathname);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // --- Data & compliance ---
  const [dpa, setDpa] = useState(null);
  const [inclContent, setInclContent] = useState(false);
  const [delText, setDelText] = useState("");
  const loadDpa = useCallback(() => api.dpa().then(setDpa).catch(() => {}), []);
  async function acceptDpa() {
    try { setDpa(await api.acceptDpa()); flash("DPA accepted and recorded."); } catch (e) { err(e); }
  }
  async function exportTenant() {
    try {
      _download(await api.exportTenant(inclContent), `palivane-export-${tenant?.slug || "org"}.json`,
                "application/json");
    } catch (e) { err(e); }
  }
  async function deleteOrg() {
    try {
      await api.deleteTenant(delText.trim());
      flash("Organization deleted.");
      onLogout?.();
    } catch (e) { err(e); }
  }

  // --- Usage ---
  const [usage, setUsage] = useState(null);
  const loadUsage = useCallback(() => api.usage().then(setUsage).catch(() => {}), []);

  // --- Plan catalog (entitlements panel; rendered from the backend so it can't drift) ---
  const [catalog, setCatalog] = useState(null);
  const loadCatalog = useCallback(() => api.planCatalog().then(setCatalog).catch(() => {}), []);

  // --- Upgrade request (the in-app upgrade path; sales-led, one pending per org) ---
  const [upgrade, setUpgrade] = useState(null);          // latest request row or null
  const [upDraftPlan, setUpDraftPlan] = useState({ plan: "team", seats: "", note: "" });
  const loadUpgrade = useCallback(
    () => api.upgradeRequest().then((r) => setUpgrade(r.request)).catch(() => {}), []);

  // Stripe stays for an org that already has a subscription (portal: invoices, cancel).
  // A new Team purchase is the assessment / sales path. The published prices are
  // protected-user bands, and the server refuses Checkout.
  const [billing, setBilling] = useState(null);          // { enabled, subscribed, portal }
  const loadBilling = useCallback(() => api.billing().then(setBilling).catch(() => {}), []);
  useEffect(() => {   // a Checkout started before this path closed can still return here
    if (window.location.hash === "#billing=success") {
      flash("Payment received. Your Team plan activates in a few seconds. Thanks!");
      window.history.replaceState(null, "", window.location.pathname);
      setTimeout(() => { loadBilling(); onTenant?.(); }, 4000);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function openPortal() {
    try {
      const r = await api.billingPortal();
      window.location.href = r.url;   // Stripe's portal is hosted-only; redirect is expected
    } catch (e2) { err(e2); }
  }

  async function submitUpgrade(e) {
    e.preventDefault();
    try {
      const r = await api.requestUpgrade(upDraftPlan.plan, Number(upDraftPlan.seats) || 0,
                                         upDraftPlan.note);
      setUpgrade(r.request);
      flash("Upgrade requested, we'll be in touch shortly.");
    } catch (e2) { err(e2); }
  }

  // --- Upstreams ---
  const [ups, setUps] = useState([]);
  const [upDraft, setUpDraft] = useState({});   // provider -> {base_url, key}
  const loadUps = useCallback(() => api.upstreams().then((r) => setUps(r.upstreams)).catch(() => {}), []);

  async function saveUpstream(p) {
    const d = upDraft[p] || {};
    try {
      await api.setUpstream(p, { base_url: d.base_url || "", key: d.key || "" });
      setUpDraft((s) => ({ ...s, [p]: { ...d, key: "" } }));   // clear the key field
      await loadUps();
      flash(`${PROVIDERS[p]} upstream saved.`);
    } catch (e) { err(e); }
  }
  async function clearUpstream(p) {
    try { await api.deleteUpstream(p); await loadUps(); flash(`${PROVIDERS[p]} reset to global default.`); }
    catch (e) { err(e); }
  }
  // --- Private lanes: route instead of block ---
  const LANE_CLASSES = [["secret_leak", "secrets"], ["pii_exposure", "personal data"], ["phi_exposure", "health data"],
                        ["source_code_leak", "source code"], ["confidential_data", "confidential documents"],
                        ["data_oversharing", "restricted data"]];
  const [lanes, setLanes] = useState({});       // provider -> lane | null
  const [laneDraft, setLaneDraft] = useState({});
  const [laneOpen, setLaneOpen] = useState({});
  const loadLanes = useCallback(async () => {
    const out = {};
    for (const p of ["openai", "anthropic", "gemini", "xai"]) {
      try { out[p] = (await api.lane(p)).lane; } catch { out[p] = null; }
    }
    setLanes(out);
  }, []);
  async function saveLane(p) {
    const d = laneDraft[p] || {};
    const cur = lanes[p] || {};
    try {
      await api.setLane(p, { label: d.label ?? cur.label ?? "", base_url: d.base_url ?? cur.base_url ?? "",
                             key: d.key || "", classes: d.classes ?? cur.classes ?? [] });
      setLaneDraft((s) => ({ ...s, [p]: { ...d, key: "" } }));
      await loadLanes();
      flash(`${PROVIDERS[p]} private lane saved. Requests carrying those classes now go there instead of being blocked.`);
    } catch (e) { err(e); }
  }
  async function clearLane(p) {
    try { await api.deleteLane(p); await loadLanes(); flash(`${PROVIDERS[p]} private lane removed.`); }
    catch (e) { err(e); }
  }

  // --- BYOK judge key ---
  const [judgeKey, setJudgeKeyState] = useState(null);   // {provider, model, key_set}
  const [jkDraft, setJkDraft] = useState({ provider: "anthropic", key: "", model: "" });
  const loadJudgeKey = useCallback(() => api.judgeKey().then((j) => {
    setJudgeKeyState(j);
    setJkDraft((d) => ({ ...d, provider: j.provider || "anthropic", model: j.model || "" }));
  }).catch(() => {}), []);

  async function saveJudgeKey(e) {
    e.preventDefault();
    try {
      await api.setJudgeKey({ provider: jkDraft.provider, key: jkDraft.key, model: jkDraft.model });
      setJkDraft((d) => ({ ...d, key: "" }));             // key is write-only
      await loadJudgeKey();
      flash("Judge key saved, the LLM judge now runs on your org's own key.");
    } catch (e2) { err(e2); }
  }
  async function clearJudgeKey() {
    try { await api.deleteJudgeKey(); await loadJudgeKey(); flash("Judge key removed."); }
    catch (e) { err(e); }
  }

  // --- OIDC ---
  const [oidc, setOidcState] = useState(null);
  const [oidcDraft, setOidcDraft] = useState({ issuer: "", client_id: "", client_secret: "", allowed_domain: "" });
  const loadOidc = useCallback(() => api.oidc().then((o) => {
    setOidcState(o);
    setOidcDraft((d) => ({ ...d, issuer: o.issuer || "", client_id: o.client_id || "", allowed_domain: o.allowed_domain || "" }));
  }).catch(() => {}), []);

  async function saveOidc(patch) {
    try {
      const o = await api.setOidc({ ...oidcDraft, ...patch });
      setOidcState(o);
      setOidcDraft((d) => ({ ...d, client_secret: "" }));
      flash("SSO settings saved.");
    } catch (e) { err(e); }
  }
  async function disableOidc() {
    try { await api.deleteOidc(); await loadOidc(); flash("SSO removed."); } catch (e) { err(e); }
  }

  // --- SAML SSO ---
  const [saml, setSamlState] = useState(null);
  const [samlDraft, setSamlDraft] = useState({ idp_entity_id: "", idp_sso_url: "", idp_x509_cert: "", allowed_domain: "" });
  const loadSaml = useCallback(() => api.saml().then((s) => {
    setSamlState(s);
    setSamlDraft((d) => ({ ...d, idp_entity_id: s.idp_entity_id || "",
      idp_sso_url: s.idp_sso_url || "", allowed_domain: s.allowed_domain || "" }));
  }).catch(() => {}), []);

  async function saveSaml(patch) {
    try {
      const s = await api.setSaml({ ...samlDraft, ...patch });
      setSamlState(s); setSamlDraft((d) => ({ ...d, idp_x509_cert: "" }));
      flash("SAML settings saved.");
    } catch (e) { err(e); }
  }
  // --- SCIM provisioning ---
  const [scimToken, setScimToken] = useState("");   // plaintext, shown once after mint
  async function mintScim() {
    if (tenant?.scim_enabled &&
        !window.confirm("Rotate the SCIM token? The IdP keeps failing until it gets the new one.")) return;
    try {
      const r = await api.scimTokenMint(); setScimToken(r.token);
      onTenant?.({ ...tenant, scim_enabled: true });
    } catch (e) { err(e); }
  }
  async function revokeScim() {
    if (!window.confirm("Revoke the SCIM token? Provisioning stops immediately.")) return;
    try {
      await api.scimTokenRevoke(); setScimToken("");
      onTenant?.({ ...tenant, scim_enabled: false });
      flash("SCIM token revoked.");
    } catch (e) { err(e); }
  }

  async function disableSaml() {
    try { await api.deleteSaml(); await loadSaml(); flash("SAML removed."); } catch (e) { err(e); }
  }

  // --- MFA (TOTP) ---
  const [mfaOn, setMfaOn] = useState(!!currentUser?.mfa_enabled);
  const [enroll, setEnroll] = useState(null);        // { secret, otpauth_uri }
  const [mfaCode, setMfaCode] = useState("");
  const [recovery, setRecovery] = useState(null);    // shown once after confirm
  const [disableCode, setDisableCode] = useState("");

  async function startMfa() {
    try { setEnroll(await api.mfaSetup()); setRecovery(null); } catch (e) { err(e); }
  }
  async function confirmMfa() {
    try {
      const r = await api.mfaConfirm(mfaCode.trim());
      setRecovery(r.recovery_codes); setMfaOn(true); setEnroll(null); setMfaCode("");
      flash("Two-factor enabled.");
    } catch (e) { err(e); }
  }
  async function disableMfa() {
    try {
      const r = await api.mfaDisable(disableCode.trim());
      // Disabling ends every session, this one included; carry on with the fresh token.
      if (r.access_token) setToken(r.access_token);
      setMfaOn(false); setRecovery(null); setDisableCode("");
      flash("Two-factor disabled. Other devices have been signed out.");
    } catch (e) { err(e); }
  }

  useEffect(() => { loadUsage(); loadUps(); loadLanes(); loadJudgeKey(); loadOidc(); loadSaml(); loadDpa(); loadCatalog(); loadUpgrade(); loadBilling(); loadSinkHealth(); loadSlack(); loadGithub(); },
    [loadUsage, loadUps, loadLanes, loadJudgeKey, loadOidc, loadSaml, loadDpa, loadCatalog, loadUpgrade, loadBilling, loadSinkHealth, loadSlack]);

  async function logoutEverywhere() {
    try { await api.logoutAll(); } catch { /* ignore */ }
    onLogout?.();
  }

  return (
    <div className={`settings${readOnly ? " settings-readonly" : ""}`}>
      <div className="content-head">
        <div>
          <h1 className="page-title">Settings
            <span className={`chip ${plan === "enterprise" ? "chip-on" : "chip-off"}`}
                  style={{ marginLeft: 10, verticalAlign: "middle" }}>{planLabel} plan</span>
          </h1>
          <p className="page-sub">{readOnly
            ? "Read-only. You can review organization settings, billing, and sign-in, not change them."
            : "Organization, gateway upstreams, SSO, and usage, admin only."}
            {plan !== "enterprise" && (
              <> &nbsp;Need SSO, SIEM, or higher limits? Request an upgrade under Plan &amp; usage.</>
            )}
          </p>
        </div>
      </div>
      {readOnly && (
        <div className="panel" style={{ marginBottom: 12 }}>
          <p className="muted" style={{ margin: 0 }}>Auditor access is read-only. You can review
            findings, this page, reports and the audit log. Changes to policy, connectors,
            users and billing are refused.</p>
        </div>
      )}
      {msg && <div className={msg.ok ? "flash-ok" : "flash-err"}>{msg.text}</div>}

      <div className="settings-layout">
        <SettingsNav section={section} go={go} bodyRef={bodyRef} />

        <div className="settings-body" ref={bodyRef}>

          <Section id="plan" active={section}>

            {/* Your plan, entitlements comparison across tiers, current one highlighted */}
            {catalog && (
              <div className="panel settings-card">
                <h2>Your plan</h2>
                <p className="muted" style={{ marginTop: 0 }}>
                  You're on the <strong>{planLabel}</strong> plan.
                  {plan === "trial" && trialLeft != null && (
                    <> Every feature is unlocked for <strong>{trialLeft} more {trialLeft === 1 ? "day" : "days"}</strong>.</>
                  )}
                </p>
                {plan === "expired" && (
                  <p style={{ color: "var(--crit)", marginTop: 0 }}>
                    Your trial has ended. Capture and detection keep running, but paid features
                    can no longer be configured and limits are reduced, request an upgrade below
                    to pick a plan.
                  </p>
                )}
                {!["team", "enterprise"].includes(plan) && !billing?.subscribed && (
                  <div style={{ marginBottom: 14 }}>
                    <p className="muted" style={{ marginTop: 0 }}>
                      Team is priced by protected users, from $1,000 a month. The published
                      bands are 50–100, 100–500, and 500–2,000 protected users, then a custom
                      annual price. An assessment scopes the band, and sales quotes it.
                    </p>
                    <p style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 0 }}>
                      <a className="primary-btn slim"
                         href="mailto:sales@palivane.io?subject=AI%20Exposure%20Assessment">
                        Start an assessment →
                      </a>
                      <a className="secondary-btn slim"
                         href="mailto:sales@palivane.io?subject=Palivane%20Team">
                        Talk to sales →
                      </a>
                    </p>
                  </div>
                )}
                {billing?.enabled && billing.portal && (billing.subscribed || plan === "team") && (
                  <p style={{ marginTop: 0 }}>
                    <button className="secondary-btn slim" type="button" onClick={openPortal}>
                      Manage billing (invoices, payment method, cancel) →
                    </button>
                  </p>
                )}
                {plan !== "enterprise" && !(billing?.enabled && billing.subscribed) && (
                  upgrade && upgrade.status === "pending" ? (
                    <p className="flash-ok" style={{ marginTop: 0 }}>
                      Upgrade to <strong>{upgrade.plan === "team" ? "Team" : "Enterprise"}</strong> requested
                      {upgrade.created_at && <> on {upgrade.created_at.slice(0, 10)}</>}, we'll be in
                      touch at <strong>{upgrade.contact}</strong>. Prefer email?{" "}
                      <a href="mailto:sales@palivane.io">sales@palivane.io</a>.
                    </p>
                  ) : (
                    <form onSubmit={submitUpgrade}
                          style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "flex-end", marginBottom: 14 }}>
                      <label>Plan
                        <select value={upDraftPlan.plan}
                                onChange={(e) => setUpDraftPlan((s) => ({ ...s, plan: e.target.value }))}>
                          <option value="team">Team, by protected users</option>
                          <option value="enterprise">Enterprise, custom annual</option>
                        </select>
                      </label>
                      <label>Protected users
                        <input type="number" min="0" placeholder="optional" value={upDraftPlan.seats}
                               style={{ width: 90 }}
                               onChange={(e) => setUpDraftPlan((s) => ({ ...s, seats: e.target.value }))} />
                      </label>
                      <label style={{ flex: "1 1 220px" }}>Anything we should know?
                        <input value={upDraftPlan.note} placeholder="optional"
                               onChange={(e) => setUpDraftPlan((s) => ({ ...s, note: e.target.value }))} />
                      </label>
                      <button className="primary-btn slim" type="submit">Request upgrade</button>
                    </form>
                  )
                )}
                <div style={{ overflowX: "auto" }}>
                  <div className="table-scroll">
                    <table className="data-table plan-table">
                      <thead>
                        <tr>
                          <th>Feature</th>
                          {catalog.tiers.map((t) => (
                            <th key={t.name} className={t.name === catalog.current ? "plan-col-current" : ""}
                                style={{ whiteSpace: "nowrap" }}>
                              {t.label}{t.name === catalog.current && <span className="chip chip-on" style={{ marginLeft: 6 }}>current</span>}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        <tr>
                          <td className="muted">Users included</td>
                          {catalog.tiers.map((t) => (
                            <td key={t.name} className={t.name === catalog.current ? "plan-col-current" : ""}>
                              {t.user_quota ? t.user_quota : "Custom"}
                            </td>
                          ))}
                        </tr>
                        {catalog.features.map((f) => (
                          <tr key={f.key}>
                            <td className="muted">{f.label}</td>
                            {catalog.tiers.map((t) => (
                              <td key={t.name} className={t.name === catalog.current ? "plan-col-current" : ""}>
                                {t.includes[f.key] ? "✓" : "-"}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )}

            {/* Usage */}
            <div className="panel settings-card">
              <div className="settings-head"><h2>Gateway usage</h2>
                <button type="button" className="mini-btn" onClick={loadUsage}>refresh</button></div>
              {usage ? (
                <>
                  <div className="usage-stats">
                    <div><span className="usage-n">{usage.current_window}</span><span className="usage-l">gateway / min</span></div>
                    <div><span className="usage-n">{usage.last_24h}</span><span className="usage-l">gateway 24h</span></div>
                    <div><span className="usage-n">{usage.ingest_last_24h ?? 0}</span><span className="usage-l">sensors 24h</span></div>
                    <div><span className="usage-n">{usage.limit_per_min || "∞"}</span><span className="usage-l">gateway limit</span></div>
                  </div>
                  {Object.keys(usage.by_day || {}).length > 0 && (
                    <ul className="usage-days">
                      {Object.entries(usage.by_day).map(([d, n]) => (
                        <li key={d}><span>{d}</span><span className="usage-daycount">{n}</span></li>
                      ))}
                    </ul>
                  )}
                </>
              ) : <p className="muted">No usage yet.</p>}
            </div>

          </Section>

          {/* Organization and Policy share one form and one state: a save from either saves both. */}
          <form onSubmit={saveOrg}>

            <Section id="organization" active={section}>

              <div className="panel settings-card">
                <h2>Organization</h2>
                <div className="field-grid">

                  <label>Name<input value={org.name} onChange={setField("name")} /></label>
                  <label>LLM judge
                    <select value={org.judge} onChange={setField("judge")}>
                      <option value="inherit">{tenant?.judge_opt_in ? "Default (off)" : "Inherit (global)"}</option>
                      <option value="on">On</option>
                      <option value="off">Off (no content sent to the LLM provider)</option>
                    </select>
                  </label>
                  <label className="check">
                    <input type="checkbox" checked={org.analyst_enabled}
                           onChange={(e) => setOrgState((o) => ({ ...o, analyst_enabled: e.target.checked }))} />
                    AI analyst (off by default)
                  </label>
                  <p className="muted" style={{ marginTop: -6 }}>
                    Lets a person click Investigate on a finding to get an AI-written summary and a
                    recommended action. It sends the finding's redacted context (not the raw prompt) to
                    <strong> your own</strong> LLM provider — it runs on the key you set under
                    Gateway &amp; keys, "LLM judge, bring your own key" and has no fallback to ours, so without that key
                    Investigate stays unavailable even with this on.
                  </p>
                  {/* The old label read "redacted + encrypted per-tenant", which promised more than
                      the server necessarily does: service.py redacts, then returns the text as-is
                      unless settings.encrypt_findings is on — and that defaults OFF. An admin
                      choosing where prompt text lives has to know which of the two they are
                      getting, so the label states the part that is unconditional and the note
                      states the part that is not. */}
                  <label>Store prompt content
                    <select value={org.store_content} onChange={setField("store_content")}>
                      <option value="inherit">Inherit (global, metadata-only)</option>
                      <option value="off">Metadata only (recommended, no prompt text stored)</option>
                      <option value="on">Store full content (always redacted first)</option>
                    </select>
                  </label>
                  <p className="field-note field-wide">
                    Stored content is always redacted for secrets and PII. It is additionally
                    <strong> encrypted at rest only if the server runs with encryption enabled</strong>
                    (<code>PALIVANE_ENCRYPT_FINDINGS</code>, off by default). Confirm with whoever
                    operates your deployment before turning this on, because prompt prose cannot be
                    redacted for concepts or intellectual property the way a credential can.
                  </p>
                  <label>Evidence context
                    <select value={org.evidence_context} onChange={setField("evidence_context")}>
                      <option value="inherit">Inherit (follows prompt storage)</option>
                      <option value="off">Off (labels only)</option>
                      <option value="on">On (masked excerpt)</option>
                    </select>
                  </label>
                  <p className="field-note field-wide">
                    Lets an analyst see what a finding was about without storing the prompt: about
                    80 characters either side of each match, or the command or path of a tool call,
                    with secrets, emails, phone numbers, card and ID numbers replaced by
                    {" "}<code>«redacted»</code> markers. <strong>Names and free text are not masked</strong>,
                    so this stays off unless you choose it. Inherit follows <em>Store prompt content</em>.
                    It applies to new findings, is shown only in a finding's detail (never in alerts,
                    SIEM or the AI analyst), and is deleted with stored prompt content (after 30 days
                    unless the operator changed it).
                  </p>
                  <label>Findings retention (days, 0 = forever)
                    <input type="number" min="0" value={org.retention_days} onChange={setField("retention_days")} /></label>
                  <label>Gateway rate limit (req/min, 0 = unlimited)
                    <input type="number" min="0" value={org.rate_limit} onChange={setField("rate_limit")} /></label>
                  <label>Ingest rate limit (sensors, req/min, 0 = unlimited)
                    <input type="number" min="0" value={org.ingest_rate_limit} onChange={setField("ingest_rate_limit")} /></label>

                </div>
                <button className="primary-btn slim">Save organization</button>
              </div>

            </Section>

            <Section id="policy" active={section}>

              <div className="panel settings-card">
                <h2>Shared threat signatures</h2>
                <p className="muted" style={{ fontSize: 12 }}>When any organisation confirms a poisoned MCP tool
                   description, its digest reaches every other organisation within minutes and scores as a
                   confirmed poisoning here. Nothing identifies the reporter: a hash, a masked excerpt and a
                   count. Everyone receives the feed; contributing is opt-in.</p>
                <label className="check">
                  <input type="checkbox" checked={!!(shared?.contributing ?? tenant?.share_signatures)}
                         onChange={(e) => saveShare(e.target.checked)} />
                  Contribute our confirmed tool-poisoning findings (digests only)
                </label>
                <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>
                  {shared ? `${shared.active} active signature${shared.active === 1 ? "" : "s"} on the feed.` : "Loading…"}
                  {" "}A finding dismissed as a false positive withdraws its report.
                </p>
              </div>

              <div className="panel settings-card">
                <h2>Enforcement</h2>
                <div className="field-grid">

                  <label>Gateway mode
                    <select value={org.gateway_enforce} onChange={setField("gateway_enforce")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">Enforce (block risky calls)</option>
                      <option value="off">Monitor (record only)</option>
                    </select>
                  </label>
                  <label>Device enforcement (CLI hooks + desktop proxy)
                    <select value={org.client_enforce} onChange={setField("client_enforce")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">Enforce (block risky prompts & tool calls)</option>
                      <option value="off">Monitor (confirmed secret/PII leaks still block)</option>
                    </select>
                  </label>
                  <label>Gateway tokenization (personal data)
                    <select value={org.gateway_tokenize} onChange={setField("gateway_tokenize")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">Tokenize, the provider never sees the value</option>
                      <option value="off">Off, send as typed</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      Gateway traffic only. Personal data is replaced by a placeholder on the way to
                      the model and restored in the reply, so the model reasons over a record's shape
                      without the provider holding its contents. Scoring still runs on the original
                      text. Credentials are never tokenized, they are blocked. Pair with a Monitor
                      block severity for PII, or the confirmed-leak stop refuses the prompt before
                      tokenization can make it safe to send.
                    </span>
                  </label>
                  <label>Coaching mode (secrets / PII)
                    <select value={org.redact_mode} onChange={setField("redact_mode")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">Coach, warn + show cleaned version</option>
                      <option value="off">Block (hard stop)</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      When on, a prompt blocked <em>only</em> for a secret or PII becomes a warning that
                      shows the redacted version and points to a sanctioned tool, the user chooses.
                      Injection, source-code, and unsanctioned-destination blocks are unaffected.
                    </span>
                  </label>
                  <label>Redact on block (secrets / PII)
                    <select value={org.redact_on_block} onChange={setField("redact_on_block")}>
                      <option value="inherit">Inherit (global, default Offer)</option>
                      <option value="offer">Offer, the user can send it with those values removed</option>
                      <option value="auto">Auto, clients that cannot ask may remove them</option>
                      <option value="off">Off, the block stands</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      When a message is blocked <em>only</em> for values that can be cut out (a key, an
                      SSN, a card number), and Palivane has checked that the message would pass without
                      them, the browser extension offers "Send with these removed": the values are
                      replaced by markers in the message box, the user sees the edited text, and that is
                      what is sent. Auto also lets clients that cannot ask (the desktop proxy, coding-agent
                      hooks) remove them on their own. The block is still recorded, marked as resent
                      redacted. Injection, risky-action and policy blocks are never offered this.
                    </span>
                  </label>
                  <label>Live credentials in tool output
                    <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <input type="checkbox" checked={org.block_tool_result_secrets}
                             onChange={(e) => setOrgState((o) => ({ ...o, block_tool_result_secrets: e.target.checked }))} />
                      Block them (on by default)
                    </span>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      When a coding agent's tool returns a confirmed credential (a file read of <code>.env</code>,
                      command output), the request carrying it to the model is stopped, in monitor mode too,
                      on the gateway and Claude Inference hooks. Turn this off if your repositories keep fake
                      vendor keys in test fixtures: those results are then recorded as findings but not stopped.
                    </span>
                  </label>
                  <label>Justified proceed (Human Firewall)
                    <select value={org.self_justify} onChange={setField("self_justify")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">On, a justification unlocks the send</option>
                      <option value="off">Off, blocks are final</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      When on, a blocked user can record a business justification and send anyway.
                      The justification lands on the finding and in the audit log, so enforcement
                      teaches instead of queueing tickets. Confirmed secrets / PII stay blocked
                      regardless, those go to an admin via Request exception.
                    </span>
                  </label>
                  <label>Gateway block severity
                    <select value={org.gateway_block_severity} onChange={setField("gateway_block_severity")}>
                      <option value="">Inherit (global)</option>
                      {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </label>
                  <label>MCP block severity
                    <select value={org.mcp_block_severity} onChange={setField("mcp_block_severity")}>
                      <option value="">Inherit (global)</option>
                      {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </label>
                  <label>Ask before risky tool calls (CLI hooks)
                    <select value={org.ask_on_warn} onChange={setField("ask_on_warn")}>
                      <option value="inherit">Inherit (global)</option>
                      <option value="on">On, the developer approves them first</option>
                      <option value="off">Off, they run and are recorded</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      Claude Code, Cursor, Gemini CLI (0.36+) and Copilot CLI, for developers in
                      Enforce (the org stance or a per-user override). A tool call that is flagged
                      (suspicious or higher) but scores below the MCP block severity stops for the
                      developer's approval, with the reason, instead of running silently. Blocks stay
                      blocks. Codex has no ask, so there it runs. Prompts can't ask, and in an
                      unattended run (claude -p) nobody can answer, so the call is denied.
                      {org.ask_on_warn !== "off" && " " + askBandNote(org.mcp_block_severity)}
                    </span>
                  </label>
                  <label>If nobody approves in time
                    <select value={org.approval_timeout_action} onChange={setField("approval_timeout_action")}>
                      <option value="deny">Deny the action (default)</option>
                      <option value="allow">Allow the action</option>
                    </select>
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      High-impact actions the rules below name are held for a named approver,
                      who gets Approve and Deny in Slack. The agent is told to retry; the same
                      call runs once they approve. Hooks cannot wait for a person, so the hold
                      returns immediately.
                    </span>
                  </label>
                  <label>Approval timeout (seconds)
                    <input type="number" min="60" max="86400" value={org.approval_timeout}
                           onChange={setField("approval_timeout")} />
                  </label>
                  <label>How long an approval lasts (seconds)
                    <input type="number" min="60" max="3600" value={org.approval_grant}
                           onChange={setField("approval_grant")} />
                  </label>
                  <label className="field-wide">Inside the org (domains; a send to these is not “outside”)
                    <input placeholder="acme.com, github.acme.com"
                           value={org.approval_domains} onChange={setField("approval_domains")} />
                  </label>
                  <label className="field-wide">Actions that need a person, one <code>match approver@email</code> per line
                    <textarea rows={4} placeholder={"deploy sre@acme.com\ndelete sre@acme.com\nexternal_send security@acme.com\ncommand:gh pr merge* lead@acme.com\ntool:send_email security@acme.com"}
                              value={org.approval_rules} onChange={setField("approval_rules")} />
                    <span className="muted" style={{ fontSize: 11.5, marginTop: 3 }}>
                      <code>deploy</code>, <code>delete</code> and <code>external_send</code> are the built-in
                      kinds (kubectl apply, rm -rf, terraform destroy, curl that posts data off the
                      org’s domains, and the like). <code>tool:</code> and <code>command:</code> are globs.
                      Empty means nothing is held. The approver is matched by their Slack email.
                    </span>
                  </label>
                  <label>CI scan block severity
                    <select value={org.ci_block_severity} onChange={setField("ci_block_severity")}>
                      <option value="">Inherit (critical)</option>
                      {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                  </label>

                </div>
                <p className="muted" style={{ margin: "0 0 12px", fontSize: 12 }}>Block severity is the lowest
                   verdict that blocks (lower = stricter). Empty = inherit the global env default.</p>
                <button className="primary-btn slim">Save policy</button>
              </div>

              <div className="panel settings-card">
                <h2>Rules &amp; allowlists</h2>
                <div className="field-grid">

                  <label className="field-wide">Sanctioned AI tools (comma-separated hosts; empty = inherit)
                    <input placeholder="chatgpt.com, claude.ai"
                           value={org.sanctioned_ai_tools} onChange={setField("sanctioned_ai_tools")} /></label>
                  <label className="field-wide">Per-tool or per-site suppressions (tool-or-host:category;...)
                    <input placeholder="claude-code:source_code_leak;claude.ai:source_code_leak"
                           value={org.tool_suppress} onChange={setField("tool_suppress")} /></label>
                  <label className="field-wide">Custom PII / confidential patterns (one <code>label=regex</code> per line)
                    <textarea rows={3} placeholder={"Customer ID=CUST-\\d{8}\nMRN=MRN\\d{7}\nProject codename=(Bluebird|Falcon)"}
                              value={org.custom_pii_patterns} onChange={setField("custom_pii_patterns")} /></label>
                  <PatternBuilder onAdd={(line) => setOrgState((o) => ({
                    ...o, custom_pii_patterns: (o.custom_pii_patterns || "").trim()
                      ? `${o.custom_pii_patterns.trim()}\n${line}` : line }))} />
                  <label className="field-wide">Need-to-know rules (oversharing), one <code>restricted = allowed-group</code> per line
                    <textarea rows={3} placeholder={"confidential_data = *@acme.com\npii_exposure = *@hr.acme.com\nkw:salary = *@hr.acme.com,*@exec.acme.com"}
                              value={org.oversharing_rules} onChange={setField("oversharing_rules")} /></label>

                  <label className="field-wide">Approved MCP servers (comma-separated hosts; empty = don't flag)
                    <input placeholder="mcp.githubcopilot.com, mcp.acme.com"
                           value={org.mcp_allowed_servers} onChange={setField("mcp_allowed_servers")} /></label>
                  <label className="field-wide">Approved IDE extensions (allowlist; empty = allow all)
                    <input placeholder="ms-python.python, esbenp.prettier-vscode"
                           value={org.ide_ext_allowed} onChange={setField("ide_ext_allowed")} /></label>
                  <label className="field-wide">Blocked IDE extensions (denylist)
                    <input placeholder="publisher.badext"
                           value={org.ide_ext_denylist} onChange={setField("ide_ext_denylist")} /></label>
                  <label className="field-wide">Blocked dependencies (denylist)
                    <input placeholder="crossenv, colourama"
                           value={org.dep_denylist} onChange={setField("dep_denylist")} /></label>

                </div>
                <p className="muted" style={{ margin: "0 0 12px", fontSize: 12 }}>Supply-chain lists apply to
                   the CI scans (<code>/api/scan/ide-extensions</code>, <code>/api/scan/deps</code>) and the
                   MDM policy pack. Suppressions drop a category for a named capture tool or for a
                   destination host (<code>claude.ai:source_code_leak</code>). Empty = inherit the
                   global default.</p>
                <button className="primary-btn slim">Save policy</button>
              </div>

            </Section>

          </form>

          <Section id="integrations" active={section}>

            {/* Alerts & integrations */}
            <div className="panel settings-card">
              <h2>Alerts &amp; integrations</h2>
              <PlanLock need="alerts" />
              <div className="field-grid">
                <label className="field-wide">Webhook URL (Slack-compatible (posts findings) {alertCfg.webhookSet && <span className="muted">(set) leave blank to keep)</span>}
                  <input type="password" placeholder={alertCfg.webhookSet ? "••••••••" : "https://hooks.slack.com/services/..."}
                         value={alertCfg.webhook} onChange={(e) => setAlertCfg((a) => ({ ...a, webhook: e.target.value }))} /></label>
                <label>Alert on severity ≥
                  <select value={alertCfg.min} onChange={(e) => setAlertCfg((a) => ({ ...a, min: e.target.value }))}>
                    <option value="low">low</option>
                    <option value="suspicious">suspicious</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select></label>
                <label>Delivery
                  <select value={alertCfg.digest} onChange={(e) => setAlertCfg((a) => ({ ...a, digest: e.target.value }))}>
                    <option value="off">real-time (every finding)</option>
                    <option value="hourly">hourly digest</option>
                    <option value="daily">daily digest</option>
                  </select></label>
                <label style={{ alignSelf: "end" }}>
                  <input type="checkbox" checked={alertCfg.weekly}
                         onChange={(e) => setAlertCfg((a) => ({ ...a, weekly: e.target.checked }))} />
                  {" "}Weekly report email to admins
                </label>
              </div>
              <div className="form-row" style={{ gap: 10 }}>
                <button type="button" className="primary-btn slim" onClick={saveAlerts}>Save alerts</button>
                <button type="button" className="mini-btn" onClick={testAlert}>Send test</button>
                <button type="button" className="mini-btn" onClick={exportFindings}>Export findings (JSONL)</button>
              </div>
              <OutboxLine sink="alert" label="Alert queue" />
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>In digest mode, alertable
                 findings are batched into a rollup on the chosen cadence, <strong>critical findings
                 still fire in real time</strong>. The weekly report covers findings by severity, new AI
                 tools, the most-flagged actors, how often the findings your team reviewed were right
                 (and which checks to tune), and allowlist entries about to lapse. Findings export is
                 for SIEM ingest. Real-time alerts are written to a durable queue and retried; a down
                 webhook never blocks capture, and a restart does not drop what was queued.</p>
            </div>

            {/* SIEM forwarding */}
            <div className="panel settings-card">
              <h2>SIEM forwarding</h2>
              <PlanLock need="siem" />
              <p className="muted" style={{ fontSize: 12 }}>Stream findings to your SIEM in real time
                 (complements the pull-based JSONL export above). Vendor-neutral, point it at any
                 HTTP collector.</p>
              <div className="field-grid">
                <label className="field-wide">Collector URL {siemCfg.urlSet && <span className="muted">(set to {siemCfg.urlHost || "a URL"}, leave blank to keep)</span>}
                  <input type="password" placeholder={siemCfg.urlSet ? "••••••••" : "https://http-inputs.splunkcloud.com/services/collector"}
                         value={siemCfg.url} onChange={(e) => setSiemCfg((s) => ({ ...s, url: e.target.value }))} /></label>
                <label className="field-wide">Token {siemCfg.tokenSet && <span className="muted">(set, leave blank to keep)</span>}
                  <input type="password" placeholder={siemCfg.tokenSet ? "••••••••" : "HEC / bearer token"}
                         value={siemCfg.token} onChange={(e) => setSiemCfg((s) => ({ ...s, token: e.target.value }))} /></label>
                <label>Format
                  <select value={siemCfg.format} onChange={(e) => setSiemCfg((s) => ({ ...s, format: e.target.value }))}>
                    <option value="json">JSON (generic / Sentinel / Elastic)</option>
                    <option value="splunk_hec">Splunk HEC</option>
                    <option value="cef">CEF (syslog)</option>
                  </select></label>
                <label>Forward severity ≥
                  <select value={siemCfg.min} onChange={(e) => setSiemCfg((s) => ({ ...s, min: e.target.value }))}>
                    <option value="low">low</option>
                    <option value="suspicious">suspicious</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </select></label>
              </div>
              <div className="form-row" style={{ gap: 10 }}>
                <button type="button" className="primary-btn slim" onClick={() => saveSiem()}>Save SIEM</button>
                {siemCfg.urlSet && <button type="button" className="mini-btn"
                                            onClick={() => window.confirm("Stop forwarding findings to the SIEM?") && saveSiem(true)}>Remove</button>}
                <button type="button" className="mini-btn" onClick={testSiem}>Send test event</button>
              </div>
              <SinkHealth sink="siem_http" />
              <OutboxLine />
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>The queue is shared across
                 every API instance and survives a restart. Backlog is events waiting or in flight.
                 Failures are events that exhausted retries and were dead-lettered. The delivery-health
                 line above counts only what this process has attempted since it started.</p>
              <OutboxLine sink="siem_http" label="SIEM queue" />
              <OutboxLine sink="siem_s3" label="S3 queue" />
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Pushes each finding at/above
                 the threshold as it's captured. The push is queued, retried, and SSRF-guarded, so a
                 down collector never blocks capture. Internal/private endpoints are blocked, use a reachable collector.
                 Events arrive with the Splunk sourcetype <code>palivane:finding</code>, which also
                 sets the S3 object path below.</p>
            </div>

            {/* Ticketing */}
            <div className="panel settings-card">
              <h2>Tickets: Jira / ServiceNow</h2>
              <PlanLock need="alerts" />
              <p className="muted" style={{ fontSize: 12 }}>One click on an exposure or a containment
                 creates the ticket in your own tracker, with the facts a responder needs and a link
                 back here. Never the matched values. One ticket per row; the link shows afterwards.</p>
              <div className="field-grid">
                <label>Tracker
                  <select value={ticketCfg.kind} onChange={(e) => setTicketCfg((s) => ({ ...s, kind: e.target.value }))}>
                    <option value="">Off</option>
                    <option value="jira">Jira Cloud</option>
                    <option value="servicenow">ServiceNow</option>
                  </select></label>
                <label>{ticketCfg.kind === "servicenow" ? "Table" : "Project key"}
                  <input placeholder={ticketCfg.kind === "servicenow" ? "incident" : "SEC"} value={ticketCfg.project}
                         onChange={(e) => setTicketCfg((s) => ({ ...s, project: e.target.value }))} /></label>
                <label className="field-wide">Instance URL {ticketCfg.urlHost && <span className="muted">(set to {ticketCfg.urlHost}, leave blank to keep)</span>}
                  <input placeholder={ticketCfg.kind === "servicenow" ? "https://acme.service-now.com" : "https://acme.atlassian.net"}
                         value={ticketCfg.url} onChange={(e) => setTicketCfg((s) => ({ ...s, url: e.target.value }))} /></label>
                <label>{ticketCfg.kind === "servicenow" ? "User" : "Account email"}
                  <input value={ticketCfg.user} onChange={(e) => setTicketCfg((s) => ({ ...s, user: e.target.value }))} /></label>
                <label>{ticketCfg.kind === "servicenow" ? "Password" : "API token"} {ticketCfg.tokenSet && <span className="muted">(set, leave blank to keep)</span>}
                  <input type="password" placeholder={ticketCfg.tokenSet ? "••••••••" : ""} value={ticketCfg.token}
                         onChange={(e) => setTicketCfg((s) => ({ ...s, token: e.target.value }))} /></label>
                {ticketCfg.kind !== "servicenow" && (
                  <label>Issue type
                    <input placeholder="Task" value={ticketCfg.issueType}
                           onChange={(e) => setTicketCfg((s) => ({ ...s, issueType: e.target.value }))} /></label>
                )}
              </div>
              <div className="form-row" style={{ gap: 10 }}>
                <button type="button" className="primary-btn slim" onClick={() => saveTickets()}>Save ticketing</button>
                {tenant?.ticket_kind && <button type="button" className="mini-btn"
                                               onClick={() => window.confirm("Switch ticketing off? The credential is dropped.") && saveTickets(true)}>Switch off</button>}
                <button type="button" className="mini-btn" onClick={testTickets}>Test connection</button>
              </div>
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Jira: an Atlassian API token for the
                 account email; issues land in the project key with the issue type (default Task).
                 ServiceNow: a user with write on the table (default <code>incident</code>). The credential
                 is sealed at rest and only ever sent to the instance URL; internal hosts are refused.
                 Resolving or closing the ticket triages the finding and closes the exposure. Closing
                 the exposure, reviewing the finding, or releasing a containment resolves the ticket.
                 Closing a containment's ticket does not lift the containment. Status is polled every
                 few minutes when a webhook cannot reach Palivane.</p>
              {ticketHooks?.configured && (
                <div className="field-grid" style={{ marginTop: 10 }}>
                  <label className="field-wide">{ticketCfg.kind === "servicenow" ? "ServiceNow" : "Jira"} webhook URL
                    <input readOnly value={(ticketCfg.kind === "servicenow" ? ticketHooks.servicenow : ticketHooks.jira) || ""}
                           onFocus={(e) => e.target.select()} /></label>
                  <div>
                    <button type="button" className="mini-btn" onClick={async () => {
                      try {
                        const t = await api.rotateTicketWebhooks();
                        setTicketHooks(t);
                        flash("Webhook URL rotated. The previous one no longer works.");
                      } catch (e) { err(e); }
                    }}>Rotate webhook URL</button>
                  </div>
                </div>
              )}
            </div>

            {/* Anthropic Inference hooks */}
            <div className="panel settings-card">
              <h2>Anthropic Inference hooks</h2>
              <PlanLock need="inference_hooks" />
              <p className="muted" style={{ fontSize: 12 }}>For Claude Enterprise. Anthropic sends
                 each prompt, and each set of tool calls, to Palivane before Claude runs it, across
                 claude.ai, Cowork (local and cloud), Claude Code, Claude in Chrome and Claude for
                 Microsoft 365. Nothing to install on devices. Set it up in claude.ai under
                 Organization settings → Inference hooks.</p>
              <div className="field-grid">
                <label className="field-wide">1. Endpoint URL (paste into Anthropic)
                  <input readOnly value={ihEndpoint} onFocus={(e) => e.target.select()} /></label>
                <label className="field-wide">2. Custom request header (add in Anthropic)
                  {ihKey
                    ? <input readOnly value={`X-Palivane-Token: ${ihKey}`} onFocus={(e) => e.target.select()} />
                    : <span><button type="button" className="mini-btn" onClick={createIhKey}>Create header key</button>
                        <span className="muted" style={{ fontSize: 12 }}> shown once; copy it now</span></span>}
                </label>
                <label className="field-wide">3. Signing secret {tenant?.inference_hook_secret_set
                    && <span className="muted">(set{tenant?.inference_hook_prev_secret_set ? ", previous kept for rotation" : ""}, paste a new one to rotate)</span>}
                  <input type="password" placeholder={tenant?.inference_hook_secret_set ? "••••••••" : "whsec_…"}
                         value={ihSecret} onChange={(e) => setIhSecret(e.target.value)} /></label>
              </div>
              <div className="form-row" style={{ gap: 10 }}>
                <button type="button" className="primary-btn slim" disabled={!ihSecret.trim()}
                        onClick={() => saveIhSecret(ihSecret.trim())}>Save secret</button>
                {tenant?.inference_hook_secret_set
                  && <button type="button" className="mini-btn" onClick={() => saveIhSecret("")}>Clear secrets</button>}
              </div>
              {(tenant?.inference_hook_sig_failures || 0) > 0 && (
                <p className="error" style={{ marginTop: 8, fontSize: 12 }}>
                  {tenant.inference_hook_sig_failures} request(s) failed the signature check, most
                  recently {new Date(tenant.inference_hook_last_sig_failure).toLocaleString()}. Check
                  that the secret here matches the one Anthropic shows.</p>
              )}
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>A confirmed secret or
                 personal-data leak is denied in any mode. Other blocks are denied only when
                 Enforcement is on, the same rule as the CLI hooks and proxy. Run Anthropic's
                 shadow mode first: denials show in Findings without stopping anyone. Activity
                 shows in Fleet as the <code>inference-hooks</code> sensor.</p>
            </div>

            {/* SIEM S3 / data-lake delivery */}
            <div className="panel settings-card">
              <h2>S3 / data-lake delivery</h2>
              <PlanLock need="s3_delivery" />
              <p className="muted" style={{ fontSize: 12 }}>Independent of the HTTP push above, write
                 each finding as a JSON object to an S3 bucket for a <strong>Panther S3 log source</strong>,
                 Athena, or Snowflake. Uses the <strong>same severity threshold</strong> as SIEM forwarding.</p>
              <div className="field-grid">
                <label className="field-wide">Bucket
                  <input placeholder="my-palivane-logs"
                         value={s3Cfg.bucket} onChange={(e) => setS3Cfg((s) => ({ ...s, bucket: e.target.value }))} /></label>
                <label>Prefix (optional)
                  <input placeholder="acme/"
                         value={s3Cfg.prefix} onChange={(e) => setS3Cfg((s) => ({ ...s, prefix: e.target.value }))} /></label>
                <label>Region
                  <input placeholder="us-east-1"
                         value={s3Cfg.region} onChange={(e) => setS3Cfg((s) => ({ ...s, region: e.target.value }))} /></label>
                <label>AWS access key ID {s3Cfg.configured && <span className="muted">(set, leave blank to keep)</span>}
                  <input placeholder={s3Cfg.configured ? "••••••••" : "AKIA..."}
                         value={s3Cfg.keyId} onChange={(e) => setS3Cfg((s) => ({ ...s, keyId: e.target.value }))} /></label>
                <label>AWS secret access key {s3Cfg.configured && <span className="muted">(set, leave blank to keep)</span>}
                  <input type="password" placeholder={s3Cfg.configured ? "••••••••" : "secret"}
                         value={s3Cfg.secret} onChange={(e) => setS3Cfg((s) => ({ ...s, secret: e.target.value }))} /></label>
              </div>
              <div className="settings-sub" style={{ marginTop: 12 }}>
                <h3 style={{ margin: "0 0 6px" }}>Raw event archive</h3>
                <p className="muted" style={{ fontSize: 12 }}>Beyond findings: archive <strong>every
                   captured event</strong> (benign included) to the same bucket as NDJSON micro-batches
                   under <code>&lt;prefix&gt;/palivane/events/YYYY/MM/DD/HH/...ndjson</code>
                   a complete, hour-partitioned capture record for Athena / Panther / Snowflake.</p>
                <label style={{ fontSize: 13, display: "block" }}>
                  <input type="checkbox" checked={s3Cfg.archive}
                         onChange={(e) => setS3Cfg((s) => ({ ...s, archive: e.target.checked }))} /> archive all events
                </label>
                {s3Cfg.archive && (
                  <label style={{ fontSize: 13, display: "block" }}>
                    <input type="checkbox" checked={s3Cfg.archiveRaw}
                           onChange={(e) => setS3Cfg((s) => ({ ...s, archiveRaw: e.target.checked }))} /> include
                    unredacted content (default: secrets/PII are masked, as in stored findings)
                  </label>
                )}
              </div>
              <div className="form-row" style={{ gap: 10 }}>
                <button type="button" className="primary-btn slim" onClick={saveS3}>Save S3 delivery</button>
                <button type="button" className="mini-btn" onClick={testS3}>Write test object</button>
                {s3Cfg.archive && <button type="button" className="mini-btn" onClick={testArchive}>Write test event</button>}
              </div>
              <SinkHealth sink="siem_s3" label="Findings delivery" />
              <OutboxLine sink="siem_s3" label="S3 queue" />
              {s3Cfg.archive && <SinkHealth sink="archive_s3" label="Event archive" />}
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Findings are written under
                 <code> &lt;prefix&gt;/palivane/findings/YYYY/MM/DD/...json</code> (path follows the
                 same brand key). Your credentials are stored write-only and encrypted. Grant
                 the key <code>s3:PutObject</code> on the bucket only.</p>
            </div>

            {/* Slack scanning */}
            <div className="panel settings-card">
              <h2>Slack scanning</h2>
              <p className="muted" style={{ fontSize: 12 }}>Scan Slack message content for PII, PHI, and
                 secrets, the same detection engine as every other plane, on the <code>collab</code>
                 surface. Slack AI, bots, and MCP servers can read whatever sits in your channels;
                 this finds the regulated data before an AI rollout indexes it.</p>
              {slackConns.map((c) => (
                <div key={c.id} className="form-row" style={{ gap: 10, alignItems: "center" }}>
                  <span><strong>{c.label || "workspace"}</strong>{" "}
                    <span className="muted" style={{ fontSize: 12 }}>
                      {c.last_sync_at ? `last scan ${c.last_sync_at.slice(0, 16).replace("T", " ")}` : "never scanned"}
                      {c.last_sync_status === "error" && ", last scan failed"}
                    </span></span>
                  <button type="button" className="mini-btn" onClick={() => syncSlack(c.id)}>Scan now</button>
                </div>
              ))}
              {slackConns.map((c) => (
                <div key={`rm-${c.id}`} style={{ marginTop: 10 }}>
                  <div className="muted" style={{ fontSize: 12, marginBottom: 2 }}>
                    When a message in <strong>{c.label || "this workspace"}</strong> is flagged at
                    high or critical (each action is written to the audit log):</div>
                  <div className="form-row" style={{ gap: 8, fontSize: 12, alignItems: "center" }}>
                    <span>Alert channel</span>
                    <input placeholder="#security-alerts" autoComplete="off" style={{ width: 200 }}
                           value={slackAlertDraft[c.id] ?? (c.options?.alert_channel || "")}
                           onChange={(e) => setSlackAlertDraft((d) => ({ ...d, [c.id]: e.target.value }))} />
                    <button type="button" className="mini-btn"
                            disabled={(slackAlertDraft[c.id] ?? null) === null}
                            onClick={() => setSlackAlertChannel(c.id, slackAlertDraft[c.id] || "")}>Save</button>
                    <span className="muted">the bot posts each confirmed leak here with Redact, Delete,
                      Notify sender and Dismiss buttons for Palivane admins. Empty turns it off.</span>
                  </div>
                  <label className="form-row" style={{ gap: 8, alignItems: "flex-start" }}>
                    <input type="checkbox" checked={!!c.options?.notify_sender}
                           onChange={(e) => setSlackAction(c.id, "notify_sender", e.target.checked)} />
                    <span style={{ fontSize: 12 }}>Notify the sender{" "}
                      <span className="muted">a private message from the Palivane bot naming what was
                      found (never the value) and what happened to their message.</span></span>
                  </label>
                  {can("remediation") && (<>
                    <label className="form-row" style={{ gap: 8, alignItems: "flex-start" }}>
                      <input type="checkbox" checked={!!c.options?.redact}
                             onChange={(e) => setSlackAction(c.id, "redact", e.target.checked)} />
                      <span style={{ fontSize: 12 }}>Redact the values{" "}
                        <span className="muted">replaces them with «redacted», keeps the rest of the
                        message. Enterprise Grid only: Slack allows editing another person's message
                        solely through its Discovery API, so this needs your org's Discovery API
                        connected to Palivane (set up with us). Without it, redaction is recorded as
                        not possible and deletion is the fallback.</span></span>
                    </label>
                    <label className="form-row" style={{ gap: 8, alignItems: "flex-start" }}>
                      <input type="checkbox" checked={!!c.options?.remediate}
                             onChange={(e) => setSlackAction(c.id, "remediate", e.target.checked)} />
                      <span style={{ fontSize: 12 }}>Delete the message{" "}
                        <span className="muted">works on every Slack plan.</span></span>
                    </label>
                    {c.options?.remediate && (
                      <div className="form-row" style={{ gap: 8, fontSize: 12 }}>
                        {c.options?.admin_token ? (
                          <span className="muted">Workspace-admin token saved.{" "}
                            <button type="button" className="mini-btn"
                                    onClick={() => setSlackAdminToken(c.id, "")}>Remove</button></span>
                        ) : (<>
                          <input type="password" placeholder="Workspace-admin user token (xoxp-…)"
                                 autoComplete="off" value={slackAdminDraft[c.id] || ""}
                                 onChange={(e) => setSlackAdminDraft((d) => ({ ...d, [c.id]: e.target.value }))}
                                 style={{ minWidth: 280 }} />
                          <button type="button" className="mini-btn" disabled={!slackAdminDraft[c.id]}
                                  onClick={() => setSlackAdminToken(c.id, slackAdminDraft[c.id])}>Save</button>
                          <span className="muted">needed to delete: the bot cannot remove anyone else's
                            message.</span>
                        </>)}
                      </div>
                    )}
                  </>)}
                </div>
              ))}
              {slackConns.map((c) => (
                <label key={`aj-${c.id}`} className="form-row" style={{ gap: 8, marginTop: 6,
                                                                        alignItems: "flex-start" }}>
                  <input type="checkbox" checked={!!c.options?.auto_join}
                         onChange={(e) => setSlackAutoJoin(c.id, e.target.checked)} />
                  <span style={{ fontSize: 12 }}>Scan every public channel in{" "}
                    <strong>{c.label || "this workspace"}</strong>{" "}
                    <span className="muted">joins the ones it is not in, which posts a visible
                    "joined the channel" line in each. Private channels and DMs still need an
                    invite.</span></span>
                </label>
              ))}
              {slackApp && (
                <div className="form-row" style={{ gap: 10, marginTop: slackConns.length ? 8 : 0 }}>
                  <button type="button" className={slackConns.length ? "mini-btn" : "primary-btn slim"}
                          onClick={addToSlack}>
                    {slackConns.length ? "Add another workspace" : "Add to Slack"}</button>
                </div>
              )}
              {slackApp === false && !slackConns.length && (
                <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>One-click install is not
                   available on this deployment. Create a Slack app in your own workspace with the
                   read scopes below, then add its bot token here as a <code>slack_messages</code>
                   connector. <a href="/docs/slack-scanning" target="_blank"
                   rel="noreferrer">Step by step →</a></p>
              )}
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Read-only scopes
                 (<code>channels:read</code>, <code>groups:read</code>, <code>channels:history</code>,
                 <code>groups:history</code>, <code>users:read</code>, <code>users:read.email</code>,
                 <code>files:read</code>, plus <code>channels:join</code> for the option above);
                 the bot never posts, edits, or deletes. Every scan pulls messages since the last
                 cursor (first scan looks back 7 days) and reads attachments: text, PDFs, and
                 Word/Excel/PowerPoint documents, plus screenshots when OCR is enabled on the
                 deployment. What nothing can open (pre-2007 Office, encrypted PDFs, images with
                 OCR off) is reported as skipped rather than counted clean. Findings land under the <code>collab</code> surface with alerts and
                 SIEM export as usual. Deployments that set the Slack app's signing secret also
                 receive messages in real time (Events API), the moment they are sent, with the
                 scheduled pull as the safety net. Detection only: Slack permits no pre-delivery
                 block, and no edit of another person's message, outside Enterprise Grid's
                 Discovery API.
                 <a href="/docs/slack-scanning" target="_blank" rel="noreferrer"> Full setup →</a></p>
            </div>

            {/* GitHub secret scanning */}
            <div className="panel settings-card">
              <h2>GitHub secret scanning
                {ghConns.length > 0 && <span className="chip chip-on">{ghConns.length} connected</span>}</h2>
              <p className="muted">Palivane reads your repositories with a read-only token and reports
                credentials committed to them: in the code as it is now, and in the added lines of every
                commit from the last 90 days (it re-scans on the interval you set, and a repository with
                no new push costs nothing), so a key that was committed and then deleted still shows
                up (it is in git history until it is rotated). Only the repository, path, line, commit
                and a masked preview are stored, never the secret or the surrounding code.</p>
              {ghConns.map((c) => (
                <div key={c.id} className="form-row" style={{ display: "flex", gap: 12, alignItems: "center", marginTop: 6 }}>
                  <strong>{c.label}</strong>
                  <span className="muted" style={{ fontSize: 12, flex: 1 }}>
                    {c.last_sync_at
                      ? `${c.last_sync_status === "ok" ? "last scan" : "last scan failed"} ${new Date(c.last_sync_at + "Z").toLocaleString()}`
                      : "not scanned yet"}
                    {c.last_sync_status === "error" && c.last_sync_detail ? `: ${c.last_sync_detail}` : ""}
                    {c.last_sync_status === "ok" ? githubScanNotes(c.last_sync_detail) : ""}
                  </span>
                  <button type="button" className="mini-btn" disabled={ghBusy === `scan-${c.id}`}
                          onClick={() => scanGithub(c.id)}>{ghBusy === `scan-${c.id}` ? "Scanning…" : "Scan now"}</button>
                  <button type="button" className="mini-btn" onClick={() => enableGithubHook(c.id)}>
                    {c.options?.webhook_secret ? "New webhook secret" : "Real-time pushes"}</button>
                  {c.options?.webhook_secret && (
                    <button type="button" className="mini-btn" onClick={() => disableGithubHook(c.id)}>Turn off</button>)}
                  <button type="button" className="mini-btn" onClick={() => removeGithub(c.id)}>Remove</button>
                </div>
              ))}
              {ghConns.filter((c) => c.options?.webhook_secret).map((c) => (
                <p key={`rt-${c.id}`} className="muted" style={{ fontSize: 12, margin: "2px 0 0" }}>
                  <span className="chip chip-on">real-time on</span> {c.label}: pushes are scanned within seconds;
                  the scheduled scan stays as the safety net.</p>
              ))}
              {ghHook && (
                <div className="panel" style={{ marginTop: 10, padding: 14 }}>
                  <strong>Add this webhook in GitHub</strong>
                  <p className="muted" style={{ fontSize: 12, margin: "6px 0" }}>Organization (or repository) settings,
                    Webhooks, Add webhook. Content type <code>application/json</code>, and under events choose
                    <em> Just the push event</em>. The secret is shown only now: copy it before closing this.</p>
                  <div style={{ display: "grid", gap: 6, fontSize: 12 }}>
                    <label>Payload URL <input readOnly value={ghHook.url} style={{ width: "100%" }}
                                              onFocus={(e) => e.target.select()} /></label>
                    <label>Secret <input readOnly value={ghHook.secret} style={{ width: "100%" }}
                                         onFocus={(e) => e.target.select()} /></label>
                  </div>
                  <button type="button" className="mini-btn" style={{ marginTop: 8 }}
                          onClick={() => setGhHook(null)}>I have added it</button>
                </div>
              )}
              <form onSubmit={addGithub} style={{ marginTop: ghConns.length ? 14 : 8 }}>
                <div className="form-row" style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                  <input type="password" autoComplete="off" placeholder="Fine-grained token (read-only)"
                         value={ghDraft.token} style={{ flex: "2 1 260px", minWidth: 0 }}
                         onChange={(e) => setGhDraft((d) => ({ ...d, token: e.target.value }))} />
                  <input placeholder="Organization (empty = everything the token sees)" value={ghDraft.org}
                         style={{ flex: "2 1 260px", minWidth: 0 }}
                         onChange={(e) => setGhDraft((d) => ({ ...d, org: e.target.value }))} />
                </div>
                <div className="form-row" style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 8, alignItems: "center" }}>
                  <input placeholder="Skip repositories (comma-separated names or globs)" value={ghDraft.exclude}
                         style={{ flex: "2 1 260px", minWidth: 0 }}
                         onChange={(e) => setGhDraft((d) => ({ ...d, exclude: e.target.value }))} />
                  <input type="number" min="0" max="365" value={ghDraft.history_days} style={{ width: 130 }}
                         title="How many days of commit history to read for secrets that were committed and removed"
                         onChange={(e) => setGhDraft((d) => ({ ...d, history_days: e.target.value }))} />
                  <span className="muted" style={{ fontSize: 12, alignSelf: "center" }}>days of history</span>
                </div>
                <div className="form-row" style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 8 }}>
                  <input placeholder="Skip paths in every repository (e.g. fixtures/, **/testdata/**, docs/**, *.md)"
                         value={ghDraft.exclude_paths} style={{ flex: "1 1 100%", minWidth: 0 }}
                         title="Read like a .gitignore. Skipped files are not fetched, so this also saves GitHub calls."
                         onChange={(e) => setGhDraft((d) => ({ ...d, exclude_paths: e.target.value }))} />
                </div>
                <div className="form-row" style={{ display: "flex", gap: 10, flexWrap: "wrap", marginTop: 8, alignItems: "center" }}>
                  <span className="muted" style={{ fontSize: 12 }}>Scan every</span>
                  <input type="number" min="5" max="1440" value={ghDraft.scan_every_minutes} style={{ width: 100 }}
                         title="Minutes between scans (5 to 1440). A repository with no new push costs no GitHub calls."
                         onChange={(e) => setGhDraft((d) => ({ ...d, scan_every_minutes: e.target.value }))} />
                  <span className="muted" style={{ fontSize: 12 }}>minutes</span>
                  <select value={ghDraft.branches} style={{ flex: "1 1 220px" }}
                          title="Most leaks start on a feature branch, before anything merges"
                          onChange={(e) => setGhDraft((d) => ({ ...d, branches: e.target.value }))}>
                    <option value="default">Default branch only</option>
                    <option value="all">All branches (finds keys pushed before they merge)</option>
                  </select>
                  <button type="submit" className="primary-btn slim" disabled={!ghDraft.token.trim() || ghBusy === "save"}>
                    {ghConns.length ? "Add organization" : "Connect GitHub"}</button>
                </div>
              </form>
              <p className="muted" style={{ marginTop: 8, fontSize: 12 }}>Create a fine-grained personal
                access token (or GitHub App installation token) with <code>Contents: Read</code> and
                <code> Metadata: Read</code> on the repositories to cover. Palivane only ever makes GET
                requests. Generic matches in source files (a variable called token) and development connection
                strings (localhost, a placeholder password) are ignored; a vendor-format key is reported
                wherever it is. Use "Skip paths" for fixtures and corpora you keep on purpose. It spends most of GitHub's hourly quota on a scan and never runs it out; by default only the
                default branch is read, and "all branches" also reads the commits on every other branch that
                are not on it yet. Pattern matches in test, fixture, docs and
                vendored paths are ignored unless they are a distinctive vendor key. Findings land under
                the <code>secrets</code> surface with alerts and SIEM export as usual.</p>
            </div>

          </Section>

          <Section id="gateway" active={section}>

            {/* Upstreams */}
            <div className="panel settings-card">
              <h2>Gateway upstreams</h2>
              <p className="muted">Each org forwards allowed gateway calls with its own provider key
                (stored encrypted). Leave blank to use the global default.</p>
              {ups.map((u) => {
                const d = upDraft[u.provider] || {};
                return (
                  <div key={u.provider} className="upstream-row">
                    <div className="upstream-name">{PROVIDERS[u.provider]}
                      <span className={`chip ${u.effective === "tenant" ? "chip-on" : "chip-off"}`}>
                        {u.effective === "tenant" ? "org key" : "global"}</span>
                    </div>
                    <input placeholder="base URL (optional)" value={d.base_url ?? u.base_url ?? ""}
                           onChange={(e) => setUpDraft((s) => ({ ...s, [u.provider]: { ...d, base_url: e.target.value } }))} />
                    <input type="password" placeholder={u.key_set ? "key set, enter to replace" : "API key"}
                           value={d.key || ""}
                           onChange={(e) => setUpDraft((s) => ({ ...s, [u.provider]: { ...d, key: e.target.value } }))} />
                    <button type="button" className="mini-btn" onClick={() => saveUpstream(u.provider)}>Save</button>
                    <button type="button" className="mini-btn" onClick={() => clearUpstream(u.provider)}>Reset</button>
                  </div>
                );
              })}
            </div>

            <div className="panel settings-card">
              <h2>Private lanes: route instead of block</h2>
              <p className="muted">A prompt carrying a data class you name goes to that provider's private
                lane (your zero-retention or self-hosted endpoint) instead of being blocked. The developer
                never sees a refusal, the data never leaves your boundary, and the finding records which
                lane it took. Injections and dangerous commands are not data classes and still follow policy.</p>
              {["openai", "anthropic", "gemini", "xai"].map((p) => {
                const cur = lanes[p]; const d = laneDraft[p] || {};
                const classes = d.classes ?? cur?.classes ?? [];
                const open = laneOpen[p] ?? Boolean(cur);
                return (
                  <div key={p} className="upstream-row" style={{ flexWrap: "wrap" }}>
                    <div className="upstream-name">{PROVIDERS[p]}
                      <span className={`chip ${cur ? "chip-on" : "chip-off"}`}>{cur ? `lane: ${cur.label || cur.base_url}` : "no lane"}</span>
                    </div>
                    {!open ? (
                      <button type="button" className="mini-btn" onClick={() => setLaneOpen((s) => ({ ...s, [p]: true }))}>Add lane</button>
                    ) : (
                      <>
                        <input placeholder="label (e.g. zero-retention)" value={d.label ?? cur?.label ?? ""}
                               onChange={(e) => setLaneDraft((s) => ({ ...s, [p]: { ...d, label: e.target.value } }))} />
                        <input placeholder="base URL" value={d.base_url ?? cur?.base_url ?? ""}
                               onChange={(e) => setLaneDraft((s) => ({ ...s, [p]: { ...d, base_url: e.target.value } }))} />
                        <input type="password" placeholder={cur?.key_set ? "key set, enter to replace" : "API key"} value={d.key || ""}
                               onChange={(e) => setLaneDraft((s) => ({ ...s, [p]: { ...d, key: e.target.value } }))} />
                        <div style={{ display: "flex", gap: 10, flexWrap: "wrap", width: "100%" }}>
                          {LANE_CLASSES.map(([k, label]) => (
                            <label key={k} className="muted" style={{ fontSize: 12 }}>
                              <input type="checkbox" checked={classes.includes(k)}
                                     onChange={(e) => setLaneDraft((s) => ({ ...s, [p]: { ...d, classes: e.target.checked ? [...classes, k] : classes.filter((x) => x !== k) } }))} /> {label}
                            </label>
                          ))}
                        </div>
                        <button type="button" className="mini-btn" onClick={() => saveLane(p)}>Save lane</button>
                        {cur && <button type="button" className="mini-btn" onClick={() => clearLane(p)}>Remove</button>}
                      </>
                    )}
                  </div>
                );
              })}
            </div>

            {/* BYOK judge key */}
            <form className="panel settings-card" onSubmit={saveJudgeKey}>
              <h2>LLM judge, bring your own key
                {judgeKey?.key_set && (judgeKey?.health?.ok === false
                  ? <span className="chip chip-warn">key failing</span>
                  : <span className="chip chip-on">active</span>)}
              </h2>
              {judgeKey?.key_set && judgeKey?.health?.ok === false && (
                <div className="judge-health-warn">
                  Your judge key is failing, scans are running on offline detectors only, without
                  the LLM judge. Last error: <code>{judgeKey.health.last_error || "unknown"}</code>.
                  Check the provider account (billing, key revocation) or save a new key below.
                </div>
              )}
              <p className="muted">Run the LLM judge on your org's own provider key: verdicts bill
                your account, work regardless of the platform's judge capacity, and aren't plan-gated.
                The key is stored encrypted and never shown again. Your "LLM judge" consent setting
                above still applies. Off disables the judge entirely.</p>
              <div className="field-grid">
                <label>Provider
                  <select value={jkDraft.provider}
                          onChange={(e) => setJkDraft((d) => ({ ...d, provider: e.target.value }))}>
                    <option value="anthropic">Anthropic (Claude)</option>
                    <option value="openai">OpenAI (GPT)</option>
                    <option value="gemini">Google (Gemini)</option>
                  </select>
                </label>
                <label>API key
                  <input type="password" value={jkDraft.key}
                         placeholder={judgeKey?.key_set ? "key set, enter to replace" : "provider API key"}
                         onChange={(e) => setJkDraft((d) => ({ ...d, key: e.target.value }))} />
                </label>
                <label>Model (optional)
                  <input value={jkDraft.model} placeholder="provider default"
                         onChange={(e) => setJkDraft((d) => ({ ...d, model: e.target.value }))} />
                </label>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="primary-btn slim" type="submit">Save judge key</button>
                {judgeKey?.key_set &&
                  <button type="button" className="mini-btn" onClick={clearJudgeKey}>Remove key</button>}
              </div>
            </form>

          </Section>

          <Section id="access" active={section}>

            {/* SSO / OIDC */}
            <div className="panel settings-card">
              <div className="settings-head"><h2>Single sign-on (OIDC)</h2>
                {oidc?.enabled && <span className="chip chip-on">enabled</span>}</div>
              <PlanLock need="sso" />
              <div className="field-grid">
                <label>Issuer URL
                  <input placeholder="https://accounts.google.com" value={oidcDraft.issuer}
                         onChange={(e) => setOidcDraft((d) => ({ ...d, issuer: e.target.value }))} /></label>
                <label>Client ID
                  <input value={oidcDraft.client_id}
                         onChange={(e) => setOidcDraft((d) => ({ ...d, client_id: e.target.value }))} /></label>
                <label>Client secret
                  <input type="password" placeholder={oidc?.secret_set ? "secret set, enter to replace" : "client secret"}
                         value={oidcDraft.client_secret}
                         onChange={(e) => setOidcDraft((d) => ({ ...d, client_secret: e.target.value }))} /></label>
                <label>Allowed email domain (optional)
                  <input placeholder="acme.com" value={oidcDraft.allowed_domain}
                         onChange={(e) => setOidcDraft((d) => ({ ...d, allowed_domain: e.target.value }))} /></label>
              </div>
              <div className="detail-actions">
                <button type="button" className="mini-btn" onClick={() => saveOidc({ enabled: true })}>Save &amp; enable</button>
                <button type="button" className="mini-btn" onClick={() => saveOidc({ enabled: false })}>Save (disabled)</button>
                <button type="button" className="mini-btn danger" onClick={disableOidc}>Remove SSO</button>
              </div>
            </div>

            {/* SSO / SAML */}
            <div className="panel settings-card">
              <div className="settings-head"><h2>Single sign-on (SAML)</h2>
                {saml?.enabled && <span className="chip chip-on">enabled</span>}</div>
              <PlanLock need="sso" />
              <p className="muted">We're the SP. Give your IdP the ACS URL
                <code> /api/auth/saml/{tenant?.slug}/acs</code> (SP metadata:
                <a href={`/api/auth/saml/${tenant?.slug}/metadata`} target="_blank" rel="noreferrer"> /metadata</a>).</p>
              <div className="field-grid">
                <label>IdP Entity ID
                  <input value={samlDraft.idp_entity_id}
                         onChange={(e) => setSamlDraft((d) => ({ ...d, idp_entity_id: e.target.value }))} /></label>
                <label>IdP SSO URL
                  <input placeholder="https://idp/sso" value={samlDraft.idp_sso_url}
                         onChange={(e) => setSamlDraft((d) => ({ ...d, idp_sso_url: e.target.value }))} /></label>
                <label>Allowed email domain (optional)
                  <input placeholder="acme.com" value={samlDraft.allowed_domain}
                         onChange={(e) => setSamlDraft((d) => ({ ...d, allowed_domain: e.target.value }))} /></label>
                <label>IdP signing certificate (X.509)
                  <input placeholder={saml?.cert_set ? "cert set, paste to replace" : "MIIC..."}
                         value={samlDraft.idp_x509_cert}
                         onChange={(e) => setSamlDraft((d) => ({ ...d, idp_x509_cert: e.target.value }))} /></label>
              </div>
              <div className="detail-actions">
                <button type="button" className="mini-btn" onClick={() => saveSaml({ enabled: true })}>Save &amp; enable</button>
                <button type="button" className="mini-btn" onClick={() => saveSaml({ enabled: false })}>Save (disabled)</button>
                <button type="button" className="mini-btn danger" onClick={disableSaml}>Remove SAML</button>
              </div>
            </div>

            {/* Require SSO */}
            <div className="panel settings-card">
              <div className="settings-head"><h2>Require SSO</h2>
                {tenant?.sso_required && ((oidc?.enabled || saml?.enabled)
                  ? <span className="chip chip-on">on</span>
                  : <span className="chip">paused</span>)}</div>
              <PlanLock need="sso" />
              <p className="muted">Make your identity provider the only way in. Members can't sign in
                with a password or Google, or reset a password, so removing someone at the IdP
                removes their access here. Admins keep their password as a break-glass route in
                case the IdP is down.</p>
              <label className="check">
                <input type="checkbox" checked={!!tenant?.sso_required}
                       disabled={!tenant?.sso_required && !(oidc?.enabled || saml?.enabled)}
                       onChange={(e) => saveSsoRequired(e.target.checked)} />
                Require SSO for everyone except admins
              </label>
              {!(oidc?.enabled || saml?.enabled) && (
                <p className="muted">Turn on OIDC or SAML above first.
                  {tenant?.sso_required && " Until then the requirement is paused and passwords still work."}</p>
              )}
            </div>

            {/* SCIM provisioning */}
            <div className="panel settings-card">
              <div className="settings-head"><h2>User provisioning (SCIM 2.0)</h2>
                {tenant?.scim_enabled && <span className="chip chip-on">enabled</span>}</div>
              <p className="muted">Let your IdP (Okta, Entra ID, OneLogin) create and deactivate
                Palivane users automatically. Point it at <code>{`${location.origin}/scim/v2`}</code> with
                the bearer token below, someone removed from the directory is deactivated here on the
                IdP's next sync, sessions killed immediately. New SCIM users arrive as members.
                Map groups below to a role and a team; otherwise roles stay as set in Users.
                Deleting in the IdP deactivates (findings history survives).</p>
              {scimToken && (
                <p style={{ wordBreak: "break-all" }}><strong>Token (shown once):</strong>{" "}
                  <code>{scimToken}</code></p>
              )}
              <div className="detail-actions">
                <button type="button" className="mini-btn" onClick={mintScim}>
                  {tenant?.scim_enabled ? "Rotate token" : "Generate token"}</button>
                {tenant?.scim_enabled && (
                  <button type="button" className="mini-btn danger" onClick={revokeScim}>Revoke</button>
                )}
              </div>
            </div>

            <GroupMappings />

            {/* Two-factor. Kept usable for an auditor: it is their own sign-in, not org policy. */}
            <div className="panel settings-card settings-self">
              <div className="settings-head"><h2>Two-factor authentication</h2>
                {mfaOn && !recovery && <span className="chip chip-on">on</span>}</div>

              {recovery && (
                <div className="mfa-recovery">
                  <p className="muted">Two-factor is on. Save these one-time recovery codes now, they
                    won't be shown again.</p>
                  <ul className="recovery-codes">{recovery.map((c) => <li key={c}>{c}</li>)}</ul>
                </div>
              )}

              {!mfaOn && !enroll && (
                <>
                  <p className="muted">Require a time-based code (TOTP) at sign-in, in addition to your password.</p>
                  <button type="button" className="mini-btn" onClick={startMfa}>Enable 2FA</button>
                </>
              )}

              {enroll && (
                <div className="mfa-enroll">
                  <p className="muted">Add this secret to your authenticator app, then enter a code to confirm.</p>
                  <div className="mfa-secret">{enroll.secret}</div>
                  <div className="mfa-uri">{enroll.otpauth_uri}</div>
                  <div className="mfa-confirm-row">
                    <input inputMode="numeric" placeholder="123456" value={mfaCode}
                           onChange={(e) => setMfaCode(e.target.value)} />
                    <button type="button" className="mini-btn" onClick={confirmMfa}>Confirm</button>
                    <button type="button" className="mini-btn" onClick={() => { setEnroll(null); setMfaCode(""); }}>Cancel</button>
                  </div>
                </div>
              )}

              {mfaOn && !recovery && (
                <div className="mfa-confirm-row">
                  <input inputMode="numeric" placeholder="code to disable" value={disableCode}
                         onChange={(e) => setDisableCode(e.target.value)} />
                  <button type="button" className="mini-btn danger" onClick={disableMfa}>Disable 2FA</button>
                </div>
              )}
            </div>

            {/* Session. An auditor can still end their own sessions. */}
            <div className="panel settings-card settings-self">
              <h2>Session</h2>
              <p className="muted">Revoke every active session for your account (including this one).</p>
              <button type="button" className="mini-btn danger" onClick={logoutEverywhere}>Log out everywhere</button>
            </div>

          </Section>

          <Section id="data" active={section}>

            {/* Data & compliance */}
            <div className="panel settings-card">
              <h2>Data &amp; compliance</h2>

              <div className="settings-sub">
                <h3 style={{ margin: "0 0 6px" }}>Data-processing agreement</h3>
                {dpa ? (
                  dpa.accepted ? (
                    <p className="muted">Accepted <strong>v{dpa.version}</strong>
                      {dpa.accepted_at ? ` on ${dpa.accepted_at.slice(0, 10)}` : ""}
                      {dpa.accepted_by ? ` by ${dpa.accepted_by}` : ""}.</p>
                  ) : (
                    <p className="muted">Current version <strong>v{dpa.current_version}</strong>: not yet accepted
                      {dpa.version ? ` (last accepted v${dpa.version})` : ""}.</p>
                  )
                ) : <p className="muted">...</p>}
                <button type="button" className="primary-btn slim" onClick={acceptDpa}
                        disabled={dpa?.accepted}>
                  {dpa?.accepted ? "DPA accepted" : "Accept DPA"}
                </button>
              </div>

              <div className="settings-sub" style={{ marginTop: 16 }}>
                <h3 style={{ margin: "0 0 6px" }}>Data export</h3>
                <p className="muted" style={{ fontSize: 12 }}>A complete JSON export of this org, config, users,
                   keys, findings, audit log, SSO/upstream settings, DPA record. Secrets are never included.</p>
                <label style={{ fontSize: 13 }}>
                  <input type="checkbox" checked={inclContent}
                         onChange={(e) => setInclContent(e.target.checked)} /> include finding content (decrypted)
                </label>
                <div className="form-row" style={{ gap: 10, marginTop: 8 }}>
                  <button type="button" className="primary-btn slim" onClick={exportTenant}>Download full export (JSON)</button>
                  <button type="button" className="mini-btn" onClick={exportFindings}>Findings only (JSONL)</button>
                </div>
              </div>

              <div className="settings-sub danger-zone" style={{ marginTop: 16 }}>
                <h3 style={{ margin: "0 0 6px" }}>Delete organization</h3>
                <p className="muted" style={{ fontSize: 12 }}>Permanently deletes this org and <strong>all</strong> its
                   data (findings, users, keys, audit log, everything). Irreversible. Type the org slug
                   <code> {tenant?.slug}</code> to confirm.</p>
                <div className="form-row" style={{ gap: 10 }}>
                  <input placeholder={tenant?.slug} value={delText} onChange={(e) => setDelText(e.target.value)} />
                  <button type="button" className="mini-btn danger" onClick={deleteOrg}
                          disabled={delText.trim() !== tenant?.slug}>Delete organization</button>
                </div>
              </div>
            </div>

          </Section>

        </div>

      </div>
    </div>
  );
}
