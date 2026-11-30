// Policies, enable/disable each detection check per tenant, grouped by area, with presets.
// Toggling writes tenant.disabled_checks (PATCH /api/tenant); the engine drops signals for
// disabled checks on the next scan. Changes apply immediately.
import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";
import Allowlist from "./Allowlist.jsx";
import Precision from "./Precision.jsx";

// Preset -> the set of checks it DISABLES. "Strict" = everything on. "Balanced" mirrors the
// common default. "Monitor" keeps every check recording (blocking is governed by mode, not
// by turning checks off), so it also disables nothing, presets are a quick reset to "all on"
// plus room to grow per-preset later.
const PRESET_DISABLED = { strict: [], balanced: [], monitor: [] };

const BLANK = { scope: "group", match: "", channel: "", label: "", disabled_checks: [], enforce: "inherit" };

// Codes rendered on each check, in the order the coverage report lists frameworks.
const FW_CHIPS = [
  ["owasp_llm", "fw-owasp", "OWASP Top 10 for LLM Applications 2026", (c) => c],
  ["owasp_agentic", "fw-agentic", "OWASP Top 10 for Agentic Applications 2026", (c) => c],
  ["nist_ai_rmf", "fw-nist", "NIST AI RMF 1.0", (c) => `NIST ${c}`],
  ["eu_ai_act", "fw-eu", "EU AI Act", (c) => `EU ${c}`],
  ["iso_42001", "fw-iso", "ISO/IEC 42001:2023 Annex A", (c) => c],
  ["mitre_atlas", "fw-atlas", "MITRE ATLAS 2026.11", (c) => c],
];
const FW_NAMES = {
  owasp_llm: "OWASP LLM",
  owasp_agentic: "OWASP Agentic",
  nist_ai_rmf: "NIST AI RMF",
  eu_ai_act: "EU AI Act",
  iso_42001: "ISO/IEC 42001",
  mitre_atlas: "MITRE ATLAS",
};

// covered = a mapped control with a check on. gap = mapped, every check off.
// not mapped = the framework publishes the control and no check addresses it.
// ATLAS's total is the techniques these checks address, not the whole matrix,
// so its line says "mapped techniques" rather than "of N covered".
function coverageLine(f) {
  const unmapped = f.total - f.mapped;
  const gaps = f.mapped - f.covered;
  if (f.framework === "mitre_atlas") {
    return gaps
      ? `${f.covered} of ${f.total} mapped techniques`
      : `${f.total} mapped techniques`;
  }
  if (!unmapped && !gaps) return `${f.covered} of ${f.total} covered`;
  const parts = [`${f.covered} covered`];
  if (gaps) parts.push(`${gaps} off`);
  if (unmapped) parts.push(`${unmapped} not mapped`);
  return parts.join(" · ");
}

// How long ago an ISO timestamp was, coarsely, for the exceptions queue.
function age(ts) {
  if (!ts) return "-";
  // The API's timestamps are UTC without a zone; read bare, they parsed as local time and a
  // new request showed "-" (west of UTC) or too old (east). Same as Allowlist and Audit.
  const iso = /[zZ]|[+-]\d\d:?\d\d$/.test(ts) ? ts : `${ts}Z`;
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "-";
  const mins = Math.floor(ms / 60000);
  if (mins < 60) return `${mins}m`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours}h`;
  return `${Math.floor(hours / 24)}d`;
}

export default function Policies({ tenant, onTenant }) {
  const [cat, setCat] = useState(null);
  const [saving, setSaving] = useState("");
  const [err, setErr] = useState(null);
  const [flash, setFlash] = useState(null);
  const [draft, setDraft] = useState(BLANK);   // new-override form
  const [exceptions, setExceptions] = useState(null);
  const [showResolved, setShowResolved] = useState(false);
  const [note, setNote] = useState("");        // shared approve/deny note
  const [tab, setTab] = useState("checks");
  const [report, setReport] = useState(null);

  const load = useCallback(async () => {
    try { setCat(await api.policies()); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
    try { setReport(await api.complianceReport()); }
    catch { setReport(null); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const loadExceptions = useCallback(async () => {
    try {
      const r = await api.exceptions(showResolved ? "all" : "pending");
      setExceptions(r.exceptions || []);
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }, [showResolved]);
  useEffect(() => { loadExceptions(); }, [loadExceptions]);

  async function resolveException(id, action) {
    setErr(null); setSaving(`exc:${id}`);
    try {
      const payload = { action };
      if (note.trim()) payload.note = note.trim();
      await api.exceptionResolve(id, payload);
      setNote("");
      await loadExceptions();
      if (action === "approve") await load();   // approval creates an override, refresh the list
      setFlash(action === "approve" ? "Exception approved, override created." : "Exception denied.");
      setTimeout(() => setFlash(null), 2500);
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
    finally { setSaving(""); }
  }

  const disabledSet = () => new Set((cat?.checks || []).filter((c) => !c.enabled).map((c) => c.key));

  async function persist(nextDisabled, label) {
    setErr(null); setSaving(label || "...");
    try {
      const t = await api.updateTenant({ disabled_checks: [...nextDisabled] });
      onTenant?.(t);
      await load();
      setFlash("Saved, applies to new scans immediately.");
      setTimeout(() => setFlash(null), 2500);
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
    finally { setSaving(""); }
  }

  function toggle(key) {
    const d = disabledSet();
    d.has(key) ? d.delete(key) : d.add(key);
    persist(d, key);
  }

  async function downloadCsv(kind) {
    setErr(null);
    try {
      const csv = kind === "evidence" ? await api.evidenceCsv(30) : await api.complianceCsv();
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = kind === "evidence" ? "palivane-evidence.csv" : "palivane-compliance.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      const what = kind === "evidence" ? "evidence pack" : "compliance report";
      setErr(`Couldn't build the ${what}: ` + String(e.message || e));
    }
  }
  function applyPreset(name) {
    persist(new Set(PRESET_DISABLED[name] || []), `preset:${name}`);
  }

  async function addOverride() {
    setErr(null);
    if (!draft.match.trim()) { setErr("Enter an email (user) or a pattern (group)."); return; }
    setSaving("override");
    try {
      await api.policyOverrideUpsert({ ...draft, match: draft.match.trim() });
      setDraft(BLANK);
      await load();
      setFlash("Override saved.");
      setTimeout(() => setFlash(null), 2500);
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
    finally { setSaving(""); }
  }
  async function delOverride(id) {
    try { await api.policyOverrideDelete(id); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  function toggleDraftCheck(key) {
    setDraft((d) => ({ ...d, disabled_checks: d.disabled_checks.includes(key)
      ? d.disabled_checks.filter((k) => k !== key) : [...d.disabled_checks, key] }));
  }
  const checkLabel = (key) => (cat?.checks.find((c) => c.key === key)?.label || key);

  if (!cat) return <div className="connect policies-page page-wide"><p className="muted">Loading policies...</p></div>;

  const total = cat.checks.length;
  const on = cat.checks.filter((c) => c.enabled).length;

  return (
    <div className="connect policies-page page-wide">
      <div className="content-head">
        <div>
          <h1 className="page-title">Policies</h1>
          <p className="page-sub">Choose which detection checks run for your organization.
             <strong> {on} of {total}</strong> enabled, changes apply immediately to new scans.</p>
        </div>
        <div className="head-actions">
          {["strict", "balanced", "monitor"].map((p) => (
            <button key={p} className="ghost-btn" disabled={!!saving}
                    onClick={() => applyPreset(p)} style={{ textTransform: "capitalize" }}>
              {p}
            </button>
          ))}
          <button className="ghost-btn" onClick={() => downloadCsv("report")}
                  title="OWASP LLM Top 10, OWASP Agentic, NIST AI RMF, EU AI Act, ISO/IEC 42001, MITRE ATLAS — coverage from your live policy">
            Compliance report (CSV)
          </button>
          <button className="ghost-btn" onClick={() => downloadCsv("evidence")}
                  title="Each control, what Palivane recorded (findings, commit attestations, closeout), last 30 days">
            Evidence pack (CSV)
          </button>
        </div>
      </div>

      {err && <div className="error">{err}</div>}
      {flash && <div className="hint" style={{ color: "var(--benign)" }}>{flash}</div>}

      {/* Five sections stacked ran to five and a half screens; each is its own job, so each
          gets a tab and the page fits the window. */}
      <div className="page-tabs" role="tablist">
        {[["checks", "Checks", `${on}/${total}`],
          ["overrides", "Overrides", (cat.overrides || []).length || null],
          ["allowlist", "Allowlist", null],
          ["exceptions", "Exceptions", exceptions?.filter((x) => x.status === "pending").length || null],
          ["precision", "Precision", null]].map(([k, label, n]) => (
          <button key={k} type="button" role="tab" aria-selected={tab === k}
                  className={tab === k ? "on" : ""} onClick={() => setTab(k)}>
            {label}{n != null && <span className="count-pill">{n}</span>}
          </button>
        ))}
      </div>

      {tab === "checks" && <>
      {report && (
        <div className="fw-summary" aria-label="Framework coverage">
          {report.frameworks.map((f) => (
            <div key={f.framework} className="fw-summary-item" title={f.source || ""}>
              <span className="fw-summary-name">{FW_NAMES[f.framework] || f.framework}</span>
              <span className="fw-summary-count">{coverageLine(f)}</span>
            </div>
          ))}
        </div>
      )}
      <div className="policy-groups">
      {cat.groups.map((group) => (
        <div key={group} className="panel settings-card">
          <h2>{group}</h2>
          <div className="policy-list">
            {cat.checks.filter((c) => c.group === group).map((c) => (
              <div className="policy-row" key={c.key}>
                <div className="policy-text">
                  <div className="policy-name">
                    {c.label}
                    <span className={`policy-state ${c.enabled ? "on" : "off"}`}>
                      {c.enabled ? "Enabled" : "Disabled"}
                    </span>
                  </div>
                  <div className="policy-desc">{c.desc}</div>
                  {c.frameworks && Object.keys(c.frameworks).length > 0 && (
                    <div className="policy-frameworks">
                      {FW_CHIPS.flatMap(([family, cls, title, label]) =>
                        (c.frameworks[family] || []).map((code) => {
                          const named = report?.frameworks
                            ?.find((f) => f.framework === family)
                            ?.controls?.find((x) => x.code === code)?.name;
                          return (
                            <span key={`${family}-${code}`} className={`fw-chip ${cls}`}
                                  title={named ? `${title}: ${named}` : title}>
                              {label(code)}
                            </span>
                          );
                        }))}
                    </div>
                  )}
                </div>
                <button
                  role="switch" aria-checked={c.enabled} aria-label={`Toggle ${c.label}`}
                  className={`toggle ${c.enabled ? "toggle-on" : ""}`}
                  disabled={saving === c.key}
                  onClick={() => toggle(c.key)}>
                  <span className="toggle-knob" />
                </button>
              </div>
            ))}
          </div>
        </div>
      ))}

      </div>
      </>}

      {/* Per-user / per-group overrides */}
      {tab === "overrides" && <div className="panel settings-card">
        <h2>Per-user &amp; per-group overrides</h2>
        <p className="muted" style={{ marginTop: 0 }}>Give a specific user or group its own check
           set, it <strong>replaces</strong> the org default for matched people. A user match is
           an exact email; a group match is a pattern like <code>*@contractors.acme.com</code>,
           <code> *intern*</code>, or <code>svc-*@acme.com</code>. User beats group; the most
           specific group wins. Optionally scope an override to one tool
           (e.g. <code>claude-code</code>, <code>claude-*</code>), it then applies only to
           captures on that tool, and beats an any-tool override for the same person.</p>

        {(cat.overrides || []).length > 0 && (
          <div className="table-scroll">
            <table className="data-table" style={{ marginBottom: 16 }}>
              <thead><tr><th>Scope</th><th>Match</th><th>Tool</th><th>Enforcement</th><th>Label</th><th>Disabled checks</th><th></th></tr></thead>
              <tbody>
                {cat.overrides.map((o) => (
                  <tr key={o.id}>
                    <td><span className={`cat ${o.scope === "user" ? "cat-secret_leak" : "cat-unsanctioned_ai"}`}>{o.scope}</span></td>
                    <td><code>{o.match}</code></td>
                    <td className="muted">{o.channel ? <code>{o.channel}</code> : "any"}</td>
                    <td className="muted">{o.enforce === true ? "enforce" : o.enforce === false ? "monitor" : "-"}</td>
                    <td className="muted">{o.label || "-"}</td>
                    <td className="muted">{o.disabled_checks.length
                      ? o.disabled_checks.map(checkLabel).join(", ")
                      : <span style={{ color: "var(--benign)" }}>all checks on</span>}</td>
                    <td><button className="link-btn" onClick={() => delOverride(o.id)}>Remove</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="override-form">
          <div className="override-row">
            <select value={draft.scope} onChange={(e) => setDraft((d) => ({ ...d, scope: e.target.value }))}>
              <option value="group">Group</option>
              <option value="user">User</option>
            </select>
            <input placeholder={draft.scope === "user" ? "alice@acme.com" : "*@contractors.acme.com"}
                   value={draft.match} onChange={(e) => setDraft((d) => ({ ...d, match: e.target.value }))} />
            <input placeholder="Tool (optional, e.g. claude-code)" value={draft.channel}
                   onChange={(e) => setDraft((d) => ({ ...d, channel: e.target.value }))} />
            <select value={draft.enforce} aria-label="Enforcement"
                    onChange={(e) => setDraft((d) => ({ ...d, enforce: e.target.value }))}>
              <option value="inherit">Enforcement: inherit</option>
              <option value="on">Enforcement: enforce</option>
              <option value="off">Enforcement: monitor</option>
            </select>
            <input placeholder="Label (optional)" value={draft.label}
                   onChange={(e) => setDraft((d) => ({ ...d, label: e.target.value }))} />
          </div>
          <div className="override-checks">
            <span className="muted" style={{ fontSize: 12.5 }}>Disable for this {draft.scope}:</span>
            {cat.checks.map((c) => (
              <button key={c.key} type="button"
                      className={`chip-toggle ${draft.disabled_checks.includes(c.key) ? "on" : ""}`}
                      onClick={() => toggleDraftCheck(c.key)}>{c.label}</button>
            ))}
          </div>
          <button className="primary-btn slim" onClick={addOverride} disabled={saving === "override"}>
            {saving === "override" ? "..." : "Add override"}
          </button>
        </div>
      </div>}

      {/* Commands and paths the org has decided are fine, each with an expiry. */}
      {tab === "allowlist" && <Allowlist />}

      {/* Exception requests, users asking to allow a blocked destination/category. */}
      {tab === "exceptions" && <div className="panel settings-card">
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10 }}>
          <h2 style={{ margin: 0 }}>Exceptions</h2>
          <label className="muted" style={{ fontSize: 12.5, display: "flex", alignItems: "center", gap: 6 }}>
            <input type="checkbox" checked={showResolved}
                   onChange={(e) => setShowResolved(e.target.checked)} />
            Show resolved
          </label>
        </div>
        <p className="muted" style={{ marginTop: 6 }}>Requests from users to allow something the
           policy flagged. Approving creates a scoped override for the requesting user.</p>

        {exceptions === null ? (
          <p className="muted">Loading exceptions...</p>
        ) : exceptions.length === 0 ? (
          <p className="muted">{showResolved ? "No exception requests." : "No pending exception requests."}</p>
        ) : (
          <>
            <div className="table-scroll">
              <table className="data-table">
                <thead><tr><th>Actor</th><th>Destination</th><th>Categories</th><th>Reason</th><th>Age</th><th>Status</th><th></th></tr></thead>
                <tbody>
                  {exceptions.map((x) => (
                    <tr key={x.id}>
                      <td>
                        {x.actor}
                        {x.claimed && (
                          <div className="muted" style={{ fontSize: 11.5 }}
                               title="Named by a shared fleet key, which can't prove who this is. A per-person exception can't apply.">
                            identity not verified (fleet key)
                          </div>
                        )}
                      </td>
                      <td className="muted">{x.destination ? <code>{x.destination}</code> : "-"}</td>
                      <td className="muted">{(x.categories || []).join(", ") || "-"}</td>
                      <td className="muted">{x.reason || "-"}</td>
                      <td className="muted">{age(x.created_at)}</td>
                      <td>
                        {x.status === "pending"
                          ? <span className="badge sev-suspicious">pending</span>
                          : x.status === "approved"
                            ? <span className="badge sev-benign">approved</span>
                            : <span className="badge sev-critical">denied</span>}
                      </td>
                      <td>
                        {x.status === "pending" && (
                          <span style={{ display: "flex", gap: 8 }}>
                            <button className="link-btn" disabled={saving === `exc:${x.id}` || x.claimed}
                                    title={x.claimed ? "A per-person exception can't apply to an identity a shared key only claims" : undefined}
                                    onClick={() => resolveException(x.id, "approve")}>Approve</button>
                            <button className="link-btn" disabled={saving === `exc:${x.id}`}
                                    onClick={() => resolveException(x.id, "deny")}>Deny</button>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {exceptions.some((x) => x.status === "pending") && (
              <input style={{ marginTop: 10, width: "100%" }} value={note}
                     placeholder="Optional note, attached to the next approve/deny"
                     onChange={(e) => setNote(e.target.value)} />
            )}
          </>
        )}
      </div>}

      {/* How often the findings the team reviewed were right, per check (replaces the old
          findings-vs-dismissals table, which counted open findings as if they were reviewed). */}
      {tab === "precision" && <Precision labelFor={checkLabel} />}
    </div>
  );
}
