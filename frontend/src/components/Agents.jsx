// Agents, verifiable AI-agent identities (Phase 0). Register an agent to mint its ag_
// token; the agent presents it on capture requests so its actions are attributed to it.
// (Least-privilege role enforcement is a later phase; role is captured but not yet enforced.)
import { useCallback, useEffect, useState } from "react";
import { api } from "../api.js";

const BLANK_ROLE = { name: "", allow_tools: "", allow_servers: "", allow_commands: "",
                     deny: "", data_scopes: "", default_allow: false, enforce: false };
const _csv = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);

// Commits a device registered as AI-assisted (`palivane-hook git-install` puts the trailers
// in; post-commit reports them). What the agent did before each, and what Palivane saw.
function AttestedCommits() {
  const [rows, setRows] = useState(null);
  useEffect(() => { api.attestations().then((r) => setRows(r.attestations)).catch(() => setRows([])); }, []);
  const when = (iso) => iso ? new Date(iso.endsWith("Z") ? iso : iso + "Z").toLocaleString() : "";
  return (
    <div className="panel settings-card">
      <h2>AI-assisted commits</h2>
      <p className="muted" style={{ fontSize: 12 }}>Run <code>palivane-hook git-install</code> in a repo and every commit
         made after an agent worked there carries <code>Palivane-AI-Assisted</code> and <code>Palivane-Scan</code>{" "}
         trailers; the commit is registered here with the findings Palivane raised in that window. An auditor
         checks a sha with <code>GET /api/attest/verify?sha=</code>.</p>
      {rows === null ? <p className="muted">Loading…</p> : rows.length === 0 ? (
        <p className="muted">No attested commits yet.</p>
      ) : (
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th>Commit</th><th>Repo</th><th>Author</th><th>Agent</th><th>Tool calls</th><th>Files</th><th>Blocked</th><th>Findings</th><th>When</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.sha.slice(0, 10)}</code> <span className="muted cell-clip" title={r.subject}>{r.subject}</span></td>
                  <td className="muted cell-clip" title={r.repo}>{r.repo.replace(/^.*[/:]/, "")}{r.branch ? ` @ ${r.branch}` : ""}</td>
                  <td className="muted">{r.author || r.actor}</td>
                  <td className="muted">{r.agent}</td>
                  <td>{r.tool_calls}</td><td>{r.files}</td>
                  <td>{r.blocked ? <span className="badge sev-high">{r.blocked}</span> : 0}</td>
                  <td>{r.findings ? <span className="badge sev-suspicious">{r.findings}</span> : 0}</td>
                  <td className="muted nowrap">{when(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function Agents({ tenant, onTenant }) {
  const [agents, setAgents] = useState(null);
  const [roles, setRoles] = useState([]);
  const [graph, setGraph] = useState(null);   // A2A call-graph (flagged agent-to-agent hops)
  const [flows, setFlows] = useState(null);   // toxic-flow score per agent
  const [draft, setDraft] = useState({ name: "", kind: "service", oidc_subject: "" });
  const [oidc, setOidc] = useState({
    agent_oidc_issuer: tenant?.agent_oidc_issuer || "",
    agent_oidc_jwks: tenant?.agent_oidc_jwks || "",
    agent_oidc_audience: tenant?.agent_oidc_audience || "",
    agent_attestation_enforce: tenant?.agent_attestation_enforce || false });
  const [roleDraft, setRoleDraft] = useState(BLANK_ROLE);
  const [token, setToken] = useState(null);   // freshly minted/rotated token, shown once
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [a, r, g, tf] = await Promise.all([
        api.agents(), api.agentRoles(), api.a2aGraph().catch(() => null),
        api.toxicFlows().catch(() => null)]);
      setAgents(a.agents); setRoles(r.roles); setGraph(g); setFlows(tf);
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }, []);
  useEffect(() => { load(); }, [load]);

  async function setAgentRole(a, role) {
    try { await api.agentUpdate(a.id, { role }); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function setAgentDeny(a, denyStr) {
    try { await api.agentUpdate(a.id, { deny: _csv(denyStr) }); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function setAgentSubject(a, sub) {
    try { await api.agentUpdate(a.id, { oidc_subject: sub }); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function setAgentPolicy(a, patch) {
    try { await api.agentUpdate(a.id, patch); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  // Passports: a signed, short-lived scope (servers, tools, commands, providers) the hook
  // and the gateway check before the action, independent of the role.
  const [pass, setPass] = useState(null);           // agent being issued to
  const [passDraft, setPassDraft] = useState({ ttl_minutes: 60, servers: "", tools: "", commands: "", providers: "", note: "" });
  const [passports, setPassports] = useState([]);
  const loadPassports = () => api.passports().then((r) => setPassports(r.passports)).catch(() => setPassports([]));
  useEffect(() => { loadPassports(); }, []);
  async function issuePassport() {
    if (!pass) return;
    const split = (v) => v.split(",").map((x) => x.trim()).filter(Boolean);
    try {
      const r = await api.issuePassport(pass.id, { ttl_minutes: Number(passDraft.ttl_minutes) || 60, servers: split(passDraft.servers),
                                                   tools: split(passDraft.tools), commands: split(passDraft.commands),
                                                   providers: split(passDraft.providers), note: passDraft.note });
      setToken({ name: `${pass.name} (passport, ${r.expires_in / 60} min)`, token: r.token });
      setPass(null); loadPassports();
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function revokePassport(id) {
    try { await api.revokePassport(id); loadPassports(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function mintToken(a) {
    try { const r = await api.agentToken(a.id, 60); setToken({ name: `${r.agent} (session, 1h)`, token: r.token }); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function saveOidc() {
    setErr(null);
    try { const t = await api.updateTenant(oidc); onTenant?.(t); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function saveRole() {
    setErr(null);
    if (!roleDraft.name.trim()) { setErr("Give the role a name."); return; }
    try {
      await api.agentRoleUpsert({
        name: roleDraft.name.trim(),
        allow_tools: _csv(roleDraft.allow_tools), allow_servers: _csv(roleDraft.allow_servers),
        allow_commands: _csv(roleDraft.allow_commands), data_scopes: _csv(roleDraft.data_scopes),
        deny: _csv(roleDraft.deny), default_allow: roleDraft.default_allow, enforce: roleDraft.enforce });
      setRoleDraft(BLANK_ROLE); await load();
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function delRole(r) {
    if (!window.confirm(`Delete role ${r.name}? Agents using it become unconstrained.`)) return;
    try { await api.agentRoleDelete(r.id); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }

  async function create() {
    setErr(null);
    if (!draft.name.trim()) { setErr("Give the agent a name."); return; }
    setBusy(true);
    try {
      const r = await api.agentCreate({ name: draft.name.trim(), kind: draft.kind,
                                        oidc_subject: draft.oidc_subject.trim() });
      setToken({ name: r.name, token: r.token });
      setDraft({ name: "", kind: "service", oidc_subject: "" });
      await load();
    } catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
    finally { setBusy(false); }
  }
  async function rotate(a) {
    if (!window.confirm(`Rotate ${a.name}'s token? The current token stops working immediately.`)) return;
    try { const r = await api.agentRotate(a.id); setToken({ name: r.name, token: r.token }); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function enable(a) {
    try { await api.agentUpdate(a.id, { active: true }); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }
  async function disable(a) {
    if (!window.confirm(`Disable ${a.name}? Its token will be rejected.`)) return;
    try { await api.agentDelete(a.id); await load(); }
    catch (e) { setErr(String(e.message || e).replace(/^\d+:\s*/, "")); }
  }

  return (
    <div className="connect page-wide">
      <div className="content-head">
        <div>
          <h1 className="page-title">Agents</h1>
          <p className="page-sub">Verifiable identities for your AI agents. An agent presents its
             <code> ag_</code> token on capture requests (as <code>X-Palivane-Token</code>, or an
             <code> X-Palivane-Agent</code> header alongside a shared key) and its actions are
             attributed to it across Findings and the Scan log.</p>
        </div>
      </div>

      {err && <div className="error">{err}</div>}

      {graph && graph.edges.length > 0 && (
        <div className="panel settings-card">
          <h2>Agent-to-agent flow</h2>
          <p className="page-sub">Where a poisoned instruction or sensitive data crossed an
             agent hop in the last {graph.window_days} days. Only flagged hops appear: this is
             the risk graph, not every call.</p>
          <div className="table-scroll always">
            <table className="data-table">
              <thead><tr><th>From</th><th></th><th>To</th><th>Messages</th><th>Worst</th><th>What crossed</th></tr></thead>
              <tbody>
                {graph.edges.map((e) => (
                  <tr key={`${e.from}->${e.to}`}>
                    <td><strong>{e.from}</strong></td>
                    <td aria-hidden="true">→</td>
                    <td><strong>{e.to}</strong></td>
                    <td>{e.messages}</td>
                    <td><span className={`badge sev-${e.worst_severity}`}>{e.worst_severity}</span></td>
                    <td className="muted" style={{ fontSize: 12 }}>{e.categories.join(", ") || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {flows && flows.enabled && (
        <div className="panel settings-card">
          <h2>Toxic flows <span className="count-pill">{flows.flows.length}</span></h2>
          <p className="page-sub">An agent whose tools can read untrusted content, reach private data,
             and send data out. Scored from the tools it has used and the passport scopes enforced
             on it, before that sequence runs. The cut is the smallest passport change that removes
             one of the three.</p>
          {flows.flows.length === 0 ? (
            <p className="muted">No agent currently has all three.</p>
          ) : (
            <div className="table-scroll always">
              <table className="data-table">
                <thead><tr><th>Agent</th><th>Severity</th><th>Untrusted content</th><th>Private data</th><th>Outbound</th><th>Smallest cut</th><th></th></tr></thead>
                <tbody>
                  {flows.flows.map((f) => (
                    <tr key={f.agent_id}>
                      <td><strong>{f.agent}</strong></td>
                      <td><span className={`badge sev-${f.severity}`}>{f.severity}</span></td>
                      <td className="muted" style={{ fontSize: 12 }}>{(f.legs.untrusted || []).join("; ")}</td>
                      <td className="muted" style={{ fontSize: 12 }}>{(f.legs.private || []).join("; ")}</td>
                      <td className="muted" style={{ fontSize: 12 }}>{(f.legs.exfil || []).join("; ")}</td>
                      <td style={{ fontSize: 12 }}>{f.cut.summary}</td>
                      <td className="nowrap">
                        {f.finding_id && <a className="link-btn" href={`/app/findings/${f.finding_id}`}>#{f.finding_id}</a>}
                        {f.finding_status === "dismissed" && <span className="muted"> dismissed</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
      {flows && !flows.enabled && flows.reason === "policy" && (
        <div className="panel settings-card">
          <h2>Toxic flows</h2>
          <p className="muted">This check is off. Turn on “Toxic tool combination” under Policies to record it in Findings.</p>
        </div>
      )}

      {token && (
        <div className="panel settings-card" style={{ borderColor: "rgba(124,108,255,.5)" }}>
          <h2>Token for {token.name}</h2>
          <p className="muted" style={{ marginTop: 0 }}>Copy it now, it's shown <strong>once</strong> and only its hash is stored.</p>
          <code style={{ display: "block", padding: "10px 12px", background: "var(--panel-2)",
                         border: "1px solid var(--border)", borderRadius: 8, wordBreak: "break-all" }}>{token.token}</code>
          <button className="ghost-btn" style={{ marginTop: 10 }} onClick={() => setToken(null)}>Done</button>
        </div>
      )}

      <div className="panel settings-card">
        <h2>Agents</h2>
        {agents && agents.length ? (
          <div className="table-scroll always">
            <table className="data-table">
              <thead><tr><th>Name</th><th>Kind</th><th>Role</th><th>OIDC subject</th><th>Extra deny</th><th>Req/min</th><th>Block ≥</th><th>Status</th><th></th></tr></thead>
              <tbody>
                {agents.map((a) => (
                  <tr key={a.id} style={{ opacity: a.active ? 1 : 0.5 }}>
                    <td><strong>{a.name}</strong><div className="muted" style={{ fontSize: 11 }}>{a.prefix}...</div></td>
                    <td className="muted">{a.kind}</td>
                    <td>
                      <select value={a.role || ""} onChange={(e) => setAgentRole(a, e.target.value)}>
                        <option value="">none</option>
                        {roles.map((r) => <option key={r.id} value={r.name}>{r.name}{r.enforce ? " (enforce)" : ""}</option>)}
                      </select>
                    </td>
                    <td>
                      <input defaultValue={a.oidc_subject || ""} placeholder="spn / client_id"
                             style={{ width: 120 }} title="JWT subject that maps a workload token to this agent"
                             onBlur={(e) => { const v = e.target.value.trim(); if (v !== (a.oidc_subject || "")) setAgentSubject(a, v); }} />
                    </td>
                    <td>
                      <input defaultValue={(a.deny || []).join(", ")} placeholder="*prod*, *delete*"
                             style={{ width: 130 }} title="Per-agent extra deny globs (tighten the role)"
                             onBlur={(e) => { const v = e.target.value; if (v !== (a.deny || []).join(", ")) setAgentDeny(a, v); }} />
                    </td>
                    <td>
                      <input type="number" min="0" defaultValue={a.rate_limit || 0}
                             style={{ width: 60 }} title="Gateway requests/min for this agent (0 = inherit the org limit)"
                             onBlur={(e) => { const v = parseInt(e.target.value || "0", 10); if (v !== (a.rate_limit || 0)) setAgentPolicy(a, { rate_limit: v }); }} />
                    </td>
                    <td>
                      <select value={a.block_severity || ""}
                              title="Stricter gateway block threshold for this agent (the stricter of agent vs org wins)"
                              onChange={(e) => setAgentPolicy(a, { block_severity: e.target.value })}>
                        <option value="">inherit</option>
                        <option value="low">low</option>
                        <option value="suspicious">suspicious</option>
                        <option value="high">high</option>
                        <option value="critical">critical</option>
                      </select>
                    </td>
                    <td>{a.active
                      ? <span className="cat cat-unsanctioned_ai">active</span>
                      : <span className="cat cat-secret_leak">disabled</span>}</td>
                    <td className="nowrap">
                      <button className="link-btn" onClick={() => rotate(a)}>Rotate</button>
                      {a.active && <button className="link-btn" style={{ marginLeft: 12 }}
                                           title="Mint a 1-hour session token (JWT), the long-lived ag_ credential stays offline"
                                           onClick={() => mintToken(a)}>Session token</button>}
                      {a.active && <button className="link-btn" style={{ marginLeft: 12 }}
                                           title="Issue a capability passport: a signed scope (servers, tools, commands, providers), at most a day"
                                           onClick={() => setPass(a)}>Passport</button>}
                      {a.active && <button className="link-btn" style={{ marginLeft: 12, color: "var(--crit)" }}
                                           onClick={() => disable(a)}>Disable</button>}
                      {!a.active && <button className="link-btn" style={{ marginLeft: 12 }}
                                            onClick={() => enable(a)}>Enable</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <p className="muted">No agents yet. Register one to give an AI agent a verifiable identity.</p>}
      </div>

      {/* Least-privilege roles */}
      <div className="page-grid">
      <div className="panel settings-card">
        <h2>Register an agent</h2>
        <div className="override-row">
          <input placeholder="agent name (e.g. billing-bot)" value={draft.name}
                 onChange={(e) => setDraft((d) => ({ ...d, name: e.target.value }))} />
          <select value={draft.kind} onChange={(e) => setDraft((d) => ({ ...d, kind: e.target.value }))}>
            <option value="service">service (autonomous)</option>
            <option value="interactive">interactive (human-in-the-loop)</option>
          </select>
          <input placeholder="OIDC subject (optional)" value={draft.oidc_subject}
                 title="JWT sub/client_id if this agent authenticates with a workload OIDC token"
                 onChange={(e) => setDraft((d) => ({ ...d, oidc_subject: e.target.value }))} />
          <button className="primary-btn slim" onClick={create} disabled={busy}>{busy ? "..." : "Create agent"}</button>
        </div>
      </div>

      <div className="panel settings-card">
        <h2>Workload identity (OIDC)</h2>
        <p className="muted" style={{ marginTop: 0 }}>Optionally trust JWTs from your workload
           IdP as agent credentials (instead of Palivane's <code>ag_</code> token). A token whose
           <code> iss</code> matches and validates against the issuer's JWKS is mapped to the agent
           whose <strong>OIDC subject</strong> equals the token's <code>sub</code>/<code>client_id</code>.</p>
        <div className="override-row">
          <input placeholder="issuer (https://idp.example)" value={oidc.agent_oidc_issuer}
                 onChange={(e) => setOidc((o) => ({ ...o, agent_oidc_issuer: e.target.value }))} />
          <input placeholder="JWKS URI (optional; discovered if blank)" value={oidc.agent_oidc_jwks}
                 onChange={(e) => setOidc((o) => ({ ...o, agent_oidc_jwks: e.target.value }))} />
          <input placeholder="audience (optional)" value={oidc.agent_oidc_audience}
                 onChange={(e) => setOidc((o) => ({ ...o, agent_oidc_audience: e.target.value }))} />
        </div>
        <label style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 12, fontSize: 14 }}>
          <input type="checkbox" checked={oidc.agent_attestation_enforce}
                 onChange={(e) => setOidc((o) => ({ ...o, agent_attestation_enforce: e.target.checked }))} />
          Block tool calls that aren't OIDC-attested
          <span className="muted" style={{ fontSize: 12 }}>
            (off = flag only; a bearer <code>ag_</code> token or none is flagged either way)</span>
        </label>
        <button className="primary-btn slim" style={{ marginTop: 10 }} onClick={saveOidc}>Save workload identity</button>
      </div>
      </div>

      {pass && (
        <div className="panel settings-card">
          <h2>Passport for {pass.name}</h2>
          <p className="muted" style={{ fontSize: 12 }}>A signed token naming what this agent may do, for at most a day. The hook
             refuses tool calls outside it and the gateway refuses providers outside it, whatever the role says. Leave a field
             blank to leave that dimension open. Globs allowed: <code>git *</code>, <code>read_*</code>. Hand it to the agent as
             <code> PALIVANE_PASSPORT</code> for the hook, or as its gateway API key.</p>
          <div className="field-grid">
            <label>Valid for (minutes)<input type="number" min="1" max="1440" value={passDraft.ttl_minutes} onChange={(e) => setPassDraft((d) => ({ ...d, ttl_minutes: e.target.value }))} /></label>
            <label>Providers<input placeholder="anthropic, openai, gemini" value={passDraft.providers} onChange={(e) => setPassDraft((d) => ({ ...d, providers: e.target.value }))} /></label>
            <label>MCP servers<input placeholder="files-mcp, github-mcp" value={passDraft.servers} onChange={(e) => setPassDraft((d) => ({ ...d, servers: e.target.value }))} /></label>
            <label>Tools<input placeholder="read_file, Bash, list_*" value={passDraft.tools} onChange={(e) => setPassDraft((d) => ({ ...d, tools: e.target.value }))} /></label>
            <label className="field-wide">Shell commands<input placeholder="git *, npm test, pytest *" value={passDraft.commands} onChange={(e) => setPassDraft((d) => ({ ...d, commands: e.target.value }))} /></label>
            <label className="field-wide">Note<input placeholder="release day, ticket SEC-42" value={passDraft.note} onChange={(e) => setPassDraft((d) => ({ ...d, note: e.target.value }))} /></label>
          </div>
          <div className="form-row" style={{ gap: 10 }}>
            <button className="primary-btn slim" onClick={issuePassport}>Issue passport</button>
            <button className="mini-btn" onClick={() => setPass(null)}>Cancel</button>
          </div>
        </div>
      )}

      <div className="panel settings-card">
        <h2>Passports <span className="count-pill">{passports.length}</span></h2>
        <p className="muted" style={{ fontSize: 12 }}>Live capability scopes. An MCP server handed a passport can check it with
           <code> GET /api/passports/verify?token=</code> and any capture key.</p>
        {passports.length === 0 ? <p className="muted">No live passports.</p> : (
          <div className="table-scroll">
            <table className="data-table">
              <thead><tr><th>Agent</th><th>Scope</th><th>Issued</th><th>Expires</th><th>Uses</th><th>Note</th><th></th></tr></thead>
              <tbody>
                {passports.map((p) => (
                  <tr key={p.id}>
                    <td><strong>{p.agent}</strong></td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {["servers", "tools", "commands", "providers"].filter((k) => (p.scope[k] || []).length).map((k) => `${k}: ${p.scope[k].join(", ")}`).join(" · ") || "unrestricted"}
                    </td>
                    <td className="muted nowrap">{p.issued_by}</td>
                    <td className="muted nowrap">{p.expires_at ? new Date(p.expires_at + (p.expires_at.endsWith("Z") ? "" : "Z")).toLocaleString() : "-"}</td>
                    <td>{p.uses}</td>
                    <td className="muted cell-clip">{p.note}</td>
                    <td><button className="link-btn" style={{ color: "var(--crit)" }} onClick={() => revokePassport(p.id)}>Revoke</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AttestedCommits />

      <div className="panel settings-card">
        <h2>Roles (least-privilege)</h2>
        <p className="muted" style={{ marginTop: 0 }}>Limit which MCP tools/servers an agent may
           call. Allow-lists are globs (<code>invoices.*</code>, <code>mcp.acme.*</code>);
           <code> deny</code> wins. <strong>Monitor</strong> logs an out-of-role call as a finding;
           <strong> enforce</strong> blocks it.</p>

        {roles.length > 0 && (
          <div className="table-scroll always">
            <table className="data-table" style={{ marginBottom: 16 }}>
              <thead><tr><th>Role</th><th>Allow tools</th><th>Allow servers</th><th>Commands</th><th>Data scopes</th><th>Deny</th><th>Mode</th><th></th></tr></thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.id}>
                    <td><strong>{r.name}</strong>{r.default_allow && <span className="muted" style={{ fontSize: 11 }}> · default-allow</span>}</td>
                    <td className="muted">{r.allow_tools.join(", ") || "-"}</td>
                    <td className="muted">{r.allow_servers.join(", ") || "-"}</td>
                    <td className="muted">{r.allow_commands.join(", ") || "-"}</td>
                    <td className="muted">{r.data_scopes.join(", ") || "-"}</td>
                    <td className="muted">{r.deny.join(", ") || "-"}</td>
                    <td>{r.enforce
                      ? <span className="cat cat-secret_leak">enforce</span>
                      : <span className="cat cat-dangerous_command">monitor</span>}</td>
                    <td><button className="link-btn" style={{ color: "var(--crit)" }} onClick={() => delRole(r)}>Delete</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="override-form">
          <div className="override-row">
            <input placeholder="role name (e.g. billing)" value={roleDraft.name}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, name: e.target.value }))} />
          </div>
          <div className="override-row">
            <input placeholder="allow tools (invoices.*, read.*)" value={roleDraft.allow_tools}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, allow_tools: e.target.value }))} />
            <input placeholder="allow servers (mcp.acme.*)" value={roleDraft.allow_servers}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, allow_servers: e.target.value }))} />
            <input placeholder="deny (*delete*, *.prod)" value={roleDraft.deny}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, deny: e.target.value }))} />
          </div>
          <div className="override-row">
            <input placeholder="allow shell commands (kubectl get*, ls*)" value={roleDraft.allow_commands}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, allow_commands: e.target.value }))} />
            <input placeholder="data scopes (pii_exposure, secret_leak)" value={roleDraft.data_scopes}
                   onChange={(e) => setRoleDraft((d) => ({ ...d, data_scopes: e.target.value }))} />
          </div>
          <div className="override-checks">
            <button type="button" className={`chip-toggle ${roleDraft.default_allow ? "on" : ""}`}
                    onClick={() => setRoleDraft((d) => ({ ...d, default_allow: !d.default_allow }))}>
              {roleDraft.default_allow ? "default-allow" : "default-deny"}
            </button>
            <button type="button" className={`chip-toggle ${roleDraft.enforce ? "on" : ""}`}
                    onClick={() => setRoleDraft((d) => ({ ...d, enforce: !d.enforce }))}>
              {roleDraft.enforce ? "enforce (block)" : "monitor (log only)"}
            </button>
          </div>
          <button className="primary-btn slim" onClick={saveRole}>Save role</button>
        </div>
      </div>
    </div>
  );
}
