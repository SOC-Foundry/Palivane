import { useEffect, useRef, useState } from "react";

function RiskBadge({ severity, score }) {
  return (
    <span className={`badge sev-${severity}`}>
      {score} · {severity}
    </span>
  );
}

function timeAgo(iso) {
  if (!iso) return "";
  const then = new Date(iso.endsWith("Z") ? iso : iso + "Z").getTime();
  const secs = Math.max(0, (Date.now() - then) / 1000);
  if (secs < 60) return "just now";
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`;
  return `${Math.floor(secs / 86400)}d ago`;
}

const SURFACE = {
  llm_io: { label: "protect-ai", cls: "atk" },
  ai_usage: { label: "shadow-ai", cls: "ai" },
  mcp: { label: "mcp", cls: "atk" },
  agent_tools: { label: "agent tools", cls: "atk" },
  deps: { label: "deps", cls: "ai" },
  ide: { label: "ide", cls: "ai" },
  secrets: { label: "secrets", cls: "atk" },
  collab: { label: "collab", cls: "ai" },
  skill_package: { label: "skills", cls: "atk" },
};

const CAT_LABEL = {
  prompt_injection: "Prompt injection", jailbreak: "Jailbreak",
  data_exfiltration: "Data exfiltration", secret_leak: "Secret leak",
  pii_exposure: "PII exposure", phi_exposure: "PHI (HIPAA)", source_code_leak: "Source/IP leak",
  confidential_data: "Confidential data", unsanctioned_ai: "Unsanctioned AI",
  mcp_untrusted_server: "Untrusted MCP server", sensitive_resource_access: "Sensitive resource",
  dangerous_command: "Dangerous command", tool_poisoning: "Tool poisoning",
  unsafe_autonomy: "Unsafe autonomy", dependency_risk: "Dependency risk",
  credential_at_rest: "Credential at rest", data_oversharing: "Data oversharing",
  agent_authz: "Least-privilege", ai_generated: "AI-generated",
  ci_workflow_risk: "CI workflow risk",
};

const SEV_RANK = { benign: 0, low: 1, suspicious: 2, high: 3, critical: 4 };
// What the person a finding belongs to answered (Your findings).
const OWNER_LABEL = { fixed: "fixed", not_mine: "not mine", approved: "approved use", false_alarm: "false alarm" };
const ACTIONABLE = new Set(["suspicious", "high", "critical"]);

// The queue's severity filter ("actionable" = warn+, "" = all). Review mode walks the same set,
// so what it steps through is what the queue shows.
export function matchesSeverity(f, filter) {
  if (filter === "actionable") return ACTIONABLE.has(f.severity);
  return !filter || f.severity === filter;
}

// One incident = same actor, same surface, same signal-category set. Repeats of the exact
// same event already fold server-side (seen_count); this collapses the *variations* one
// noisy actor/session produces into a single triageable row.
function groupFindings(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = [f.sender || "", f.surface, (f.categories || []).join(",")].join("|");
    let g = groups.get(key);
    if (!g) {
      g = { key, sender: f.sender, surface: f.surface, categories: f.categories || [],
            items: [], events: 0, worst: f, latest: f };
      groups.set(key, g);
    }
    g.items.push(f);
    g.events += f.seen_count || 1;
    if ((SEV_RANK[f.severity] ?? 0) > (SEV_RANK[g.worst.severity] ?? 0) ||
        ((SEV_RANK[f.severity] ?? 0) === (SEV_RANK[g.worst.severity] ?? 0) &&
         f.risk_score > g.worst.risk_score)) g.worst = f;
    if ((f.last_seen || f.created_at) > (g.latest.last_seen || g.latest.created_at)) g.latest = f;
  }
  return [...groups.values()].sort((a, b) =>
    (b.latest.last_seen || b.latest.created_at || "").localeCompare(
      a.latest.last_seen || a.latest.created_at || ""));
}

// The row checkbox: a click selects without opening the finding.
function Pick({ checked, partial = false, onChange, label }) {
  const ref = useRef(null);
  useEffect(() => { if (ref.current) ref.current.indeterminate = partial && !checked; }, [partial, checked]);
  return (
    <input ref={ref} type="checkbox" className="row-pick" checked={checked} aria-label={label}
           onClick={(e) => e.stopPropagation()} onChange={(e) => onChange(e.target.checked)} />
  );
}

function FindingRow({ f, selectedId, onSelect, picked, onPick }) {
  const surf = SURFACE[f.surface];
  return (
    <li
      className={`finding-row sev-row-${f.severity} ${f.id === selectedId ? "active" : ""} ${picked ? "picked" : ""}`}
      onClick={() => onSelect(f.id)}
    >
      {onPick && <Pick checked={picked} onChange={(on) => onPick([f.id], on)} label="Select finding" />}
      <RiskBadge severity={f.severity} score={f.risk_score} />
      <div className="finding-main">
        <div className="finding-subject">
          {f.subject || "(no subject)"}
          {(f.seen_count || 1) > 1 && (
            <span className="seen-badge" title={`seen ${f.seen_count} times`}>×{f.seen_count}</span>
          )}
          {f.top_signals?.[0] && (
            <span className="finding-what">
              {f.top_signals[0].title}
              {f.top_signals[0].evidence && <code>{f.top_signals[0].evidence}</code>}
            </span>
          )}
        </div>
        <div className="finding-meta">
          {surf && <span className={`tag tag-${surf.cls}`}>{surf.label}</span>}
          <span className="chan">{f.channel}</span>
          {f.sender && <span className="sender">{f.sender}</span>}
          {f.ai_generated && <span className="tag tag-ai">AI-generated</span>}
          {f.attack_intent && <span className="tag tag-atk">attack intent</span>}
          {f.owner_response && (
            <span className={`tag ${f.owner_response.action === "false_alarm" ? "tag-owner-fa" : "tag-owner"}`}
                  title={f.owner_response.note ? `${f.owner_response.by}: ${f.owner_response.note}` : f.owner_response.by}>
              owner: {OWNER_LABEL[f.owner_response.action] || f.owner_response.action}
            </span>
          )}
          <span className="finding-age">{timeAgo(f.last_seen || f.created_at)}</span>
        </div>
      </div>
      <div className={`status status-${f.status}`}>{f.status}</div>
    </li>
  );
}

function GroupRow({ g, expanded, onToggle, selectedId, onSelect, onBulkStatus, picked, onPick }) {
  const surf = SURFACE[g.surface];
  const label = (g.categories.length
    ? g.categories.map((c) => CAT_LABEL[c] || c).join(" · ")
    : g.worst.subject || "(no signals)");
  const openIds = g.items.filter((f) => f.status === "open").map((f) => f.id);
  return (
    <>
      {/* One click both opens the worst finding's detail AND expands the members — so a
          click always populates the detail pane (never "clicked a row, nothing opened"),
          with the individual occurrences right there if you want a specific one. */}
      <li className={`finding-row group-row sev-row-${g.worst.severity} ${expanded ? "expanded" : ""} ${g.worst.id === selectedId ? "active" : ""}`}
          onClick={() => { onSelect(g.worst.id); onToggle(); }}>
        {onPick && (() => {
          const ids = g.items.map((f) => f.id);
          const n = ids.filter((id) => picked.has(id)).length;
          return <Pick checked={n === ids.length} partial={n > 0} onChange={(on) => onPick(ids, on)}
                       label="Select every finding in this group" />;
        })()}
        <RiskBadge severity={g.worst.severity} score={g.worst.risk_score} />
        <div className="finding-main">
          <div className="finding-subject">
            {label}
            <span className="count-pill group-count" title={`${g.events} events across ${g.items.length} findings`}>
              {g.events > g.items.length ? `${g.items.length} · ${g.events} events` : g.items.length}
            </span>
            {g.worst.top_signals?.[0] && (
              <span className="finding-what">
                {g.worst.top_signals[0].title}
                {g.worst.top_signals[0].evidence && <code>{g.worst.top_signals[0].evidence}</code>}
              </span>
            )}
          </div>
          <div className="finding-meta">
            {surf && <span className={`tag tag-${surf.cls}`}>{surf.label}</span>}
            {g.sender && <span className="sender">{g.sender}</span>}
            <span className="finding-age">{timeAgo(g.latest.last_seen || g.latest.created_at)}</span>
          </div>
        </div>
        {onBulkStatus && openIds.length > 0 && (
          <div className="group-actions" onClick={(e) => e.stopPropagation()}>
            <button className="ghost-btn slim" title="Mark every open finding in this group triaged"
                    onClick={() => onBulkStatus(openIds, "triaged")}>triage all</button>
            <button className="ghost-btn slim" title="Dismiss every open finding in this group"
                    onClick={() => onBulkStatus(openIds, "dismissed")}>dismiss all</button>
          </div>
        )}
        <span className="group-chevron">{expanded ? "▾" : "▸"}</span>
      </li>
      {expanded && g.items.map((f) => (
        <FindingRow key={f.id} f={f} selectedId={selectedId} onSelect={onSelect}
                    picked={picked?.has(f.id)} onPick={onPick} />
      ))}
    </>
  );
}

export default function FindingsList({ findings, selectedId, onSelect, filter, onFilter,
                                       status, onStatus, onConnect, onBulkStatus }) {
  const severities = ["actionable", "", "critical", "high", "suspicious", "low", "benign"];
  const surfaces = ["", "llm_io", "ai_usage", "mcp", "agent_tools", "deps", "ide", "secrets", "collab", "skill_package"];
  const [surface, setSurface] = useState("");
  const [grouped, setGrouped] = useState(true);
  const [expanded, setExpanded] = useState(() => new Set());
  // Ticked findings for the bulk bar. Kept to ids still loaded, so a finding that left the
  // queue (closed elsewhere, filtered out) can never be acted on unseen.
  const [picked, setPicked] = useState(() => new Set());
  const [reason, setReason] = useState("false_positive");
  const [busy, setBusy] = useState(false);
  const [bulkErr, setBulkErr] = useState("");

  let shown = surface ? findings.filter((f) => f.surface === surface) : findings;
  shown = shown.filter((f) => matchesSeverity(f, filter));

  const groups = grouped ? groupFindings(shown) : null;
  const shownIds = shown.map((f) => f.id);
  const pickedShown = shownIds.filter((id) => picked.has(id));

  useEffect(() => {
    const live = new Set(findings.map((f) => f.id));
    setPicked((prev) => {
      const next = new Set([...prev].filter((id) => live.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [findings]);

  function pick(ids, on) {
    setPicked((prev) => {
      const next = new Set(prev);
      ids.forEach((id) => (on ? next.add(id) : next.delete(id)));
      return next;
    });
  }

  async function bulk(status) {
    if (!onBulkStatus || pickedShown.length === 0) return;
    setBusy(true);
    setBulkErr("");
    try {
      await onBulkStatus(pickedShown, status, status === "dismissed" ? reason : "");
      setPicked(new Set());
    } catch (e) {
      setBulkErr(String(e.message || e).replace(/^\d+:\s*/, ""));
    } finally {
      setBusy(false);
    }
  }

  // A finding opened by URL (/app/findings/:id) can sit inside a collapsed group, where
  // its row is never rendered at all — the detail pane opens but the list shows nothing
  // selected, which reads as a broken link. Open its group once on arrival. Deliberately
  // not derived-on-every-render: seeding the set instead means the chevron still collapses
  // the group afterwards, rather than fighting a value recomputed under it.
  useEffect(() => {
    if (selectedId == null || !groups) return;
    const g = groups.find((x) => x.items.some((f) => f.id === selectedId));
    if (g) setExpanded((prev) => (prev.has(g.key) ? prev : new Set(prev).add(g.key)));
    // `groups` is derived from these; depending on it directly would re-run every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId, grouped, findings]);

  function toggle(key) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  }

  return (
    <div className="findings panel">
      <div className="findings-head">
        <h2>
          {onBulkStatus && shownIds.length > 0 && (
            <Pick checked={pickedShown.length === shownIds.length} partial={pickedShown.length > 0}
                  onChange={(on) => pick(shownIds, on)} label="Select every finding shown" />
          )}
          Queue <span className="count-pill">{grouped ? groups.length : shown.length}</span>
        </h2>
        <div className="findings-filters">
          <label className="group-toggle" title="Collapse similar findings (same user, surface, and signal types) into one incident row">
            <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} />
            group
          </label>
          <select value={surface} onChange={(e) => setSurface(e.target.value)}>
            {surfaces.map((s) => (
              <option key={s} value={s}>{s === "" ? "all surfaces" : (SURFACE[s]?.label || s)}</option>
            ))}
          </select>
          <select value={filter} onChange={(e) => onFilter(e.target.value)}>
            {severities.map((s) => (
              <option key={s} value={s}>
                {s === "actionable" ? "actionable (warn+)" : s === "" ? "all severities" : s}
              </option>
            ))}
          </select>
          <select value={status} onChange={(e) => onStatus(e.target.value)}>
            <option value="open">open</option>
            <option value="">any status</option>
            <option value="triaged">triaged</option>
            <option value="dismissed">dismissed</option>
          </select>
        </div>
      </div>
      {shown.length === 0 && findings.length === 0 && (
        <div className="empty empty-onboard">
          <p><strong>Nothing in the queue.</strong></p>
          <p>New findings land here as capture sources see risky activity, or loosen the
             status / severity filters to see everything recorded.</p>
          {onConnect && <button className="primary-btn slim" onClick={onConnect}>Connect a source →</button>}
        </div>
      )}
      {/* The stat tiles above count every finding, this list counts what survives the
          filters, and the default filters are narrow. "No findings match this filter" next
          to a tile reading 33 open looks like a fetch that failed, so say which rows are
          being withheld and offer the control that is withholding them. */}
      {shown.length === 0 && findings.length > 0 && (
        <div className="empty empty-filtered">
          <p><strong>
            {findings.length} {status === "open" ? "open " : ""}
            finding{findings.length === 1 ? "" : "s"}, none matching these filters.
          </strong></p>
          <p>
            {filter === "actionable"
              ? "Nothing recorded here reaches warn level — the queue is quiet, not empty."
              : "Nothing recorded here matches the selected severity."}
          </p>
          <button type="button" className="ghost-btn slim"
                  onClick={() => { onFilter(""); setSurface(""); }}>
            Show everything {status === "open" ? "open" : "recorded"}
          </button>
        </div>
      )}
      {onBulkStatus && pickedShown.length > 0 && (
        <div className="bulk-bar" role="toolbar" aria-label="Bulk actions">
          <strong>{pickedShown.length} selected</strong>
          <button type="button" className="ghost-btn slim" disabled={busy} onClick={() => bulk("triaged")}>Triage</button>
          <span className="bulk-dismiss">
            <select value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Dismissal reason">
              <option value="false_positive">false positive</option>
              <option value="expected">expected</option>
              <option value="accepted_risk">accepted risk</option>
              <option value="duplicate">duplicate</option>
            </select>
            <button type="button" className="ghost-btn slim" disabled={busy} onClick={() => bulk("dismissed")}>Dismiss</button>
          </span>
          {status !== "open" && (
            <button type="button" className="ghost-btn slim" disabled={busy} onClick={() => bulk("open")}>Reopen</button>
          )}
          <button type="button" className="link-btn" onClick={() => setPicked(new Set())}>clear</button>
          {bulkErr && <span className="bulk-err">{bulkErr}</span>}
        </div>
      )}
      <ul className="finding-rows">
        {grouped
          ? groups.map((g) => (
              // A group of one is just a finding — render it as a plain row that opens on
              // the first click, not a folder you expand to reveal a single identical row.
              g.items.length === 1
                ? <FindingRow key={g.key} f={g.items[0]} selectedId={selectedId} onSelect={onSelect}
                              picked={picked.has(g.items[0].id)} onPick={onBulkStatus ? pick : null} />
                : <GroupRow key={g.key} g={g} expanded={expanded.has(g.key)}
                            onToggle={() => toggle(g.key)} selectedId={selectedId}
                            onSelect={onSelect} onBulkStatus={onBulkStatus}
                            picked={picked} onPick={onBulkStatus ? pick : null} />
            ))
          : shown.map((f) => (
              <FindingRow key={f.id} f={f} selectedId={selectedId} onSelect={onSelect}
                          picked={picked.has(f.id)} onPick={onBulkStatus ? pick : null} />
            ))}
      </ul>
    </div>
  );
}
