"""Exportable evidence pack for the compliance mapping.

One control per row of ``FRAMEWORK_LABELS``: the policy status from the live catalog,
and what Palivane actually recorded in a date range. Recorded evidence is read from
stores that already exist. Nothing here detects.

  * findings — ``Finding`` rows whose ``last_seen`` falls in the window, attributed to
    a control by the check on each stored signal (``policies.catalog_check_for_signal``).
    Logging controls that no detection check is tagged with (ISO 42001 A.6.2.8 and
    A.8.4, EU AI Act Art.12) get the window's findings as the event log itself.
  * commit attestations — rows ``attest.register`` wrote (``CommitAttestation``),
    the record that a commit was AI-assisted and which findings fell in its window.
    Attached to the provenance and event-log controls.
  * the assessment closeout — ``closeout.build_closeout`` for the same number of days,
    cited on the controls its sections speak to (monitoring, data, use, verification).

The pack never includes finding content, signal evidence text, or the attestation
HMAC. Identifiers, counts, and the closeout's own aggregates are the record.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from .models import CommitAttestation, Finding
from .policies import (FRAMEWORK_LABELS, FRAMEWORK_SOURCES, catalog_check_for_signal,
                       compliance_report)

# How many finding rows to read, and how many ids to list per control. The count is
# the number read; ``truncated`` says the window had more than the cap.
_FINDING_CAP = 20_000
_ID_CAP = 50
_ATTEST_CAP = 1_000

# Controls whose evidence is the log of what happened, not a single detection check.
# ISO/IEC 42001 A.6.2.8 (event logs) and A.8.4 (communication of incidents), and the
# EU AI Act's record-keeping article, which the catalog lists and no check is tagged
# with — the findings and the commit register are the record.
_LOG_CONTROLS = {
    ("iso_42001", "A.6.2.8"),
    ("iso_42001", "A.8.4"),
    ("eu_ai_act", "Art.12"),
}
# Commit attestations are the provenance of an AI-assisted change and the note that
# development in that window was checked. A.7.5 and A.6.2.3 have no detection check.
_PROVENANCE_CONTROLS = {
    ("iso_42001", "A.7.5"),
    ("iso_42001", "A.6.2.3"),
}
# Which slice of the closeout a control cites. The full closeout is also on the pack.
_CLOSEOUT_SLICE = {
    ("iso_42001", "A.6.2.6"): "monitoring",
    ("iso_42001", "A.2.2"): "use",
    ("iso_42001", "A.9.2"): "use",
    ("iso_42001", "A.9.4"): "use",
    ("iso_42001", "A.4.3"): "data",
    ("iso_42001", "A.5.4"): "individuals",
    ("iso_42001", "A.6.2.4"): "verification",
    ("owasp_llm", "LLM02"): "data",
    ("nist_ai_rmf", "MEASURE"): "verification",
    ("eu_ai_act", "Art.10"): "data",
    ("eu_ai_act", "Art.15"): "monitoring",
}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def _attest_item(row: CommitAttestation) -> dict:
    """What an auditor needs to find the commit. Not the HMAC, not the subject line."""
    return {
        "sha": row.sha,
        "repo": row.repo or "",
        "agent": row.agent or "",
        "actor": row.actor or "",
        "findings": row.findings or 0,
        "blocked": row.blocked or 0,
        "tool_calls": row.tool_calls or 0,
        "window_start": _iso(row.window_start),
        "window_end": _iso(row.window_end),
        "created_at": _iso(row.created_at),
    }


def _findings_item(recorded: str, count: int, by_check: dict[str, int],
                   ids: list[int], first: datetime | None, last: datetime | None) -> dict:
    shown = ids[:_ID_CAP]
    return {
        "source": "findings",
        "recorded": recorded,
        "count": count,
        "by_check": by_check,
        "finding_ids": shown,
        "finding_ids_truncated": len(ids) > len(shown),
        "first_seen": _iso(first),
        "last_seen": _iso(last),
    }


def _closeout_item(kind: str, closeout: dict) -> dict:
    confirmed = closeout.get("confirmed") or {}
    precision = closeout.get("precision") or {}
    planes = closeout.get("planes") or []
    reporting = sum(1 for p in planes if p.get("reporting"))
    if kind == "monitoring":
        detail = {"planes_reporting": reporting, "planes": len(planes),
                  "by_plane": {p.get("plane"): p.get("findings", 0) for p in planes}}
        recorded = (f"{reporting} of {len(planes)} capture planes reported in the window "
                    f"({', '.join(f'{k}: {v}' for k, v in detail['by_plane'].items())})")
        count = reporting
    elif kind == "use":
        detail = {"unsanctioned_tools": closeout.get("unsanctioned_tools") or 0,
                  "enforce": (closeout.get("enforce") or {}).get("ready")}
        n = detail["unsanctioned_tools"]
        recorded = (f"{n} unsanctioned AI {'tool' if n == 1 else 'tools'} in the inventory; "
                    f"enforce recommendation ready={detail['enforce']}")
        count = n
    elif kind == "individuals":
        detail = {"pii": confirmed.get("pii") or 0, "phi": confirmed.get("phi") or 0}
        recorded = f"confirmed personal data: {detail['pii']} PII, {detail['phi']} PHI"
        count = detail["pii"] + detail["phi"]
    elif kind == "verification":
        detail = {"judged": precision.get("judged") or 0,
                  "actionable": precision.get("actionable") or 0,
                  "verdict": precision.get("verdict") or ""}
        recorded = (f"precision readout: {detail['judged']} reviewed, "
                    f"verdict {detail['verdict'] or 'none'}")
        count = detail["judged"]
    else:  # data
        detail = {"secrets": confirmed.get("secrets") or 0,
                  "pii": confirmed.get("pii") or 0,
                  "phi": confirmed.get("phi") or 0,
                  "findings": confirmed.get("findings") or 0}
        recorded = (f"confirmed leaks: {detail['secrets']} secrets, "
                    f"{detail['pii']} PII, {detail['phi']} PHI "
                    f"({detail['findings']} findings)")
        count = detail["findings"]
    return {"source": "closeout", "recorded": recorded, "count": count, "detail": detail}


def build_evidence_pack(db: Session, tenant_id: int, disabled: set[str],
                        days: int = 30, *, org: str = "",
                        now: datetime | None = None) -> dict:
    """The pack for one tenant. ``days`` is the window ending at ``now`` (UTC)."""
    days = max(1, min(int(days), 365))
    now = now or _now()
    start = now - timedelta(days=days)

    loaded = (db.query(Finding.id, Finding.signals, Finding.last_seen)
              .filter(Finding.tenant_id == tenant_id,
                      Finding.last_seen >= start,
                      Finding.last_seen <= now)
              .order_by(Finding.last_seen.desc(), Finding.id.desc())
              .limit(_FINDING_CAP + 1).all())
    findings_truncated = len(loaded) > _FINDING_CAP
    loaded = loaded[:_FINDING_CAP]

    # check -> (count, ids newest-first, first_seen, last_seen)
    by_check: dict[str, list] = {}
    all_ids: list[int] = []
    all_first: datetime | None = None
    all_last: datetime | None = None
    for fid, signals, seen in loaded:
        all_ids.append(fid)
        if seen is not None:
            all_first = seen if all_first is None or seen < all_first else all_first
            all_last = seen if all_last is None or seen > all_last else all_last
        keys = {catalog_check_for_signal(s) for s in (signals or [])}
        keys.discard("")
        for key in keys:
            slot = by_check.setdefault(key, [0, [], None, None])
            slot[0] += 1
            slot[1].append(fid)
            if seen is not None:
                slot[2] = seen if slot[2] is None or seen < slot[2] else slot[2]
                slot[3] = seen if slot[3] is None or seen > slot[3] else slot[3]

    attestations = (db.query(CommitAttestation)
                    .filter(CommitAttestation.tenant_id == tenant_id,
                            CommitAttestation.created_at >= start,
                            CommitAttestation.created_at <= now)
                    .order_by(CommitAttestation.created_at.desc(), CommitAttestation.id.desc())
                    .limit(_ATTEST_CAP).all())
    attest_items = [_attest_item(r) for r in attestations]

    from .closeout import build_closeout
    closeout = build_closeout(db, tenant_id, days, now=now)

    report = compliance_report(disabled)
    controls = []
    for fw in report["frameworks"]:
        fam = fw["framework"]
        for control in fw["controls"]:
            code = control["code"]
            pair = (fam, code)
            evidence: list[dict] = []
            covering = control["checks"]
            if covering:
                matched: dict[str, int] = {}
                ids: list[int] = []
                first = last = None
                for key in covering:
                    slot = by_check.get(key)
                    if not slot:
                        continue
                    matched[key] = slot[0]
                    ids.extend(slot[1])
                    if slot[2] is not None and (first is None or slot[2] < first):
                        first = slot[2]
                    if slot[3] is not None and (last is None or slot[3] > last):
                        last = slot[3]
                # A finding with two mapped checks on one control was counted per check.
                # The id list is deduped so the count of ids is the finding count.
                seen_ids: list[int] = []
                dup = set()
                for i in ids:
                    if i not in dup:
                        dup.add(i)
                        seen_ids.append(i)
                # by_check lists ids newest-first within a check; across checks, follow
                # the window order (all_ids is newest-first) so the sample is the latest.
                rank = {i: n for n, i in enumerate(all_ids)}
                seen_ids.sort(key=lambda i: rank.get(i, len(all_ids)))
                n = len(seen_ids)
                if n:
                    breakdown = ", ".join(f"{k}: {v}" for k, v in sorted(matched.items()))
                    recorded = f"{n} {'finding' if n == 1 else 'findings'} ({breakdown})"
                else:
                    recorded = "No findings for the mapped checks were recorded in this window."
                evidence.append(_findings_item(recorded, n, matched, seen_ids, first, last))
            if pair in _LOG_CONTROLS:
                n = len(all_ids)
                recorded = (f"{n} {'finding' if n == 1 else 'findings'} recorded in the window"
                            if n else "No findings were recorded in this window.")
                evidence.append(_findings_item(recorded, n, {}, all_ids, all_first, all_last))
                evidence.append({
                    "source": "commit_attestations",
                    "recorded": (_attest_recorded(len(attest_items))),
                    "count": len(attest_items),
                    "commits": attest_items,
                })
            elif pair in _PROVENANCE_CONTROLS:
                evidence.append({
                    "source": "commit_attestations",
                    "recorded": _attest_recorded(len(attest_items)),
                    "count": len(attest_items),
                    "commits": attest_items,
                })
            kind = _CLOSEOUT_SLICE.get(pair)
            if kind:
                evidence.append(_closeout_item(kind, closeout))
            controls.append({
                "framework": fam,
                "code": code,
                "name": control["name"],
                "policy_status": control["status"],
                "checks": covering,
                "enabled_checks": control["enabled_checks"],
                "evidence": evidence,
            })

    return {
        "org": org,
        "generated_at": now.isoformat(),
        "date_range": {"start": start.isoformat(), "end": now.isoformat(),
                       "days": days, "timezone": "UTC"},
        "citations": dict(FRAMEWORK_SOURCES),
        "truncated": findings_truncated,
        "note": ("policy_status is whether a mapped detection check is enabled. "
                 "evidence is what Palivane recorded in date_range. A control can be "
                 "covered and have no events, or have events while its check is off. "
                 "ISO/IEC 42001 titles are control numbers and short titles only."),
        "sources": {
            "findings": {
                "description": "Findings with last_seen in the window, counted by the "
                               "check on each stored signal.",
                "count": len(all_ids),
            },
            "commit_attestations": {
                "description": "AI-assisted commits registered by the git hook "
                               "(app/attest.py) with created_at in the window.",
                "count": len(attest_items),
                "commits": attest_items,
            },
            "closeout": {
                "description": "Assessment closeout for the same window (app/closeout.py): "
                               "capture planes, unsanctioned tools, confirmed leaks, precision.",
                "report": closeout,
            },
        },
        "controls": controls,
        "frameworks": list(FRAMEWORK_LABELS),
    }


def _attest_recorded(n: int) -> str:
    if not n:
        return "No AI-assisted commits were registered in this window."
    return f"{n} AI-assisted {'commit' if n == 1 else 'commits'} registered"


def evidence_csv_rows(pack: dict) -> list[list[str]]:
    """Flat rows: one per control per evidence item, or one empty row when a control
    has none. The date range is on every row so a pasted sheet still says when."""
    start = (pack.get("date_range") or {}).get("start") or ""
    end = (pack.get("date_range") or {}).get("end") or ""
    rows = [["framework", "control", "control_name", "policy_status",
             "date_start", "date_end", "evidence_source", "recorded", "count"]]
    for c in pack.get("controls") or []:
        items = c.get("evidence") or []
        if not items:
            rows.append([c["framework"], c["code"], c["name"], c["policy_status"],
                         start, end, "", "", "0"])
            continue
        for ev in items:
            rows.append([c["framework"], c["code"], c["name"], c["policy_status"],
                         start, end, ev.get("source") or "", ev.get("recorded") or "",
                         str(ev.get("count") if ev.get("count") is not None else "")])
    return rows
