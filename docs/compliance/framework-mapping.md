# Framework mapping and the evidence pack

The Policies page and `GET /api/compliance/report` map every detection check to the
frameworks an evaluation asks about. The per-check table is
`FRAMEWORK_MAP` in `backend/app/policies.py`. This page says where the identifiers
come from, which ones are deliberately not claimed, and how to export what Palivane
recorded.

This is a mapping of detection checks to published control and technique identifiers.
It is not an ISO/IEC 42001 certificate, not a statement that an organisation meets
the EU AI Act, and not coverage of the whole MITRE ATLAS matrix.

## Where the identifiers come from

| Family | Source |
|---|---|
| `owasp_llm` | OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10), August 2026 |
| `owasp_agentic` | OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10), December 2025 |
| `nist_ai_rmf` | NIST AI RMF 1.0, the four core functions |
| `eu_ai_act` | Regulation (EU) 2024/1689, cited by article number |
| `iso_42001` | ISO/IEC 42001:2023, Annex A, Table A.1. All 38 controls. The catalog stores the control number and the short title only; the requirement text is not reproduced. Confirm a title against a licensed copy of the standard before you put it in a Statement of Applicability. |
| `mitre_atlas` | MITRE ATLAS content release **2026.11** (matrix modified 2026-11-27). Technique ids and names are taken from [`dist/v6/ATLAS-2026.11.yaml`](https://github.com/mitre-atlas/atlas-data/blob/v2026.11/dist/v6/ATLAS-2026.11.yaml) in the [`v2026.11`](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11) tag. That release is 1 matrix, 16 tactics, 137 techniques and 98 sub-techniques. A sub-technique is stored as `Parent: Sub-technique`, which is how ATLAS names it. |

The same citations are on each framework in the JSON report (`source`) and on the
evidence pack (`citations`).

ATLAS in this catalog is the subset the checks address, not the 235 technique and
sub-technique rows in the release. Listing the rest as gaps would say Palivane claims
techniques it does not detect. ISO 42001 is the opposite shape: Table A.1 is the
whole annex, and a control with no check is `not_mapped`.

`AML.T0110` (AI Agent Tool Poisoning) is in 2026.11. The 2026.07 release split it into
`AML.T0110.000` Definition and Instructions, `AML.T0110.001` Implementation, and
`AML.T0110.002` Runtime Response. The tool-poisoning check reads model-visible
definitions (tool descriptions and rules files), which is `AML.T0110` and
`AML.T0110.000`. The implementation and runtime-response sub-techniques are real ids
in the release and are not mapped.

Checks that flag an employee sending secrets, personal data, source, or confidential
material to an external AI service have no ATLAS id. The 2026.11 disclosure techniques
`AML.T0024` (exfiltration via an inference API), `AML.T0085` (data from a
victim-controlled AI service), and `AML.T0136` (exfiltration via the AI user
interface) describe an adversary pulling data out of an AI system the victim runs.
Those checks are mapped under ISO/IEC 42001 A.4.3 (data resources) and, for personal
data, A.5.4.

`AML.T0010.001` (Supply Chain Compromise: Software) is ATLAS's technique for packages
in the AI DevOps lifecycle, including dependency chains. The dependency, IDE-extension,
and CI supply-chain checks are mapped to it on that basis, the same way they are
mapped to OWASP LLM04.

## What each check is mapped to

ISO/IEC 42001 and MITRE ATLAS only. The OWASP, NIST, and EU AI Act columns are
unchanged and live in the same table in code.

| Check | ISO/IEC 42001 | MITRE ATLAS |
|---|---|---|
| Prompt injection | A.6.2.4, A.6.2.6 | AML.T0051, AML.T0051.000, AML.T0051.001 |
| Jailbreak | A.6.2.6, A.9.4 | AML.T0054 |
| System-prompt / data exfiltration | A.4.3, A.6.2.6 | AML.T0069, AML.T0069.002, AML.T0085.003 |
| Hidden characters | A.6.2.6 | AML.T0068 |
| Secret leak | A.4.3, A.6.2.6 | — |
| PII exposure | A.4.3, A.5.4 | — |
| PHI exposure | A.4.3, A.5.4 | — |
| Source / IP leak | A.4.3, A.6.2.6 | — |
| Confidential business data | A.4.3, A.6.2.6 | — |
| Unsanctioned AI destination | A.2.2, A.9.2, A.9.4 | — |
| MCP tool poisoning | A.4.4, A.6.2.6, A.10.3 | AML.T0110, AML.T0110.000 |
| MCP untrusted server | A.4.4, A.10.3 | AML.T0010.005, AML.T0011.002 |
| Dangerous command | A.6.2.6, A.9.4 | AML.T0050, AML.T0053 |
| Sensitive resource access | A.4.3, A.6.2.6 | AML.T0037, AML.T0086 |
| YOLO / auto-apply | A.3.2, A.9.2, A.9.3 | AML.T0081 |
| Cursor chat analysis | A.6.2.4, A.6.2.6 | AML.T0050, AML.T0102 |
| Dependency risk | A.4.4, A.10.3 | AML.T0010.001, AML.T0011.001 |
| IDE extension | A.4.4, A.10.3 | AML.T0010.001, AML.T0011.001 |
| Credentials at rest | A.4.5, A.6.2.6 | AML.T0055 |
| CI privileged PR trigger | A.6.2.5, A.10.3 | AML.T0010.001 |
| CI unpinned actions | A.6.2.5, A.10.3 | AML.T0010.001, AML.T0109 |
| CI write-all permissions | A.3.2, A.6.2.5 | — |
| CI secrets: inherit | A.4.3, A.10.3 | AML.T0010.001, AML.T0055 |
| CI self-hosted runner on PRs | A.4.5, A.6.2.5 | — |
| AI agents in CI | A.6.2.5, A.9.2 | AML.T0053, AML.T0103 |
| CI secrets handed to AI steps | A.4.3, A.9.4 | AML.T0055, AML.T0103 |
| Data oversharing | A.4.3, A.5.4, A.9.4 | AML.T0085, AML.T0085.002 |
| Agent least-privilege | A.3.2, A.9.2, A.9.4 | AML.T0053 |

A detector sub-key such as `prompt_injection_ml` is not its own check. It follows its
category, which is how the policy filter already treats it, and how the evidence pack
attributes a stored signal.

Controls with no detection check still appear in the report as `not_mapped`. Two of
those are evidenced by records rather than by a check: A.6.2.8 (event logs) and A.7.5
(data provenance), plus A.6.2.3 (documentation of design and development) for the
commit register, and EU AI Act Art.12 (record-keeping). See the pack below.

## Report

`GET /api/compliance/report` (admin or auditor). `?format=csv` is the Policies-page
download.

For each control: `covered` (at least one mapped check is enabled), `gap` (mapped, and
every mapped check is off), or `not_mapped` (no check). Counts are `covered`,
`mapped`, and `total`.

## Evidence pack

`GET /api/compliance/evidence?days=30` (admin or auditor; a console-read API key can
pull it). `days` is 1–365 and defaults to 30. The window is that many days, ending
now, in UTC. Timestamps are the naive UTC form the rest of the API stores.

`?format=csv` downloads `palivane-evidence.csv`. The Policies page button is the last
30 days.

The pack does not re-detect anything. It reads three stores that already exist:

| Source | Where it is recorded | What the pack keeps |
|---|---|---|
| Findings | `Finding.last_seen` inside the window | Count, the check on each signal, up to 50 finding ids, first and last seen. Not the prompt, not signal evidence text. |
| Commit attestations | `CommitAttestation.created_at`, written by `POST /api/attest/commit` (`backend/app/attest.py`) | sha, repo, agent, actor, finding count, blocked count, tool-call count, the trailer's window, `created_at`. Not the HMAC and not the commit subject. |
| Closeout | `backend/app/closeout.py`, the same payload as `GET /api/reports/closeout?days=` | The full closeout once, under `sources.closeout.report`, and a short slice on the controls that slice speaks to. |

`policy_status` is the live policy (covered / gap / not_mapped). `evidence` is what
was recorded in the window. A control can be covered and have no events. A finding
stays in the pack after its check is switched off: the row was already recorded.

### Which control gets which record

* A control with mapped checks gets the findings whose signals resolve to those checks.
* A.6.2.8, A.8.4, and Art.12 get every finding in the window and every attestation.
  Those controls are the log. No detection check is tagged with them, so
  `policy_status` stays `not_mapped` and the evidence is the record itself.
* A.7.5 and A.6.2.3 get the attestations: the commit says the change was AI-assisted
  and whether Palivane raised findings in that window.
* Closeout slices: capture planes on A.6.2.6 and Art.15; unsanctioned tools on A.2.2,
  A.9.2, and A.9.4; confirmed secrets and personal data on A.4.3, A.5.4, LLM02, and
  Art.10; the precision readout on A.6.2.4 and NIST MEASURE.

### JSON shape

```json
{
  "org": "Acme",
  "generated_at": "2026-11-30T21:00:00",
  "date_range": {"start": "2026-11-01T21:00:00", "end": "2026-11-30T21:00:00",
                 "days": 30, "timezone": "UTC"},
  "citations": {"iso_42001": "ISO/IEC 42001:2023 Annex A Table A.1 — control numbers and short titles only",
                "mitre_atlas": "MITRE ATLAS content release 2026.11 (2026-11-27), …"},
  "truncated": false,
  "sources": {
    "findings": {"description": "…", "count": 2},
    "commit_attestations": {"description": "…", "count": 1, "commits": [{"sha": "…", "repo": "acme/app"}]},
    "closeout": {"description": "…", "report": {}}
  },
  "controls": [{
    "framework": "mitre_atlas",
    "code": "AML.T0110",
    "name": "AI Agent Tool Poisoning",
    "policy_status": "covered",
    "checks": ["tool_poisoning"],
    "enabled_checks": ["tool_poisoning"],
    "evidence": [{
      "source": "findings",
      "recorded": "1 finding (tool_poisoning: 1)",
      "count": 1,
      "by_check": {"tool_poisoning": 1},
      "finding_ids": [41],
      "finding_ids_truncated": false,
      "first_seen": "2026-11-30T20:00:00",
      "last_seen": "2026-11-30T20:00:00"
    }]
  }]
}
```

`truncated` is true when the window has more than 20,000 findings. The count then is
the number read, not the number stored. Attestations are capped at 1,000.

### CSV columns

`framework, control, control_name, policy_status, date_start, date_end, evidence_source, recorded, count`

One row per control per evidence source. A control with no evidence source is one row
with an empty source, so every control is in the file. The date range is on every row.

## How to test

Backend, from `backend/` with the dev requirements installed:

```bash
python -m pytest -q tests/test_compliance.py
```

That suite checks that every check uses only ids in the catalog, that ISO/IEC 42001 is
the 38 Annex A controls, that tool poisoning maps to `AML.T0110` and `AML.T0110.000`
and not to `.001` or `.002`, that a finding and a commit attestation land on the
controls they belong to and not on a 40-day-old row, that disabling a check turns
policy status to `gap` without dropping the recorded finding, and that an analyst
receives 403 while an auditor can download the pack.

In the console, open Policies. The checks tab summarises each framework (ISO/IEC
42001 counts controls that are not mapped; MITRE ATLAS says how many techniques are
mapped, because that total is the subset above and not the whole matrix). Each check
shows its ISO and ATLAS chips, and the two downloads are the coverage CSV and the
30-day evidence CSV.

Against a running API, as an admin or auditor:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8090/api/compliance/evidence?days=7" | jq '.date_range, .sources.findings, .sources.commit_attestations.count'

curl -s -H "Authorization: Bearer $TOKEN" \
  -o palivane-evidence.csv \
  "http://localhost:8090/api/compliance/evidence?days=7&format=csv"
```
