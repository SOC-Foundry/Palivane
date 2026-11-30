"""Policy catalog — the individual detection checks an admin can enable/disable per tenant.

Each check maps to one or more signal keys (a Signal's `effective_check` — an explicit
`check` string or its category). Disabling a check drops its signals before scoring, so a
tenant can tune exactly what Palivane flags. The catalog is the single source of truth for
the console's Policies page and for validating tenant updates.
"""

from __future__ import annotations

# key -> (label, description, group). `key` is what a Signal.effective_check resolves to.
CATALOG: list[dict] = [
    # --- Prompt / LLM I/O ---
    {"key": "prompt_injection", "label": "Prompt injection",
     "desc": "Instruction-override attempts that try to supersede the model's own instructions.",
     "group": "Prompt & LLM I/O"},
    {"key": "jailbreak", "label": "Jailbreak / guardrail evasion",
     "desc": "Personas and tricks that try to disable safety constraints or coerce policy-violating output.",
     "group": "Prompt & LLM I/O"},
    {"key": "data_exfiltration", "label": "System-prompt / data exfiltration",
     "desc": "Attempts to extract the hidden system prompt, rules, secrets, or context data.",
     "group": "Prompt & LLM I/O"},
    {"key": "hidden_characters", "label": "Hidden characters",
     "desc": "Zero-width / invisible Unicode and encoded (base64) payloads used to smuggle instructions.",
     "group": "Prompt & LLM I/O"},
    # --- Data loss (shadow AI) ---
    {"key": "secret_leak", "label": "Secret & credential leak",
     "desc": "API keys, tokens, private keys, and labeled credentials leaving for an AI tool.",
     "group": "Data loss"},
    {"key": "pii_exposure", "label": "PII exposure",
     "desc": "SSNs, payment cards, national IDs, and single-record personal data.",
     "group": "Data loss"},
    {"key": "phi_exposure", "label": "PHI exposure (HIPAA)",
     "desc": "Protected health information: MRNs, Medicare/insurance IDs, NPI/DEA numbers, "
             "diagnosis codes, and patient records with identity in clinical context.",
     "group": "Data loss"},
    {"key": "source_code_leak", "label": "Source / IP leak",
     "desc": "Proprietary source code sent to an AI tool (auto-suppressed for sanctioned coding tools).",
     "group": "Data loss"},
    {"key": "confidential_data", "label": "Confidential business data",
     "desc": "Financials, contracts, roadmaps, and material carrying a classification label (TLP / Purview).",
     "group": "Data loss"},
    {"key": "unsanctioned_ai", "label": "Unsanctioned AI destination",
     "desc": "Content going to a consumer AI service not on the org's approved allowlist.",
     "group": "Data loss"},
    # --- Agentic (MCP) ---
    {"key": "tool_poisoning", "label": "MCP tool poisoning",
     "desc": "Injected instructions hidden in an MCP server's advertised tool descriptions.",
     "group": "Agentic (MCP)"},
    {"key": "mcp_untrusted_server", "label": "MCP untrusted server",
     "desc": "Calls to MCP servers not on the trusted-servers allowlist.",
     "group": "Agentic (MCP)"},
    {"key": "dangerous_command", "label": "Dangerous command",
     "desc": "Agent tool-calls running high-risk shell commands (curl | sh, rm -rf, etc.).",
     "group": "Agentic (MCP)"},
    {"key": "sensitive_resource_access", "label": "Sensitive resource access",
     "desc": "Tool/resource calls touching .env, private keys, and other sensitive paths.",
     "group": "Agentic (MCP)"},
    # --- Coding assistants & agents ---
    {"key": "yolo_mode", "label": "YOLO / auto-apply modes",
     "desc": "Detects agent autonomy settings — autoRun, autoFix, auto-apply, MCP autoApprove, "
             "--dangerously-skip-permissions — that let it act without user confirmation.",
     "group": "Coding assistants & agents"},
    {"key": "cursor_chat", "label": "Cursor chat analysis",
     "desc": "Scans AI coding chats and generated code blocks for destructive / dangerous "
             "commands before a developer runs them.",
     "group": "Coding assistants & agents"},
    # --- Supply chain & endpoint ---
    {"key": "dependency_risk", "label": "Dependency risk",
     "desc": "Risky dependency manifests: install-script abuse, non-registry sources, known-bad packages + CVEs.",
     "group": "Supply chain & endpoint"},
    {"key": "ide_extension", "label": "IDE extension analysis",
     "desc": "Editor extensions with dangerous permissions, unverified publishers, or suspicious naming.",
     "group": "Supply chain & endpoint"},
    {"key": "credential_at_rest", "label": "Credentials at rest",
     "desc": "Live secrets found sitting on a managed endpoint (cloud keys, .npmrc, .git-credentials, key files).",
     "group": "Supply chain & endpoint"},
    # --- CI runners ---
    {"key": "ci_unsafe_trigger", "label": "CI privileged PR trigger",
     "desc": "pull_request_target / workflow_run workflows, and the pwn-request pattern "
             "(privileged trigger + PR-head checkout) that runs fork code with repo secrets.",
     "group": "CI runners"},
    {"key": "ci_unpinned_action", "label": "CI unpinned actions",
     "desc": "Third-party GitHub Actions floating on a mutable tag/branch instead of a commit SHA.",
     "group": "CI runners"},
    {"key": "ci_excessive_permissions", "label": "CI write-all permissions",
     "desc": "Workflows or jobs granting the GITHUB_TOKEN write-all instead of explicit scopes.",
     "group": "CI runners"},
    {"key": "ci_secrets_inherit", "label": "CI secrets: inherit",
     "desc": "Reusable third-party workflows called with `secrets: inherit` — every org secret handed over.",
     "group": "CI runners"},
    {"key": "ci_self_hosted_runner", "label": "CI self-hosted runner on PRs",
     "desc": "PR-triggered jobs on self-hosted runners — a fork PR is code execution inside your network.",
     "group": "CI runners"},
    {"key": "ci_ai_agent", "label": "AI agents in CI",
     "desc": "Coding agents (Claude Code, Codex, Gemini, aider, …) running on CI runners, as actions or CLIs.",
     "group": "CI runners"},
    {"key": "ci_secrets_to_ai", "label": "CI secrets handed to AI steps",
     "desc": "Non-model secrets (cloud/deploy/DB credentials) passed into a step that runs an AI agent.",
     "group": "CI runners"},
    # --- Access governance ---
    {"key": "data_oversharing", "label": "Data oversharing (need-to-know)",
     "desc": "Flags when an enterprise LLM returns restricted data (confidential, PII, keywords) "
             "to a user outside the allowed group — configured in Settings → Need-to-know rules.",
     "group": "Access governance"},
    {"key": "agent_authz", "label": "Agent least-privilege",
     "desc": "Flags when an AI agent calls a tool or MCP server outside its assigned role — "
             "monitor by default, enforce per role. Configured in Agents → Roles.",
     "group": "Access governance"},
]

# The keys that ext_guard uses — ext_guard emits DEPENDENCY_RISK for IDE ext findings, so
# `ide_extension` currently aliases dependency_risk on the `ide` surface. Kept distinct in
# the catalog for admin clarity; both share the underlying category filter.
_ALIASES = {"ide_extension": "dependency_risk"}

VALID_KEYS = {c["key"] for c in CATALOG}

# --- Compliance-framework mapping ------------------------------------------------------
# Each check maps to the external frameworks enterprise evaluations now ask about. Kept in
# one table (not inline on every check) so the mapping is auditable in one place and the
# catalog stays readable. Granularity is what each framework publishes: OWASP LLM/Agentic
# have per-risk codes; NIST AI RMF and the EU AI Act are mapped at the function / article
# level, which is the standard for control-to-framework mapping.
#
#   owasp_llm     — OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10, Aug 2026)
#   owasp_agentic — OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10, Dec 2025),
#                   which superseded the Threats & Mitigations T-codes this used to cite
#   nist_ai_rmf   — NIST AI RMF 1.0 core functions (GOVERN / MAP / MEASURE / MANAGE)
#   eu_ai_act     — EU AI Act obligations by article (high-risk system requirements)
#   iso_42001     — ISO/IEC 42001:2023 Annex A Table A.1, all 38 controls. Identifiers and
#                   the short titles of the controls only; the requirement text is not
#                   reproduced. Titles are the control names in Table A.1.
#   mitre_atlas   — MITRE ATLAS content release 2026.11 (matrix modified 2026-11-27;
#                   https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11,
#                   dist/v6/ATLAS-2026.11.yaml). Names are the technique names in that
#                   file, with a sub-technique prefixed by its parent. The label set is
#                   the techniques these checks address, not the whole matrix (137
#                   techniques and 98 sub-techniques in 2026.11). AML.T0110 (AI Agent
#                   Tool Poisoning) is in this release; its sub-techniques were split
#                   in 2026.07. AML.T0110.001 (implementation) and AML.T0110.002
#                   (runtime response) are real IDs in that release and are not mapped:
#                   the tool-poisoning check reads model-visible definitions, which is
#                   AML.T0110.000.
#
# A check with no code in a family is left out of that family. Data-loss checks that
# flag an employee sending secrets or personal data to an external AI service are not
# given an ATLAS id: the 2026.11 disclosure techniques (AML.T0024, AML.T0085,
# AML.T0136) describe an adversary pulling data out of a victim-controlled AI system.
FRAMEWORK_SOURCES: dict[str, str] = {
    "owasp_llm": "OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10), August 2026",
    "owasp_agentic": "OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10), December 2025",
    "nist_ai_rmf": "NIST AI Risk Management Framework 1.0, core functions",
    "eu_ai_act": "Regulation (EU) 2024/1689 (EU AI Act), articles cited by number",
    "iso_42001": "ISO/IEC 42001:2023 Annex A Table A.1 — control numbers and short titles only",
    "mitre_atlas": ("MITRE ATLAS content release 2026.11 (2026-11-27), "
                    "https://github.com/mitre-atlas/atlas-data/blob/v2026.11/dist/v6/ATLAS-2026.11.yaml"),
}

FRAMEWORK_LABELS: dict[str, dict[str, str]] = {
    "owasp_llm": {
        "LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure",
        "LLM03": "Excessive Agency", "LLM04": "Supply Chain",
        "LLM05": "Data and Model Poisoning", "LLM06": "Unbounded Consumption",
        "LLM07": "Misinformation", "LLM08": "Hidden Context Exposure",
        "LLM09": "Vector and Embedding Weaknesses", "LLM10": "Improper Output Handling",
    },
    "owasp_agentic": {
        "ASI01": "Agent Goal Hijack", "ASI02": "Tool Misuse and Exploitation",
        "ASI03": "Identity and Privilege Abuse", "ASI04": "Agentic Supply Chain Vulnerabilities",
        "ASI05": "Unexpected Code Execution (RCE)", "ASI06": "Memory & Context Poisoning",
        "ASI07": "Insecure Inter-Agent Communication", "ASI08": "Cascading Failures",
        "ASI09": "Human-Agent Trust Exploitation", "ASI10": "Rogue Agents",
    },
    "nist_ai_rmf": {
        "GOVERN": "Govern — policies, roles, accountability",
        "MAP": "Map — context and risk identification",
        "MEASURE": "Measure — analyze, assess, track risk",
        "MANAGE": "Manage — respond to and act on risk",
    },
    "eu_ai_act": {
        "Art.10": "Data & data governance", "Art.12": "Record-keeping / logging",
        "Art.14": "Human oversight", "Art.15": "Accuracy, robustness & cybersecurity",
    },
    "iso_42001": {
        "A.2.2": "AI policy",
        "A.2.3": "Alignment with other organizational policies",
        "A.2.4": "Review of the AI policy",
        "A.3.2": "AI roles and responsibilities",
        "A.3.3": "Reporting of concerns",
        "A.4.2": "Resource documentation",
        "A.4.3": "Data resources",
        "A.4.4": "Tooling resources",
        "A.4.5": "System and computing resources",
        "A.4.6": "Human resources",
        "A.5.2": "AI system impact assessment process",
        "A.5.3": "Documentation of AI system impact assessments",
        "A.5.4": "Assessing AI system impact on individuals or groups of individuals",
        "A.5.5": "Assessing societal impacts of AI systems",
        "A.6.1.2": "Objectives for responsible development of AI system",
        "A.6.1.3": "Processes for responsible AI system design and development",
        "A.6.2.2": "AI system requirements and specification",
        "A.6.2.3": "Documentation of AI system design and development",
        "A.6.2.4": "AI system verification and validation",
        "A.6.2.5": "AI system deployment",
        "A.6.2.6": "AI system operation and monitoring",
        "A.6.2.7": "AI system technical documentation",
        "A.6.2.8": "AI system recording of event logs",
        "A.7.2": "Data for development and enhancement of AI system",
        "A.7.3": "Acquisition of data",
        "A.7.4": "Quality of data for AI systems",
        "A.7.5": "Data provenance",
        "A.7.6": "Data preparation",
        "A.8.2": "System documentation and information for users",
        "A.8.3": "External reporting",
        "A.8.4": "Communication of incidents",
        "A.8.5": "Information for interested parties",
        "A.9.2": "Processes for responsible use of AI systems",
        "A.9.3": "Objectives for responsible use of AI system",
        "A.9.4": "Intended use of the AI system",
        "A.10.2": "Allocating responsibilities",
        "A.10.3": "Suppliers",
        "A.10.4": "Customers",
    },
    "mitre_atlas": {
        "AML.T0010.001": "Supply Chain Compromise: Software",
        "AML.T0010.005": "Supply Chain Compromise: AI Agent Tool",
        "AML.T0011.001": "User Execution: Malicious Package",
        "AML.T0011.002": "User Execution: Poisoned AI Agent Tool",
        "AML.T0037": "Data from Local System",
        "AML.T0050": "Command and Scripting Interpreter",
        "AML.T0051": "LLM Prompt Injection",
        "AML.T0051.000": "LLM Prompt Injection: Direct",
        "AML.T0051.001": "LLM Prompt Injection: Indirect",
        "AML.T0053": "AI Agent Tool Invocation",
        "AML.T0054": "LLM Jailbreak",
        "AML.T0055": "Unsecured Credentials",
        "AML.T0068": "LLM Prompt Obfuscation",
        "AML.T0069": "Discover LLM System Information",
        "AML.T0069.002": "Discover LLM System Information: System Prompt",
        "AML.T0081": "Modify AI Agent Configuration",
        "AML.T0085": "Data from AI Services",
        "AML.T0085.002": "Data from AI Services: Conversation Context and Memory",
        "AML.T0085.003": "Data from AI Services: System Instructions",
        "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
        "AML.T0102": "Generate Malicious Commands",
        "AML.T0103": "Deploy AI Agent",
        "AML.T0109": "AI Supply Chain Rug Pull",
        "AML.T0110": "AI Agent Tool Poisoning",
        "AML.T0110.000": "AI Agent Tool Poisoning: Definition and Instructions",
    },
}

# check key -> {framework: [codes]}. A check with no entry maps to nothing (and the report
# says so, rather than silently claiming coverage). A family key may be absent when the
# check does not address a control in that family.
_FW = "owasp_llm"; _AG = "owasp_agentic"; _NI = "nist_ai_rmf"; _EU = "eu_ai_act"
_ISO = "iso_42001"; _AT = "mitre_atlas"
FRAMEWORK_MAP: dict[str, dict[str, list[str]]] = {
    "prompt_injection":  {_FW: ["LLM01"], _AG: ["ASI01"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"],
                          _ISO: ["A.6.2.4", "A.6.2.6"],
                          _AT: ["AML.T0051", "AML.T0051.000", "AML.T0051.001"]},
    "jailbreak":         {_FW: ["LLM01"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"],
                          _ISO: ["A.6.2.6", "A.9.4"], _AT: ["AML.T0054"]},
    "data_exfiltration": {_FW: ["LLM08", "LLM02"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"],
                          _ISO: ["A.4.3", "A.6.2.6"],
                          _AT: ["AML.T0069", "AML.T0069.002", "AML.T0085.003"]},
    "hidden_characters": {_FW: ["LLM01"], _NI: ["MEASURE"], _EU: ["Art.15"],
                          _ISO: ["A.6.2.6"], _AT: ["AML.T0068"]},
    "secret_leak":       {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.15"],
                          _ISO: ["A.4.3", "A.6.2.6"]},
    "pii_exposure":      {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"],
                          _ISO: ["A.4.3", "A.5.4"]},
    "phi_exposure":      {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"],
                          _ISO: ["A.4.3", "A.5.4"]},
    "source_code_leak":  {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"],
                          _ISO: ["A.4.3", "A.6.2.6"]},
    "confidential_data": {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"],
                          _ISO: ["A.4.3", "A.6.2.6"]},
    "unsanctioned_ai":   {_FW: ["LLM02"], _NI: ["GOVERN", "MAP"], _EU: ["Art.10"],
                          _ISO: ["A.2.2", "A.9.2", "A.9.4"]},
    "tool_poisoning":    {_FW: ["LLM01"], _AG: ["ASI01", "ASI04"], _NI: ["MEASURE"], _EU: ["Art.15"],
                          _ISO: ["A.4.4", "A.6.2.6", "A.10.3"],
                          _AT: ["AML.T0110", "AML.T0110.000"]},
    "mcp_untrusted_server": {_FW: ["LLM04"], _AG: ["ASI04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"],
                             _ISO: ["A.4.4", "A.10.3"],
                             _AT: ["AML.T0010.005", "AML.T0011.002"]},
    "dangerous_command": {_FW: ["LLM03"], _AG: ["ASI02", "ASI05"], _NI: ["MANAGE"], _EU: ["Art.14", "Art.15"],
                          _ISO: ["A.6.2.6", "A.9.4"], _AT: ["AML.T0050", "AML.T0053"]},
    "sensitive_resource_access": {_FW: ["LLM03"], _AG: ["ASI02", "ASI03"], _NI: ["MANAGE"], _EU: ["Art.15"],
                                  _ISO: ["A.4.3", "A.6.2.6"], _AT: ["AML.T0037", "AML.T0086"]},
    "yolo_mode":         {_FW: ["LLM03"], _AG: ["ASI02", "ASI05"], _NI: ["GOVERN", "MANAGE"], _EU: ["Art.14"],
                          _ISO: ["A.3.2", "A.9.2", "A.9.3"], _AT: ["AML.T0081"]},
    "cursor_chat":       {_FW: ["LLM10", "LLM03"], _AG: ["ASI02"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.14"],
                          _ISO: ["A.6.2.4", "A.6.2.6"], _AT: ["AML.T0050", "AML.T0102"]},
    "dependency_risk":   {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"],
                          _ISO: ["A.4.4", "A.10.3"], _AT: ["AML.T0010.001", "AML.T0011.001"]},
    "ide_extension":     {_FW: ["LLM04"], _NI: ["MAP"], _EU: ["Art.15"],
                          _ISO: ["A.4.4", "A.10.3"], _AT: ["AML.T0010.001", "AML.T0011.001"]},
    "credential_at_rest": {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.15"],
                           _ISO: ["A.4.5", "A.6.2.6"], _AT: ["AML.T0055"]},
    "ci_unsafe_trigger": {_FW: ["LLM04"], _AG: ["ASI03"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"],
                          _ISO: ["A.6.2.5", "A.10.3"], _AT: ["AML.T0010.001"]},
    "ci_unpinned_action": {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"],
                           _ISO: ["A.6.2.5", "A.10.3"], _AT: ["AML.T0010.001", "AML.T0109"]},
    "ci_excessive_permissions": {_FW: ["LLM03", "LLM04"], _AG: ["ASI03"], _NI: ["GOVERN", "MANAGE"],
                                 _EU: ["Art.15"], _ISO: ["A.3.2", "A.6.2.5"]},
    "ci_secrets_inherit": {_FW: ["LLM02", "LLM04"], _NI: ["MANAGE"], _EU: ["Art.15"],
                           _ISO: ["A.4.3", "A.10.3"], _AT: ["AML.T0010.001", "AML.T0055"]},
    "ci_self_hosted_runner": {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"],
                              _ISO: ["A.4.5", "A.6.2.5"]},
    "ci_ai_agent":       {_FW: ["LLM03"], _AG: ["ASI02"], _NI: ["MAP", "GOVERN"], _EU: ["Art.14"],
                          _ISO: ["A.6.2.5", "A.9.2"], _AT: ["AML.T0053", "AML.T0103"]},
    "ci_secrets_to_ai":  {_FW: ["LLM02", "LLM03"], _AG: ["ASI03"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.15"],
                          _ISO: ["A.4.3", "A.9.4"], _AT: ["AML.T0055", "AML.T0103"]},
    "data_oversharing":  {_FW: ["LLM02", "LLM03"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.14"],
                          _ISO: ["A.4.3", "A.5.4", "A.9.4"],
                          _AT: ["AML.T0085", "AML.T0085.002"]},
    "agent_authz":       {_FW: ["LLM03"], _AG: ["ASI03"], _NI: ["GOVERN", "MANAGE"], _EU: ["Art.14"],
                          _ISO: ["A.3.2", "A.9.2", "A.9.4"], _AT: ["AML.T0053"]},
}
# Fail loudly if a check ever ships without a mapping — an unmapped check would silently
# understate coverage in the compliance report.
assert set(FRAMEWORK_MAP) == VALID_KEYS, (
    "policies FRAMEWORK_MAP out of sync with CATALOG: "
    f"missing {VALID_KEYS - set(FRAMEWORK_MAP)}, extra {set(FRAMEWORK_MAP) - VALID_KEYS}")
assert set(FRAMEWORK_SOURCES) == set(FRAMEWORK_LABELS), (
    "policies FRAMEWORK_SOURCES out of sync with FRAMEWORK_LABELS")
for _key, _fams in FRAMEWORK_MAP.items():
    for _fam, _codes in _fams.items():
        assert _fam in FRAMEWORK_LABELS, f"{_key}: unknown framework {_fam}"
        _unknown = [c for c in _codes if c not in FRAMEWORK_LABELS[_fam]]
        assert not _unknown, f"{_key}: unknown {_fam} code(s) {_unknown}"


def frameworks_for(key: str) -> dict[str, list[str]]:
    """The framework codes a check maps to (empty dict if none)."""
    return FRAMEWORK_MAP.get(key, {})


def catalog_check_for_signal(sig: dict) -> str:
    """The catalog key a stored signal belongs to, or "" when it is not a policy check.

    Mirrors ``checks_signal_filter``: an explicit catalog key wins, and a detector
    sub-key (``prompt_injection_ml``, ``rules_secrecy``, …) follows its category."""
    if not isinstance(sig, dict):
        return ""
    check = (sig.get("check") or "").strip()
    if check in VALID_KEYS:
        return check
    cat = (sig.get("category") or "").strip()
    return cat if cat in VALID_KEYS else ""

# Presets: the set of checks each preset DISABLES (everything else on).
PRESETS: dict[str, list[str]] = {
    "strict": [],  # everything on
    "balanced": [],  # everything on — the default; presets differ mostly by enforce/severity elsewhere
    "monitor": [],  # discovery-first: keep all checks recording (blocking handled by mode, not checks)
}


def parse_disabled(raw) -> set[str]:
    """Normalize a stored value (CSV string or list) into a validated set of check keys."""
    if not raw:
        return set()
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    return {i.strip() for i in items if i and i.strip() in VALID_KEYS}


def _best_match(actor: str, overrides, channel: str = ""):
    """The single override that governs this actor (+ optional tool/channel), or None.

    A user override (exact email) beats any group override; among group overrides the most
    specific glob wins (fewest wildcards, then longest pattern). An override may be scoped
    to a tool/channel glob (e.g. "claude-code", "claude-*") — it then only applies to
    captures on that tool, and a tool-scoped override beats a tool-any one for the same
    actor."""
    import fnmatch

    a = (actor or "").strip().lower()
    ch = (channel or "").strip().lower()
    if not a or not overrides:
        return None

    def _chan(o) -> str:
        return (getattr(o, "channel", "") or "").strip().lower()

    def _chan_ok(o) -> bool:
        och = _chan(o)
        return not och or (bool(ch) and fnmatch.fnmatch(ch, och))

    users = [o for o in overrides if o.scope == "user"
             and (o.match or "").strip().lower() == a and _chan_ok(o)]
    if users:
        users.sort(key=lambda o: not _chan(o))   # tool-scoped beats tool-any
        return users[0]

    groups = [o for o in overrides if o.scope == "group"
              and fnmatch.fnmatch(a, (o.match or "").strip().lower()) and _chan_ok(o)]
    if groups:
        groups.sort(key=lambda o: (not _chan(o), (o.match or "").count("*"),
                                   -len(o.match or "")))
        return groups[0]

    return None


def _matched_dict(o) -> dict:
    return {"id": o.id, "scope": o.scope, "match": o.match,
            "channel": (getattr(o, "channel", "") or "").strip().lower()}


# A CLAIMED actor is one the client named rather than one its credential proves: a fleet
# key's per-request `user`, a device-enrolled key's self-declared identity, a CI repo name.
# Anyone holding such a key can claim anyone, so for a claimed actor an override may only
# TIGHTEN — re-enable a check the tenant disabled, switch enforcement on — never relax.
# Otherwise naming a colleague with a monitor-only override or a wider disabled set (or a
# group glob like '*@contractors…') would inherit their exemption.


def resolve_disabled(base_disabled: set[str], actor: str, overrides,
                     channel: str = "", claimed: bool = False) -> tuple[set[str], dict | None]:
    """Pick the effective disabled-check set for an actor (and optionally the tool/channel
    the content is flowing through). The matched override REPLACES the tenant default —
    except for a claimed actor, where it can only remove entries from it.
    Returns (disabled_set, matched_override_dict_or_None)."""
    hit = _best_match(actor, overrides, channel)
    if hit is None:
        return base_disabled, None
    disabled = parse_disabled(hit.disabled_checks)
    if claimed:
        disabled &= base_disabled
    return disabled, _matched_dict(hit)


def resolve_enforce(default: bool, actor: str, overrides,
                    channel: str = "", claimed: bool = False) -> tuple[bool, dict | None]:
    """Effective monitor/enforce stance for an actor (+ optional tool/channel): the
    best-matching override that carries an explicit enforce wins, else the tenant/global
    default. This is what makes STAGED enforcement possible — enforce a pilot user,
    group glob, or single tool while the rest of the org stays in monitor. Only
    overrides with enforce set participate; check-only overrides are invisible here.
    A claimed actor's override can switch enforcement on, never off."""
    hit = _best_match(actor, [o for o in (overrides or [])
                              if getattr(o, "enforce", None) is not None], channel)
    if hit is None:
        return default, None
    return (bool(default) or bool(hit.enforce)) if claimed else bool(hit.enforce), \
        _matched_dict(hit)


def checks_signal_filter(disabled: set[str]):
    """A signal filter (list[Signal] -> list[Signal]) that drops signals for disabled checks.
    Resolves aliases so a catalog key and its underlying category both match."""
    if not disabled:
        return None
    active = set(disabled) | {_ALIASES[d] for d in disabled if d in _ALIASES}

    def off(s) -> bool:
        # A detector's own sub-key (prompt_injection_ml, rules_secrecy, …) is not something an
        # admin can toggle, so it follows its category: turning off prompt injection used to
        # leave the ML classifier's injection signal firing. Catalog sub-checks
        # (hidden_characters, …) keep their own switch.
        check = s.effective_check
        return check in active or (check not in VALID_KEYS and s.category.value in active)

    return lambda signals: [s for s in signals if not off(s)]


def catalog_for(disabled: set[str]) -> dict:
    """The catalog annotated with each check's current enabled state, grouped, + presets.
    Each check carries its framework mapping so the console can show OWASP/NIST/EU tags."""
    checks = [{**c, "enabled": c["key"] not in disabled, "frameworks": frameworks_for(c["key"])}
              for c in CATALOG]
    return {"checks": checks, "groups": list(dict.fromkeys(c["group"] for c in CATALOG)),
            "presets": list(PRESETS.keys())}


def compliance_report(disabled: set[str]) -> dict:
    """A framework-coverage report for this tenant's active policy: for every framework
    control, which Palivane checks cover it and whether they are currently enabled.

    This is the artifact an enterprise eval asks for — "show me your OWASP LLM Top 10 /
    NIST AI RMF / EU AI Act coverage." It is generated from the live policy, so it reflects
    what the org actually has switched on, not a static claim."""
    frameworks = []
    for fw_key, labels in FRAMEWORK_LABELS.items():
        controls = []
        for code, name in labels.items():
            covering = [c["key"] for c in CATALOG
                        if code in frameworks_for(c["key"]).get(fw_key, [])]
            enabled = [k for k in covering if k not in disabled]
            controls.append({
                "code": code, "name": name,
                "checks": covering,
                "enabled_checks": enabled,
                # covered = at least one mapped check is on; a control with mapped-but-all-
                # disabled checks is reported as a gap, not silently "covered".
                "status": ("covered" if enabled else "gap" if covering else "not_mapped"),
            })
        covered = sum(1 for c in controls if c["status"] == "covered")
        mapped = sum(1 for c in controls if c["status"] != "not_mapped")
        frameworks.append({
            "framework": fw_key,
            "source": FRAMEWORK_SOURCES.get(fw_key, ""),
            "controls": controls,
            "covered": covered, "mapped": mapped, "total": len(controls),
        })
    return {"frameworks": frameworks,
            "checks_total": len(CATALOG),
            "checks_enabled": len([c for c in CATALOG if c["key"] not in disabled])}
