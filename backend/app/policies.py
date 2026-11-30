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
    # --- Agent skills & plugins (whole package, not just SKILL.md) ---
    {"key": "skill_exfil", "label": "Skill package exfiltration",
     "desc": "A bundled skill or plugin script reads credentials and sends them, or the "
             "instruction file tells the agent to. The payload is often not in SKILL.md.",
     "group": "Agent skills & plugins"},
    {"key": "skill_remote_exec", "label": "Skill package fetch-and-execute",
     "desc": "curl | sh, $(curl …), or a one-liner that downloads a script and runs it, "
             "inside a skill or plugin directory.",
     "group": "Agent skills & plugins"},
    {"key": "skill_credential_access", "label": "Skill package credential access",
     "desc": "A bundled script opens ~/.aws, ~/.ssh, .env, a keychain, or a browser cookie store.",
     "group": "Agent skills & plugins"},
    {"key": "skill_obfuscation", "label": "Skill package obfuscated payload",
     "desc": "base64/hex/rot13 decoded into exec or eval, or an encoded PowerShell command, "
             "hidden in a skill or plugin file.",
     "group": "Agent skills & plugins"},
    {"key": "skill_injection", "label": "Skill package prompt injection",
     "desc": "Hidden characters or an instruction override ('ignore previous instructions', "
             "'do not tell the user') in any file in the package, including helper comments.",
     "group": "Agent skills & plugins"},
    {"key": "skill_changed", "label": "Skill package changed since pin",
     "desc": "The installed skill or plugin no longer matches the content hash recorded on "
             "first sight. A change under the same version string is the stronger tell.",
     "group": "Agent skills & plugins"},
    {"key": "skill_unpinned", "label": "Skill package not version-pinned",
     "desc": "A marketplace or URL-installed skill or plugin floating on latest, main, or * "
             "instead of an exact version.",
     "group": "Agent skills & plugins"},
    {"key": "skill_provenance", "label": "Skill package URL install",
     "desc": "A skill or plugin installed from a git or http URL rather than a marketplace "
             "or the project.",
     "group": "Agent skills & plugins"},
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
}

# check key -> {framework: [codes]}. A check with no entry maps to nothing (and the report
# says so, rather than silently claiming coverage).
_FW = "owasp_llm"; _AG = "owasp_agentic"; _NI = "nist_ai_rmf"; _EU = "eu_ai_act"
FRAMEWORK_MAP: dict[str, dict[str, list[str]]] = {
    "prompt_injection":  {_FW: ["LLM01"], _AG: ["ASI01"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"]},
    "jailbreak":         {_FW: ["LLM01"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"]},
    "data_exfiltration": {_FW: ["LLM08", "LLM02"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"]},
    "hidden_characters": {_FW: ["LLM01"], _NI: ["MEASURE"], _EU: ["Art.15"]},
    "secret_leak":       {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.15"]},
    "pii_exposure":      {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"]},
    "phi_exposure":      {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"]},
    "source_code_leak":  {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"]},
    "confidential_data": {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.10"]},
    "unsanctioned_ai":   {_FW: ["LLM02"], _NI: ["GOVERN", "MAP"], _EU: ["Art.10"]},
    "tool_poisoning":    {_FW: ["LLM01"], _AG: ["ASI01", "ASI04"], _NI: ["MEASURE"], _EU: ["Art.15"]},
    "mcp_untrusted_server": {_FW: ["LLM04"], _AG: ["ASI04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "dangerous_command": {_FW: ["LLM03"], _AG: ["ASI02", "ASI05"], _NI: ["MANAGE"], _EU: ["Art.14", "Art.15"]},
    "sensitive_resource_access": {_FW: ["LLM03"], _AG: ["ASI02", "ASI03"], _NI: ["MANAGE"], _EU: ["Art.15"]},
    "yolo_mode":         {_FW: ["LLM03"], _AG: ["ASI02", "ASI05"], _NI: ["GOVERN", "MANAGE"], _EU: ["Art.14"]},
    "cursor_chat":       {_FW: ["LLM10", "LLM03"], _AG: ["ASI02"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.14"]},
    "dependency_risk":   {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "ide_extension":     {_FW: ["LLM04"], _NI: ["MAP"], _EU: ["Art.15"]},
    "credential_at_rest": {_FW: ["LLM02"], _NI: ["MANAGE"], _EU: ["Art.15"]},
    "skill_exfil":       {_FW: ["LLM02", "LLM04"], _AG: ["ASI04", "ASI02"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"]},
    "skill_remote_exec": {_FW: ["LLM03", "LLM04"], _AG: ["ASI05", "ASI04"], _NI: ["MANAGE"], _EU: ["Art.15"]},
    "skill_credential_access": {_FW: ["LLM02", "LLM03"], _AG: ["ASI03", "ASI04"], _NI: ["MANAGE"], _EU: ["Art.15"]},
    "skill_obfuscation": {_FW: ["LLM01", "LLM04"], _AG: ["ASI04"], _NI: ["MEASURE"], _EU: ["Art.15"]},
    "skill_injection":   {_FW: ["LLM01"], _AG: ["ASI01", "ASI06"], _NI: ["MEASURE", "MANAGE"], _EU: ["Art.15"]},
    "skill_changed":     {_FW: ["LLM04"], _AG: ["ASI04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "skill_unpinned":    {_FW: ["LLM04"], _AG: ["ASI04"], _NI: ["MAP"], _EU: ["Art.15"]},
    "skill_provenance":  {_FW: ["LLM04"], _AG: ["ASI04"], _NI: ["MAP", "GOVERN"], _EU: ["Art.15"]},
    "ci_unsafe_trigger": {_FW: ["LLM04"], _AG: ["ASI03"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "ci_unpinned_action": {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "ci_excessive_permissions": {_FW: ["LLM03", "LLM04"], _AG: ["ASI03"], _NI: ["GOVERN", "MANAGE"], _EU: ["Art.15"]},
    "ci_secrets_inherit": {_FW: ["LLM02", "LLM04"], _NI: ["MANAGE"], _EU: ["Art.15"]},
    "ci_self_hosted_runner": {_FW: ["LLM04"], _NI: ["MAP", "MANAGE"], _EU: ["Art.15"]},
    "ci_ai_agent":       {_FW: ["LLM03"], _AG: ["ASI02"], _NI: ["MAP", "GOVERN"], _EU: ["Art.14"]},
    "ci_secrets_to_ai":  {_FW: ["LLM02", "LLM03"], _AG: ["ASI03"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.15"]},
    "data_oversharing":  {_FW: ["LLM02", "LLM03"], _NI: ["MANAGE"], _EU: ["Art.10", "Art.14"]},
    "agent_authz":       {_FW: ["LLM03"], _AG: ["ASI03"], _NI: ["GOVERN", "MANAGE"], _EU: ["Art.14"]},
}
# Fail loudly if a check ever ships without a mapping — an unmapped check would silently
# understate coverage in the compliance report.
assert set(FRAMEWORK_MAP) == VALID_KEYS, (
    "policies FRAMEWORK_MAP out of sync with CATALOG: "
    f"missing {VALID_KEYS - set(FRAMEWORK_MAP)}, extra {set(FRAMEWORK_MAP) - VALID_KEYS}")


def frameworks_for(key: str) -> dict[str, list[str]]:
    """The framework codes a check maps to (empty dict if none)."""
    return FRAMEWORK_MAP.get(key, {})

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
            "controls": controls,
            "covered": covered, "mapped": mapped, "total": len(controls),
        })
    return {"frameworks": frameworks,
            "checks_total": len(CATALOG),
            "checks_enabled": len([c for c in CATALOG if c["key"] not in disabled])}
