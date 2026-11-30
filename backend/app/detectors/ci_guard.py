"""CI runner/pipeline posture (surface=ci) — GitHub Actions and GitLab CI.

Given a workflow file's YAML, flag the configurations that get CI runners popped or that
put AI agents in the blast radius:

  * pwn-request: a `pull_request_target`/`workflow_run` trigger that checks out the PR
    head — fork code runs with the base repo's secrets
  * unpinned third-party actions (mutable tag/branch instead of a commit SHA) — the
    tj-actions/changed-files class of supply-chain compromise
  * `permissions: write-all` (workflow- or job-level) — a compromised step can rewrite
    the repo / releases
  * `secrets: inherit` into a third-party reusable workflow — hands it every org secret
  * self-hosted runners on PR-triggered workflows — fork PRs execute on your infra
  * AI agents running in CI (Claude Code, Codex, Gemini, aider, …, as actions or CLIs) —
    inventory for shadow-AI discovery, and a hard flag when a step hands one deploy/cloud
    credentials or runs it with autonomy flags (--dangerously-skip-permissions, --yolo)
  * PromptPwnd: untrusted issue, pull request, comment, review, discussion, or commit
    text wired into an AI step's prompt. Direct `${{ github.event.issue.body }}`
    interpolation counts, and so do indirect hops through env vars and step outputs.
    Severity follows the trigger (who can write the text) and the token (write scopes,
    omitted permissions, secrets the agent can read). Claude Code and Codex refuse
    outsiders unless allowed_non_write_users / allow-users is '*'; that gate lowers
    the rating. GitLab jobs that paste CI_MERGE_REQUEST_DESCRIPTION or CI_COMMIT_MESSAGE
    into an agent get the same check.

GitLab CI (.gitlab-ci.yml) gets the same treatment with its own shapes:

  * remote/mutable includes — `include: remote:` pulls arbitrary URL-hosted config, and a
    `project:` include floating on a branch is the unpinned-action class of risk
  * privileged variables on MR-triggered jobs — the fork-MR equivalent of pwn-request
    (job rules match merge_request_event AND the script reaches deploy/cloud variables)
  * specific runner tags on MR-triggered jobs — fork MR code on your own runners
  * the same AI-agent inventory, autonomy flags, and secrets-to-agent checks, matched on
    script/before_script/after_script and $VAR references instead of `secrets.` refs

Structural, not content-based: the interesting evidence is the workflow shape, so this
parses YAML (best-effort — a broken file falls back to text checks) rather than scanning
prose. Model API keys (ANTHROPIC/OPENAI/GEMINI_*_KEY) passed to an AI step are expected
and NOT flagged — the flag is for non-model secrets (AWS_/DEPLOY_/PROD_/DB creds).
"""

from __future__ import annotations

import re

import yaml

from .base import AnalysisInput, Category, Signal, Surface

# Orgs whose actions we treat as first-party enough to run un-pinned.
_TRUSTED_ACTION_ORGS = {"actions", "github"}

# `uses:` values that put an AI agent on the runner (matched on the owner/repo prefix).
_AI_ACTIONS = {
    "anthropics/claude-code-action": "Claude Code",
    "anthropics/claude-code-base-action": "Claude Code",
    "openai/codex-action": "Codex",
    "google-github-actions/run-gemini-cli": "Gemini CLI",
    "google-gemini/gemini-cli-action": "Gemini CLI",
    "actions/ai-inference": "GitHub AI Inference",
}
# CLI invocations in `run:` steps that mean an AI agent is executing in CI.
_AI_CLIS = [
    (re.compile(r"(?:^|[\s;&|])claude(?:\s|$)", re.M), "Claude Code"),
    (re.compile(r"@anthropic-ai/claude-code"), "Claude Code"),
    (re.compile(r"(?:^|[\s;&|])codex(?:\s|$)", re.M), "Codex"),
    (re.compile(r"@openai/codex"), "Codex"),
    (re.compile(r"(?:^|[\s;&|])gemini(?:\s|$)", re.M), "Gemini CLI"),
    (re.compile(r"(?:^|[\s;&|])aider(?:\s|$)", re.M), "aider"),
    (re.compile(r"(?:^|[\s;&|])cursor-agent(?:\s|$)", re.M), "Cursor"),
    (re.compile(r"copilot\s+(?:suggest|explain|exec)", re.M), "GitHub Copilot CLI"),
]
_AUTONOMY_FLAGS = re.compile(
    r"--dangerously-skip-permissions|--yolo|--auto-approve|--full-auto|"
    r"--dangerously-bypass-approvals|--trust-all-tools", re.I)
_SHA_REF = re.compile(r"^[0-9a-f]{40}$")
# Secrets that are a model key (expected input for an AI step) vs. everything else.
_MODEL_KEY = re.compile(r"(ANTHROPIC|OPENAI|GEMINI|GOOGLE_AI|CLAUDE|OPENROUTER|MISTRAL|"
                        r"GROQ|XAI|DEEPSEEK)\w*_?(API_)?(KEY|TOKEN)", re.I)
_SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")
_ID_TOKEN_WRITE = re.compile(r"id-token\s*:\s*write")
_PR_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref")

# --- GitLab CI shapes ---------------------------------------------------------------------
# Keys of .gitlab-ci.yml that are configuration, not jobs.
_GL_RESERVED = {"stages", "variables", "include", "default", "workflow", "image",
                "services", "before_script", "after_script", "cache", "pages", "types"}
# $VARIABLES in a script that look like non-model credentials (GitLab has no `secrets.`
# namespace — everything arrives as a variable, so the NAME is the tell).
_GL_RISKY_VAR = re.compile(
    r"\$\{?((?:AWS|GCP|GOOGLE|AZURE|KUBE|DEPLOY|PROD|DB|SSH|DOCKER|REGISTRY|NPM|PYPI)"
    r"[A-Z0-9_]*|[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|CREDENTIALS)[A-Z0-9_]*)\b")
_GL_MR_EVENT = re.compile(r"merge_request_event|CI_MERGE_REQUEST")


def _as_list(v) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _jobs(doc: dict) -> dict:
    jobs = doc.get("jobs")
    return jobs if isinstance(jobs, dict) else {}


def _steps(job) -> list[dict]:
    if not isinstance(job, dict):
        return []
    return [s for s in _as_list(job.get("steps")) if isinstance(s, dict)]


def _step_text(step: dict) -> str:
    """The step's run body plus env/with values — where secrets and flags appear."""
    parts = [str(step.get("run") or "")]
    for key in ("env", "with"):
        block = step.get(key)
        if isinstance(block, dict):
            parts.extend(f"{k}={v}" for k, v in block.items())
    return "\n".join(parts)


def _ai_in_step(step: dict) -> str | None:
    """The AI tool this step runs, if any."""
    uses = str(step.get("uses") or "")
    for prefix, tool in _AI_ACTIONS.items():
        if uses.lower().startswith(prefix):
            return tool
    text = str(step.get("run") or "")
    for pat, tool in _AI_CLIS:
        if pat.search(text):
            return tool
    return None


# --- PromptPwnd: untrusted event text wired into an AI prompt -----------------------
# GitHub expands ${{ }} before the step runs, so an expression in a prompt, an env
# value, or a GITHUB_OUTPUT write is the attacker's text sitting in the agent's input.
# What this deliberately does not do: treat the ambient GITHUB_EVENT_PATH (present in
# every job) as a flow unless the step reads it, and do not flag an agent that only
# receives an issue number and might later call `gh issue view`. The second is the
# recommended shape; the text is not in the workflow.

_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
# Fields an outside user can write. Checkout SHAs and issue numbers are not text.
_UNTRUSTED_PATH = re.compile(
    r"github\.head_ref\b"
    r"|github\.event\.comment\.body\b"
    r"|github\.event\.review\.body\b"
    r"|github\.event\.review_comment\.body\b"
    r"|github\.event\.issue\.(?:title|body)\b"
    r"|github\.event\.pull_request\.(?:title|body)\b"
    r"|github\.event\.pull_request\.head\.(?:ref|label)\b"
    r"|github\.event\.pull_request\.head\.repo\.default_branch\b"
    r"|github\.event\.discussion\.(?:title|body)\b"
    r"|github\.event\.head_commit\.(?:message|author\.(?:name|email))\b"
    r"|github\.event\.commits(?:\[[^\]]*\])?\.(?:message|author\.(?:name|email))\b"
    r"|github\.event\.pages(?:\[[^\]]*\])?\.page_name\b"
    r"|github\.event\.workflow_run\.(?:display_title|head_commit\.message)\b"
    r"|github\.event\.client_payload(?:\.[A-Za-z0-9_\-]+)*"
    r"|github\.event\.inputs\.[A-Za-z0-9_\-]+",
    re.I)
# toJSON(github.event.issue) and friends: the whole object includes title and body.
# A dotted field (issue.number, pull_request.head.sha) is left to the list above.
_WHOLE_OBJECT = re.compile(
    r"github\.event\.(?:issue|comment|review|review_comment|discussion|"
    r"pull_request|head_commit)\b(?!\.)",
    re.I)
_SHELL_VAR = re.compile(
    r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"
    r"|\$\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]*)?\}"
    r"|(?<!\$)\$([A-Za-z_][A-Za-z0-9_]*)\b")
_OUTPUT_REF = re.compile(
    r"steps\.([A-Za-z0-9_-]+)\.outputs(?:\.([A-Za-z0-9_-]+))?"
    r"|steps\[['\"]([A-Za-z0-9_-]+)['\"]\]\.outputs(?:\.([A-Za-z0-9_-]+))?")
_OUTPUT_ASSIGN = re.compile(
    r"(?:echo|printf)\s+['\"]?([A-Za-z0-9_-]+)=(.*?)\s*>>\s*['\"]?\$\{?GITHUB_OUTPUT\}?")
_HEREDOC_OPEN = re.compile(
    r"(?:echo|printf)\s+['\"]?([A-Za-z0-9_-]+)<<([^'\"\s]+)['\"]?\s*>>\s*"
    r"['\"]?\$\{?GITHUB_OUTPUT\}?")
_SET_OUTPUT = re.compile(r"::set-output\s+name=([A-Za-z0-9_-]+)::(.*)$")
_EVENT_FILE = re.compile(r"GITHUB_EVENT_PATH|github\.event_path")
# Env names that exist to carry the text an agent is asked to read. A job-level
# ISSUE_BODY is the Gemini triage shape even when the prompt file is not in this YAML.
_PROMPTISH_ENV = re.compile(
    r"(?:^|_)(?:ISSUE|PULL|PR|COMMENT|REVIEW|DISCUSSION|COMMIT|TITLE|BODY|PROMPT|"
    r"MESSAGE|PAGE)(?:_|$)",
    re.I)
_EXTERNAL_TRIGGERS = {
    "issues", "issue_comment", "pull_request_target",
    "pull_request_review", "pull_request_review_comment",
    "discussion", "discussion_comment", "workflow_run",
}
# These actions no-op for users without write access unless the workflow opts out.
_GATED_ACTION_PREFIXES = (
    "anthropics/claude-code-action",
    "anthropics/claude-code-base-action",
    "openai/codex-action",
)
_ALLOWLIST_KEYS = {"allowed-non-write-users", "allow-users"}
# contribution = weight * confidence, then saturating-OR with the co-firing
# ci_ai_agent signal (0.35 * 0.9). Bands, including that inventory signal:
#   external + write/secrets  -> critical (fails a build at the default threshold)
#   external + default token  -> high
#   external + explicit read, no secrets -> suspicious
#   Claude/Codex default gate (write users only) stays a step below external
_PI_WEIGHT = {
    ("external", "high"): 0.92,
    ("external", "medium"): 0.72,
    ("external", "low"): 0.44,
    ("gated", "high"): 0.74,
    ("gated", "medium"): 0.58,
    ("gated", "low"): 0.40,
    ("pr", "high"): 0.78,
    ("pr", "medium"): 0.60,
    ("pr", "low"): 0.42,
    ("trusted", "high"): 0.68,
    ("trusted", "medium"): 0.52,
    ("trusted", "low"): 0.40,
}
_PI_FIX = (
    "Keep issue, pull request, and comment text out of the prompt, including env vars "
    "and step outputs that carry it. Pass an identifier instead, grant read-only "
    "permissions, keep secrets off the job, and do not set allowed_non_write_users "
    "or allow-users to '*'."
)
_GL_UNTRUSTED_VAR = re.compile(
    r"\$\{?(CI_MERGE_REQUEST_TITLE|CI_MERGE_REQUEST_DESCRIPTION|"
    r"CI_COMMIT_MESSAGE|CI_COMMIT_TITLE|CI_COMMIT_DESCRIPTION)\b\}?")

CHECK_CI_PROMPT = "ci_prompt_injection"


def _normalize_expr(expr: str) -> str:
    s = re.sub(r"\s+", "", expr or "")
    return re.sub(r"\[['\"]([A-Za-z0-9_\-]+)['\"]\]", r".\1", s)


def _untrusted_paths(text: str) -> list[str]:
    """Attacker-controlled context paths inside ${{ }} expressions, in order."""
    found: list[str] = []
    for expr in _EXPR.findall(text or ""):
        compact = _normalize_expr(expr)
        for m in _UNTRUSTED_PATH.finditer(compact):
            path = m.group(0)
            if path not in found:
                found.append(path)
        for m in _WHOLE_OBJECT.finditer(compact):
            path = m.group(0)
            if path not in found:
                found.append(path)
    return found


def _var_refs(text: str) -> set[str]:
    names: set[str] = set()
    for m in _SHELL_VAR.finditer(text or ""):
        names.add(next(g for g in m.groups() if g))
    return names


def _output_refs(text: str) -> list[tuple[str, str | None]]:
    """steps.<id>.outputs.<name> references that GitHub will actually expand."""
    refs: list[tuple[str, str | None]] = []
    for expr in _EXPR.findall(text or ""):
        for m in _OUTPUT_REF.finditer(_normalize_expr(expr)):
            sid = m.group(1) or m.group(3)
            key = m.group(2) if m.group(1) else m.group(4)
            refs.append((sid, key))
    return refs


def _text_reaches(text: str, tainted_vars: set[str],
                  prior: dict[str, set[str]]) -> bool:
    if _untrusted_paths(text):
        return True
    if _var_refs(text) & tainted_vars:
        return True
    for sid, key in _output_refs(text):
        outs = prior.get(sid) or set()
        if "*" in outs or (key and key in outs) or (key is None and outs):
            return True
    return False


def _is_delim_line(line: str, delim: str) -> bool:
    s = line.strip()
    s = re.sub(r"^(?:echo|printf)\s+", "", s).strip()
    s = s.strip("'\"")
    s = re.sub(r"\s*>>.*$", "", s).strip().strip("'\"")
    return s == delim


def _tainted_output_names(run: str, tainted_vars: set[str],
                          prior: dict[str, set[str]]) -> set[str]:
    """Output names this step publishes from untrusted input.

    '*' means the step writes GITHUB_OUTPUT from untrusted data but the name could
    not be isolated (a brace-group redirect, a random heredoc delimiter). A step that
    writes a named safe output and only mentions untrusted text elsewhere is not
    starred — the named assignments are what the next step can read.
    """
    if not run:
        return set()
    tainted: set[str] = set()
    parsed = False
    lines = run.splitlines() or [run]
    i = 0
    while i < len(lines):
        line = lines[i]
        hm = _HEREDOC_OPEN.search(line)
        if hm:
            parsed = True
            name, delim = hm.group(1), hm.group(2)
            hit = False
            i += 1
            while i < len(lines) and not _is_delim_line(lines[i], delim):
                if _text_reaches(lines[i], tainted_vars, prior):
                    hit = True
                i += 1
            if hit:
                tainted.add(name)
            i += 1
            continue
        sm = _SET_OUTPUT.search(line)
        if sm:
            parsed = True
            if _text_reaches(sm.group(2), tainted_vars, prior):
                tainted.add(sm.group(1))
            i += 1
            continue
        am = _OUTPUT_ASSIGN.search(line)
        if am:
            parsed = True
            if _text_reaches(am.group(2), tainted_vars, prior):
                tainted.add(am.group(1))
            i += 1
            continue
        i += 1
    writes = "GITHUB_OUTPUT" in run or "set-output" in run
    if not tainted and not parsed and writes and _text_reaches(run, tainted_vars, prior):
        tainted.add("*")
    return tainted


def _env_map(block) -> dict[str, str]:
    if not isinstance(block, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in block.items()}


def _prompt_text(step: dict) -> str:
    """Where an AI step assembles its prompt: the run body and action inputs.

    Env values are a separate hop (they hold the text; the prompt names the var),
    so they are not part of this string.
    """
    parts = [str(step.get("run") or "")]
    block = step.get("with")
    if isinstance(block, dict):
        parts.extend(f"{k}={v}" for k, v in block.items())
    return "\n".join(parts)


def _trigger_names(doc: dict) -> set[str]:
    # YAML 1.1 loads an unquoted `on:` as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, (list, dict)):
        return {str(t) for t in on}
    return set()


def _trigger_class(names: set[str]) -> str:
    if names & _EXTERNAL_TRIGGERS:
        return "external"
    if "pull_request" in names:
        return "pr"
    return "trusted"


def _perms_write(perms) -> bool:
    if isinstance(perms, str):
        return perms.lower() == "write-all"
    if isinstance(perms, dict):
        return any(str(v).strip().lower() == "write" for v in perms.values())
    return False


def _write_mode(doc: dict, job: dict) -> str:
    """'write', 'read', or 'default' when the permissions key is absent.

    Job permissions replace the workflow block; GitHub does not merge the two.
    """
    if isinstance(job, dict) and "permissions" in job and job.get("permissions") is not None:
        return "write" if _perms_write(job.get("permissions")) else "read"
    if "permissions" in doc and doc.get("permissions") is not None:
        return "write" if _perms_write(doc.get("permissions")) else "read"
    return "default"


def _secret_names(*blobs: str) -> list[str]:
    """Secret names an AI step can read. Model keys count: PromptPwnd's demonstrated
    leak was the model key and the GitHub token, not only cloud credentials."""
    found: list[str] = []
    for blob in blobs:
        for name in _SECRET_REF.findall(blob or ""):
            if name not in found:
                found.append(name)
        if re.search(r"\bgithub\.token\b", blob or "") and "GITHUB_TOKEN" not in found:
            found.append("GITHUB_TOKEN")
    return found


def _is_wildcard(val) -> bool:
    if isinstance(val, list):
        return any(_is_wildcard(v) for v in val)
    parts = re.split(r"[\s,]+", str(val).strip().strip("'\""))
    return "*" in parts or "all" in {p.lower() for p in parts}


def _uses_name(step: dict) -> str:
    return str(step.get("uses") or "").lower().split("@", 1)[0]


def _with_block(step: dict) -> dict:
    block = step.get("with")
    return block if isinstance(block, dict) else {}


def _star_bypass(step: dict) -> bool:
    for key, val in _with_block(step).items():
        norm = str(key).lower().replace("_", "-")
        if norm in _ALLOWLIST_KEYS and _is_wildcard(val):
            return True
    return False


def _action_gates_outsiders(step: dict) -> bool:
    uses = _uses_name(step)
    return any(uses == p or uses.startswith(p + "/") for p in _GATED_ACTION_PREFIXES)


def _exposure(trigger_class: str, step: dict) -> str:
    """Who can actually put text in front of this agent.

    Claude Code and Codex ignore outsiders by default. pull_request plus a '*'
    allowlist lets fork authors through that gate; a push-only workflow does not
    gain outsiders just because the allowlist is open.
    """
    if (_action_gates_outsiders(step) and not _star_bypass(step)
            and trigger_class == "external"):
        return "gated"
    if _star_bypass(step) and trigger_class == "pr":
        return "external"
    return trigger_class


def _agent_opens_tools(step: dict) -> bool:
    """Action settings that hand the model a GitHub tool or drop its sandbox."""
    for key, val in _with_block(step).items():
        norm = str(key).lower().replace("_", "-")
        sv = str(val).strip().lower()
        if norm == "enable-github-mcp" and sv in {"true", "yes", "1"}:
            return True
        if norm == "safety-strategy" and sv == "unsafe":
            return True
        if norm == "sandbox" and sv == "danger-full-access":
            return True
    return False


def _privilege(write_mode: str, secrets: list[str], opens_tools: bool) -> str:
    if write_mode == "write" or secrets or opens_tools:
        return "high"
    if write_mode == "default":
        return "medium"
    return "low"


def _flow_confidence(kinds: set[str]) -> float:
    if "direct" in kinds:
        return 0.9
    # The prompt names the var or output, or the AI step's own env holds the text.
    if kinds & {"env-ref", "step-env", "output", "event-file"}:
        return 0.88
    return 0.72  # prompt-shaped env inherited from the job, never named in the prompt


def _flows_for_step(step: dict, scope_env: dict[str, str], step_env: dict[str, str],
                    prior: dict[str, set[str]]) -> list[tuple[str, str]]:
    prompt = _prompt_text(step)
    merged = dict(scope_env)
    merged.update(step_env)
    tainted = {k: _untrusted_paths(v) for k, v in merged.items()}
    tainted = {k: v for k, v in tainted.items() if v}
    flows: list[tuple[str, str]] = []
    direct = _untrusted_paths(prompt)
    if direct:
        flows.append(("direct", "direct " + ", ".join(direct[:6])))
    refs = _var_refs(prompt)
    for name in sorted(tainted):
        shown = ", ".join(tainted[name][:4])
        if name in refs:
            flows.append(("env-ref", f"env {name}={shown}"))
        elif name in step_env:
            flows.append(("step-env", f"env {name}={shown}"))
        elif _PROMPTISH_ENV.search(name):
            flows.append(("inherited", f"env {name}={shown}"))
    if _EVENT_FILE.search(prompt):
        flows.append(("event-file", "event file GITHUB_EVENT_PATH"))
    seen_out: set[str] = set()
    for sid, key in _output_refs(prompt):
        outs = prior.get(sid) or set()
        if not ("*" in outs or (key and key in outs) or (key is None and outs)):
            continue
        if key and (key in outs or "*" in outs):
            shown = key
        else:
            shown = ",".join(sorted(outs))
        label = f"output steps.{sid}.outputs.{shown}"
        if label not in seen_out:
            seen_out.add(label)
            flows.append(("output", label))
    return flows


def _pi_detail(tool: str, where: str, evidence: str, exposure: str, privilege: str,
               secrets: list[str], triggers: set[str], gitlab: bool) -> str:
    trig = ", ".join(sorted(triggers)) or "unspecified"
    if gitlab:
        who = ("a merge request can supply the text"
               if exposure == "external"
               else "only someone who can push the branch can supply the text")
        power = ("credential-shaped variables are in the job"
                 if privilege == "high"
                 else "no credential-shaped variables are referenced")
    else:
        who = {
            "external": "someone outside the repo can fire it",
            "gated": "the action runs it only for users with write access",
            "pr": "outside contributors can open the pull request; fork runs usually "
                  "have no secrets",
            "trusted": "only people who can already push or dispatch it can supply the text",
        }[exposure]
        if privilege == "high":
            bit = f" ({', '.join(secrets[:4])})" if secrets else ""
            power = f"the job can write or the agent can read secrets{bit}"
        elif privilege == "medium":
            power = "permissions are unset, so the default token may be writable"
        else:
            power = "the token is read-only and the agent step has no secrets"
    return (
        f"{tool} (step {where}) is prompted with untrusted text: {evidence}. "
        f"Trigger {trig}: {who}; {power}. PromptPwnd — that text can redirect the agent "
        f"at whatever this job can do. {_PI_FIX}"
    )


def _gitlab_untrusted_vars(text: str) -> list[str]:
    found: list[str] = []
    for m in _GL_UNTRUSTED_VAR.finditer(text or ""):
        if m.group(1) not in found:
            found.append(m.group(1))
    return found


def _ai_in_text(raw: str) -> str | None:
    low = raw.lower()
    for prefix, tool in _AI_ACTIONS.items():
        if prefix in low:
            return tool
    for pat, tool in _AI_CLIS:
        if pat.search(raw):
            return tool
    return None


class CIGuardDetector:
    name = "ci_guard"
    surfaces: set[Surface] = {Surface.CI}

    def analyze(self, item: AnalysisInput) -> list[Signal]:
        if (item.metadata or {}).get("kind") != "ci_workflow":
            return []
        try:
            doc = yaml.safe_load(item.content)
        except yaml.YAMLError:
            doc = None
        if not isinstance(doc, dict):
            return self._text_only(item.content)
        if self._is_gitlab(doc):
            return self._gitlab(doc, item.content)
        if self._is_circleci(doc) or self._is_azure(doc):
            return self._steps_pipeline(doc, item.content)
        signals: list[Signal] = []
        signals += self._triggers(doc, item.content)
        signals += self._pins(doc, item.content)
        signals += self._permissions(doc)
        signals += self._reusable_secrets(doc)
        signals += self._runners(doc)
        signals += self._ai_steps(doc)
        signals += self._prompt_injection(doc)
        return signals

    # --- rules -------------------------------------------------------------------

    def _triggers(self, doc: dict, raw: str) -> list[Signal]:
        # YAML 1.1 quirk: an unquoted `on:` loads as the boolean True.
        on = doc.get("on", doc.get(True))
        trig = set()
        if isinstance(on, str):
            trig = {on}
        elif isinstance(on, list):
            trig = {str(t) for t in on}
        elif isinstance(on, dict):
            trig = {str(t) for t in on}
        risky = trig & {"pull_request_target", "workflow_run"}
        if not risky:
            return []
        checks_out_head = bool(_PR_HEAD_REF.search(raw))
        if checks_out_head:
            return [Signal(
                category=Category.CI_WORKFLOW_RISK, title="Pwn-request pattern",
                detail=f"Privileged trigger ({', '.join(sorted(risky))}) checks out the PR "
                       "head — fork code runs with this repo's secrets and token.",
                weight=0.9, confidence=0.9, detector=self.name,
                evidence=", ".join(sorted(risky)), check="ci_unsafe_trigger")]
        return [Signal(
            category=Category.CI_WORKFLOW_RISK, title="Privileged PR trigger",
            detail=f"'{', '.join(sorted(risky))}' runs with secrets on PR events; audit "
                   "every step that touches PR-controlled data.",
            weight=0.45, confidence=0.8, detector=self.name,
            evidence=", ".join(sorted(risky)), check="ci_unsafe_trigger")]

    def _pins(self, doc: dict, raw: str) -> list[Signal]:
        """One signal per workflow, not per occurrence. Unpinned actions are a single
        posture problem ("this workflow doesn't pin third parties"), so N of them must not
        saturate the score into `critical` — that tier is for confirmed exposure
        (pwn-request, secrets handed to an agent). Severity instead turns on whether the
        workflow actually hands credentials to those actions."""
        unpinned: list[str] = []
        for job in _jobs(doc).values():
            for step in _steps(job):
                uses = str(step.get("uses") or "")
                if not uses or uses.startswith("./"):
                    continue
                if uses.startswith("docker://"):
                    if "@sha256:" not in uses and uses not in unpinned:
                        unpinned.append(uses)
                    continue
                ref = uses.partition("@")[2]
                org = uses.split("/", 1)[0].lower()
                if org in _TRUSTED_ACTION_ORGS or _SHA_REF.match(ref):
                    continue
                if uses not in unpinned:
                    unpinned.append(uses)
        if not unpinned:
            return []
        # A hijacked tag only reaches credentials if this workflow has some to reach.
        privileged = bool(_SECRET_REF.search(raw) or _ID_TOKEN_WRITE.search(raw))
        shown = ", ".join(unpinned[:5]) + (f" (+{len(unpinned) - 5} more)"
                                           if len(unpinned) > 5 else "")
        detail = (f"{len(unpinned)} third-party action(s) float on a mutable ref: {shown}. "
                  "Pin each to a full commit SHA.")
        if privileged:
            detail += (" This workflow exposes secrets or an OIDC id-token, so a hijacked "
                       "tag would run with those credentials.")
        return [Signal(
            category=Category.CI_WORKFLOW_RISK, title="Unpinned third-party action",
            detail=detail, weight=0.75 if privileged else 0.5, confidence=0.85,
            detector=self.name, evidence=shown, check="ci_unpinned_action")]

    def _permissions(self, doc: dict) -> list[Signal]:
        found = []
        if doc.get("permissions") == "write-all":
            found.append("workflow")
        for name, job in _jobs(doc).items():
            if isinstance(job, dict) and job.get("permissions") == "write-all":
                found.append(f"job '{name}'")
        return [Signal(
            category=Category.CI_WORKFLOW_RISK, title="write-all token permissions",
            detail=f"{where} grants the GITHUB_TOKEN write-all, a compromised step can "
                   "push code, rewrite releases, and edit workflows. Grant scopes explicitly.",
            weight=0.55, confidence=0.9, detector=self.name,
            evidence=where, check="ci_excessive_permissions") for where in found]

    def _reusable_secrets(self, doc: dict) -> list[Signal]:
        out = []
        for name, job in _jobs(doc).items():
            if not isinstance(job, dict):
                continue
            uses = str(job.get("uses") or "")
            if job.get("secrets") == "inherit" and uses and not uses.startswith("./"):
                org = uses.split("/", 1)[0].lower()
                if org in _TRUSTED_ACTION_ORGS:
                    continue
                out.append(Signal(
                    category=Category.CI_WORKFLOW_RISK, title="secrets: inherit to third party",
                    detail=f"Job '{name}' hands every repo/org secret to reusable workflow "
                           f"'{uses}'. Pass the specific secrets it needs.",
                    weight=0.6, confidence=0.9, detector=self.name,
                    evidence=uses, check="ci_secrets_inherit"))
        return out

    def _runners(self, doc: dict) -> list[Signal]:
        on = doc.get("on", doc.get(True))
        trig = set(on) if isinstance(on, (dict, list)) else {str(on or "")}
        pr_triggered = bool(trig & {"pull_request", "pull_request_target"})
        if not pr_triggered:
            return []
        out = []
        for name, job in _jobs(doc).items():
            if not isinstance(job, dict):
                continue
            runs_on = " ".join(str(r) for r in _as_list(job.get("runs-on")))
            if "self-hosted" in runs_on:
                out.append(Signal(
                    category=Category.CI_WORKFLOW_RISK, title="Self-hosted runner on PR trigger",
                    detail=f"Job '{name}' runs PR-triggered code on a self-hosted runner, "
                           "a fork PR is code execution inside your network.",
                    weight=0.65, confidence=0.85, detector=self.name,
                    evidence=runs_on, check="ci_self_hosted_runner"))
        return out

    def _ai_steps(self, doc: dict) -> list[Signal]:
        out = []
        for jname, job in _jobs(doc).items():
            for step in _steps(job):
                tool = _ai_in_step(step)
                if not tool:
                    continue
                where = f"{jname}/{step.get('name') or step.get('uses') or 'run'}"
                out.append(Signal(
                    category=Category.UNSANCTIONED_AI, title="AI agent in CI",
                    detail=f"{tool} runs on the CI runner (step {where}) with whatever the "
                           "job can reach. Inventory + policy: is this sanctioned here?",
                    weight=0.35, confidence=0.9, detector=self.name,
                    evidence=tool, check="ci_ai_agent"))
                text = _step_text(step)
                risky_secrets = sorted({s for s in _SECRET_REF.findall(text)
                                        if s != "GITHUB_TOKEN" and not _MODEL_KEY.search(s)})
                if risky_secrets:
                    out.append(Signal(
                        category=Category.SECRET_LEAK, title="Non-model secrets handed to AI step",
                        detail=f"Step {where} passes {', '.join(risky_secrets[:5])} to {tool}, "
                               "deploy/cloud credentials inside an AI agent's context.",
                        weight=0.8, confidence=0.85, detector=self.name,
                        evidence=", ".join(risky_secrets[:5]), check="ci_secrets_to_ai"))
                if _AUTONOMY_FLAGS.search(text):
                    out.append(Signal(
                        category=Category.UNSAFE_AUTONOMY, title="Autonomous AI agent in CI",
                        detail=f"Step {where} runs {tool} with approval prompts disabled "
                               f"({_AUTONOMY_FLAGS.search(text).group(0)}) on the runner.",
                        weight=0.7, confidence=0.9, detector=self.name,
                        evidence=_AUTONOMY_FLAGS.search(text).group(0),
                        check="unsafe_autonomy"))
        return out

    def _pi_signal(self, *, tool: str, where: str, flows: list[tuple[str, str]],
                   exposure: str, privilege: str, secrets: list[str],
                   triggers: set[str], gitlab: bool = False) -> Signal:
        evidence = "; ".join(ev for _, ev in flows)
        if len(evidence) > 240:
            evidence = evidence[:237] + "..."
        kinds = {k for k, _ in flows}
        return Signal(
            category=Category.CI_WORKFLOW_RISK, title="Prompt injection into AI step",
            detail=_pi_detail(tool, where, evidence, exposure, privilege, secrets,
                              triggers, gitlab),
            weight=_PI_WEIGHT[(exposure, privilege)],
            confidence=_flow_confidence(kinds),
            detector=self.name, evidence=evidence, check=CHECK_CI_PROMPT)

    def _prompt_injection(self, doc: dict) -> list[Signal]:
        triggers = _trigger_names(doc)
        trigger_class = _trigger_class(triggers)
        wf_env = _env_map(doc.get("env"))
        out: list[Signal] = []
        for jname, job in _jobs(doc).items():
            if not isinstance(job, dict):
                continue
            job_env = _env_map(job.get("env"))
            scope = {**wf_env, **job_env}
            prior: dict[str, set[str]] = {}
            write_mode = _write_mode(doc, job)
            wf_blob = "\n".join(f"{k}={v}" for k, v in wf_env.items())
            job_blob = "\n".join(f"{k}={v}" for k, v in job_env.items())
            for step in _steps(job):
                step_env = _env_map(step.get("env"))
                merged = {**scope, **step_env}
                tainted_names = {k for k, v in merged.items() if _untrusted_paths(v)}
                tool = _ai_in_step(step)
                if tool:
                    flows = _flows_for_step(step, scope, step_env, prior)
                    if flows:
                        secrets = _secret_names(wf_blob, job_blob, _step_text(step))
                        where = f"{jname}/{step.get('name') or step.get('uses') or 'run'}"
                        out.append(self._pi_signal(
                            tool=tool, where=where, flows=flows,
                            exposure=_exposure(trigger_class, step),
                            privilege=_privilege(write_mode, secrets,
                                                 _agent_opens_tools(step)),
                            secrets=secrets, triggers=triggers))
                sid = str(step.get("id") or "")
                if sid:
                    prior[sid] = _tainted_output_names(
                        str(step.get("run") or ""), tainted_names, prior)
        return out

    # --- GitLab CI -----------------------------------------------------------------

    @staticmethod
    def _is_gitlab(doc: dict) -> bool:
        """GitHub workflows have jobs+on; GitLab files are flat job maps with script
        keys (or stages/include). A file that is neither takes the GitHub path, whose
        rules simply find nothing."""
        if isinstance(doc.get("jobs"), dict) or "on" in doc or True in doc:
            return False
        if "stages" in doc or "include" in doc:
            return True
        return any(isinstance(v, dict) and ("script" in v or "before_script" in v)
                   for v in doc.values())

    @staticmethod
    def _gl_jobs(doc: dict) -> dict:
        return {k: v for k, v in doc.items()
                if k not in _GL_RESERVED and isinstance(v, dict)
                and ("script" in v or "before_script" in v or "after_script" in v)}

    @staticmethod
    def _gl_script(job: dict) -> str:
        parts: list[str] = []
        for key in ("before_script", "script", "after_script"):
            parts += [str(x) for x in _as_list(job.get(key))]
        for k, v in (job.get("variables") or {}).items() if isinstance(job.get("variables"), dict) else []:
            parts.append(f"{k}={v}")
        return "\n".join(parts)

    def _gl_includes(self, doc: dict, raw: str) -> list[Signal]:
        """Remote and mutably-pinned includes — GitLab's unpinned-action class. A remote
        include executes whatever the URL serves today; a project include floating on a
        branch moves under you the same way a hijacked action tag does."""
        out: list[Signal] = []
        remote, floating = [], []
        for inc in _as_list(doc.get("include")):
            if isinstance(inc, str):
                if inc.startswith("http"):
                    remote.append(inc)
                continue
            if not isinstance(inc, dict):
                continue
            if inc.get("remote"):
                remote.append(str(inc["remote"]))
            elif inc.get("project"):
                ref = str(inc.get("ref") or "")
                if not _SHA_REF.match(ref):
                    floating.append(f"{inc['project']}@{ref or 'default branch'}")
        privileged = bool(_GL_RISKY_VAR.search(raw))
        if remote:
            shown = ", ".join(remote[:3]) + (f" (+{len(remote) - 3} more)"
                                             if len(remote) > 3 else "")
            out.append(Signal(
                category=Category.CI_WORKFLOW_RISK, title="Remote CI include",
                detail=f"Pipeline includes URL-hosted config: {shown}. Whatever that URL "
                       "serves runs in every pipeline — vendor the file into a repo you "
                       "control, or include by project + commit SHA."
                       + (" This pipeline reaches credential-shaped variables, so a "
                          "swapped include runs with them." if privileged else ""),
                weight=0.7 if privileged else 0.55, confidence=0.9,
                detector=self.name, evidence=shown, check="ci_unpinned_action"))
        if floating:
            shown = ", ".join(floating[:3]) + (f" (+{len(floating) - 3} more)"
                                               if len(floating) > 3 else "")
            out.append(Signal(
                category=Category.CI_WORKFLOW_RISK, title="Unpinned CI include",
                detail=f"{len(floating)} project include(s) float on a mutable ref: "
                       f"{shown}. Pin each to a full commit SHA.",
                weight=0.6 if privileged else 0.45, confidence=0.85,
                detector=self.name, evidence=shown, check="ci_unpinned_action"))
        return out

    def _gitlab(self, doc: dict, raw: str) -> list[Signal]:
        signals: list[Signal] = []
        signals += self._gl_includes(doc, raw)
        jobs = self._gl_jobs(doc)
        mr_pipeline = bool(_GL_MR_EVENT.search(raw))
        for name, job in jobs.items():
            text = self._gl_script(job)
            job_mr = mr_pipeline and (name.startswith(".") is False)
            risky = sorted({m for m in _GL_RISKY_VAR.findall(text)
                            if not _MODEL_KEY.search(m) and not m.startswith("CI_")})
            # Fork-MR privilege reach — GitLab's pwn-request class. Confidence is capped:
            # whether fork pipelines actually run here is a project setting the file
            # cannot show, so this reads as "audit", not "confirmed".
            if job_mr and risky and self._job_matches_mr(job, doc):
                signals.append(Signal(
                    category=Category.CI_WORKFLOW_RISK,
                    title="Privileged variables on MR-triggered job",
                    detail=f"Job '{name}' can run on merge_request_event and its script "
                           f"reaches {', '.join(risky[:5])} — with fork pipelines enabled, "
                           "fork code runs with those credentials. Restrict the variables "
                           "to protected branches or gate the job.",
                    weight=0.55, confidence=0.7, detector=self.name,
                    evidence=", ".join(risky[:5]), check="ci_unsafe_trigger"))
            if job_mr and not name.startswith("."):
                tags = " ".join(str(t) for t in _as_list(job.get("tags")))
                if tags:
                    signals.append(Signal(
                        category=Category.CI_WORKFLOW_RISK,
                        title="Specific runner tags on MR-triggered job",
                        detail=f"Job '{name}' targets runners tagged '{tags}' and can run "
                               "on merge requests — a fork MR is code execution on those "
                               "runners.",
                        weight=0.45, confidence=0.7, detector=self.name,
                        evidence=tags, check="ci_self_hosted_runner"))
            # AI agents: same CLI matchers as the GitHub path, on the script body.
            for pat, aitool in _AI_CLIS:
                if pat.search(text):
                    signals.append(Signal(
                        category=Category.UNSANCTIONED_AI, title="AI agent in CI",
                        detail=f"{aitool} runs on the CI runner (job '{name}') with "
                               "whatever the job can reach. Inventory + policy: is this "
                               "sanctioned here?",
                        weight=0.35, confidence=0.9, detector=self.name,
                        evidence=aitool, check="ci_ai_agent"))
                    if risky:
                        signals.append(Signal(
                            category=Category.SECRET_LEAK,
                            title="Non-model secrets handed to AI step",
                            detail=f"Job '{name}' passes {', '.join(risky[:5])} to "
                                   f"{aitool}, deploy/cloud credentials inside an AI "
                                   "agent's context.",
                            weight=0.8, confidence=0.85, detector=self.name,
                            evidence=", ".join(risky[:5]), check="ci_secrets_to_ai"))
                    gl_vars = _gitlab_untrusted_vars(text)
                    if gl_vars:
                        # The predefined variable is only a flow when this job's script
                        # or variables block names it. GitLab injects CI_COMMIT_MESSAGE
                        # into every job; that ambient copy is not itself a finding.
                        exposure = "external" if self._job_matches_mr(job, doc) else "trusted"
                        signals.append(self._pi_signal(
                            tool=aitool, where=name,
                            flows=[("env-ref", "env " + ", ".join(gl_vars))],
                            exposure=exposure,
                            privilege="high" if risky else "medium",
                            secrets=risky, triggers={"merge_request_event"}
                            if exposure == "external" else {"pipeline"},
                            gitlab=True))
                    break
            m = _AUTONOMY_FLAGS.search(text)
            if m:
                signals.append(Signal(
                    category=Category.UNSAFE_AUTONOMY, title="Autonomous AI agent in CI",
                    detail=f"Job '{name}' runs an agent with approval prompts disabled "
                           f"({m.group(0)}) on the runner.",
                    weight=0.7, confidence=0.9, detector=self.name,
                    evidence=m.group(0), check="unsafe_autonomy"))
        return signals

    @staticmethod
    def _job_matches_mr(job: dict, doc: dict) -> bool:
        """Whether this job (or the workflow) has rules/only matching merge requests —
        textual, best-effort over the rule blocks."""
        import json as _json
        for scope in (job, doc.get("workflow") or {}):
            blob = _json.dumps({k: scope.get(k) for k in ("rules", "only", "except")
                                if isinstance(scope, dict) and scope.get(k) is not None})
            if _GL_MR_EVENT.search(blob) or '"merge_requests"' in blob:
                return True
        return False

    # --- CircleCI / Azure Pipelines ---------------------------------------------------
    # Same AI-agent / autonomy / secrets-to-agent checks over their step shapes, plus the
    # vendor-specific supply-chain tell each has: CircleCI orbs floating on volatile
    # versions, Azure task refs without a pinned major.

    @staticmethod
    def _is_circleci(doc: dict) -> bool:
        return "version" in doc and isinstance(doc.get("jobs"), dict) and any(
            isinstance(j, dict) and "steps" in j for j in doc["jobs"].values())

    @staticmethod
    def _is_azure(doc: dict) -> bool:
        return any(k in doc for k in ("steps", "stages", "pool")) and (
            "trigger" in doc or "pr" in doc or "pool" in doc)

    def _steps_pipeline(self, doc: dict, raw: str) -> list[Signal]:
        signals: list[Signal] = []
        # CircleCI orbs pinned to volatile — the unpinned-action class of risk.
        orbs = doc.get("orbs")
        if isinstance(orbs, dict):
            floating = [f"{k}: {v}" for k, v in orbs.items()
                        if isinstance(v, str) and ("volatile" in v or v.endswith("@latest"))]
            if floating:
                signals.append(Signal(
                    category=Category.CI_WORKFLOW_RISK, title="Unpinned CI include",
                    detail=f"{len(floating)} orb(s) float on a volatile version: "
                           f"{', '.join(floating[:3])}. Pin to an exact version.",
                    weight=0.5, confidence=0.85, detector=self.name,
                    evidence=", ".join(floating[:3]), check="ci_unpinned_action"))
        # Gather every step-ish run body across both vendors' shapes.
        bodies: list[tuple[str, str]] = []      # (where, text)

        def collect(name: str, steps) -> None:
            for st in _as_list(steps):
                if isinstance(st, str):
                    bodies.append((name, st))
                elif isinstance(st, dict):
                    for key in ("run", "command", "script", "bash", "powershell"):
                        v = st.get(key)
                        if isinstance(v, str):
                            bodies.append((name, v))
                        elif isinstance(v, dict) and isinstance(v.get("command"), str):
                            bodies.append((name, v["command"]))
                    env = st.get("env") or st.get("environment")
                    if isinstance(env, dict):
                        bodies.append((name, "\n".join(f"{k}={v}" for k, v in env.items())))

        for jname, job in (doc.get("jobs") or {}).items():          # CircleCI
            if isinstance(job, dict):
                collect(jname, job.get("steps"))
        collect("pipeline", doc.get("steps"))                        # Azure top-level
        for stage in _as_list(doc.get("stages")):                    # Azure stages/jobs
            if isinstance(stage, dict):
                for job in _as_list(stage.get("jobs")):
                    if isinstance(job, dict):
                        collect(str(job.get("job") or job.get("deployment") or "job"),
                                job.get("steps"))

        for where, text in bodies:
            for pat, aitool in _AI_CLIS:
                if pat.search(text):
                    signals.append(Signal(
                        category=Category.UNSANCTIONED_AI, title="AI agent in CI",
                        detail=f"{aitool} runs on the CI runner (job '{where}') with "
                               "whatever the job can reach. Inventory + policy: is this "
                               "sanctioned here?",
                        weight=0.35, confidence=0.9, detector=self.name,
                        evidence=aitool, check="ci_ai_agent"))
                    risky = sorted({m for m in _GL_RISKY_VAR.findall(text)
                                    if not _MODEL_KEY.search(m) and not m.startswith("CI_")})
                    if risky:
                        signals.append(Signal(
                            category=Category.SECRET_LEAK,
                            title="Non-model secrets handed to AI step",
                            detail=f"Job '{where}' passes {', '.join(risky[:5])} to "
                                   f"{aitool}, deploy/cloud credentials inside an AI "
                                   "agent's context.",
                            weight=0.8, confidence=0.85, detector=self.name,
                            evidence=", ".join(risky[:5]), check="ci_secrets_to_ai"))
                    break
            m = _AUTONOMY_FLAGS.search(text)
            if m:
                signals.append(Signal(
                    category=Category.UNSAFE_AUTONOMY, title="Autonomous AI agent in CI",
                    detail=f"Job '{where}' runs an agent with approval prompts disabled "
                           f"({m.group(0)}) on the runner.",
                    weight=0.7, confidence=0.9, detector=self.name,
                    evidence=m.group(0), check="unsafe_autonomy"))
        return signals

    # --- degraded path for unparseable YAML ---------------------------------------

    def _text_only(self, raw: str) -> list[Signal]:
        out = []
        if "pull_request_target" in raw and _PR_HEAD_REF.search(raw):
            out.append(Signal(
                category=Category.CI_WORKFLOW_RISK, title="Pwn-request pattern",
                detail="pull_request_target + PR-head checkout (workflow did not parse as "
                       "YAML; matched textually).",
                weight=0.85, confidence=0.7, detector=self.name,
                evidence="pull_request_target", check="ci_unsafe_trigger"))
        if _AUTONOMY_FLAGS.search(raw):
            out.append(Signal(
                category=Category.UNSAFE_AUTONOMY, title="Autonomous AI agent in CI",
                detail="An agent autonomy flag appears in an unparseable workflow file.",
                weight=0.6, confidence=0.7, detector=self.name,
                evidence=_AUTONOMY_FLAGS.search(raw).group(0), check="unsafe_autonomy"))
        tool = _ai_in_text(raw)
        paths = _untrusted_paths(raw)
        if tool and paths:
            # Permissions and triggers can't be trusted in a file that did not parse,
            # so this stays under the critical line even when the text looks privileged.
            hot = bool(re.search(
                r"pull_request_target|issue_comment|\bissues\s*:|"
                r"pull_request_review|discussion", raw))
            privileged = bool(re.search(r"write-all|:\s*write\b|secrets\.", raw))
            if hot and privileged:
                weight = 0.8
            elif hot or privileged:
                weight = 0.62
            else:
                weight = 0.45
            evidence = "direct " + ", ".join(paths[:4])
            out.append(Signal(
                category=Category.CI_WORKFLOW_RISK, title="Prompt injection into AI step",
                detail=(f"{tool} is prompted with untrusted text ({evidence}). The workflow "
                        "did not parse as YAML, so token permissions were not rated and this "
                        f"stays below a confirmed critical. {_PI_FIX}"),
                weight=weight, confidence=0.62, detector=self.name,
                evidence=evidence, check=CHECK_CI_PROMPT))
        return out
