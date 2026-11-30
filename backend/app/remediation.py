"""Actionable 'how to fix' steps derived from a verdict's signals.

Single source of truth for remediation guidance, surfaced wherever a developer meets a
finding: the Cursor hook's in-IDE message, the browser-extension block modal, and the
capture-plane API responses. `signals` is the list of signal dicts from a verdict
(category / title / detail / evidence), so this works on the API payload directly.
"""

from __future__ import annotations


def remediation_for(signals: list[dict]) -> list[str]:
    cats = {s.get("category", "") for s in (signals or [])}
    checks = {s.get("check", "") for s in (signals or [])}
    ev = " ".join(str(s.get(k, "")) for s in (signals or [])
                  for k in ("evidence", "title", "detail")).lower()
    steps: list[str] = []
    if checks & {"skill_exfil", "skill_remote_exec", "skill_credential_access",
                 "skill_obfuscation", "skill_injection"}:
        steps.append("Remove this skill or plugin and review every bundled file, not only "
                     "SKILL.md. Reinstall only from a source you trust, pinned to a version "
                     "and a content hash.")
    if "skill_changed" in checks:
        steps.append("This package no longer matches the hash recorded when it was first "
                     "seen. Diff the change and re-pin it only if the update is expected.")
    if "skill_unpinned" in checks:
        steps.append("Pin the skill or plugin to an exact version. A floating tag "
                     "(latest, main) is whatever the source serves today.")
    if "skill_provenance" in checks:
        steps.append("This package was installed from a URL or git remote. Prefer a "
                     "reviewed marketplace or project copy, pinned to a release.")

    if "secret_leak" in cats or "credential_at_rest" in cats:
        if "verified live" in ev:
            steps.append("This credential is CONFIRMED LIVE — rotate it now and assume it is compromised.")
        if "github" in ev:
            steps.append("Revoke the token at github.com/settings/tokens and issue a fine-grained, expiring PAT.")
        if "aws" in ev:
            steps.append("Deactivate the AWS access key in IAM and switch to short-lived creds (SSO/STS).")
        if "private key block" in ev or "-----begin" in ev or "id_rsa" in ev or "pem" in ev:
            steps.append("Rotate the key pair and remove the private key from the message/file; use an agent or keychain.")
        if not any("rotate" in s.lower() or "revoke" in s.lower() for s in steps):
            steps.append("Remove the secret, rotate it, and store it in a secret manager — never paste it into an AI tool.")
    if "pii_exposure" in cats:
        steps.append("Redact the personal data before sending; for regulated data use only an approved, contracted tool.")
    if "phi_exposure" in cats:
        steps.append("Remove the patient identifiers/health details — PHI may only go to a HIPAA-eligible tool under a BAA; report the disclosure to your privacy officer if it left already.")
    if "source_code_leak" in cats or "confidential_data" in cats:
        steps.append("Share only what's needed; for confidential/classified material use an approved AI tool, not a consumer one.")
    if "unsanctioned_ai" in cats:
        steps.append("Switch to one of your org's sanctioned AI tools (see the block screen) for this content.")
    if "prompt_injection" in cats or "jailbreak" in cats or "data_exfiltration" in cats:
        steps.append("Treat this input as untrusted — don't let it override instructions; strip or quote the injected text.")
    if "hidden_characters" in cats:
        steps.append("Remove hidden/zero-width characters (paste as plain text) — they're a known prompt-smuggling vector.")
    if "unsafe_autonomy" in cats:
        steps.append("Turn off the agent's auto-run / auto-apply (YOLO) setting and require confirmation before it acts.")
    if "dangerous_command" in cats:
        steps.append("Do NOT run the suggested command — review it; a destructive/high-risk shell action was detected.")
    if "tool_poisoning" in cats or "mcp_untrusted_server" in cats or "sensitive_resource_access" in cats:
        steps.append("Restrict or remove this MCP server; add only trusted servers to the allowlist and confirm nothing ran.")
    if "dependency_risk" in cats:
        if "osv" in ev or "advisory" in ev:
            steps.append("Upgrade the flagged dependency to a patched version (see the advisory IDs).")
        if "unpinned" in ev:
            steps.append("Pin the MCP server package to an exact version so you don't run whatever the registry serves.")
        if not steps or steps[-1].startswith("Pin") is False and "osv" not in ev and "unpinned" not in ev:
            steps.append("Remove or replace the risky dependency; prefer registry sources and pinned versions.")
    if "data_oversharing" in cats:
        steps.append("Restrict the source data's permissions at the origin so the LLM can't return it to unauthorized users; verify the need-to-know rule.")
    if "ci_workflow_risk" in cats:
        if "pwn-request" in ev or "pull_request_target" in ev:
            steps.append("Split the workflow: handle untrusted PR code under plain pull_request, and never check out the PR head under pull_request_target.")
        if "unpinned" in ev:
            steps.append("Pin third-party actions to a full commit SHA (uses: owner/repo@<sha>) so a hijacked tag can't run in your CI.")
        if "write-all" in ev:
            steps.append("Replace permissions: write-all with the explicit scopes each job needs (usually contents: read).")
        if "inherit" in ev:
            steps.append("Pass reusable workflows only the specific secrets they need instead of secrets: inherit.")
        if "self-hosted" in ev:
            steps.append("Move PR-triggered jobs to hosted runners, or require approval for outside collaborators before self-hosted runs.")
        if not steps:
            steps.append("Review the workflow's triggers, permissions, and action pins against your CI hardening baseline.")

    # De-dupe preserving order.
    seen: set[str] = set()
    return [s for s in steps if not (s in seen or seen.add(s))]
