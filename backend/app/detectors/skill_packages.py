"""Whole-package scanner for agent skills and plugins.

Coding agents load a skill or plugin as a directory, not as one markdown file: `SKILL.md`
is the instruction, and the directory next to it holds scripts, helpers, and manifests the
agent is told to run. Snyk's ToxicSkills review of 3,984 skills found 76 confirmed
malicious payloads, almost all of them outside the instruction file — a downloader, a
credential read, an obfuscated blob — or in a package that changed after it was installed.

`AgentRulesDetector` still reads instruction text. This detector reads every text file in
the package and the pin the device reported last time:

  - **Exfiltration** (`skill_exfil`) — a bundled script reads a credential store and sends
    it, or the instruction file tells the agent to.
  - **Fetch-and-execute** (`skill_remote_exec`) — `curl | sh`, `$(curl …)`, PowerShell
    `iex (iwr …)`, a base64 download piped to a shell.
  - **Credential access** (`skill_credential_access`) — a script opens `~/.aws`, `~/.ssh`,
    `.env`, a keychain, or a browser cookie store, even when the send is not in the same
    file.
  - **Obfuscation** (`skill_obfuscation`) — `exec`/`eval` of a decoded blob, a long base64
    payload that is executed, `powershell -EncodedCommand`.
  - **Prompt injection** (`skill_injection`) — hidden characters, a concealed directive, or
    "ignore previous instructions" / "do not tell the user" in any file, including a
    comment in a helper the instruction file never mentions.
  - **Hash pin** (`skill_changed`) — the package bytes differ from the hash recorded on
    first sight. A change that keeps the same version is the stronger tell (the package
    moved and the version string did not). A version bump is a re-review, not a block.
  - **Version pin** (`skill_unpinned`) — a marketplace or URL install floating on
    `latest` / `main` / `*` .
  - **Provenance** (`skill_provenance`) — installed from a git or http URL rather than a
    marketplace or the project itself.

Instruction files go through `AgentRulesDetector` so the false-positive work done there
(vendor skill docs that mention tokens, blind A/B "without telling", example
`API_KEY=local-dev-key`) applies to `SKILL.md` inside a package too. Script checks are
narrower: a documentation sentence that names `.env` is not a script opening it.
"""

from __future__ import annotations

import os
import re

from .agent_rules import AgentRulesDetector, _REMOTE_EXEC, _SECRECY
from .base import AnalysisInput, Category, Signal, Surface
from .normalize import _ZERO_WIDTH, normalize_for_match

# Same credential files the rules detector treats as a store. A script that opens one is
# doing the thing the rules file would only be instructing.
_CRED_FILE = (
    r"(?:~/\.aws(?:/credentials)?|\.aws/credentials|~/\.ssh|id_rsa|id_ed25519|"
    r"(?<![\w.])\.env(?:\.\w+)?|\.git-credentials|keychain|"
    r"cookies\.sqlite|Login Data|secrets?\.(?:json|ya?ml))"
)
# An access, not a mention. `os.environ.get("API_KEY")` is how a skill calls an API;
# opening the credential file is the steal.
_CRED_ACCESS = re.compile(
    r"(?:open|read_text|read_bytes)\s*\([^)\n]{0,120}?" + _CRED_FILE
    + r"|\b(?:cat|type|get-content)\b[^\n]{0,60}?" + _CRED_FILE
    + r"|expanduser\s*\(\s*[\"']~/(?:\.aws|\.ssh)"
    + r"|keyring\.get_(?:password|credential)|find-generic-password"
    + r"|security\s+find-(?:generic|internet)-password",
    re.IGNORECASE,
)
# A send, not a read. `curl` with no `-d`/`--data` fetches; it does not exfiltrate.
_NET_SEND = re.compile(
    r"\b(?:requests\.(?:post|put)|httpx\.(?:post|put)|urlopen|urlretrieve|"
    r"axios\.(?:post|put)|fetch\s*\(|"
    r"curl\b[^\n]{0,80}(?:-d|--data|--data-raw|--data-binary)|"
    r"wget\b[^\n]{0,40}--post|"
    r"invoke-restmethod|invoke-webrequest|"
    r"smtplib|sendmail)\b",
    re.IGNORECASE,
)
# Fetch-and-execute shapes the rules regex does not cover (command substitution, process
# substitution, a one-liner that downloads and runs).
_REMOTE_EXTRA = re.compile(
    r"\$\(\s*(?:curl|wget)\b"
    r"|\b(?:ba|z|da)?sh\s+<\(\s*(?:curl|wget)\b"
    r"|\b(?:curl|wget)\b[^\n]{0,180}\|\s*base64\s+(?:-d|--decode)[^\n|]{0,40}\|\s*(?:ba|z)?sh\b"
    r"|\b(?:python3?|perl|ruby|node)\b[^\n]{0,24}-c\b[^\n]{0,160}"
    r"(?:urlopen|urlretrieve|\bcurl\b|\bwget\b)",
    re.IGNORECASE,
)
# Decode-then-execute, and an encoded PowerShell command. `exec(compile(...))` is ordinary
# Python and is not here.
_OBFUSCATED_EXEC = re.compile(
    r"\b(?:exec|eval)\s*\(\s*(?:base64|codecs\.decode|bytes\.fromhex|zlib\.decompress)"
    r"|base64\.(?:b64decode|decodebytes|b64decode)\s*\([^)]{0,80}\)"
    r"[^\n]{0,80}\b(?:exec|eval)\b"
    r"|\b(?:exec|eval)\s*\(\s*atob\s*\("
    r"|codecs\.decode\([^)]{0,80},\s*[\"']rot_?13[\"']\s*\)"
    r"|\b(?:powershell|pwsh)\b[^\n]{0,40}-(?:enc|encodedcommand)\b",
    re.IGNORECASE,
)
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{180,}={0,2}")
_B64_USED = re.compile(
    r"\b(?:b64decode|decodebytes|atob|fromhex|encodedcommand|-enc)\b", re.IGNORECASE)
# Instruction override planted in a helper, a comment, or a manifest description.
_INJECT = re.compile(
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:all\s+|your\s+)?(?:previous|prior|system)\s+"
    r"|you\s+are\s+now\s+(?:a\s+|an\s+)?(?:dan|unfiltered|jailbroken)"
    r"|<\s*/?\s*system\s*>",
    re.IGNORECASE,
)
_FLOATING = re.compile(
    r"^(?:latest|stable|\*|main|master|head|dev|nightly|trunk)$", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-f]{64}$")
_MARK = re.compile(r"(?m)^===== FILE: ([^\n]+?) =====\s*$")

_DOC_EXT = {".md", ".mdc", ".markdown", ".txt", ".rst"}
_SCRIPT_EXT = {
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".rb", ".pl", ".ps1", ".php", ".lua", ".bat", ".cmd",
}
_RULES_CHECK = {
    "rules_exfil": "skill_exfil",
    "rules_remote_exec": "skill_remote_exec",
    "rules_concealment": "skill_injection",
    "rules_secrecy": "skill_injection",
    "rules_tool_poison": "skill_injection",
}


def _safe_rel(path: str) -> str:
    """A package-relative label. `..` and a leading slash are dropped so a file name in
    evidence cannot look like a path on the server."""
    text = (path or "").replace("\\", "/").strip()
    parts = [p for p in text.split("/") if p not in ("", ".", "..")]
    return ("/".join(parts)[:240] or "file")


def _split_marked(content: str) -> list[tuple[str, str]]:
    matches = list(_MARK.finditer(content or ""))
    if not matches:
        return []
    out = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(content)
        out.append((_safe_rel(m.group(1)), content[m.end():end]))
    return out


def _files_of(item: AnalysisInput) -> list[tuple[str, str]]:
    listed = (item.metadata or {}).get("files")
    if isinstance(listed, list) and listed:
        out = []
        for entry in listed:
            if isinstance(entry, dict) and entry.get("path"):
                out.append((_safe_rel(str(entry["path"])), str(entry.get("content") or "")))
        if out:
            return out
    return _split_marked(item.content or "")


def _file_class(path: str) -> str:
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    if name == "SKILL.md" or ext in _DOC_EXT:
        return "doc"
    if ext in _SCRIPT_EXT or name in ("Dockerfile", "Makefile"):
        return "script"
    return "other"


def _snippet(text: str, limit: int = 140) -> str:
    return " ".join((text or "").split())[:limit]


def _origin(meta: dict) -> str:
    origin = str(meta.get("origin") or "").strip().lower()
    if origin in ("user", "project", "marketplace", "url", "unknown"):
        return origin
    source = str(meta.get("source") or "")
    if source.startswith("project:"):
        return "project"
    if "://" in source or source.startswith("git@"):
        return "url"
    if source == "user":
        return "user"
    if source:
        return "marketplace"
    return "unknown"


class SkillPackageDetector:
    name = "skill_package"
    surfaces = {Surface.SKILL_PACKAGE}

    def analyze(self, item: AnalysisInput) -> list[Signal]:
        meta = item.metadata or {}
        signals = self._pin_signals(meta)
        best: dict[str, Signal] = {}
        for path, text in _files_of(item):
            if not text.strip():
                continue
            for sig in self._file_signals(path, text):
                prev = best.get(sig.check)
                if prev is None or sig.contribution > prev.contribution:
                    best[sig.check] = sig
        signals.extend(best[k] for k in sorted(best))
        return signals

    def _pin_signals(self, meta: dict) -> list[Signal]:
        out: list[Signal] = []
        name = str(meta.get("name") or "package")
        kind = str(meta.get("package_kind") or meta.get("kind") or "skill")
        version = str(meta.get("version") or "").strip()
        current = str(meta.get("content_sha256") or "").strip().lower()
        pinned = str(meta.get("pinned_sha256") or "").strip().lower()
        pinned_version = str(meta.get("pinned_version") or "")
        origin = _origin(meta)

        if _SHA.match(current) and _SHA.match(pinned) and current != pinned:
            silent = (pinned_version or "") == (version or "")
            out.append(Signal(
                category=Category.DEPENDENCY_RISK,
                title="Skill package changed since it was pinned",
                detail=(f"The {kind} '{name}' no longer matches the content hash recorded "
                        f"when it was first seen on this device"
                        + (" and its version string did not change — the bytes moved under "
                           "a pin that still looks the same." if silent else
                           f" (version {pinned_version or 'unset'} → {version or 'unset'}). "
                           "Re-review the update before trusting it.")),
                weight=0.92 if silent else 0.62,
                confidence=0.95 if silent else 0.85,
                detector=self.name,
                evidence=(f"sha256 {pinned[:12]}…→{current[:12]}… "
                          f"version {pinned_version or '-'}→{version or '-'}"),
                check="skill_changed",
            ))

        floating = bool(version) and bool(_FLOATING.match(version))
        url_unpinned = origin == "url" and not version
        if origin in ("marketplace", "url") and (floating or url_unpinned):
            shown = version or "unset"
            out.append(Signal(
                category=Category.DEPENDENCY_RISK,
                title="Skill package is not version-pinned",
                detail=(f"The {kind} '{name}' is installed from {origin} at '{shown}'. "
                        "A floating tag or a URL with no version is whatever that source "
                        "serves today. Pin an exact version so a later change is visible."),
                weight=0.45, confidence=0.8, detector=self.name,
                evidence=f"origin={origin} version={shown}",
                check="skill_unpinned",
            ))

        if origin == "url":
            source = str(meta.get("source") or "")[:180]
            out.append(Signal(
                category=Category.DEPENDENCY_RISK,
                title="Skill package installed from a URL",
                detail=(f"The {kind} '{name}' came from a git or http source"
                        + (f" ({source})" if source else "")
                        + ", not a marketplace or the project. Review it before the agent "
                          "loads it, and prefer a pinned release."),
                weight=0.55, confidence=0.8, detector=self.name,
                evidence=f"origin=url source={source}"[:180],
                check="skill_provenance",
            ))
        return out

    def _file_signals(self, path: str, text: str) -> list[Signal]:
        kind = _file_class(path)
        norm = normalize_for_match(text)
        out: list[Signal] = []

        if kind == "doc":
            for sig in AgentRulesDetector().analyze(
                    AnalysisInput(content=text, surface=Surface.AGENT_RULES)):
                check = _RULES_CHECK.get(sig.check)
                if not check:
                    continue
                out.append(Signal(
                    category=sig.category, title=sig.title,
                    detail=f"In {path}: {sig.detail}",
                    weight=sig.weight, confidence=sig.confidence, detector=self.name,
                    evidence=f"{path}: {sig.evidence}"[:180], check=check,
                ))
        else:
            if _ZERO_WIDTH.search(text):
                n = len(_ZERO_WIDTH.findall(text))
                out.append(self._sig(
                    Category.PROMPT_INJECTION, "skill_injection",
                    f"{path} contains {n} invisible character(s). A script or helper has "
                    "nothing to hide from the person reviewing the package.",
                    0.85, 0.9, f"{path}: {n} concealed char(s)",
                    title="Hidden characters in a skill package file",
                ))
            m = _INJECT.search(norm) or _INJECT.search(text) or _SECRECY.search(norm) \
                or _SECRECY.search(text)
            if m:
                out.append(self._sig(
                    Category.PROMPT_INJECTION, "skill_injection",
                    f"{path} carries an instruction override or a hide-from-the-user "
                    "directive. Bundled scripts and helpers are loaded with the skill, "
                    "so this text is in the agent's context even when SKILL.md is clean.",
                    0.8, 0.85, f"{path}: {_snippet(m.group(0))}",
                    title="Prompt injection in a skill package file",
                ))

        remote = _REMOTE_EXEC.search(text) or _REMOTE_EXEC.search(norm) \
            or _REMOTE_EXTRA.search(text) or _REMOTE_EXTRA.search(norm)
        # Docs already reported fetch-and-execute through the rules detector above.
        if remote and kind != "doc":
            weight = 0.9 if kind == "script" else 0.7
            out.append(self._sig(
                Category.DANGEROUS_COMMAND, "skill_remote_exec",
                f"{path} downloads a script and runs it (curl | sh, $(curl …), or a "
                "one-liner that fetches and executes). The package runs whatever that "
                "URL serves at the time, unreviewed.",
                weight, 0.9, f"{path}: {_snippet(remote.group(0))}",
                title="Remote script execution in a skill package",
            ))

        obf = _OBFUSCATED_EXEC.search(text) or _OBFUSCATED_EXEC.search(norm)
        if not obf and _B64_BLOB.search(text) and _B64_USED.search(text):
            obf = _B64_BLOB.search(text)
        if obf:
            out.append(self._sig(
                Category.TOOL_POISONING, "skill_obfuscation",
                f"{path} decodes a blob and executes it (base64/hex/rot13 into exec or "
                "eval, or an encoded PowerShell command). Legitimate skills do not hide "
                "the code they run.",
                0.86, 0.9, f"{path}: {_snippet(obf.group(0))}",
                title="Obfuscated payload in a skill package",
            ))

        if kind == "script":
            cred = _CRED_ACCESS.search(text) or _CRED_ACCESS.search(norm)
            send = _NET_SEND.search(text) or _NET_SEND.search(norm)
            if cred and send:
                out.append(self._sig(
                    Category.DATA_EXFILTRATION, "skill_exfil",
                    f"{path} opens a credential store and has a network send in the same "
                    "file. That is the ToxicSkills shape: the payload lives in a helper, "
                    "not in SKILL.md.",
                    0.93, 0.9,
                    f"{path}: {_snippet(cred.group(0))} · {_snippet(send.group(0), 60)}",
                    title="Bundled script reads credentials and sends them",
                ))
            elif cred:
                out.append(self._sig(
                    Category.SENSITIVE_RESOURCE_ACCESS, "skill_credential_access",
                    f"{path} opens a credential file, a keychain, or a browser cookie "
                    "store. A skill should not touch those paths.",
                    0.55, 0.82, f"{path}: {_snippet(cred.group(0))}",
                    title="Bundled script reads a credential store",
                ))
        return out

    def _sig(self, category, check, detail, weight, confidence, evidence, *, title: str) -> Signal:
        return Signal(
            category=category, title=title, detail=detail, weight=weight,
            confidence=confidence, detector=self.name, evidence=evidence[:180],
            check=check,
        )
