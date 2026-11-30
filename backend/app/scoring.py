"""Fuse signals from all detectors into a single risk verdict.

Design goals:
- A lone weak signal shouldn't raise much alarm.
- The *combination* of "AI-generated" + "attack intent" should escalate sharply —
  that pairing is the core threat this platform hunts.
- Score saturates (probabilistic OR) so many small signals can't trivially max it,
  but several strong ones reliably do.
"""

from __future__ import annotations

from dataclasses import dataclass

from .detectors.base import Category, Signal

# The check of the marker left when part of an item was not scanned: engine.py's when a
# detector raises (evidence "detector=<name>"), the gateway's when a request carried images
# whose text it did not recover (evidence "image=<n> of <m> unread"). Weight 0, so it never
# changes the score; score() keeps it anyway (it would drop a zero-contribution signal) so
# every re-score downstream still carries it.
UNSCANNED_CHECK = "detector_error"


def unscanned_marker(evidence: str, title: str, detail: str, detector: str) -> Signal:
    """A partial-scan marker. `evidence` is "<what>=<which>": Verdict.unscanned reads it, so
    it names what was skipped and never quotes the content."""
    return Signal(category=Category.POSTURE_GAP, check=UNSCANNED_CHECK, title=title,
                  detail=detail, weight=0.0, confidence=1.0, detector=detector,
                  evidence=evidence)


def _unscanned_name(evidence: str) -> str:
    # "detector=boom" -> "boom" (a crashed detector, by name); "image=2 of 3 unread" -> "image".
    what, _, which = evidence.partition("=")
    return which if what == "detector" else what


@dataclass
class Verdict:
    risk_score: int           # 0..100
    severity: str             # benign | low | suspicious | high | critical
    recommended_action: str   # allow | monitor | quarantine | block
    ai_generated: bool
    attack_intent: bool
    signals: list[Signal]

    @property
    def unscanned(self) -> list[str]:
        """What on this item was not scanned: the name of each detector that raised, and
        "image" when images in it went unread. Empty is a full scan. Derived from the
        markers, so it cannot disagree with the signal list."""
        return [_unscanned_name(s.evidence) for s in self.signals
                if s.effective_check == UNSCANNED_CHECK]

    def to_dict(self) -> dict:
        unscanned = self.unscanned
        return {
            # Present only on a partial scan, like a connector's `files_skipped`.
            **({"unscanned": unscanned} if unscanned else {}),
            "risk_score": self.risk_score,
            "severity": self.severity,
            "recommended_action": self.recommended_action,
            "ai_generated": self.ai_generated,
            "attack_intent": self.attack_intent,
            "signals": [
                {
                    "category": s.category.value,
                    "title": s.title,
                    "detail": s.detail,
                    "weight": round(s.weight, 3),
                    "confidence": round(s.confidence, 3),
                    "detector": s.detector,
                    "evidence": s.evidence,
                    "check": s.effective_check,
                    **({"fold": s.fold_key} if s.fold_key else {}),
                    **({"tool_diff": s.tool_diff} if s.tool_diff else {}),
                }
                for s in self.signals
            ],
        }


_AI_CATEGORIES = {Category.AI_GENERATED}
# Everything that drives base risk. Named for what it does — a leaked secret, exposed PII, a
# posture gap or a credential at rest is a real risk that should score, even though no attacker
# is present. (Was _ATTACK_CATEGORIES, which overloaded "risk" and "attack" onto one set and
# so stamped every data-leak finding as "attack intent" — a false positive.)
_RISK_CATEGORIES = {
    # Protect our AI — an injection/jailbreak/exfil attempt is itself the attack.
    Category.PROMPT_INJECTION,
    Category.JAILBREAK,
    Category.DATA_EXFILTRATION,
    # Shadow-AI governance — sensitive data leaving for an AI tool is the risk.
    Category.SECRET_LEAK,
    Category.PII_EXPOSURE,
    Category.PHI_EXPOSURE,
    Category.SOURCE_CODE_LEAK,
    Category.CONFIDENTIAL_DATA,
    Category.UNSANCTIONED_AI,
    # Agentic tool-use — a risky MCP action / poisoned tool is itself the threat.
    Category.MCP_UNTRUSTED_SERVER,
    Category.MCP_INTEGRITY,
    Category.MCP_TOOL_PIN,
    Category.SENSITIVE_RESOURCE_ACCESS,
    Category.DANGEROUS_COMMAND,
    Category.TOOL_POISONING,
    Category.UNSAFE_AUTONOMY,
    # Supply chain — a risky/malicious dependency is itself the threat.
    Category.DEPENDENCY_RISK,
    # CI runners — an exploitable workflow configuration is itself the exposure.
    Category.CI_WORKFLOW_RISK,
    # Endpoint hygiene — a live credential sitting at rest is itself the exposure.
    Category.CREDENTIAL_AT_REST,
    # Access governance — an LLM returning restricted data to the wrong person is the risk.
    Category.DATA_OVERSHARING,
    # Agent authorization — an agent acting outside its least-privilege role is the risk.
    Category.AGENT_AUTHZ,
    # Device health — a capture plane that is down/conflicted/failing-open IS the exposure
    # (traffic passing ungoverned), even though no attacker is present in the content.
    Category.POSTURE_GAP,
}


# `attack_intent` means an adversary is trying to subvert the AI or the system — an injection,
# a jailbreak, an exfiltration attempt, or a poisoned/tampered tool or server. It is a strict
# subset of the risk set above and deliberately NARROW: a leaked secret, exposed PII, source
# code, oversharing, a posture gap or a credential at rest is a real risk that drives the score
# but is a data/hygiene problem, not evidence of an attacker. Labeling those "attack intent"
# was the false positive (e.g. a credential passed to an MCP tool read as an attack).
_ADVERSARIAL_CATEGORIES = {
    Category.PROMPT_INJECTION,
    Category.JAILBREAK,
    Category.DATA_EXFILTRATION,
    Category.TOOL_POISONING,
    Category.MCP_INTEGRITY,
    Category.MCP_TOOL_PIN,
    Category.MCP_UNTRUSTED_SERVER,
}


def _drop_uncorroborated_ml_code(signals: list[Signal]) -> list[Signal]:
    """The ML code classifier scores code-ness, not proprietary-ness — it reads a generic SQL
    join, a React counter, or a docker-compose file as source code exactly like an internal
    module. On its own that is noise: developers paste ordinary code into AI tools constantly,
    and a lone `source_code_ml` was raising a source_code_leak finding on every snippet. Its
    own contract is to CORROBORATE the rules-based source-code check ("cannot max a verdict
    alone"), so keep it only when a non-ML source-code / confidential signal also fired; drop
    it when it stands alone, so a generic paste stays benign while proprietary code (which the
    rules check flags on its structural tells) still escalates — now with the ML agreeing."""
    if not any(s.effective_check == "source_code_ml" for s in signals):
        return signals
    corroborated = any(
        s.effective_check != "source_code_ml"
        and s.category in (Category.SOURCE_CODE_LEAK, Category.CONFIDENTIAL_DATA)
        for s in signals)
    if corroborated:
        return signals
    return [s for s in signals if s.effective_check != "source_code_ml"]


# Checks that are a model's read of the text rather than a finding in it. The on-box
# classifiers (ml_classifier.py) are trained on synthetic data and say so in their own
# contract: they corroborate, and "cannot max a verdict alone".
_HINT_CHECKS = frozenset({"prompt_injection_ml", "source_code_ml"})

# Signals about where the text is going, not what it says. Next to a hint they are not
# corroboration: an unsanctioned destination does not make a sentence more likely to be an
# injection.
_CONTEXT_CATEGORIES = frozenset({Category.UNSANCTIONED_AI})

# The most a hint standing alone may score: the top of the `low` band, one under
# `suspicious` in severity_for (test_scoring pins the two together).
_HINT_CAP = 34


def _cap_uncorroborated_hints(risk: int, real: list[Signal]) -> int:
    """Hold a verdict that rests on a model's hint alone at `low`.

    The contract was already "alone it warns at most", and the arithmetic did not keep it:
    the injection hint is weight 0.4 x confidence p, which is 28 to 38 points for p from 0.70
    up, and 35 is the `suspicious` line. So p of 0.875 or more crossed it unaided, and any
    lower p crossed it with the few points an unrecognized-destination signal adds to every
    prompt sent to a host the org has not approved. The classifier reads phrasing, not
    intent, so text that merely discusses or quotes an injection can score like one; of the
    six hint-only findings one operator triaged (p from 0.70 to 0.89) every one was dismissed.

    A hint is still recorded: it stays in the verdict's signals, scored as `low`, so the
    classifier's read is visible and the trend is countable. What it cannot do alone is raise
    an alert. A second check that saw an attack in the same text (a rule, the judge) is what
    corroborates it, and then the verdict is the plain saturating OR, uncapped. A signal
    about something else (a leaked secret) is not held down by a hint beside it: this only
    applies when every risk signal is the hint or context about the destination."""
    if not any(s.effective_check in _HINT_CHECKS for s in real):
        return risk
    corroborated = any(
        s.effective_check not in _HINT_CHECKS
        and s.category in _RISK_CATEGORIES
        and s.category not in _CONTEXT_CATEGORIES
        for s in real)
    return risk if corroborated else min(risk, _HINT_CAP)


def _saturating_combine(contributions: list[float]) -> float:
    """Probabilistic OR: 1 - Π(1 - c). Saturates toward 1.0."""
    acc = 1.0
    for c in contributions:
        acc *= (1.0 - max(0.0, min(1.0, c)))
    return 1.0 - acc


def severity_for(risk: int) -> tuple[str, str]:
    """Map a 0..100 risk score to (severity, recommended_action). The single source of
    these thresholds — score() and the origin-severity boost both call it so a bumped
    risk lands on exactly the same bands as a natively-scored one."""
    if risk >= 80:
        return "critical", "block"
    if risk >= 60:
        return "high", "quarantine"
    if risk >= 35:
        return "suspicious", "quarantine"
    if risk >= 15:
        return "low", "monitor"
    return "benign", "allow"


def score(signals: list[Signal]) -> Verdict:
    signals = _drop_uncorroborated_ml_code(signals)
    real = [s for s in signals if s.contribution > 0.0]

    ai_conf = _saturating_combine(
        [s.contribution for s in real if s.category in _AI_CATEGORIES]
    )
    risk_conf = _saturating_combine(
        [s.contribution for s in real if s.category in _RISK_CATEGORIES]
    )
    # Attack intent uses the narrow adversarial subset only, so a data-leak/hygiene finding
    # (secret, PII, source, posture gap) scores on risk but is not mislabeled an attack.
    adversarial_conf = _saturating_combine(
        [s.contribution for s in real if s.category in _ADVERSARIAL_CATEGORIES]
    )

    # Base risk is driven by the risk signals; AI-generation is an amplifier, not a
    # threat on its own (plenty of benign mail is AI-written). Risk math is unchanged.
    base = risk_conf
    # Synergy: AI-crafted *and* risky → escalate. Up to +35% of headroom.
    synergy = 0.35 * ai_conf * risk_conf
    combined = min(1.0, base + synergy)

    risk = _cap_uncorroborated_hints(round(combined * 100), real)

    ai_generated = ai_conf >= 0.5
    attack_intent = adversarial_conf >= 0.45

    severity, action = severity_for(risk)

    # Strongest evidence first, then any partial-scan markers (zero weight, kept on purpose).
    ordered = sorted(real, key=lambda s: s.contribution, reverse=True)
    ordered += [s for s in signals if s.effective_check == UNSCANNED_CHECK]

    return Verdict(
        risk_score=risk,
        severity=severity,
        recommended_action=action,
        ai_generated=ai_generated,
        attack_intent=attack_intent,
        signals=ordered,
    )
