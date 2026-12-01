"""SaaS-built agent posture.

Employees build agents inside Copilot Studio and Agentforce that run with the maker's
(or the Salesforce agent user's) own permissions. The common policy miss is an agent
anyone in the org can talk to, wired to a connector or action that writes. This check
flags that shape. It does not call the agent and it does not change anything in the
tenant: the connector scan hands it the inventory record, and the ordinary findings
path records the result.

ChatGPT Enterprise custom GPTs are not covered. The published admin API has no
inventory of them; see docs/saas-agents.md.
"""

from __future__ import annotations

from .base import AnalysisInput, Category, Signal, Surface

# Who can invoke the agent beyond the person who built it.
BROAD_AUDIENCE = {"org", "external"}
# A draft that nobody can invoke yet is inventory, not a finding.
LIVE_STATUS = {"published", "active"}

CHECK = "saas_agent_sharing"
TITLE = "SaaS agent shared org-wide with a write connector"


def agent_is_risky(agent: dict) -> bool:
    """The inventory flag and this detector share one rule, so the table and the
    finding cannot disagree."""
    if (agent.get("audience") or "") not in BROAD_AUDIENCE:
        return False
    if (agent.get("status") or "") not in LIVE_STATUS:
        return False
    return any((c or {}).get("access") == "write" for c in (agent.get("connections") or []))


class SaasAgentDetector:
    name = "saas_agent"
    surfaces = {Surface.SAAS_AGENT}

    def analyze(self, item: AnalysisInput) -> list[Signal]:
        agent = (item.metadata or {}).get("saas_agent") or {}
        if not agent_is_risky(agent):
            return []
        writes = [c for c in (agent.get("connections") or []) if c.get("access") == "write"]
        names = ", ".join((c.get("name") or "connector") for c in writes[:6])
        audience = agent.get("audience") or ""
        who = ("anyone in the organization" if audience == "org"
               else "people outside the organization")
        perms = agent.get("permissions") or []
        principal = ""
        if perms:
            principal = (perms[0].get("principal") or "").strip()
        principal = principal or (agent.get("owner") or "").strip() or "its maker"
        name = (agent.get("name") or "This agent").strip()
        platform = agent.get("platform") or ""
        external_id = agent.get("external_id") or ""
        return [Signal(
            category=Category.AGENT_AUTHZ,
            title="SaaS agent shared org-wide with a write connector",
            detail=(f"{name} is shared with {who} and can write through {names}. "
                    f"It inherits {principal}'s permissions, so anyone who can talk to "
                    f"the agent can spend that account's access."),
            weight=0.85, confidence=0.9, detector=self.name,
            # The id leads so a repeat of the same agent folds (the fingerprint keeps
            # the first 80 characters of evidence) even when the connector list is long.
            evidence=f"{platform}:{external_id}:{audience} writes={names}",
            check=CHECK,
        )]
