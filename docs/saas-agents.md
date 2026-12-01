# SaaS-built agents

Palivane inventories the agents employees build inside **Microsoft Copilot Studio** and
**Salesforce Agentforce**. For each agent it records the maker, what the agent connects
to (connectors, actions, knowledge sources), and the permissions that agent inherited.

This is discovery only. Every call is a GET or a SOQL query. Nothing in the tenant is
created, changed, or deleted, and Palivane does not enforce a change in Copilot Studio
or Salesforce. A risky shape is raised as an ordinary finding so it shows up in the
queue, the alerts, and the SIEM export.

These agents run with a person's access. A Copilot Studio connector runs as the user
who owns the connection (the maker, unless the topic is built to use the signed-in
user). An Agentforce action runs as the agent's user, so it inherits that user's
profile, permission sets, and sharing. Most of the unauthorized actions these agents
take are not a new exploit. They are the maker's own permissions, spent by anyone the
agent was shared with. That is an internal policy miss, and it is what the finding is
for: a published agent shared with the whole org (or, for an external Agentforce
agent, outside it) that can write.

**This has not been validated against a live tenant.** The fetches follow the
published API shapes and the tests use mocked responses. The first sync in a real
org is the first live check. A call that fails is recorded on the connector
(`last_sync_status=error`, or a warning in the sync summary when only part of the
inventory could be read) and does not pretend the missing piece was empty.

## What gets flagged

The check is **SaaS agent shared with a write connector** (`saas_agent_sharing`). It
fires when all three are true:

- the agent is published (Copilot Studio component state Published, or an Agentforce
  version with Status Active)
- who can use it is the whole org (Copilot Studio access control policy Any, or Any
  multi-tenant) or the agent is external-facing (Agentforce `ExternalCopilot`)
- at least one connector or action is a write (the operation or action name is a
  create, update, delete, send, or the same kind of verb)

A draft, an agent limited to a group, and an agent whose connectors are only reads
are inventoried and not flagged. A connector whose operation the API did not spell
out is listed as unknown and is not treated as a write. Turning the check off is
the same switch as every other check (Settings, the `saas_agent_sharing` key).

A repeat sync folds into the same finding. Removing the agent from the inventory
does not dismiss the finding.

## Copilot Studio

Agents are rows in the Dataverse `bot` table. Components (`botcomponent`) hold
topics, actions, and knowledge sources. Connection references
(`connectionreference`) are the connectors, and the user who owns the reference is
whose access the connector uses.

Documented calls, all read-only:

| Call | What it is |
| --- | --- |
| `GET https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2020-10-01` | List environments, only when `environment_url` is empty. [List environments](https://learn.microsoft.com/en-us/power-platform/admin/list-environments). |
| `GET https://<org>.crm.dynamics.com/api/data/v9.2/bots` | The agents, including owner, access control policy, and authentication mode. [bot table](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/bot). |
| `GET https://<org>.crm.dynamics.com/api/data/v9.2/botcomponents` | Topics, knowledge sources (component type 16), and the operation ids in the component content. [botcomponent](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/botcomponent). |
| `GET https://<org>.crm.dynamics.com/api/data/v9.2/connectionreferences` | Connectors and the user who owns each one. [connectionreference](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/connectionreference). |

Authentication is the same client-credentials grant as the Microsoft 365 connector
(`tenant_id`, `client_id`, `client_secret`), with the scope set to the resource
being read (`https://api.bap.microsoft.com/.default` or
`https://<org>.crm.dynamics.com/.default`). No Microsoft Graph permission is
required.

### What a customer has to grant

1. An Entra app registration with a client secret.
2. In **each** Power Platform environment: an application user for that app, and a
   security role with **Organization** Read on **Bot** (agent), **Bot Component**,
   **Connection Reference**, and **User**. Read is enough. A role that can write is
   more than this connector uses.
3. Either paste each environment's Dataverse instance URL
   (`https://<org>.crm.dynamics.com`, comma-separated) into `environment_url`, or
   leave it empty. Empty means the app must also be registered as a Power Platform
   management application so it can call the list-environments API. That role is
   tenant-wide and broader than the Dataverse read role. Prefer pasting the URLs.

`user_impersonation` on Dynamics CRM is a delegated permission. This connector does
not use it. Dataverse accepts the app because of the application user and the
security role, not because of a Graph admin consent.

## Agentforce

Agentforce agents are `BotDefinition` rows whose `Type` is `InternalCopilot`
(employee agent, available across the org) or `ExternalCopilot` (external-facing).
A classic Einstein bot (`Type` Bot, no agent type) is not inventoried.

Documented calls, all queries, API **v64.0** (`BotVersion` needs v63.0 or later,
`GenAiPluginDefinition` needs v62.0 or later):

| Query | What it is |
| --- | --- |
| `BotDefinition` | The agent, its type, its maker (`CreatedBy`), and the user it runs as (`BotUser`). [Field reference](https://developer.salesforce.com/docs/atlas.en-us.sfFieldRef.meta/sfFieldRef/salesforce_field_reference_BotDefinition.htm). |
| `BotVersion` | Which version is Active. [Field reference](https://developer.salesforce.com/docs/atlas.en-us.sfFieldRef.meta/sfFieldRef/salesforce_field_reference_BotVersion.htm). |
| `GenAiPlannerDefinition` | Ties the active version to its actions (`LinkedBotVersionId`). |
| `GenAiPluginDefinition` | Topics. |
| `GenAiFunctionDefinition` | Actions (`MasterLabel`, `InvocationTarget`). [Field reference](https://developer.salesforce.com/docs/atlas.en-us.sfFieldRef.meta/sfFieldRef/salesforce_field_reference_GenAiFunctionDefinition.htm). |
| `PermissionSetAssignment` and `ObjectPermissions` | The profile, permission sets, and object write rights the agent user inherited. |

Authentication is the same connected-app client-credentials grant as the
Salesforce connector (`instance_url`, `client_id`, `client_secret`).

### What a customer has to grant

The run-as user needs **API Enabled** and Read on `BotDefinition`, `BotVersion`,
`GenAiPlannerDefinition`, `GenAiPluginDefinition`, and `GenAiFunctionDefinition`.
Reading the inherited permissions also needs **View Setup and Configuration**
(permission sets and object permissions are setup data). If that read is refused,
the agents are still inventoried and the sync says the permission list could not
be read. It does not invent one.

## ChatGPT Enterprise custom GPTs

Not inventoried. The published ChatGPT Admin API (`https://api.chatgpt.com/v1`)
documents workspace routes for members, usage limits, compliance logs, app settings
such as the SharePoint site allowlist, and triggering one Workspace Agent whose id
you already have. None of those is a list of custom GPTs with their maker, actions,
knowledge sources, and sharing.

Checked against the public Admin API reference and the ChatGPT Admin API cookbooks
on **2026-11-30**. Palivane does not call an undocumented URL. The
`chatgpt_enterprise` connector is registered so the gap is visible. A sync explains
why and stores no credential. This was not checked against a live workspace.

OpenAI has also said custom GPT creation ended for affected Enterprise workspaces
on 2026-10-26, with retirement scheduled for 2026-12-11 (FedRAMP and approved
deferrals later). Even a future inventory would be short-lived.
[Managing GPT access](https://help.openai.com/en/articles/8555535-managing-gpt-access-in-enterprise-and-edu-workspaces).

## How to test it

There is no live tenant in this repo, so the automated tests mock the HTTP
responses (`backend/tests/test_saas_agents.py`):

```bash
cd backend && python -m pytest tests/test_saas_agents.py tests/test_rls_coverage.py -q
```

The smoke CLI does not call these APIs. It prints the setup and skips, for the
same reason Notion's grant pull is skipped: there is nothing here to point at a
real org.

```bash
backend/.venv/bin/python scripts/connector_smoke.py --platform copilot_studio
backend/.venv/bin/python scripts/connector_smoke.py --platform agentforce
backend/.venv/bin/python scripts/connector_smoke.py --platform chatgpt_enterprise
```

In a real org, store the credential and sync. Discovery shows the agents. A
matching agent also opens a finding.

```bash
curl -sX POST https://<palivane>/api/discovery/connectors \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"platform":"copilot_studio","label":"prod","credentials":{
        "tenant_id":"…","client_id":"…","client_secret":"…",
        "environment_url":"https://<org>.crm.dynamics.com"}}'

curl -sX POST https://<palivane>/api/discovery/connectors/<id>/sync \
  -H "Authorization: Bearer $TOKEN"
```

Agentforce uses `"platform": "agentforce"` and the same `instance_url`,
`client_id`, and `client_secret` as the Salesforce grant connector. The console
does the same thing from **Discovery, Agents built in SaaS, Save and scan**.
Neither connector scans on a timer. Scan now, or POST the sync, is the pull.
