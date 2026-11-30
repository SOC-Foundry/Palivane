# AI-BOM (CycloneDX 1.7)

Palivane writes a [CycloneDX](https://cyclonedx.org/specification/overview/) 1.7 bill of
materials from the inventory it already stores. CycloneDX 1.7 (ECMA-424, October 2025) is
the current specification that describes machine-learning models, services, and
cryptographic assets in one document. The file is `application/vnd.cyclonedx+json` and
validates against `bom-1.7.schema.json`.

It is a point-in-time reading. A class with no row was not observed. It is not a proof
that the class is unused, and it is not limited to the assessment window.

## What is in it

| `palivane:inventory` | CycloneDX object | Read from |
| --- | --- | --- |
| `device` | `device` | Device asset inventory and browser-extension reports |
| `registered-agent` | `application` | Agents registered in the console |
| `coding-agent` | `application` | Posture `agent` rows and sensor heartbeats |
| `skill`, `plugin` | `application` | Posture inventory |
| `ai-app` | `application` | Shadow-AI discovery inventory |
| `browser-extension` | `application` | Browser extensions classified as an AI product |
| `mcp-server` | `application` | MCP servers declared on a device |
| `mcp-tool` | `library` | Tool names counted on the MCP heartbeat |
| `model` | `machine-learning-model` | Model ids on gateway findings (`llm_io` subject) |
| `passport` | `cryptographic-asset` | Capability passports (`assetType` `related-crypto-material`, material type `token`) |
| `oauth-grant` | `service` | Discovery rows whose source is still `oauth` |
| `warehouse-ai` | `service` | Snowflake Cortex and Databricks connectors, warehouse findings, or discovery of those tools |

The root component's `palivane:count.*` properties are the same counts the closeout appendix
shows. `metadata.lifecycles` is `discovery`. Each observed component is an assembly of an
`incomplete` composition: Palivane only knows what its planes reported.

## What is not in it

- Agent tokens, passport tokens, passport `jti`s, API keys, and connector credentials.
- Prompt text, finding content, and model weights or training data.
- OAuth scope lists. Ingest keeps the app, the user, and whether the grant was broad;
  the scope strings are dropped. A later capture observation replaces `source=oauth`,
  so the app remains an `ai-app` and the grant service disappears.
- The model id of a Cortex or Databricks call. Cortex findings store the function name
  (`COMPLETE`, `SUMMARIZE`, …). Databricks findings store that the call was model serving.
- MCP tool-to-server links. Heartbeats count tool names and do not record the server.
- URL paths and command arguments for MCP servers. Those are where tokens sit; the
  inventory keeps the host, the transport, and the package name.

A class is capped at 2,000 rows. `palivane:truncated` names any class that was cut.

## How to download it

Console: **Report → Download AI-BOM**. The closeout on that page is the appendix (counts
and where the file lives). **Evidence pack** attaches the same document as `ai-bom.cdx.json`.

API, with an admin or auditor session, or a console-read `ak_…` key:

```bash
curl -fsS -H "Authorization: Bearer $PALIVANE_READ_TOKEN" \
  -H "Accept: application/vnd.cyclonedx+json" \
  "$PALIVANE_URL/api/export/ai-bom" -o palivane-ai-bom.cdx.json
```

CLI (stdlib, served at `/cli/palivane-ai-bom`, not installed on every laptop):

```bash
PALIVANE_URL=https://app.palivane.io PALIVANE_READ_TOKEN=ak_… \
  palivane-ai-bom -o palivane-ai-bom.cdx.json
```

An ingest key is refused. Every download is an `ai_bom.export` audit row.

## How to test

Schema validation runs in CI (`backend/tests/test_ai_bom.py`) against the vendored
CycloneDX 1.7 schema. A populated sample is `backend/tests/fixtures/cyclonedx/sample.cdx.json`.

Locally, from `backend/` with the dev venv:

```bash
python -m pytest tests/test_ai_bom.py -q
```

Against a running console (see `.claude/skills/run-local`):

```bash
# admin session cookie is not required; a console-read key is enough
curl -fsS -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8099/api/export/ai-bom -o /tmp/ai-bom.cdx.json
python - << 'PY'
import json
from jsonschema import Draft7Validator, FormatChecker
schema = json.load(open("tests/fixtures/cyclonedx/bom-1.7.schema.json"))
doc = json.load(open("/tmp/ai-bom.cdx.json"))
Draft7Validator(schema, format_checker=FormatChecker()).validate(doc)
print(doc["specVersion"], doc["serialNumber"])
PY
```

The Report page check is: sign in as the seeded admin, open **Report**, confirm the
appendix counts, and click **Download AI-BOM**. The file should parse as JSON with
`"specVersion": "1.7"`. **Evidence pack** should contain `ai-bom.cdx.json`.
