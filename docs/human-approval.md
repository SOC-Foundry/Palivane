# Human approval for high-impact agent actions

A third verdict, **hold**, beside allow and deny. When an agent is about to take an
action the organisation has named as high-impact, Palivane does not let it run. A
named approver gets **Approve** and **Deny** in Slack. The agent is told the call is
pending and to retry it. The retry of that same call passes once they approve.

This is the control OWASP’s Top 10 for Agentic Applications points at for tool misuse
(ASI02) and excessive agency (LLM03, and EU AI Act Art. 14 human oversight): a person
decides deploys, deletes, and sends of data outside the org, instead of the model.

## What the org configures

Settings → Policy, or `PATCH /api/tenant` with `approval_policy`:

```json
{
  "timeout_seconds": 900,
  "timeout_action": "deny",
  "grant_seconds": 600,
  "internal_domains": ["acme.com"],
  "rules": [
    {"kind": "deploy", "approver": "sre@acme.com"},
    {"kind": "delete", "approver": "sre@acme.com"},
    {"kind": "external_send", "approver": "security@acme.com"},
    {"commands": ["gh pr merge*"], "approver": "lead@acme.com"}
  ]
}
```

| Field | Meaning |
|---|---|
| `rules` | Empty means nothing is held. Each rule names an approver email and at least one of `kind`, `tools` (globs), `commands` (globs). The first match wins. |
| `kind` | `deploy`, `delete`, or `external_send`. Built-in shapes: `kubectl apply`, `terraform apply`, `npm publish`, `docker push`; `rm -rf`, `kubectl delete`, `terraform destroy`, `git push --force`, `DROP TABLE`; `curl`/`wget` that post a body to a host outside `internal_domains`, `scp`/`rsync` to a remote host, `sendmail`. |
| `timeout_seconds` | How long the request stays open. 60–86400. Default 900 (15 minutes). |
| `timeout_action` | What happens if nobody decides. **`deny` is the default.** `allow` is the opt-in. |
| `grant_seconds` | After a decision, how long the same call may be retried without asking again. 60–3600. Default 600. |
| `internal_domains` | Hosts treated as inside the org for `external_send`, plus localhost and private addresses. |

A call that is already a **block** (a confirmed secret, a passport that does not allow
the tool, a role that denies it) is not offered for approval. Approval never widens a
passport.

## The flow

1. A hook, the egress proxy, `palivane-mcp`, or an Inference hooks tool-call frame
   posts the tool call to `/api/ingest/mcp`.
2. Palivane scores it as usual. If a rule matches and the call is not already a block,
   it opens one approval row (a retry of the same call finds that row; it does not open
   a second one) and returns:

   ```json
   {"action": "hold", "ask": false, "hold": {
     "id": 12, "status": "pending", "approver": "sre@acme.com", "stop": true,
     "message": "Pending approval from sre@acme.com. Retry this tool call after they approve it in Slack. …"
   }}
   ```

3. The hook **denies immediately** with that message. It does not wait. See the timeout
   table below for why.
4. A background task DMs the approver from the org’s Slack bot (`slack_messages`
   connector, `users:read.email` so the clicker’s email can be checked). The message
   has Approve and Deny. The button is signed the same way alert buttons are.
5. The click is accepted only when Slack’s email for that person is the approver the
   rule named. Anyone else gets a private “only … can decide this” and the row does
   not change.
6. The agent retries the same tool call.
   - **Approved**, and still inside `grant_seconds`: the original allow/warn is
     returned and the call runs. Recorded once as `approval.allowed`.
   - **Denied**: the call stays denied for the grant window, without a new Slack ping.
   - **Still pending**: `hold` again, no second message.
   - **Past `timeout_seconds` with no click**: the row becomes `timed_out` and
     `timeout_action` applies. Default deny.

Inference hooks speak only `allow` and `deny`, and Anthropic waits at most 10 seconds
(default 5). A hold on that path is a `deny` whose reason is the same retry message.
The retry is a new frame; once the approval is in, that frame is allowed.

## Hook timeouts

A person does not answer in the time a hook is allowed to block, and on several of
these planes a hook that *does* run out of time **fails open** — the tool runs. So
Palivane returns the deny in the same round trip as any other verdict (the hook’s HTTP
client waits `PALIVANE_HOOK_TIMEOUT`, default 5 seconds; Slack is notified after the
response, on a background thread).

Checked against the vendor docs while this was built:

| Plane | What Palivane installs | How long the host will block | What a timeout does |
|---|---|---|---|
| Claude Code `PreToolUse` | `"timeout": 10` (seconds) on the command hook | Default for a command hook is **600s**. `UserPromptSubmit` is 30s. [Hooks reference](https://code.claude.com/docs/en/hooks) | A `PreToolUse` command hook that hits its timeout **does not block the tool**. The call continues through the normal permission flow. (`onFailure: "block"` would change that; Palivane does not rely on it.) |
| Cursor `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` | No timeout in the registered hook; the host default applies | Docs show **30s** examples. `failClosed` defaults to **false**. [Cursor hooks](https://cursor.com/docs/hooks) | A crash, a timeout, or an exit other than 0 or 2 **allows the action**. Invalid JSON does block. |
| Codex `PreToolUse` | `"timeout": 10` | Default **600s** for most hooks. [Codex hooks](https://learn.chatgpt.com/docs/hooks) | The adapter still returns immediately. Codex has no working `ask`, so a hold is a `permissionDecision: deny`. |
| Copilot CLI `preToolUse` | `"timeoutSec": 10` | Default **30s**. [Copilot hooks](https://docs.github.com/en/copilot/reference/hooks-reference) | Command-hook **timeouts fail open** (a crash or non-zero exit fails closed; a timeout does not). `ask` in the cloud agent is treated as deny, which is why a hold is an explicit deny, not an ask. |
| Gemini CLI `BeforeTool` | `"timeout": 10000` (milliseconds) | Default **60000 ms**. [Gemini CLI hooks](https://geminicli.com/docs/hooks/reference/) | The adapter returns a `decision: deny` immediately. |
| Anthropic Inference hooks | Server-side, no device hook | Budget **1–10000 ms**, default **5000 ms**. See [docs/design/inference-hooks.md](design/inference-hooks.md) | Anything other than HTTP 200 with `allow` or `deny` is a webhook failure, and the org’s own failure handling applies. Hold is mapped to `deny` inside that budget. |
| `palivane-mcp` | In-process, in front of a local MCP server | The scan itself uses `PALIVANE_MCP_TIMEOUT` (default 8s) | High-impact calls and, once a verdict has said the org has rules, every later call are scanned inline. A hold is a JSON-RPC error and the request is not forwarded. |

In monitor mode a hook normally reports tool calls from a detached process and cannot
stop them. A call that looks like a deploy, a delete, or an external send is scanned
inline anyway, so the first one does not slip through. Other calls start being scanned
inline after any verdict carries `approval_policy: true` (prompts are always inline, so
the next prompt teaches the hook). That bit is remembered for an hour under
`~/.palivane`, the same way the enforce bit is.

## Audit trail

Every decision is an audit-log row. The command excerpt is masked; a credential in the
arguments is not stored.

| Action | Who | When |
|---|---|---|
| `approval.requested` | The actor the tool call was attributed to | The hold is opened |
| `approval.notified` | `policy` | The Slack DM was posted |
| `approval.notify_failed` | `policy` | No Slack connector, the approver is not in the workspace, or the post failed. The call stays held until the timeout. |
| `approval.approved` | The approver’s email | They clicked Approve |
| `approval.denied` | The approver’s email | They clicked Deny |
| `approval.timeout` | `policy` | The window elapsed. `detail.fallback` is `deny` or `allow`. |
| `approval.allowed` | The approver | The first retry that ran because of an approval |

Changing the policy is the ordinary `tenant.update` audit row.

## How to test

Unit and API tests (from `backend/`):

```bash
python -m pytest tests/test_approvals.py tests/test_palivane_hook.py \
  tests/test_palivane_cursor_hook.py tests/test_lifecycle.py -q
```

What those cover: the built-in kinds, a policy the API rejects, a deploy that comes
back `hold` with a retry message, the same call allowed after approval and refused
after a denial, a timeout that denies by default and one that allows when the policy
says so, a block (a live key) that is not sent for approval, a Slack click that only
the named approver can make, and the hook turning `hold` into a deny without waiting.

Against a running app, with a Slack connector whose bot can DM and read emails:

1. Settings → Policy. Set `deploy sre@acme.com`, timeout 900, fallback deny. Save.
2. From a machine on `palivane-hook` (or the Cursor hook), have the agent run
   `kubectl apply -f prod.yaml`. The tool is refused at once. The reason says pending
   approval and to retry. `sre@acme.com` gets Approve and Deny in Slack.
3. Click Approve. Run the same command again within 10 minutes. It runs.
4. Repeat with Deny, or wait out the timeout without clicking. The retry is refused,
   and the audit log shows `approval.denied` or `approval.timeout`.
5. A command the policy does not name (`echo hi`) is not held.
