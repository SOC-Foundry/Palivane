# Credential brokering

A capability passport says what an agent may do. Brokering is the other half: Palivane
mints the credential the agent presents upstream, so the agent stops carrying a person's
long-lived key.

This is deliberately not token passthrough. The MCP authorization specification tells a
server not to accept a token and relay it to an upstream API that token was not issued
for. Here the agent presents a Palivane passport, and Palivane mints a **new** credential
whose scope and lifetime sit inside that passport. A person's GitHub password, PAT, or
OAuth token is never an input.

The first provider is GitHub. Further providers are sketched at the end and are not built.

## Why GitHub first

`aws_wif.py` already exchanges this deployment's GCP identity for an AWS session, but that
session is Palivane's own delivery identity, not an agent's. STS can set
`DurationSeconds`, which would make "shorter than the passport" easy, and it cannot revoke
one session on its own. A GitHub App installation token can:

- be limited to a list of repositories and a permission map, both subsets of what the
  App's installation was granted
- be revoked with `DELETE /installation/token`
- live for one hour, which is a fixed upstream limit (the API will not mint a shorter one)

That last point is why a passport has to outlive the hour. See lifetime below.

## Switches

Both are off by default. Minting requires both.

| Switch | Where | Default |
| --- | --- | --- |
| `PALIVANE_CREDENTIAL_BROKER=1` | deployment environment | off |
| `credential_broker` | org setting, `PATCH /api/tenant` | off |

The org also stores the GitHub App that does the minting: `github_app_id`,
`github_installation_id`, `github_org`, and `github_app_key`. The private key is an
unencrypted RSA PEM of at least 2048 bits, sealed with the tenant's data key, and
write-only. The API returns `github_app_key_set`, never the PEM. Saving a new key, app
id, installation id, or org, or turning `credential_broker` off, revokes outstanding
credentials.

`GET /api/auth/me` includes `credential_broker_enabled` (the deployment flag) and
`credential_broker` (the org flag) so an admin can see which half is still off.

## What a passport has to carry

Issuing a passport takes an optional `github` ceiling. Repositories are exact
`owner/name` values (no globs). Permissions are `read`, `write`, or `admin`. `write`
covers a later request for `read`. `admin` covers `write` and `read`. A passport with no
`github` block cannot be exchanged.

```bash
curl -X POST "$BASE/api/agents/$AGENT/passport" \
  -H "Authorization: Bearer $ADMIN" \
  -d '{"ttl_minutes":120,"github":{"repos":["acme/api"],"permissions":{"contents":"read"}}}'
```

The passport itself is still at most a day (`app/passports.py`). For GitHub, 120 minutes
is the useful floor: the installation token lasts an hour, and the passport must still
be valid after that hour plus two minutes of clock skew.

## Exchange

The agent presents the passport, not an admin session.

```bash
curl -X POST "$BASE/api/credentials/github" \
  -H "Authorization: Bearer $PASSPORT" \
  -d '{"repositories":["acme/api"],"permissions":{"contents":"read"}}'
```

`X-Palivane-Token` is accepted too. If both headers are set, the one that is a passport
wins, so a device key sent alongside it is ignored.

Palivane then:

1. Resolves the passport (signature, expiry, revoke, agent still active). Same checks as
   every other use of the passport.
2. Refuses unless both switches are on and the GitHub App is configured.
3. Refuses unless every requested repo is `github_org/...` and is in the passport, and
   every requested permission is at or below the passport. The request has to name repos
   and permissions. Nothing is defaulted to "everything the App can do".
4. Refuses, before calling GitHub, when the passport has less than 62 minutes left.
5. Signs a GitHub App JWT (RS256, under 10 minutes) with the sealed key and calls
   `POST /app/installations/{id}/access_tokens` with the repository **names** and the
   permission map. The URL is fixed at `https://api.github.com`. Redirects are not
   followed. The installation id has to be numeric, so it cannot change the path.
6. Throws the token away (and revokes it at GitHub) unless all of these hold:
   - it looks like an installation token (`ghs_…`)
   - `expires_at` is in the future and not later than the passport
   - `repository_selection` is `selected`, and every `full_name` is one that was requested
   - every granted permission was requested, at the same level or lower, except
     `metadata:read`, which GitHub adds on its own
7. Re-reads the passport. If it was revoked or the agent was disabled while GitHub was
   minting, the new token is revoked and not returned.
8. Seals the token, stores a row, audits `credential.issue`, and returns the token once.

The response's `credential` object is metadata only. `GET /api/credentials` returns the
same shape and never the token. `?all=1` includes ended rows.

## Revoke

`POST /api/credentials/{id}/revoke` sends `DELETE /installation/token` with the stored
token, then wipes the sealed copy. A 401 or 404 from GitHub counts as already dead. Any
other failure leaves the row live, sets `revoke_error`, and keeps the sealed token so
the revoke can be retried. The token is not in the error.

These also revoke live credentials for that passport, agent, or org:

- revoking the passport
- disabling the agent
- turning `credential_broker` off, clearing the key, or changing the app id, installation
  id, or org

A GitHub outage during those cascades does not fail the passport revoke or the agent
disable. The credential stays listed, with `revoke_error`, until a retry succeeds or the
hour runs out.

## Security properties

- **Lifetime.** A credential is not returned unless GitHub's `expires_at` is at or before
  the passport's expiry. The pre-check (62 minutes) avoids minting a token we would have
  to throw away. The post-check is what the property actually rests on.
- **Scope.** The request is a subset of the passport, and the token GitHub describes is a
  subset of the request. `metadata:read` is the only grant we accept without it being
  asked for. A token whose `repository_selection` is `all`, or that names any other
  repository, is revoked and not returned.
- **Audit.** `credential.issue`, `credential.deny`, `credential.revoke`, and
  `credential.revoke_failed` are written for the attempts that get past passport
  authentication. The detail has ids, repos, permissions, expiry, and a SHA-256
  fingerprint of the token. It does not have the token or the private key. `github_app_key`
  on a tenant update is stored as `(set)` or `(cleared)`, same as the other write-only
  settings.
- **Secrets at rest.** The App key and the installation token are sealed with the tenant
  data key. Revoke wipes the token column. `to_dict` does not include either value or the
  fingerprint.
- **Secrets in logs.** Broker code does not log the token, the App JWT, or the PEM. A
  process-wide scrubber (`app/logscrub.py`) still rewrites PEM blocks, GitHub token
  shapes, compact JWTs, and `Bearer` values on the way to any log handler, including ones
  attached later. GitHub error bodies are not logged; a short `message` is kept only when
  it does not itself look like a secret.
- **Off by default.** Neither switch is implied by installing the code. An org that never
  opts in, and a deployment that never sets the environment variable, mint nothing.
- **No passthrough, no SSRF.** The only host contacted is `api.github.com`. The org cannot
  point this at a GitHub Enterprise server in this slice; a tenant-supplied base URL would
  be a server-side fetch and needs the same guard as the other outbound calls. That is
  left for later on purpose.

## How to test

Unit and API tests mock GitHub. They cover both switches, the write-only key, a mint that
is narrower than the passport, requests outside the passport (no upstream call), a
passport shorter than an hour, an upstream token that outlives the passport or grants
more than was asked (revoked, not returned, not stored), revoke and a failed revoke that
can be retried, cascade from passport revoke, agent disable, and turning the org off,
and a second org that cannot see or revoke the first's credential. They also assert the
token and the PEM do not appear in the audit row, a later list, or the log line that
tried to print them.

```bash
cd backend && python -m pytest tests/test_broker.py -q
```

Against a real GitHub App (not what CI does):

1. Create a GitHub App, install it on one org, and grant it the permissions you are
   willing to broker. Note the App id, the installation id, and the PEM.
2. Start Palivane with `PALIVANE_CREDENTIAL_BROKER=1`.
3. As an admin, `PATCH /api/tenant` with `credential_broker`, `github_app_id`,
   `github_installation_id`, `github_org`, and `github_app_key`.
4. Issue a passport whose `github` block is inside that installation, with `ttl_minutes`
   of at least 120.
5. `POST /api/credentials/github` with the passport. Confirm the token's expiry is inside
   the passport and that GitHub shows only the repos and permissions you asked for
   (plus `metadata:read`).
6. `POST /api/credentials/{id}/revoke` and confirm a call with that token gets 401.
7. `GET /api/audit` and confirm the issue and revoke rows have no `ghs_` value and no PEM.

## What is left

- **AWS STS**, using the existing workload-identity federation as the base identity, then
  `AssumeRole` into a per-org role with a session policy. `DurationSeconds` can be the
  remaining passport lifetime (15 minutes minimum, one hour maximum on a chained
  session). Revoke is the gap: AWS will not kill one session. A first AWS slice would
  have to say so, keep the TTL short, and treat revoke as "stop minting and wait", unless
  the call is proxied so the agent never holds the keys. Not done here because the GitHub
  path can actually revoke.
- **Shorter GitHub tokens.** GitHub does not offer them. Until it does, passports under
  an hour cannot be exchanged, and a brokered token cannot be made to last five minutes.
- **GitHub Enterprise Server.** Needs an explicit, SSRF-guarded API base per org.
- **More than one installation per org**, and permissions that are not `read` / `write` /
  `admin`.
- **A console form.** Configuration is the tenant API. The private key should not sit in
  a browser field until that form is built with the same write-only care as the SIEM token.
- **Rate limits** on minting, and a hard cap on live credentials per passport. Revoke
  already walks every live row for that passport; a passport that minted hundreds would
  make that request slow.
- **GitLab, Google, Azure.** Same shape as `exchange_github`: check the passport ceiling,
  mint, prove the upstream expiry and scope, seal, audit, revoke for real. The table and
  the audit actions are provider-shaped (`provider` is a column) so the next one does not
  need a new audit model.
