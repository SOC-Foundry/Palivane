# Scanning data at rest, S3 buckets & whole repos

Palivane's hooks, proxy, and gateway catch sensitive data **at the point it's used or
changed** (a prompt, a tool call, a commit, a PR). This page covers the **at-rest sweeps**,
scanning data that's already sitting somewhere: **S3 buckets**, **entire repositories**, and
**whole GitHub orgs**. They reuse the same detection engine; the only new part is *reaching*
the data.

**Every sweep detects where the data already is.** `palivane-secrets`, `palivane-s3-scan`,
and `palivane-github-scan` all run the same local detector (`palivane_detect.py`) on the
machine holding the data, and send Palivane only what they found: category, label, line
number, and a masked preview such as `AKIA••••MPLE`. Bucket objects and repository files
never reach Palivane, not on the managed service and not on your own deployment. The
pre-commit hook is the one exception, and only because it scans a file on the very machine
the request comes from, so there is nothing to withhold.

| Scanner | Scans | Trigger |
| --- | --- | --- |
| [`palivane-secrets`](../cli/README.md) | Credentials at rest on a **device** (SSH keys, `.env`, cloud creds) | on-demand / MDM-scheduled |
| **`palivane-s3-scan`** | **S3 bucket** objects + public-exposure | on-demand / systemd timer |
| **`palivane-dbscan`** | **A database's text columns** (Postgres, SQLite): credentials stored in a table, and credential-named columns kept in clear. Samples rows under a read-only role; only column names, types and masked previews leave | on-demand / CI / scheduled job |
| **`palivane-github-scan`** | **Whole repos / an entire GitHub org** (via the API) | on-demand / scheduled Action |
| **`palivane-ci-scan`** | **GitHub Actions workflows / CI runners** (posture, not content): pwn-request triggers, unpinned actions, write-all permissions, self-hosted runners on PRs, AI agents in CI, PromptPwnd prompt injection | on-demand / PR gate / scheduled Action |
| `palivane_git_scan.py --all` | Every tracked file in a **local checkout** | on-demand / CI |

> These are **content** sweeps (secrets/PII in current files & objects). Secrets buried in
> **git history** are a separate job, use the TruffleHog/Gitleaks import path in
> [`git/README.md`](../git/README.md). Cloud **posture** (IAM, CloudTrail, bucket
> misconfiguration beyond public-read) is out of scope.

Both `palivane-s3-scan` and `palivane-github-scan` are **ops/admin tools**, run them from CI or
a security box, not on every developer machine. Download them from the console:
`https://<your-console>/cli/palivane-s3-scan` and `.../palivane-github-scan`. Both fail **open**
by default; add `--fail-closed` in a pipeline so a broken sweep is visible.

---

## Database scanning

```bash
export PALIVANE_URL=https://palivane.corp.example.com PALIVANE_TOKEN=ak_…
export PALIVANE_DB_DSN='host=db.internal dbname=app user=scanner'      # a read-only role
palivane-dbscan --dry-run                      # print the findings; send nothing
palivane-dbscan --record --exclude-table 'alembic*'
palivane-dbscan --sqlite ./app.db              # a SQLite file
```

A service that keeps its customers' provider keys, GitHub tokens or webhook URLs in a table is one
database compromise away from a rotation event for all of them. `palivane-dbscan` reads a sample of
each text and JSON column under a read-only, time-limited session and looks for two things:

- **Credentials stored in a table**: a provider key, token or private key in any column, including
  inside JSON, found with the same detection as the other scanners.
- **Credential columns kept in clear**: a column named like a credential (`api_key`, `secret`,
  `token`, `password`, `webhook_url`) whose values are neither a recognizable ciphertext (`enc:`
  envelopes, Fernet, KMS blobs, Vault transit, jasypt) nor a password hash (bcrypt, argon2, pbkdf2,
  scrypt, a bare digest). Columns that are *about* a credential (`token_expires_at`, `api_key_id`,
  `password_hash`) are left alone.

Only metadata leaves the database host: the table and column, the credential type, a masked preview
and how many sampled values matched. Rows and secrets are never sent. The connection string comes from
the environment, never a flag, so a password does not reach shell history or the process list.

It **samples** (2,000 rows per table by default, spread across the table on big Postgres tables), so a
single bad row in a large log table can be missed; raise `--sample` for a thorough pass. Postgres
needs `psycopg` or `psycopg2`; SQLite needs nothing. It finds credentials *in* the database: it cannot
tell you where the key that encrypts them is kept.

## S3 bucket scanning

```bash
export PALIVANE_URL=https://palivane.corp.example.com PALIVANE_TOKEN=ak_…
palivane-s3-scan my-data-bucket --prefix exports/ --record
palivane-s3-scan my-data-bucket --dry-run        # list what it would scan + public verdict; sends nothing
```

It reads the bucket's text objects **and its PDFs, Word, Excel and PowerPoint files**: a
bucket of exported reports is exactly where a customer record sits (skips images, which need
OCR the stdlib scanner cannot carry, and anything over `--max-object-bytes`,
default 1 MB) through the detection engine, and separately determines whether the bucket is
**publicly reachable**. A non-clean object in a **public** bucket is escalated to a hard
**block** and tagged for alerting, a world-readable bucket holding secrets/PII is the
crown-jewel case.

**Public-exposure logic** (accurate to AWS semantics): a bucket is public only if it *grants*
public access, an `IsPublic` policy status **or** an ACL grant to the AllUsers /
AuthenticatedUsers groups, and a *fully-enabled* Block Public Access then overrides that
(grants are neutralized). Absence of a bucket-level block config is **not** treated as public
(most private buckets have none), so private buckets aren't falsely flagged.

### Verifying the scanner without an AWS account

`backend/tests/test_palivane_s3_scan_live.py` runs the scanner against MinIO, which speaks
the S3 API, so listing and pagination, the binary and size skips, object reads, and the
end-to-end local-detection path are exercised against a real service rather than a fake:

```bash
docker run -d --name pv-minio -p 9100:9000 \
  -e MINIO_ROOT_USER=palivanetest -e MINIO_ROOT_PASSWORD=palivanetest123 \
  minio/minio:latest server /data
cd backend && pytest tests/test_palivane_s3_scan_live.py
```

The tests skip themselves when MinIO is not reachable, so CI is unaffected.

Two things MinIO cannot show, and which therefore still need a real AWS account: a bucket
it considers **public** (it returns NotImplemented for `PutBucketAcl` public-read, and
reports `IsPublic` false even for a `Principal:"*"` `GetObject` policy), and **Block Public
Access overriding a public grant**. The public-exposure logic is covered by the FakeS3
tests; what is unverified is that AWS's real responses match the shapes those fakes assume.

### AWS credentials & IAM

`palivane-s3-scan` uses the **standard boto3 credential chain**, no AWS keys are ever passed
as flags. On a scheduled security box the clean, keyless option is an **instance role**;
otherwise a named profile (`AWS_PROFILE`) or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`
(+ `AWS_REGION`) work too.

Least-privilege IAM policy, the exact calls the scanner makes (list, read, and three
exposure checks):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PalivaneS3ScanBucket",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl"
      ],
      "Resource": "arn:aws:s3:::my-data-bucket"
    },
    {
      "Sid": "PalivaneS3ScanObjects",
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-data-bucket/*"
    }
  ]
}
```

Add more bucket ARNs to cover more buckets, or use `arn:aws:s3:::*` and `.../*` for all.

**Setting it up in the AWS Console (UI):**
1. **IAM → Policies → Create policy → JSON**, paste the above, name it `PalivaneS3ScanRead`.
2. Attach it to whatever runs the scan:
   - **Best (keyless): an instance role.** IAM → **Roles → Create role** → **AWS service → EC2**
     → attach `PalivaneS3ScanRead`. Then **EC2 → your instance → Actions → Security → Modify IAM
     role** → select it. The scanner gets temporary creds from instance metadata, nothing to
     store or rotate.
   - **Or an IAM user + access key** (non-EC2): IAM → **Users → Create user** → attach the
     policy → **Create access key** → put `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
     `AWS_REGION` into `/etc/palivane/palivane.env`.

### Scheduling (systemd timer)

The instanced units [`deploy/palivane-s3-scan@.service`](../deploy/palivane-s3-scan@.service) +
[`.timer`](../deploy/palivane-s3-scan@.timer) run **one scan per bucket, daily** (`%i` = bucket):

```bash
curl -fsSL "$PALIVANE_URL/cli/palivane-s3-scan" -o /opt/palivane/bin/palivane-s3-scan && sudo chmod +x $_
sudo -u palivane /opt/palivane/backend/.venv/bin/pip install boto3      # the scanner needs boto3
sudo cp deploy/palivane-s3-scan@.{service,timer} /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl enable --now palivane-s3-scan@my-data-bucket.timer     # repeat per bucket
systemctl list-timers 'palivane-s3-scan@*'
```

`PALIVANE_URL` + `PALIVANE_TOKEN` go in `/etc/palivane/palivane.env`; with an instance role you set
**zero** AWS values there. A cron alternative is in [`deploy/README.md`](../deploy/README.md#scheduled-s3-scanning).

---

## Whole-repo & org-wide GitHub scanning

The pre-commit hook and PR Action scan **what changes**. To sweep **existing contents**:

```bash
export PALIVANE_URL=https://palivane.corp.example.com PALIVANE_TOKEN=ak_…

# Every tracked file in the current checkout (not just the diff):
palivane_git_scan.py --all --record

# Every repo in a GitHub org (or --user, or explicit --repo owner/name), via the API,
# no local clone. Skips archived/fork repos by default.
GITHUB_TOKEN=ghp_… palivane-github-scan --org acme --record
GITHUB_TOKEN=ghp_… palivane-github-scan --repo acme/api --repo acme/web
```

`palivane-github-scan` enumerates the org's/user's/explicit repos, walks each default-branch
tree, fetches + decodes the text blobs, and scans them **in the process running the sweep**:
no checkout required, and no source uploaded. Only files with findings are reported at all,
so a clean repo produces no request; the sweep's traffic is proportional to what it found,
not to how much source your org has.

### GitHub token

Unlike AWS, there's no ambient GitHub identity, the scanner needs a token with **org repo
read**. A CI job's built-in `GITHUB_TOKEN` only sees the *current* repo, so an org-wide sweep
needs a **fine-grained PAT** (or GitHub App token):

- github.com → **Settings → Developer settings → Personal access tokens → Fine-grained
  tokens → Generate new token**.
- **Resource owner:** the org. **Repository access:** *All repositories*. **Permissions →
  Repository → Contents: Read-only** (Metadata read is added automatically).
- If the org restricts PATs, an org admin approves it after creation.

Pass it as `GITHUB_TOKEN`. `--github-api` points at a GitHub Enterprise host if needed.

### Scheduling (GitHub Action)

Copy [`git/palivane-org-scan.yml`](../git/palivane-org-scan.yml) into a repo as
`.github/workflows/palivane-org-scan.yml` (a dedicated security/ops repo is a good home). It
runs `palivane-github-scan --org` on a **cron** (weekly by default) + on demand. Set two Actions
secrets: `PALIVANE_TOKEN` (a Palivane `ak_…` key) and `PALIVANE_ORG_READ_TOKEN` (the org-read PAT
above). Trigger it once from the **Actions tab → Run workflow** to verify, a green run means
the tokens are right; a 401/403 in the log means the PAT lacks org read or needs approval.

---

## CI prompt injection (PromptPwnd)

`palivane-ci-scan` sends workflow YAML to `POST /api/scan/ci`. `ci_guard` flags the
PromptPwnd pattern: untrusted issue, pull request, comment, review, discussion, or
commit text that reaches an AI step (Claude Code, Codex, Gemini CLI, GitHub AI
Inference, or the same tools run as CLIs). GitLab jobs that pass
`CI_MERGE_REQUEST_DESCRIPTION` or `CI_COMMIT_MESSAGE` into an agent are included.

A flow is any of:

- a `${{ github.event.issue.body }}`-style expression in the step's `run` script or
  action inputs (`prompt`, and the rest of `with`)
- an env var holding that expression, when the prompt references the variable, the
  variable is set on the AI step itself, or the name is the text it carries
  (`ISSUE_BODY`, `PR_TITLE`, and the same shape)
- a previous step's output written from that text and read back as
  `steps.<id>.outputs.<name>`, including a second hop through another output
- the AI step reading `GITHUB_EVENT_PATH` (the file is on every runner; merely
  existing is not a flow)

Severity follows who can fire the workflow and what the job can do. An outsider-facing
trigger (`issues`, `issue_comment`, `pull_request_target`, review and discussion
events, `workflow_run`) combined with a write scope or any secret the agent can read
— including a model API key — is critical and fails a build at the default
`ci_block_severity`. The same flow with an explicit read-only token and no secrets
stays a warning. Permissions left unset are the middle case: the default
`GITHUB_TOKEN` may still be writable. Claude Code and Codex only run for users with
write access unless `allowed_non_write_users` or `allow-users` is `*`; that gate
lowers the rating, and `*` removes it.

The finding tells you to keep that text out of the prompt, pass an identifier
instead, leave the job read-only, and keep secrets off the job.

Fixtures for the vulnerable and safe shapes live in
`backend/tests/fixtures/ci_workflows/`. From `backend/`:

```bash
python -m pytest tests/test_ci_guard.py tests/test_gitlab_ci.py tests/test_remediation.py -q -k prompt
```

## Where findings land

Every hit is a normal finding in the console, attributed to the scan (S3 objects carry the
bucket/key and a `public` flag; repo files carry `owner/repo@branch:path`). Filter by the
`secret_leak` / `pii_exposure` categories, route them to your alert channel and SIEM like any
other surface, and, for a public-bucket or committed-secret hit, **rotate and revoke the
exposed credential first**; rewriting history or flipping the bucket private is cleanup, not
remediation.
