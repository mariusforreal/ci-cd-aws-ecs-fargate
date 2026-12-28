# Cloud Drift & Compliance Auditor on AWS: Node.js, ECS Fargate, Terraform and GitHub Actions

[![CI/CD](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/deploy.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/deploy.yml)
[![Terraform checks](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/terraform.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/terraform.yml)
[![CodeQL](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/codeql.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/codeql.yml)

> **This project is a refactored, more robust version of
> [mariusforreal/ci-cd-demo-project](https://github.com/mariusforreal/ci-cd-demo-project).**
> The original was a single-page Node.js demo served from one EC2 instance, built and deployed by a
> self-managed Jenkins server. This version keeps the same project, port and `/health` route, but changes both
> halves of it:
>
> 1. **The application was rebuilt.** The static page became a modular, tested Node.js service (AWS SDK v3)
>    that audits an AWS account for configuration drift, maps findings to CIS, NIST 800-53 and SOC 2 controls,
>    alerts on new problems and serves a dashboard and API.
> 2. **The hosting and pipeline were replaced** with managed, reproducible and more secure AWS tooling.
>
> The original repository is left unchanged for reference.

## What changed from the original

| Area | Original | This version |
|---|---|---|
| Application | One static HTML page served by Express | A modular compliance auditor: pluggable rules (S3, security groups, IAM), a scheduler, an event webhook, Slack/Teams alerts, opt-in remediation, a dashboard and a JSON API |
| Structure | A single `app.js` | `src/` modules (config, rules, scanner, actions, routes) with dependencies injected, so each part is testable on its own |
| Resilience | None | Input validation that fails fast, a failed check reported as `ERROR` rather than a pass, per-rule failure isolation, one scan at a time, rate limiting and graceful shutdown |
| Observability | `console.log` | Structured JSON logs (pino) with secret redaction, ready for CloudWatch Logs Insights |
| Hosting | One EC2 instance running Docker | ECS Fargate behind an Application Load Balancer |
| CI/CD | Jenkins installed by hand on EC2 | GitHub Actions |
| AWS credentials | Whatever was on the server | GitHub OIDC with short-lived credentials, no stored keys |
| Infrastructure | Clicked together in the console | Terraform |
| Images | Built on the server, never versioned | Built in CI, tagged with the commit SHA, stored in ECR (immutable tags, scan on push) |
| Container | `node:18` (end of life), runs as root, `npm install` | Multi-stage `node:22-alpine` build, non-root user, production dependencies only, no npm in the runtime image, health check |
| Deploys | Old container stopped before the new one starts | Rolling deploy; a failed deploy rolls back automatically (circuit breaker) |
| Tests | None | 49 tests with the AWS SDK mocked, run in CI; the deploy only runs if they pass |
| Security | Ports open to the world, `node_modules` committed | Only the load balancer can reach tasks, and the load balancer only accepts listed IPs; a bearer-token API, secrets in SSM, a least-privilege task role; CodeQL, Trivy (blocks on fixable CRITICAL CVEs before the image is pushed), `npm audit`, dependency review and Dependabot |
| HTTPS | None | Optional Cloudflare Tunnel sidecar, no inbound port or certificate on the load balancer |

## Cloud Drift & Compliance Auditor

![Compliance Auditor dashboard showing a posture score and active drift findings](docs/images/dashboard.png)

The app is a read-only auditor for the AWS account it runs in. It scans on a schedule and on demand,
maps each finding to CIS AWS Foundations, NIST 800-53 and SOC 2 controls, alerts on new drift and can
optionally fix one class of problem automatically.

> **Control IDs are mappings, not certification.** The CIS IDs come from CIS AWS Foundations v3.0.0 and
> may be numbered differently in the version your auditor uses. Verify them before using the output as evidence.

| Rule | Checks | Severity |
|---|---|---|
| `S3-ENC-001` | Bucket has default encryption (SSE-S3 or KMS; `REQUIRE_KMS=true` demands KMS) | HIGH |
| `S3-PAB-001` | All four Public Access Block settings are on | CRITICAL |
| `SG-OPEN-001` | No `0.0.0.0/0` or `::/0` ingress on 22, 3389, 3306, 5432 | CRITICAL |
| `IAM-ADMIN-001` | No customer-managed policy allows `*` on `*` | CRITICAL |
| `IAM-MFA-001` | Every IAM user with a console password has MFA | HIGH |

A check that cannot run (for example `AccessDenied`) produces a finding with status `ERROR`. It is never
reported as a pass, and the compliance score ignores it. The score shows `n/a` if nothing was evaluated.

### Finding format

```json
{
  "ruleId": "SG-OPEN-001",
  "complianceFramework": ["CIS-AWS-3.0:5.2", "NIST-800-53:SC-7", "SOC2:CC6.6"],
  "severity": "CRITICAL",
  "resourceId": "sg-0abc123",
  "resourceType": "AWS::EC2::SecurityGroup",
  "status": "FAIL",
  "description": "Security group sg-0abc123 (web) allows ingress from 0.0.0.0/0 or ::/0 on 22/SSH.",
  "remediationHint": "Restrict the source to known CIDRs ...",
  "timestamp": "2026-12-28T10:00:00.000Z",
  "region": "us-east-2",
  "fingerprint": "9f2c1a7e4b3d8c55"
}
```

`complianceFramework` is an array because one rule maps to several frameworks. `region` and `fingerprint`
are additions: the fingerprint is stable per rule and resource, so alerts fire once rather than on every scan.

## Architecture

```mermaid
flowchart LR
  Dev[Developer] -- push to main --> GHA[GitHub Actions]
  GHA -- 1. tests --> GHA
  GHA -- 2. OIDC role --> AWS[(AWS account)]
  GHA -- 3. build + Trivy gate + push --> ECR[Amazon ECR]
  GHA -- 4. patched task definition --> ECS

  User[Allowed IPs only] -- HTTP :80 --> ALB[Application Load Balancer]
  ALB -- /health, dashboard, API --> ECS[ECS Fargate task :3000]
  EB[EventBridge / CloudTrail events] -. HTTPS proxy needed .-> ALB

  subgraph Task[Compliance Auditor]
    direction TB
    Sched[node-cron scheduler] --> Scan[Scanner]
    Hook[POST /api/webhooks/eventbridge] --> Scan
    Scan --> Rules[Rules: S3, security groups, IAM]
    Rules --> Store[(In-memory findings store)]
    Store --> Notify[Slack / Teams notifier]
    Store --> Fix[Remediation, dry-run by default]
    Store --> API[GET /api/findings + dashboard]
  end

  ECS --- Task
  Rules -- read-only SDK v3 calls --> AWS
  Fix -. only if AUTO_REMEDIATE=true .-> AWS
  SSM[SSM Parameter Store] -- secrets at task start --> ECS
  ECS -- JSON logs --> CW[CloudWatch Logs]
```

## Repository layout

```
app.js                          Composition root: wires dependencies, starts server and scheduler
src/config.js                   Environment parsing and validation (fails fast)
src/logger.js                   pino JSON logging with secret redaction
src/createApp.js                Express factory, security headers, routing
src/aws/clients.js              AWS SDK v3 clients with adaptive retries
src/rules/                      One module per rule, plus finding.js and the registry in index.js
src/scanner/                    scanner.js (runs rules), scheduler.js (cron), store.js (findings)
src/webhooks/eventbridge.js     POST /api/webhooks/eventbridge
src/actions/                    notifier.js (Slack/Teams), remediation.js (opt-in fixes)
src/routes/                     health, findings API, bearer auth
public/, views/                 Dashboard (static; data loads through the API)
test/                           node:test suites with mocked AWS SDK responses
ecs/container-config.json       Environment variables and SSM secret references for the task
iam-task-role-policy.json       Least-privilege permissions for the ECS task role
Dockerfile                      Multi-stage, non-root, production dependencies only
terraform/                      VPC, ALB, ECR, ECS, IAM, GitHub OIDC role
.github/workflows/              deploy, terraform, security and CodeQL pipelines
```

## Configuration

All settings are environment variables. Invalid values stop the service at startup rather than being ignored.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3000` | Listen port. Keep it at 3000, which the ALB target group uses |
| `AWS_REGION` | `us-east-2` | Region for the SDK clients |
| `SCAN_REGIONS` | `AWS_REGION` | Comma-separated regions for security group scans |
| `SCAN_INTERVAL_CRON` | `0 * * * *` | Cron expression for full sweeps (hourly) |
| `SCAN_ON_START` | `true` | Run a sweep after startup (findings are in memory) |
| `SCHEDULER_ENABLED` | `true` | Set `false` to disable scheduled scans |
| `AUTO_REMEDIATE` | `false` | `true` enables S3 default encryption on non-compliant buckets. Dry run otherwise |
| `REQUIRE_KMS` | `false` | `true` flags buckets that use SSE-S3 instead of SSE-KMS |
| `API_TOKEN` | none | Bearer token for `/api/findings` and `/api/scan`. If unset, both return 503 |
| `WEBHOOK_SHARED_SECRET` | none | Value of the `X-Webhook-Secret` header. If unset, the webhook returns 503 |
| `NOTIFY_WEBHOOK_URL` | none | Slack or Teams incoming webhook. Empty disables alerts |
| `NOTIFY_FORMAT` | `slack` | `slack` or `teams` |
| `NOTIFY_MIN_SEVERITY` | `HIGH` | Lowest severity to alert on |
| `RATE_LIMIT_PER_MINUTE` | `300` | Requests per client IP per minute (`/health` is exempt) |
| `LOG_LEVEL` | `info` | pino log level |

Non-secret values live in `ecs/container-config.json`. The three secrets are SSM SecureString parameters:

```bash
aws ssm put-parameter --profile <profile> --region us-east-2 --type SecureString \
  --name /ci-cd-demo/api-token --value "$(openssl rand -hex 32)"
aws ssm put-parameter --profile <profile> --region us-east-2 --type SecureString \
  --name /ci-cd-demo/webhook-secret --value "$(openssl rand -hex 32)"
aws ssm put-parameter --profile <profile> --region us-east-2 --type SecureString \
  --name /ci-cd-demo/notify-webhook-url --value "https://hooks.slack.com/services/..."   # or a placeholder like "none"
```

Create all three **before** the first deploy of this version. If a parameter is missing, ECS cannot start
the task, and the circuit breaker rolls the deployment back. Read the token back with
`aws ssm get-parameter --with-decryption --name /ci-cd-demo/api-token` and paste it into the dashboard.

## IAM setup

- **Task role** (`<name>-task`): `iam-task-role-policy.json`, read-only calls for the rules. Terraform attaches it.
  The write statement (`s3:PutEncryptionConfiguration`) is included only if you set
  `allow_remediation_permissions = true` in `terraform.tfvars`.
- **Execution role** (`<name>-execution`): pulls the image, writes logs and reads `/<name>/*` SSM parameters.
- **Deploy role**: unchanged, assumed by GitHub Actions through OIDC.
- **Organization policies** can still block calls. A blocked check shows up as `ERROR`, never as a pass.

## Add a compliance rule

1. Create `src/rules/myRule.js` exporting `id`, `description`, `frameworks`, `triggers` and `run(ctx, target)`.
   `ctx` is `{ clients, config, region }`. `target` is `{ resourceIds }` for event-driven runs, otherwise undefined.
2. Return findings built with `createFinding()` from `src/rules/finding.js`. Return an `ERROR` finding (see
   `errorFinding` in `src/rules/util.js`) when AWS denies a call, never an empty list.
3. Set `global: true` if the API is not regional (IAM, S3 `ListBuckets`).
4. Register it in `src/rules/index.js`.
5. Add the read permissions to `iam-task-role-policy.json`.
6. Add a test in `test/` that mocks the SDK with `aws-sdk-client-mock`.

## HTTPS with a Cloudflare Tunnel

The ALB is HTTP-only and limited to `allowed_cidrs`. To publish the service over HTTPS without a certificate
on the ALB, the task runs a `cloudflared` sidecar. It makes an **outbound** connection to Cloudflare, which
terminates TLS for `compliance.romiandsons.com` and forwards to the app on `localhost:3000`. No inbound
port is opened, and the ALB restriction stays in place.

1. In Cloudflare **Zero Trust > Networks > Tunnels**, create a tunnel (type *Cloudflared*).
2. Add a **public hostname**: `compliance.romiandsons.com`, service type `HTTP`, URL `localhost:3000`.
3. Copy the tunnel token and store it without pasting it anywhere else:

   ```bash
   aws ssm put-parameter --profile <profile> --region us-east-2 --type SecureString \
     --name /ci-cd-demo/tunnel-token --value "$(pbpaste)"
   ```

4. Deploy (merge to `main`). The sidecar is defined in `ecs/container-config.json`, and
   `ecs/patch-task-definition.sh` adds it to the task definition. **Create the parameter first:** if it is
   missing, ECS cannot start the task and the circuit breaker rolls the deployment back.

**Put Cloudflare Access in front of it.** The tunnel makes the dashboard reachable from the whole internet.
The API still needs the bearer token and is rate limited, but add an Access policy (for example your email)
on `compliance.romiandsons.com`. The EventBridge webhook path needs an exception or a service token, because
EventBridge cannot log in interactively.

## Event-driven checks

`POST /api/webhooks/eventbridge` takes a CloudTrail event delivered through EventBridge, with the secret in
the `X-Webhook-Secret` header. It runs only the rules whose `triggers` include `detail.eventName`.

> **Note:** EventBridge API destinations require HTTPS. Use the Cloudflare Tunnel hostname above as the
> endpoint (`https://compliance.romiandsons.com/api/webhooks/eventbridge`) with the `X-Webhook-Secret` header.

```bash
curl -X POST http://<alb>/api/webhooks/eventbridge -H "X-Webhook-Secret: <secret>" \
  -H "content-type: application/json" \
  -d '{"region":"us-east-2","detail":{"eventName":"PutBucketEncryption","requestParameters":{"bucketName":"my-bucket"}}}'
```

## Run locally

```bash
npm ci
npm test
SCHEDULER_ENABLED=false API_TOKEN=dev npm start   # http://localhost:3000, health check at /health
```

Local runs use your default AWS credentials and need the read permissions above to produce findings.

Or with Docker:

```bash
docker build -t ci-cd-demo .
docker run --rm -p 3000:3000 ci-cd-demo
```

## Deploy to AWS

### Prerequisites

- An AWS account and the AWS CLI configured with a profile (an IAM Identity Center / SSO profile is recommended)
- Terraform 1.6 or newer
- This repository pushed to GitHub
- A region your account allows. The default is `us-east-2`. If your AWS Organization restricts regions with a service control policy, set `region` in `terraform.tfvars` and `AWS_REGION` in `.github/workflows/deploy.yml` to an allowed one.

```bash
aws sso login --profile <your-profile>
aws sts get-caller-identity --profile <your-profile>    # confirm you are in the right account
```

### 1. Create the infrastructure

```bash
cd terraform
cp example.tfvars terraform.tfvars      # then edit: aws_profile, region, github_repo, allowed_cidrs
terraform init
terraform plan -out=tfplan              # review this carefully
terraform apply tfplan
```

If your AWS account already has a GitHub OIDC provider, set `create_github_oidc_provider = false`
in `terraform.tfvars`, otherwise the apply will fail because only one can exist per account.

Newer GitHub repositories put numeric IDs in the OIDC `sub` claim
(`repo:<owner>@<owner_id>/<name>@<repo_id>`), and the role's trust policy has to match it exactly.
Look up both IDs and add them to `terraform.tfvars`:

```bash
gh api users/<owner> --jq .id              # github_owner_id
gh api repos/<owner>/<name> --jq .id       # github_repo_id
```

If the deploy job fails with `Not authorized to perform sts:AssumeRoleWithWebIdentity`, a mismatch
here is the first thing to check.

### 2. Tell GitHub which role to use

Copy the `github_deploy_role_arn` output and add it in the repository under
**Settings > Secrets and variables > Actions > Variables** as `AWS_ROLE_ARN`.
It is a role ARN, not a secret, so a variable is correct.

### 3. First deploy

The service starts with a placeholder image, so no tasks run until the pipeline pushes a real one.
Push to `main` or re-run the **CI/CD** workflow. When it finishes, open the `app_url` output:

```bash
terraform output app_url
```

### Tear it down

```bash
cd terraform && terraform destroy
```

## Security model

- **No long-lived AWS keys.** GitHub Actions gets temporary credentials through OIDC.
- **Least privilege deploy role.** It can only push to this ECR repository, register task definitions, update this ECS service and pass the two task roles. Only this repository's `main` branch can assume it.
- **Network isolation.** Tasks accept traffic only from the load balancer's security group.
- **Supply chain checks.** CodeQL, Trivy (image and Terraform), `npm audit`, dependency review and Dependabot.
- **Immutable images.** ECR tags cannot be overwritten, and every deploy uses the commit SHA.

## Known limitations

- **Findings are in memory.** They are lost on restart or deploy, so a scan runs at startup. `desired_count` must stay 1 because the scheduler runs inside the process.
- **One account.** This is not a multi-account organization auditor.
- **Access is limited by IP, over HTTP.** The ALB only accepts `allowed_cidrs`, because the bearer token is sent in clear text until HTTPS is added.
- **S3 encryption is on by default.** Since January 2023 every bucket is encrypted with SSE-S3, so `S3-ENC-001` fires mainly with `REQUIRE_KMS=true`.
- **The IAM credential report** is cached by AWS for up to 4 hours, so MFA changes can appear late.
- **HTTP only.** Add a domain, an ACM certificate and an HTTPS listener before using this for anything real.
- **Local Terraform state.** Move it to an S3 backend with locking for team use.
- **Public subnets without a NAT gateway.** This keeps the demo cheap. Tasks have public IPs but are reachable only through the load balancer. Use private subnets with NAT or VPC endpoints for stricter setups.
- **Single task, single environment.** There is no staging environment or autoscaling.
- **Cost.** Roughly $35 to $40 a month if left running: the load balancer (about $16), one small Fargate task (about $9) and public IPv4 addresses (about $11 for three), plus small log and metric charges. These are estimates, so check the AWS pricing pages and set a budget alert. Run `terraform destroy` when you are done.

## Credits

Based on [mariusforreal/ci-cd-demo-project](https://github.com/mariusforreal/ci-cd-demo-project) by Marius Songwa.
Licensed under the [MIT License](LICENSE).
