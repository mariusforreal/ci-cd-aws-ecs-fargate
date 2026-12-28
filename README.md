# CI/CD on AWS: Node.js, Docker, ECS Fargate, Terraform and GitHub Actions

[![CI/CD](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/deploy.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/deploy.yml)
[![Terraform checks](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/terraform.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/terraform.yml)
[![CodeQL](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/codeql.yml/badge.svg)](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/actions/workflows/codeql.yml)

> **This project is an improved version of
> [mariusforreal/ci-cd-demo-project](https://github.com/mariusforreal/ci-cd-demo-project).**
> The original used a self-managed Jenkins server and a single EC2 instance. This version keeps the same small
> Node.js app but replaces the hosting and pipeline with managed, reproducible and more secure AWS tooling.
> The original repository is left unchanged for reference.

## What changed from the original

| Area | Original | This version |
|---|---|---|
| Hosting | One EC2 instance running Docker | ECS Fargate behind an Application Load Balancer |
| CI/CD | Jenkins installed by hand on EC2 | GitHub Actions |
| AWS credentials | Whatever was on the server | GitHub OIDC with short-lived credentials, no stored keys |
| Infrastructure | Clicked together in the console | Terraform |
| Images | Built on the server, never versioned | Built in CI, tagged with the commit SHA, stored in ECR (immutable tags, scan on push) |
| Container | `node:18` (end of life), runs as root, `npm install` | `node:22-alpine`, non-root user, `npm ci --omit=dev`, health check |
| Deploys | Old container stopped before the new one starts | Rolling deploy; a failed deploy rolls back automatically (circuit breaker) |
| Tests | None | Node test runner in CI, deploy only runs if tests pass |
| Security | Ports open to the world, `node_modules` committed | Only the load balancer can reach tasks; CodeQL, Trivy, `npm audit`, dependency review and Dependabot |

## Architecture

```
Developer ── push to main ──▶ GitHub Actions
                                 │ 1. npm test
                                 │ 2. assume AWS role via OIDC
                                 │ 3. docker build, push image tagged with commit SHA ──▶ Amazon ECR
                                 │ 4. register new task definition, update ECS service
                                 ▼
Internet ──▶ Application Load Balancer (HTTP :80) ──▶ ECS Fargate task (:3000)
                  health check: /health               logs ──▶ CloudWatch Logs
```

## Repository layout

```
app.js                      Express app (/, /health), graceful shutdown
test/                       Tests (node:test)
Dockerfile                  Production image
terraform/                  VPC, ALB, ECR, ECS, IAM and the GitHub OIDC role
.github/workflows/          deploy, terraform, security and CodeQL pipelines
.github/dependabot.yml      Weekly dependency updates
```

## Run locally

```bash
npm ci
npm test
npm start                    # http://localhost:3000, health check at /health
```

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
cp example.tfvars terraform.tfvars      # then edit: aws_profile, region, github_repo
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

- **HTTP only.** Add a domain, an ACM certificate and an HTTPS listener before using this for anything real.
- **Local Terraform state.** Move it to an S3 backend with locking for team use.
- **Public subnets without a NAT gateway.** This keeps the demo cheap. Tasks have public IPs but are reachable only through the load balancer. Use private subnets with NAT or VPC endpoints for stricter setups.
- **Single task, single environment.** There is no staging environment or autoscaling.
- **Cost.** Roughly $35 to $40 a month if left running: the load balancer (about $16), one small Fargate task (about $9) and public IPv4 addresses (about $11 for three), plus small log and metric charges. These are estimates, so check the AWS pricing pages and set a budget alert. Run `terraform destroy` when you are done.

## Credits

Based on [mariusforreal/ci-cd-demo-project](https://github.com/mariusforreal/ci-cd-demo-project) by Marius Songwa.
Licensed under the [MIT License](LICENSE).
