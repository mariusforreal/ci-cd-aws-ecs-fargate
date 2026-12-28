# Security Policy

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/mariusforreal/ci-cd-aws-ecs-fargate/security/advisories/new)
for this repository instead.

## Notes for anyone deploying this project

- Never commit AWS access keys, `.env` files or Terraform state. They are git-ignored on purpose.
- GitHub Actions authenticates to AWS with OIDC and short-lived credentials. No long-lived keys should ever be stored as repository secrets.
- The OIDC role trusts only this repository's `main` branch. If you fork the project, set `github_repo` in your own Terraform variables.
- The demo serves plain HTTP. Add an ACM certificate and an HTTPS listener before putting anything sensitive behind it.
