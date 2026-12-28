# Required: your public IP as a /32 (curl -s https://checkip.amazonaws.com)
allowed_cidrs = ["203.0.113.7/32"]
# Set to true only if you want AUTO_REMEDIATE=true to be able to enable S3 encryption
# allow_remediation_permissions = false

# Copy to terraform.tfvars (git-ignored) and adjust, or pass with -var-file=example.tfvars
aws_profile = "devsecops" # your local AWS CLI profile (an SSO profile is recommended)
region      = "us-east-2"
github_repo = "mariusforreal/ci-cd-aws-ecs-fargate"

# Newer GitHub repositories put numeric IDs in the OIDC sub claim. Look yours up with:
#   gh api users/<owner> --jq .id
#   gh api repos/<owner>/<name> --jq .id
# github_owner_id = "<owner id>"
# github_repo_id  = "<repo id>"

# Set to false if this AWS account already has the GitHub OIDC provider
# create_github_oidc_provider = false
