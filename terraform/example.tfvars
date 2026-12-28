# Copy to terraform.tfvars (git-ignored) and adjust, or pass with -var-file=example.tfvars
aws_profile = "devsecops" # your local AWS CLI profile (an SSO profile is recommended)
region      = "us-east-2"
github_repo = "mariusforreal/ci-cd-aws-ecs-fargate"

# Set to false if this AWS account already has the GitHub OIDC provider
# create_github_oidc_provider = false
