variable "region" {
  description = "AWS region to deploy to. This account's service control policy only allows workloads in us-east-2."
  type        = string
  default     = "us-east-2"
}

variable "aws_profile" {
  description = "Local AWS CLI profile used by Terraform (an SSO profile is recommended)"
  type        = string
}

variable "name" {
  description = "Name prefix for all resources"
  type        = string
  default     = "ci-cd-demo"
}

variable "github_repo" {
  description = "GitHub repository (owner/name) allowed to deploy through OIDC. Required, so the role is never trusted by the wrong repo."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repo))
    error_message = "github_repo must look like owner/name."
  }
}

variable "github_owner_id" {
  description = "Numeric GitHub owner (user or org) ID. Newer repositories put it in the OIDC sub claim. Find it with: gh api users/<owner> --jq .id"
  type        = string
  default     = null
}

variable "github_repo_id" {
  description = "Numeric GitHub repository ID. Newer repositories put it in the OIDC sub claim. Find it with: gh api repos/<owner>/<name> --jq .id"
  type        = string
  default     = null
}

variable "github_branch" {
  description = "Branch allowed to deploy"
  type        = string
  default     = "main"
}

variable "create_github_oidc_provider" {
  description = "Set to false if the GitHub OIDC provider already exists in this AWS account"
  type        = bool
  default     = true
}

variable "container_port" {
  type    = number
  default = 3000
}

variable "cpu" {
  type    = number
  default = 256
}

variable "memory" {
  type    = number
  default = 512
}

variable "desired_count" {
  type    = number
  default = 1
}
