output "app_url" {
  description = "Public URL of the application"
  value       = "http://${aws_lb.main.dns_name}"
}

output "ecr_repository" {
  value = aws_ecr_repository.app.name
}

output "ecs_cluster" {
  value = aws_ecs_cluster.main.name
}

output "ecs_service" {
  value = aws_ecs_service.app.name
}

output "github_deploy_role_arn" {
  description = "Set this as the AWS_ROLE_ARN variable in GitHub (Settings > Secrets and variables > Actions > Variables)"
  value       = aws_iam_role.github_deploy.arn
}
