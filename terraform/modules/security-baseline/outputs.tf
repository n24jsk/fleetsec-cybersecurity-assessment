output "vpc_id" {
  description = "ID de la VPC de 3 capas"
  value       = aws_vpc.main.id
}

output "kms_key_arns" {
  description = "ARNs de las CMKs dedicadas por servicio (rds, s3, ecs)"
  value       = { for k, v in aws_kms_key.cmk : k => v.arn }
}

output "telemetry_bucket_arn" {
  description = "ARN del bucket S3 cifrado para telemetria"
  value       = aws_s3_bucket.telemetry_data.arn
}

output "audit_logs_bucket_arn" {
  description = "ARN del bucket S3 inmutable con Object Lock COMPLIANCE"
  value       = aws_s3_bucket.audit_logs.arn
}

output "rds_endpoint" {
  description = "Endpoint privado de RDS PostgreSQL Multi-AZ"
  value       = aws_db_instance.fleetsec.endpoint
}

output "waf_alb_arn" {
  description = "ARN del Web ACL WAF v2 Regional (ALB)"
  value       = aws_wafv2_web_acl.alb.arn
}

output "waf_cloudfront_arn" {
  description = "ARN del Web ACL WAF v2 Edge (CloudFront)"
  value       = aws_wafv2_web_acl.cloudfront.arn
}

output "security_alerts_sns_arn" {
  description = "ARN del topic SNS para alertas GuardDuty HIGH+ y CloudTrail Alarms"
  value       = aws_sns_topic.security_alerts.arn
}
