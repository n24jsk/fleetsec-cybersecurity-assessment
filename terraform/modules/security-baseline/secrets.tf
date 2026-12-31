# ==============================================================================
# Secrets Manager - Credenciales RDS con rotacion automatica cada 30 dias
# Acceso exclusivo por IAM role de tareas ECS (sin credenciales estaticas)
# ==============================================================================

resource "aws_secretsmanager_secret" "rds_credentials" {
  name                    = "${var.project_name}/${var.environment}/rds/app-credentials"
  description             = "Credenciales de aplicacion para RDS PostgreSQL (rotacion cada 30 dias)"
  kms_key_id              = aws_kms_key.cmk["rds"].arn
  recovery_window_in_days = 30
  tags                    = var.tags
}

resource "aws_secretsmanager_secret_rotation" "rds_credentials" {
  secret_id           = aws_secretsmanager_secret.rds_credentials.id
  rotation_lambda_arn = var.db_rotation_lambda_arn

  rotation_rules {
    automatically_after_days = 30
  }
}
