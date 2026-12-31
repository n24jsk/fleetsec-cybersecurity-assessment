# ==============================================================================
# RDS PostgreSQL - Multi-AZ, cifrado CMK, sin acceso publico, backups 7 dias,
# parameter group con ssl=1 (rds.force_ssl=1) y log_connections=1
# ==============================================================================

resource "aws_db_subnet_group" "data" {
  name       = "${var.project_name}-${var.environment}-rds-subnet-group"
  subnet_ids = aws_subnet.data[*].id
  tags       = var.tags
}

resource "aws_db_parameter_group" "postgres_hardened" {
  name   = "${var.project_name}-${var.environment}-pg16-hardened"
  family = "postgres16"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  parameter {
    name  = "pgaudit.log"
    value = "ddl,role"
  }

  tags = var.tags
}

resource "aws_db_instance" "fleetsec" {
  identifier                      = "${var.project_name}-${var.environment}-pg"
  engine                          = "postgres"
  engine_version                  = "16.4"
  instance_class                  = "db.t4g.medium"
  allocated_storage               = 100
  max_allocated_storage           = 500
  storage_type                    = "gp3"
  storage_encrypted               = true
  kms_key_id                      = aws_kms_key.cmk["rds"].arn
  db_name                         = var.db_name
  username                        = var.db_username
  manage_master_user_password     = true
  master_user_secret_kms_key_id   = aws_kms_key.cmk["rds"].arn
  multi_az                        = true
  publicly_accessible             = false
  db_subnet_group_name            = aws_db_subnet_group.data.name
  vpc_security_group_ids          = [aws_security_group.rds.id]
  parameter_group_name            = aws_db_parameter_group.postgres_hardened.name
  backup_retention_period         = 7
  copy_tags_to_snapshot           = true
  deletion_protection             = true
  skip_final_snapshot             = false
  final_snapshot_identifier       = "${var.project_name}-${var.environment}-pg-final"
  auto_minor_version_upgrade      = true
  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
  performance_insights_enabled    = true
  performance_insights_kms_key_id = aws_kms_key.cmk["rds"].arn
  monitoring_interval             = 60
  monitoring_role_arn             = aws_iam_role.rds_enhanced_monitoring.arn

  tags = merge(var.tags, {
    Name               = "${var.project_name}-${var.environment}-pg"
    DataClassification = "Confidential-PII-Ley1581"
  })
}

data "aws_iam_policy_document" "rds_monitoring_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["monitoring.rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rds_enhanced_monitoring" {
  name               = "${var.project_name}-${var.environment}-rds-monitoring-role"
  assume_role_policy = data.aws_iam_policy_document.rds_monitoring_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "rds_enhanced_monitoring" {
  role       = aws_iam_role.rds_enhanced_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}
