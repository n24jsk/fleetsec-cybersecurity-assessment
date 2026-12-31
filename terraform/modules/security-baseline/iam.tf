# ==============================================================================
# IAM - Password Policy CIS v1.4 + Least Privilege ECS Roles (Sin AdministratorAccess ni *)
# Nota Root Account: Las claves de acceso del usuario root deben eliminarse via
# consola/AWS Organizations SCP y se auditan con AWS Config (root-account-mfa-enabled).
# ==============================================================================

resource "aws_iam_account_password_policy" "strict" {
  minimum_password_length        = 14
  max_password_age               = 90
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  hard_expiry                    = false
}

# Trust policy para tareas ECS
data "aws_iam_policy_document" "ecs_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }
}

# 1) ECS Task Execution Role (pull ECR + escritura CloudWatch Logs scoped)
resource "aws_iam_role" "ecs_task_execution" {
  name               = "${var.project_name}-${var.environment}-ecs-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume_role.json
  tags               = var.tags
}

data "aws_iam_policy_document" "ecs_task_execution_policy" {
  statement {
    sid    = "AllowScopedECRPull"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:GetDownloadUrlForLayer",
      "ecr:BatchGetImage"
    ]
    resources = [
      "arn:aws:ecr:${var.aws_region}:${var.account_id}:repository/${var.project_name}-*"
    ]
  }

  statement {
    sid    = "AllowScopedCloudWatchLogs"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = [
      "${aws_cloudwatch_log_group.ecs_app.arn}:*"
    ]
  }

  statement {
    sid    = "AllowScopedKMSDecryptForLogs"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey"
    ]
    resources = [aws_kms_key.cmk["ecs"].arn]
  }
}

resource "aws_iam_role_policy" "ecs_task_execution" {
  name   = "${var.project_name}-${var.environment}-ecs-execution-least-priv"
  role   = aws_iam_role.ecs_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_policy.json
}

# 2) ECS Application Task Role (acceso minimo a Secrets Manager RDS y S3 de telemetria)
resource "aws_iam_role" "ecs_telemetry_task" {
  name               = "${var.project_name}-${var.environment}-ecs-telemetry-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume_role.json
  tags               = var.tags
}

data "aws_iam_policy_document" "ecs_telemetry_task_policy" {
  statement {
    sid       = "ReadOnlyRDSSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.rds_credentials.arn]
  }

  statement {
    sid       = "DecryptRDSSecretKMS"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.cmk["rds"].arn]
  }

  statement {
    sid    = "ScopedTelemetryBucketRW"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject"
    ]
    resources = ["${aws_s3_bucket.telemetry_data.arn}/telemetry/*"]
  }

  statement {
    sid       = "ScopedTelemetryKMS"
    effect    = "Allow"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.cmk["s3"].arn]
  }
}

resource "aws_iam_role_policy" "ecs_telemetry_task" {
  name   = "${var.project_name}-${var.environment}-ecs-telemetry-least-priv"
  role   = aws_iam_role.ecs_telemetry_task.id
  policy = data.aws_iam_policy_document.ecs_telemetry_task_policy.json
}

resource "aws_cloudwatch_log_group" "ecs_app" {
  name              = "/ecs/${var.project_name}-${var.environment}-telemetry"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cmk["ecs"].arn
  tags              = var.tags
}
