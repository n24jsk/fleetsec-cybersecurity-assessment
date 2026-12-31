# ==============================================================================
# KMS - CMK dedicada por servicio (RDS, S3, ECS) con rotacion anual
# Politicas estrictas SIN Principal AWS "*"
# ==============================================================================

locals {
  kms_services = {
    rds = {
      description = "FleetSec CMK dedicada para cifrado RDS y Secrets Manager"
      service     = "rds.amazonaws.com"
    }
    s3 = {
      description = "FleetSec CMK dedicada para cifrado S3, CloudTrail, CloudWatch Logs y SNS"
      service     = "logs.${var.aws_region}.amazonaws.com"
    }
    ecs = {
      description = "FleetSec CMK dedicada para cifrado de logs y volumenes efimeros ECS"
      service     = "ecs.amazonaws.com"
    }
  }
}

data "aws_iam_policy_document" "kms_policy" {
  for_each = local.kms_services

  statement {
    sid       = "EnableAccountRootAdministration"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }

  statement {
    sid    = "AllowServiceScopedEncryption"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = [each.value.service]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [var.account_id]
    }
  }

  dynamic "statement" {
    for_each = each.key == "s3" ? [1] : []
    content {
      sid    = "AllowCloudTrailAndGuardDutyEncrypt"
      effect = "Allow"
      actions = [
        "kms:GenerateDataKey*",
        "kms:Decrypt",
        "kms:DescribeKey"
      ]
      resources = ["*"]

      principals {
        type        = "Service"
        identifiers = ["cloudtrail.amazonaws.com", "guardduty.amazonaws.com", "events.amazonaws.com"]
      }

      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [var.account_id]
      }
    }
  }
}

resource "aws_kms_key" "cmk" {
  for_each = local.kms_services

  description             = each.value.description
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.kms_policy[each.key].json

  tags = merge(var.tags, {
    Name    = "${var.project_name}-${var.environment}-kms-${each.key}"
    Service = each.key
  })
}

resource "aws_kms_alias" "cmk" {
  for_each = local.kms_services

  name          = "alias/${var.project_name}-${var.environment}-${each.key}"
  target_key_id = aws_kms_key.cmk[each.key].key_id
}
