# ==============================================================================
# Monitoreo y Cumplimiento:
# - CloudTrail multi-region + log file validation + 4 Metric Filters / Alarms
# - AWS Config recorder + 6 Managed Rules obligatorias
# - GuardDuty (S3 Protection + Malware Protection + SNS HIGH+)
# - SecurityHub (FSBP + CIS AWS Foundations v1.4)
# ==============================================================================

# --- SNS Topic cifrado con KMS para alertas de seguridad ---
resource "aws_sns_topic" "security_alerts" {
  name              = "${var.project_name}-${var.environment}-security-alerts"
  kms_master_key_id = aws_kms_key.cmk["s3"].arn
  tags              = var.tags
}

resource "aws_sns_topic_subscription" "soc_email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.security_alert_email
}

# --- CloudTrail Multi-Region + CloudWatch Logs ---
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${var.project_name}-${var.environment}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cmk["s3"].arn
  tags              = var.tags
}

data "aws_iam_policy_document" "cloudtrail_cw_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "cloudtrail_cw" {
  name               = "${var.project_name}-${var.environment}-cloudtrail-cw-role"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_cw_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "cloudtrail_cw_policy" {
  statement {
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.cloudtrail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "cloudtrail_cw" {
  name   = "${var.project_name}-${var.environment}-cloudtrail-cw-policy"
  role   = aws_iam_role.cloudtrail_cw.id
  policy = data.aws_iam_policy_document.cloudtrail_cw_policy.json
}

resource "aws_cloudtrail" "org_trail" {
  name                          = "${var.project_name}-${var.environment}-multi-region-trail"
  s3_bucket_name                = aws_s3_bucket.audit_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.cmk["s3"].arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cw.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.telemetry_data.arn}/"]
    }
  }

  tags       = var.tags
  depends_on = [aws_s3_bucket_policy.audit_logs]
}

# --- 4 Metric Filters + CloudWatch Alarms CIS AWS v1.4 ---
locals {
  cis_metric_alarms = {
    root_login = {
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      metric_name = "RootAccountUsageCount"
      description = "Alerta critica: uso o login de la cuenta Root (CIS 4.3)"
    }
    iam_changes = {
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = AttachRolePolicy) }"
      metric_name = "IAMPolicyChangesCount"
      description = "Alerta: modificacion de politicas IAM (CIS 4.4)"
    }
    sg_changes = {
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
      metric_name = "SecurityGroupChangesCount"
      description = "Alerta: modificacion en Security Groups (CIS 4.10)"
    }
    kms_disable_or_delete = {
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion) || ($.eventName = DisableKeyRotation)) }"
      metric_name = "KMSDisableOrDeleteCount"
      description = "Alerta critica: DisableKeyRotation / DisableKey / ScheduleKeyDeletion en KMS (CIS 4.7)"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "cis" {
  for_each       = local.cis_metric_alarms
  name           = "${var.project_name}-${var.environment}-${each.key}"
  pattern        = each.value.pattern
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name

  metric_transformation {
    name      = each.value.metric_name
    namespace = "FleetSec/SecurityCompliance"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis" {
  for_each            = local.cis_metric_alarms
  alarm_name          = "${var.project_name}-${var.environment}-alarm-${each.key}"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = each.value.metric_name
  namespace           = "FleetSec/SecurityCompliance"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_description   = each.value.description
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
  treat_missing_data  = "notBreaching"
  tags                = var.tags
}

# --- AWS Config Recorder + 6 Managed Rules Obligatorias ---
data "aws_iam_policy_document" "config_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.project_name}-${var.environment}-aws-config-role"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "main" {
  name     = "${var.project_name}-${var.environment}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${var.project_name}-${var.environment}-delivery"
  s3_bucket_name = aws_s3_bucket.audit_logs.id
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

locals {
  config_managed_rules = {
    "cloudtrail-enabled"              = "CLOUD_TRAIL_ENABLED"
    "encrypted-volumes"               = "ENCRYPTED_VOLUMES"
    "guardduty-enabled-centralized"   = "GUARDDUTY_ENABLED_CENTRALIZED"
    "s3-bucket-public-read-prohibited" = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    "iam-password-policy"             = "IAM_PASSWORD_POLICY"
    "root-account-mfa-enabled"        = "ROOT_ACCOUNT_MFA_ENABLED"
  }
}

resource "aws_config_config_rule" "baseline" {
  for_each = local.config_managed_rules
  name     = each.key

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# --- GuardDuty (S3 Protection + Malware Protection + SNS HIGH+) ---
resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  datasources {
    s3_logs {
      enable = true
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  tags = var.tags
}

resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.project_name}-${var.environment}-guardduty-high-findings"
  description = "Notifica hallazgos GuardDuty de severidad HIGH y CRITICAL (>= 7.0)"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })

  tags = var.tags
}

resource "aws_cloudwatch_event_target" "guardduty_to_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_high.name
  target_id = "SendGuardDutyHighToSNS"
  arn       = aws_sns_topic.security_alerts.arn
}

# --- Security Hub (FSBP + CIS AWS Foundations v1.4) ---
resource "aws_securityhub_account" "main" {}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "cis_1_4" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.main]
}
