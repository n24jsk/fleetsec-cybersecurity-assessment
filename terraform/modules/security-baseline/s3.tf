# ==============================================================================
# S3 - Block Public Access cuenta, SSE-KMS con CMK, Versionado, Lifecycle Glacier 180d,
# y Bucket de Logs con Object Lock en modo COMPLIANCE (Write-Once-Read-Many)
# ==============================================================================

resource "aws_s3_account_public_access_block" "account" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Bucket 1: Datos de Telemetria / Conductores ---
resource "aws_s3_bucket" "telemetry_data" {
  bucket = "${var.project_name}-${var.environment}-telemetry-data-${var.account_id}"
  tags   = merge(var.tags, { DataClassification = "Confidential-PII-Ley1581" })
}

resource "aws_s3_bucket_public_access_block" "telemetry_data" {
  bucket                  = aws_s3_bucket.telemetry_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.cmk["s3"].arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id

  rule {
    id     = "archive-to-glacier-180d"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_logging" "telemetry_data" {
  bucket        = aws_s3_bucket.telemetry_data.id
  target_bucket = aws_s3_bucket.audit_logs.id
  target_prefix = "s3-access-logs/telemetry-data/"
}

# --- Bucket 2: Logs de Auditoria Inmutables (Object Lock COMPLIANCE) ---
resource "aws_s3_bucket" "audit_logs" {
  bucket              = "${var.project_name}-${var.environment}-audit-logs-${var.account_id}"
  object_lock_enabled = true
  tags                = merge(var.tags, { Purpose = "Immutable-Forensic-Logs" })
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }

  depends_on = [aws_s3_bucket_versioning.audit_logs]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.cmk["s3"].arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    id     = "audit-logs-glacier-180d"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Politica TLS obligatorio + permisos CloudTrail/Config/FlowLogs en audit_logs
data "aws_iam_policy_document" "audit_logs_policy" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit_logs.arn, "${aws_s3_bucket.audit_logs.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid       = "AllowCloudTrailAclCheck"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.audit_logs.arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com", "config.amazonaws.com"]
    }
  }

  statement {
    sid       = "AllowCloudTrailAndConfigWrite"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit_logs.arn}/AWSLogs/${var.account_id}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com", "config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "audit_logs" {
  bucket = aws_s3_bucket.audit_logs.id
  policy = data.aws_iam_policy_document.audit_logs_policy.json
}

data "aws_iam_policy_document" "telemetry_data_policy" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.telemetry_data.arn, "${aws_s3_bucket.telemetry_data.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "telemetry_data" {
  bucket = aws_s3_bucket.telemetry_data.id
  policy = data.aws_iam_policy_document.telemetry_data_policy.json
}
