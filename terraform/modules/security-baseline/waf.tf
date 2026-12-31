# ==============================================================================
# AWS WAF v2 - Proteccion perimetral para ALB (REGIONAL) y CloudFront (CLOUDFRONT)
# - AWSManagedRulesSQLiRuleSet: BLOCK
# - AWSManagedRulesKnownBadInputsRuleSet: BLOCK
# - AWSManagedRulesCommonRuleSet: BLOCK por defecto, excepciones documentadas en COUNT
#   (SizeRestrictions_BODY y GenericRFI_BODY en COUNT durante tuning inicial para evitar
#    falsos positivos en lotes XML/JSON de telemetria GPS de 60,000+ vehiculos)
# - Rate Limiting personalizado: 1,000 req / 5 min por IP en /api/v1/auth/login
# - Geo-restriccion: CO, PE, US + IP Set de excepcion para VPN corporativa
# ==============================================================================

resource "aws_wafv2_ip_set" "vpn_exceptions_regional" {
  name               = "${var.project_name}-${var.environment}-vpn-exceptions-regional"
  description        = "IPs corporativas VPN aprobadas para bypass de geo-restriccion"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = var.vpn_exception_cidrs
  tags               = var.tags
}

resource "aws_wafv2_web_acl" "alb" {
  name        = "${var.project_name}-${var.environment}-waf-alb"
  description = "WAF v2 Regional para ALB de FleetSec API"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  # Regla 1: Geo-restriccion (permite CO, PE, US o IP en lista blanca VPN)
  rule {
    name     = "GeoRestrictionExceptApprovedVPN"
    priority = 10

    action {
      block {}
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = var.allowed_countries
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.vpn_exceptions_regional.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "GeoRestrictionBlock"
      sampled_requests_enabled   = true
    }
  }

  # Regla 2: Rate limiting 1,000 req / 5 min por IP en endpoint de autenticacion
  rule {
    name     = "AuthEndpointRateLimit1000"
    priority = 20

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/api/v1/auth/login"
            positional_constraint = "STARTS_WITH"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "AuthEndpointRateLimit"
      sampled_requests_enabled   = true
    }
  }

  # Regla 3: SQLi Managed Rule Set (BLOCK)
  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ManagedSQLiRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # Regla 4: Known Bad Inputs Managed Rule Set (BLOCK)
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 40

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ManagedKnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  # Regla 5: Common Rule Set (BLOCK general, COUNT justificado en 2 reglas por payloads GPS)
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 50

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "GenericRFI_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "ManagedCommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-${var.environment}-waf-alb"
    sampled_requests_enabled   = true
  }

  tags = var.tags
}

# --- WAF v2 para CloudFront (Scope CLOUDFRONT en us-east-1) ---
resource "aws_wafv2_ip_set" "vpn_exceptions_cloudfront" {
  name               = "${var.project_name}-${var.environment}-vpn-exceptions-cf"
  description        = "IPs corporativas VPN aprobadas para CloudFront WAF"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses          = var.vpn_exception_cidrs
  tags               = var.tags
}

resource "aws_wafv2_web_acl" "cloudfront" {
  name        = "${var.project_name}-${var.environment}-waf-cloudfront"
  description = "WAF v2 Edge para distribucion CloudFront de FleetSec"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "GeoRestrictionEdge"
    priority = 10

    action {
      block {}
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = var.allowed_countries
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.vpn_exceptions_cloudfront.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "EdgeGeoRestrictionBlock"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "EdgeAuthRateLimit1000"
    priority = 20

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/api/v1/auth/login"
            positional_constraint = "STARTS_WITH"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "EdgeAuthRateLimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "EdgeManagedSQLi"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "EdgeManagedSQLi"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "EdgeManagedKnownBadInputs"
    priority = 40

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "EdgeManagedKnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-${var.environment}-waf-cf"
    sampled_requests_enabled   = true
  }

  tags = var.tags
}

# Logging WAF v2 hacia CloudWatch Log Group cifrado con KMS (Checkov CKV_AWS_175)
resource "aws_cloudwatch_log_group" "waf_alb" {
  name              = "aws-waf-logs-${var.project_name}-${var.environment}-alb"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cmk["s3"].arn
  tags              = var.tags
}

resource "aws_wafv2_web_acl_logging_configuration" "alb" {
  log_destination_configs = [aws_cloudwatch_log_group.waf_alb.arn]
  resource_arn            = aws_wafv2_web_acl.alb.arn
}
