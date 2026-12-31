terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

# Configuracion compatible con validacion y plan offline (sin cuenta AWS real)
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "mock-access-key-for-offline-plan"
  secret_key                  = "mock-secret-key-for-offline-plan"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true
}

module "security_baseline" {
  source = "../../modules/security-baseline"

  project_name          = "fleetsec"
  environment           = "prod"
  aws_region            = "us-east-1"
  account_id            = "123456789012"
  vpc_cidr              = "10.0.0.0/16"
  availability_zones    = ["us-east-1a", "us-east-1b"]
  security_alert_email  = "soc@fleetsec.local"
  allowed_countries     = ["CO", "PE", "US"]
  vpn_exception_cidrs   = ["198.51.100.10/32"]
}

output "baseline_summary" {
  value = {
    vpc_id           = module.security_baseline.vpc_id
    kms_keys         = module.security_baseline.kms_key_arns
    audit_bucket     = module.security_baseline.audit_logs_bucket_arn
    telemetry_bucket = module.security_baseline.telemetry_bucket_arn
    waf_alb          = module.security_baseline.waf_alb_arn
    waf_cloudfront   = module.security_baseline.waf_cloudfront_arn
  }
}
