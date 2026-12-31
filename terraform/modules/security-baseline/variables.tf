variable "project_name" {
  description = "Nombre del proyecto / organizacion"
  type        = string
  default     = "fleetsec"
}

variable "environment" {
  description = "Ambiente de despliegue"
  type        = string
  default     = "prod"
}

variable "aws_region" {
  description = "Region principal AWS"
  type        = string
  default     = "us-east-1"
}

variable "account_id" {
  description = "AWS Account ID (para politicas KMS/S3 sin wildcards)"
  type        = string
  default     = "123456789012"
}

variable "vpc_cidr" {
  description = "CIDR principal de la VPC de 3 capas"
  type        = string
  default     = "10.0.0.0/16"
}

variable "availability_zones" {
  description = "Minimo 2 zonas de disponibilidad"
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "security_alert_email" {
  description = "Correo destino para alertas de seguridad (GuardDuty HIGH+ y CloudTrail Alarms)"
  type        = string
  default     = "soc@fleetsec.local"
}

variable "db_name" {
  description = "Nombre de la base de datos PostgreSQL"
  type        = string
  default     = "fleetsec_telemetry"
}

variable "db_username" {
  description = "Usuario maestro de RDS (password gestionado por Secrets Manager)"
  type        = string
  default     = "fleetsec_admin"
}

variable "db_rotation_lambda_arn" {
  description = "ARN de la funcion Lambda encargada de rotar el secreto RDS cada 30 dias"
  type        = string
  default     = "arn:aws:lambda:us-east-1:123456789012:function:fleetsec-rds-secret-rotator"
}

variable "allowed_countries" {
  description = "Codigos ISO-3166 permitidos en WAF Geo-Restriction"
  type        = list(string)
  default     = ["CO", "PE", "US"]
}

variable "vpn_exception_cidrs" {
  description = "IPs corporativas de salida VPN aprobadas como excepcion a la geo-restriccion"
  type        = list(string)
  default     = ["198.51.100.10/32"]
}

variable "tags" {
  description = "Etiquetas comunes para gobierno y cumplimiento"
  type        = map(string)
  default = {
    Project    = "FleetSec"
    Compliance = "Ley1581-ISO27001-CISv1.4"
    ManagedBy  = "Terraform"
  }
}
