# ==============================================================================
# VPC - 3 Capas (public / app / data) en >= 2 AZs
# NACLs restrictivos en subred data, VPC Flow Logs -> S3 + CloudWatch
# Security Groups estrictos: 0.0.0.0/0 SOLO en 80/443 del ALB (nunca 22 ni 3389)
# ==============================================================================

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = merge(var.tags, { Name = "${var.project_name}-${var.environment}-vpc" })
}

# Restringir el Default Security Group (CIS 5.3)
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
  tags   = merge(var.tags, { Name = "${var.project_name}-${var.environment}-default-sg-restricted" })
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
  tags   = merge(var.tags, { Name = "${var.project_name}-${var.environment}-igw" })
}

# Subredes Publicas (ALB / NAT) - 2 AZs
resource "aws_subnet" "public" {
  count                   = length(var.availability_zones)
  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index + 1)
  availability_zone       = var.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = merge(var.tags, {
    Name = "${var.project_name}-${var.environment}-public-${var.availability_zones[count.index]}"
    Tier = "public"
  })
}

# Subredes Aplicacion (ECS) - 2 AZs
resource "aws_subnet" "app" {
  count             = length(var.availability_zones)
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 11)
  availability_zone = var.availability_zones[count.index]

  tags = merge(var.tags, {
    Name = "${var.project_name}-${var.environment}-app-${var.availability_zones[count.index]}"
    Tier = "app"
  })
}

# Subredes Datos (RDS Multi-AZ) - 2 AZs
resource "aws_subnet" "data" {
  count             = length(var.availability_zones)
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 21)
  availability_zone = var.availability_zones[count.index]

  tags = merge(var.tags, {
    Name = "${var.project_name}-${var.environment}-data-${var.availability_zones[count.index]}"
    Tier = "data"
  })
}

# NACL restrictivo en subredes de datos (solo PostgreSQL 5432 desde subredes app)
resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.data[*].id

  tags = merge(var.tags, { Name = "${var.project_name}-${var.environment}-nacl-data" })
}

resource "aws_network_acl_rule" "data_ingress_app" {
  count          = length(var.availability_zones)
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + (count.index * 10)
  egress         = false
  protocol       = "6" # TCP
  rule_action    = "allow"
  cidr_block     = aws_subnet.app[count.index].cidr_block
  from_port      = 5432
  to_port        = 5432
}

resource "aws_network_acl_rule" "data_egress_app_ephemeral" {
  count          = length(var.availability_zones)
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + (count.index * 10)
  egress         = true
  protocol       = "6" # TCP
  rule_action    = "allow"
  cidr_block     = aws_subnet.app[count.index].cidr_block
  from_port      = 1024
  to_port        = 65535
}

# Security Group ALB (UNICO SG con 0.0.0.0/0 restringido a 80 y 443)
resource "aws_security_group" "alb" {
  name        = "${var.project_name}-${var.environment}-sg-alb"
  description = "ALB publico: solo HTTP(80->443 redirect) y HTTPS(443)"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS desde Internet/CloudFront"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTP para redireccion forzada a HTTPS"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description     = "Salida restringida hacia capa de aplicacion ECS"
    from_port       = 3000
    to_port         = 3000
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }

  tags = merge(var.tags, { Name = "${var.project_name}-${var.environment}-sg-alb" })
}

# Security Group Capa App (ECS)
resource "aws_security_group" "app" {
  name        = "${var.project_name}-${var.environment}-sg-app"
  description = "Capa de aplicacion ECS: recibe trafico solo desde ALB"
  vpc_id      = aws_vpc.main.id

  egress {
    description = "Salida HTTPS hacia endpoints AWS/integraciones aprobadas"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(var.tags, { Name = "${var.project_name}-${var.environment}-sg-app" })
}

resource "aws_security_group_rule" "app_ingress_from_alb" {
  type                     = "ingress"
  description              = "Solo trafico desde ALB hacia puerto 3000"
  from_port                = 3000
  to_port                  = 3000
  protocol                 = "tcp"
  security_group_id        = aws_security_group.app.id
  source_security_group_id = aws_security_group.alb.id
}

resource "aws_security_group_rule" "app_egress_to_rds" {
  type                     = "egress"
  description              = "Conexion PostgreSQL hacia RDS"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.app.id
  source_security_group_id = aws_security_group.rds.id
}

# Security Group Capa Datos (RDS)
resource "aws_security_group" "rds" {
  name        = "${var.project_name}-${var.environment}-sg-rds"
  description = "Capa de datos RDS: recibe trafico exclusivamente desde ECS app"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "PostgreSQL solo desde SG de aplicacion"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }

  tags = merge(var.tags, { Name = "${var.project_name}-${var.environment}-sg-rds" })
}

# VPC Flow Logs -> CloudWatch Logs + S3 Audit Bucket
resource "aws_cloudwatch_log_group" "vpc_flow_logs" {
  name              = "/aws/vpc/${var.project_name}-${var.environment}-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.cmk["s3"].arn
  tags              = var.tags
}

data "aws_iam_policy_document" "flow_logs_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "vpc_flow_logs" {
  name               = "${var.project_name}-${var.environment}-vpc-flow-logs-role"
  assume_role_policy = data.aws_iam_policy_document.flow_logs_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "flow_logs_cw" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams"
    ]
    resources = ["${aws_cloudwatch_log_group.vpc_flow_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "vpc_flow_logs" {
  name   = "${var.project_name}-${var.environment}-vpc-flow-logs-policy"
  role   = aws_iam_role.vpc_flow_logs.id
  policy = data.aws_iam_policy_document.flow_logs_cw.json
}

resource "aws_flow_log" "to_cloudwatch" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs.arn
  iam_role_arn         = aws_iam_role.vpc_flow_logs.arn
  tags                 = var.tags
}

resource "aws_flow_log" "to_s3" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "${aws_s3_bucket.audit_logs.arn}/vpc-flow-logs/"
  tags                 = var.tags
}
