# Módulo Terraform: `security-baseline` (FleetSec S.A.S.)

Módulo IaC que implementa la línea base de seguridad en AWS para la plataforma de telemetría de flotas (+60,000 vehículos) bajo cumplimiento de **CIS AWS Foundations Benchmark v1.4**, **ISO/IEC 27001:2022** y **Ley 1581 de 2012 (Colombia)**.

## Justificación WAF v2 — `AWSManagedRulesCommonRuleSet` (COUNT vs BLOCK)

| Regla dentro de `CommonRuleSet` | Modo | Justificación Técnica |
|---|---|---|
| `NoUserAgent_HEADER`, `UserAgent_BadBots_HEADER`, `EC2MetaDataSSRF_*`, `LFI_*`, `RFI_*`, `XSS_*` | **BLOCK** | Bloqueo inmediato de vectores críticos (SSRF a IMDS, LFI/Path Traversal, XSS, bots maliciosos) con tasa de falsos positivos cercana a cero en API REST JSON. |
| `SizeRestrictions_BODY` | **COUNT** *(tuning 14 días)* | Los lotes de telemetría GPS (`/api/v1/telemetry/import-xml`) enviados por gateways vehiculares pueden superar 8 KB por petición; se monitorea en `COUNT` para definir el límite exacto antes de pasar a `BLOCK`. |
| `GenericRFI_BODY` | **COUNT** *(tuning 14 días)* | Campos de webhooks o direcciones con cadenas `http://`/`https://` en metadatos de integración pueden disparar falsos positivos; se valida en `COUNT` mientras el backend aplica lista blanca estricta (V-03). |

## Geo-Restricción (`CO`, `PE`, `US`) — Impacto en Usuarios VPN y Estrategia de Excepciones

- **Impacto identificado:** Operadores, ingenieros o clientes corporativos que utilicen VPN comerciales o corporativas con nodos de salida en Europa o Asia serán bloqueados por la regla `GeoRestrictionExceptApprovedVPN` (HTTP 403).
- **Estrategia de excepciones:**
  1. **IP Set corporativo dedicado (`vpn_exception_cidrs`):** Las IPs estáticas de egress de la VPN corporativa de FleetSec y gateways autorizados se registran en `aws_wafv2_ip_set.vpn_exceptions_*` con evaluación `AND NOT` para permitir acceso sin relajar la geo-restricción global.
  2. **Proceso de excepción temporal:** Solicitud vía ticket con aprobación de Ciberseguridad (máx. 15 días de vigencia, revisión mensual automatizada).
  3. **Zero Trust a futuro:** Migrar acceso administrativo a AWS Client VPN / Tailscale con identidad federada + mTLS.

## Tabla de Cumplimiento (CIS AWS v1.4 · ISO 27001:2022 · Ley 1581)

| # | Control Implementado | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 (Colombia) | Estado |
|---|---|---|---|---|---|
| 1 | Política de contraseñas IAM (14 chars, 90d, 24 historial) | 1.8 / 1.9 | A.5.17 | Art. 4(g) Seguridad | **PASS** |
| 2 | Roles ECS con mínimo privilegio (sin `*` ni `AdministratorAccess`) | 1.16 | A.5.15 / A.8.2 | Art. 4(f) Acceso restringido | **PASS** |
| 3 | Eliminación de claves Root + MFA Root (auditado por Config) | 1.4 / 1.5 | A.5.17 / A.8.5 | Art. 17(d) Seguridad | **PASS** *(auditoría Config; acción manual en cuenta root)* |
| 4 | S3 Block Public Access a nivel de cuenta y bucket | 2.1.5 | A.8.20 / A.5.15 | Art. 4(h) Confidencialidad | **PASS** |
| 5 | Cifrado SSE-KMS con CMK dedicada por servicio + rotación anual | 2.1.1 / 3.8 | A.8.24 | Art. 4(g) / Art. 17(d) | **PASS** |
| 6 | Bucket de logs inmutable con S3 Object Lock (`COMPLIANCE`) | 3.6 | A.8.15 | Decreto 1377 (trazabilidad) | **PASS** |
| 7 | VPC 3 capas (public/app/data) en 2 AZs + NACLs restrictivos en `data` | 5.1 / 5.3 | A.8.22 | Art. 4(g) Seguridad | **PASS** |
| 8 | Sin Security Groups con `0.0.0.0/0` en puertos 22/3389 (solo 80/443 ALB) | 5.2 | A.8.20 | Art. 4(g) Seguridad | **PASS** |
| 9 | VPC Flow Logs hacia S3 inmutable + CloudWatch Logs cifrado | 3.9 | A.8.15 / A.8.16 | Trazabilidad incidentes | **PASS** |
| 10 | RDS Multi-AZ cifrado CMK, privado, backups 7d, `force_ssl=1`, `log_connections=1` | 2.3.1 / 2.3.2 | A.8.13 / A.8.24 | Art. 4(g) / Disponibilidad | **PASS** |
| 11 | Secrets Manager con rotación automática de 30 días + acceso IAM Role | 1.14 | A.5.17 / A.8.24 | Art. 17(d) | **PASS** |
| 12 | CloudTrail multi-región + validación de integridad + 4 Alarmas CIS | 3.1 / 3.2 / 4.3-4.10 | A.8.15 / A.8.16 | Notificación incidentes SIC | **PASS** |
| 13 | AWS Config + 6 Managed Rules + GuardDuty (S3/Malware) + SecurityHub (FSBP/CIS) | 3.5 / 4.x | A.5.36 / A.8.16 | Principio de responsabilidad demostrada | **PASS** |
| 14 | WAF v2 en CloudFront y ALB (SQLi, KnownBadInputs, Rate Limit 1000/5m, Geo) | N/A (FSBP WAF) | A.8.20 / A.8.26 | Prevención acceso no autorizado | **PASS** |
