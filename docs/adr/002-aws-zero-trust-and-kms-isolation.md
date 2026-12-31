# ADR-002: Aislamiento de Claves KMS por Servicio, S3 Object Lock y Tuning WAF v2

- **Estado:** Aceptado
- **Fecha:** 2026-12-30
- **Autor:** Julian Samper (`n24jsk@gmail.com`)

## Contexto
Durante el incidente simulado (T+00:58), el abuso de `AdministratorAccess` permitió ejecutar `kms:Decrypt` sobre una CMK compartida (`prod-data-key`) y exfiltrar `45.7 GB` de PII de conductores, seguido de un intento de borrado de CloudTrail (`T+01:45`).

## Decisión
1. **CMKs dedicadas por servicio (`rds`, `s3`, `ecs`)** con rotación anual y políticas sin `Principal AWS "*"`, limitando el radio de impacto si un rol de aplicación es comprometido.
2. **S3 Object Lock en modo `COMPLIANCE`** (365 días) en el bucket de auditoría para garantizar preservación forense inmutable (WORM) incluso frente a un atacante con privilegios administrativos.
3. **VPC de 3 capas en ≥ 2 AZs** con NACLs restrictivos en la subred `data` (solo TCP/5432 desde subredes `app`) y cero Security Groups con `0.0.0.0/0` salvo puertos `80/443` en ALB.
4. **WAF v2 en ALB y CloudFront** con `SQLi` y `KnownBadInputs` en `BLOCK`, `CommonRuleSet` con `SizeRestrictions_BODY` y `GenericRFI_BODY` en `COUNT` durante tuning de 14 días (evitando falsos positivos en lotes XML/JSON de telemetría GPS), rate limit de `1,000 req / 5 min` en `/api/v1/auth/login` y geo-restricción `CO/PE/US` con IP Set dedicado para excepciones de VPN corporativa.

## Consecuencias
- Incremento marginal de costo por 3 CMKs (~$3 USD/mes) a cambio de segmentación criptográfica real y cumplimiento de CIS AWS v1.4, ISO 27001:2022 y Ley 1581.
