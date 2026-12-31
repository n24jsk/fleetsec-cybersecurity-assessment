# Análisis de Causa Raíz (RCA) y Plan de Remediación Post-Incidente

## 1. Vector Inicial (Hipótesis Justificada)
El proveedor de threat intelligence alertó hace 48 horas sobre credenciales AWS posiblemente comprometidas. Al correlacionar esa alerta con la línea de tiempo (`T+00:00` login en consola desde Tor) y los hallazgos técnicos del entorno FleetSec (V-10 credenciales embebidas / V-03 SSRF sobre IMDSv1), la hipótesis primaria con mayor evidencia es:
- **Exposición de credenciales IAM de larga duración** (commit accidental en repositorio, artefacto CI o bucket público) pertenecientes a una identidad con permisos excesivos (`iam:CreateLoginProfile`, `iam:AttachUserPolicy`), **sin MFA obligatorio** y **sin restricción geográfica/IP**.

## 2. Attack Path Completo (`T+00:00` → `T+02:00`)
```text
[T+00:00] Login inicial con credenciales filtradas desde Tor (185.220.101.22)
    ↓ (Sin MFA, sin bloqueo Tor/Geo)
[T+00:15] Persistencia: iam:CreateLoginProfile sobre cuenta de servicio svc-monitoring
    ↓ (Permisos IAM demasiado amplios, sin Permission Boundary)
[T+00:22] Escalación: iam:AttachUserPolicy -> AdministratorAccess en svc-monitoring
    ↓ (Sin respuesta automatizada ante alarma IAM)
[T+00:35] Colección: 387 x s3:GetObject en 8 min (45.7 GB de fleetpay-prod-drivers)
    ↓ (Acceso S3 sin restricción de VPC Endpoint)
[T+00:58] Descifrado: 12 x kms:Decrypt sobre CMK prod-data-key
    ↓ (Key policy KMS heredando acceso de AdministratorAccess)
[T+01:10] Exfiltración masiva: 10.0.2.45:39201 -> 185.220.101.22:443 (~49 GB en 38 min)
    ↓ (Egress sin filtrado en subred app / sin bloqueo Tor)
[T+01:40] Persistencia en contenedores: ecs:RegisterTaskDefinition (docker.io/attacker/exfil:latest)
    ↓ (Sin restricción de registro ECR privado)
[T+01:45] Evasión (BLOQUEADA): cloudtrail:DeleteTrail denegado por SCP existente
    ↓
[T+01:50] Canal secundario: Trojan:EC2/DNSDataExfiltration en i-0abc1234def56789
    ↓
[T+02:00] Alerta recibida por Ingeniería de Ciberseguridad — Inicio de contención
```

## 3. Por Qué Fallaron los Controles Existentes (y Qué Sí Funcionó)
- **Controles que fallaron o estaban ausentes:**
  1. **Identidad sin MFA y credenciales estáticas:** Permitió login directo desde Tor (`T+00:00`).
  2. **Exceso de privilegios IAM:** Una identidad pudo crear login profile y adjuntar `AdministratorAccess` (`T+00:15–T+00:22`).
  3. **Ausencia de detección y respuesta en tiempo real:** Transcurrieron **2 horas** entre la primera alerta de GuardDuty (`T+00:00`) y la atención humana (`T+02:00`).
  4. **Egress irrestricto y falta de restricción de registro de imágenes:** Permitió salida de `~49 GB` a Tor y registro de imágenes de Docker Hub en producción.
- **Control que SÍ funcionó:**
  - La **Service Control Policy (SCP)** bloqueó `cloudtrail:DeleteTrail` en `T+01:45`, preservando el rastro forense de toda la intrusión.

## 4. Plan de Remediación Post-Incidente (P1 / P2 / P3)

| Prioridad | Horizonte | Acción de Remediación | Esfuerzo Estimado | Área Responsable |
|---|---|---|---|---|
| **P1 (Crítica)** | 0 – 72 h | Ejecutar Playbook de contención completo (`svc-monitoring`, aislamiento `i-0abc1234def56789`, revocación task definition ECS, preservación forense S3 Object Lock). | 8 h | Ciberseguridad / Cloud Ops |
| **P1 (Crítica)** | 0 – 72 h | Rotar el 100% de llaves IAM, secretos RDS y claves JWT; activar MFA obligatorio en todas las identidades humanas y eliminar claves de cuenta Root. | 12 h | Cloud Ops / Ciberseguridad |
| **P1 (Crítica)** | 0 – 15 días hábiles | Evaluar alcance exacto de los `45.7 GB` de `fleetpay-prod-drivers` y radicar notificación formal ante la **SIC** (Ley 1581 de 2012) y comunicación a titulares afectados. | 16 h | Legal / DPO / Dirección |
| **P2 (Alta)** | 1 – 4 semanas | Desplegar módulo Terraform `security-baseline` (VPC 3 capas, CMKs por servicio sin `*`, RDS privado, Secrets Manager 30d, CloudTrail Alarms, GuardDuty SNS HIGH+, WAF v2). | 40 h | Plataforma / DevSecOps |
| **P2 (Alta)** | 1 – 4 semanas | Desplegar las 4 reglas Sigma YAML en SIEM/EventBridge con alertamiento 24/7 (PagerDuty/SNS) y restringir ECS únicamente a imágenes firmadas en ECR privado. | 24 h | SOC / Ciberseguridad |
| **P2 (Alta)** | 1 – 4 semanas | Activar pipeline DevSecOps completo (Gitleaks pre-commit/CI, Semgrep, Trivy, Checkov, OWASP ZAP) para impedir credenciales embebidas y regresiones. | 16 h | DevSecOps / Ingeniería |
| **P3 (Media)** | 1 – 3 meses | Implementar AWS IAM Identity Center (SSO) con sesiones efímeras, AWS Network Firewall / DNS Firewall para egress filtering y simulacros trimestrales de respuesta a incidentes (Tabletop Exercises). | 60 h | Ciberseguridad / Arquitectura |
| **P3 (Media)** | 1 – 3 meses | Formalizar SGSI **ISO/IEC 27001:2022** y auditoría externa de cumplimiento Ley 1581 sobre todos los repositorios de PII. | 80 h | GRC / Legal / Ciberseguridad |
