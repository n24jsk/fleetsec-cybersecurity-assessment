# Arquitectura de Seguridad — Estado Actual (As-Is) vs. Estado Objetivo (To-Be)

**Organización:** FleetSec S.A.S. (Telemetría de Flotas — +60,000 vehículos)  
**Estándares de referencia:** CIS AWS Foundations Benchmark v1.4 · ISO/IEC 27001:2022 · Ley 1581 de 2012 (Colombia) · AWS Well-Architected Security Pillar  
**Versión visual interactiva (navegador):** [security-architecture.html](security-architecture.html)

---

## 1. Arquitectura Actual — Estado As-Is (Pre-Hardening / Escenario de Brecha)

Representa el estado inicial identificado al recibir la alerta de Threat Intelligence y el incidente activo `T+00:00 → T+02:00`:

```mermaid
flowchart TB
  ATK["Atacante Externo<br/>Tor Exit Node 185.220.101.22"] -->|"T+00:00 Login consola sin MFA<br/>Credenciales filtradas"| IAM["IAM sin MFA ni Permission Boundaries<br/>Usuario svc-monitoring"]
  IAM -->|"T+00:15 CreateLoginProfile<br/>T+00:22 Attach AdministratorAccess"| PRIV["Escalacion Total<br/>AdministratorAccess"]

  PRIV -->|"T+00:35 387x s3:GetObject (45.7 GB)"| S3["S3 fleetpay-prod-drivers<br/>Sin restriccion VPC Endpoint"]
  PRIV -->|"T+00:58 12x kms:Decrypt"| KMS["CMK Compartida prod-data-key<br/>Politica amplia"]
  PRIV -->|"T+01:40 RegisterTaskDefinition"| ECS["ECS Produccion<br/>Permite docker.io/attacker/exfil:latest"]
  PRIV -.->|"T+01:45 DeleteTrail (BLOQUEADO por SCP)"| CT["CloudTrail<br/>Unico control efectivo"]

  EC2["EC2 Comprometida i-0abc1234def56789<br/>10.0.2.45 (Egress abierto)"] -->|"T+01:10 ~49 GB TCP/443 (38 min)"| ATK
  EC2 -->|"T+01:50 DNS Data Exfiltration"| ATK

  APP["API Telemetria Pre-Hardening<br/>SQLi · JWT alg:none · SSRF · XXE<br/>Sin Rate Limit · PII en Logs · Secretos Hardcoded"] --> DB["Base de Datos<br/>Sin cifrado dedicado / SSL opcional"]
```

### Debilidades Críticas del Estado Actual
1. **Identidad y Acceso:** Credenciales IAM estáticas de larga duración sin MFA; cuentas de servicio con capacidad de recibir `CreateLoginProfile` y `AdministratorAccess`.
2. **Perímetro y Red:** Sin WAF v2 ni geo-restricción; tráfico saliente (`egress`) irrestricto permitiendo ~49 GB hacia un nodo de salida Tor y túnel DNS.
3. **Aplicación y Datos:** API expuesta a OWASP Top 10 (V-01..V-10), logs registrando PII de conductores en texto plano (incumplimiento Ley 1581) y secretos embebidos en código.
4. **Detección y Respuesta:** Tiempo medio de detección/respuesta (MTTR) de 2 horas sin alertas automatizadas en tiempo real ni bucket WORM formalizado.

---

## 2. Arquitectura Propuesta — Estado Objetivo To-Be (FleetSec Hardened)

Implementada como código en [terraform/modules/security-baseline/](../../terraform/modules/security-baseline/) y en la aplicación endurecida [app/](../../app/):

```mermaid
flowchart TB
  USR["Conductores y Operadores<br/>Paises permitidos: CO · PE · US<br/>+ IP Set VPN Corporativa"] --> CF["Amazon CloudFront<br/>WAF v2 Edge (Geo + Rate Limit 1000/5m + SQLi + BadInputs)"]
  CF --> ALB["Application Load Balancer (Subred Publica - 2 AZs)<br/>WAF v2 Regional + Unico SG con 80/443"]

  subgraph VPC["VPC FleetSec 10.0.0.0/16 (3 Capas x 2 AZs: us-east-1a / us-east-1b)"]
    subgraph PUB["Capa Publica (10.0.1.0/24 · 10.0.2.0/24)"]
      ALB
    end

    subgraph APP_TIER["Capa Aplicacion (10.0.11.0/24 · 10.0.12.0/24)"]
      ECS["ECS Fargate — fleetsec-telemetry-api<br/>Imagen pinneada multi-stage · Usuario no-root<br/>Helmet · Zod · SQL Parametrizado · JWT HS256 · PII Sanitizer"]
    end

    subgraph DATA_TIER["Capa Datos (10.0.21.0/24 · 10.0.22.0/24) + NACL Restrictivo TCP/5432"]
      RDS["RDS PostgreSQL 16 Multi-AZ<br/>Privado · CMK RDS · Backups 7d<br/>rds.force_ssl=1 · log_connections=1"]
    end
  end

  ALB -->|"TCP/3000 solo desde SG ALB"| ECS
  ECS -->|"TCP/5432 solo desde SG App"| RDS
  ECS -->|"IAM Role Minimo Privilegio"| SM["AWS Secrets Manager<br/>Rotacion automatica 30d + CMK RDS"]
  ECS -->|"IAM Role Scoped /telemetry/*"| S3DATA["S3 Telemetria<br/>Block Public · SSE-KMS (CMK S3) · Versionado · Glacier 180d"]

  subgraph KMS_BLK["Aislamiento Criptografico (Rotacion Anual · Sin Principal *)"]
    K1["CMK RDS"]
    K2["CMK S3"]
    K3["CMK ECS"]
  end

  subgraph SEC_MON["Monitoreo Continuo, Cumplimiento e Inmutabilidad Forense"]
    CT2["CloudTrail Multi-Region + Log Validation<br/>4 Metric Filters & Alarms (Root · IAM · SG · KMS)"]
    CFG["AWS Config Recorder<br/>6 Managed Rules CIS/FSBP"]
    GD["GuardDuty (S3 + Malware + Threat Intel Set)"]
    SH["SecurityHub (FSBP + CIS AWS v1.4 >= 80%)"]
    FLOW["VPC Flow Logs (ALL)"]
    WORM["S3 Audit Logs<br/>Object Lock COMPLIANCE (365d WORM) + SSE-KMS"]
    SNS["SNS Topic Cifrado KMS<br/>Alertas SOC HIGH / CRITICAL"]
  end

  CT2 --> WORM
  FLOW --> WORM
  CFG --> WORM
  CT2 --> SNS
  GD --> SNS
```

---

## 3. Arquitectura del Pipeline DevSecOps (CI/CD + Break-Glass)

Implementada en [.github/workflows/devsecops.yml](../../.github/workflows/devsecops.yml) (ejecución verificada en **~2m 20s**):

```mermaid
flowchart LR
  DEV["Commit Local<br/>Gitleaks Pre-Commit Hook"] --> GH["Push / PR a main<br/>GitHub Actions"]
  GH --> T1["App Unit & Security Tests<br/>13/13 PASS (13s)"]
  GH --> T2["SAST Semgrep<br/>+ 3 Reglas Propias (16s)"]
  GH --> T3["SCA Trivy FS<br/>CVSS >=8.0 / >=9.0 + SBOM CycloneDX (29s)"]
  GH --> T4["Secrets Gitleaks CI<br/>Nunca omitible (8s)"]
  GH --> T5["Container Hardening<br/>Tag Pinneado + Trivy Image 0 CRIT (1m5s)"]
  GH --> T6["IaC Terraform + Checkov<br/>Validate · Plan · SG 22/3389 Block (38s)"]
  T1 --> T7["DAST Autenticado OWASP ZAP<br/>Bearer JWT · OpenAPI 10 URLs (2m6s)"]
  T7 -->|"MEDIUM"| ISS["Issue Automatico<br/>label: security/medium"]
  BG["Break-Glass workflow_dispatch<br/>2 CODEOWNERS"] --> ISSC["Issue CRITICAL Automatico<br/>+ audit-log.md"]
```

---

## 4. Comparativa Detallada As-Is vs. To-Be

| Dominio | Estado Actual (As-Is) | Estado Objetivo (To-Be) | Control / Evidencia |
|---|---|---|---|
| **Identidad (IAM)** | Credenciales estáticas sin MFA; `svc-monitoring` escalado a `AdministratorAccess`. | Política contraseñas 14 chars / 90d / 24 historial; roles ECS con mínimo privilegio sin `*`; auditoría Root MFA. | [iam.tf](../../terraform/modules/security-baseline/iam.tf) · [monitoring.tf](../../terraform/modules/security-baseline/monitoring.tf) |
| **Perímetro (WAF)** | Sin WAF ni geo-restricción; acceso desde nodos Tor (`185.220.101.22`). | WAF v2 en CloudFront + ALB (`SQLi`, `KnownBadInputs`, `CommonRuleSet`), Rate Limit 1,000/5m en login, Geo `CO/PE/US` + excepción VPN. | [waf.tf](../../terraform/modules/security-baseline/waf.tf) |
| **Red (VPC)** | Egress abierto (~49 GB a Tor + DNS exfil); segmentación insuficiente. | VPC 3 capas (`public`/`app`/`data`) en 2 AZs, NACLs restrictivos TCP/5432 en `data`, Flow Logs S3+CW, sin SG `0.0.0.0/0` en 22/3389. | [vpc.tf](../../terraform/modules/security-baseline/vpc.tf) |
| **Criptografía y Secretos** | CMK compartida (`prod-data-key`); secretos hardcoded en código (V-10). | 3 CMKs dedicadas (`rds`/`s3`/`ecs`) con rotación anual sin `Principal *`; Secrets Manager con rotación 30d; Gitleaks pre-commit + CI. | [kms.tf](../../terraform/modules/security-baseline/kms.tf) · [secrets.tf](../../terraform/modules/security-baseline/secrets.tf) |
| **Datos y PII (Ley 1581)** | Logs exponiendo PII en texto plano (V-08); bucket S3 sin inmutabilidad. | Sanitizador PII en todos los niveles de log (`DEBUG`–`ERROR`), RDS Multi-AZ cifrado `ssl=1`, S3 SSE-KMS + Glacier 180d + Object Lock `COMPLIANCE`. | [app/src/logger.js](../../app/src/logger.js) · [s3.tf](../../terraform/modules/security-baseline/s3.tf) · [rds.tf](../../terraform/modules/security-baseline/rds.tf) |
| **Detección e IR** | Detección tardía (T+02:00) sin automatización ni playbooks. | CloudTrail + 4 Alarmas CIS, Config (6 reglas), GuardDuty (S3/Malware/TI Set), SecurityHub (FSBP+CIS v1.4), 4 reglas Sigma y Playbook CLI + Rollback. | [incident-response/](../../incident-response/) |
