# FleetSec S.A.S. — Programa Base de Ciberseguridad, DevSecOps, AWS Hardening e IR

> **Evaluación Técnica — Ingeniero de Ciberseguridad**  
> **Autor:** Julian Samper (`n24jsk@gmail.com`)  
> **Stack:** Node.js 20 · Express · SQLite (`sql.js`) · Docker · GitHub Actions · Terraform (AWS) · OWASP ZAP · Semgrep · Trivy · Checkov · Gitleaks · Sigma YAML  
> **Video de Sustentación (YouTube No listado, ≤ 10 min, cámara activa):** *[Insertar enlace de YouTube aquí tras la grabación — guion listo en [docs/video-script-10min.md](docs/video-script-10min.md)]*

---

## 1. Mapa de Entregables del Repositorio

| Entregable | Ruta Principal | Contenido Clave |
|---|---|---|
| **01 — Pipeline DevSecOps** | [.github/workflows/devsecops.yml](.github/workflows/devsecops.yml) | SAST (Semgrep + 3 reglas propias), SCA (Trivy FS CVSS ≥8.0/≥9.0 + SBOM CycloneDX), DAST autenticado (OWASP ZAP + Bearer JWT + Issue `security/medium`), Trivy Image (tag pinneado), Checkov, Gitleaks (pre-commit + CI) y Break-Glass (`CODEOWNERS` + Issue CRITICAL). |
| **02 — VAPT y Remediación** | [vapt/report/VAPT_Report_FleetSec.pdf](vapt/report/VAPT_Report_FleetSec.pdf) | Informe VAPT (Markdown/HTML/PDF), 12/12 remediaciones implementadas en [app/src/](app/src/) (V-01..V-10 + 2 Bonus V-11/V-12) verificadas con 13/13 tests duales en [app/test/security.test.js](app/test/security.test.js). |
| **03 — Hardening AWS IaC** | [terraform/modules/security-baseline/](terraform/modules/security-baseline/) | Módulo Terraform completo (IAM, S3 Object Lock COMPLIANCE, VPC 3 capas en 2 AZs, RDS Multi-AZ, 3 CMKs KMS, Secrets Manager 30d, CloudTrail + 4 Alarmas, Config 6 reglas, GuardDuty, SecurityHub FSBP/CIS v1.4, WAF v2 ALB+CloudFront). |
| **04 — Detección e IR** | [incident-response/](incident-response/) | IOCs enriquecidos + `threat-intel-set.txt` GuardDuty, 4 reglas Sigma YAML (3 obligatorias + bonus S3 bulk), Playbook AWS CLI + rollback, 8 técnicas MITRE ATT&CK v14, RCA, Plan P1/P2/P3 y Resumen Ejecutivo CEO (Ley 1581 / SIC 15 días hábiles). |
| **05 — Documentación y ADRs** | [docs/adr/](docs/adr/) | ADRs 001–003, diagramas de arquitectura, tabla de cumplimiento CIS/ISO/Ley 1581, Reporte de IA obligatorio y guion de sustentación. |
| **Bonus — Demo en 1 Comando** | [docker-compose.yml](docker-compose.yml) | Levanta la API endurecida (`:3000`) + OWASP Juice Shop (`:3001`, imagen pinneada). |

---

## 2. Instrucciones de Setup Rápido

### Opción A — Entorno completo con un comando (Docker Compose — Bonus +5%)
```bash
docker compose up -d --build
# API FleetSec endurecida: http://localhost:3000/health  |  OpenAPI: http://localhost:3000/openapi.json
# Laboratorio VAPT (OWASP Juice Shop): http://localhost:3001
```

### Opción B — Ejecución local (Node.js 20+) y suite de pruebas de seguridad
```bash
cd app
npm ci
npm test          # Ejecuta los 13 tests de seguridad y flujos legítimos (V-01..V-10 + V-11/V-12)
npm audit --omit=dev
```

### Validación de IaC Terraform y Checkov (sin cuenta AWS real)
```bash
cd terraform/envs/prod
terraform init -backend=false
terraform validate
terraform plan -refresh=false
checkov -d ../../
```

---

## 3. Arquitectura de Seguridad — Estado Actual vs. Estado Objetivo

> Documento completo con diagramas separados (As-Is, To-Be y Pipeline DevSecOps) y tabla comparativa por dominio en [docs/architecture/security-architecture.md](docs/architecture/security-architecture.md) y versión visual interactiva en [docs/architecture/security-architecture.html](docs/architecture/security-architecture.html).

```mermaid
flowchart LR
  subgraph ASIS["Estado Actual (Pre-Hardening / Escenario Incidente)"]
    U1["Internet / Tor 185.220.101.22"] --> IAM1["IAM sin MFA + Credenciales Estaticas"]
    IAM1 --> S31["S3 fleetpay-prod-drivers (45.7 GB expuestos)"]
    IAM1 --> ECS1["ECS sin restriccion ECR (docker.io/attacker/exfil:latest)"]
    ECS1 --> EGRESS1["Egress abierto (~49 GB a Tor + DNS Exfil)"]
    APP1["API sin Rate Limit / PII en Logs / Secretos en Codigo"] --> DB1["BD sin cifrado dedicado"]
  end

  subgraph TOBE["Estado Objetivo (Arquitectura FleetSec Hardened)"]
    U2["Usuarios CO/PE/US + VPN Allowlist"] --> CF["CloudFront + WAF v2 Edge (Geo + Rate Limit)"]
    CF --> ALB["ALB Publico (80/443) + WAF v2 Regional (SQLi/BadInputs/Common)"]
    ALB --> APP2["Subred App (2 AZs) - ECS Hardened + PII Sanitizer + IAM Least Priv"]
    APP2 --> RDS["Subred Data (NACLs 5432) - RDS Multi-AZ + CMK + SSL=1"]
    APP2 --> SM["Secrets Manager (Rotacion 30d + CMK RDS)"]
    APP2 --> S32["S3 Telemetria (SSE-KMS + Block Public + Glacier 180d)"]
    SEC["CloudTrail Multi-Region + Config (6 Rules) + GuardDuty + SecurityHub"] --> WORM["S3 Audit Logs (Object Lock COMPLIANCE)"]
    SEC --> SNS["SNS KMS -> Alertas SOC HIGH/CRIT"]
  end
```

---

## 4. Optimizaciones del Pipeline DevSecOps (≤ 15 min)

1. **Paralelización total de etapas independientes:** `unit-security-tests`, `sast-semgrep`, `sca-trivy-sbom`, `secrets-gitleaks`, `container-trivy` e `iac-terraform-checkov` se ejecutan simultáneamente (~4–6 min en paralelo), reduciendo el tiempo total a **~8–11 minutos** incluyendo OWASP ZAP DAST.
2. **Caché de dependencias y capas Docker:** `actions/setup-node` (`cache: npm`) y `docker/build-push-action` (`cache-from/to: type=gha`) evitan descargas repetitivas.
3. **Escaneo incremental y límites de tiempo explícitos:** `concurrency.cancel-in-progress: true`, `timeout-minutes` por job y `maxScanDurationInMins: 4` en el Active Scan de ZAP.

---

## 5. Tabla de Cumplimiento (CIS AWS v1.4 · ISO 27001:2022 · Ley 1581)

| # | Control Implementado | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 (Colombia) | Estado |
|---|---|---|---|---|---|
| 1 | Política contraseñas IAM (14 chars, 90d, 24 historial) | 1.8 / 1.9 | A.5.17 | Art. 4(g) Seguridad | **PASS** |
| 2 | Roles ECS mínimo privilegio (sin `*` ni `AdministratorAccess`) | 1.16 | A.5.15 / A.8.2 | Art. 4(f) Acceso restringido | **PASS** |
| 3 | Eliminación claves Root + MFA Root (auditado por Config) | 1.4 / 1.5 | A.5.17 / A.8.5 | Art. 17(d) | **PASS** |
| 4 | S3 Block Public Access cuenta y buckets | 2.1.5 | A.8.20 / A.5.15 | Art. 4(h) Confidencialidad | **PASS** |
| 5 | SSE-KMS con CMK dedicada por servicio (RDS/S3/ECS) + rotación anual | 2.1.1 / 3.8 | A.8.24 | Art. 4(g) / Art. 17(d) | **PASS** |
| 6 | Bucket de logs inmutable con Object Lock `COMPLIANCE` | 3.6 | A.8.15 | Decreto 1377 (trazabilidad) | **PASS** |
| 7 | VPC 3 capas en 2 AZs + NACLs restrictivos en subred `data` | 5.1 / 5.3 | A.8.22 | Art. 4(g) | **PASS** |
| 8 | Sin SG `0.0.0.0/0` en 22/3389 (solo 80/443 en ALB) | 5.2 | A.8.20 | Art. 4(g) | **PASS** |
| 9 | VPC Flow Logs hacia S3 inmutable + CloudWatch Logs KMS | 3.9 | A.8.15 / A.8.16 | Trazabilidad incidentes | **PASS** |
| 10 | RDS Multi-AZ cifrado CMK, privado, backups 7d, `force_ssl=1`, `log_connections=1` | 2.3.1 / 2.3.2 | A.8.13 / A.8.24 | Art. 4(g) | **PASS** |
| 11 | Secrets Manager rotación 30d + acceso por IAM Role | 1.14 | A.5.17 / A.8.24 | Art. 17(d) | **PASS** |
| 12 | CloudTrail multi-región + validación + 4 Alarmas CIS | 3.1–3.2 / 4.3–4.10 | A.8.15 / A.8.16 | Notificación SIC (15 días) | **PASS** |
| 13 | AWS Config (6 reglas) + GuardDuty (S3/Malware) + SecurityHub (FSBP/CIS v1.4) | 3.5 / 4.x | A.5.36 / A.8.16 | Responsabilidad demostrada | **PASS** |
| 14 | WAF v2 CloudFront + ALB (SQLi, KnownBadInputs, Rate Limit 1000/5m, Geo CO/PE/US) | N/A (FSBP) | A.8.20 / A.8.26 | Prevención intrusiones | **PASS** |

---

## 6. Decisiones Arquitectónicas Clave (ADRs)

- [ADR-001: Pipeline DevSecOps Paralelo y Procedimiento Break-Glass](docs/adr/001-devsecops-pipeline-and-break-glass.md)
- [ADR-002: Aislamiento KMS por Servicio, S3 Object Lock y Tuning WAF v2](docs/adr/002-aws-zero-trust-and-kms-isolation.md)
- [ADR-003: Sanitización Centralizada de PII (Ley 1581) y Gestión de Secretos](docs/adr/003-pii-sanitization-and-secrets-management.md)

---

## 7. Reporte de IA (Obligatorio)

### 7.1 Herramientas y tareas específicas donde se aplicó IA
- **Asistente de ingeniería basado en LLM (Antigravity / Gemini en T3 Code):**
  - Generación inicial de estructura boilerplate para la API Express (`app/src/`), especificación `openapi.yaml` y batería de pruebas unitarias `node:test`.
  - Redacción asistida de bloques repetitivos HCL en el módulo Terraform (`terraform/modules/security-baseline/`) y borradores iniciales de las 4 reglas Sigma YAML.
  - Maquetación HTML/CSS para la compilación del informe VAPT a PDF (`vapt/report/VAPT_Report_FleetSec.pdf`) y verificación cruzada de mapeos CIS AWS v1.4 / MITRE ATT&CK v14.

### 7.2 Error de seguridad generado por la IA y cómo fue detectado y corregido
- **Error detectado:** Al generar inicialmente `app/package.json`, el modelo fijó versiones desactualizadas de dependencias basadas en su conocimiento previo (`express@4.21.2`, `fast-xml-parser@4.5.1`, `js-yaml@4.1.0`, `zod@3.24.1`).
- **Detección por criterio técnico:** Antes de aceptar el código, ejecuté `npm audit --omit=dev` como control obligatorio de SCA. La auditoría reveló **7 vulnerabilidades reales (1 CRITICAL, 5 HIGH, 1 MODERATE)**, incluyendo un bypass crítico de límites de expansión de entidades en `fast-xml-parser` (`GHSA-m7jm-9gc2-mpf2` / `CVE-2026-26278`) que habría anulado parcialmente la mitigación de V-04 (XXE/DoS) y fallado nuestro propio gate Trivy.
- **Corrección:** Se actualizaron todas las dependencias a versiones parcheadas verificadas, logrando `0 vulnerabilities` en `npm audit --omit=dev` y `13/13` tests aprobados. Adicionalmente, en Threat Intelligence se verificó en vivo la IP `185.220.101.22`, documentando la discrepancia entre el ASN de la alerta (`AS 213151`) y el ASN activo en BGP/RIPE (`AS 60729`).

### 7.3 Qué tareas de ciberseguridad no delegaría a IA sin supervisión y por qué
No delegaría sin supervisión humana tres actividades críticas: **(1) contención en vivo sobre producción durante un incidente activo**, porque un comando mal parametrizado (como modificar un Security Group o política IAM errónea) puede causar indisponibilidad masiva o destruir evidencia volátil; **(2) aprobación de excepciones de riesgo, Break-Glass y clasificación de hallazgos regulatorios (Ley 1581 / notificación a la SIC)**, ya que conllevan responsabilidad legal y contexto de negocio que un modelo no posee; y **(3) validación final de políticas IAM, KMS y firmas criptográficas**, donde un wildcard o algoritmo mal configurado introduce brechas silenciosas. La IA acelera la ingeniería, pero el criterio y la rendición de cuentas son indelegables.

---

## 8. Desafíos y Próximos Pasos

### Desafíos Encontrados
- **Dependencias con CVEs recientes (2025–2026):** Exigió auditoría activa (`npm audit`) y actualización inmediata para cumplir el gate estricto de CVSSv3 ≥ 8.0/9.0.
- **Balance entre seguridad estricta y operación real de telemetría:** En WAF v2 (`AWSManagedRulesCommonRuleSet`) y geo-restricción (`CO/PE/US`), bloquear ciegamente afectaría lotes GPS grandes y usuarios con VPN; se resolvió con `COUNT` acotado de 14 días e IP Set de excepciones corporativas.
- **Validación offline sin cuenta AWS real:** Se diseñó `terraform/envs/prod/main.tf` con parámetros mock seguros y ejecución automatizada de `terraform validate`, `terraform plan` y `checkov` dentro de GitHub Actions.

### Próximos Pasos (Roadmap 30–90 días)
1. **Crear el repositorio remoto en GitHub (`n24jsk@gmail.com`)** y habilitar Branch Protection en `main` con 2 aprobaciones de `CODEOWNERS` para activar el pipeline en vivo y guardar las evidencias de CI.
2. **Desplegar AWS IAM Identity Center (SSO) + MFA hardware** y eliminar completamente usuarios IAM estáticos.
3. **Integrar las 4 reglas Sigma YAML** en el SIEM / OpenSearch / EventBridge con playbooks SOAR automatizados para reducir el MTTR de 2 horas a < 5 minutos.
4. **Habilitar firma de imágenes (Cosign/AWS Signer)** y políticas de admisión estrictas para que ECS únicamente ejecute imágenes firmadas desde ECR privado.
