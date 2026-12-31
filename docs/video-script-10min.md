# Guion de Video de Sustentación (Máximo 10 minutos — Cámara Activa Obligatoria)

> **Recordatorio obligatorio del enunciado:** Video en YouTube **No listado**, máximo **10 minutos**, **rostro del candidato visible con cámara activa durante toda la grabación**.

---

## Bloque 1 — Introducción y Arquitectura de Seguridad General (`0:00 – 2:15`)
- **Qué mostrar en pantalla:** `README.md` (diagrama Mermaid Estado Actual vs Objetivo) y `terraform/modules/security-baseline/`.
- **Puntos clave a explicar:**
  - Escenario FleetSec S.A.S.: +60,000 vehículos, PII bajo Ley 1581, incidente activo con 45.7 GB exfiltrados.
  - Cómo pasamos de una postura reactiva (secretos estáticos, egress abierto, sin MFA) a defensa en profundidad: VPC 3 capas en 2 AZs, 3 CMKs dedicadas (RDS/S3/ECS), S3 Object Lock `COMPLIANCE`, CloudTrail + 4 alarmas CIS, GuardDuty + SecurityHub (FSBP + CIS v1.4) y WAF v2 con geo-restricción `CO/PE/US` + excepción VPN.

## Bloque 2 — Demo del Pipeline DevSecOps en Ejecución (`2:15 – 4:45`)
- **Qué mostrar en pantalla:** GitHub Actions (`.github/workflows/devsecops.yml`) en ejecución real en el repositorio `fleetsec-cybersecurity-assessment`.
- **Puntos clave a explicar:**
  - Ejecución paralela (< 15 min) + caché npm/Docker Buildx.
  - Mostrar jobs en verde: `App Unit & Security Tests` (13/13), `Semgrep` (+3 reglas propias), `Trivy FS` (gate CVSS ≥8.0 directas / ≥9.0 indirectas + artefacto SBOM CycloneDX JSON), `Gitleaks` (pre-commit + CI), `Container Trivy` (tag pinneado, no `:latest`), `Terraform + Checkov` (bloqueo SG 22/3389) y `OWASP ZAP` autenticado con Bearer JWT sobre `/openapi.json` (Issue automático `security/medium`).
  - Explicar brevemente `.github/CODEOWNERS` y el flujo `Break-Glass` (Issue CRITICAL automático + `audit-log.md`).

## Bloque 3 — Walkthrough de 2 Vulnerabilidades Explotadas y Parcheadas (`4:45 – 7:15`)
- **Qué mostrar en pantalla:** Terminal ejecutando `npm test` en `app/` + código en `app/src/security.js`, `app/src/app.js`, `app/src/logger.js` y el PDF `vapt/report/VAPT_Report_FleetSec.pdf` (+ demo en OWASP Juice Shop en `:3001`).
- **2 vulnerabilidades recomendadas para demostrar en vivo:**
  1. **V-02 (JWT `alg:none` — CVSS 9.1 Crítico):** Mostrar cómo un token sin firma es rechazado con `401` gracias a `algorithms: ['HS256']` + `iss`/`aud` en `app/src/security.js` y la regla Semgrep `fleetsec-jwt-verify-without-algorithms`.
  2. **V-08 (Logging de PII Ley 1581 — CVSS 7.5 Alto) o V-01 (SQL Injection — CVSS 9.8 Crítico):** Mostrar la salida JSON real redactando `email` y `cedula` en los 4 niveles de log (`DEBUG/INFO/WARN/ERROR`) o las consultas parametrizadas `?` + rechazo de payload SQLi vs consulta legítima `FSL-101`.

## Bloque 4 — Respuesta al Breach T+02:00 y Cierre (`7:15 – 10:00`)
- **Qué mostrar en pantalla:** `incident-response/iocs/iocs-enriched.md`, `incident-response/sigma-rules/`, `incident-response/playbook/containment-playbook.md` y `incident-response/reports/ceo-executive-summary.md`.
- **Puntos clave a explicar:**
  - Enriquecimiento de `185.220.101.22` (Tor exit node, hallazgo analítico de AS 213151 vs AS 60729 en BGP, AbuseIPDB 100%, Threat Intel Set para GuardDuty).
  - Las 4 reglas Sigma YAML (incluyendo bonus S3 bulk `GetObject`).
  - Los 5 pasos exactos de contención AWS CLI + rollback (preservando evidencia en S3 Object Lock antes de destruir la instancia) y 8 técnicas MITRE ATT&CK v14.
  - Impacto ejecutivo y Ley 1581: notificación obligatoria a la **SIC en 15 días hábiles**.
  - Cierre breve con el aprendizaje del Reporte de IA (cómo `npm audit` detectó 7 CVEs en versiones sugeridas inicialmente).
