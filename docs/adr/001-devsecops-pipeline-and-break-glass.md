# ADR-001: Pipeline DevSecOps Paralelo (≤ 15 min) y Procedimiento Break-Glass

- **Estado:** Aceptado
- **Fecha:** 2026-12-30
- **Autor:** Julian Samper (`n24jsk@gmail.com`)

## Contexto
FleetSec S.A.S. carece de controles automatizados de seguridad en su ciclo de entrega de software. Ejecutar SAST, SCA, generación de SBOM, escaneo de contenedores, IaC, secretos y DAST autenticado de forma secuencial superaría fácilmente los 20–25 minutos, generando fricción y fomentando el bypass de controles.

## Decisión
1. **Paralelización de stages independientes** en `.github/workflows/devsecops.yml`: `unit-security-tests`, `sast-semgrep`, `sca-trivy-sbom`, `secrets-gitleaks`, `container-trivy` e `iac-terraform-checkov` corren en paralelo; `dast-owasp-zap` corre inmediatamente tras `unit-security-tests`.
2. **Caché multicapa**: caché de dependencias npm (`actions/setup-node`), caché de capas Docker Buildx (`type=gha`) y escaneo incremental en Pull Requests.
3. **SCA diferenciado por exposición**: script `.github/scripts/check-trivy-cvss.js` bloquea `CVSSv3 >= 8.0` en dependencias directas y `>= 9.0` en transitivas, generando SBOM CycloneDX JSON en cada build.
4. **Break-Glass auditado**: activable únicamente mediante `workflow_dispatch` con justificación obligatoria, respaldado por 2 aprobadores en `.github/CODEOWNERS`, creación automática de un Issue `security/critical` y registro inmutable en `.github/break-glass/audit-log.md`. **Gitleaks y los tests unitarios de seguridad nunca se omiten.**

## Consecuencias
- Tiempo total del pipeline acotado a **~8–12 minutos** (cumpliendo SLA ≤ 15 min).
- Reducción de falsos bloqueos sin perder trazabilidad ni segregación de funciones.
