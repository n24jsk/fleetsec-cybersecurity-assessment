# ADR-003: Sanitización Centralizada de PII (Ley 1581) y Gestión de Secretos sin Hardcoding

- **Estado:** Aceptado
- **Fecha:** 2026-12-30
- **Autor:** Julian Samper (`n24jsk@gmail.com`)

## Contexto
FleetSec S.A.S. procesa cédulas, correos, teléfonos y cuentas bancarias de conductores bajo **Ley 1581 de 2012**. Tanto la exposición de PII en logs (V-08) como las credenciales embebidas en código (V-10) representan riesgos críticos regulatorios y de compromiso total.

## Decisión
1. **Logger estructurado con sanitización recursiva (`app/src/logger.js`)** que redacta claves sensibles y patrones regex (correo, cédula, teléfono +57, cuentas de 12–19 dígitos, JWT, AWS keys `AKIA...`) en **todos los niveles** (`DEBUG`, `INFO`, `WARN`, `ERROR`).
2. **Regla Semgrep personalizada (`fleetsec-pii-raw-console-log`)** para bloquear el uso directo de `console.log` con campos PII en revisiones de código.
3. **Cero secretos en repositorio**: `JWT_SECRET` (mínimo 32 caracteres) y credenciales RDS se inyectan exclusivamente por variables de entorno respaldadas por AWS Secrets Manager con rotación cada 30 días, reforzado con **Gitleaks** en `pre-commit` y CI.

## Consecuencias
- Evita fugas accidentales de PII hacia CloudWatch/SIEM y elimina el vector de credenciales estáticas en Git.
