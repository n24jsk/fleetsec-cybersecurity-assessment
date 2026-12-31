# Procedimiento Break-Glass — FleetSec S.A.S.

## Cuándo usar Break-Glass
Únicamente ante un incidente **P0/P1 en producción** donde se requiera desplegar un hotfix urgente mientras un control no crítico del pipeline presenta un bloqueo temporal (p. ej., falso positivo de escáner o caída de servicio externo).

## Controles Obligatorios
1. **Doble aprobación (CODEOWNERS):** Todo cambio en `.github/break-glass/` requiere **2 aprobadores** definidos en `.github/CODEOWNERS` mediante Branch Protection en `main`.
2. **Issue CRITICAL automático:** Al ejecutarse el workflow con `break_glass=true`, GitHub Actions crea automáticamente un Issue etiquetado `security/critical` + `break-glass` con el actor, commit SHA, justificación y SLA de remediación de **24 horas**.
3. **Trazabilidad en historial Git:** Cada invocación debe quedar registrada en `.github/break-glass/audit-log.md` con fecha UTC, incidente, aprobadores y ticket de cierre.
4. **Restricciones:** Nunca se permite omitir **Gitleaks** (detección de secretos) ni **Tests Unitarios de Seguridad**.
