# Resumen Ejecutivo para Dirección General (CEO) — Incidente de Seguridad FleetSec

**Fecha:** 30 de diciembre de 2026 | **Clasificación:** CONFIDENCIAL — DIRECCIÓN Y LEGAL  
**Estado actual:** Contención activada a las 2 horas del inicio del evento.

---

## ¿Qué ocurrió?
Hace aproximadamente dos horas detectamos un acceso no autorizado a nuestra plataforma en la nube mediante credenciales de servicio previamente expuestas. El atacante ingresó de forma anónima a través de internet, elevó sus permisos internos y descargó información almacenada en nuestro repositorio de conductores antes de que nuestro equipo activara el protocolo de contención y bloqueo. Gracias a un control preventivo existente, el atacante no logró borrar los registros de auditoría, lo que nos permite reconstruir con exactitud todo lo sucedido.

## ¿Qué datos fueron expuestos?
El incidente afectó el repositorio de pagos y perfiles de conductores (`fleetpay-prod-drivers`), del cual se extrajeron **45.7 GB** de información. Esta información incluye datos personales y financieros de conductores vinculados a nuestra operación de flotas (nombres, documentos de identidad, datos de contacto y registros asociados a pagos). No existe evidencia de alteración de la operación de telemetría en tiempo real de los más de 60,000 vehículos, aunque un servidor de apoyo fue aislado preventivamente para investigación.

## Impacto Legal y Regulatorio (Ley 1581 de 2012)
Bajo la **Ley 1581 de 2012** y las directrices de la **Superintendencia de Industria y Comercio (SIC)**, la extracción no autorizada de datos personales constituye un incidente de seguridad de reporte obligatorio:
- **Plazo legal máximo:** Debemos notificar formalmente a la SIC dentro de los **15 días hábiles** siguientes a la detección del incidente (contados a partir de hoy) a través del Registro Nacional de Bases de Datos (RNBD).
- **Obligación frente a los titulares:** Debemos preparar una comunicación transparente para los conductores afectados, informando las medidas de protección adoptadas.
- **Riesgo de mitigación de sanciones:** Una notificación oportuna, acompañada de evidencia forense íntegra y de un plan concreto de remediación, demuestra diligencia debida y reduce sustancialmente el riesgo de sanciones administrativas y reputacionales.

## 3 Acciones Inmediatas (Próximas 24–72 Horas)
1. **Cierre total de brecha y rotación de accesos (Hoy):** Mantener bloqueadas las cuentas y servidores afectados, rotar el 100% de las llaves de acceso a la nube y activar verificación en dos pasos (MFA) obligatoria para todo el equipo técnico.
2. **Activación del comité legal y notificación a la SIC (Próximas 48 horas):** Convocar inmediatamente a Dirección Jurídica y al Oficial de Protección de Datos para cuantificar el número exacto de titulares afectados y radicar el reporte ante la SIC dentro del plazo legal de 15 días hábiles.
3. **Endurecimiento acelerado de la infraestructura (Esta semana):** Aprobar el despliegue inmediato de nuestra nueva arquitectura segura en la nube (cifrado segregado, control estricto de accesos, bloqueo de conexiones anónimas y monitoreo automático 24/7) para evitar la recurrencia de este tipo de eventos.
