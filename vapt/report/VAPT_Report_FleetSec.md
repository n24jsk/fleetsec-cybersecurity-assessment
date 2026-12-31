# Informe de Evaluación de Vulnerabilidades y Remediación (VAPT)

**Organización:** FleetSec S.A.S. (Telemetría de Flotas — +60,000 vehículos)  
**Alcance:** API de Telemetría y FleetPay (`fleetsec-telemetry-api`) y laboratorio de referencia OWASP Juice Shop  
**Marco Normativo:** Ley 1581 de 2012 (Colombia) · ISO/IEC 27001:2022 · OWASP Top 10 2021  
**Fecha:** 30 de diciembre de 2026  
**Responsable:** Julian Samper — Ingeniería de Ciberseguridad (`n24jsk@gmail.com`)

---

## 1. Resumen Ejecutivo

### Riesgo Global
- **Estado Inicial (Pre-Remediación):** **CRÍTICO** — La superficie web y API presentaba brechas severas de autenticación, control de acceso, validación de entradas y gestión de secretos que permitían el compromiso total de la plataforma y la exposición masiva de datos personales de conductores.
- **Estado Actual (Post-Remediación):** **BAJO (Controlado)** — Se implementaron y verificaron mediante pruebas automatizadas **12 de 12 remediaciones** (10 hallazgos base + 2 hallazgos adicionales), reduciendo la exposición crítica a cero en el servicio endurecido `fleetsec-telemetry-api`.

### Top 3 Hallazgos Críticos
1. **V-01 — Inyección SQL (CVSS 9.8 Crítico):** La consulta de búsqueda de vehículos sin parametrización exponía la totalidad de la base de datos de conductores y telemetría.
2. **V-02 — Autenticación Rota / JWT `alg:none` (CVSS 9.1 Crítico):** La ausencia de restricción estricta de algoritmos en la validación de tokens permitía suplantar cuentas administrativas sin conocer la clave de firma.
3. **V-10 — Credenciales Embebidas en Código Fuente (CVSS 9.0 Crítico):** Secretos estáticos en código fuente permitían reutilización indebida de credenciales y acceso no autorizado a servicios internos y nube.

### Impacto al Negocio y Cumplimiento (Ley 1581 de 2012)
FleetSec S.A.S. trata datos personales sensibles y financieros (cédula, teléfono, correo, cuentas bancarias de pagos FleetPay y geolocalización continua de más de 60,000 vehículos). La materialización de estos hallazgos conlleva:
- **Sanciones regulatorias** ante la Superintendencia de Industria y Comercio (SIC) de hasta 2,000 SMMLV, suspensión de actividades y obligación de notificación dentro de los **15 días hábiles** posteriores a la detección de un incidente de seguridad.
- **Interrupción operativa** de la telemetría en tiempo real y pérdida de confianza de clientes corporativos.

### Acción Inmediata Recomendada
1. **Desplegar a producción** la versión endurecida (`app/`) con las 12 remediaciones verificadas y los Quality Gates activos en GitHub Actions.
2. **Rotar de inmediato** todas las llaves de firma JWT, credenciales de base de datos y claves IAM hacia AWS Secrets Manager (eliminando cualquier secreto estático).
3. **Mantener controles preventivos continuos** (SAST Semgrep con reglas propias, Gitleaks pre-commit, DAST autenticado con OWASP ZAP y revisión trimestral de superficie de ataque).

---

## 2. Resumen de Hallazgos y Estado de Remediación

| ID | Hallazgo | CWE | OWASP Top 10 2021 | CVSSv3.1 | Severidad | Estado |
|---|---|---|---|---:|---|---|
| V-01 | SQL Injection | CWE-89 | A03:2021 Injection | 9.8 | CRITICAL | REMEDIADO (Test OK) |
| V-02 | Broken Auth / JWT `alg:none` | CWE-345 | A07:2021 Auth Failures | 9.1 | CRITICAL | REMEDIADO (Test OK) |
| V-03 | Server-Side Request Forgery (SSRF) | CWE-918 | A10:2021 SSRF | 8.8 | HIGH | REMEDIADO (Test OK) |
| V-04 | XML External Entity (XXE) | CWE-611 | A05:2021 Security Misconfig | 8.6 | HIGH | REMEDIADO (Test OK) |
| V-05 | Mass Assignment | CWE-915 | A01:2021 Broken Access Control | 8.1 | HIGH | REMEDIADO (Test OK) |
| V-06 | Path Traversal | CWE-22 | A01:2021 Broken Access Control | 7.5 | HIGH | REMEDIADO (Test OK) |
| V-07 | Missing Rate Limiting | CWE-307 | A07:2021 Auth Failures | 7.5 | HIGH | REMEDIADO (Test OK) |
| V-08 | Logging de PII en Texto Plano | CWE-359 | A09:2021 Logging Failures | 7.5 | HIGH | REMEDIADO (Test OK) |
| V-09 | Insecure Direct Object Reference (IDOR) | CWE-639 | A01:2021 Broken Access Control | 6.5 | MEDIUM | REMEDIADO (Test OK) |
| V-10 | Hardcoded Credentials | CWE-798 | A07:2021 Auth Failures | 9.0 | CRITICAL | REMEDIADO (Test OK) |
| V-11 *(Bonus)* | Missing Security Headers & Permissive CORS | CWE-942 | A05:2021 Security Misconfig | 7.1 | HIGH | REMEDIADO (Test OK) |
| V-12 *(Bonus)* | Stack Trace & Verbose Error Leakage | CWE-209 | A05:2021 Security Misconfig | 5.3 | MEDIUM | REMEDIADO (Test OK) |

---

## 3. Fichas Técnicas por Hallazgo

### V-01 — SQL Injection
- **CVSSv3.1:** `9.8 CRITICAL` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **OWASP Top 10 2021:** A03:2021 — Injection | **CWE:** CWE-89
- **Componente:** `GET /api/v1/vehicles/search?plate=` (`app/src/app.js`)
- **Descripción técnica:** La concatenación directa del parámetro `plate` en una sentencia SQL permite alterar la lógica de la consulta para leer o modificar registros no autorizados de tablas sensibles (`users`, `vehicles`).
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Alta**. Exposición masiva de cédulas, teléfonos y cuentas bancarias de conductores (incumplimiento Art. 4 principio de seguridad y confidencialidad, Ley 1581).
- **Remediación implementada:** Validación estricta de formato de placa (`^[A-Za-z0-9-]{2,12}$`) + consultas parametrizadas con placeholders `?` en `app/src/db.js` (`queryAll`) y regla Semgrep propia `fleetsec-sql-template-literal`.
- **Verificación automatizada:** `app/test/security.test.js` valida que una entrada con caracteres de inyección retorna `400 Bad Request` y que `plate=FSL-101` retorna `200 OK` con 1 vehículo.
- **Evidencia de laboratorio (OWASP Juice Shop / Captura del candidato):** *[Adjuntar captura de laboratorio local ejecutado en `http://localhost:3001`]*

---

### V-02 — Broken Authentication / JWT `alg:none`
- **CVSSv3.1:** `9.1 CRITICAL` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
- **OWASP Top 10 2021:** A07:2021 — Identification and Authentication Failures | **CWE:** CWE-345
- **Componente:** Middleware `requireAuth` y `GET /api/v1/auth/me` (`app/src/security.js`)
- **Descripción técnica:** Si la librería JWT verifica tokens sin restringir explícitamente la lista blanca de algoritmos (`algorithms`), un token sin firma (`alg: "none"`) o con algoritmo manipulado podría ser aceptado como legítimo, permitiendo suplantar el rol `admin`.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Ninguna**. Acceso irrestricto a perfiles administrativos y datos personales de todos los conductores.
- **Remediación implementada:** `jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'], issuer: 'fleetsec-api', audience: 'fleetsec-clients' })` en `app/src/security.js`, respaldado por la regla Semgrep propia `fleetsec-jwt-verify-without-algorithms`.
- **Verificación automatizada:** `app/test/security.test.js` valida que un token con encabezado `alg:none` retorna `401 Unauthorized` y un JWT HS256 legítimo retorna `200 OK`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-03 — Server-Side Request Forgery (SSRF)
- **CVSSv3.1:** `8.8 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
- **OWASP Top 10 2021:** A10:2021 — Server-Side Request Forgery | **CWE:** CWE-918
- **Componente:** `GET /api/v1/integrations/fetch?url=` (`app/src/security.js` — `validateOutboundUrl`)
- **Descripción técnica:** Aceptar URLs arbitrarias del cliente para peticiones salientes desde el servidor permite alcanzar servicios internos no expuestos a Internet, incluido el servicio de metadatos de instancias AWS (`169.254.169.254`), facilitando el robo de credenciales temporales IAM (IMDSv1).
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Alta**. Compromiso de roles IAM de ECS/EC2 y pivoteo hacia buckets S3 con PII.
- **Remediación implementada:** Lista blanca estricta de dominios (`ALLOWED_WEBHOOK_HOSTS`), exigencia de protocolo `https:`, bloqueo explícito de IPs literales, rangos RFC1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`, `::1`) y link-local/IMDS (`169.254.0.0/16`). A nivel IaC se exige IMDSv2.
- **Verificación automatizada:** `app/test/security.test.js` confirma rechazo `400` para `http://169.254.169.254/...` y `200 OK` para `https://api.fleetsec.local/v1/ping`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-04 — XML External Entity (XXE)
- **CVSSv3.1:** `8.6 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N`
- **OWASP Top 10 2021:** A05:2021 — Security Misconfiguration | **CWE:** CWE-611
- **Componente:** `POST /api/v1/telemetry/import-xml` (`app/src/app.js`)
- **Descripción técnica:** Un parser XML que procesa declaraciones `<!DOCTYPE>` y entidades externas `<!ENTITY ... SYSTEM "file://...">` permite leer archivos locales del servidor o generar ataques de denegación de servicio (Billion Laughs).
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna** (o Alta en expansión de entidades). Exposición de configuraciones y credenciales locales del contenedor.
- **Remediación implementada:** Rechazo explícito de cualquier cuerpo XML que contenga `<!DOCTYPE` o `<!ENTITY`, uso de `fast-xml-parser` actualizado (sin CVEs) con `processEntities: false` y validación estructural estricta de campos de telemetría.
- **Verificación automatizada:** `app/test/security.test.js` valida rechazo `400` ante XML con `<!DOCTYPE/<!ENTITY` y `201 Created` para un XML de telemetría legítimo.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-05 — Mass Assignment
- **CVSSv3.1:** `8.1 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`
- **OWASP Top 10 2021:** A01:2021 — Broken Access Control | **CWE:** CWE-915
- **Componente:** `POST /api/v1/users/profile` (`app/src/app.js`)
- **Descripción técnica:** Vincular directamente `req.body` contra el modelo de usuario sin lista blanca de campos modificables permite que un conductor inyecte atributos privilegiados (`"role": "admin"`) y escale privilegios.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Ninguna**. Escalación horizontal/vertical hacia rol administrador con acceso a toda la flota.
- **Remediación implementada:** Esquema `zod` en modo `.strict()` (`profileUpdateSchema`) que únicamente acepta `full_name` y `phone`, rechazando cualquier propiedad adicional con `400 Bad Request`, y sentencias SQL `UPDATE` explícitas por campo permitido.
- **Verificación automatizada:** `app/test/security.test.js` confirma rechazo `400` al enviar `role: "admin"` y `200 OK` (manteniendo `role: "driver"`) al actualizar `full_name`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-06 — Path Traversal
- **CVSSv3.1:** `7.5 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **OWASP Top 10 2021:** A01:2021 — Broken Access Control | **CWE:** CWE-22
- **Componente:** `GET /api/v1/documents/download?file=` (`app/src/security.js` — `resolveSafeDocumentPath`)
- **Descripción técnica:** Concatenar el parámetro `file` sin sanitización ni verificación de directorio raíz permite secuencias `../` para salir del directorio de documentos permitidos y leer archivos del sistema o código fuente (`package.json`, `.env`).
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Lectura no autorizada de archivos sensibles del servidor.
- **Remediación implementada:** Lista blanca de caracteres (`^[a-zA-Z0-9._-]+$`), rechazo explícito de `..`, `/` y `\`, normalización con `path.basename` + `path.resolve` y verificación estricta de prefijo contra `DOCS_DIR`.
- **Verificación automatizada:** `app/test/security.test.js` valida rechazo `400` para `../../package.json` y `200 OK` para `soat-policy.txt`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-07 — Missing Rate Limiting
- **CVSSv3.1:** `7.5 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **OWASP Top 10 2021:** A07:2021 — Identification and Authentication Failures | **CWE:** CWE-307
- **Componente:** `POST /api/v1/auth/login` (`app/src/app.js`)
- **Descripción técnica:** La ausencia de limitación de tasa en el endpoint de autenticación permite ataques automatizados de fuerza bruta y credential stuffing sin restricción ni bloqueo.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Baja/Media**. Compromiso de cuentas de conductores y operadores.
- **Remediación implementada:** Middleware `express-rate-limit` (`loginLimiter`) configurado con ventana de 5 minutos y máximo de intentos parametrizable (`RATE_LIMIT_MAX_LOGIN`), complementado en AWS WAF v2 con regla rate-based de 1,000 req / 5 min por IP.
- **Verificación automatizada:** `app/test/security.test.js` valida que al superar el umbral el servicio responde `429 Too Many Requests` mientras los intentos legítimos iniciales pasan con `200 OK`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-08 — Logging de PII en Texto Plano (Ley 1581)
- **CVSSv3.1:** `7.5 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **OWASP Top 10 2021:** A09:2021 — Security Logging and Monitoring Failures | **CWE:** CWE-359
- **Componente:** Sistema de logging (`app/src/logger.js`)
- **Descripción técnica:** Registrar correos, cédulas, teléfonos, números de cuenta bancaria o tokens JWT en texto plano expone PII en agregadores de logs (CloudWatch, SIEM, consola) accesibles a personal sin necesidad de conocer dichos datos.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Incumplimiento directo de la Ley 1581 de 2012 (principio de acceso y circulación restringida y deber de seguridad sobre datos personales).
- **Remediación implementada:** Logger estructurado JSON (`app/src/logger.js`) con sanitizador recursivo por clave (`SENSITIVE_KEYS`) y por patrones regex (email, JWT, cédula, teléfono +57, cuentas de 12–19 dígitos, claves AWS `AKIA...`) aplicado en **todos los niveles** (`DEBUG`, `INFO`, `WARN`, `ERROR`), más regla Semgrep propia `fleetsec-pii-raw-console-log`.
- **Verificación automatizada:** `app/test/security.test.js` valida la redacción completa en los 4 niveles de log (`DEBUG`, `INFO`, `WARN`, `ERROR`).
- **Evidencia de laboratorio:** Salida real verificada en tests: `{"email":"[REDACTED]","cedula":"[REDACTED]"}`.

---

### V-09 — Insecure Direct Object Reference (IDOR)
- **CVSSv3.1:** `6.5 MEDIUM` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **OWASP Top 10 2021:** A01:2021 — Broken Access Control | **CWE:** CWE-639
- **Componente:** `GET /api/v1/drivers/:id` (`app/src/app.js`)
- **Descripción técnica:** Consultar registros por identificador numérico secuencial (`:id`) sin comprobar si el recurso pertenece al usuario autenticado (`req.user.sub`) permite a cualquier conductor enumerar y leer datos personales de otros conductores.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Acceso no autorizado a PII de terceros (violación Ley 1581).
- **Remediación implementada:** Verificación obligatoria de propiedad/rol (`req.user.role === 'admin' || Number(req.user.sub) === requestedId`) antes de consultar la base de datos, registrando intentos fallidos en el logger de seguridad.
- **Verificación automatizada:** `app/test/security.test.js` verifica que `driver1` recibe `403 Forbidden` al solicitar `/api/v1/drivers/2` y `200 OK` al solicitar `/api/v1/drivers/1`.
- **Evidencia de laboratorio:** *[Adjuntar captura de laboratorio local]*

---

### V-10 — Hardcoded Credentials
- **CVSSv3.1:** `9.0 CRITICAL` — `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H`
- **OWASP Top 10 2021:** A07:2021 — Identification and Authentication Failures | **CWE:** CWE-798
- **Componente:** Gestión de secretos (`app/src/security.js` — `getJwtSecret`, `.gitleaks.toml`)
- **Descripción técnica:** Almacenar claves JWT, credenciales RDS o llaves AWS directamente en código fuente expone el secreto a cualquier persona o sistema con acceso de lectura al repositorio o historial Git.
- **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Alta**. Permite forjar tokens válidos para cualquier usuario o comprometer infraestructura AWS (consistente con el incidente de credenciales AWS del escenario FleetSec).
- **Remediación implementada:** Eliminación total de secretos en código; `getJwtSecret()` exige la variable de entorno `JWT_SECRET` (mínimo 32 caracteres) inyectada desde AWS Secrets Manager en producción (ver Entregable 03). Bloqueo preventivo mediante **Gitleaks** en `pre-commit` y CI.
- **Verificación automatizada:** `app/test/security.test.js` valida que el servicio lanza error si `JWT_SECRET` está ausente o es débil (<32 caracteres), y Gitleaks valida 0 secretos en el repositorio.

---

### V-11 *(Bonus 1)* — Missing Security Headers & Permissive CORS
- **CVSSv3.1:** `7.1 HIGH` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N`
- **OWASP Top 10 2021:** A05:2021 — Security Misconfiguration | **CWE:** CWE-942 / CWE-693
- **Descripción técnica:** Exponer `X-Powered-By: Express`, omitir cabeceras de defensa (`CSP`, `HSTS`, `X-Content-Type-Options`) y configurar CORS permisivo (`*`) facilita ataques cross-origin y clickjacking contra operadores de flota.
- **Remediación implementada:** `app.disable('x-powered-by')`, `helmet()` con `CSP` y `HSTS` estrictos, y CORS con lista blanca explícita (`ALLOWED_ORIGINS`) y `credentials: false`.
- **Verificación automatizada:** `app/test/security.test.js` verifica rechazo `403` para orígenes no confiables, ausencia de `x-powered-by` y presencia de `content-security-policy` y `x-content-type-options`.

---

### V-12 *(Bonus 2)* — Stack Trace & Verbose Error Leakage
- **CVSSv3.1:** `5.3 MEDIUM` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **OWASP Top 10 2021:** A05:2021 — Security Misconfiguration | **CWE:** CWE-209
- **Descripción técnica:** El manejador de errores por defecto de Express en modo no endurecido expone trazas internas, rutas de archivos del servidor y versiones de librerías, asistiendo el reconocimiento del atacante.
- **Remediación implementada:** Manejador de errores centralizado en `app/src/app.js` que responde con mensajes genéricos y un `correlationId` (UUIDv4), registrando el detalle sanitizado exclusivamente en logs internos.
- **Verificación automatizada:** `app/test/security.test.js` valida que las respuestas de error incluyen `correlationId` y nunca exponen rutas internas ni stack traces.

---

## 4. Mapa de Superficie de Ataque

| Método | Endpoint | Autenticación | Datos Sensibles / PII | Controles de Seguridad Aplicados | Estado |
|---|---|---|---|---|---|
| `GET` | `/health` | Pública | Ninguno | Helmet, CORS estricto, sin `X-Powered-By` | HARDENED |
| `GET` | `/openapi.json` / `.yaml` | Pública (Staging) | Ninguno | Solo especificación API para DAST ZAP | HARDENED |
| `POST` | `/api/v1/auth/login` | Pública | Credenciales, PII en log | Rate limit (V-07), bcrypt, Zod, PII sanitizer (V-08), JWT env secret (V-10) | HARDENED |
| `GET` | `/api/v1/auth/me` | Bearer JWT (`HS256`) | Claims de sesión | Verificación estricta `algorithms: ['HS256']`, `iss`/`aud` (V-02) | HARDENED |
| `GET` | `/api/v1/vehicles/search` | Bearer JWT (`HS256`) | Telemetría vehicular | Regex placa + SQL parametrizado `?` (V-01) | HARDENED |
| `GET` | `/api/v1/integrations/fetch` | Bearer JWT (`HS256`) | Red interna / IMDS | HTTPS obligatorio, host allowlist, bloqueo RFC1918/IMDS (V-03) | HARDENED |
| `POST` | `/api/v1/telemetry/import-xml` | Bearer JWT (`HS256`) | GPS en tiempo real | Bloqueo `<!DOCTYPE`/`<!ENTITY`, `processEntities: false` (V-04) | HARDENED |
| `POST` | `/api/v1/users/profile` | Bearer JWT (`HS256`) | Perfil y rol usuario | Zod `.strict()` allowlist (`full_name`, `phone`) (V-05) | HARDENED |
| `GET` | `/api/v1/documents/download` | Bearer JWT (`HS256`) | Documentos SOAT | Regex filename + `path.basename` + confinamiento `DOCS_DIR` (V-06) | HARDENED |
| `GET` | `/api/v1/drivers/:id` | Bearer JWT (`HS256`) | PII Ley 1581 (email, tel) | Validación ownership `sub === id` o `admin` (V-09) + PII sanitizer (V-08) | HARDENED |
