# Indicadores de Compromiso (IOCs) y Threat Intelligence — Incidente FleetSec (T+02:00)

## 1. Inventario Completo de IOCs de la Línea de Tiempo

| Categoría | Indicador | Tiempo (UTC) | Fuente | Rol en el Incidente |
|---|---|---|---|---|
| **IP Externa (Atacante)** | `185.220.101.22` | T+00:00, T+01:10 | GuardDuty, VPC Flow Logs | Login inicial a consola IAM vía Tor y destino de exfiltración (`~49 GB` por TCP/443). |
| **IP Interna (Comprometida)** | `10.0.2.45` (puerto origen `39201`) | T+01:10 | VPC Flow Logs | Host interno que mantuvo flujo saliente de `~49 GB` durante `38 min` hacia `185.220.101.22:443`. |
| **Instancia EC2** | `i-0abc1234def56789` | T+01:50 | GuardDuty | Alerta `Trojan:EC2/DNSDataExfiltration` — pivoteo y canal secundario de exfiltración DNS. |
| **Usuario IAM** | `svc-monitoring` | T+00:15, T+00:22 | CloudTrail | Cuenta de servicio a la que se creó perfil de consola (`CreateLoginProfile`) y se adjuntó `AdministratorAccess`. |
| **Bucket S3 Comprometido** | `fleetpay-prod-drivers` | T+00:35 | CloudTrail | Descarga masiva de `387` objetos en `8 min` (`45.7 GB` de datos personales/financieros de conductores). |
| **Llave KMS Abusada** | `prod-data-key` (CMK) | T+00:58 | CloudTrail | `kms:Decrypt × 12` para descifrar objetos/secretos de producción. |
| **Imagen Docker Maliciosa** | `docker.io/attacker/exfil:latest` | T+01:40 | CloudTrail | Registrada vía `ecs:RegisterTaskDefinition` en producción para persistencia y exfiltración automatizada. |
| **Evento Anti-Forensics** | `cloudtrail:DeleteTrail` | T+01:45 | CloudTrail | Intento bloqueado por SCP de destruir el rastro de auditoría. |

## 2. Patrones de Comportamiento (TTPs / Anomalías)

- **Volumen anómalo:** Descarga de `45.7 GB` desde S3 + `~49 GB` de tráfico saliente cifrado hacia un nodo de salida Tor (tasa sostenida de `~21.5 MB/s` durante 38 minutos).
- **Velocidad automatizada:** `387` invocaciones `s3:GetObject` en `8 minutos` (`~48.4 req/min`), característico de scripting (`aws s3 sync` / `boto3`) y no de operación humana.
- **Infraestructura de anonimato y horario:** Acceso administrativo desde red Tor fuera de ventanas operativas esperadas, seguido de escalación de privilegios en solo 7 minutos (`T+00:15` → `T+00:22`).
- **Canal encubierto secundario:** Tras la exfiltración HTTPS (`T+01:10`), el atacante intentó persistir en ECS (`T+01:40`) y mantuvo exfiltración por DNS (`T+01:50`).

## 3. Enriquecimiento de IP (`185.220.101.22`)

| Fuente OSINT / TI | Resultado del Enriquecimiento | Observaciones Analíticas |
|---|---|---|
| **Geolocalización** | Alemania (DE) — Unión Europea (`185.220.101.0/24`) | Fuera de la huella operativa permitida de FleetSec (`CO`, `PE`, `US`). |
| **ASN / Propietario** | Alerta reporta **AS 213151**; registros BGP/RIPE vigentes asocian el prefijo `185.220.101.0/24` a **AS 60729** (*Stiftung Erneuerbare Freiheit* / *Artikel10 e.V.*). | **Nota analítica:** La discrepancia de ASN suele ocurrir por reasignaciones BGP de operadores de nodos Tor; debe verificarse siempre contra WHOIS/BGP en vivo antes de bloquear un ASN completo. |
| **VirusTotal** | Clasificada como infraestructura de anonimato / **Tor Exit Node** con detecciones de múltiples motores por actividad maliciosa originada por usuarios Tor. | Alta señal de riesgo cuando se observa en consolas IAM/CloudTrail (acceso administrativo no debe provenir jamás de Tor). |
| **AbuseIPDB** | **100% Abuse Confidence Score** (cientos/miles de reportes de escaneo, fuerza bruta y abuso). | Confirmación de nodo Tor público de alto riesgo. |
| **Shodan** | Puertos típicos de relay/salida Tor (`443`, `9001`, `9030` según rotación de descriptor). | No es infraestructura corporativa ni proveedor legítimo de FleetSec. |
| **Feeds MISP / AlienVault OTX** | Presente de forma continua en feeds públicos **CIRCL MISP OSINT**, **OTX Tor Exit Nodes** y **FireHOL Anonymous**. | Candidata inmediata para bloqueo perimetral en WAF/NACL y carga en GuardDuty Threat Intel Set. |

## 4. GuardDuty Threat Intel Set (`threat-intel-set.txt`) y Carga

El archivo [threat-intel-set.txt](file:///C:/Lab/Personal/Prueba-CiberSeguridad/incident-response/iocs/threat-intel-set.txt) contiene una IP por línea en formato `TXT` compatible con Amazon GuardDuty.

### Proceso de carga vía AWS CLI
```bash
# 1. Subir la lista al bucket S3 cifrado y privado de seguridad
aws s3 cp incident-response/iocs/threat-intel-set.txt \
  s3://fleetsec-prod-audit-logs-123456789012/guardduty/threat-intel-set.txt \
  --sse aws:kms

# 2. Obtener el Detector ID de GuardDuty
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)

# 3. Crear y activar el Threat Intel Set
aws guardduty create-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --name "fleetsec-ir-breach-iocs" \
  --format TXT \
  --location "https://s3.amazonaws.com/fleetsec-prod-audit-logs-123456789012/guardduty/threat-intel-set.txt" \
  --activate
```

### Proceso equivalente vía Terraform
```hcl
resource "aws_s3_object" "guardduty_ti_list" {
  bucket  = aws_s3_bucket.audit_logs.id
  key     = "guardduty/threat-intel-set.txt"
  source  = "${path.module}/../../../incident-response/iocs/threat-intel-set.txt"
  etag    = filemd5("${path.module}/../../../incident-response/iocs/threat-intel-set.txt")
}

resource "aws_guardduty_threatintelset" "fleetsec_iocs" {
  activate    = true
  detector_id = aws_guardduty_detector.main.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.audit_logs.id}/${aws_s3_object.guardduty_ti_list.key}"
  name        = "fleetsec-ir-breach-iocs"
}
```
