# Playbook de Contención y Preservación Forense — Incidente FleetSec (T+02:00)

**Severidad:** P0 / CRITICAL (Breach Activo)  
**Activos Afectados:** Usuario IAM `svc-monitoring`, Instancia EC2 `i-0abc1234def56789` (`10.0.2.45`), Bucket `fleetpay-prod-drivers`, CMK `prod-data-key`, ECS Task Definition (`docker.io/attacker/exfil:latest`).  
**Principio Forense:** Contener primero sin destruir evidencia volátil ni apagar la instancia antes de tomar snapshots.

---

## Paso 1 — Revocar Credenciales de Acceso (`svc-monitoring`)

### Comandos AWS CLI de Contención
```bash
# 1.1 Listar todas las Access Keys activas del usuario comprometido
aws iam list-access-keys --user-name svc-monitoring

# 1.2 Desactivar cada Access Key inmediatamente (reemplazar <ACCESS_KEY_ID>)
for KEY_ID in $(aws iam list-access-keys --user-name svc-monitoring --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
  aws iam update-access-key \
    --user-name svc-monitoring \
    --access-key-id "$KEY_ID" \
    --status Inactive
done
```

### Rollback (Paso 1)
```bash
# Solo si se confirma falso positivo tras investigacion forense aprobada por CISO:
aws iam update-access-key \
  --user-name svc-monitoring \
  --access-key-id "<ACCESS_KEY_ID>" \
  --status Active
# Recomendacion real: nunca reactivar llaves expuestas; emitir nuevas credenciales o migrar a IAM Role.
```

---

## Paso 2 — Desactivar Usuario IAM y Remover Escalación (`AdministratorAccess`)

### Comandos AWS CLI de Contención
```bash
# 2.1 Eliminar el perfil de acceso a consola creado por el atacante en T+00:15
aws iam delete-login-profile --user-name svc-monitoring

# 2.2 Desvincular la politica AdministratorAccess adjuntada en T+00:22
aws iam detach-user-policy \
  --user-name svc-monitoring \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# 2.3 Adjuntar politica inline de denegacion explicita total (DenyAll)
aws iam put-user-policy \
  --user-name svc-monitoring \
  --policy-name IncidentContainmentDenyAll \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Sid":"ExplicitDenyAll","Effect":"Deny","Action":"*","Resource":"*"}]}'
```

### Rollback (Paso 2)
```bash
# Remover politica de contencion tras verificacion y re-aplicar solo politicas de minimo privilegio
aws iam delete-user-policy \
  --user-name svc-monitoring \
  --policy-name IncidentContainmentDenyAll
# NO restaurar AdministratorAccess ni LoginProfile en una cuenta de servicio.
```

---

## Paso 3 — Revocar Sesiones Activas y Tokens Temporales (STS / Consola)

### Comandos AWS CLI de Contención
```bash
# 3.1 Generar timestamp UTC actual e invalidar todos los tokens emitidos antes de este instante
REVOKE_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

aws iam put-user-policy \
  --user-name svc-monitoring \
  --policy-name AWSRevokeOlderSessions \
  --policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":[\"*\"],\"Resource\":[\"*\"],\"Condition\":{\"DateLessThan\":{\"aws:TokenIssueTime\":\"${REVOKE_TIME}\"}}}]}"

# 3.2 Adicionalmente, desregistrar la Task Definition maliciosa de ECS (T+01:40)
MALICIOUS_TD=$(aws ecs list-task-definitions --status ACTIVE --query 'taskDefinitionArns[]' --output text | tr '\t' '\n' | while read -r td; do
  aws ecs describe-task-definition --task-definition "$td" --query 'taskDefinition.containerDefinitions[?contains(image, `attacker/exfil`)].image' --output text | grep -q "attacker/exfil" && echo "$td"
done)
if [ -n "$MALICIOUS_TD" ]; then
  aws ecs deregister-task-definition --task-definition "$MALICIOUS_TD"
fi
```

### Rollback (Paso 3)
```bash
aws iam delete-user-policy \
  --user-name svc-monitoring \
  --policy-name AWSRevokeOlderSessions
```

---

## Paso 4 — Aislar Instancia EC2 (`i-0abc1234def56789`) en Security Group de Cuarentena

### Comandos AWS CLI de Contención
```bash
# 4.1 Respaldar los Security Groups actuales de la instancia para auditoria y rollback
VPC_ID=$(aws ec2 describe-instances --instance-ids i-0abc1234def56789 --query 'Reservations[0].Instances[0].VpcId' --output text)
ORIGINAL_SGS=$(aws ec2 describe-instances --instance-ids i-0abc1234def56789 --query 'Reservations[0].Instances[0].SecurityGroups[].GroupId' --output text)
echo "ORIGINAL_SGS=$ORIGINAL_SGS" > /tmp/ir-i-0abc1234def56789-original-sgs.txt

# 4.2 Crear Security Group de cuarentena (0 reglas de ingreso, 0 reglas de egreso)
QUARANTINE_SG=$(aws ec2 create-security-group \
  --group-name "ir-quarantine-i-0abc1234def56789" \
  --description "Forensic quarantine SG - NO ingress/egress" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)

# 4.3 Eliminar la regla de egreso por defecto (0.0.0.0/0) del SG de cuarentena
aws ec2 revoke-security-group-egress \
  --group-id "$QUARANTINE_SG" \
  --protocol -1 \
  --cidr 0.0.0.0/0

# 4.4 Aplicar el SG de cuarentena a la instancia comprometida (corta C2 y exfiltracion DNS/443)
aws ec2 modify-instance-attribute \
  --instance-id i-0abc1234def56789 \
  --groups "$QUARANTINE_SG"
```

### Rollback (Paso 4)
```bash
# Restaurar Security Groups originales SOLO tras erradicacion validada (o preferiblemente reemplazar la instancia desde AMI limpia)
aws ec2 modify-instance-attribute \
  --instance-id i-0abc1234def56789 \
  --groups $ORIGINAL_SGS
```

---

## Paso 5 — Preservar Evidencia Forense (Snapshots EBS + Logs en Bucket Write-Once)

### Comandos AWS CLI de Preservación
```bash
# 5.1 Crear snapshots EBS cifrados de todos los volumenes adjuntos a i-0abc1234def56789
for VOL_ID in $(aws ec2 describe-instances --instance-ids i-0abc1234def56789 --query 'Reservations[0].Instances[0].BlockDeviceMappings[].Ebs.VolumeId' --output text); do
  aws ec2 create-snapshot \
    --volume-id "$VOL_ID" \
    --description "Forensic evidence snapshot - Incident FleetSec T+02:00 - i-0abc1234def56789" \
    --tag-specifications 'ResourceType=snapshot,Tags=[{Key=IncidentID,Value=INC-2026-FLEETSEC-001},{Key=ChainOfCustody,Value=ForensicPreservation}]'
done

# 5.2 Exportar eventos recientes de CloudTrail y GuardDuty a archivos locales con hash SHA-256
mkdir -p /tmp/forensics-inc-001
aws cloudtrail lookup-events --max-results 1000 > /tmp/forensics-inc-001/cloudtrail-events.json
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
FINDING_IDS=$(aws guardduty list-findings --detector-id "$DETECTOR_ID" --query 'FindingIds' --output text)
aws guardduty get-findings --detector-id "$DETECTOR_ID" --finding-ids $FINDING_IDS > /tmp/forensics-inc-001/guardduty-findings.json
sha256sum /tmp/forensics-inc-001/*.json > /tmp/forensics-inc-001/SHA256SUMS.txt

# 5.3 Copiar evidencia al bucket S3 Write-Once (Object Lock COMPLIANCE)
aws s3 cp /tmp/forensics-inc-001/ \
  s3://fleetsec-prod-audit-logs-123456789012/forensics/INC-2026-FLEETSEC-001/ \
  --recursive \
  --sse aws:kms
```

### Rollback (Paso 5)
```bash
# Los objetos en bucket con Object Lock COMPLIANCE NO pueden eliminarse antes de su retencion (365 dias)
# por diseno legal/forense. Los snapshots EBS temporales pueden eliminarse solo tras cierre legal formal:
# aws ec2 delete-snapshot --snapshot-id <SNAPSHOT_ID>
```
