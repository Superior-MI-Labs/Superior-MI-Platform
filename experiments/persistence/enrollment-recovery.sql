-- OFFLINE disposable restore procedure. Execute ONLY on an isolated recovered
-- enrollment database, never the live source. The operator must first block
-- access at database/network configuration and drain all service sessions.
-- This deliberately DOES NOT grant service access or make a restore ready.
BEGIN;
SET LOCAL ROLE smi_enrollment_owner;
LOCK TABLE enrollment.installations, enrollment.events IN ACCESS EXCLUSIVE MODE;
REVOKE ALL ON SCHEMA enrollment FROM PUBLIC,smi_enrollment_service;
REVOKE ALL ON ALL TABLES IN SCHEMA enrollment FROM PUBLIC,smi_enrollment_service;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA enrollment FROM PUBLIC,smi_enrollment_service;
WITH retired AS (
 UPDATE enrollment.installations SET version=2,revoked_at=clock_timestamp()
 WHERE version=1 AND revoked_at IS NULL RETURNING id,version
)
INSERT INTO enrollment.events(installation_id,version,kind)
SELECT id,version,'revoked' FROM retired;
-- Validate one complete event history per surviving record, including rows
-- already revoked before the backup. An inconsistent restore stays offline.
DO $check$
BEGIN
 IF EXISTS (
  SELECT 1 FROM enrollment.installations i
  WHERE i.version<>2 OR i.revoked_at IS NULL
   OR NOT EXISTS (SELECT 1 FROM enrollment.events e WHERE e.installation_id=i.id AND e.version=1 AND e.kind='registered')
   OR NOT EXISTS (SELECT 1 FROM enrollment.events e WHERE e.installation_id=i.id AND e.version=2 AND e.kind='revoked')
 ) THEN RAISE EXCEPTION 'Recovered enrollment history inconsistent'; END IF;
END
$check$;
COMMIT;
