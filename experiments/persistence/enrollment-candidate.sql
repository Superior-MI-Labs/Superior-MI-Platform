-- Disposable enrollment authority candidate; NOT a production migration.
-- Run as fixture administrator in an isolated database. Production roles,
-- credentials, restore gate and verifier-to-store boundary are not configured.
BEGIN;
CREATE ROLE smi_enrollment_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE ROLE smi_enrollment_service LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE SCHEMA enrollment AUTHORIZATION smi_enrollment_owner;
REVOKE ALL ON SCHEMA enrollment FROM PUBLIC;
SET ROLE smi_enrollment_owner;
CREATE TABLE enrollment.installations (
 id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
 environment text NOT NULL CHECK (length(environment) BETWEEN 1 AND 200),
 account text NOT NULL CHECK (length(account) BETWEEN 1 AND 200),
 generation uuid NOT NULL,
 thumbprint text NOT NULL CHECK (thumbprint ~ '^[A-Za-z0-9_-]{43}$'),
 public_jwk jsonb NOT NULL CHECK ((
   jsonb_typeof(public_jwk) = 'object' AND
   public_jwk ?& ARRAY['kty','crv','x','y'] AND
   public_jwk - ARRAY['kty','crv','x','y'] = '{}'::jsonb AND
   public_jwk->>'kty' = 'EC' AND public_jwk->>'crv' = 'P-256' AND
   jsonb_typeof(public_jwk->'x') = 'string' AND jsonb_typeof(public_jwk->'y') = 'string' AND
   public_jwk->>'x' ~ '^[A-Za-z0-9_-]{43}$' AND public_jwk->>'y' ~ '^[A-Za-z0-9_-]{43}
 version integer NOT NULL DEFAULT 1 CHECK (version IN (1,2)),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 revoked_at timestamptz,
 CHECK ((version=1 AND revoked_at IS NULL) OR (version=2 AND revoked_at IS NOT NULL)),
 UNIQUE(environment,thumbprint),
 UNIQUE(environment,generation)
);
CREATE TABLE enrollment.events (
 installation_id uuid NOT NULL REFERENCES enrollment.installations(id),
 version integer NOT NULL CHECK (version IN (1,2)),
 kind text NOT NULL CHECK ((version=1 AND kind='registered') OR (version=2 AND kind='revoked')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(installation_id,version)
);
-- Account/environment and proof-derived key/expiry are trusted service inputs,
-- never an HTTP body or model assertion. No DB function verifies OAuth or
-- EC possession; the server must do that before calling it. This is storage,
-- not a replacement identity/authorization provider.
CREATE FUNCTION enrollment.register(p_environment text,p_account text,p_generation uuid,p_thumbprint text,p_jwk jsonb,p_deadline_ms bigint)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE inserted uuid;
BEGIN
 IF p_deadline_ms IS NULL OR p_deadline_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN
   RETURN NULL;
 END IF;
 INSERT INTO enrollment.installations(environment,account,generation,thumbprint,public_jwk)
 VALUES (p_environment,p_account,p_generation,p_thumbprint,p_jwk)
 ON CONFLICT DO NOTHING RETURNING id INTO inserted;
 IF inserted IS NULL THEN RETURN NULL; END IF;
 -- A competing insert can wait on uniqueness. Check deadline after waiting
 -- too; an exception rolls back both registration and its event.
 IF p_deadline_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN
   RAISE EXCEPTION 'Enrollment deadline elapsed';
 END IF;
 INSERT INTO enrollment.events(installation_id,version,kind) VALUES (inserted,1,'registered');
 RETURN inserted;
END
$fn$;
CREATE FUNCTION enrollment.lookup(p_environment text,p_account text,p_id uuid)
RETURNS TABLE(id uuid,generation uuid,thumbprint text,public_jwk jsonb,version integer,revoked boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT i.id,i.generation,i.thumbprint,i.public_jwk,i.version,i.revoked_at IS NOT NULL
 FROM enrollment.installations i
 WHERE i.environment=p_environment AND i.account=p_account AND i.id=p_id
$fn$;
CREATE FUNCTION enrollment.revoke(p_environment text,p_account text,p_id uuid,p_expected integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE current_version integer;
BEGIN
 SELECT i.version INTO current_version FROM enrollment.installations i
 WHERE i.environment=p_environment AND i.account=p_account AND i.id=p_id FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 -- Repeating the original removal returns the already revoked version.
 IF current_version=2 AND p_expected IN (1,2) THEN RETURN 2; END IF;
 IF current_version<>1 OR p_expected IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 UPDATE enrollment.installations SET version=2,revoked_at=clock_timestamp() WHERE id=p_id;
 INSERT INTO enrollment.events(installation_id,version,kind) VALUES (p_id,2,'revoked');
 RETURN 2;
END
$fn$;
REVOKE ALL ON ALL TABLES IN SCHEMA enrollment FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA enrollment FROM PUBLIC;
GRANT USAGE ON SCHEMA enrollment TO smi_enrollment_service;
GRANT EXECUTE ON FUNCTION enrollment.register(text,text,uuid,text,jsonb,bigint), enrollment.lookup(text,text,uuid), enrollment.revoke(text,text,uuid,integer) TO smi_enrollment_service;
RESET ROLE;
COMMIT;

 ) IS TRUE),
 version integer NOT NULL DEFAULT 1 CHECK (version IN (1,2)),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 revoked_at timestamptz,
 CHECK ((version=1 AND revoked_at IS NULL) OR (version=2 AND revoked_at IS NOT NULL)),
 UNIQUE(environment,thumbprint),
 UNIQUE(environment,generation)
);
CREATE TABLE enrollment.events (
 installation_id uuid NOT NULL REFERENCES enrollment.installations(id),
 version integer NOT NULL CHECK (version IN (1,2)),
 kind text NOT NULL CHECK ((version=1 AND kind='registered') OR (version=2 AND kind='revoked')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(installation_id,version)
);
-- Account/environment and proof-derived key/expiry are trusted service inputs,
-- never an HTTP body or model assertion. No DB function verifies OAuth or
-- EC possession; the server must do that before calling it. This is storage,
-- not a replacement identity/authorization provider.
CREATE FUNCTION enrollment.register(p_environment text,p_account text,p_generation uuid,p_thumbprint text,p_jwk jsonb,p_deadline_ms bigint)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE inserted uuid;
BEGIN
 IF p_deadline_ms IS NULL OR p_deadline_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN
   RETURN NULL;
 END IF;
 INSERT INTO enrollment.installations(environment,account,generation,thumbprint,public_jwk)
 VALUES (p_environment,p_account,p_generation,p_thumbprint,p_jwk)
 ON CONFLICT DO NOTHING RETURNING id INTO inserted;
 IF inserted IS NULL THEN RETURN NULL; END IF;
 -- A competing insert can wait on uniqueness. Check deadline after waiting
 -- too; an exception rolls back both registration and its event.
 IF p_deadline_ms <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN
   RAISE EXCEPTION 'Enrollment deadline elapsed';
 END IF;
 INSERT INTO enrollment.events(installation_id,version,kind) VALUES (inserted,1,'registered');
 RETURN inserted;
END
$fn$;
CREATE FUNCTION enrollment.lookup(p_environment text,p_account text,p_id uuid)
RETURNS TABLE(id uuid,generation uuid,thumbprint text,public_jwk jsonb,version integer,revoked boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $fn$
 SELECT i.id,i.generation,i.thumbprint,i.public_jwk,i.version,i.revoked_at IS NOT NULL
 FROM enrollment.installations i
 WHERE i.environment=p_environment AND i.account=p_account AND i.id=p_id
$fn$;
CREATE FUNCTION enrollment.revoke(p_environment text,p_account text,p_id uuid,p_expected integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
DECLARE current_version integer;
BEGIN
 SELECT i.version INTO current_version FROM enrollment.installations i
 WHERE i.environment=p_environment AND i.account=p_account AND i.id=p_id FOR UPDATE;
 IF NOT FOUND THEN RETURN NULL; END IF;
 -- Repeating the original removal returns the already revoked version.
 IF current_version=2 AND p_expected IN (1,2) THEN RETURN 2; END IF;
 IF current_version<>1 OR p_expected IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 UPDATE enrollment.installations SET version=2,revoked_at=clock_timestamp() WHERE id=p_id;
 INSERT INTO enrollment.events(installation_id,version,kind) VALUES (p_id,2,'revoked');
 RETURN 2;
END
$fn$;
REVOKE ALL ON ALL TABLES IN SCHEMA enrollment FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA enrollment FROM PUBLIC;
GRANT USAGE ON SCHEMA enrollment TO smi_enrollment_service;
GRANT EXECUTE ON FUNCTION enrollment.register(text,text,uuid,text,jsonb,bigint), enrollment.lookup(text,text,uuid), enrollment.revoke(text,text,uuid,integer) TO smi_enrollment_service;
RESET ROLE;
COMMIT;
