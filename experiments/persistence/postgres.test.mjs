// Disposable PostgreSQL mechanism qualification only. NOT a production schema,
// migration, account store, policy engine, or authorization service.
import test from "node:test";
import assert from "node:assert/strict";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {setTimeout as delay} from "node:timers/promises";
const run=promisify(execFile),container=process.env.SMI_FIXTURE_POSTGRES_CONTAINER;
assert.match(container??"",/^[a-f0-9]{12,64}$/,"Dedicated CI container required");
const docker=async args=>(await run("docker",args,{timeout:20000,maxBuffer:256*1024})).stdout.trim();
const sqlAs=(user,database,statement)=>docker(["exec",container,"psql","-X","-U",user,"-d",database,"-v","ON_ERROR_STOP=1","-Atq","-c",statement]);
const sql=statement=>sqlAs("postgres","postgres",statement);
const rows=()=>sql("SELECT id || ':' || version || ':' || active FROM mechanism.records ORDER BY id");
const events=()=>sql("SELECT id || ':' || version FROM mechanism.events ORDER BY id,version");
const revoke=id=>sql("WITH changed AS (UPDATE mechanism.records SET active=false,version=version+1 WHERE id='"+id+"' AND active AND version=1 RETURNING id,version) INSERT INTO mechanism.events SELECT id,version FROM changed RETURNING id");
test("real PostgreSQL: transaction, uniqueness, competing writers and restart (synthetic records only)",async t=>{
 await sql("CREATE SCHEMA mechanism; CREATE TABLE mechanism.records(id text PRIMARY KEY, key_binding text UNIQUE NOT NULL, version integer NOT NULL CHECK(version>0), active boolean NOT NULL); CREATE TABLE mechanism.events(id text REFERENCES mechanism.records(id), version integer, PRIMARY KEY(id,version));");
 await t.test("concurrent creation: one key binding, one committed record",async()=>{
  const outcomes=await Promise.allSettled(["A","B"].map(id=>sql("INSERT INTO mechanism.records VALUES ('"+id+"','same-fixture-key',1,true) ON CONFLICT (key_binding) DO NOTHING RETURNING id")));
  assert.equal(outcomes.filter(r=>r.status==="fulfilled").length,2);
  const winners=outcomes.map(r=>r.value).filter(Boolean);assert.equal(winners.length,1);
  assert.match(winners[0],/^[AB]$/);
  await sql("UPDATE mechanism.records SET id='target' WHERE key_binding='same-fixture-key'; INSERT INTO mechanism.records VALUES ('unrelated','other-fixture-key',1,true)");
  assert.equal(await rows(),"target:1:true\nunrelated:1:true");
  // Deliberately stale backup taken BEFORE revocation; never use it as authority.
  await docker(["exec",container,"pg_dump","-U","postgres","-d","postgres","-Fc","-n","mechanism","-f","/tmp/smi-fixture-before-revoke.dump"]);
 });
 await t.test("explicit rollback and statement failure cannot commit partial revocation",async()=>{
  await sql("BEGIN; UPDATE mechanism.records SET active=false,version=2 WHERE id='target'; INSERT INTO mechanism.events VALUES ('target',2); ROLLBACK;");
  assert.equal(await rows(),"target:1:true\nunrelated:1:true");assert.equal(await events(),"");
  await assert.rejects(sql("BEGIN; UPDATE mechanism.records SET active=false,version=2 WHERE id='target'; INSERT INTO mechanism.events VALUES ('missing',2); COMMIT;"));
  assert.equal(await rows(),"target:1:true\nunrelated:1:true");assert.equal(await events(),"");
 });
 await t.test("concurrent conditional revoke commits once with atomic event; unrelated row unchanged",async()=>{
  const result=await Promise.all([revoke("target"),revoke("target"),revoke("target")]);
  assert.equal(result.filter(x=>x==="target").length,1);
  assert.equal(await rows(),"target:2:false\nunrelated:1:true");assert.equal(await events(),"target:2");
  assert.equal(await revoke("target"),"");
  assert.equal(await sql("UPDATE mechanism.records SET active=true,version=version+1 WHERE id='target' AND active AND version=1 RETURNING id"),"");
  assert.equal(await sql("INSERT INTO mechanism.records VALUES ('replacement','same-fixture-key',1,true) ON CONFLICT (key_binding) DO NOTHING RETURNING id"),"");
 });
 await t.test("database restart preserves revocation, unique binding and event",async()=>{
  await docker(["restart",container]);
  let ready=false;
  for(let n=0;n<25;n++){try{if(await sql("SELECT 1")==="1"){ready=true;break}}catch{}await delay(400)}
  assert.equal(ready,true);
  assert.equal(await rows(),"target:2:false\nunrelated:1:true");assert.equal(await events(),"target:2");
  assert.equal(await revoke("target"),"");
 });

 await t.test("stale backup recovery fails closed; revoke restored active authority before admission",async()=>{
  await sql("CREATE DATABASE mechanism_recovery");
  await docker(["exec",container,"pg_restore","-U","postgres","-d","mechanism_recovery","--no-owner","--no-privileges","/tmp/smi-fixture-before-revoke.dump"]);
  const recovered=statement=>sqlAs("postgres","mechanism_recovery",statement);
  // Prove the danger: stale backup really contains a formerly revoked record as active.
  assert.equal(await recovered("SELECT active FROM mechanism.records WHERE id='target'"),"t");
  assert.equal(await rows(),"target:2:false\nunrelated:1:true");
  // Recovery procedure candidate: keep restored DB isolated; invalidate ALL
  // restored active authority atomically before it could be used. No selective
  // trust in backup flags and no extra online replica required for this step.
  await recovered("BEGIN; WITH changed AS (UPDATE mechanism.records SET active=false,version=version+1 WHERE active RETURNING id,version) INSERT INTO mechanism.events SELECT id,version FROM changed; COMMIT");
  assert.equal(await recovered("SELECT count(*) FROM mechanism.records WHERE active"),"0");
  assert.equal(await recovered("SELECT count(*) FROM mechanism.events"),"2");
  assert.equal(await recovered("SELECT count(*) FROM mechanism.records WHERE id='missing-after-backup'"),"0");
  await assert.rejects(recovered("INSERT INTO mechanism.records VALUES ('reused','same-fixture-key',1,true)"));
  // Restored records are history only; reauthorization must use a fresh record.
  // This fixture does NOT prove a hosted admission gate or prove recovery of
  // records/events created after the backup.
  assert.equal(await rows(),"target:2:false\nunrelated:1:true");
 });
 await t.test("separate real database roles: reader and narrowly authorized conditional revoke",async()=>{
  await sql(`
   CREATE ROLE mechanism_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
   CREATE ROLE mechanism_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
   CREATE ROLE mechanism_revoker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
   ALTER SCHEMA mechanism OWNER TO mechanism_owner;
   ALTER TABLE mechanism.records OWNER TO mechanism_owner;
   ALTER TABLE mechanism.events OWNER TO mechanism_owner;
   REVOKE ALL ON SCHEMA mechanism FROM PUBLIC;
   REVOKE ALL ON ALL TABLES IN SCHEMA mechanism FROM PUBLIC;
   GRANT USAGE ON SCHEMA mechanism TO mechanism_reader,mechanism_revoker;
   GRANT SELECT ON mechanism.records TO mechanism_reader;
   SET ROLE mechanism_owner;
   CREATE FUNCTION mechanism.revoke_record(text,integer) RETURNS text
     LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $fn$
       WITH changed AS (
         UPDATE mechanism.records SET active=false,version=version+1
         WHERE id=$1 AND active AND version=$2 RETURNING id,version
       )
       INSERT INTO mechanism.events SELECT id,version FROM changed RETURNING id
     $fn$;
   REVOKE ALL ON FUNCTION mechanism.revoke_record(text,integer) FROM PUBLIC;
   GRANT EXECUTE ON FUNCTION mechanism.revoke_record(text,integer) TO mechanism_revoker;
   RESET ROLE;
  `);
  // Real restricted login roles through the disposable container's local socket,
  // not SET ROLE from a superuser session. No production network or credentials.
  const reader=statement=>sqlAs("mechanism_reader","postgres",statement);
  const revoker=statement=>sqlAs("mechanism_revoker","postgres",statement);
  assert.equal(await reader("SELECT current_user || ':' || session_user"),"mechanism_reader:mechanism_reader");
  assert.equal(await revoker("SELECT current_user || ':' || session_user"),"mechanism_revoker:mechanism_revoker");
  assert.equal(await reader("SELECT count(*) FROM mechanism.records"),"2");
  for(const statement of ["UPDATE mechanism.records SET active=true","DELETE FROM mechanism.records","INSERT INTO mechanism.events VALUES ('target',3)","TRUNCATE mechanism.records CASCADE","CREATE TABLE mechanism.forbidden(id text)","SET ROLE mechanism_owner","SELECT mechanism.revoke_record('unrelated',1)"])
   await assert.rejects(reader(statement));
  for(const statement of ["SELECT * FROM mechanism.records","UPDATE mechanism.records SET active=true","DELETE FROM mechanism.events","ALTER TABLE mechanism.records DISABLE TRIGGER ALL","SET ROLE mechanism_owner"])
   await assert.rejects(revoker(statement));
  assert.equal(await revoker("SELECT mechanism.revoke_record('unrelated',2)"),"");
  assert.equal(await revoker("SELECT mechanism.revoke_record('unrelated',1)"),"unrelated");
  assert.equal(await revoker("SELECT mechanism.revoke_record('unrelated',1)"),"");
  assert.equal(await rows(),"target:2:false\nunrelated:2:false");
  assert.equal(await events(),"target:2\nunrelated:2");
 });
});
