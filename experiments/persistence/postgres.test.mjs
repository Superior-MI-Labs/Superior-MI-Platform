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
const sql=statement=>docker(["exec",container,"psql","-X","-U","postgres","-d","postgres","-v","ON_ERROR_STOP=1","-Atq","-c",statement]);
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
});
