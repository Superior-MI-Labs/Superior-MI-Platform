// Disposable PostgreSQL enrollment candidate exercised with the actual
// independently owned signer and shared proof verifier. No hosted DB or
// real user/consent, no HTTP endpoint, and no production DB adapter.
import test from "node:test";
import assert from "node:assert/strict";
import {execFile,execFileSync} from "node:child_process";
import {promisify} from "node:util";
import {readFile} from "node:fs/promises";
import {createHash,randomUUID} from "node:crypto";
import {join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
import {setTimeout as delay} from "node:timers/promises";
import {createServer} from "node:net";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
import {beginFixtureAttempt as beginEnrollmentAttempt} from "../installation-proof/enrollment-fixture.mjs";
import {createPendingEnrollments} from "../installation-proof/pending-enrollments.mjs";
import {createEnrollmentStore} from "./driver/enrollment-store.mjs";
import {generateKeyPair,SignJWT,exportJWK,createLocalJWKSet,decodeJwt} from "jose";
const run=promisify(execFile), container=process.env.SMI_FIXTURE_POSTGRES_CONTAINER,root=process.env.SMI_EXTENSION_ROOT;
assert.match(container??"",/^[a-f0-9]{12,64}$/);
assert.ok(root&&isAbsolute(root));
assert.equal(execFileSync("git",["rev-parse","HEAD"],{cwd:root,encoding:"utf8"}).trim(),"9fd8c1042697f6645cdc44f6ecfa2284c1fbfc74");
const path=join(root,"website/sdk/installation-proof.js"),bytes=await readFile(path);
assert.equal(createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex"),"6034448e2428a888c268dbcdbacb19868c784f3c");
const {createInstallationKey}=await import(pathToFileURL(path).href);
const pluginRoot=process.env.SMI_PLUGIN_ROOT;
assert.ok(pluginRoot&&isAbsolute(pluginRoot));
assert.equal(execFileSync("git",["rev-parse","HEAD"],{cwd:pluginRoot,encoding:"utf8"}).trim(),"66bed4310abfcee9165fa6d817b5f24d78e9b1b7");
const {createStagingIdentityVerifiers,MCP_CLIENT}=await import(pathToFileURL(join(pluginRoot,"src/staging-identity.mjs")).href);
const docker=async args=>(await run("docker",args,{timeout:20000,maxBuffer:256*1024})).stdout.trim();
const sql=(user,statement)=>docker(["exec",container,"psql","-X","-U",user,"-d","postgres","-v","ON_ERROR_STOP=1","-Atq","-c",statement]);
const admin=statement=>sql("postgres",statement), service=statement=>sql("smi_enrollment_service",statement);
// Fixture-only SQL literal escaping; production callers must use bound
// parameters through a reviewed database adapter, never build SQL strings.
const lit=value=>"'"+String(value).replaceAll("'","''")+"'";
const resource="https://gateway.example.test/companion", env="fixture-staging";
const register=(account,p,patch={})=>{
 const v={environment:env,account,generation:p.generation,thumbprint:p.thumbprint,jwk:p.jwk,deadline:p.deadline,...patch};
 return service("SELECT enrollment.register("+[v.environment,v.account,v.generation,v.thumbprint,JSON.stringify(v.jwk)].map(lit).join(",")+","+v.deadline+")");
};
const lookup=(account,id,environment=env)=>service("SELECT version || ':' || revoked FROM enrollment.lookup("+[environment,account,id].map(lit).join(",")+")");
const revoke=(account,id,version=1,environment=env)=>service("SELECT enrollment.revoke("+[environment,account,id].map(lit).join(",")+","+version+")");
// Discover the current mapping of this disposable database after restart.
const fixturePassword="fixture-driver-only";
async function fixturePort(){
 const mapped=await docker(["port",container,"5432/tcp"]);
 const ipv4=mapped.split("\n").find(line=>/^0\.0\.0\.0:\d+$/.test(line.trim()));
 assert.ok(ipv4,"current fixture port mapping unavailable");
 return Number(ipv4.trim().split(":").pop());
}
async function fixtureStore(t,options={}){
 const port=await fixturePort();
 await admin("ALTER ROLE smi_enrollment_service PASSWORD "+lit(fixturePassword));
 const store=createEnrollmentStore({port,password:fixturePassword,isReady:()=>true,...options});
 t.after(()=>store.close());
 return store;
}
async function proved(t){
 const key=await createInstallationKey({resource});t.after(()=>key.close());
 const proof=await createInstallationProofChallenge({resource,purpose:"enroll",publicJwk:key.publicJwk,authExpiresAt:Date.now()+60000});
 const receipt=await proof.verify(await key.prove(proof.challenge,"enroll"));
 assert.equal(receipt.keyThumbprint,key.keyThumbprint);
 return {generation:randomUUID(),thumbprint:receipt.keyThumbprint,jwk:key.publicJwk,deadline:proof.challenge.expiresAt};
}
test("actual proof-derived enrollment storage with scoped transactional operations",async t=>{
 await admin(await readFile(new URL("./enrollment-candidate.sql",import.meta.url),"utf8"));
 assert.equal(await service("SELECT current_user || ':' || session_user"),"smi_enrollment_service:smi_enrollment_service");
 let p,id,otherId,winner;
 await t.test("competing owners cannot claim one proof-derived key or generation twice",async()=>{
  p=await proved(t);
  const values=await Promise.all(["fixture-A","fixture-B"].map(account=>register(account,p)));
  assert.equal(values.filter(Boolean).length,1);
  winner=values[0]?"fixture-A":"fixture-B";id=values.find(Boolean);
  assert.match(id,/^[a-f0-9-]{36}$/);
  assert.equal(await lookup(winner,id),"1:false");
  assert.equal(await lookup(winner==="fixture-A"?"fixture-B":"fixture-A",id),"");
  assert.equal(await lookup(winner,id,"fixture-other"),"");
  assert.equal(await register(winner,p),"");
  const another=await proved(t);
  assert.equal(await register(winner,another,{generation:p.generation}),"");
  otherId=await register(winner,another);
  assert.ok(otherId);
  assert.equal(await admin("SELECT count(*) FROM enrollment.events WHERE kind='registered'"),"2");
 });
 await t.test("wrong owner, stale revision and direct SQL access deny; revoked binding remains retired",async()=>{
  assert.equal(await revoke(winner==="fixture-A"?"fixture-B":"fixture-A",id),"");
  assert.equal(await revoke(winner,id,1,"fixture-other"),"");
  assert.equal(await revoke(winner,id,0),"");
  for(const statement of ["SELECT * FROM enrollment.installations","SELECT * FROM enrollment.events","UPDATE enrollment.installations SET version=1","DELETE FROM enrollment.installations","INSERT INTO enrollment.events VALUES (gen_random_uuid(),1,'registered')","SET ROLE smi_enrollment_owner","CREATE TABLE enrollment.forbidden(id text)"])
   await assert.rejects(service(statement));
  assert.equal(await lookup(winner,id),"1:false");
  const values=await Promise.all([1,1,1].map(v=>revoke(winner,id,v)));
  assert.deepEqual(values,["2","2","2"]);
  assert.equal(await lookup(winner,id),"2:true");
  assert.equal(await lookup(winner,otherId),"1:false");
  assert.equal(await admin("SELECT count(*) FROM enrollment.events WHERE kind='revoked'"),"1");
  for(const account of ["fixture-A","fixture-B"])assert.equal(await register(account,p,{deadline:Date.now()+30000}),"");
 });
 await t.test("expired proof deadline and failed event insertion cannot leave an enrollment",async()=>{
  const expired=await proved(t);assert.equal(await register(winner,expired,{deadline:Date.now()-1}),"");
  const fresh=await proved(t);
  for(const jwk of [{...fresh.jwk,kty:null},{...fresh.jwk,crv:null},{...fresh.jwk,x:null},{...fresh.jwk,d:"never-store-private-material"},{kty:"EC",crv:"P-256"}])
   await assert.rejects(register(winner,fresh,{jwk}));
  assert.equal(await admin("SELECT count(*) FROM enrollment.installations"),"2");
  // Force a real transaction failure, then restore the fixture constraint.
  await admin("ALTER TABLE enrollment.events ADD CONSTRAINT fixture_fail CHECK (kind<>'registered') NOT VALID");
  try{await assert.rejects(register(winner,fresh));assert.equal(await admin("SELECT count(*) FROM enrollment.installations"),"2")}
  finally{await admin("ALTER TABLE enrollment.events DROP CONSTRAINT fixture_fail")}
  // Known rollback only; use a separate newly proved candidate. Never model
  // an unknown commit outcome as a safe retry of a consumed challenge.
  const recovered=await register(winner,await proved(t));assert.ok(recovered);
  assert.equal(await admin("SELECT count(*) FROM enrollment.events WHERE kind='registered'"),"3");
 });
 await t.test("unavailable database produces no authorized result; restart preserves retirement and events",async()=>{
  await docker(["stop",container]);
  try{await assert.rejects(lookup(winner,id));await assert.rejects(revoke(winner,otherId))}
  finally{await docker(["start",container])}
  let ready=false;
  for(let n=0;n<25;n++){try{if(await admin("SELECT 1")==="1"){ready=true;break}}catch{}await delay(400)}
  assert.equal(ready,true);
  assert.equal(await lookup(winner,id),"2:true");
  assert.equal(await lookup(winner,otherId),"1:false");
  assert.equal(await admin("SELECT count(*) FROM enrollment.events WHERE kind='revoked'"),"1");
  assert.equal(await register(winner,p,{deadline:Date.now()+30000}),"");
 });
 await t.test("actual storage commit through shared one-use attempt; lost reply reconciles without replay",async()=>{
  const key=await createInstallationKey({resource});t.after(()=>key.close());
  const ctx={environment:env,account:winner,client:"fixture-extension",resource,consent:"fixture-consent",context:"personal",generation:randomUUID(),approval:"fixture-approval",approved:true,active:true,expiresAt:Date.now()+60000};
  const store=await fixtureStore(t);
  let calls=0;
  const p=await beginEnrollmentAttempt({current:async()=>({...ctx}),publicJwk:key.publicJwk,commit:async(write,options)=>{
   calls++;
   const record=await store.register(write,options);
   assert.ok(record?.id);throw Error("simulated lost response after real durable commit");
  }});
  const signed=await key.prove(p.challenge,"enroll");
  await assert.rejects(p.redeem(signed),{code:"outcome-unknown"});
  await assert.rejects(p.redeem(signed),{code:"denied"});assert.equal(calls,1);
  const binding=(account,generation=ctx.generation,thumbprint=key.keyThumbprint)=>store.reconcile({environment:env,account},generation,thumbprint);
  const record=await binding(winner);assert.equal(record.version,1);assert.equal(record.revoked,false);
  assert.equal(await binding(winner==="fixture-A"?"fixture-B":"fixture-A"),null);
  assert.equal(await binding(winner,randomUUID()),null);
  assert.equal(await store.revoke({environment:env,account:winner},record.id,1),2);
  assert.deepEqual(await binding(winner),{id:record.id,version:2,revoked:true});
 });

 await t.test("real gateway verifier, actual signer and PostgreSQL commit share a fresh trusted account boundary",async()=>{
  const origin="https://gateway.example.test",issuer="https://auth.example.test",client="client_fixtureExtension";
  const pair=await generateKeyPair("RS256",{extractable:true});
  const keyResolver=createLocalJWKSet({keys:[{...await exportJWK(pair.publicKey),kid:"fixture",alg:"RS256"}]});
  let active=true,unavailable=false,checks=0,commits=0;
  const verifier=createStagingIdentityVerifiers({origin,issuer,companionClientId:client,subjects:["fixture-A","fixture-B"],introspectionClientId:"client_fixtureVerifier",introspectionClientSecret:"fixture-only",keyResolver,
   fetchImpl:async(url,request)=>{
    checks++;
    assert.equal(url.href,issuer+"/oauth2/introspection");
    if(unavailable)throw Error("synthetic provider unavailable");
    return Response.json({...decodeJwt(request.body.get("token")),active,token_type:"access_token"});
   }});
  async function sign(patch={}){
   const iat=Math.floor(Date.now()/1000);
   return new SignJWT({iss:issuer,aud:resource,sub:"fixture-A",client_id:client,sid:"fixture-consent-A",jti:randomUUID(),scope:"openid",iat,exp:iat+120,...patch}).setProtectedHeader({alg:"RS256",kid:"fixture"}).sign(pair.privateKey);
  }
  const key=await createInstallationKey({resource});t.after(()=>key.close());
  const tokenA=await sign(),tokenB=await sign({sub:"fixture-B"}),otherConsent=await sign({sid:"fixture-consent-new"});
  const orgToken=await sign({org_id:"fixture-org"}),mcpToken=await sign({aud:origin+"/mcp",client_id:MCP_CLIENT});
  const generation=randomUUID();
  let token=tokenA,approval={account:"fixture-A",generation,thumbprint:key.keyThumbprint,id:"fixture-approval",approved:true};
  // ONLY fixture authority: the real gateway verifier derives the actor,
  // whereas approval/generation still stand for a trusted future UI source.
  // No caller-supplied principal, arbitrary origin, or raw token enters SQL.
  function currentFor(requestToken){return async()=>{
   const actor=await verifier.verifyCompanion(requestToken);
   const a=approval;
   if(actor.organization!==undefined||a?.approved!==true||a.account!==actor.subject||a.generation!==generation||a.thumbprint!==key.keyThumbprint)throw Error("approval denied");
   return {environment:env,account:actor.subject,client:actor.clientId,resource:actor.audience,consent:actor.consentId,context:"personal",generation:a.generation,approval:a.id,approved:true,active:true,expiresAt:actor.expiresAt};
  }}
  const store=await fixtureStore(t);
  const pending=createPendingEnrollments();t.after(()=>pending.shutdown());
  const scope={environment:env,account:"fixture-A",generation};
  const begin=async()=>{
   const challenge=await pending.begin({scope,current:currentFor(token),publicJwk:key.publicJwk});
   return {challenge,redeem:signed=>pending.redeem({scope,attemptId:challenge.challengeId,signed,current:currentFor(token),commit:async(write,options)=>{
   commits++;
   assert.deepEqual(Object.keys(write).sort(),["account","deadline","environment","generation","publicJwk","thumbprint"]);
   return store.register(write,options);
  }})};
  };
  const initial=await admin("SELECT count(*) FROM enrollment.installations");
  // Role and organization substitutes must never issue an enrollment proof.
  for(const wrong of [mcpToken,orgToken,tokenB]){
   token=wrong;await assert.rejects(begin(),{code:"denied"});
  }
  token=tokenA;
  // The same real verifier checks the current credential again before
  // redemption. An altered consent, revoked token or unavailable provider
  // cannot reach the durable store even with valid key possession.
  for(const change of ["account","consent","inactive","unavailable","approval","key"]){
   token=tokenA;active=true;unavailable=false;approval={account:"fixture-A",generation,thumbprint:key.keyThumbprint,id:"fixture-approval",approved:true};
   const p=await begin(),signed=await key.prove(p.challenge,"enroll");
   if(change==="account"){token=tokenB;approval={...approval,account:"fixture-B"};}
   if(change==="consent")token=otherConsent;
   if(change==="inactive")active=false;
   if(change==="unavailable")unavailable=true;
   if(change==="approval")approval={...approval,id:"fixture-approval-new"};
   if(change==="key")approval={...approval,thumbprint:"different-key"};
   await assert.rejects(p.redeem(signed),{code:"denied"});
   assert.equal(commits,0);
  }
  assert.equal(await admin("SELECT count(*) FROM enrollment.installations"),initial);
  token=tokenA;active=true;unavailable=false;approval={account:"fixture-A",generation,thumbprint:key.keyThumbprint,id:"fixture-approval",approved:true};
  const before=checks,p=await begin(),signed=await key.prove(p.challenge,"enroll"),record=await p.redeem(signed);
  assert.equal(checks-before,5);assert.equal(commits,1);assert.equal(pending.pendingCount(),0);
  assert.equal(record.account,"fixture-A");assert.equal(record.thumbprint,key.keyThumbprint);
  assert.equal((await store.lookup(scope,record.id)).revoked,false);
  assert.equal(await store.lookup({...scope,account:"fixture-B"},record.id),null);
  await assert.rejects(p.redeem(signed),{code:"denied"});
  assert.equal(await store.revoke(scope,record.id,1),2);
  assert.equal((await store.lookup(scope,record.id)).revoked,true);
 });

 await t.test("actual stale enrollment restore stays isolated; missing post-backup tombstones prohibit reopening",async()=>{
  // Source contains synthetic records only. This backup predates both a
  // revocation of a present key and registration/removal of an absent key.
  const present=await proved(t),presentId=await register(winner,present);
  assert.ok(presentId);
  await docker(["exec",container,"pg_dump","-U","postgres","-d","postgres","-Fc","-n","enrollment","-f","/tmp/smi-enrollment-before-revoke.dump"]);
  assert.equal(await revoke(winner,presentId),"2");
  const absent=await proved(t),absentId=await register(winner,absent);
  assert.ok(absentId);assert.equal(await revoke(winner,absentId),"2");
  const db="enrollment_recovery";
  const restored=(user,statement)=>docker(["exec",container,"psql","-X","-U",user,"-d",db,"-v","ON_ERROR_STOP=1","-Atq","-c",statement]);
  const recovered=statement=>restored("postgres",statement);
  const recoveredService=statement=>restored("smi_enrollment_service",statement);
  // Disable connections at database creation, then remove default CONNECT
  // before temporarily enabling administrator-only restore connections.
  await admin("CREATE DATABASE "+db+" OWNER smi_enrollment_owner ALLOW_CONNECTIONS false");
  await admin("REVOKE ALL ON DATABASE "+db+" FROM PUBLIC,smi_enrollment_service; ALTER DATABASE "+db+" ALLOW_CONNECTIONS true");
  assert.equal(await admin("SELECT has_database_privilege('smi_enrollment_service','"+db+"','CONNECT')"),"f");
  await assert.rejects(recoveredService("SELECT 1"));
  // Restore as the actual non-login owner, not a superuser SECURITY DEFINER
  // function owner. Restore no ACL; do not regrant runtime access.
  await docker(["exec",container,"pg_restore","-U","postgres","-d",db,"--role=smi_enrollment_owner","--no-owner","--no-privileges","--exit-on-error","/tmp/smi-enrollment-before-revoke.dump"]);
  assert.equal(await recovered("SELECT version FROM enrollment.installations WHERE id="+lit(presentId)),"1");
  assert.equal(await recovered("SELECT count(*) FROM enrollment.installations WHERE id="+lit(absentId)),"0");
  assert.equal(await recovered("SELECT count(*) FROM enrollment.events WHERE installation_id="+lit(absentId)),"0");
  assert.equal(await recovered("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='enrollment' AND p.prosecdef AND pg_get_userbyid(p.proowner)<>'smi_enrollment_owner'"),"0");
  const recovery=await readFile(new URL("./enrollment-recovery.sql",import.meta.url),"utf8");
  // Force real event-write failure. Invalidation is all-or-nothing; no
  // recovery completion is reported and the service remains disconnected.
  await recovered("ALTER TABLE enrollment.events ADD CONSTRAINT fixture_recovery_fail CHECK (kind<>'revoked') NOT VALID");
  try{await assert.rejects(recovered(recovery));assert.equal(await recovered("SELECT version FROM enrollment.installations WHERE id="+lit(presentId)),"1")}
  finally{await recovered("ALTER TABLE enrollment.events DROP CONSTRAINT fixture_recovery_fail")}
  await assert.rejects(recoveredService("SELECT 1"));
  await recovered(recovery);
  assert.equal(await recovered("SELECT count(*) FROM enrollment.installations WHERE revoked_at IS NULL OR version<>2"),"0");
  assert.equal(await recovered("SELECT version FROM enrollment.installations WHERE id="+lit(presentId)),"2");
  assert.equal(await recovered("SELECT count(*) FROM enrollment.events WHERE installation_id="+lit(presentId)+" AND version=2 AND kind='revoked'"),"1");
  const eventCount=await recovered("SELECT count(*) FROM enrollment.events");
  await recovered(recovery);assert.equal(await recovered("SELECT count(*) FROM enrollment.events"),eventCount);
  assert.equal(await recovered("SELECT count(*) FROM enrollment.installations WHERE thumbprint="+lit(present.thumbprint)),"1");
  assert.equal(await recovered("SELECT count(*) FROM enrollment.installations WHERE thumbprint="+lit(absent.thumbprint)),"0");
  // Even if CONNECT is accidentally granted, schema/function ACLs deny the
  // runtime role. Never use this transient test as a reopen procedure.
  await admin("GRANT CONNECT ON DATABASE "+db+" TO smi_enrollment_service");
  try{
   assert.equal(await recoveredService("SELECT current_user"),"smi_enrollment_service");
   await assert.rejects(recoveredService("SELECT * FROM enrollment.lookup("+[env,winner,presentId].map(lit).join(",")+")"));
   await assert.rejects(recoveredService("SELECT enrollment.revoke("+[env,winner,presentId].map(lit).join(",")+",1)"));
   await assert.rejects(recoveredService("SELECT enrollment.register("+[env,winner,absent.generation,absent.thumbprint,JSON.stringify(absent.jwk)].map(lit).join(",")+","+(Date.now()+30000)+")"));
  }finally{await admin("REVOKE CONNECT ON DATABASE "+db+" FROM smi_enrollment_service")}
  await assert.rejects(recoveredService("SELECT 1"));
  // Finally lock the restored database completely. The current source
  // retained both tombstones; the stale dump did not. No automatic reopen.
  await admin("ALTER DATABASE "+db+" ALLOW_CONNECTIONS false");
  await assert.rejects(recovered("SELECT 1"));
  assert.equal(await lookup(winner,presentId),"2:true");
  assert.equal(await lookup(winner,absentId),"2:true");
  assert.equal(await lookup(winner,otherId),"1:false");
 });

 await t.test("parameterized driver enforces scope, readiness, lock budget and request abort",async()=>{
  const port=await fixturePort(),password=fixturePassword;
  let ready=false;
  const store=await fixtureStore(t,{isReady:()=>ready,max:2});
  const scope={environment:env,account:"driver-fixture"};
  const p=await proved(t),write={...scope,generation:p.generation,thumbprint:p.thumbprint,publicJwk:p.jwk,deadline:p.deadline};
  await assert.rejects(store.register(write),{code:"unavailable"});
  ready=true;
  const record=await store.register(write);assert.ok(record.id);
  assert.equal((await store.lookup(scope,record.id)).version,1);
  assert.equal(await store.lookup({...scope,account:"driver-fixture' OR '1'='1"},record.id),null);
  assert.equal(await store.lookup({...scope,account:"other"},record.id),null);
  assert.equal((await store.reconcile(scope,p.generation,p.thumbprint)).id,record.id);
  assert.equal(await store.register(write),null);
  // Actual competing row lock. Hold it until after the adapter's lock timeout.
  const lock=run("docker",["exec",container,"psql","-X","-U","postgres","-d","postgres","-v","ON_ERROR_STOP=1","-Atq","-c","BEGIN; SELECT id FROM enrollment.installations WHERE id="+lit(record.id)+" FOR UPDATE; SELECT pg_sleep(2); ROLLBACK"],{timeout:10000});
  let held=false;
  for(let i=0;i<30;i++){
   if(Number(await admin("SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND query LIKE '%pg_sleep(2)%' AND wait_event='PgSleep'"))>0){held=true;break}
   await delay(50);
  }
  try{
   assert.equal(held,true);
   const started=Date.now();await assert.rejects(store.revoke(scope,record.id,1,{deadline:Date.now()+1500}),{code:"outcome-unknown"});
   assert.ok(Date.now()-started<1800);
  }finally{await lock}
  assert.equal((await store.lookup(scope,record.id)).version,1);
  const abort=new AbortController();abort.abort();
  await assert.rejects(store.revoke(scope,record.id,1,{signal:abort.signal}),{code:"unavailable"});
  assert.equal(await store.revoke(scope,record.id,1),2);
  assert.equal((await store.reconcile(scope,p.generation,p.thumbprint)).revoked,true);
  ready=false;await assert.rejects(store.lookup(scope,record.id),{code:"unavailable"});
  // A recovered database is disconnected, even if a caller erroneously
  // supplies a true readiness callback. No actual recovery reopen here.
  const recovered=createEnrollmentStore({port,password,database:"enrollment_recovery",isReady:()=>true});t.after(()=>recovered.close());
  await assert.rejects(recovered.lookup(scope,record.id),{code:"unavailable"});
 });

 await t.test("actual submitted query abort denies result and overload does not queue hidden work",async t=>{
  const store=await fixtureStore(t,{max:1});
  const scope={environment:env,account:"abort-fixture"};
  const p=await proved(t),record=await store.register({...scope,generation:p.generation,thumbprint:p.thumbprint,publicJwk:p.jwk,deadline:p.deadline});
  assert.ok(record.id);
  const lock=run("docker",["exec",container,"psql","-X","-U","postgres","-d","postgres","-v","ON_ERROR_STOP=1","-Atq","-c","BEGIN; SELECT id FROM enrollment.installations WHERE id="+lit(record.id)+" FOR UPDATE; SELECT pg_sleep(2); ROLLBACK"],{timeout:10000});
  const lockSettled=lock.then(()=>true,()=>false);
  const abort=new AbortController();
  try{
   let held=false;
   for(let i=0;i<30;i++){
    if(Number(await admin("SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND query LIKE '%pg_sleep(2)%' AND wait_event='PgSleep'"))>0){held=true;break}
    await delay(25);
   }
   assert.equal(held,true);
   const operation=store.revoke(scope,record.id,1,{signal:abort.signal,deadline:Date.now()+1500});
   const rejected=assert.rejects(operation,{code:"outcome-unknown",stage:"submitted"});
   await assert.rejects(store.lookup(scope,record.id),{code:"unavailable"});
   let submitted=false;
   for(let i=0;i<10;i++){
    const count=await admin("SELECT count(*) FROM pg_stat_activity WHERE application_name='smi-enrollment-fixture' AND wait_event_type='Lock' AND query LIKE 'SELECT enrollment.revoke(%'");
    if(Number(count)>0){submitted=true;break}
    await delay(10);
   }
   abort.abort();
   await rejected;
   assert.equal(submitted,true,"observe real submitted write before abort");
  }finally{abort.abort();assert.equal(await lockSettled,true)}
  // Cancellation is not a rollback receipt. Independently reconcile state.
  const actual=await store.reconcile(scope,p.generation,p.thumbprint);
  assert.equal(actual.id,record.id);
  assert.equal(actual.version,1);
  assert.equal(actual.revoked,false);
  assert.equal(await store.revoke(scope,record.id,1),2);
  assert.equal((await store.lookup(scope,record.id)).revoked,true);
 });

 await t.test("stalled TCP handshake is bounded and closes the failed client",async()=>{
  const sockets=new Set();
  const server=createServer(socket=>{sockets.add(socket);socket.on("error",()=>{});socket.on("close",()=>sockets.delete(socket));socket.resume()});
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve)});
  const store=createEnrollmentStore({port:server.address().port,password:fixturePassword,isReady:()=>true,max:1});
  try{
   const started=Date.now();
   await assert.rejects(store.lookup({environment:env,account:"stall-fixture"},randomUUID()),{code:"unavailable",stage:"connect"});
   assert.ok(Date.now()-started<2500,"connection deadline");
   for(let i=0;i<20&&sockets.size;i++)await delay(25);
   assert.equal(sockets.size,0);
  }finally{
   await store.close();
   for(const socket of sockets)socket.destroy();
   await new Promise(resolve=>server.close(resolve));
  }
 });

});
