// Exercise the actual independently owned extension SDK against Platform.
// No copied signer, browser installation, real account, endpoint or grant.
import test from "node:test";
import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import {execFileSync} from "node:child_process";
import {join,isAbsolute} from "node:path";
import {pathToFileURL} from "node:url";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
const root=process.env.SMI_EXTENSION_ROOT;
assert.ok(root&&isAbsolute(root),"Set SMI_EXTENSION_ROOT to the exact reviewed checkout");
assert.equal(execFileSync("git",["rev-parse","HEAD"],{cwd:root,encoding:"utf8"}).trim(),"9fd8c1042697f6645cdc44f6ecfa2284c1fbfc74");
const path=join(root,"website/sdk/installation-proof.js"),bytes=await readFile(path);
assert.equal(createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex"),"6034448e2428a888c268dbcdbacb19868c784f3c");
const {createInstallationKey}=await import(pathToFileURL(path).href);
const resource="https://gateway.example.test/companion",epoch=1700000000123;
async function fixture(t){
 let at=epoch;const now=()=>at;
 const key=await createInstallationKey({resource,now});t.after(()=>key.close());
 return {key,advance:n=>at+=n,issue:(patch={})=>createInstallationProofChallenge({resource,purpose:"enroll",publicJwk:key.publicJwk,authExpiresAt:epoch+60000,now,...patch})};
}
test("actual extension signer and Platform verifier agree on key, exact bytes and both purposes",async t=>{
 const f=await fixture(t);
 for(const purpose of ["enroll","connect"]){
  const p=await f.issue({purpose}),proof=await f.key.prove(p.challenge,purpose);
  assert.equal(proof.split(".").slice(0,2).join("."),p.challenge.signingInput);
  assert.deepEqual(await p.verify(proof),{keyThumbprint:f.key.keyThumbprint,purpose,challengeId:p.challenge.challengeId});
  await assert.rejects(p.verify(proof),{code:"denied"});
 }
});
test("cross-key, resource and purpose substitution never produces a valid proof",async t=>{
 const a=await fixture(t),b=await fixture(t);
 for(const p of [await a.issue({publicJwk:b.key.publicJwk}),await a.issue({resource:"https://other.example.test/companion"}),await a.issue({purpose:"connect"})])await assert.rejects(a.key.prove(p.challenge,"enroll"),/denied/);
 const p=await a.issue(),q=await b.issue(),wrong=await b.key.prove(q.challenge,"enroll");
 await assert.rejects(p.verify(wrong),{code:"denied"});
 await assert.rejects(p.verify(await a.key.prove(p.challenge,"enroll")),{code:"denied"});
});
test("modified challenge, tampered signature and replay across challenge instances fail closed",async t=>{
 const f=await fixture(t),p=await f.issue(),q=await f.issue();
 await assert.rejects(f.key.prove({...p.challenge,challengeId:q.challenge.challengeId},"enroll"),/denied/);
 const proof=await f.key.prove(p.challenge,"enroll");
 await assert.rejects(q.verify(proof),{code:"denied"});
 const [h,b,s]=proof.split("."),raw=Buffer.from(s,"base64url");raw[0]^=1;
 await assert.rejects(p.verify(h+"."+b+"."+raw.toString("base64url")),{code:"denied"});
 await assert.rejects(p.verify(proof),{code:"denied"});
});
test("server credential expiry also bounds signer, and revocation during verification denies",async t=>{
 const f=await fixture(t),p=await f.issue({authExpiresAt:epoch+5000}),proof=await f.key.prove(p.challenge,"enroll");
 assert.ok(p.challenge.expiresAt<=epoch+5000);
 f.advance(p.challenge.expiresAt-epoch);
 await assert.rejects(f.key.prove(p.challenge,"enroll"),/denied/);
 await assert.rejects(p.verify(proof),{code:"denied"});
 const q=await f.issue(),signed=await f.key.prove(q.challenge,"enroll"),pending=q.verify(signed);
 q.revoke();await assert.rejects(pending,{code:"denied"});
});
test("concurrent presentations consume exactly one challenge and closing signer rejects late results",async t=>{
 const f=await fixture(t),p=await f.issue(),proof=await f.key.prove(p.challenge,"enroll");
 const results=await Promise.allSettled([p.verify(proof),p.verify(proof),p.verify(proof)]);
 assert.equal(results.filter(x=>x.status==="fulfilled").length,1);
 const q=await f.issue(),pending=f.key.prove(q.challenge,"enroll");f.key.close();
 await assert.rejects(pending,/denied/);
 await assert.rejects(f.key.prove(q.challenge,"enroll"),/unavailable/);
});

test("mutated challenge after signing starts cannot change signed bytes or lifetime",async t=>{
 const f=await fixture(t),p=await f.issue(),mutable={...p.challenge};
 const pending=f.key.prove(mutable,"enroll");mutable.signingInput="changed";mutable.expiresAt=epoch+99999999;
 assert.equal((await p.verify(await pending)).keyThumbprint,f.key.keyThumbprint);
});

import {createEnrollmentFixture,beginFixtureAttempt as beginEnrollmentAttempt} from "./enrollment-fixture.mjs";
async function enrollment(t){
 let at=epoch,ctx={environment:"staging",account:"A",client:"extension",resource,consent:"consent-A",context:"personal",generation:"install-A",approval:"approval-A",approved:true,active:true,expiresAt:epoch+60000};
 const key=await createInstallationKey({resource,now:()=>at});t.after(()=>key.close());
 const model=createEnrollmentFixture({current:()=>ctx,now:()=>at});
 return {model,key,patch:p=>{ctx={...ctx,...p}},advance:n=>at+=n,begin:()=>model.begin(key.publicJwk)};
}
test("enrollment requires live approval and exact proof, not a grant",async t=>{
 const f=await enrollment(t);f.patch({approved:false});await assert.rejects(f.begin(),/denied/i);
 f.patch({approved:true});const p=await f.begin(),signed=await f.key.prove(p.challenge,"enroll"),r=await p.redeem(signed);
 assert.equal(r.thumbprint,f.key.keyThumbprint);assert.equal(r.account,"A");assert.equal(r.version,1);
 assert.equal(Object.hasOwn(r,"grant"),false);assert.equal(f.model.eligible(r.id,1,r.thumbprint),true);
 await assert.rejects(p.redeem(signed),/denied/i);
});
test("account, environment, consent, generation and approval changes invalidate pending enrollment",async t=>{
 for(const patch of [{account:"B"},{environment:"other"},{consent:"other"},{generation:"other"},{approval:"other"},{context:"org:other"},{active:false},{approved:false}]){
  const f=await enrollment(t),p=await f.begin(),signed=await f.key.prove(p.challenge,"enroll");f.patch(patch);await assert.rejects(p.redeem(signed),/denied/i);
 }
});
test("approval change, cancellation or unavailable authority during signature verification prevents commit",async t=>{
 for(const action of [(f,p)=>f.patch({approval:"changed"}),(f,p)=>p.cancel(),(f,p)=>f.model.setAvailable(false)]){
  const f=await enrollment(t),p=await f.begin(),signed=await f.key.prove(p.challenge,"enroll"),pending=p.redeem(signed);action(f,p);await assert.rejects(pending,/denied/i);
 }
});
test("two valid competing proofs cannot establish two records for the same key",async t=>{
 const f=await enrollment(t),a=await f.begin(),b=await f.begin();
 const sa=await f.key.prove(a.challenge,"enroll"),sb=await f.key.prove(b.challenge,"enroll");
 const outcomes=await Promise.allSettled([a.redeem(sa),b.redeem(sb)]);assert.equal(outcomes.filter(x=>x.status==="fulfilled").length,1);
});
test("revocation is scoped, versioned and cannot reactivate or transfer a retired key",async t=>{
 const f=await enrollment(t),p=await f.begin(),r=await p.redeem(await f.key.prove(p.challenge,"enroll"));
 f.patch({account:"B"});assert.throws(()=>f.model.revoke(r.id,1),/denied/i);assert.equal(f.model.eligible(r.id,1,r.thumbprint),false);
 f.patch({account:"A"});assert.throws(()=>f.model.revoke(r.id,0),/denied/i);
 const revoked=f.model.revoke(r.id,1);assert.equal(revoked.version,2);assert.equal(f.model.revoke(r.id,1),revoked);assert.equal(f.model.eligible(r.id,1,r.thumbprint),false);
 for(const account of ["A","B"]){f.patch({account});const q=await f.begin();await assert.rejects(q.redeem(await f.key.prove(q.challenge,"enroll")),/denied/i)}
});
test("credential expiry or storage unavailability denies enrollment and existing eligibility",async t=>{
 const f=await enrollment(t),p=await f.begin(),r=await p.redeem(await f.key.prove(p.challenge,"enroll"));
 const q=await f.begin(),signed=await f.key.prove(q.challenge,"enroll");f.advance(60000);await assert.rejects(q.redeem(signed),/denied/i);assert.equal(f.model.eligible(r.id,1,r.thumbprint),false);
 f.patch({expiresAt:epoch+120000});f.model.setAvailable(false);assert.equal(f.model.eligible(r.id,1,r.thumbprint),false);await assert.rejects(f.begin(),/denied/i);
});


test("async authority, cancellation and late commit result are separate boundaries",async t=>{
 const key=await createInstallationKey({resource});t.after(()=>key.close());
 let ctx={environment:"fixture",account:"A",client:"extension",resource,consent:"consent-A",context:"personal",generation:"install",approval:"approval-A",approved:true,active:true,expiresAt:Date.now()+60000};
 let writes=0,release,entered,gate;
 const make=()=>beginEnrollmentAttempt({current:async()=>({...ctx}),publicJwk:key.publicJwk,commit:async write=>{
  writes++;entered?.();if(gate)await gate;
  return {id:"fixture-id",...write,version:1,revoked:false};
 }});
 const before=await make(),signed=await key.prove(before.challenge,"enroll");
 before.cancel();await assert.rejects(before.redeem(signed),{code:"denied"});assert.equal(writes,0);
 const wrong=await make(),wrongSigned=await key.prove(wrong.challenge,"enroll");
 ctx={...ctx,consent:"different"};await assert.rejects(wrong.redeem(wrongSigned),{code:"denied"});assert.equal(writes,0);
 const after=await make(),afterSigned=await key.prove(after.challenge,"enroll");
 gate=new Promise(r=>{release=r});const started=new Promise(r=>{entered=r});
 const pending=after.redeem(afterSigned);const rejected=assert.rejects(pending,{code:"outcome-unknown"});
 await started;after.cancel();release();await rejected;
 assert.equal(writes,1);await assert.rejects(after.redeem(afterSigned),{code:"denied"});assert.equal(writes,1);
});

test("pending authority read cannot change selected key; receipt projection is bounded",async t=>{
 const key=await createInstallationKey({resource}),other=await createInstallationKey({resource});t.after(()=>{key.close();other.close()});
 const ctx={environment:"fixture",account:"A",client:"extension",resource,consent:"consent-A",context:"personal",generation:"install",approval:"approval-A",approved:true,active:true,expiresAt:Date.now()+60000};
 const mutable={...key.publicJwk};
 let resume;const gate=new Promise(r=>{resume=r});
 const pending=beginEnrollmentAttempt({current:async()=>{await gate;return ctx},publicJwk:mutable,commit:write=>({id:"fixture-id",...write,version:1,revoked:false,internal:"not a receipt field"})});
 Object.assign(mutable,other.publicJwk);resume();
 const p=await pending;
 await assert.rejects(other.prove(p.challenge,"enroll"),/denied/);
 const r=await p.redeem(await key.prove(p.challenge,"enroll"));
 assert.equal(r.thumbprint,key.keyThumbprint);assert.equal(Object.hasOwn(r,"internal"),false);assert.equal(Object.hasOwn(r,"deadline"),false);
});

test("an unavailable fresh authority prevents even a valid proof from reaching storage",async t=>{
 const key=await createInstallationKey({resource});t.after(()=>key.close());
 let checks=0,writes=0;
 const context={environment:"fixture",account:"A",client:"extension",resource,consent:"consent-A",context:"personal",generation:"install",approval:"approval-A",approved:true,active:true,expiresAt:Date.now()+60000};
 const p=await beginEnrollmentAttempt({publicJwk:key.publicJwk,current:async()=>{if(++checks>=4)throw Error("provider unavailable");return context},commit:()=>{writes++;throw Error("must not run")}});
 await assert.rejects(p.redeem(await key.prove(p.challenge,"enroll")),{code:"denied"});
 assert.equal(writes,0);
});

import {createConnectionFixture} from "./connection-fixture.mjs";
import {createFixtureLedger,evaluateFixture} from "../delegation/model.mjs";
const companionPath=join(root,"website/sdk/companion-session.js"),companionBytes=await readFile(companionPath);
assert.equal(createHash("sha1").update("blob "+companionBytes.length+"\0").update(companionBytes).digest("hex"),"3ee4c23dbd4ff8941761f0c5c326198ab85a4f8d");
const {createEchoCompanion}=await import(pathToFileURL(companionPath).href);
async function connectedFixture(t){
 let at=epoch;
 const now=()=>at,context="personal";
 let b={environment:"staging",account:"A",client:"extension",resource,consent:"companion-consent",context,generation:"install-A",approval:"pairing-A",approved:true,active:true,expiresAt:epoch+60000};
 let a={...b,client:"chatgpt",resource:"https://gateway.example.test/mcp",consent:"mcp-consent",approval:"caller-A"};
 const key=await createInstallationKey({resource,now});t.after(()=>key.close());
 const enrollment=createEnrollmentFixture({current:()=>b,now}),p=await enrollment.begin(key.publicJwk),record=await p.redeem(await key.prove(p.challenge,"enroll"));
 const ledger=createFixtureLedger(),scope={environment:a.environment,account:a.account,client:a.client,audience:a.resource,consent:a.consent,context,owner:"extension",resource:"echo-peer",operation:"echo",installation:record.id};
 ledger.create({id:"grant-echo",binding:scope,createdAt:epoch,expiresAt:epoch+60000},true);
 let local=null,requests=0,hold=null,disconnects=0;
 const authority=()=>({identity:a.active,consent:a.active,clientPolicy:true,accountActive:a.active,membership:true,ownerPermission:true,deviceProof:true,lease:true,localGrant:local?.status().state==="ready"});
 const start=async(opts={})=>{
  const f=await createConnectionFixture({enrollment,record,caller:()=>a,companion:()=>b,now,grantAllows:()=>evaluateFixture({ledger,grantId:"grant-echo",binding:{...scope,environment:a.environment,account:a.account,client:a.client,audience:a.resource,consent:a.consent,context:a.context},now:now(),tokenExpiresAt:a.expiresAt,authority:authority()}).allowed,...opts});
  t.after(()=>f.close());return f;
 };
 function attach(f,ticket){
  const client={port:{},registry:{approved:false,role:"client",connection:"local-generation",expiresAt:epoch+60000,endpoints:[{id:"echo-peer",capabilities:[{id:"echo"}]}]},request:async(_target,_cap,input,{signal})=>{
   requests++;if(hold)await hold.promise;return {text:input.text};
  },disconnect(){this.port=null}};
  local=createEchoCompanion({client,send:frame=>f.receive(frame),disconnect(){},now});t.after(()=>local.close());
  f.connect(ticket,{send:frame=>local.receive(frame),disconnect:()=>{disconnects++;local.close()}});
  return {approve(){client.registry.approved=true;local.select("echo-peer")},client};
 }
 return {key,record,enrollment,start,attach,patchCaller:p=>{a={...a,...p}},patchCompanion:p=>{b={...b,...p}},advance:n=>at+=n,revoke:()=>enrollment.revoke(record.id,1),revokeGrant:()=>ledger.revoke("grant-echo",1),requests:()=>requests,disconnects:()=>disconnects,hold(){let resolve;hold={promise:new Promise(r=>{resolve=r})};return resolve}};
}
test("enrolled key proves separate connect purpose before ticket and actual companion readiness",async t=>{
 const f=await connectedFixture(t),c=await f.start();
 assert.equal(c.pendingCount(),0);assert.equal(c.activeCount(),0);
 const signed=await f.key.prove(c.challenge,"connect"),ticket=await c.redeem(signed);
 assert.equal(c.pendingCount(),1);await assert.rejects(c.redeem(signed),{code:"denied"});
 const local=f.attach(c,ticket.ticket);
 assert.equal(c.pendingCount(),0);assert.equal(c.activeCount(),1);
 await assert.rejects(c.echo("hello"),{code:"unavailable"});assert.equal(f.requests(),0);
 local.approve();assert.deepEqual(await c.echo("hello"),{text:"hello"});assert.equal(f.requests(),1);
 assert.throws(()=>c.connect(ticket.ticket,{send(){},disconnect(){}}),{code:"denied"});
});
test("foreign account, environment or context cannot start a connection for an enrolled device",async t=>{
 for(const patch of [{account:"B"},{environment:"other"},{context:"org:other"},{active:false}]){
  const f=await connectedFixture(t);f.patchCaller(patch);await assert.rejects(f.start(),{code:"denied"});
 }
});
test("consent or approval change during proof verification prevents ticket issuance",async t=>{
 for(const change of [f=>f.patchCaller({consent:"new"}),f=>f.patchCompanion({approval:"new"}),f=>f.revoke(),f=>f.enrollment.setAvailable(false)]){
  const f=await connectedFixture(t),c=await f.start(),signed=await f.key.prove(c.challenge,"connect"),pending=c.redeem(signed);
  change(f);await assert.rejects(pending);assert.equal(c.pendingCount(),0);assert.equal(c.activeCount(),0);
 }
});
test("revoked enrollment, expired credential or expired ticket denies channel admission before offer",async t=>{
 for(const change of [f=>f.revoke(),f=>f.advance(60000),f=>f.advance(30000)]){
  const f=await connectedFixture(t),c=await f.start(),ticket=await c.redeem(await f.key.prove(c.challenge,"connect"));change(f);
  let offers=0;assert.throws(()=>c.connect(ticket.ticket,{send(){offers++},disconnect(){}}));assert.equal(offers,0);assert.equal(c.activeCount(),0);assert.equal(c.pendingCount(),0);
 }
});
test("grant revocation during actual companion request closes channel and suppresses late result",async t=>{
 const f=await connectedFixture(t),c=await f.start(),ticket=await c.redeem(await f.key.prove(c.challenge,"connect")),local=f.attach(c,ticket.ticket);local.approve();
 const release=f.hold(),pending=c.echo("pending"),denied=assert.rejects(pending);
 await new Promise(r=>setImmediate(r));assert.equal(f.requests(),1);
 f.revokeGrant();assert.equal(c.revalidate(),false);release();await denied;
 assert.equal(c.activeCount(),0);assert.equal(f.disconnects(),1);assert.equal(local.client.port,null);
 await assert.rejects(c.echo("late"),{code:"denied"});
});
test("revoked device or consent change after readiness denies dispatch and closes exact lease",async t=>{
 for(const change of [f=>f.revoke(),f=>f.patchCaller({consent:"new"}),f=>f.patchCompanion({active:false}),f=>f.enrollment.setAvailable(false)]){
  const f=await connectedFixture(t),c=await f.start(),ticket=await c.redeem(await f.key.prove(c.challenge,"connect")),local=f.attach(c,ticket.ticket);local.approve();
  change(f);await assert.rejects(c.echo("must not dispatch"),{code:"denied"});assert.equal(f.requests(),0);assert.equal(c.activeCount(),0);
 }
});

import {createPendingEnrollments} from "./pending-enrollments.mjs";
import {randomUUID} from "node:crypto";
function deferredEnrollment(){let resolve;const promise=new Promise(r=>{resolve=r});return {promise,resolve}}
async function pendingFixture(t,{limit=2,perAccount=1,ttlMs=30000}={}){
 let at=epoch;
 const now=()=>at,ledger=createPendingEnrollments({now,limit,perAccount,ttlMs});
 t.after(()=>ledger.shutdown());
 const key=await createInstallationKey({resource,now});t.after(()=>key.close());
 let calls=0;
 const scope=(account="A",generation=randomUUID(),environment="fixture")=>({environment,account,generation});
 async function begin(s,patch={}){
  const current=async()=>({...s,client:"extension",resource,consent:"consent",context:"personal",approval:"approval",approved:true,active:true,expiresAt:epoch+60000});
  const commit=async write=>{calls++;return {id:randomUUID(),...write,version:1,revoked:false}};
  const challenge=await ledger.begin({scope:s,publicJwk:key.publicJwk,current:patch.current??current,signal:patch.signal});
  // Convenience wrapper lives only in tests; the pending owner stores no
  // request dependency. Supply a new request context on every redemption.
  return {challenge,cancel:()=>ledger.cancel({scope:s,attemptId:challenge.challengeId}),redeem:(signed,opts={})=>ledger.redeem({scope:s,attemptId:challenge.challengeId,signed,current:patch.current??current,commit:patch.commit??commit,...opts})};
 }
 return {ledger,key,scope,begin,now,advance:n=>at+=n,calls:()=>calls};
}
test("reserve before async verification; global, per-account and installation work limits",async t=>{
 const f=await pendingFixture(t),a=f.scope(),b=f.scope("B"),gate=deferredEnrollment(),entered=deferredEnrollment();
 const pending=f.begin(a,{current:async()=>{entered.resolve();await gate.promise;throw Error("unavailable")}});
 const rejected=assert.rejects(pending,{code:"denied"});await entered.promise;
 assert.equal(f.ledger.pendingCount(),1);
 await assert.rejects(f.begin({...a,account:"B"}),{code:"busy"});
 await assert.rejects(f.begin(f.scope()),{code:"quota"});
 const ready=await f.begin(b);assert.equal(f.ledger.pendingCount(),2);
 await assert.rejects(f.begin(f.scope("C")),{code:"quota"});
 assert.equal(f.ledger.cancelAccount({environment:a.environment,account:a.account}),1);
 assert.equal(f.ledger.pendingCount(),2); // Cancelled but dependency unresolved.
 ready.cancel();assert.equal(f.ledger.pendingCount(),1);
 gate.resolve();await rejected;assert.equal(f.ledger.pendingCount(),0);assert.equal(f.calls(),0);
});
test("one-use attempt, exact scoped cancellation, expiry and terminal shutdown",async t=>{
 const f=await pendingFixture(t),a=f.scope(),b=f.scope("B"),pa=await f.begin(a),pb=await f.begin(b);
 const signed=await f.key.prove(pb.challenge,"enroll");
 assert.equal(f.ledger.cancelAccount({environment:"other",account:"A"}),0);
 assert.equal(f.ledger.cancelAccount(a),1);assert.equal(f.ledger.pendingCount(),1);
 await assert.rejects(pa.redeem("invalid"),{code:"denied"});
 const attempts=await Promise.allSettled([pb.redeem(signed),pb.redeem(signed)]);
 assert.equal(attempts.filter(r=>r.status==="fulfilled").length,1);assert.equal(f.calls(),1);
 assert.equal(f.ledger.pendingCount(),0);
 const expired=await f.begin(a);f.advance(30000);assert.equal(f.ledger.pendingCount(),0);
 await assert.rejects(expired.redeem("invalid"),{code:"denied"});
 const next=await f.begin(a);f.ledger.shutdown();
 assert.equal(f.ledger.pendingCount(),0);await assert.rejects(next.redeem("invalid"),{code:"denied"});
 await assert.rejects(f.begin(b),{code:"denied"});
});
test("creation lifetime starts at reservation; clock regression closes the owner",async t=>{
 const f=await pendingFixture(t,{ttlMs:5000}),a=f.scope(),gate=deferredEnrollment(),entered=deferredEnrollment();
 const pending=f.begin(a,{current:async()=>{entered.resolve();await gate.promise;return {...a,client:"extension",resource,consent:"c",context:"personal",approval:"a",approved:true,active:true,expiresAt:epoch+60000}}});
 const rejected=assert.rejects(pending,{code:"denied"});await entered.promise;f.advance(5000);
 assert.equal(f.ledger.pendingCount(),1);
 gate.resolve();await rejected;assert.equal(f.ledger.pendingCount(),0);
 const ready=await f.begin(a);f.advance(-1);assert.equal(f.ledger.pendingCount(),0);
 await assert.rejects(ready.redeem("invalid"),{code:"denied"});await assert.rejects(f.begin(a),{code:"denied"});
});
test("wrong fresh account denies creation; cancellation during commit remains unknown, retains quota",async t=>{
 const f=await pendingFixture(t),a=f.scope(),gate=deferredEnrollment(),entered=deferredEnrollment();let writes=0;
 await assert.rejects(f.begin(a,{current:async()=>({...a,account:"B"})}),{code:"denied"});assert.equal(f.ledger.pendingCount(),0);
 const p=await f.begin(a,{commit:async write=>{writes++;entered.resolve();await gate.promise;return {id:randomUUID(),...write,version:1,revoked:false}}});
 const pending=p.redeem(await f.key.prove(p.challenge,"enroll")),rejected=assert.rejects(pending,{code:"outcome-unknown"});
 await entered.promise;p.cancel();
 assert.equal(f.ledger.pendingCount(),1);await assert.rejects(f.begin(a),{code:"busy"});
 gate.resolve();await rejected;assert.equal(f.ledger.pendingCount(),0);assert.equal(writes,1);
 await assert.rejects(p.redeem("invalid"),{code:"denied"});
});

test("pending registry exposes only challenge; issuance context and abort do not become redemption authority",async t=>{
 const f=await pendingFixture(t),scope=f.scope(),issued=new AbortController();let issueCalls=0,redeemCalls=0,writes=0;
 const context={...scope,client:"extension",resource,consent:"consent",context:"personal",approval:"approval",approved:true,active:true,expiresAt:epoch+60000};
 const challenge=await f.ledger.begin({scope,publicJwk:f.key.publicJwk,signal:issued.signal,current:async()=>{issueCalls++;return {...context,accessToken:"issue-only-secret"}}});
 assert.deepEqual(Object.keys(challenge).sort(),["challengeId","expiresAt","signingInput"]);
 issued.abort(); // The completed issue request no longer owns the attempt.
 const signed=await f.key.prove(challenge,"enroll");
 const request={scope,attemptId:challenge.challengeId,signed,current:async()=>{redeemCalls++;return {...context,accessToken:"redeem-only-secret"}},commit:async(write,options)=>{
  writes++;assert.deepEqual(Object.keys(write).sort(),["account","deadline","environment","generation","publicJwk","thumbprint"]);
  assert.ok(options.deadline<=challenge.expiresAt);return {id:randomUUID(),...write,version:1,revoked:false};
 }};
 assert.equal(f.ledger.cancel({scope:{...scope,account:"B"},attemptId:challenge.challengeId}),false);
 await assert.rejects(f.ledger.redeem({...request,scope:{...scope,account:"B"}}),{code:"denied"});
 assert.equal(redeemCalls,0);assert.equal(f.ledger.pendingCount(),1);
 const result=await f.ledger.redeem(request);assert.equal(result.account,scope.account);
 assert.equal(issueCalls,2);assert.equal(redeemCalls,3);assert.equal(writes,1);
 assert.equal(f.ledger.pendingCount(),0);
 await assert.rejects(f.ledger.redeem(request),{code:"denied"});
});
test("request abort before commit denies, after submission is unknown; no hidden quota release",async t=>{
 const f=await pendingFixture(t),scope=f.scope(),abort=new AbortController(),gate=deferredEnrollment(),entered=deferredEnrollment();
 const context={...scope,client:"extension",resource,consent:"consent",context:"personal",approval:"approval",approved:true,active:true,expiresAt:epoch+60000};
 const p=await f.begin(scope),signed=await f.key.prove(p.challenge,"enroll");
 const pending=p.redeem(signed,{signal:abort.signal,current:async()=>{entered.resolve();await gate.promise;return context}});
 const rejected=assert.rejects(pending,{code:"denied"});await entered.promise;abort.abort();
 assert.equal(f.ledger.pendingCount(),1);gate.resolve();await rejected;assert.equal(f.calls(),0);assert.equal(f.ledger.pendingCount(),0);
 const q=await f.begin(scope),late=new AbortController(),committing=deferredEnrollment(),finish=deferredEnrollment();
 const second=q.redeem(await f.key.prove(q.challenge,"enroll"),{signal:late.signal,commit:async(write,{signal})=>{
  assert.equal(signal,late.signal);committing.resolve();await finish.promise;return {id:randomUUID(),...write,version:1,revoked:false};
 }});
 const unknown=assert.rejects(second,{code:"outcome-unknown"});await committing.promise;late.abort();assert.equal(f.ledger.pendingCount(),1);
 finish.resolve();await unknown;assert.equal(f.ledger.pendingCount(),0);
});
