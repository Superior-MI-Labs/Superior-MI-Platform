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
assert.equal(execFileSync("git",["rev-parse","HEAD"],{cwd:root,encoding:"utf8"}).trim(),"959d993e9ddf0fe833bd252c17f5595f5eef988c");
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
