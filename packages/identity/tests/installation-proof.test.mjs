import test from "node:test";
import assert from "node:assert/strict";
import {webcrypto} from "node:crypto";
import {calculateJwkThumbprint} from "jose";
import {createInstallationProofChallenge} from "../src/installation-proof.mjs";
const subtle=webcrypto.subtle,resource="https://gateway.example.test/companion",epoch=1700000000123;
async function keyPair(){
 const pair=await subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
 const {kty,crv,x,y}=await subtle.exportKey("jwk",pair.publicKey);
 return {privateKey:pair.privateKey,jwk:{kty,crv,x,y}};
}
const device=await keyPair(),other=await keyPair();
const encode=x=>Buffer.from(JSON.stringify(x),"utf8").toString("base64url");
async function sign(input,key=device.privateKey){
 const signature=await subtle.sign({name:"ECDSA",hash:"SHA-256"},key,new TextEncoder().encode(input));
 assert.equal(signature.byteLength,64);
 return input+"."+Buffer.from(signature).toString("base64url");
}
function fixture(opts={}){
 let time=epoch;
 return {prepare:()=>createInstallationProofChallenge({resource,purpose:"enroll",publicJwk:device.jwk,authExpiresAt:epoch+60000,now:()=>time,...opts}),advance:ms=>time+=ms};
}
test("nonextractable WebCrypto ES256 key signs exact server-issued compact JWS bytes",async()=>{
 const {prepare}=fixture(),p=await prepare();
 assert.equal(device.privateKey.extractable,false);
 await assert.rejects(subtle.exportKey("jwk",device.privateKey));
 const [h,b]=p.challenge.signingInput.split(".").map(x=>JSON.parse(Buffer.from(x,"base64url").toString("utf8")));
 assert.deepEqual(h,{alg:"ES256",typ:"smi-installation-proof+jwt",kid:await calculateJwkThumbprint(device.jwk)});
 assert.deepEqual(b,{aud:resource,jti:p.challenge.challengeId,iat:Math.floor(epoch/1000),exp:p.challenge.expiresAt/1000,purpose:"enroll"});
 assert.match(p.challenge.challengeId,/^[A-Za-z0-9_-]{43}$/);
 assert.ok(Object.isFrozen(p.challenge));
 const proof=await sign(p.challenge.signingInput),verified=await p.verify(proof);
 assert.deepEqual(verified,{keyThumbprint:h.kid,purpose:"enroll",challengeId:p.challenge.challengeId});
 assert.ok(Object.isFrozen(verified));assert.equal(Object.hasOwn(verified,"principal"),false);
 await assert.rejects(p.verify(proof),{code:"denied"});
});
test("wrong key, changed purpose/audience/nonce, key substitution and invalid compact JWS burn challenge",async()=>{
 for(const tamper of [
  async p=>sign(p.challenge.signingInput,other.privateKey),
  async p=>{const [h,b]=p.challenge.signingInput.split(".");return sign(h+"."+encode({...JSON.parse(Buffer.from(b,"base64url")),purpose:"connect"}))},
  async p=>{const [h,b]=p.challenge.signingInput.split(".");return sign(h+"."+encode({...JSON.parse(Buffer.from(b,"base64url")),aud:"https://other.example.test/companion"}))},
  async p=>{const [h,b]=p.challenge.signingInput.split(".");return sign(h+"."+encode({...JSON.parse(Buffer.from(b,"base64url")),jti:"other"}))},
  async p=>{const [h,b]=p.challenge.signingInput.split(".");return sign(encode({...JSON.parse(Buffer.from(h,"base64url")),jwk:other.jwk})+"."+b)},
  async p=>p.challenge.signingInput+".invalid",
  async p=>(await sign(p.challenge.signingInput))+"=",
  async()=>null
 ]){
  const p=await fixture().prepare();await assert.rejects(p.verify(await tamper(p)),{code:"denied"});
  await assert.rejects(p.verify(await sign(p.challenge.signingInput)),{code:"denied"});
 }
});
test("atomic single use under concurrent verification, fresh purpose-bound challenge",async()=>{
 const f=fixture(),a=await f.prepare(),b=await f.prepare();
 assert.notEqual(a.challenge.challengeId,b.challenge.challengeId);
 const proof=await sign(a.challenge.signingInput);
 const results=await Promise.allSettled([a.verify(proof),a.verify(proof),a.verify(proof)]);
 assert.equal(results.filter(x=>x.status==="fulfilled").length,1);
 await assert.rejects(b.verify(proof),{code:"denied"});
 const c=await fixture({purpose:"connect"}).prepare();
 assert.equal((await c.verify(await sign(c.challenge.signingInput))).purpose,"connect");
});
test("expiry and revocation fail closed before and during verification",async()=>{
 const f=fixture({authExpiresAt:epoch+5000}),a=await f.prepare();
 assert.ok(a.challenge.expiresAt<=epoch+5000);const proof=await sign(a.challenge.signingInput);
 f.advance(a.challenge.expiresAt-epoch);await assert.rejects(a.verify(proof),{code:"denied"});
 const b=await fixture().prepare();b.revoke();await assert.rejects(b.verify(await sign(b.challenge.signingInput)),{code:"denied"});
 const c=await fixture().prepare(),signed=await sign(c.challenge.signingInput),pending=c.verify(signed);c.revoke();await assert.rejects(pending,{code:"denied"});
 const g=fixture(),d=await g.prepare(),sig=await sign(d.challenge.signingInput),late=d.verify(sig);g.advance(60000);await assert.rejects(late,{code:"denied"});
});
test("malformed and private key input, noncanonical audience, lifetime and purpose rejected",async()=>{
 for(const opts of [
  {publicJwk:{...device.jwk,d:"secret"}},{publicJwk:{...device.jwk,alg:"ES256"}},{publicJwk:{...device.jwk,crv:"P-384"}},{publicJwk:{...device.jwk,x:"a".repeat(43)}},
  {resource:"http://gateway.example.test/companion"},{resource:resource+"?query=1"},{resource:"https://gateway.example.test/mcp"},{resource:"https://user@gateway.example.test/companion"},
  {purpose:"execute"},{ttlMs:60001},{authExpiresAt:undefined}
 ])await assert.rejects(fixture(opts).prepare(),{code:"invalid-config"});
 await assert.rejects(fixture({authExpiresAt:epoch}).prepare(),{code:"denied"});
});
