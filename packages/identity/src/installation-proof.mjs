// Internal single-use installation possession proof, NOT authentication,
// enrollment, a transport ticket, local permission, or a network endpoint.
// The caller must bind this challenge to a fresh verified account, selected
// installation and approval, and revalidate those before using its result.
import {randomBytes} from "node:crypto";
import {calculateJwkThumbprint,compactVerify,importJWK} from "jose";
const deny=()=>Object.assign(Error("Device proof denied"),{code:"denied"});
const invalid=()=>Object.assign(Error("Invalid proof configuration"),{code:"invalid-config"});
const fields=(x,keys)=>x!==null&&typeof x==="object"&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const b64=(value,bytes)=>typeof value==="string"&&value.length===Math.ceil(bytes*4/3)&&/^[A-Za-z0-9_-]+$/.test(value)&&Buffer.from(value,"base64url").length===bytes&&Buffer.from(value,"base64url").toString("base64url")===value;
const encode=x=>Buffer.from(JSON.stringify(x),"utf8").toString("base64url");
export async function createInstallationProofChallenge({resource,purpose,publicJwk,authExpiresAt,ttlMs=30000,now=Date.now}={}){
 let endpoint;
 try{endpoint=new URL(resource)}catch{throw invalid()}
 if(typeof resource!=="string"||resource!==endpoint.href||endpoint.protocol!=="https:"||endpoint.pathname!=="/companion"||endpoint.search||endpoint.hash||endpoint.username||endpoint.password||
 !["enroll","connect"].includes(purpose)||!fields(publicJwk,["kty","crv","x","y"])||publicJwk.kty!=="EC"||publicJwk.crv!=="P-256"||!b64(publicJwk.x,32)||!b64(publicJwk.y,32)||
 !Number.isSafeInteger(authExpiresAt)||!Number.isInteger(ttlMs)||ttlMs<1||ttlMs>60000||typeof now!=="function")throw invalid();
 // Exact, public-only JWK; import validates the actual EC point.
 const jwk=Object.freeze({...publicJwk});
 let key,thumbprint;
 try{key=await importJWK(jwk,"ES256");thumbprint=await calculateJwkThumbprint(jwk)}catch{throw invalid()}
 const at=now(),expiresAt=Math.floor(Math.min(at+ttlMs,authExpiresAt)/1000)*1000;
 if(!Number.isSafeInteger(at)||expiresAt<=at)throw deny();
 const challengeId=randomBytes(32).toString("base64url");
 // Standard compact JWS (ES256). Server issues the exact bytes to sign;
 // no browser-provided canonicalization, identity, key URL or algorithm.
 const header={alg:"ES256",typ:"smi-installation-proof+jwt",kid:thumbprint};
 const payload={aud:resource,jti:challengeId,iat:Math.floor(at/1000),exp:expiresAt/1000,purpose};
 const signingInput=encode(header)+"."+encode(payload);
 const challenge=Object.freeze({challengeId,expiresAt,signingInput});
 let used=false,revoked=false;
 function revoke(){revoked=true;used=true}
 async function verify(proof){
  if(used)throw deny();
  used=true; // Atomic within this instance, including invalid presentations.
  try{
   if(revoked||now()>=expiresAt||typeof proof!=="string"||proof.length>4096||!proof.startsWith(signingInput+".")||!b64(proof.slice(signingInput.length+1),64))throw deny();
   await compactVerify(proof,key,{algorithms:["ES256"]});
   if(revoked||now()>=expiresAt)throw deny();
   return Object.freeze({keyThumbprint:thumbprint,purpose,challengeId});
  }catch{throw deny()}
 }
 return Object.freeze({challenge,verify,revoke});
}
