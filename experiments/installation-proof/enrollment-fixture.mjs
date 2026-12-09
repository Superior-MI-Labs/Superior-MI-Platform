// Design experiment only; no production API, storage, routes, or grants.
// Context represents trusted independent verification and human approval.
import {randomUUID} from "node:crypto";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
const fields=["environment","account","client","resource","consent","generation","approval"];
const deny=()=>Error("Enrollment denied");
const match=(a,b)=>fields.every(k=>a[k]===b[k]);
const valid=(c,at)=>c&&c.approved===true&&c.active===true&&fields.every(k=>typeof c[k]==="string"&&c[k].length>0)&&Number.isSafeInteger(c.expiresAt)&&c.expiresAt>at;
export function createEnrollmentFixture({current,now=Date.now}){
 const records=new Map(),usedKeys=new Map();let available=true;
 function assertAvailable(){if(!available)throw deny()}
 // Synchronous fixture commit models the required conditional transaction.
 function live(binding){assertAvailable();const c=current();if(!valid(c,now())||!match(c,binding))throw deny();return c}
 async function begin(publicJwk){
  assertAvailable();const c=current();if(!valid(c,now()))throw deny();
  const binding=Object.freeze(Object.fromEntries(fields.map(k=>[k,c[k]])));
  const jwk=Object.freeze({...publicJwk});
  const proof=await createInstallationProofChallenge({resource:c.resource,purpose:"enroll",publicJwk:jwk,authExpiresAt:c.expiresAt,now});
  live(binding);
  let used=false;
  return Object.freeze({challenge:proof.challenge,cancel(){used=true;proof.revoke()},async redeem(signed){
   if(used)throw deny();used=true;
   live(binding);
   const receipt=await proof.verify(signed);
   live(binding);
   if(now()>=proof.challenge.expiresAt||receipt.purpose!=="enroll")throw deny();
   const key=binding.environment+":"+receipt.keyThumbprint;
   if(usedKeys.has(key))throw deny();
   const record=Object.freeze({id:randomUUID(),environment:binding.environment,account:binding.account,generation:binding.generation,thumbprint:receipt.keyThumbprint,publicJwk:jwk,version:1,revoked:false});
   usedKeys.set(key,record.id);records.set(record.id,record);return record;
  }});
 }
 function revoke(id,version){
  assertAvailable();const c=current(),r=records.get(id);
  if(!valid(c,now())||!r||c.environment!==r.environment||c.account!==r.account)throw deny();
  if(r.revoked)return r;
  if(r.version!==version)throw deny();
  const next=Object.freeze({...r,version:r.version+1,revoked:true});records.set(id,next);return next;
 }
 function eligible(id,version,thumbprint){
  try{assertAvailable();const c=current(),r=records.get(id);return !!(valid(c,now())&&r&&!r.revoked&&r.version===version&&r.thumbprint===thumbprint&&c.account===r.account&&c.environment===r.environment&&c.generation===r.generation)}catch{return false}
 }
 return Object.freeze({begin,revoke,eligible,setAvailable(v){available=v===true}});
}
