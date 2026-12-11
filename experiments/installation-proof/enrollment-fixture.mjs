// Design experiment; no production API, storage, routes, or grants.
// Trusted independent verification and approval are request dependencies.
import {randomUUID} from "node:crypto";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
const fields=["environment","account","client","resource","consent","context","generation","approval"];
const deny=()=>Object.assign(Error("Enrollment denied"),{code:"denied"});
const unknown=()=>Object.assign(Error("Enrollment outcome unknown; reconcile using current account"),{code:"outcome-unknown"});
const match=(a,b)=>fields.every(k=>a[k]===b[k]);
const valid=(c,at)=>c&&c.approved===true&&c.active===true&&c.context==="personal"&&fields.every(k=>typeof c[k]==="string"&&c[k].length>0&&c[k].length<=512&&!/[\x00-\x20\x7f]/.test(c[k]))&&Number.isSafeInteger(c.expiresAt)&&Number.isSafeInteger(at)&&c.expiresAt>at;
async function read(current,now,signal,deadline){
 try{
  if(signal?.aborted||typeof current!=="function")throw deny();
  const raw=await current({signal,deadline});
  // Select only the primitive binding and expiry; never retain tokens,
  // provider response objects, arbitrary metadata or request callbacks.
  const c=Object.freeze({...Object.fromEntries(fields.map(k=>[k,raw?.[k]])),approved:raw?.approved,active:raw?.active,expiresAt:raw?.expiresAt});
  if(signal?.aborted||!valid(c,now()))throw deny();
  return c;
 }catch{throw deny()}
}
// Separate factory: the pending object never closes over issuance parameters,
// request-scoped current(), credential, signal, or storage callback.
function createAttempt({binding,jwk,proof,deadline:initialDeadline,now}){
 let deadline=initialDeadline,cancelled=false,used=false;
 function cancel(){cancelled=true;used=true;proof.revoke()}
 return Object.freeze({challenge:proof.challenge,cancel,async redeem(signed,{current,commit,signal}={}){
  if(used)throw deny();
  used=true;
  async function live(){
   if(cancelled||signal?.aborted||now()>=deadline)throw deny();
   const c=await read(current,now,signal,deadline);
   if(!match(c,binding))throw deny();
   deadline=Math.min(deadline,c.expiresAt);
   if(cancelled||signal?.aborted||now()>=deadline)throw deny();
  }
  try{
   if(typeof commit!=="function")throw deny();
   await live();
   const receipt=await proof.verify(signed);
   await live();
   if(cancelled||signal?.aborted||now()>=deadline||receipt.purpose!=="enroll")throw deny();
   const write=Object.freeze({environment:binding.environment,account:binding.account,generation:binding.generation,thumbprint:receipt.keyThumbprint,publicJwk:jwk,deadline});
   let record;
   try{record=await commit(write,{signal,deadline})}catch{throw unknown()}
   if(record===null)throw deny();
   try{
    // Snapshot the finite receipt before the final asynchronous check.
    const r=Object.freeze({id:record?.id,environment:record?.environment,account:record?.account,generation:record?.generation,thumbprint:record?.thumbprint,version:record?.version,revoked:record?.revoked});
    if(typeof r.id!=="string"||!r.id||r.environment!==write.environment||r.account!==write.account||r.generation!==write.generation||r.thumbprint!==write.thumbprint||r.version!==1||r.revoked!==false)throw unknown();
    await live();
    return Object.freeze({...r,publicJwk:jwk});
   }catch{throw unknown()}
  }finally{proof.revoke()}
 }});
}
// Issue with a fresh request dependency; redeem requires a separate one.
// A deadline is supplied to dependencies; they must actually enforce it.
export async function beginEnrollmentAttempt({current,publicJwk,now=Date.now,signal,deadline:limit}={}){
 const at=now();
 if(!Number.isSafeInteger(at)||signal?.aborted||typeof current!=="function"||limit!==undefined&&(!Number.isSafeInteger(limit)||limit<=at))throw deny();
 const jwk=Object.freeze({...publicJwk});
 const initial=await read(current,now,signal,limit),binding=Object.freeze(Object.fromEntries(fields.map(k=>[k,initial[k]])));
 const proof=await createInstallationProofChallenge({resource:initial.resource,purpose:"enroll",publicJwk:jwk,authExpiresAt:Math.min(initial.expiresAt,limit??Infinity),now});
 try{
  const c=await read(current,now,signal,proof.challenge.expiresAt);
  const deadline=Math.min(proof.challenge.expiresAt,c.expiresAt);
  if(signal?.aborted||!match(c,binding)||now()>=deadline)throw deny();
  return createAttempt({binding,jwk,proof,deadline,now});
 }catch(e){proof.revoke();throw e}
}
// Test-only convenience adapter for legacy synthetic connection fixtures.
// Never use this closure-bearing wrapper as a pending network record.
export async function beginFixtureAttempt({current,commit,...options}){
 const p=await beginEnrollmentAttempt({...options,current});
 return Object.freeze({challenge:p.challenge,cancel:p.cancel,redeem:signed=>p.redeem(signed,{current,commit})});
}
export function createEnrollmentFixture({current,now=Date.now}){
 const records=new Map(),usedKeys=new Map();let available=true;
 function assertAvailable(){if(!available)throw deny()}
 function begin(publicJwk){
  return beginFixtureAttempt({current:()=>{assertAvailable();return current()},publicJwk,now,commit:write=>{
   // The in-memory fixture has a synchronous authoritative commit.
   const c=current();assertAvailable();
   if(!valid(c,now())||c.environment!==write.environment||c.account!==write.account||c.generation!==write.generation||now()>=write.deadline)throw deny();
   const key=JSON.stringify([write.environment,write.thumbprint]);
   if(usedKeys.has(key))return null;
   const {deadline,...durable}=write;
   const record=Object.freeze({id:randomUUID(),...durable,version:1,revoked:false});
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
