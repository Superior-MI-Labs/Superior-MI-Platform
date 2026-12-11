// Design experiment only; no production API, storage, routes, or grants.
// Context represents trusted independent verification and human approval.
import {randomUUID} from "node:crypto";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
const fields=["environment","account","client","resource","consent","context","generation","approval"];
const deny=()=>Object.assign(Error("Enrollment denied"),{code:"denied"});
const unknown=()=>Object.assign(Error("Enrollment outcome unknown; reconcile using current account"),{code:"outcome-unknown"});
const match=(a,b)=>fields.every(k=>a[k]===b[k]);
const valid=(c,at)=>c&&c.approved===true&&c.active===true&&c.context==="personal"&&fields.every(k=>typeof c[k]==="string"&&c[k].length>0)&&Number.isSafeInteger(c.expiresAt)&&c.expiresAt>at;
// One attempt, shared by the memory fixture and the disposable PG experiment.
// current() must independently verify current authority on EVERY call; no
// request-provided principal or cached allow. commit() accepts only values
// derived here. A null commit is a known refusal; a thrown storage error is
// conservatively an unknown outcome. No automatic retries.
export async function beginEnrollmentAttempt({current,commit,publicJwk,now=Date.now}){
 const at=now();
 if(!Number.isSafeInteger(at)||typeof current!=="function"||typeof commit!=="function")throw deny();
 // Snapshot before the first asynchronous authority read.
 const jwk=Object.freeze({...publicJwk});
 let cancelled=false,used=false;
 async function read(){
  try{
   const c=Object.freeze({...await current()});
   if(cancelled||!valid(c,now()))throw deny();
   return c;
  }catch{throw deny()}
 }
 const initial=await read(),binding=Object.freeze(Object.fromEntries(fields.map(k=>[k,initial[k]])));
 const proof=await createInstallationProofChallenge({resource:initial.resource,purpose:"enroll",publicJwk:jwk,authExpiresAt:initial.expiresAt,now});
 let deadline=proof.challenge.expiresAt;
 async function live(){
  const c=await read();
  if(!match(c,binding))throw deny();
  deadline=Math.min(deadline,c.expiresAt);
  if(cancelled||now()>=deadline)throw deny();
 }
 try{await live()}catch(e){proof.revoke();throw e}
 function cancel(){cancelled=true;used=true;proof.revoke()}
 return Object.freeze({challenge:proof.challenge,cancel,async redeem(signed){
  if(used)throw deny();
  used=true;
  try{
   await live();
   const receipt=await proof.verify(signed);
   await live();
   if(cancelled||now()>=deadline||receipt.purpose!=="enroll")throw deny();
   // Only the minimum durable binding enters storage. Approval, provider
   // consent and credentials remain at the verifying authority boundary.
   const write=Object.freeze({environment:binding.environment,account:binding.account,generation:binding.generation,thumbprint:receipt.keyThumbprint,publicJwk:jwk,deadline});
   let record;
   try{record=await commit(write)}catch{throw unknown()}
   if(record===null)throw deny();
   // A committed result must not be disclosed under a changed identity or
   // expired/cancelled attempt. This is not a rollback. Reconcile later.
   try{
    if(!record||typeof record.id!=="string"||!record.id||record.environment!==write.environment||record.account!==write.account||record.generation!==write.generation||record.thumbprint!==write.thumbprint||record.version!==1||record.revoked!==false)throw unknown();
    await live();
   }catch{throw unknown()}
   return Object.freeze({id:record.id,environment:write.environment,account:write.account,generation:write.generation,thumbprint:write.thumbprint,publicJwk:jwk,version:1,revoked:false});
  }finally{proof.revoke()}
 }});
}
export function createEnrollmentFixture({current,now=Date.now}){
 const records=new Map(),usedKeys=new Map();let available=true;
 function assertAvailable(){if(!available)throw deny()}
 function begin(publicJwk){
  return beginEnrollmentAttempt({current:()=>{assertAvailable();return current()},publicJwk,now,commit:write=>{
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
