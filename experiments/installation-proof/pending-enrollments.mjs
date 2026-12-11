// Single-process, test-only pending enrollment owner. This is not an HTTP
// route, identity verifier, grant store, or distributed admission authority.
import {beginEnrollmentAttempt} from "./enrollment-fixture.mjs";
const fail=code=>Object.assign(Error("Enrollment "+code),{code});
const text=v=>typeof v==="string"&&v.length>0&&v.length<=200&&!/[\x00-\x20\x7f]/.test(v);
const uuid=v=>typeof v==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const same=(a,b)=>a?.environment===b.environment&&a?.account===b.account&&a?.generation===b.generation;
const bounded=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
export function createPendingEnrollments({now=Date.now,limit=32,perAccount=2,ttlMs=30000}={}){
 if(typeof now!=="function"||!bounded(limit,1,128)||!bounded(perAccount,1,limit)||!bounded(ttlMs,1000,30000))throw fail("invalid-config");
 const entries=new Map();
 let closed=false,lastAt=null;
 function release(e){if(entries.get(e.slot)===e)entries.delete(e.slot)}
 function stop(e){
  if(e.stopped)return;
  e.stopped=true;e.attempt?.cancel();
  // Pending external operations still occupy their reservation until they
  // settle. A hung dependency cannot be used to bypass the work quota.
  if(e.phase==="ready")release(e);
 }
 function shutdown(){closed=true;for(const e of entries.values())stop(e)}
 function sweep(){
  const at=now();
  if(!Number.isSafeInteger(at)||lastAt!==null&&at<lastAt){shutdown();return null}
  lastAt=at;
  for(const e of entries.values())if(at>=e.deadline)stop(e);
  return at;
 }
 function live(e){
  const at=sweep();
  return at!==null&&!closed&&!e.stopped&&entries.get(e.slot)===e&&at<e.deadline;
 }
 async function begin({scope,current,publicJwk,commit}={}){
  const at=sweep();
  if(at===null||closed||!text(scope?.environment)||!text(scope?.account)||!uuid(scope?.generation)||typeof current!=="function"||typeof commit!=="function")throw fail("denied");
  // The calling server must have independently verified this scope. Recheck
  // against the fresh authority source; never use these as request claims.
  const binding=Object.freeze({environment:scope.environment,account:scope.account,generation:scope.generation});
  const slot=JSON.stringify([binding.environment,binding.generation]);
  if(entries.has(slot))throw fail("busy");
  if(entries.size>=limit||[...entries.values()].filter(e=>e.binding.environment===binding.environment&&e.binding.account===binding.account).length>=perAccount)throw fail("quota");
  const e={slot,binding,deadline:at+ttlMs,phase:"creating",stopped:false,attempt:null};
  entries.set(slot,e); // Reserve synchronously, before any asynchronous check.
  try{
   e.attempt=await beginEnrollmentAttempt({publicJwk,now,current:async()=>{
    if(!live(e))throw fail("denied");
    const c=await current();
    if(!live(e)||!same(c,binding)||!Number.isSafeInteger(c.expiresAt))throw fail("denied");
    return {...c,expiresAt:Math.min(c.expiresAt,e.deadline)};
   },commit:async write=>{
    if(!live(e)||!same(write,binding))return null;
    // No blind retry or compensation once an actual submission has started.
    return commit(write);
   }});
   e.deadline=Math.min(e.deadline,e.attempt.challenge.expiresAt);
   if(!live(e))throw fail("denied");
   e.phase="ready";
   return Object.freeze({challenge:e.attempt.challenge,cancel:()=>stop(e),async redeem(signed){
    if(e.phase!=="ready"||!live(e))throw fail("denied");
    e.phase="redeeming"; // Before await: one presentation, including failures.
    try{return await e.attempt.redeem(signed)}
    finally{e.attempt.cancel();e.stopped=true;release(e)}
   }});
  }catch{
   e.attempt?.cancel();e.stopped=true;release(e);throw fail("denied");
  }
 }
 function cancelAccount(scope){
  sweep();let count=0;
  for(const e of entries.values())if(!e.stopped&&e.binding.environment===scope?.environment&&e.binding.account===scope?.account){stop(e);count++}
  return count;
 }
 return Object.freeze({begin,cancelAccount,shutdown,pendingCount(){sweep();return entries.size}});
}
