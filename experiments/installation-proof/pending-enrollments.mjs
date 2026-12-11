// Bounded single-process pending owner; no routes, verifier or grant store.
// Entries retain only finite trusted scope, proof state, deadline and phase.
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
 function find(scope,attemptId){
  if(typeof attemptId!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(attemptId))return null;
  const e=entries.get(JSON.stringify([scope?.environment,scope?.generation]));
  return e&&same(scope,e.binding)&&e.attempt?.challenge.challengeId===attemptId?e:null;
 }
 // Request-local wrapper: never stored in the registry or returned handle.
 function scopedCurrent(e,current,signal){
  return async options=>{
   if(!live(e)||signal?.aborted)throw fail("denied");
   const c=await current(options);
   if(!live(e)||signal?.aborted||!same(c,e.binding)||!Number.isSafeInteger(c.expiresAt))throw fail("denied");
   return {...c,expiresAt:Math.min(c.expiresAt,e.deadline)};
  };
 }
 async function begin({scope,current,publicJwk,signal}={}){
  const at=sweep();
  if(at===null||closed||signal?.aborted||!text(scope?.environment)||!text(scope?.account)||!uuid(scope?.generation)||typeof current!=="function")throw fail("denied");
  const binding=Object.freeze({environment:scope.environment,account:scope.account,generation:scope.generation});
  const slot=JSON.stringify([binding.environment,binding.generation]);
  if(entries.has(slot))throw fail("busy");
  if(entries.size>=limit||[...entries.values()].filter(e=>e.binding.environment===binding.environment&&e.binding.account===binding.account).length>=perAccount)throw fail("quota");
  const e={slot,binding,deadline:at+ttlMs,phase:"creating",stopped:false,attempt:null};
  entries.set(slot,e);
  try{
   e.attempt=await beginEnrollmentAttempt({publicJwk,now,signal,deadline:e.deadline,current:scopedCurrent(e,current,signal)});
   e.deadline=Math.min(e.deadline,e.attempt.challenge.expiresAt);
   if(signal?.aborted||!live(e))throw fail("denied");
   e.phase="ready";
   return e.attempt.challenge;
  }catch{
   e.attempt?.cancel();e.stopped=true;release(e);throw fail("denied");
  }
 }
 async function redeem({scope,attemptId,signed,current,commit,signal}={}){
  sweep();
  const e=find(scope,attemptId);
  // A foreign scope cannot consume the legitimate owner's attempt. Scope
  // MUST be independently verified by the request adapter before this call.
  if(!e||e.phase!=="ready"||!live(e)||signal?.aborted||typeof current!=="function"||typeof commit!=="function")throw fail("denied");
  e.phase="redeeming";
  try{return await e.attempt.redeem(signed,{signal,current:scopedCurrent(e,current,signal),commit:async(write,options)=>{
   if(!live(e)||signal?.aborted||!same(write,e.binding))return null;
   return commit(write,options);
  }})}
  finally{e.attempt.cancel();e.stopped=true;release(e)}
 }
 function cancel({scope,attemptId}={}){
  sweep();const e=find(scope,attemptId);
  if(!e||e.stopped)return false;stop(e);return true;
 }
 function cancelAccount(scope){
  sweep();let count=0;
  for(const e of entries.values())if(!e.stopped&&e.binding.environment===scope?.environment&&e.binding.account===scope?.account){stop(e);count++}
  return count;
 }
 return Object.freeze({begin,redeem,cancel,cancelAccount,shutdown,pendingCount(){sweep();return entries.size}});
}
