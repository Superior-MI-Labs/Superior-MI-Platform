// Integration candidate only. No HTTP, token verifier, generic SQL interface,
// production TLS configuration, or migration. Caller owns trusted scope.
import pg from "pg";
const {Pool}=pg;
const fail=code=>Object.assign(Error("Enrollment storage "+code),{code});
const opaque=v=>typeof v==="string"&&v.length>=1&&v.length<=200&&!/[\x00-\x1f\x7f]/.test(v);
const uuid=v=>typeof v==="string"&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(v);
const key=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{43}$/.test(v);
const publicKey=j=>j&&Object.keys(j).length===4&&j.kty==="EC"&&j.crv==="P-256"&&key(j.x)&&key(j.y);
const scopeOk=s=>opaque(s?.environment)&&opaque(s?.account);
const revision=(v,revoked)=>v===1&&revoked===false||v===2&&revoked===true;
// Direct TCP to the disposable loopback PostgreSQL only. Production TLS,
// managed credential source, and recovery authority are separate gates.
export function createEnrollmentStore({port,database="postgres",password,isReady=()=>false,max=2,now=Date.now}={}){
 if(!Number.isInteger(port)||port<1||port>65535||!opaque(database)||typeof password!=="string"||!password||typeof isReady!=="function"||typeof now!=="function"||!Number.isInteger(max)||max<1||max>4)throw fail("invalid-config");
 const pool=new Pool({host:"127.0.0.1",port,database,user:"smi_enrollment_service",password,ssl:false,max,
  connectionTimeoutMillis:800,idleTimeoutMillis:1000,statement_timeout:1000,lock_timeout:400,query_timeout:1500,
  application_name:"smi-enrollment-fixture",allowExitOnIdle:true});
 // Idle-client errors may contain connection details; never log or expose.
 pool.on("error",()=>{});
 let active=0,closed=false;
 function ready(){try{return !closed&&isReady()===true}catch{return false}}
 async function query(text,values,{deadline=now()+1500,signal}={},write=false){
  const valid=()=>ready()&&!signal?.aborted&&Number.isSafeInteger(deadline)&&now()<deadline;
  if(!valid()||active>=max)throw fail("unavailable");
  active++;
  let client,released=false,submitted=false;
  function release(destroy=false){if(client&&!released){released=true;client.release(destroy)}}
  const abort=()=>release(true);
  try{
   client=await pool.connect();
   if(!valid())throw fail("unavailable");
   signal?.addEventListener("abort",abort,{once:true});
   if(!valid())throw fail("unavailable");
   const timeout=Math.max(1,Math.min(1500,deadline-now()));
   submitted=true;
   const result=await client.query({text,values,query_timeout:timeout});
   if(!valid())throw fail("unavailable");
   return result.rows;
  }catch(error){
   release(true);
   // Once submitted a write may have committed, even on transport failure.
   const e=fail(write&&submitted?"outcome-unknown":"unavailable");
   e.stage=submitted?"submitted":client?"acquired":"connect";
   e.driverCode=/^(?:[0-9A-Z]{5}|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EPIPE)$/.test(error?.code??"")?error.code:"other";
   throw e;
  }finally{
   signal?.removeEventListener("abort",abort);release();active--;
  }
 }
 function validate(s){if(!scopeOk(s))throw fail("denied");return [s.environment,s.account]}
 function one(rows){if(rows.length>1)throw fail("unavailable");return rows[0]??null}
 function project(row){if(!row)return null;if(!uuid(row.id)||!revision(row.version,row.revoked))throw fail("unavailable");return Object.freeze({id:row.id,version:row.version,revoked:row.revoked})}
 async function register(w,options={}){
  const values=validate(w);
  if(!uuid(w.generation)||!key(w.thumbprint)||!publicKey(w.publicJwk)||!Number.isSafeInteger(w.deadline))throw fail("denied");
  const deadline=Math.min(w.deadline,options.deadline??w.deadline);
  if(deadline<=now())return null;
  // Snapshot only validated public fields before asynchronous acquisition.
  const jwk=Object.freeze({kty:w.publicJwk.kty,crv:w.publicJwk.crv,x:w.publicJwk.x,y:w.publicJwk.y});
  const binding=Object.freeze({environment:values[0],account:values[1],generation:w.generation,thumbprint:w.thumbprint});
  const row=one(await query("SELECT enrollment.register($1::text,$2::text,$3::uuid,$4::text,$5::jsonb,$6::bigint) AS id",[...values,binding.generation,binding.thumbprint,JSON.stringify(jwk),deadline],{...options,deadline},true));
  if(row?.id===null)return null;
  if(!uuid(row?.id))throw fail("outcome-unknown");
  return Object.freeze({id:row.id,...binding,version:1,revoked:false});
 }
 async function lookup(s,id,options){
  const values=validate(s);if(!uuid(id))throw fail("denied");
  const row=one(await query("SELECT id,generation,thumbprint,public_jwk,version,revoked FROM enrollment.lookup($1::text,$2::text,$3::uuid)",[...values,id],options));
  if(!row)return null;
  const r=project(row);if(!uuid(row.generation)||!key(row.thumbprint)||!publicKey(row.public_jwk)||row.id!==id)throw fail("unavailable");
  return Object.freeze({...r,generation:row.generation,thumbprint:row.thumbprint,publicJwk:Object.freeze({...row.public_jwk})});
 }
 async function reconcile(s,generation,thumbprint,options){
  const values=validate(s);if(!uuid(generation)||!key(thumbprint))throw fail("denied");
  return project(one(await query("SELECT id,version,revoked FROM enrollment.lookup_binding($1::text,$2::text,$3::uuid,$4::text)",[...values,generation,thumbprint],options)));
 }
 async function revoke(s,id,expected,options){
  const values=validate(s);if(!uuid(id)||![1,2].includes(expected))throw fail("denied");
  const row=one(await query("SELECT enrollment.revoke($1::text,$2::text,$3::uuid,$4::integer) AS version",[...values,id,expected],options,true));
  if(row?.version===null)return null;if(row?.version!==2)throw fail("outcome-unknown");return 2;
 }
 return Object.freeze({register,lookup,reconcile,revoke,async close(){closed=true;await pool.end()}});
}
