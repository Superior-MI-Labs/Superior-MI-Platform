// Gateway-side echo pilot. Transport/authentication are deliberately injected,
// not implemented here. Nothing in this module grants a Browser Extension link.
import {randomUUID} from "node:crypto";
const version=1,MAX_SESSION_MS=900000,MAX_CALL_MS=9000,MAX_CALLS=30;
const fields=(x,keys)=>x!==null&&typeof x==="object"&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const opaque=x=>typeof x==="string"&&x.length>0&&x.length<=128&&!/[\x00-\x20\x7f]/.test(x);
const textOk=x=>typeof x==="string"&&x.length>0&&x.length<=1000;
const errorCodes=new Set(["denied","unavailable","cancelled","timeout","invalid"]);
export const authOk=(b,now)=>fields(b,["principal","installation","session","expiresAt"])&&opaque(b.principal)&&opaque(b.installation)&&opaque(b.session)&&Number.isSafeInteger(b.expiresAt)&&b.expiresAt>now;
export const match=(a,b)=>a.principal===b.principal&&a.installation===b.installation&&a.session===b.session&&a.expiresAt===b.expiresAt;
export const fail=code=>Object.assign(new Error(code),{code});

// One lease per dedicated transport instance. The caller must supply the
// output of an independent authentication verifier, never request JSON.
export function createEchoSession({binding,send,disconnect,now=Date.now,sessionMs=MAX_SESSION_MS,callMs=MAX_CALL_MS}){
 if(!authOk(binding,now())||typeof send!=="function"||typeof disconnect!=="function"||!Number.isInteger(sessionMs)||sessionMs<1||sessionMs>MAX_SESSION_MS||!Number.isInteger(callMs)||callMs<1||callMs>MAX_CALL_MS)throw fail("invalid-binding");
 const owner=Object.freeze({...binding}),generation=randomUUID(),expiresAt=Math.min(owner.expiresAt,now()+sessionMs);
 let state="awaiting-ready",target=null,bridgeGeneration=null,pending=null,count=0,expiry;
 const envelope=(type,body={})=>({version,generation,type,...body});
 const sendFrame=(type,body)=>send(envelope(type,body));
 function settle(error,result){
  const job=pending;if(!job)return;
  pending=null;clearTimeout(job.timer);job.signal?.removeEventListener("abort",job.abort);
  if(error)job.reject(fail(error));else job.resolve(result);
 }
 function close(reason="unavailable"){
  if(state==="closed")return;
  state="closed";clearTimeout(expiry);target=null;bridgeGeneration=null;
  const job=pending;
  settle(reason);
  // Best effort only; closing the transport must also revoke the local link.
  if(job)try{sendFrame("cancel",{id:job.id})}catch{}
  try{disconnect()}catch{}
 }
 function alive(){
  if(state!=="closed"&&now()>=expiresAt)close("expired");
  return state!=="closed";
 }
 function authorized(actor){return authOk(actor,now())&&match(owner,actor)}
 function cancel(code){
  if(!alive())return; // Expiry wins over simultaneous request timeout or abort.
  const job=pending;if(!job)return;
  settle(code);
  try{sendFrame("cancel",{id:job.id})}catch{close()}
 }
 // Only frames from the authenticated dedicated companion channel are passed here.
 function receive(msg){
  if(!alive())return;
  if(!msg||typeof msg!=="object"||Array.isArray(msg)){close("protocol-error");return}
  if(!opaque(msg.generation)){close("protocol-error");return}
  if(msg.generation!==generation)return; // stale channel generation cannot settle a new request
  if(msg.version!==version){close("protocol-error");return}
  if(msg.type==="ready"){
   if(state!=="awaiting-ready"||!fields(msg,["version","generation","type","bridgeGeneration","target"])||!opaque(msg.bridgeGeneration)||!opaque(msg.target)){close("protocol-error");return}
   // Projection of the locally selected approved echo target, never a grant.
   bridgeGeneration=msg.bridgeGeneration;target=msg.target;state="ready";return;
  }
  if(msg.type==="revoked"&&fields(msg,["version","generation","type"])){close("revoked");return}
  if(msg.type==="result"||msg.type==="error"){
   const keys=["version","generation","type","id",msg.type==="result"?"output":"code"];
   if(!fields(msg,keys)||!opaque(msg.id)){close("protocol-error");return}
   if(!pending||msg.id!==pending.id)return; // unknown, duplicate or late response
   if(state!=="ready"||now()>=pending.deadline){cancel("timeout");return}
   if(msg.type==="error"){
    if(!errorCodes.has(msg.code)){close("protocol-error");return}
    settle(msg.code);return;
   }
   if(!fields(msg.output,["text"])||!textOk(msg.output.text)||msg.output.text!==pending.text){close("protocol-error");return}
   settle(null,{text:msg.output.text});return;
  }
  close("protocol-error");
 }
 async function echo(actor,text,{signal}={}){
  const active=alive();
  if(!authorized(actor))throw fail("denied");
  if(!active||state!=="ready")throw fail("unavailable");
  if(!textOk(text))throw fail("invalid");
  if(signal?.aborted)throw fail("cancelled");
  if(pending)throw fail("busy");
  if(count>=MAX_CALLS)throw fail("quota");
  const deadline=Math.min(expiresAt,now()+callMs),id=randomUUID();count++;
  return new Promise((resolve,reject)=>{
   const abort=()=>cancel("cancelled");
   // If the lease itself bounds this call, only the lease timer settles expiry.
   const timer=deadline<expiresAt?setTimeout(()=>cancel("timeout"),Math.max(0,deadline-now())):null;
   pending={id,text,deadline,resolve,reject,signal,abort,timer};
   signal?.addEventListener("abort",abort,{once:true});
   if(signal?.aborted){cancel("cancelled");return}
   try{sendFrame("call",{id,target,capability:"echo",input:{text},deadline})}catch{close()}
  });
 }
 // No messages accepted before authentication at the adapter boundary. The
 // offer has no account identifiers, tokens or local data.
 expiry=setTimeout(()=>close("expired"),Math.max(0,expiresAt-now()));
 try{sendFrame("offer",{expiresAt})}catch{close()}
 return Object.freeze({receive,echo,close,status(actor){
  alive();
  if(!authorized(actor))throw fail("denied");
  return {state,expiresAt,echoAvailable:state==="ready"};
 }});
}
