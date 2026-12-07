// Admission owns only live gateway channels, never local grants. No credential
// verifier or account database is implemented here. Callers must supply the
// trusted output of separate authentication and pairing verification.
import {createEchoSession,authOk,match,fail} from "./bridge-session.mjs";
const MAX_ACTIVE=32;
export function createAdmission({now=Date.now,limit=MAX_ACTIVE}={}){
 if(!Number.isInteger(limit)||limit<1||limit>MAX_ACTIVE)throw fail("invalid-limit");
 const active=new Map();
 function open({caller,companion,send,disconnect}){
  if(!authOk(caller,now())||!authOk(companion,now())||!match(caller,companion))throw fail("denied");
  if(typeof send!=="function"||typeof disconnect!=="function")throw fail("invalid-binding");
  // Exclusive installation across principals; reserve before sending offer,
  // since transport callbacks can run synchronously.
  const key=caller.installation;
  if(active.has(key))throw fail("busy");
  if(active.size>=limit)throw fail("quota");
  const entry={owner:Object.freeze({...caller}),session:null,closed:false,revokePending:false};
  active.set(key,entry);
  const release=()=>{
   if(entry.closed)return;
   entry.closed=true;
   // Keep the reservation until the synchronous disconnect is initiated.
   try{disconnect()}finally{if(active.get(key)===entry)active.delete(key)}
  };
  try{
   entry.session=createEchoSession({binding:entry.owner,send,disconnect:release,now});
   if(entry.revokePending){entry.session.close("revoked");throw fail("unavailable")}
   if(entry.closed)throw fail("unavailable");
   return Object.freeze({
    receive:frame=>entry.session.receive(frame),
    close:()=>entry.session.close(),
    status:actor=>entry.session.status(actor),
    echo:(actor,text,options)=>entry.session.echo(actor,text,options)
   });
  }catch(e){try{release()}catch{}throw e}
 }
 function revoke(actor){
  // Revocation uses exact trusted auth-session identity, including expired
  // identities; it is not an endpoint for arbitrary caller-supplied JSON.
  if(!actor||typeof actor!=="object")return false;
  const entry=active.get(actor.installation);
  if(!entry||!match(entry.owner,actor))return false;
  if(entry.session)entry.session.close("revoked");else entry.revokePending=true;
  return true;
 }
 function closeAll(){
  for(const entry of [...active.values()])if(entry.session)entry.session.close();else entry.revokePending=true;
 }
 return Object.freeze({open,revoke,closeAll,activeCount:()=>active.size,hasInstallation:installation=>active.has(installation)});
}
