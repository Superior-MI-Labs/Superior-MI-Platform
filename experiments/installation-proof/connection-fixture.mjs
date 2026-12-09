// One attempted connection, test-only composition. No public endpoint or
// production authorization store. Sources stand for independent trusted owners.
import {randomUUID} from "node:crypto";
import {createInstallationProofChallenge} from "../../packages/identity/src/installation-proof.mjs";
import {createGatewayPilot} from "../../packages/gateway-core/src/gateway-pilot.mjs";
const deny=()=>Object.assign(Error("Connection denied"),{code:"denied"});
const identityFields=["environment","account","client","resource","consent","context","generation"];
const fields=[...identityFields,"approval"];
const valid=(x,at)=>x?.active===true&&x?.approved===true&&fields.every(k=>typeof x[k]==="string"&&x[k].length>0)&&Number.isSafeInteger(x.expiresAt)&&x.expiresAt>at;
const same=(a,b)=>fields.every(k=>a[k]===b[k]);
export async function createConnectionFixture({enrollment,record,caller,companion,grantAllows,now=Date.now,ticketTtlMs=30000}){
 const a=Object.freeze({...caller()}),b=Object.freeze({...companion()});
 // These are separate client/resource/consent credentials, not the same token.
 if(!valid(a,now())||!valid(b,now())||a.environment!==b.environment||a.account!==b.account||a.context!==b.context||a.client===b.client||a.resource===b.resource||a.generation!==b.generation||
    record.environment!==b.environment||record.account!==b.account||record.generation!==b.generation||!enrollment.eligible(record.id,record.version,record.thumbprint))throw deny();
 const binding=Object.freeze({principal:JSON.stringify([a.environment,a.account]),installation:record.id,session:randomUUID(),expiresAt:Math.min(a.expiresAt,b.expiresAt,now()+900000)});
 const gateway=createGatewayPilot({now,ticketTtlMs});
 let proof,lease,phase="proof",closed=false;
 function close(){
  if(closed)return;closed=true;phase="closed";proof?.revoke();gateway.shutdown();
 }
 function requireLive(){
  try{
   const aa=caller(),bb=companion(),at=now();
   if(closed||!valid(aa,at)||!valid(bb,at)||!same(a,aa)||!same(b,bb)||at>=binding.expiresAt||aa.expiresAt<binding.expiresAt||bb.expiresAt<binding.expiresAt||!enrollment.eligible(record.id,record.version,record.thumbprint))throw deny();
  }catch{close();throw deny()}
 }
 function requireGrant(){
  try{if(grantAllows(binding)!==true)throw deny()}catch{close();throw deny()}
 }
 try{
  proof=await createInstallationProofChallenge({resource:b.resource,purpose:"connect",publicJwk:record.publicJwk,authExpiresAt:binding.expiresAt,now});
  requireLive();
 }catch(e){close();throw e}
 async function redeem(signed){
  if(phase!=="proof")throw deny();
  phase="verifying";
  try{requireLive();const receipt=await proof.verify(signed);requireLive();
   if(receipt.keyThumbprint!==record.thumbprint||receipt.purpose!=="connect")throw deny();
   const ticket=gateway.issue(binding);phase="ticket";return ticket;
  }catch(e){close();throw e}
 }
 function connect(ticket,{send,disconnect}){
  if(phase!=="ticket")throw deny();
  phase="connecting";
  try{requireLive();
   // Both exact lease bindings derived only after independent fresh checks.
   lease=gateway.connect({ticket,caller:binding,companion:binding,send,disconnect});
   requireLive();phase="connected";
  }catch(e){close();throw e}
 }
 function receive(frame){
  if(closed)return;
  try{requireLive();if(frame?.type==="result"||frame?.type==="error")requireGrant();lease?.receive(frame)}catch{close()}
 }
 async function echo(text){
  requireLive();
  if(phase!=="connected"||!lease?.status(binding).echoAvailable)throw Object.assign(Error("Not ready"),{code:"unavailable"});
  requireGrant();
  const result=await lease.echo(binding,text);
  requireLive();requireGrant();return result;
 }
 function revalidate(){
  try{requireLive();if(phase==="connected"&&lease.status(binding).echoAvailable)requireGrant();return true}catch{close();return false}
 }
 return Object.freeze({challenge:proof.challenge,redeem,connect,receive,echo,revalidate,close,pendingCount:gateway.pendingCount,activeCount:gateway.activeCount});
}
